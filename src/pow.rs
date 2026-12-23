//! Prova di lavoro sulle identità.
//!
//! Una chiave pubblica vale come pseudonimo (nel catalogo) o come identità di un relay (nella
//! rubrica) solo se accompagnata da un nonce che supera due controlli:
//!
//! 1. **filtro**: BLAKE3 di chiave e nonce comincia con [`FILTER_BITS`] bit a zero. Costa poco
//!    a chi verifica, e chi manda prove false deve pagare qualcosa per farci fare il passo 2;
//! 2. **lavoro**: Argon2id degli stessi dati, con [`MEMORY_KIB`] di memoria, comincia con
//!    [`WORK_BITS`] bit a zero. La memoria toglie quasi tutto il vantaggio di schede grafiche e
//!    circuiti dedicati.
//!
//! Per un nodo sono pochi minuti di calcolo una volta sola; chi vuole migliaia di identità li
//! paga per ciascuna. Fino alla 0.2.4 bastava meno di un secondo.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
        LazyLock, Mutex,
    },
};

use argon2::{Algorithm, Argon2, Block, Params, Version};

use crate::proto::Bytes32;

/// Le compilazioni di sviluppo usano prove leggere: le loro identità non valgono in rete.
const DEV: bool = cfg!(debug_assertions);
/// Bit del filtro.
pub const FILTER_BITS: u32 = if DEV { 8 } else { 16 };
/// Bit del lavoro: 2^bit prove di Argon2id in media.
pub const WORK_BITS: u32 = if DEV { 2 } else { 14 };
/// Memoria per ogni prova.
pub const MEMORY_KIB: u32 = if DEV { 64 } else { 16 * 1024 };

static BITS: AtomicU32 = AtomicU32::new(WORK_BITS);

/// Solo per il banco di prova: centinaia di nodi sullo stesso computer.
pub fn set_work_bits_for_testbed(bits: u32) {
    BITS.store(bits, Relaxed);
}

pub fn leading_zero_bits(h: &Bytes32) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

fn filter_ok(key: &Bytes32, nonce: u64) -> bool {
    static BASE: LazyLock<blake3::Hasher> =
        LazyLock::new(|| blake3::Hasher::new_derive_key("latens v2 id pow filter"));
    let mut h = BASE.clone();
    h.update(key);
    h.update(&nonce.to_le_bytes());
    leading_zero_bits(h.finalize().as_bytes()) >= FILTER_BITS
}

/// Argon2id con la sua memoria, da riusare tra una prova e l'altra.
struct Work {
    argon: Argon2<'static>,
    memory: Vec<Block>,
}

impl Work {
    fn new() -> Self {
        let params = Params::new(MEMORY_KIB, 1, 1, Some(32)).expect("parametri fissi validi");
        let memory = vec![Block::default(); params.block_count()];
        Self {
            argon: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
            memory,
        }
    }

    fn ok(&mut self, key: &Bytes32, nonce: u64) -> bool {
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(key);
        input[32..].copy_from_slice(&nonce.to_le_bytes());
        let mut out = [0u8; 32];
        self.argon
            .hash_password_into_with_memory(
                &input,
                b"latens v2 id pow work",
                &mut out,
                &mut self.memory,
            )
            .is_ok()
            && leading_zero_bits(&out) >= BITS.load(Relaxed)
    }
}

/// Esiti già calcolati: la stessa prova torna in ogni testa, blocco e annuncio.
static SEEN: LazyLock<Mutex<HashMap<(Bytes32, u64), bool>>> = LazyLock::new(Default::default);
const MAX_SEEN: usize = 65_536;

/// La prova di un'identità è valida. La prima volta costa una prova di Argon2id: va chiamata
/// dopo i controlli più leggeri (formato, date, firma).
pub fn id_pow_ok(key: &Bytes32, nonce: u64) -> bool {
    if !filter_ok(key, nonce) {
        return false;
    }
    if let Some(ok) = SEEN.lock().unwrap().get(&(*key, nonce)) {
        return *ok;
    }
    let ok = Work::new().ok(key, nonce);
    let mut seen = SEEN.lock().unwrap();
    if seen.len() >= MAX_SEEN {
        // Prima gli esiti negativi: un'ondata di prove false non deve costare quelle buone.
        seen.retain(|_, ok| *ok);
        if seen.len() >= MAX_SEEN {
            seen.clear();
        }
    }
    seen.insert((*key, nonce), ok);
    ok
}

/// Cerca un nonce valido con `threads` thread. Blocca per minuti.
pub fn find_id_pow(key: &Bytes32, threads: usize) -> u64 {
    let threads = threads.max(1) as u64;
    let (done, found) = (AtomicBool::new(false), AtomicU64::new(0));
    std::thread::scope(|s| {
        for t in 0..threads {
            let (done, found) = (&done, &found);
            s.spawn(move || {
                let mut work = Work::new();
                let mut n = t;
                while !done.load(Relaxed) {
                    if filter_ok(key, n) && work.ok(key, n) && !done.swap(true, Relaxed) {
                        found.store(n, Relaxed);
                    }
                    n += threads;
                }
            });
        }
    });
    found.load(Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_trovato_e_verificato() {
        for threads in [1, 3] {
            let key = [threads as u8; 32];
            let n = find_id_pow(&key, threads);
            assert!(id_pow_ok(&key, n));
            assert!(id_pow_ok(&key, n), "esito ricordato");
            // La prova vale solo per la sua chiave.
            assert!(!id_pow_ok(&[99u8; 32], n));
        }
    }

    /// Chi supera solo il filtro non passa.
    #[test]
    fn il_filtro_da_solo_non_basta() {
        let key = [7u8; 32];
        let mut work = Work::new();
        let n = (0u64..)
            .find(|n| filter_ok(&key, *n) && !work.ok(&key, *n))
            .unwrap();
        assert!(!id_pow_ok(&key, n));
    }

    #[test]
    fn conta_i_bit_a_zero() {
        let mut h = [0u8; 32];
        h[1] = 0b0001_0000;
        assert_eq!(leading_zero_bits(&h), 11);
    }

    /// Misura (a mano, `--release --ignored --nocapture`): costo di una verifica e di un filtro.
    #[test]
    #[ignore]
    fn misura() {
        let mut w = Work::new();
        let t = std::time::Instant::now();
        for n in 0..200 {
            w.ok(&[1; 32], n);
        }
        println!("Argon2id: {:.2} ms", t.elapsed().as_secs_f64() * 5.0);
        let t = std::time::Instant::now();
        let k = (0..2_000_000u64).filter(|n| filter_ok(&[1; 32], *n)).count();
        println!("filtro: {:.1} ns ({k})", t.elapsed().as_secs_f64() * 500.0);
        for i in 0..3u8 {
            let t = std::time::Instant::now();
            let n = find_id_pow(&[i; 32], 2);
            println!("identità {i}: {:.0} s", t.elapsed().as_secs_f64());
            assert!(id_pow_ok(&[i; 32], n));
        }
    }
}
