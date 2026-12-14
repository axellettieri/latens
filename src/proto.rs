//! Messaggi e primitive della trattativa tra richiedente (A) e fornitore (B).
//!
//! Flusso (tutti i messaggi viaggiano sulla rete anonima, mai con IP):
//!
//! 1. A pubblica nella Tabella 2 una [`Request`] cifrata con una chiave derivata dall'hash
//!    del file: contiene la sua private route.
//! 2. Ogni fornitore B che possiede il file chiama A con [`Call::Offer`], un proprio
//!    identificativo d'offerta, l'impegno `H(rB)` e la lista dei relay che conosce.
//!    A risponde [`Reply::Accept`] con il proprio impegno `H(rA)` (un segreto nuovo per ogni
//!    offerta), l'endpoint dati effimero e la lista comune: i relay noti a entrambi
//!    (vedi [`crate::directory::acceptable`]).
//! 3. B rivela `rB` e il proprio endpoint con [`Call::Reveal`]. A verifica e rivela `rA`
//!    con [`Reply::Revealed`].
//! 4. Entrambi calcolano lo stesso relay con [`select_relay`] e si collegano lì.
//!
//! Entrambi si impegnano prima che chiunque riveli: nessuno dei due può scegliere il relay.
//! Con più fornitori ogni coppia ha segreti propri, quindi fornitori in combutta non
//! possono usare il segreto rivelato a uno per pilotare il relay di un altro.

use serde::{Deserialize, Serialize};

/// Versione del protocollo di trattativa.
pub const VERSION: u8 = 6;

/// Relay provati al massimo per una coppia, nell'ordine estratto: il primo più due riserve.
pub const MAX_RELAY_ATTEMPTS: usize = 3;

/// Codice di chiusura QUIC con cui A chiede a B di passare al relay successivo.
pub const SWITCH_CODE: u32 = 0x5357;

/// Numero di sottochiavi di ogni tabella delle richieste: ogni richiesta finisce in una
/// sottochiave a caso.
pub const REQUEST_SLOTS: u16 = 64;

/// Le richieste non hanno una tabella per file ma una per gruppo: il gruppo di un file è dato
/// dai primi 6 bit del suo hash. Chi serve migliaia di file osserva al massimo 64 tabelle, e chi
/// guarda la rete vede solo il gruppo, non il file.
pub const REQUEST_BUCKETS: u16 = 64;

/// Gruppo delle richieste di un file (0..[`REQUEST_BUCKETS`]).
pub fn request_bucket(file_hash: &Bytes32) -> u8 {
    file_hash[0] >> 2
}

pub type Bytes32 = [u8; 32];
pub type SessionId = [u8; 16];
pub type OfferId = [u8; 16];

/// Richiesta pubblicata da A nella Tabella 2 (in chiaro solo per chi conosce l'hash del file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub version: u8,
    pub session: SessionId,
    /// Private route di A sulla rete dei messaggi (blob opaco).
    pub route: Vec<u8>,
    /// Momento di pubblicazione (secondi Unix), per scartare richieste vecchie.
    pub created: u64,
}

/// Chiamate da B verso A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Call {
    Offer {
        session: SessionId,
        offer: OfferId,
        commit_b: Bytes32,
        size: u64,
        /// Relay che B conosce (directory più configurazione), in forma canonica.
        relays: Vec<String>,
        /// B ha i posti in upload pieni: l'offerta andrà in coda, e un gettone di
        /// contributo la fa passare davanti.
        queued: bool,
    },
    Reveal {
        session: SessionId,
        offer: OfferId,
        reveal_b: Bytes32,
        /// Chiave pubblica effimera dell'endpoint dati di B.
        endpoint_b: Bytes32,
    },
    /// B passa al relay successivo dell'ordine estratto (`attempt` parte da 0): quello
    /// corrente è pieno, non risponde, o A non è arrivato o ha chiesto il cambio.
    Switch {
        session: SessionId,
        offer: OfferId,
        attempt: u8,
    },
}

/// Risposte di A alle chiamate di B.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Accept {
        commit_a: Bytes32,
        /// Chiave pubblica effimera dell'endpoint dati di A (una per fornitore).
        endpoint_a: Bytes32,
        /// Relay noti a entrambi: tra questi viene estratto quello del trasferimento.
        relays: Vec<String>,
        /// Gettone di contributo (codificato) se l'offerta era in coda.
        token: Option<Vec<u8>>,
    },
    Revealed {
        reveal_a: Bytes32,
    },
    /// A ha preso nota del cambio di relay.
    Switched,
    /// A ha già un fornitore o la sessione non è più valida.
    Busy,
    Error(String),
}

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum Role {
    Requester = 1,
    Provider = 2,
}

/// Contesto di una coppia richiedente-fornitore: sessione più identificativo d'offerta.
pub fn pair_context(session: &SessionId, offer: &OfferId) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..16].copy_from_slice(session);
    c[16..].copy_from_slice(offer);
    c
}

/// Impegno su un valore segreto, legato al ruolo e al contesto della coppia.
pub fn commit(secret: &Bytes32, role: Role, ctx: &[u8]) -> Bytes32 {
    let mut h = blake3::Hasher::new_derive_key("latens v2 commit");
    h.update(&[role as u8]);
    h.update(&(ctx.len() as u32).to_le_bytes());
    h.update(ctx);
    h.update(secret);
    *h.finalize().as_bytes()
}

/// Sceglie il relay con rendezvous hashing sul seme comune `H(ctx ‖ rA ‖ rB)`.
/// Restituisce l'indice nella lista passata. Panica se la lista è vuota.
pub fn select_relay(
    relays: &[String],
    reveal_a: &Bytes32,
    reveal_b: &Bytes32,
    ctx: &[u8],
) -> usize {
    rank_relays(relays, reveal_a, reveal_b, ctx)[0]
}

/// Ordine completo dei relay dal seme comune: il primo è quello estratto, i successivi le
/// riserve in caso di guasto. Nessuna delle due parti lo sceglie: è fissato da rA e rB.
pub fn rank_relays(
    relays: &[String],
    reveal_a: &Bytes32,
    reveal_b: &Bytes32,
    ctx: &[u8],
) -> Vec<usize> {
    assert!(!relays.is_empty(), "lista relay vuota");
    let mut seed = blake3::Hasher::new_derive_key("latens v2 relay seed");
    seed.update(&(ctx.len() as u32).to_le_bytes());
    seed.update(ctx);
    seed.update(reveal_a);
    seed.update(reveal_b);
    let seed = seed.finalize();
    relays
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let mut h = blake3::Hasher::new_keyed(seed.as_bytes());
            h.update(r.trim_end_matches('/').as_bytes());
            (*h.finalize().as_bytes(), i)
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|(_, i)| i)
        .collect()
}

/// Chiavi della Tabella 2 per un file, derivate dal suo hash.
/// Chi non conosce l'hash non sa né dove sta la tabella né cosa contiene.
pub struct TableKeys {
    /// Seme Ed25519 del proprietario del record DHT (uguale per tutti: tabella condivisa).
    pub owner_seed: Bytes32,
    /// Chiave con cui sono cifrate le richieste nella tabella.
    pub seal_key: Bytes32,
}

pub fn table_keys(file_hash: &Bytes32) -> TableKeys {
    TableKeys {
        // Tabella del gruppo; la cifratura resta legata al file: solo chi conosce l'hash legge.
        owner_seed: blake3::derive_key(
            "latens v2 request bucket owner",
            &[request_bucket(file_hash)],
        ),
        seal_key: blake3::derive_key("latens v1 request table seal", file_hash),
    }
}

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 32;

/// Cifra un messaggio con BLAKE3 in modalità XOF (cifrario a flusso) + MAC BLAKE3 keyed
/// (encrypt-then-MAC). Formato: `nonce(24) ‖ ciphertext ‖ tag(32)`.
pub fn seal(key: &Bytes32, plaintext: &[u8], nonce: [u8; NONCE_LEN]) -> Vec<u8> {
    let (enc_key, mac_key) = subkeys(key);
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    let mut ct = plaintext.to_vec();
    keystream_xor(&enc_key, &nonce, &mut ct);
    out.extend_from_slice(&ct);
    let tag = mac(&mac_key, &out);
    out.extend_from_slice(&tag);
    out
}

/// Decifra e verifica un messaggio prodotto da [`seal`]. `None` se alterato o chiave errata.
pub fn open(key: &Bytes32, sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let (enc_key, mac_key) = subkeys(key);
    let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let expected = mac(&mac_key, body);
    if !constant_time_eq(&expected, tag) {
        return None;
    }
    let (nonce, ct) = body.split_at(NONCE_LEN);
    let mut pt = ct.to_vec();
    keystream_xor(&enc_key, nonce, &mut pt);
    Some(pt)
}

fn subkeys(key: &Bytes32) -> (Bytes32, Bytes32) {
    (
        blake3::derive_key("latens v1 seal enc", key),
        blake3::derive_key("latens v1 seal mac", key),
    )
}

fn keystream_xor(key: &Bytes32, nonce: &[u8], data: &mut [u8]) {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(nonce);
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 64];
    for chunk in data.chunks_mut(64) {
        xof.fill(&mut buf[..chunk.len()]);
        for (b, k) in chunk.iter_mut().zip(buf.iter()) {
            *b ^= k;
        }
    }
}

fn mac(key: &Bytes32, data: &[u8]) -> Bytes32 {
    *blake3::keyed_hash(key, data).as_bytes()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Serializzazione compatta dei messaggi.
pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    postcard::to_allocvec(v).expect("serializzazione in memoria non fallisce")
}

pub fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Option<T> {
    postcard::from_bytes(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relays() -> Vec<String> {
        (0..10)
            .map(|i| format!("https://relay{i}.example:3340"))
            .collect()
    }

    #[test]
    fn commit_dipende_da_ruolo_e_sessione() {
        let s = [7u8; 32];
        let c1 = commit(&s, Role::Requester, &pair_context(&[1; 16], &[1; 16]));
        assert_ne!(
            c1,
            commit(&s, Role::Provider, &pair_context(&[1; 16], &[1; 16]))
        );
        assert_ne!(
            c1,
            commit(&s, Role::Requester, &pair_context(&[1; 16], &[2; 16]))
        );
        assert_eq!(
            c1,
            commit(&s, Role::Requester, &pair_context(&[1; 16], &[1; 16]))
        );
    }

    #[test]
    fn stessa_scelta_del_relay_da_entrambi_i_lati_e_indipendente_dall_ordine() {
        let mut r = relays();
        let i = select_relay(&r, &[1; 32], &[2; 32], &[3; 16]);
        let chosen = r[i].clone();
        r.reverse();
        let j = select_relay(&r, &[1; 32], &[2; 32], &[3; 16]);
        assert_eq!(r[j], chosen);
    }

    #[test]
    fn la_scelta_del_relay_si_distribuisce() {
        let r = relays();
        let mut seen = std::collections::HashSet::new();
        for k in 0..200u8 {
            seen.insert(select_relay(&r, &[k; 32], &[2; 32], &[3; 16]));
        }
        assert!(seen.len() >= 8, "solo {} relay su 10 scelti", seen.len());
    }

    #[test]
    fn seal_open_andata_e_ritorno_e_rifiuto_alterazioni() {
        let k = [9u8; 32];
        let msg = b"richiesta di prova con un po' di testo".to_vec();
        let mut sealed = seal(&k, &msg, [4; 24]);
        assert_eq!(open(&k, &sealed).as_deref(), Some(&msg[..]));
        assert!(open(&[8u8; 32], &sealed).is_none());
        sealed[30] ^= 1;
        assert!(open(&k, &sealed).is_none());
    }

    #[test]
    fn messaggi_si_codificano_e_decodificano() {
        let req = Request {
            version: VERSION,
            session: [1; 16],
            route: vec![3; 100],
            created: 42,
        };
        assert_eq!(decode::<Request>(&encode(&req)), Some(req));
        let call = Call::Reveal {
            session: [1; 16],
            offer: [2; 16],
            reveal_b: [5; 32],
            endpoint_b: [6; 32],
        };
        assert_eq!(decode::<Call>(&encode(&call)), Some(call));
        let call = Call::Switch {
            session: [1; 16],
            offer: [2; 16],
            attempt: 1,
        };
        assert_eq!(decode::<Call>(&encode(&call)), Some(call));
    }

    #[test]
    fn ordine_dei_relay_completo_e_coerente_con_l_estrazione() {
        let relays: Vec<String> = (0..7).map(|i| format!("http://10.0.0.{i}:3340")).collect();
        let order = rank_relays(&relays, &[1; 32], &[2; 32], b"ctx");
        let mut sorted = order.clone();
        sorted.sort();
        assert_eq!(sorted, (0..7).collect::<Vec<_>>());
        assert_eq!(order[0], select_relay(&relays, &[1; 32], &[2; 32], b"ctx"));
        assert_ne!(order, rank_relays(&relays, &[1; 32], &[3; 32], b"ctx"));
    }
}
