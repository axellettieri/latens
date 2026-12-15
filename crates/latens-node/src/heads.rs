//! Teste dei registri (fase 10): per ogni pubblicatore, dove finisce il suo registro e il suo
//! segnale di vita. Stanno in una directory su Veilid divisa in 64 gruppi (primi 6 bit dello
//! pseudonimo), ognuno una catena di record come la directory dei relay. È l'unica cosa del
//! catalogo che passa da Veilid: i blocchi viaggiano come le release.

use anyhow::Result;
use latens::proto::{decode, encode, open, seal, Bytes32};
use serde::{Deserialize, Serialize};

use crate::catalog::Identity;
use crate::control::Control;
use crate::relays::verify;
use crate::shards::{pick_slot, read_chain, shard_seed};

pub const HEAD_VERSION: u8 = 2;

/// Versione dell'app che scrive la testa (dal Cargo.toml): serve all'avviso di aggiornamento.
pub fn app_version() -> (u16, u16, u16) {
    parse_version(env!("CARGO_PKG_VERSION")).unwrap_or_default()
}

pub fn parse_version(v: &str) -> Option<(u16, u16, u16)> {
    let mut it = v.trim().trim_start_matches('v').split('.').map(|p| p.parse::<u16>().ok());
    Some((it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}
/// Gruppi della directory delle teste.
pub const HEAD_GROUPS: u16 = 64;
/// Caselle per record e record per gruppo: 64 × 8 = 512 pubblicatori per gruppo, 32.768 in tutto.
pub const HEAD_SLOTS: u16 = 64;
pub const HEAD_SHARDS: u16 = 8;
/// Una testa più vecchia di così non conta più: la sua casella si può riusare.
pub const HEAD_MAX_AGE_SECS: u64 = 7 * 24 * 3600;
/// Ogni quanto si riscrive la testa anche senza modifiche (segnale di vita).
pub const HEARTBEAT_SECS: u64 = 3 * 3600;

/// La testa del registro di un pubblicatore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub version: u8,
    pub publisher: Bytes32,
    pub id_pow: u64,
    /// Sequenza e hash dell'ultimo blocco (0 / None: registro vuoto).
    pub seq: u64,
    pub last_block: Option<Bytes32>,
    /// Ultima fotografia: chi parte da zero comincia da qui invece che dal primo blocco.
    pub snapshot: Option<(u64, Bytes32)>,
    /// Ora del segnale di vita.
    pub time: u64,
    /// false = chiusura ordinata: le sue release non sono scaricabili finché non torna.
    pub online: bool,
    /// Il nodo ha tutto il catalogo e risponde a ricerche (idea per dopo; per ora sempre false).
    pub full_catalog: bool,
    /// Versione dell'app (maggiore, minore, correzione).
    pub app_version: (u16, u16, u16),
    pub signature: Vec<u8>,
}

impl Head {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"latens v1 feed head".to_vec();
        out.extend(encode(&(
            self.version,
            &self.publisher,
            self.id_pow,
            self.seq,
            &self.last_block,
            &self.snapshot,
            self.time,
            self.online,
            self.full_catalog,
            self.app_version,
        )));
        out
    }

    pub fn new(
        identity: &Identity,
        seq: u64,
        last_block: Option<Bytes32>,
        snapshot: Option<(u64, Bytes32)>,
        time: u64,
        online: bool,
    ) -> Self {
        let mut h = Head {
            version: HEAD_VERSION,
            publisher: identity.public(),
            id_pow: identity.pow(),
            seq,
            last_block,
            snapshot,
            time,
            online,
            full_catalog: false,
            app_version: app_version(),
            signature: Vec::new(),
        };
        h.signature = identity.sign(&h.signing_bytes());
        h
    }

    fn valid(&self, now: u64) -> bool {
        self.version == HEAD_VERSION
            && now.saturating_sub(self.time) <= HEAD_MAX_AGE_SECS
            && self.time <= now + 600 // niente teste dal futuro
            && latens::pow::id_pow_ok(&self.publisher, self.id_pow, latens::pow::ID_POW_BITS)
            && verify(&self.publisher, &self.signing_bytes(), &self.signature)
    }
}

/// Gruppo di un pubblicatore.
pub fn group_of(publisher: &Bytes32) -> u8 {
    publisher[0] >> 2
}

struct GroupKeys {
    owner_seed: Bytes32,
    seal_key: Bytes32,
}

fn group_keys(group: u8) -> GroupKeys {
    GroupKeys {
        owner_seed: blake3::derive_key("latens v2 heads owner", &[group]),
        seal_key: blake3::derive_key("latens v2 heads seal", &[group]),
    }
}

fn read_head(seal_key: &Bytes32, data: &[u8], now: u64) -> Option<Head> {
    let h: Head = decode(&open(seal_key, data)?)?;
    h.valid(now).then_some(h)
}

fn random24() -> [u8; 24] {
    let mut n = [0u8; 24];
    getrandom::fill(&mut n).expect("generatore casuale del sistema");
    n
}

/// Scrive la nostra testa. Con `hint` (la casella usata l'ultima volta) controlla e riscrive
/// solo quella; altrimenti, o se è stata presa da un altro, sceglie nel gruppo: la nostra
/// precedente, poi una libera o scaduta, infine la più vecchia. Restituisce la casella usata.
pub async fn publish_head(
    control: &Control,
    head: &Head,
    hint: Option<(u16, u16)>,
    now: u64,
) -> Result<(u16, u16)> {
    let keys = group_keys(group_of(&head.publisher));
    let sealed = seal(&keys.seal_key, &encode(head), random24());
    if let Some((shard, idx)) = hint {
        let seed = shard_seed(&keys.owner_seed, shard);
        let current = control.read_slot(&seed, HEAD_SLOTS, idx).await?;
        let usable = match current.and_then(|d| read_head(&keys.seal_key, &d, now)) {
            None => true,
            Some(h) => h.publisher == head.publisher,
        };
        if usable {
            control.write_slot(&seed, HEAD_SLOTS, idx, sealed).await?;
            return Ok((shard, idx));
        }
    }
    let chain = read_chain(control, &keys.owner_seed, HEAD_SLOTS, HEAD_SHARDS, |d| {
        read_head(&keys.seal_key, d, now)
    })
    .await?;
    let (shard, idx) = pick_slot(
        &chain,
        HEAD_SLOTS,
        HEAD_SHARDS,
        |h| h.publisher == head.publisher,
        |h| h.time,
    );
    control
        .write_slot(
            &shard_seed(&keys.owner_seed, shard),
            HEAD_SLOTS,
            idx,
            sealed,
        )
        .await?;
    Ok((shard, idx))
}

/// Legge le teste valide di un gruppo, una per pubblicatore (la più recente).
pub async fn read_group(control: &Control, group: u8, now: u64) -> Result<Vec<Head>> {
    let keys = group_keys(group);
    let chain = read_chain(control, &keys.owner_seed, HEAD_SLOTS, HEAD_SHARDS, |d| {
        read_head(&keys.seal_key, d, now)
    })
    .await?;
    let mut best: std::collections::HashMap<Bytes32, Head> = Default::default();
    for h in chain
        .into_iter()
        .flat_map(|s| s.slots.into_iter().flatten())
    {
        let newer = best
            .get(&h.publisher)
            .is_none_or(|old| (h.seq, h.time) > (old.seq, old.time));
        if newer {
            best.insert(h.publisher, h);
        }
    }
    Ok(best.into_values().collect())
}

/// Legge tutti i gruppi, al massimo `parallel` alla volta. Un gruppo illeggibile viene saltato
/// (al giro successivo si riprova): restituisce le teste e quanti gruppi non hanno risposto.
pub async fn read_all(control: &Control, now: u64, parallel: usize) -> (Vec<Head>, usize) {
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(parallel.max(1)));
    let mut jobs = tokio::task::JoinSet::new();
    for g in 0..HEAD_GROUPS as u8 {
        let (control, limit) = (control.clone(), limit.clone());
        jobs.spawn(async move {
            let _p = limit.acquire().await;
            read_group(&control, g, now).await
        });
    }
    let (mut heads, mut failed) = (Vec::new(), 0);
    while let Some(res) = jobs.join_next().await {
        match res {
            Ok(Ok(mut h)) => heads.append(&mut h),
            _ => failed += 1,
        }
    }
    (heads, failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MemControl;

    fn ident() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path()).unwrap()
    }

    const NOW: u64 = 2_000_000;

    #[tokio::test]
    async fn teste_scritte_aggiornate_e_lette() {
        let c = Control::Mem(MemControl::default());
        let (a, b) = (ident(), ident());
        let ha = Head::new(&a, 1, Some([1; 32]), None, NOW, true);
        let at = publish_head(&c, &ha, None, NOW).await.unwrap();
        let hb = Head::new(&b, 3, Some([3; 32]), Some((2, [2; 32])), NOW, true);
        publish_head(&c, &hb, None, NOW).await.unwrap();
        // a aggiorna la testa nella stessa casella (con o senza la casella nota).
        let ha2 = Head::new(&a, 2, Some([4; 32]), None, NOW + 10, true);
        assert_eq!(publish_head(&c, &ha2, Some(at), NOW).await.unwrap(), at);
        let ha3 = Head::new(&a, 3, Some([5; 32]), None, NOW + 20, false);
        assert_eq!(publish_head(&c, &ha3, None, NOW).await.unwrap(), at);
        let (heads, failed) = read_all(&c, NOW + 30, 8).await;
        assert_eq!(failed, 0);
        assert_eq!(heads.len(), 2);
        let got_a = heads.iter().find(|h| h.publisher == a.public()).unwrap();
        assert_eq!(got_a.seq, 3);
        assert!(!got_a.online);
        let got_b = heads.iter().find(|h| h.publisher == b.public()).unwrap();
        assert_eq!(got_b.snapshot, Some((2, [2; 32])));
    }

    #[tokio::test]
    async fn teste_false_o_vecchie_scartate() {
        let c = Control::Mem(MemControl::default());
        let a = ident();
        // Firma che non corrisponde: scartata.
        let mut forged = Head::new(&a, 1, None, None, NOW, true);
        forged.seq = 99;
        publish_head(&c, &forged, None, NOW).await.unwrap();
        assert!(read_group(&c, group_of(&a.public()), NOW)
            .await
            .unwrap()
            .is_empty());
        // Testa vera ma più vecchia di una settimana: non conta più.
        let old = Head::new(&a, 1, None, None, NOW, true);
        publish_head(&c, &old, None, NOW).await.unwrap();
        let later = NOW + HEAD_MAX_AGE_SECS + 1;
        assert!(read_group(&c, group_of(&a.public()), later)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(
            read_group(&c, group_of(&a.public()), NOW)
                .await
                .unwrap()
                .len(),
            1
        );
    }
}
