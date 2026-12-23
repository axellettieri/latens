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

/// Formato della testa. Cambia solo se cambiano i campi fissi: le aggiunte vanno in `ext`,
/// che le versioni precedenti conservano e ignorano.
pub const HEAD_VERSION: u8 = 3;

/// Versione dell'app che scrive la testa (dal Cargo.toml): serve all'avviso di aggiornamento.
pub fn app_version() -> (u16, u16, u16) {
    parse_version(env!("CARGO_PKG_VERSION")).unwrap_or_default()
}

pub fn parse_version(v: &str) -> Option<(u16, u16, u16)> {
    let mut it = v
        .trim()
        .trim_start_matches('v')
        .split('.')
        .map(|p| p.parse::<u16>().ok());
    Some((it.next()??, it.next()??, it.next().flatten().unwrap_or(0)))
}
/// Campi aggiuntivi di una testa al massimo, in byte.
pub const MAX_HEAD_EXT_BYTES: usize = 1024;
/// Gruppi della directory delle teste.
pub const HEAD_GROUPS: u16 = 64;
/// Caselle per record e record per gruppo: 64 × 8 = 512 pubblicatori per gruppo, 32.768 in tutto.
pub const HEAD_SLOTS: u16 = 64;

/// Campo `ext` della testa con la chiave pubblica della casella postale (32 byte).
pub const HEAD_EXT_INBOX: u16 = 2;

/// Chiave della casella postale annunciata in una testa, se c'è.
pub fn inbox_in(ext: &[(u16, Vec<u8>)]) -> Option<Bytes32> {
    ext.iter()
        .find(|(t, v)| *t == HEAD_EXT_INBOX && v.len() == 32)
        .and_then(|(_, v)| Bytes32::try_from(v.as_slice()).ok())
}
pub const HEAD_SHARDS: u16 = 8;
/// Una testa più vecchia di così non conta più: la sua casella si può riusare.
pub const HEAD_MAX_AGE_SECS: u64 = 7 * 24 * 3600;
/// Ogni quanto riscrive la testa chi non segue gli slot (comandi `share` e `publish`): almeno
/// una volta per slot.
pub const HEARTBEAT_SECS: u64 = crate::presence::SLOT_SECS * 3 / 4;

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
    /// Campi aggiunti dalle versioni future (etichetta, valore): chi non li conosce li ignora,
    /// ma restano firmati.
    pub ext: Vec<(u16, Vec<u8>)>,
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
            &self.ext,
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
        Self::with_ext(
            identity,
            seq,
            last_block,
            snapshot,
            time,
            online,
            Vec::new(),
        )
    }

    /// Come [`Head::new`], con campi aggiuntivi (per esempio gli annunci delle liste).
    pub fn with_ext(
        identity: &Identity,
        seq: u64,
        last_block: Option<Bytes32>,
        snapshot: Option<(u64, Bytes32)>,
        time: u64,
        online: bool,
        ext: Vec<(u16, Vec<u8>)>,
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
            ext,
            signature: Vec::new(),
        };
        h.signature = identity.sign(&h.signing_bytes());
        h
    }

    fn valid(&self, now: u64) -> bool {
        self.version == HEAD_VERSION
            && self.ext.iter().map(|(_, v)| 2 + v.len()).sum::<usize>() <= MAX_HEAD_EXT_BYTES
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

/// Una casella della directory delle teste.
enum Slot {
    Head(Head),
    /// Testa di un formato più recente del nostro: un nodo aggiornato. Non la si prende finché
    /// ci sono caselle libere, e la si conta per l'avviso nella scheda Stato. Le teste di formati
    /// più vecchi sono resti di nodi che si sono aggiornati: contano come caselle libere.
    Foreign {
        publisher: Option<Bytes32>,
    },
}

fn read_slot(seal_key: &Bytes32, data: &[u8], now: u64) -> Option<Slot> {
    let plain = open(seal_key, data)?;
    // Ogni formato comincia con la versione (un byte) e lo pseudonimo (32 byte).
    let version = *plain.first()?;
    if version > HEAD_VERSION {
        let publisher = plain.get(1..33).and_then(|p| Bytes32::try_from(p).ok());
        return Some(Slot::Foreign { publisher });
    }
    let h = decode::<Head>(&plain).filter(|h| h.version == HEAD_VERSION)?;
    h.valid(now).then_some(Slot::Head(h))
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
    crate::control::tagged("teste", publish_head_inner(control, head, hint, now)).await
}

async fn publish_head_inner(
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
        let usable = match current.and_then(|d| read_slot(&keys.seal_key, &d, now)) {
            None => true,
            Some(Slot::Head(h)) => h.publisher == head.publisher,
            Some(Slot::Foreign { publisher }) => publisher == Some(head.publisher),
        };
        if usable {
            control.write_slot(&seed, HEAD_SLOTS, idx, sealed).await?;
            return Ok((shard, idx));
        }
    }
    let chain = read_chain(control, &keys.owner_seed, HEAD_SLOTS, HEAD_SHARDS, |d| {
        read_slot(&keys.seal_key, d, now)
    })
    .await?;
    let (shard, idx) = pick_slot(
        &chain,
        HEAD_SLOTS,
        HEAD_SHARDS,
        |s| match s {
            Slot::Head(h) => h.publisher == head.publisher,
            Slot::Foreign { publisher } => *publisher == Some(head.publisher),
        },
        |s| match s {
            Slot::Head(h) => h.time,
            Slot::Foreign { .. } => 0,
        },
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

/// Legge le teste valide di un gruppo, una per pubblicatore (la più recente), e conta le
/// caselle di formato sconosciuto.
pub async fn read_group(control: &Control, group: u8, now: u64) -> Result<(Vec<Head>, usize)> {
    crate::control::tagged("teste", read_group_inner(control, group, now)).await
}

async fn read_group_inner(control: &Control, group: u8, now: u64) -> Result<(Vec<Head>, usize)> {
    let keys = group_keys(group);
    let chain = read_chain(control, &keys.owner_seed, HEAD_SLOTS, HEAD_SHARDS, |d| {
        read_slot(&keys.seal_key, d, now)
    })
    .await?;
    let mut best: std::collections::HashMap<Bytes32, Head> = Default::default();
    let mut foreign = 0;
    for slot in chain
        .into_iter()
        .flat_map(|s| s.slots.into_iter().flatten())
    {
        let h = match slot {
            Slot::Head(h) => h,
            Slot::Foreign { .. } => {
                foreign += 1;
                continue;
            }
        };
        let newer = best
            .get(&h.publisher)
            .is_none_or(|old| (h.time, h.seq) > (old.time, old.seq));
        if newer {
            best.insert(h.publisher, h);
        }
    }
    Ok((best.into_values().collect(), foreign))
}

/// Legge tutti i gruppi, al massimo `parallel` alla volta. Un gruppo illeggibile viene saltato
/// (al giro successivo si riprova): restituisce le teste, quanti gruppi non hanno risposto e
/// quante caselle hanno un formato che questa versione non sa leggere.
pub async fn read_all(control: &Control, now: u64, parallel: usize) -> (Vec<Head>, usize, usize) {
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(parallel.max(1)));
    let mut jobs = tokio::task::JoinSet::new();
    for g in 0..HEAD_GROUPS as u8 {
        let (control, limit) = (control.clone(), limit.clone());
        jobs.spawn(async move {
            let _p = limit.acquire().await;
            read_group(&control, g, now).await
        });
    }
    let (mut heads, mut failed, mut foreign) = (Vec::new(), 0, 0);
    while let Some(res) = jobs.join_next().await {
        match res {
            Ok(Ok((mut h, f))) => {
                heads.append(&mut h);
                foreign += f;
            }
            _ => failed += 1,
        }
    }
    (heads, failed, foreign)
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
        let (heads, failed, foreign) = read_all(&c, NOW + 30, 8).await;
        assert_eq!((failed, foreign), (0, 0));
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
            .0
            .is_empty());
        // Testa vera ma più vecchia di una settimana: non conta più.
        let old = Head::new(&a, 1, None, None, NOW, true);
        publish_head(&c, &old, None, NOW).await.unwrap();
        let later = NOW + HEAD_MAX_AGE_SECS + 1;
        assert!(read_group(&c, group_of(&a.public()), later)
            .await
            .unwrap()
            .0
            .is_empty());
        assert_eq!(
            read_group(&c, group_of(&a.public()), NOW)
                .await
                .unwrap()
                .0
                .len(),
            1
        );
    }

    /// Una testa di una versione futura con campi in più (in `ext`) resta leggibile.
    #[tokio::test]
    async fn campi_futuri_ignorati_ma_firmati() {
        let c = Control::Mem(MemControl::default());
        let a = ident();
        let mut h = Head::new(&a, 1, None, None, NOW, true);
        h.ext = vec![(7, b"novita".to_vec())];
        h.signature = a.sign(&h.signing_bytes());
        publish_head(&c, &h, None, NOW).await.unwrap();
        let (got, foreign) = read_group(&c, group_of(&a.public()), NOW).await.unwrap();
        assert_eq!((got.len(), foreign), (1, 0));
        assert_eq!(got[0].ext, h.ext);
        // Toccare `ext` dopo la firma la rende falsa.
        let mut forged = h.clone();
        forged.ext[0].1 = b"altro".to_vec();
        assert!(!forged.valid(NOW));
    }

    /// Una casella di formato sconosciuto si conta e non si sovrascrive se c'è posto.
    #[tokio::test]
    async fn formato_sconosciuto_contato_e_rispettato() {
        let c = Control::Mem(MemControl::default());
        let a = ident();
        let keys = group_keys(group_of(&a.public()));
        let seed = shard_seed(&keys.owner_seed, 0);
        let alien = seal(&keys.seal_key, &[HEAD_VERSION + 1, 1, 2, 3], random24());
        c.write_slot(&seed, HEAD_SLOTS, 0, alien).await.unwrap();
        let h = Head::new(&a, 1, None, None, NOW, true);
        let at = publish_head(&c, &h, Some((0, 0)), NOW).await.unwrap();
        assert_ne!(at, (0, 0));
        let (got, foreign) = read_group(&c, group_of(&a.public()), NOW).await.unwrap();
        assert_eq!((got.len(), foreign), (1, 1));
    }

    /// La testa di un formato più vecchio (resto di un nodo aggiornato) non si conta e la casella
    /// si riusa.
    #[tokio::test]
    async fn formato_vecchio_ignorato_e_riusato() {
        let c = Control::Mem(MemControl::default());
        let a = ident();
        let keys = group_keys(group_of(&a.public()));
        let seed = shard_seed(&keys.owner_seed, 0);
        let mut old = vec![HEAD_VERSION - 1];
        old.extend_from_slice(&a.public());
        let stale = seal(&keys.seal_key, &old, random24());
        c.write_slot(&seed, HEAD_SLOTS, 0, stale).await.unwrap();
        let h = Head::new(&a, 1, None, None, NOW, true);
        assert_eq!(
            publish_head(&c, &h, Some((0, 0)), NOW).await.unwrap(),
            (0, 0)
        );
        let (got, foreign) = read_group(&c, group_of(&a.public()), NOW).await.unwrap();
        assert_eq!((got.len(), foreign), (1, 0));
    }
}
