//! Tabella 1 lato nodo: pubblicazione delle voci e ricerca per parole chiave.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use latens::{
    catalog::{
        keyword_keys, normalize_keywords, size_mib, CatalogEntry, CATALOG_SLOTS, CATALOG_VERSION,
        ENTRY_MAX_AGE_SECS, MAX_KEYWORDS,
    },
    proto::{decode, encode, open, seal, Bytes32},
};

use crate::control::Control;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Pseudonimo con cui il nodo firma le voci che pubblica. Resta uguale tra un avvio e l'altro
/// (serve alla reputazione), ma non è legato all'IP né all'identità del nodo sulle reti.
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let path = data_dir.join("pseudonimo.key");
        let seed: [u8; 32] = match std::fs::read(&path) {
            Ok(b) => b.try_into().map_err(|_| anyhow!("{} danneggiato", path.display()))?,
            Err(_) => {
                let seed = crate::data::random32();
                std::fs::write(&path, seed).with_context(|| format!("scrittura {}", path.display()))?;
                seed
            }
        };
        Ok(Self { key: SigningKey::from_bytes(&seed) })
    }

    pub fn public(&self) -> Bytes32 {
        self.key.verifying_key().to_bytes()
    }
}

fn random24() -> [u8; 24] {
    let mut b = [0u8; 24];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

/// Decifra e verifica una casella: `None` se illeggibile, firma falsa o voce scaduta.
fn read_entry(seal_key: &Bytes32, data: &[u8], now: u64) -> Option<CatalogEntry> {
    let entry: CatalogEntry = decode(&open(seal_key, data)?)?;
    if entry.version != CATALOG_VERSION || now.saturating_sub(entry.created) > ENTRY_MAX_AGE_SECS {
        return None;
    }
    let vk = VerifyingKey::from_bytes(&entry.publisher).ok()?;
    let sig = ed25519_dalek::Signature::from_slice(&entry.signature).ok()?;
    vk.verify(&entry.signing_bytes(), &sig).ok()?;
    Some(entry)
}

/// Pubblica (o ripubblica) la voce di un file sotto ciascuna delle sue parole chiave.
/// Restituisce quante parole chiave sono state scritte.
pub async fn publish(
    control: &Control,
    identity: &Identity,
    hash: Bytes32,
    size: u64,
    name: &str,
    extra_keywords: &[String],
) -> Result<usize> {
    let mut keywords = normalize_keywords(name);
    for k in extra_keywords {
        for w in normalize_keywords(k) {
            if !keywords.contains(&w) {
                keywords.push(w);
            }
        }
    }
    keywords.truncate(MAX_KEYWORDS);
    if keywords.is_empty() {
        return Ok(0);
    }

    let mut entry = CatalogEntry {
        version: CATALOG_VERSION,
        hash,
        size_mib: size_mib(size),
        name: name.to_string(),
        keywords: keywords.clone(),
        created: now(),
        publisher: identity.public(),
        signature: Vec::new(),
    };
    entry.signature = identity.key.sign(&entry.signing_bytes()).to_bytes().to_vec();
    let plain = encode(&entry);

    let mut jobs = tokio::task::JoinSet::new();
    for kw in keywords {
        let (control, plain, publisher) = (control.clone(), plain.clone(), entry.publisher);
        jobs.spawn(async move {
            let keys = keyword_keys(&kw);
            let slots = control.read_slots(&keys.owner_seed, CATALOG_SLOTS).await?;
            let t = now();
            // Scelta della casella: la nostra voce precedente per questo file, poi una libera,
            // poi una illeggibile o scaduta, infine la più vecchia.
            let mut oldest: Option<(u64, usize)> = None;
            let mut free = None;
            let mut mine = None;
            for (i, slot) in slots.iter().enumerate() {
                match slot.as_deref().map(|d| read_entry(&keys.seal_key, d, t)) {
                    None => {
                        free.get_or_insert(i);
                    }
                    Some(None) => {
                        free.get_or_insert(i);
                    }
                    Some(Some(e)) => {
                        if e.hash == hash && e.publisher == publisher {
                            mine = Some(i);
                        }
                        if oldest.is_none_or(|(c, _)| e.created < c) {
                            oldest = Some((e.created, i));
                        }
                    }
                }
            }
            let idx = mine.or(free).or(oldest.map(|(_, i)| i)).unwrap_or(0);
            control
                .write_slot(&keys.owner_seed, CATALOG_SLOTS, idx as u16, seal(&keys.seal_key, &plain, random24()))
                .await?;
            anyhow::Ok(())
        });
    }
    let mut ok = 0;
    while let Some(res) = jobs.join_next().await {
        if matches!(res, Ok(Ok(()))) {
            ok += 1;
        }
    }
    Ok(ok)
}

/// Un risultato di ricerca: un file, con quanti pseudonimi diversi lo hanno annunciato.
pub struct SearchHit {
    pub hash: Bytes32,
    pub name: String,
    pub size_mib: u64,
    pub publishers: usize,
    pub newest: u64,
}

/// Cerca i file che hanno TUTTE le parole della ricerca.
pub async fn search(control: &Control, query: &str) -> Result<Vec<SearchHit>> {
    let tokens = normalize_keywords(query);
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut jobs = tokio::task::JoinSet::new();
    for kw in tokens.clone() {
        let control = control.clone();
        jobs.spawn(async move {
            let keys = keyword_keys(&kw);
            let slots = control.read_slots(&keys.owner_seed, CATALOG_SLOTS).await?;
            let t = now();
            anyhow::Ok(slots.into_iter().flatten().filter_map(|d| read_entry(&keys.seal_key, &d, t)).collect::<Vec<_>>())
        });
    }

    struct Acc {
        names: HashMap<String, usize>,
        size_mib: u64,
        publishers: HashSet<Bytes32>,
        newest: u64,
    }
    let mut by_hash: HashMap<Bytes32, Acc> = HashMap::new();
    while let Some(res) = jobs.join_next().await {
        let Ok(Ok(entries)) = res else { continue };
        for e in entries {
            if !tokens.iter().all(|t| e.keywords.contains(t)) {
                continue;
            }
            let acc = by_hash.entry(e.hash).or_insert_with(|| Acc {
                names: HashMap::new(),
                size_mib: e.size_mib,
                publishers: HashSet::new(),
                newest: 0,
            });
            // La stessa voce arriva da ogni parola chiave: conta una volta per pseudonimo.
            if acc.publishers.insert(e.publisher) {
                *acc.names.entry(e.name.clone()).or_default() += 1;
            }
            acc.newest = acc.newest.max(e.created);
        }
    }

    let mut hits: Vec<SearchHit> = by_hash
        .into_iter()
        .map(|(hash, a)| {
            let name = a.names.into_iter().max_by_key(|(_, n)| *n).map(|(n, _)| n).unwrap_or_default();
            SearchHit { hash, name, size_mib: a.size_mib, publishers: a.publishers.len(), newest: a.newest }
        })
        .collect();
    hits.sort_by(|a, b| b.publishers.cmp(&a.publishers).then(b.newest.cmp(&a.newest)));
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MemControl;

    fn ident() -> Identity {
        Identity { key: SigningKey::from_bytes(&crate::data::random32()) }
    }

    #[tokio::test]
    async fn pubblica_e_trova_con_tutte_le_parole() {
        let c = Control::Mem(MemControl::default());
        let (a, b) = (ident(), ident());
        publish(&c, &a, [1; 32], 5 << 20, "La Città Incantata 2001.mkv", &[]).await.unwrap();
        publish(&c, &b, [1; 32], 5 << 20, "citta incantata.mkv", &[]).await.unwrap();
        publish(&c, &a, [2; 32], 1 << 20, "Città di vetro.pdf", &[]).await.unwrap();

        let hits = search(&c, "città incantata").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].hash, [1; 32]);
        assert_eq!(hits[0].publishers, 2);
        assert_eq!(hits[0].size_mib, 5);

        assert_eq!(search(&c, "citta").await.unwrap().len(), 2);
        assert!(search(&c, "parola assente").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn ripubblicare_non_duplica_e_voce_alterata_scartata() {
        let c = Control::Mem(MemControl::default());
        let a = ident();
        publish(&c, &a, [3; 32], 1, "prova unica.bin", &[]).await.unwrap();
        publish(&c, &a, [3; 32], 1, "prova unica.bin", &[]).await.unwrap();
        let keys = keyword_keys("prova");
        let used = c.read_slots(&keys.owner_seed, CATALOG_SLOTS).await.unwrap().iter().flatten().count();
        assert_eq!(used, 1);

        // Spazzatura scritta da qualcuno nella stessa tabella: ignorata dalla ricerca.
        c.write_slot(&keys.owner_seed, CATALOG_SLOTS, 5, vec![0xAB; 200]).await.unwrap();
        assert_eq!(search(&c, "prova").await.unwrap().len(), 1);
    }
}
