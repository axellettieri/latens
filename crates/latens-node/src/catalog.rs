//! Tabella 1 lato nodo: pubblicazione delle voci e ricerca per parole chiave.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use latens::{
    catalog::{
        keyword_keys, normalize_keywords, size_mib, CatalogEntry, ContentKind, CATALOG_SHARDS,
        CATALOG_SLOTS, CATALOG_VERSION, ENTRY_MAX_AGE_SECS, MAX_KEYWORDS, MAX_PER_PUBLISHER,
    },
    pow::id_pow_ok,
    proto::{decode, encode, open, seal, Bytes32},
};

use crate::{
    control::Control,
    relays::{verify, PowIdentity},
    shards::{pick_slot, read_chain, shard_seed},
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pseudonimo con cui il nodo firma le voci che pubblica. Resta uguale tra un avvio e l'altro
/// (serve alla reputazione), ma non è legato all'IP né all'identità del nodo sulle reti.
/// Vale solo con il suo proof-of-work: identità usa e getta costano tempo a chi fa spam.
pub struct Identity(PowIdentity);

impl Identity {
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        Ok(Self(PowIdentity::load_or_create(data_dir, "pseudonimo")?))
    }

    /// Senza calcolare la prova di lavoro, se manca (vedi [`PowIdentity::load_key`]).
    pub fn load_key(data_dir: &Path) -> Result<Self> {
        Ok(Self(PowIdentity::load_key(data_dir, "pseudonimo")?))
    }

    pub fn is_proven(&self) -> bool {
        self.0.is_proven()
    }

    pub fn public(&self) -> Bytes32 {
        self.0.public()
    }

    /// Prova di lavoro dello pseudonimo.
    pub fn pow(&self) -> u64 {
        self.0.pow()
    }

    /// Firma con lo pseudonimo.
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign(msg)
    }

    pub fn from_pow(id: PowIdentity) -> Self {
        Self(id)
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
    if entry.version != CATALOG_VERSION
        || now.saturating_sub(entry.created) > ENTRY_MAX_AGE_SECS
        || entry.created > now + crate::relays::MAX_CLOCK_SKEW_SECS
    {
        return None;
    }
    if !id_pow_ok(&entry.publisher, entry.id_pow)
        || !verify(&entry.publisher, &entry.signing_bytes(), &entry.signature)
    {
        return None;
    }
    Some(entry)
}

/// Parole chiave di una voce: dal nome più quelle aggiuntive, senza duplicati.
fn entry_keywords(name: &str, extra_keywords: &[String]) -> Vec<String> {
    let mut keywords = normalize_keywords(name);
    for k in extra_keywords {
        for w in normalize_keywords(k) {
            if !keywords.contains(&w) {
                keywords.push(w);
            }
        }
    }
    keywords.truncate(MAX_KEYWORDS);
    keywords
}

/// Valore che svuota una casella: non si decifra, quindi conta come libera.
const EMPTY_SLOT: &[u8] = &[0];

/// Ritira dal catalogo le nostre voci per un contenuto: le caselle che le contengono, sotto
/// ogni parola chiave, vengono svuotate. Solo le voci firmate dal nostro pseudonimo.
/// Restituisce quante caselle sono state svuotate.
pub async fn withdraw(
    control: &Control,
    identity: &Identity,
    hash: Bytes32,
    name: &str,
    extra_keywords: &[String],
) -> Result<usize> {
    withdraw_hinted(
        control,
        identity,
        hash,
        name,
        extra_keywords,
        &SlotHints::new(),
    )
    .await
}

/// Come [`withdraw`], ma dove sappiamo in quale casella sta la voce svuota direttamente
/// quella (dopo aver controllato che sia ancora nostra).
pub async fn withdraw_hinted(
    control: &Control,
    identity: &Identity,
    hash: Bytes32,
    name: &str,
    extra_keywords: &[String],
    hints: &SlotHints,
) -> Result<usize> {
    let publisher = identity.public();
    let mut jobs = tokio::task::JoinSet::new();
    for kw in entry_keywords(name, extra_keywords) {
        let control = control.clone();
        let hint = hints.get(&kw).copied();
        jobs.spawn(async move {
            let keys = keyword_keys(&kw);
            let t = now();
            if let Some((shard, idx)) = hint {
                let seed = shard_seed(&keys.owner_seed, shard);
                let current = control.read_slot(&seed, CATALOG_SLOTS, idx).await?;
                if current
                    .and_then(|d| read_entry(&keys.seal_key, &d, t))
                    .is_some_and(|e| e.hash == hash && e.publisher == publisher)
                {
                    control
                        .write_slot(&seed, CATALOG_SLOTS, idx, EMPTY_SLOT.to_vec())
                        .await?;
                    return anyhow::Ok(1);
                }
            }
            let chain = read_chain(
                &control,
                &keys.owner_seed,
                CATALOG_SLOTS,
                CATALOG_SHARDS,
                |d| read_entry(&keys.seal_key, d, t),
            )
            .await?;
            let mut cleared = 0;
            for shard in &chain {
                for (i, slot) in shard.slots.iter().enumerate() {
                    if slot
                        .as_ref()
                        .is_some_and(|e| e.hash == hash && e.publisher == publisher)
                    {
                        control
                            .write_slot(
                                &shard_seed(&keys.owner_seed, shard.index),
                                CATALOG_SLOTS,
                                i as u16,
                                EMPTY_SLOT.to_vec(),
                            )
                            .await?;
                        cleared += 1;
                    }
                }
            }
            anyhow::Ok(cleared)
        });
    }
    let mut cleared = 0;
    let mut last_err = None;
    while let Some(res) = jobs.join_next().await {
        match res {
            Ok(Ok(n)) => cleared += n,
            Ok(Err(e)) => last_err = Some(e),
            Err(e) => last_err = Some(anyhow::anyhow!("{e}")),
        }
    }
    match last_err {
        Some(e) => Err(e),
        None => Ok(cleared),
    }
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
    publish_kind(
        control,
        identity,
        hash,
        ContentKind::File,
        size,
        name,
        extra_keywords,
    )
    .await
}

/// Come [`publish`], per un file o una cartella pubblicata.
pub async fn publish_kind(
    control: &Control,
    identity: &Identity,
    hash: Bytes32,
    kind: ContentKind,
    size: u64,
    name: &str,
    extra_keywords: &[String],
) -> Result<usize> {
    publish_hinted(
        control,
        identity,
        hash,
        kind,
        size,
        name,
        extra_keywords,
        &SlotHints::new(),
    )
    .await
    .map(|(n, _)| n)
}

/// Dove abbiamo scritto la voce di un contenuto, per parola chiave: (pezzo, casella).
pub type SlotHints = std::collections::HashMap<String, (u16, u16)>;

/// Come [`publish_kind`], ma per ripubblicare: se sappiamo già in quale casella sta la nostra
/// voce, controlla e riscrive solo quella invece di rileggere tutta la parola chiave. Rilegge
/// tutto solo se la casella è stata presa da un altro. Restituisce le caselle usate.
#[allow(clippy::too_many_arguments)]
pub async fn publish_hinted(
    control: &Control,
    identity: &Identity,
    hash: Bytes32,
    kind: ContentKind,
    size: u64,
    name: &str,
    extra_keywords: &[String],
    hints: &SlotHints,
) -> Result<(usize, SlotHints)> {
    let keywords = entry_keywords(name, extra_keywords);
    if keywords.is_empty() {
        return Ok((0, SlotHints::new()));
    }

    let mut entry = CatalogEntry {
        version: CATALOG_VERSION,
        hash,
        kind,
        size_mib: size_mib(size),
        name: name.to_string(),
        keywords: keywords.clone(),
        created: now(),
        publisher: identity.public(),
        id_pow: identity.0.pow(),
        signature: Vec::new(),
    };
    entry.signature = identity.0.sign(&entry.signing_bytes());
    let plain = encode(&entry);

    let mut jobs = tokio::task::JoinSet::new();
    for kw in keywords {
        let (control, plain, publisher) = (control.clone(), plain.clone(), entry.publisher);
        let hint = hints.get(&kw).copied();
        jobs.spawn(async move {
            let keys = keyword_keys(&kw);
            let t = now();
            // Casella nota: se è ancora nostra (o vuota, o scaduta) la riscriviamo e basta.
            if let Some((shard, idx)) = hint {
                let seed = shard_seed(&keys.owner_seed, shard);
                let current = control.read_slot(&seed, CATALOG_SLOTS, idx).await?;
                let usable = match current.and_then(|d| read_entry(&keys.seal_key, &d, t)) {
                    None => true,
                    Some(e) => e.hash == hash && e.publisher == publisher,
                };
                if usable {
                    control
                        .write_slot(
                            &seed,
                            CATALOG_SLOTS,
                            idx,
                            seal(&keys.seal_key, &plain, random24()),
                        )
                        .await?;
                    return anyhow::Ok((kw, (shard, idx)));
                }
            }
            let chain = read_chain(
                &control,
                &keys.owner_seed,
                CATALOG_SLOTS,
                CATALOG_SHARDS,
                |d| read_entry(&keys.seal_key, d, t),
            )
            .await?;
            // La nostra voce precedente per questo file, poi una libera, infine la più vecchia.
            let (shard, idx) = pick_slot(
                &chain,
                CATALOG_SLOTS,
                CATALOG_SHARDS,
                |e| e.hash == hash && e.publisher == publisher,
                |e| e.created,
            );
            control
                .write_slot(
                    &shard_seed(&keys.owner_seed, shard),
                    CATALOG_SLOTS,
                    idx,
                    seal(&keys.seal_key, &plain, random24()),
                )
                .await?;
            anyhow::Ok((kw, (shard, idx)))
        });
    }
    let mut used = SlotHints::new();
    let mut last_err = None;
    while let Some(res) = jobs.join_next().await {
        match res {
            Ok(Ok((kw, at))) => {
                used.insert(kw, at);
            }
            Ok(Err(e)) => last_err = Some(e),
            Err(e) => last_err = Some(anyhow::anyhow!("{e}")),
        }
    }
    match (used.len(), last_err) {
        (0, Some(e)) => Err(e),
        (n, _) => Ok((n, used)),
    }
}

/// Un risultato di ricerca: un file, con quanti pseudonimi diversi lo hanno annunciato.
pub struct SearchHit {
    pub hash: Bytes32,
    pub kind: ContentKind,
    pub name: String,
    pub size_mib: u64,
    pub publishers: usize,
    /// Pseudonimi che lo hanno annunciato (per la reputazione locale).
    pub publisher_ids: Vec<Bytes32>,
    pub newest: u64,
}

/// Cerca i file che hanno TUTTE le parole della ricerca.
pub async fn search(control: &Control, query: &str) -> Result<Vec<SearchHit>> {
    crate::control::tagged("ricerca", search_inner(control, query)).await
}

async fn search_inner(control: &Control, query: &str) -> Result<Vec<SearchHit>> {
    let tokens = normalize_keywords(query);
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut jobs = tokio::task::JoinSet::new();
    for kw in tokens.clone() {
        let control = control.clone();
        jobs.spawn(async move {
            let keys = keyword_keys(&kw);
            let t = now();
            let chain = read_chain(
                &control,
                &keys.owner_seed,
                CATALOG_SLOTS,
                CATALOG_SHARDS,
                |d| read_entry(&keys.seal_key, d, t),
            )
            .await?;
            let entries: Vec<CatalogEntry> = chain
                .into_iter()
                .flat_map(|s| s.slots.into_iter().flatten())
                .collect();
            // Uno pseudonimo che occupa troppe caselle della stessa parola (in tutta la
            // catena) sta facendo spam: le sue voci per questa parola non contano.
            let mut per_pub: HashMap<Bytes32, usize> = HashMap::new();
            for e in &entries {
                *per_pub.entry(e.publisher).or_default() += 1;
            }
            anyhow::Ok(
                entries
                    .into_iter()
                    .filter(|e| per_pub[&e.publisher] <= MAX_PER_PUBLISHER)
                    .collect::<Vec<_>>(),
            )
        });
    }

    struct Acc {
        names: HashMap<String, usize>,
        size_mib: u64,
        publishers: HashSet<Bytes32>,
        newest: u64,
    }
    let mut by_hash: HashMap<(Bytes32, ContentKind), Acc> = HashMap::new();
    while let Some(res) = jobs.join_next().await {
        let Ok(Ok(entries)) = res else { continue };
        for e in entries {
            if !tokens.iter().all(|t| e.keywords.contains(t)) {
                continue;
            }
            let acc = by_hash.entry((e.hash, e.kind)).or_insert_with(|| Acc {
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
        .map(|((hash, kind), a)| {
            let name = a
                .names
                .into_iter()
                .max_by_key(|(_, n)| *n)
                .map(|(n, _)| n)
                .unwrap_or_default();
            SearchHit {
                hash,
                kind,
                name,
                size_mib: a.size_mib,
                publishers: a.publishers.len(),
                publisher_ids: a.publishers.into_iter().collect(),
                newest: a.newest,
            }
        })
        .collect();
    hits.sort_by(|a, b| {
        b.publishers
            .cmp(&a.publishers)
            .then(b.newest.cmp(&a.newest))
    });
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MemControl;

    fn ident() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path()).unwrap()
    }

    #[tokio::test]
    async fn pubblica_e_trova_con_tutte_le_parole() {
        let c = Control::Mem(MemControl::default());
        let (a, b) = (ident(), ident());
        publish(&c, &a, [1; 32], 5 << 20, "La Città Incantata 2001.mkv", &[])
            .await
            .unwrap();
        publish(&c, &b, [1; 32], 5 << 20, "citta incantata.mkv", &[])
            .await
            .unwrap();
        publish(&c, &a, [2; 32], 1 << 20, "Città di vetro.pdf", &[])
            .await
            .unwrap();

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
        publish(&c, &a, [3; 32], 1, "prova unica.bin", &[])
            .await
            .unwrap();
        publish(&c, &a, [3; 32], 1, "prova unica.bin", &[])
            .await
            .unwrap();
        let keys = keyword_keys("prova");
        let used = c
            .read_slots(&keys.owner_seed, CATALOG_SLOTS)
            .await
            .unwrap()
            .iter()
            .flatten()
            .count();
        assert_eq!(used, 1);

        // Spazzatura scritta da qualcuno nella stessa tabella: ignorata dalla ricerca.
        c.write_slot(&keys.owner_seed, CATALOG_SLOTS, 5, vec![0xAB; 200])
            .await
            .unwrap();
        assert_eq!(search(&c, "prova").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn ripubblicazione_con_casella_nota() {
        let c = Control::Mem(MemControl::default());
        let (a, b) = (ident(), ident());
        let (n, hints) = publish_hinted(
            &c,
            &a,
            [5; 32],
            ContentKind::File,
            1 << 20,
            "casella nota.bin",
            &[],
            &SlotHints::new(),
        )
        .await
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(hints.len(), 2);
        // Ripubblicata con le caselle note: stesse caselle, una sola voce trovata.
        let (_, again) = publish_hinted(
            &c,
            &a,
            [5; 32],
            ContentKind::File,
            1 << 20,
            "casella nota.bin",
            &[],
            &hints,
        )
        .await
        .unwrap();
        assert_eq!(again, hints);
        assert_eq!(search(&c, "casella nota").await.unwrap().len(), 1);
        // Un altro scrive nella nostra casella: alla ripubblicazione si sceglie un'altra
        // casella invece di cancellare la sua voce.
        let keys = keyword_keys("casella");
        let (shard, idx) = hints["casella"];
        let mut other = CatalogEntry {
            version: CATALOG_VERSION,
            hash: [6; 32],
            kind: ContentKind::File,
            size_mib: 1,
            name: "casella altro.bin".into(),
            keywords: vec!["casella".into(), "altro".into()],
            created: now(),
            publisher: b.public(),
            id_pow: b.0.pow(),
            signature: Vec::new(),
        };
        other.signature = b.0.sign(&other.signing_bytes());
        c.write_slot(
            &shard_seed(&keys.owner_seed, shard),
            CATALOG_SLOTS,
            idx,
            seal(&keys.seal_key, &encode(&other), random24()),
        )
        .await
        .unwrap();
        let (_, moved) = publish_hinted(
            &c,
            &a,
            [5; 32],
            ContentKind::File,
            1 << 20,
            "casella nota.bin",
            &[],
            &hints,
        )
        .await
        .unwrap();
        assert_ne!(moved["casella"], hints["casella"]);
        assert_eq!(search(&c, "casella").await.unwrap().len(), 2);
        // Il ritiro con le caselle note tocca solo le nostre.
        withdraw_hinted(&c, &a, [5; 32], "casella nota.bin", &[], &moved)
            .await
            .unwrap();
        let left = search(&c, "casella").await.unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].hash, [6; 32]);
    }

    #[tokio::test]
    async fn voce_ritirata_non_si_trova_piu() {
        let c = Control::Mem(MemControl::default());
        let (a, b) = (ident(), ident());
        publish(&c, &a, [7; 32], 1, "ritiro prova.bin", &[])
            .await
            .unwrap();
        publish(&c, &b, [7; 32], 1, "ritiro prova.bin", &[])
            .await
            .unwrap();
        publish(&c, &a, [8; 32], 1, "ritiro altro.bin", &[])
            .await
            .unwrap();
        // b non può ritirare la voce di a: tocca solo le sue.
        assert_eq!(
            withdraw(&c, &b, [8; 32], "ritiro altro.bin", &[])
                .await
                .unwrap(),
            0
        );
        // a ritira la sua copia di [7]: resta quella di b.
        assert_eq!(
            withdraw(&c, &a, [7; 32], "ritiro prova.bin", &[])
                .await
                .unwrap(),
            2
        );
        let hits = search(&c, "ritiro prova").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].publishers, 1);
        withdraw(&c, &b, [7; 32], "ritiro prova.bin", &[])
            .await
            .unwrap();
        assert!(search(&c, "ritiro prova").await.unwrap().is_empty());
        assert_eq!(search(&c, "ritiro").await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn pseudonimo_che_riempie_un_record_viene_ignorato() {
        let c = Control::Mem(MemControl::default());
        let (onesto, spammer) = (ident(), ident());
        publish(&c, &onesto, [9; 32], 1, "spamtest buono.bin", &[])
            .await
            .unwrap();
        for i in 0..(MAX_PER_PUBLISHER as u8 + 1) {
            publish(
                &c,
                &spammer,
                [100 + i; 32],
                1,
                &format!("spamtest falso {i}.bin"),
                &[],
            )
            .await
            .unwrap();
        }
        let hits = search(&c, "spamtest").await.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].hash, [9; 32]);
    }
}
