//! Liste firmate dentro l'app (fase 12): caricamento, annuncio nella nostra testa, download di
//! quelle più nuove annunciate dagli altri, e i filtri (liste degli enti e release protette)
//! applicati a ricerca, download, pubblicazione e fornitura.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use iroh_blobs::Hash;
use latens::{catalog::ContentKind, proto::Bytes32};
use serde::Serialize;

use super::App;
use crate::catalog_db::Hit;
use crate::lists::{self, ListPointer, ListStore, SignedList};
use crate::session::{fetch, FetchOptions};

/// Un bollino su una release.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Mark {
    /// "list" (lista di un ente) o "protected" (cifrata o protetta da password).
    pub kind: &'static str,
    /// Nome dell'ente, o formato cifrato riconosciuto (vuoto se non noto).
    pub label: String,
    /// Il filtro di questo segno è attivo: la release è nascosta e bloccata.
    pub filtered: bool,
}

/// Liste note dell'app, con gli annunci da mettere nella nostra testa.
#[derive(Default)]
pub struct ListsState {
    pub store: ListStore,
    pub pointers: BTreeMap<Bytes32, ListPointer>,
    /// Enti con un download di lista in corso.
    pub fetching: std::collections::HashSet<Bytes32>,
    /// Nostri contenuti fermati da una lista attiva: dati per riprenderli e motivo.
    pub blocked: std::collections::HashMap<Hash, (u64, String, ContentKind, bool, String)>,
    /// Liste già riportate nel catalogo: numero → versione.
    pub applied: BTreeMap<u32, u64>,
    /// SHA-256 dei nostri file condivisi, per hash BLAKE3.
    pub sha_index: std::collections::HashMap<Bytes32, Bytes32>,
}

impl App {
    fn trusted_keys(&self) -> Vec<Bytes32> {
        let cfg = self.config.lock().unwrap();
        lists::trusted_issuers(&cfg)
            .into_iter()
            .map(|(k, _, _)| k)
            .collect()
    }

    /// Carica le liste salvate, le serve agli altri e le applica al catalogo.
    pub(super) async fn init_lists(self: &Arc<Self>) {
        let trusted = self.trusted_keys();
        let store = ListStore::load(&self.data_dir, &trusted);
        let all: Vec<SignedList> = store.lists.values().cloned().collect();
        self.lists.lock().unwrap().store = store;
        for l in all {
            let _ = self.serve_list(&l).await;
        }
        self.apply_lists();
    }

    /// Mette la lista nello store e la serve come un blob; la annunceremo nella testa.
    async fn serve_list(self: &Arc<Self>, l: &SignedList) -> Result<()> {
        let bytes = l.encode();
        let size = bytes.len() as u64;
        let tag = self.store.add_bytes(bytes).await?;
        let old = self.lists.lock().unwrap().pointers.insert(
            l.issuer,
            ListPointer {
                issuer: l.issuer,
                seq: l.seq,
                blob: *tag.hash.as_bytes(),
                size,
            },
        );
        if let Some(old) = old.filter(|o| o.blob != *tag.hash.as_bytes()) {
            self.stop_providing(Hash::from_bytes(old.blob));
        }
        self.provide(tag.hash, size, String::new(), ContentKind::File, false);
        Ok(())
    }

    /// Annunci delle nostre liste, per la testa.
    pub(super) fn list_pointers_ext(&self) -> Vec<(u16, Vec<u8>)> {
        self.lists
            .lock()
            .unwrap()
            .pointers
            .values()
            .take(lists::MAX_LISTS_IN_HEAD)
            .map(lists::pointer_ext)
            .collect()
    }

    /// Scarica le liste annunciate dagli altri più nuove delle nostre (enti noti soltanto).
    pub(super) async fn fetch_lists(self: Arc<Self>, pointers: Vec<ListPointer>) {
        let trusted = self.trusted_keys();
        let mut best: BTreeMap<Bytes32, ListPointer> = BTreeMap::new();
        for p in pointers {
            if !trusted.contains(&p.issuer) {
                continue;
            }
            if best.get(&p.issuer).is_none_or(|b| p.seq > b.seq) {
                best.insert(p.issuer, p);
            }
        }
        for (issuer, p) in best {
            {
                let mut st = self.lists.lock().unwrap();
                if st.store.seq_of(&issuer).is_some_and(|s| s >= p.seq)
                    || !st.fetching.insert(issuer)
                {
                    continue;
                }
            }
            let r = self.fetch_list(&p).await;
            self.lists.lock().unwrap().fetching.remove(&issuer);
            if let Err(e) = r {
                println!(
                    "{}",
                    crate::tr!(
                        "cli.lists.fetch_failed",
                        lists::hex(&issuer[..4]),
                        format!("{e:#}")
                    )
                );
            }
        }
    }

    async fn fetch_list(self: &Arc<Self>, p: &ListPointer) -> Result<()> {
        let control = self.control.get().cloned().context("rete non pronta")?;
        let h = Hash::from_bytes(p.blob);
        let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
            max_sources: 1,
            max_rounds: 2,
            max_size: Some(lists::MAX_LIST_BYTES as u64),
            expected_size: Some(p.size),
            admit: None,
            wallet: None,
            min_relays_to_spend: usize::MAX,
            hide_sizes: false,
            ranges: None,
        };
        fetch(
            &control,
            &self.store,
            &self.relays,
            h,
            ContentKind::File,
            &opts,
            None,
        )
        .await?;
        let bytes = self.store.blobs().get_bytes(h).await?;
        let l = SignedList::decode_checked(&bytes)?;
        anyhow::ensure!(
            l.issuer == p.issuer && l.seq == p.seq,
            "lista diversa dall'annuncio"
        );
        self.add_list(l).await
    }

    /// Aggiunge una lista (dalla rete o importata a mano): se è nuova, la applica subito.
    pub async fn add_list(self: &Arc<Self>, l: SignedList) -> Result<()> {
        let trusted = self.trusted_keys();
        let changed = self
            .lists
            .lock()
            .unwrap()
            .store
            .offer(l.clone(), &trusted)?;
        if changed {
            println!(
                "{}",
                crate::tr!(
                    "cli.lists.updated",
                    self.issuer_name(&l.issuer),
                    l.seq,
                    l.entries.len()
                )
            );
            self.serve_list(&l).await?;
            self.apply_lists();
            let me = self.clone();
            tokio::spawn(async move {
                let _ = me.publish_own_head(true).await;
            });
        }
        Ok(())
    }

    /// Importa una lista da un file (impostazioni o riga di comando).
    pub async fn import_list(self: &Arc<Self>, bytes: &[u8]) -> Result<()> {
        let l = SignedList::decode_checked(bytes)?;
        self.add_list(l).await
    }

    pub fn issuer_name(&self, issuer: &Bytes32) -> String {
        let cfg = self.config.lock().unwrap();
        lists::trusted_issuers(&cfg)
            .into_iter()
            .find(|(k, _, _)| k == issuer)
            .map(|(_, n, _)| n)
            .unwrap_or_else(|| lists::hex(&issuer[..4]))
    }

    /// Riporta gli hash delle liste nel catalogo e smette di servire ciò che le liste attive
    /// vietano; la prossima scansione aggiorna anche il nostro registro.
    pub fn apply_lists(self: &Arc<Self>) {
        let trusted = self.trusted_keys();
        let dropped: Vec<Bytes32> = {
            let mut st = self.lists.lock().unwrap();
            st.store.lists.retain(|k, _| trusted.contains(k));
            let gone: Vec<Bytes32> = st
                .pointers
                .iter()
                .filter(|(k, _)| !trusted.contains(k))
                .map(|(_, p)| p.blob)
                .collect();
            st.pointers.retain(|k, _| trusted.contains(k));
            gone
        };
        for b in dropped {
            self.stop_providing(Hash::from_bytes(b));
        }
        // Copia fuori dal lucchetto delle liste: la ricerca tiene il catalogo e poi chiede
        // le liste, qui l'ordine contrario potrebbe bloccare entrambi.
        // Si riscrivono solo le liste cambiate dall'ultima volta.
        let (nums, changed): (Vec<u32>, Vec<(u32, u64, Vec<Bytes32>)>) = {
            let st = self.lists.lock().unwrap();
            let nums = st.store.lists.keys().map(lists::list_number).collect();
            let changed = st
                .store
                .lists
                .iter()
                .filter(|(k, l)| st.applied.get(&lists::list_number(k)) != Some(&l.seq))
                .map(|(k, l)| (lists::list_number(k), l.seq, l.entries.clone()))
                .collect();
            (nums, changed)
        };
        {
            let mut db = self.catalog_db.lock().unwrap();
            for (n, _, entries) in &changed {
                let _ = db.set_list(*n, entries);
            }
            let _ = db.retain_lists(&nums);
        }
        {
            let mut st = self.lists.lock().unwrap();
            st.applied.retain(|n, _| nums.contains(n));
            for (n, seq, _) in changed {
                st.applied.insert(n, seq);
            }
        }
        // Contenuti serviti ora vietati: fermati (e ricordati per riprenderli).
        let provided: Vec<(Hash, Option<ContentKind>, Option<(u64, String)>)> = self
            .provided
            .lock()
            .unwrap()
            .iter()
            .map(|(h, p)| (*h, p.announced.clone(), p.meta.clone()))
            .collect();
        for (h, kind, meta) in provided {
            if let Some(why) = self.blocked_reason(h.as_bytes()) {
                self.stop_providing(h);
                if let (Some(kind), Some((size, name))) = (kind, meta) {
                    self.lists
                        .lock()
                        .unwrap()
                        .blocked
                        .insert(h, (size, name, kind, true, why));
                }
            }
        }
        // Contenuti fermati prima e ora permessi (lista spenta o cambiata): ripresi.
        let blocked = std::mem::take(&mut self.lists.lock().unwrap().blocked);
        for (h, (size, name, kind, announce, _)) in blocked {
            // `provide` li rimette tra i fermati se sono ancora vietati.
            self.provide(h, size, name, kind, announce);
        }
        self.rescan_now();
    }

    /// Numeri delle liste attive (filtro acceso).
    fn enabled_list_numbers(&self) -> Vec<(u32, String)> {
        let cfg = self.config.lock().unwrap();
        let st = self.lists.lock().unwrap();
        lists::trusted_issuers(&cfg)
            .into_iter()
            .filter(|(k, _, _)| st.store.lists.contains_key(k) && lists::enabled(&cfg, k))
            .map(|(k, n, _)| (lists::list_number(&k), n))
            .collect()
    }

    /// Ricorda lo SHA-256 di un nostro file condiviso (per le liste che usano lo SHA-256).
    pub(super) fn note_sha(&self, hash: &str, sha: Option<&String>) {
        if let (Ok(h), Some(s)) = (
            hash.parse::<Hash>(),
            sha.and_then(|s| crate::catalog_db::parse_hash_query(s)),
        ) {
            self.lists
                .lock()
                .unwrap()
                .sha_index
                .insert(*h.as_bytes(), s);
        }
    }

    /// SHA-256 noto di un contenuto: dai nostri file condivisi o dal catalogo.
    fn known_sha(&self, hash: &Bytes32) -> Option<Bytes32> {
        let ours = self.lists.lock().unwrap().sha_index.get(hash).copied();
        ours.or_else(|| self.catalog_db.lock().unwrap().release_sha(hash))
    }

    /// Nome dell'ente la cui lista attiva vieta questo contenuto, se c'è.
    pub fn blocked_reason(&self, hash: &Bytes32) -> Option<String> {
        let enabled = self.enabled_list_numbers();
        if enabled.is_empty() {
            return None;
        }
        let mut hs = vec![*hash];
        hs.extend(self.known_sha(hash));
        let found = self.catalog_db.lock().unwrap().banned_for(&hs);
        enabled
            .into_iter()
            .find(|(n, _)| found.contains(n))
            .map(|(_, name)| name)
    }

    /// Motivo per cui un nostro contenuto non è servito (lista attiva), se c'è.
    pub fn own_blocked(&self, hash: &str) -> Option<String> {
        let h = hash.parse::<Hash>().ok()?;
        self.lists
            .lock()
            .unwrap()
            .blocked
            .get(&h)
            .map(|b| b.4.clone())
    }

    /// Bollini di un risultato e se va nascosto (un filtro attivo lo riguarda).
    pub fn marks_for(&self, hit: &Hit) -> (Vec<Mark>, bool) {
        let cfg = self.config.lock().unwrap().clone();
        let st = self.lists.lock().unwrap();
        let mut marks = Vec::new();
        for (k, name, _) in lists::trusted_issuers(&cfg) {
            if st.store.lists.contains_key(&k) && hit.lists.contains(&lists::list_number(&k)) {
                marks.push(Mark {
                    kind: "list",
                    label: name,
                    filtered: lists::enabled(&cfg, &k),
                });
            }
        }
        if hit.is_protected() {
            marks.push(Mark {
                kind: "protected",
                label: String::new(),
                filtered: cfg.filter_protected,
            });
        }
        let hidden = marks.iter().any(|m| m.filtered);
        (marks, hidden)
    }

    /// Il download di questo contenuto è vietato da un filtro attivo: il motivo.
    pub fn download_blocked(&self, hash: &Bytes32) -> Option<String> {
        if let Some(name) = self.blocked_reason(hash) {
            return Some(crate::tr!("cli.lists.download_blocked", name));
        }
        if self.config.lock().unwrap().filter_protected {
            let db = self.catalog_db.lock().unwrap();
            if let Ok(hits) = db.search_hash(hash, super::now_secs()) {
                if hits.iter().any(|h| h.hash == *hash && h.is_protected()) {
                    return Some(crate::tr!("cli.lists.download_protected"));
                }
            }
        }
        None
    }

    /// Enti noti e stato dei loro filtri, per le impostazioni.
    pub fn issuers_view(&self) -> Vec<lists::IssuerView> {
        let cfg = self.config.lock().unwrap();
        let st = self.lists.lock().unwrap();
        lists::trusted_issuers(&cfg)
            .into_iter()
            .map(|(k, name, builtin)| {
                let l = st.store.lists.get(&k);
                lists::IssuerView {
                    key: lists::hex(&k),
                    name,
                    builtin,
                    enabled: lists::enabled(&cfg, &k),
                    seq: l.map(|l| l.seq),
                    time: l.map(|l| l.time),
                    entries: l.map(|l| l.entries.len()),
                }
            })
            .collect()
    }
}
