//! Catalogo locale replicato (fase 10) dentro l'app: il nostro registro costruito dalle
//! condivisioni, la nostra testa con il segnale di vita, e la copia dei registri degli altri
//! nel database SQLite.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh_blobs::Hash;
use latens::{catalog::ContentKind, proto::Bytes32};
use serde::{Deserialize, Serialize};

use super::{now_secs, App};
use crate::catalog_db::Applied;
use crate::feed::{build_blocks, Block, Op, MAX_BLOCK_BYTES};
use crate::heads::{self, Head};
use crate::presence;
use crate::session::{fetch, FetchOptions};

/// File con lo stato del nostro registro.
pub(super) const FEED_FILE: &str = "registro.json";
/// Database del catalogo locale.
pub(super) const CATALOG_DB_FILE: &str = "catalogo.sqlite";
/// Ogni quanto si leggono le teste degli altri.
const SYNC_EVERY: Duration = Duration::from_secs(10 * 60);
/// Passo con cui si guarda l'orologio di sistema (che va avanti anche a computer sospeso).
const CLOCK_STEP: Duration = Duration::from_secs(30);
/// Quanto si aspetta per sapere se questo nodo fa da relay.
const RELAY_DECISION: Duration = Duration::from_secs(10 * 60);
/// Registri copiati in parallelo.
const FETCH_PARALLEL: usize = 4;
/// Byte di blocchi al massimo per un registro (tetto contro lo spam).
const MAX_FEED_BYTES: u64 = 32 * 1024 * 1024;
/// Blocchi dopo i quali il nostro registro si riscrive in una fotografia.
const SNAPSHOT_AFTER_BLOCKS: u64 = 100;

/// Stato del catalogo locale, per la scheda Stato.
#[derive(Debug, Default, Clone, Serialize)]
pub struct CatalogStatus {
    /// Sequenza del nostro registro.
    pub own_seq: u64,
    /// La prova di lavoro dello pseudonimo è in corso (solo al primo avvio).
    pub creating_identity: bool,
    /// La nostra testa non è ancora in rete: comparirà al più tardi a quest'ora (unix). Vedi
    /// [`crate::presence`].
    pub hidden_until: Option<u64>,
    /// Ultima pubblicazione della nostra testa riuscita (unix) e ultimo errore.
    pub head_published: Option<u64>,
    pub head_error: Option<String>,
    /// Ultimo giro di lettura delle teste: quando, teste viste, gruppi senza risposta,
    /// registri copiati, copie fallite.
    pub last_sync: Option<u64>,
    pub heads_seen: usize,
    pub groups_failed: usize,
    pub feeds_copied: usize,
    pub feeds_failed: usize,
    /// Registri copiati dall'avvio.
    pub feeds_copied_total: usize,
    /// Ultimo errore di copia di un registro (pseudonimo: motivo), nell'ultimo giro.
    pub copy_error: Option<String>,
    /// Versione più recente in uso nella rete, quanti nodi accesi la usano e su quanti.
    pub update: Option<(String, usize, usize)>,
    /// Versione di questa app.
    pub version: String,
    /// Teste di nodi con un formato che questa versione non sa leggere (ultimo giro).
    pub foreign_heads: usize,
    /// Meno di 1 GB libero sul disco del catalogo: copie ferme.
    pub low_disk: bool,
    /// Spazio occupato dal catalogo e suo tetto (25% dello spazio disponibile).
    pub catalog_bytes: u64,
    pub catalog_cap: u64,
    /// Release scaricabili adesso (almeno una fonte accesa), loro dimensione totale in byte,
    /// pubblicatori accesi.
    pub available_releases: u64,
    pub available_bytes: u64,
    pub live_publishers: u64,
    /// Contenuto del database: release, fonti, pubblicatori.
    pub releases: u64,
    pub sources: u64,
    pub publishers: u64,
}

/// Stato del nostro registro, salvato su disco.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LocalFeed {
    pub seq: u64,
    pub last_block: Option<Bytes32>,
    pub snapshot: Option<(u64, Bytes32)>,
    /// Voci attive: hash (esadecimale) → (tipo, dimensione, nome).
    pub entries: BTreeMap<String, (u8, u64, String)>,
    /// Hash dei blocchi da servire (dall'ultima fotografia in poi).
    pub blocks: Vec<Bytes32>,
    /// Voci tolte dall'ultima fotografia.
    pub removed_since_snapshot: u64,
    /// Casella della nostra testa nella directory.
    pub head_slot: Option<(u16, u16)>,
    /// Ora (inizio dello slot) e sequenza dell'ultima testa scritta.
    #[serde(default)]
    pub last_head: Option<(u64, u64)>,
    /// L'ultima testa scritta è quella di chiusura.
    #[serde(default)]
    pub closed: bool,
    /// SHA-256 annunciato per ciascuna voce (hash esadecimale → SHA-256 esadecimale).
    #[serde(default)]
    pub sha: BTreeMap<String, String>,
    /// Segni dichiarati per ciascuna voce (solo quelli diversi da zero).
    #[serde(default)]
    pub flags: BTreeMap<String, u32>,
    /// Formato dei blocchi con cui è scritto il registro (0 = prima della 0.2.0).
    #[serde(default)]
    pub format: u8,
}

impl LocalFeed {
    pub fn load(dir: &std::path::Path) -> Self {
        std::fs::read(dir.join(FEED_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, dir: &std::path::Path) {
        if let Ok(b) = serde_json::to_vec(self) {
            let _ = std::fs::write(dir.join(FEED_FILE), b);
        }
    }
}

/// Aspetta un'ora dell'orologio di sistema.
async fn sleep_until(t: u64) {
    loop {
        let left = t.saturating_sub(now_secs());
        if left == 0 {
            return;
        }
        tokio::time::sleep(CLOCK_STEP.min(Duration::from_secs(left))).await;
    }
}

fn kind_code(k: &ContentKind) -> u8 {
    match k {
        ContentKind::Folder => 1,
        _ => 0,
    }
}

impl App {
    /// Voci attive nel nostro registro (file e cartelle condivisi nel catalogo).
    pub fn feed_entries(&self) -> usize {
        self.feed.lock().unwrap().entries.len()
    }

    /// Aggiorna il nostro registro con ciò che serviamo e annunciamo adesso: aggiunge i
    /// contenuti nuovi, toglie quelli spariti, pubblica i blocchi e la testa.
    pub(super) async fn update_feed(self: &Arc<Self>) -> Result<()> {
        if !self.identity.is_proven() {
            return Ok(()); // riparte appena c'è la prova di lavoro (vedi `appear`)
        }
        let wanted: BTreeMap<String, (u8, u64, String)> = self
            .provided
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(h, p)| {
                let kind = p.announced.as_ref()?;
                let (size, name) = p.meta.clone()?;
                let hex = h.to_hex().to_string();
                let name = self.announced_name(&hex, &name);
                Some((hex, (kind_code(kind), size, name)))
            })
            .collect();
        // SHA-256 dei file condivisi, per hash.
        let shas: BTreeMap<String, String> = self
            .shares
            .lock()
            .unwrap()
            .values()
            .filter_map(|s| Some((s.hash.clone()?, s.sha256.clone()?)))
            .filter(|(h, _)| wanted.get(h).is_some_and(|(k, _, _)| *k == 0))
            .collect();
        // Segni dichiarati (vedi crate::feed::flags): file e cartelle con un formato cifrato.
        let mut flag_map: BTreeMap<String, u32> = BTreeMap::new();
        for s in self.shares.lock().unwrap().values() {
            if let (Some(h), Some(p)) = (&s.hash, &s.protected) {
                if !p.is_empty() {
                    flag_map.insert(h.clone(), crate::feed::flags::PROTECTED);
                }
            }
        }
        for f in self.folders.lock().unwrap().values() {
            if let (Some(h), Some(p)) = (&f.hash, &f.protected) {
                if !p.is_empty() {
                    flag_map.insert(h.clone(), crate::feed::flags::PROTECTED);
                }
            }
        }
        flag_map.retain(|h, _| wanted.contains_key(h));
        let flag_of = |h: &str| flag_map.get(h).copied().unwrap_or(0);
        let sha_bytes = |h: &str| {
            shas.get(h)
                .and_then(|s| crate::catalog_db::parse_hash_query(s))
        };
        let mut feed = self.feed.lock().unwrap().clone();
        let mut ops = Vec::new();
        for (h, (kind, size, name)) in &wanted {
            if feed.entries.get(h) != Some(&(*kind, *size, name.clone()))
                || feed.sha.get(h) != shas.get(h)
                || feed.flags.get(h).copied().unwrap_or(0) != flag_of(h)
            {
                if let Ok(hash) = h.parse::<Hash>() {
                    ops.push(Op::Add {
                        hash: *hash.as_bytes(),
                        kind: *kind,
                        size: *size,
                        name: name.clone(),
                        sha256: sha_bytes(h),
                        flags: flag_of(h),
                        ext: Vec::new(),
                    });
                }
            }
        }
        let mut removed = 0u64;
        for h in feed.entries.keys() {
            if !wanted.contains_key(h) {
                if let Ok(hash) = h.parse::<Hash>() {
                    ops.push(Op::Remove {
                        hash: *hash.as_bytes(),
                    });
                    removed += 1;
                }
            }
        }
        // Registro scritto da una versione con un altro formato dei blocchi (aggiornamento):
        // i blocchi vecchi gli altri non li sanno leggere, si riparte da una fotografia.
        let old_format = feed.seq > 0 && feed.format != crate::feed::FEED_VERSION;
        if ops.is_empty() && feed.seq > 0 && !old_format {
            return Ok(());
        }
        // Niente da pubblicare e nessun registro: non si crea un blocco vuoto che tutti
        // dovrebbero poi copiare (la testa resta senza ultimo blocco).
        if wanted.is_empty() && feed.seq == 0 {
            return Ok(());
        }
        // Troppe voci tolte o troppi blocchi: si riparte da una fotografia completa.
        let snapshot = feed.seq == 0
            || old_format
            || feed.removed_since_snapshot + removed > (wanted.len() as u64) / 2 + 100
            || feed.blocks.len() as u64 >= SNAPSHOT_AFTER_BLOCKS;
        let now = now_secs();
        let ops = if snapshot {
            wanted
                .iter()
                .filter_map(|(h, (kind, size, name))| {
                    Some(Op::Add {
                        hash: *h.parse::<Hash>().ok()?.as_bytes(),
                        kind: *kind,
                        size: *size,
                        name: name.clone(),
                        sha256: sha_bytes(h),
                        flags: flag_of(h),
                        ext: Vec::new(),
                    })
                })
                .collect()
        } else {
            ops
        };
        let prev = if snapshot { None } else { feed.last_block };
        let blocks = build_blocks(
            &self.identity,
            feed.seq + 1,
            prev,
            presence::slot_start(now),
            snapshot,
            ops,
        )?;
        if snapshot {
            // I blocchi vecchi non servono più a nessuno.
            for old in std::mem::take(&mut feed.blocks) {
                self.stop_providing(Hash::from_bytes(old));
            }
            feed.removed_since_snapshot = 0;
        } else {
            feed.removed_since_snapshot += removed;
        }
        for b in &blocks {
            let bytes = b.encode();
            let tag = self.store.add_bytes(bytes.clone()).await?;
            anyhow::ensure!(*tag.hash.as_bytes() == b.hash(), "hash del blocco diverso");
            // Blocco del proprio registro: pubblico, si serve dalla casella postale.
            self.provide_with(
                tag.hash,
                bytes.len() as u64,
                String::new(),
                ContentKind::File,
                false,
                false,
                true,
            );
            feed.blocks.push(b.hash());
            if b.snapshot {
                feed.snapshot = Some((b.seq, b.hash()));
            }
            feed.seq = b.seq;
            feed.last_block = Some(b.hash());
            // Anche noi cerchiamo nel nostro catalogo.
            let db = self.catalog_db.lock().unwrap();
            let _ = db.heartbeat(&b.publisher, now, true);
            drop(db);
            let _ = self.catalog_db.lock().unwrap().apply_block(b, now);
        }
        feed.entries = wanted;
        feed.format = crate::feed::FEED_VERSION;
        feed.sha = shas;
        feed.flags = flag_map;
        feed.save(&self.data_dir);
        *self.feed.lock().unwrap() = feed;
        self.publish_own_head().await
    }

    /// Scrive la nostra testa (segnale di vita incluso). Finché il nodo non può ancora
    /// mostrarsi non fa nulla: la testa parte quando compare.
    pub(super) async fn publish_own_head(&self) -> Result<()> {
        let Some(control) = self.control.get().cloned() else {
            return Ok(());
        };
        if !*self.visible.borrow() {
            return Ok(());
        }
        self.write_head(&control, true).await
    }

    /// Alla chiusura: segna spento il nodo, se gli altri lo vedono acceso.
    pub(super) async fn publish_closing(&self, control: &crate::control::Control) -> Result<()> {
        // Da qui in poi nessun altro compito riscrive la testa.
        self.visible.send_replace(false);
        let seen = self.head_alive(now_secs()) && !self.feed.lock().unwrap().closed;
        if !seen {
            return Ok(());
        }
        self.write_head(control, false).await
    }

    async fn write_head(&self, control: &crate::control::Control, online: bool) -> Result<()> {
        let _one = self.head_lock.lock().await;
        // Un'altra scrittura era in corso mentre il programma si chiudeva: vale la chiusura.
        if online && !*self.visible.borrow() {
            return Ok(());
        }
        let feed = self.feed.lock().unwrap().clone();
        let now = now_secs();
        let head = Head::with_ext(
            &self.identity,
            feed.seq,
            feed.last_block,
            feed.snapshot,
            presence::head_time(now, feed.last_head.map(|h| h.0)),
            online,
            {
                let mut ext = self.list_pointers_ext();
                ext.push((heads::HEAD_EXT_INBOX, self.inbox.public().to_vec()));
                ext
            },
        );
        let res = heads::publish_head(control, &head, feed.head_slot, now).await;
        {
            let mut st = self.catalog_status.lock().unwrap();
            st.own_seq = feed.seq;
            match &res {
                Ok(_) => {
                    st.head_published = Some(now);
                    st.head_error = None;
                }
                Err(e) => st.head_error = Some(format!("{e:#}")),
            }
        }
        let slot = res?;
        let mut f = self.feed.lock().unwrap();
        let written = Some((head.time, head.seq));
        if f.head_slot != Some(slot) || f.last_head != written || f.closed == online {
            f.head_slot = Some(slot);
            f.last_head = written;
            f.closed = !online;
            f.save(&self.data_dir);
        }
        Ok(())
    }

    /// Segnale di vita periodico e lettura periodica delle teste degli altri.
    /// Numeri del catalogo locale per la scheda Stato (subito all'avvio, poi a ogni giro).
    fn refresh_catalog_counts(&self) {
        let db = self.catalog_db.lock().unwrap();
        let (releases, sources, publishers) = db.counts().unwrap_or_default();
        let (avail_releases, avail_bytes, live_publishers) =
            db.available(now_secs()).unwrap_or_default();
        drop(db);
        let mut st = self.catalog_status.lock().unwrap();
        st.releases = releases;
        st.sources = sources;
        st.publishers = publishers;
        st.available_releases = avail_releases;
        st.available_bytes = avail_bytes;
        st.live_publishers = live_publishers;
        st.version = env!("CARGO_PKG_VERSION").to_string();
    }

    /// Decide quando il nodo può mostrarsi nel catalogo (testa e casella postale). Cercare e
    /// scaricare funzionano da subito. Vedi [`crate::presence`]. Non termina.
    pub(super) async fn appear(self: Arc<Self>) {
        // Lo pseudonimo vale solo con la sua prova di lavoro: qualche minuto, una volta sola.
        if !self.identity.is_proven() {
            self.catalog_status.lock().unwrap().creating_identity = true;
            let id = self.identity.clone();
            crate::relays::long_work(move || {
                id.pow();
            })
            .await;
            self.catalog_status.lock().unwrap().creating_identity = false;
            self.rescan_now();
        }
        while self.control.get().is_none() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        loop {
            if crate::control::diag_env("LATENS_APPEAR_NOW").is_ok_and(|v| v == "1") {
                // Banco di prova: subito.
            } else {
                self.wait_to_appear().await;
            }
            // Dopo un riavvio breve la testa scritta prima vale ancora, e si riscrive con calma
            // nello slot: le condivisioni sono già nel catalogo, e la scheda Stato deve dirlo.
            let kept = {
                let f = self.feed.lock().unwrap();
                f.last_head.map(|h| h.0).filter(|_| !f.closed)
            };
            {
                let mut st = self.catalog_status.lock().unwrap();
                st.hidden_until = None;
                if st.head_published.is_none() {
                    st.head_published = kept.filter(|t| *t >= presence::alive_since(now_secs()));
                }
            }
            self.visible.send_replace(true);
            // Un computer sospeso per ore si riaccende con il relay: è come un avvio.
            loop {
                let before = now_secs();
                tokio::time::sleep(CLOCK_STEP).await;
                let now = now_secs();
                if now.saturating_sub(before) > 10 * CLOCK_STEP.as_secs() && !self.head_alive(now) {
                    break;
                }
            }
            self.visible.send_replace(false);
        }
    }

    /// La nostra ultima testa è ancora valida per gli altri.
    fn head_alive(&self, now: u64) -> bool {
        let last = self.feed.lock().unwrap().last_head;
        last.is_some_and(|(t, _)| t >= presence::alive_since(now))
    }

    async fn wait_to_appear(&self) {
        let hide = |until: u64| {
            self.catalog_status.lock().unwrap().hidden_until = Some(until);
        };
        // Solo chi fa da relay mostra il proprio IP; nel dubbio si aspetta.
        let mut relay = self.relay_public.subscribe();
        let known = tokio::time::timeout(RELAY_DECISION, relay.wait_for(|r| r.is_some())).await;
        if matches!(known.map(|r| r.map(|v| *v)), Ok(Ok(Some(false)))) {
            return;
        }
        let now = now_secs();
        if self.head_alive(now) {
            // Riavvio breve (aggiornamento, computer riacceso subito): basta un ritardo casuale.
            hide(now + presence::RESTART_SPREAD.as_secs());
            sleep_until(now + presence::random_up_to(presence::RESTART_SPREAD).as_secs()).await;
            return;
        }
        let nodes = || -> std::collections::HashSet<Bytes32> {
            self.relays.announces().iter().map(|a| a.node).collect()
        };
        let before = nodes();
        let mut slot = presence::slot_start(now) + presence::SLOT_SECS;
        for last_try in [false, true] {
            let spread = presence::APPEAR_SPREAD;
            hide(slot + spread.as_secs());
            sleep_until(slot + presence::random_up_to(spread).as_secs()).await;
            let live = nodes();
            let fresh = live.difference(&before).count();
            if last_try || presence::enough_company(fresh, live.len()) {
                return;
            }
            slot += presence::SLOT_SECS;
        }
    }

    pub(super) async fn feed_loop(self: Arc<Self>) {
        self.refresh_catalog_counts();
        // Serve di nuovo i blocchi conservati (nostri e altrui).
        let own = self.feed.lock().unwrap().blocks.clone();
        let kept = self
            .catalog_db
            .lock()
            .unwrap()
            .kept_blocks()
            .unwrap_or_default();
        // I blocchi si servono solo dalla casella postale: chi copia un registro li chiede lì
        // (vedi `get_block`), e osservare una tabella per blocco costerebbe traffico per nulla.
        let own_set: std::collections::HashSet<_> = own.iter().copied().collect();
        for h in own.into_iter().chain(kept.into_iter().filter(|h| !own_set.contains(h))) {
            let hash = Hash::from_bytes(h);
            if let Ok(bytes) = self.store.blobs().get_bytes(hash).await {
                self.provide_with(
                    hash,
                    bytes.len() as u64,
                    String::new(),
                    ContentKind::File,
                    false,
                    false,
                    true,
                );
            }
        }
        // Appena la rete è pronta: la testa subito, non dopo il primo giro.
        while self.control.get().is_none() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let key = super::random_key();
        let mut visible = self.visible.subscribe();
        loop {
            if self.control.get().is_some() {
                // Una testa per slot, in un momento casuale; subito se la nostra è scaduta, se è
                // quella di chiusura o se
                // il registro è cambiato mentre il nodo non era ancora visibile.
                let now = now_secs();
                let slot = presence::slot_start(now);
                let (last, seq, closed) = {
                    let f = self.feed.lock().unwrap();
                    (f.last_head, f.seq, f.closed)
                };
                let due = match last {
                    Some((t, s)) => {
                        closed
                            || s != seq
                            || t < presence::alive_since(now)
                            || (t < slot && now >= presence::write_at(&key, slot))
                    }
                    None => true,
                };
                if due {
                    let _ = self.publish_own_head().await;
                }
                // La nostra testa non c'è più, o è una superata (casella sovrascritta da qualcun
                // altro, anche apposta): si riscrive subito invece di aspettare il segnale di vita.
                if self.sync_catalog().await {
                    let wrote = self.catalog_status.lock().unwrap().head_published;
                    if wrote.is_none_or(|t| now_secs().saturating_sub(t) > 120) {
                        let _ = self.publish_own_head().await;
                    }
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(SYNC_EVERY) => {}
                _ = visible.changed() => {}
            }
        }
    }

    /// Legge le teste di tutti e copia i registri che hanno blocchi nuovi. Restituisce `true`
    /// se la directory è stata letta tutta e la nostra testa aggiornata non c'era.
    pub(super) async fn sync_catalog(self: &Arc<Self>) -> bool {
        let Some(control) = self.control.get().cloned() else {
            return false;
        };
        let now = now_secs();
        let own_head = self.feed.lock().unwrap().last_head;
        let (all, failed, foreign) = heads::read_all(&control, now, 8).await;
        let seen = all.len();
        let me = self.identity.public();
        // La nostra testa manca, o al suo posto ce n'è una nostra superata (per esempio quella di
        // una chiusura, rimessa lì da qualcuno): in entrambi i casi va riscritta.
        let own_missing = failed == 0
            && !all
                .iter()
                .any(|h| h.publisher == me && own_head.is_none_or(|w| (h.time, h.seq) >= w));
        // Le teste superate degli altri si ignorano: vale l'ultima già vista.
        let (all, stale): (Vec<Head>, Vec<Head>) = {
            let db = self.catalog_db.lock().unwrap();
            all.into_iter().partition(|h| {
                h.publisher == me
                    || db.is_blocked(&h.publisher).unwrap_or(true)
                    || db.heartbeat(&h.publisher, h.time, h.online).unwrap_or(true)
            })
        };
        let still_online: Vec<Bytes32> = {
            let db = self.catalog_db.lock().unwrap();
            stale
                .iter()
                .map(|h| h.publisher)
                .filter(|p| db.is_online(p, now))
                .collect()
        };
        // Liste firmate annunciate nelle teste: si scaricano quelle più nuove delle nostre.
        let pointers: Vec<crate::lists::ListPointer> = all
            .iter()
            .flat_map(|h| crate::lists::pointers_in(&h.ext))
            .collect();
        {
            let me = self.clone();
            tokio::spawn(async move { me.fetch_lists(pointers).await });
        }
        *self.online_publishers.lock().unwrap() =
            all.iter()
                .filter(|h| h.online)
                .map(|h| h.publisher)
                .chain(still_online)
                .collect();
        {
            let mut boxes = self.inboxes.lock().unwrap();
            for h in &all {
                match heads::inbox_in(&h.ext) {
                    Some(k) => {
                        boxes.insert(h.publisher, k);
                    }
                    None => {
                        boxes.remove(&h.publisher);
                    }
                }
            }
        }
        // Avviso di versione nuova: almeno metà dei nodi accesi (e almeno 2) ne ha una più
        // recente della nostra.
        let mine = heads::app_version();
        // Contano solo i pubblicatori che conosciamo da almeno un giorno: pseudonimi appena
        // creati non bastano a far comparire un avviso falso.
        let established = {
            let db = self.catalog_db.lock().unwrap();
            let known: std::collections::HashSet<Bytes32> = all
                .iter()
                .filter(|h| {
                    db.known_since(&h.publisher).is_some_and(|t| {
                        now.saturating_sub(t) >= crate::catalog_db::NEW_PUBLISHER_SECS
                    })
                })
                .map(|h| h.publisher)
                .collect();
            known
        };
        let online: Vec<_> = all
            .iter()
            .filter(|h| h.online && h.publisher != me && established.contains(&h.publisher))
            .collect();
        let newest = online.iter().map(|h| h.app_version).max();
        let newer = newest.filter(|v| *v > mine).map(|v| {
            let n = online.iter().filter(|h| h.app_version > mine).count();
            (v, n)
        });
        let update = newer
            .filter(|(_, n)| *n >= 2 && n * 2 >= online.len())
            .map(|((a, b, c), n)| (format!("{a}.{b}.{c}"), n, online.len()));
        // Spazio: sotto il minimo libero niente copie; vicino al tetto del catalogo niente
        // registri nuovi né quelli lasciati andare per spazio.
        let free = crate::config::free_space(&self.data_dir).unwrap_or(u64::MAX);
        let used = self.catalog_db.lock().unwrap().used_bytes();
        let cap = ((free.saturating_add(used)) as f64 * crate::config::CATALOG_SHARE) as u64;
        let low_disk = free < crate::config::MIN_FREE_BYTES;
        let near_cap = used as f64 >= cap as f64 * 0.9;
        let mut todo = Vec::new();
        {
            let db = self.catalog_db.lock().unwrap();
            for h in all {
                if h.publisher == me || db.is_blocked(&h.publisher).unwrap_or(true) {
                    continue;
                }
                let local = db
                    .head(&h.publisher)
                    .ok()
                    .flatten()
                    .map(|(s, _)| s)
                    .unwrap_or(0);
                let room = !low_disk && (!near_cap || (local > 0 && !db.is_evicted(&h.publisher)));
                if h.seq > local && room && backoff_ready(&h.publisher, now_secs()) {
                    todo.push((local > 0, h));
                }
            }
        }
        // Prima i registri che abbiamo già copiato in passato, poi gli altri in ordine casuale:
        // pseudonimi nuovi che puntano a blocchi inesistenti non tengono fermi gli altri.
        shuffle(&mut todo);
        todo.sort_by_key(|(known, _)| !*known);
        let todo: Vec<Head> = todo.into_iter().map(|(_, h)| h).collect();
        let limit = Arc::new(tokio::sync::Semaphore::new(FETCH_PARALLEL));
        let mut jobs = tokio::task::JoinSet::new();
        for h in todo {
            let (me, limit) = (self.clone(), limit.clone());
            jobs.spawn(async move {
                let _p = limit.acquire().await;
                // Un registro che non arriva non tiene occupato un posto per tutto il giro: allo
                // scadere conta come fallito e va in attesa come gli altri.
                let r = match tokio::time::timeout(FEED_COPY_TIMEOUT, me.copy_feed(&h)).await {
                    Ok(r) => r,
                    Err(_) => Err(anyhow::anyhow!("timeout")),
                };
                backoff_note(&h.publisher, r.is_ok(), now_secs());
                match r {
                    Ok(_) => Ok(()),
                    Err(e) => Err(format!("{}: {e:#}", crate::session::hex(&h.publisher[..6]))),
                }
            });
        }
        let (mut copied, mut bad, mut last_err) = (0, 0, None);
        // Tempo massimo per un giro: quello che resta si riprende al giro dopo.
        let deadline = tokio::time::Instant::now() + SYNC_BUDGET;
        loop {
            let r = match tokio::time::timeout_at(deadline, jobs.join_next()).await {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => {
                    jobs.abort_all();
                    break;
                }
            };
            match r {
                Ok(Ok(())) => copied += 1,
                Ok(Err(e)) => {
                    println!("{}", crate::tr!("cli.app.feed_copy_failed", &e));
                    last_err = Some(e);
                    bad += 1;
                }
                Err(_) => bad += 1,
            }
        }
        let db = self.catalog_db.lock().unwrap();
        // Pubblicatori non visti da 30 giorni, poi il tetto di spazio.
        let mut gone = db
            .expire_publishers(now_secs(), PUBLISHER_EXPIRY_SECS)
            .unwrap_or_default();
        let _ = db.cleanup();
        gone.extend(db.evict_to(cap, now_secs()).unwrap_or_default());
        let (releases, sources, publishers) = db.counts().unwrap_or_default();
        let (avail_releases, avail_bytes, live_publishers) =
            db.available(now_secs()).unwrap_or_default();
        let used_now = db.used_bytes();
        drop(db);
        for h in gone {
            self.stop_providing(Hash::from_bytes(h));
        }
        let mut st = self.catalog_status.lock().unwrap();
        st.last_sync = Some(now_secs());
        st.available_releases = avail_releases;
        st.available_bytes = avail_bytes;
        st.live_publishers = live_publishers;
        st.heads_seen = seen;
        st.groups_failed = failed;
        st.foreign_heads = foreign;
        st.feeds_copied = copied;
        st.feeds_copied_total += copied;
        st.feeds_failed = bad;
        st.copy_error = last_err;
        st.update = update;
        st.releases = releases;
        st.sources = sources;
        st.publishers = publishers;
        st.low_disk = low_disk;
        st.catalog_bytes = used_now;
        st.catalog_cap = cap;
        own_missing
    }

    /// Scarica (via relay, come una release) un blocco e lo controlla.
    async fn get_block(&self, hash: Bytes32, direct: Vec<Vec<u8>>) -> Result<Block> {
        let h = Hash::from_bytes(hash);
        if let Ok(bytes) = self.store.blobs().get_bytes(h).await {
            if let Ok(b) = Block::decode_checked(&bytes) {
                return Ok(b);
            }
        }
        let control = self.control.get().cloned().context("rete non pronta")?;
        let opts = FetchOptions {
            direct,
            // I blocchi non passano dalle tabelle delle richieste: quasi nessuno le
            // osserverebbe, e ogni tentativo costa scritture e letture in rete.
            direct_only: true,
            max_sources: 1,
            max_rounds: 1,
            max_size: Some(MAX_BLOCK_BYTES as u64),
            expected_size: None,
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
        anyhow::ensure!(bytes.len() <= MAX_BLOCK_BYTES, "blocco troppo grande");
        let b = Block::decode_checked(&bytes)?;
        anyhow::ensure!(b.hash() == hash, "blocco diverso da quello chiesto");
        Ok(b)
    }

    /// Copia il registro di un pubblicatore fino alla sua testa: risale la catena dall'ultimo
    /// blocco fino a quello che abbiamo già (o fino a una fotografia), poi applica in ordine.
    async fn copy_feed(self: &Arc<Self>, head: &Head) -> Result<()> {
        let local = self
            .catalog_db
            .lock()
            .unwrap()
            .head(&head.publisher)?
            .map(|(s, _)| s)
            .unwrap_or(0);
        // I blocchi li ha di sicuro l'autore: si chiedono prima alla sua casella postale. Solo se
        // è spento o non risponde si cercano le caselle di altri nodi che forse li hanno copiati:
        // chiederli a tutti ogni volta costava una lettura in rete per casella e, quasi sempre,
        // un rifiuto.
        let control = self.control.get().cloned().context("rete non pronta")?;
        let author: Vec<Vec<u8>> = match heads::inbox_in(&head.ext).filter(|_| head.online) {
            Some(b) => self.inbox_routes_of(&control, vec![b]).await,
            None => Vec::new(),
        };
        crate::control::count("direct_feed_routes", author.len());
        let source = Arc::new(BlockSources {
            author,
            author_failed: std::sync::atomic::AtomicBool::new(false),
            others: tokio::sync::OnceCell::new(),
        });
        let publisher = head.publisher;
        let me = self.clone();
        let chain = collect_chain(head, local, move |h| {
            let (me, source, control) = (me.clone(), source.clone(), control.clone());
            async move {
                use std::sync::atomic::Ordering::Relaxed;
                if !source.author.is_empty() && !source.author_failed.load(Relaxed) {
                    match me.get_block(h, source.author.clone()).await {
                        Ok(b) => return Ok(b),
                        Err(_) => source.author_failed.store(true, Relaxed),
                    }
                }
                let others = source
                    .others
                    .get_or_init(|| async {
                        crate::control::count("feed_copiers_asked", 0);
                        let boxes = me.feed_copier_boxes(&publisher);
                        me.inbox_routes_of(&control, boxes).await
                    })
                    .await
                    .clone();
                me.get_block(h, others).await
            }
        })
        .await?;
        let now = now_secs();
        for b in chain {
            let applied = self.catalog_db.lock().unwrap().apply_block(&b, now)?;
            if applied == Applied::Old {
                continue;
            }
            let dropped = self.catalog_db.lock().unwrap().keep_block(&b, now)?;
            for old in dropped {
                self.stop_providing(Hash::from_bytes(old));
            }
            // Chi ha copiato un blocco lo serve: il registro resta copiabile anche quando il
            // suo autore è spento.
            // Lo si serve solo a chi lo chiede alla nostra casella postale: osservare la
            // tabella in rete per ogni blocco copiato costerebbe a ogni nodo ogni richiesta.
            self.provide_with(
                Hash::from_bytes(b.hash()),
                b.encode().len() as u64,
                String::new(),
                ContentKind::File,
                false,
                false,
                true,
            );
        }
        Ok(())
    }
}

/// A chi chiedere i blocchi di un registro durante una copia.
struct BlockSources {
    author: Vec<Vec<u8>>,
    author_failed: std::sync::atomic::AtomicBool,
    /// Percorsi di altri nodi, cercati solo se l'autore non basta.
    others: tokio::sync::OnceCell<Vec<Vec<u8>>>,
}

/// Risale il registro dall'ultimo blocco della testa fino al primo che ci manca (quello dopo
/// `local`) o fino a una fotografia, e restituisce i blocchi in ordine di applicazione.
pub(crate) async fn collect_chain<F, Fut>(head: &Head, local: u64, get: F) -> Result<Vec<Block>>
where
    F: Fn(Bytes32) -> Fut,
    Fut: std::future::Future<Output = Result<Block>>,
{
    let Some(mut next) = head.last_block else {
        return Ok(Vec::new());
    };
    let mut chain: Vec<Block> = Vec::new();
    let mut bytes = 0u64;
    loop {
        let b = get(next).await?;
        anyhow::ensure!(
            b.publisher == head.publisher,
            "blocco di un altro pubblicatore"
        );
        anyhow::ensure!(b.hash() == next, "blocco diverso da quello chiesto");
        if let Some(last) = chain.last() {
            anyhow::ensure!(b.seq.checked_add(1) == Some(last.seq), "catena con buchi");
        }
        bytes += b.encode().len() as u64;
        anyhow::ensure!(bytes <= MAX_FEED_BYTES, "registro oltre il tetto");
        let (seq, prev, snap) = (b.seq, b.prev, b.snapshot);
        chain.push(b);
        if snap || seq <= local.saturating_add(1) {
            break;
        }
        match prev {
            Some(p) => next = p,
            None => break,
        }
    }
    chain.reverse();
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::catalog_db::CatalogDb;
    use std::collections::HashMap;

    fn ident() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path()).unwrap()
    }

    fn add(n: u32) -> Op {
        Op::Add {
            hash: *blake3::hash(&n.to_le_bytes()).as_bytes(),
            kind: 0,
            size: 1,
            name: format!("file {n}.bin"),
            sha256: None,
            flags: 0,
            ext: Vec::new(),
        }
    }

    /// Un pubblicatore che scrive blocchi: tiene tutti i blocchi in una mappa (la "rete").
    struct Writer {
        id: Identity,
        seq: u64,
        last: Option<Bytes32>,
        snapshot: Option<(u64, Bytes32)>,
        net: HashMap<Bytes32, Block>,
    }

    impl Writer {
        fn write(&mut self, snapshot: bool, ops: Vec<Op>) {
            let prev = if snapshot { None } else { self.last };
            for b in build_blocks(&self.id, self.seq + 1, prev, 1, snapshot, ops).unwrap() {
                if b.snapshot {
                    self.snapshot = Some((b.seq, b.hash()));
                }
                self.seq = b.seq;
                self.last = Some(b.hash());
                self.net.insert(b.hash(), b);
            }
        }
        fn head(&self) -> Head {
            Head::new(&self.id, self.seq, self.last, self.snapshot, 1, true)
        }
    }

    async fn sync(db: &mut CatalogDb, w: &Writer) -> usize {
        let local = db
            .head(&w.id.public())
            .unwrap()
            .map(|(s, _)| s)
            .unwrap_or(0);
        let net = w.net.clone();
        let chain = collect_chain(&w.head(), local, |h| {
            let b = net.get(&h).cloned();
            async move { b.ok_or_else(|| anyhow::anyhow!("manca")) }
        })
        .await
        .unwrap();
        let n = chain.len();
        for b in chain {
            db.apply_block(&b, 1).unwrap();
        }
        n
    }

    #[tokio::test]
    async fn copia_incrementale_e_da_fotografia() {
        let mut w = Writer {
            id: ident(),
            seq: 0,
            last: None,
            snapshot: None,
            net: HashMap::new(),
        };
        // Fotografia di 2500 voci (4 blocchi), poi due blocchi di modifiche.
        w.write(true, (0..2500).map(add).collect());
        w.write(false, vec![add(9000)]);
        w.write(
            false,
            vec![Op::Remove {
                hash: *blake3::hash(&0u32.to_le_bytes()).as_bytes(),
            }],
        );
        let mut db = CatalogDb::open_in_memory().unwrap();
        db.heartbeat(&w.id.public(), 1, true).unwrap();
        // Nodo nuovo: risale fino alla fotografia, 6 blocchi. Tetto per pubblicatore nuovo:
        // nel test il pubblicatore risulta vecchio (prima vista all'ora 1, applicato all'ora 1)...
        assert_eq!(sync(&mut db, &w).await, 6);
        // ...quindi controlliamo solo la testa copiata.
        assert_eq!(db.head(&w.id.public()).unwrap().unwrap().0, w.seq);
        // Un blocco in più: si scarica solo quello.
        w.write(false, vec![add(9001)]);
        assert_eq!(sync(&mut db, &w).await, 1);
        // Nuova fotografia: chi era rimasto indietro parte da quella, senza i blocchi vecchi.
        w.write(false, vec![add(9002)]);
        w.write(true, vec![add(1), add(2)]);
        w.write(false, vec![add(3)]);
        assert_eq!(sync(&mut db, &w).await, 2);
        assert_eq!(db.head(&w.id.public()).unwrap().unwrap().0, w.seq);
    }

    #[tokio::test]
    async fn blocco_mancante_o_estraneo() {
        let mut w = Writer {
            id: ident(),
            seq: 0,
            last: None,
            snapshot: None,
            net: HashMap::new(),
        };
        w.write(true, vec![add(1)]);
        w.write(false, vec![add(2)]);
        // Un blocco della catena non si trova: la copia fallisce, si riprova al giro dopo.
        let first = w.net.values().find(|b| b.seq == 1).unwrap().hash();
        let mut net = w.net.clone();
        net.remove(&first);
        let r = collect_chain(&w.head(), 0, |h| {
            let b = net.get(&h).cloned();
            async move { b.ok_or_else(|| anyhow::anyhow!("manca")) }
        })
        .await;
        assert!(r.is_err());
        // Una testa che indica il blocco di un altro pubblicatore: rifiutata.
        let other = Writer {
            id: ident(),
            seq: 0,
            last: None,
            snapshot: None,
            net: HashMap::new(),
        };
        let mut fake = w.head();
        fake.publisher = other.id.public();
        let net = w.net.clone();
        let r = collect_chain(&fake, 0, |h| {
            let b = net.get(&h).cloned();
            async move { b.ok_or_else(|| anyhow::anyhow!("manca")) }
        })
        .await;
        assert!(r.is_err());
    }
}

/// Dopo quanto un pubblicatore mai più visto esce dal catalogo.
const PUBLISHER_EXPIRY_SECS: u64 = 30 * 24 * 3600;

/// Tempo massimo di un giro di copia dei registri.
const SYNC_BUDGET: Duration = Duration::from_secs(8 * 60);

/// Tempo massimo per copiare un registro in un giro (un blocco costa al più due giri di
/// richiesta da 30 s più il trasferimento).
const FEED_COPY_TIMEOUT: Duration = Duration::from_secs(150);

/// Registri che non si riescono a copiare: si riprova dopo 10 minuti, poi 20, 40... fino a
/// un giorno. Un pseudonimo che punta a blocchi inesistenti costa un tentativo ogni tanto,
/// non uno a ogni giro.
static BACKOFF: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<Bytes32, (u32, u64)>>,
> = std::sync::LazyLock::new(Default::default);

fn backoff_ready(publisher: &Bytes32, now: u64) -> bool {
    BACKOFF
        .lock()
        .unwrap()
        .get(publisher)
        .is_none_or(|(_, next)| now >= *next)
}

fn backoff_note(publisher: &Bytes32, ok: bool, now: u64) {
    let mut m = BACKOFF.lock().unwrap();
    if ok {
        m.remove(publisher);
        return;
    }
    if m.len() > 16384 {
        m.retain(|_, (_, next)| *next > now);
    }
    let e = m.entry(*publisher).or_insert((0, 0));
    e.0 = (e.0 + 1).min(8);
    e.1 = now + (600u64 << (e.0 - 1)).min(24 * 3600);
}

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        v.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
    }
}
