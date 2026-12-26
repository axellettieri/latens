//! L'applicazione: un nodo sempre acceso che condivide le cartelle scelte, scarica in coda,
//! fa da relay se può, e si comanda dall'interfaccia web su localhost.

pub mod feed_sync;
pub mod lists_sync;
pub mod review;
pub mod sampling;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use iroh_blobs::{
    api::{
        blobs::{AddPathOptions, ImportMode},
        Store,
    },
    store::fs::FsStore,
    BlobFormat, Hash,
};
use latens::{catalog::ContentKind, private::ShareCode, proto::Bytes32};

use serde::{Deserialize, Serialize};
use tokio::{sync::OnceCell, task::AbortHandle};

use crate::{
    catalog::{self, Identity},
    config::Config,
    content::{self, PrivateShare},
    control::{Control, VeilidControl, VeilidSettings},
    credits::{Issuer, UploadSlots, Wallet},
    data,
    relays::{self, PowIdentity, RelayBook},
    reputation::{Reputation, Verdict},
    session::{fetch, hex, is_error, FetchOptions, NoProvider, Progress, Provider},
    upnp::{self, Reachability},
};

/// Ogni quanto si riscandiscono le cartelle condivise.
const RESCAN_EVERY: Duration = Duration::from_secs(10 * 60);
/// Risultati di ricerca al massimo.
const SEARCH_LIMIT: usize = 200;

/// File con gli hash già calcolati dei file condivisi: al riavvio si ricalcola solo ciò che è
/// cambiato (dimensione o data di modifica diverse).
const HASH_CACHE_FILE: &str = "hash-condivisi.json";

/// Una riga della cache degli hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedHash {
    path: PathBuf,
    size: u64,
    modified: u64,
    hash: String,
    #[serde(default)]
    sha256: Option<String>,
    /// None = controllo dei file cifrati da fare (cache di prima della 0.2.0); Some("") = in chiaro.
    #[serde(default)]
    protected: Option<String>,
}

/// SHA-256 di un file, in esadecimale (lettura a blocchi, senza caricarlo in memoria).
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// SHA-256 e controllo dei formati cifrati di un file, in una sola passata fuori dal runtime.
async fn analyze_file(path: &Path, want_sha: bool) -> (Option<String>, String) {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sha = if want_sha { sha256_file(&p).ok() } else { None };
        let prot = match crate::protect::check_file(&p) {
            crate::protect::Verdict::Protected(f) => f.to_string(),
            _ => String::new(),
        };
        (sha, prot)
    })
    .await
    .unwrap_or((None, String::new()))
}

/// Primo formato cifrato trovato tra i file di una cartella pubblicata ("" se nessuno).
async fn analyze_folder(files: Vec<PathBuf>) -> String {
    tokio::task::spawn_blocking(move || {
        files
            .iter()
            .find_map(|p| match crate::protect::check_file(p) {
                crate::protect::Verdict::Protected(f) => Some(f.to_string()),
                _ => None,
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

/// Cartelle pubblicate già preparate: impronta del contenuto e hash, per non ricalcolarle al
/// riavvio se nulla è cambiato.
const FOLDER_CACHE_FILE: &str = "hash-cartelle.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedFolder {
    path: PathBuf,
    fingerprint: String,
    hash: String,
    files: usize,
    size: u64,
    #[serde(default)]
    protected: Option<String>,
}

/// File con le voci che abbiamo annunciato: servono a ritirarle anche dopo un riavvio.
const ANNOUNCED_FILE: &str = "annunci.json";
/// Tempo massimo per ritirare le voci alla chiusura.
const SHUTDOWN_WITHDRAW: Duration = Duration::from_secs(20);
/// Ogni quanto si ricontrollano router, indirizzo pubblico e relay (il lease UPnP dura 2 ore).
const REACH_EVERY: Duration = Duration::from_secs(5 * 60);
/// Ogni quanto si rilegge la directory dei relay.
const DIRECTORY_REFRESH_EVERY: Duration = Duration::from_secs(5 * 60);
/// Una verifica di raggiungibilità riuscita vale per questo tempo (o finché l'URL non cambia).
const PROBE_VALID_FOR: Duration = Duration::from_secs(30 * 60);

pub fn now_secs() -> u64 {
    now()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub hash: Option<String>,
    /// SHA-256 del file (esadecimale), per la ricerca con l'hash dei siti ufficiali.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Formato cifrato riconosciuto (vedi [`crate::protect`]): la voce esce "protetta".
    #[serde(default)]
    pub protected: Option<String>,
    pub state: String,
    #[serde(skip)]
    pub modified: u64,
    /// Nome nel catalogo, quando è diverso (tagliato o corretto a mano).
    #[serde(skip_deserializing)]
    pub catalog_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DlState {
    Attesa,
    Cerca,
    Scarica,
    Completato,
    Errore,
    /// Nessuna fonte (o nessun relay) per ora: nuovo tentativo programmato.
    Fonti,
}

/// Attesa prima del prossimo tentativo: 10, 20, 40 minuti, poi una volta all'ora.
pub fn retry_delay(waits: u32) -> Duration {
    Duration::from_secs((10u64 << waits.min(3)).min(60) * 60)
}

/// Cosa si sta scaricando.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DlKind {
    #[default]
    File,
    Folder,
    /// File privato: la chiave (esadecimale) per decifrarlo.
    Private(String),
}

impl DlKind {
    fn content(&self) -> ContentKind {
        match self {
            DlKind::Folder => ContentKind::Folder,
            _ => ContentKind::File,
        }
    }
    fn label(&self) -> &'static str {
        match self {
            DlKind::File => "file",
            DlKind::Folder => "cartella",
            DlKind::Private(_) => "privato",
        }
    }
}

pub struct Download {
    /// SHA-256 cercato dall'utente: se il file ne ha un altro si scarta.
    wanted_sha: Option<Bytes32>,
    pub hash: Hash,
    pub kind: DlKind,
    pub name: String,
    pub state: DlState,
    pub progress: Arc<Progress>,
    pub error: Option<String>,
    pub path: Option<PathBuf>,
    pub added: u64,
    /// Tentativi andati a vuoto di fila, e quando parte il prossimo (secondi Unix).
    waits: u32,
    retry_at: Option<u64>,
    task: Option<AbortHandle>,
}

/// Fonti del catalogo a cui mandare direttamente la richiesta di un download.
/// Per quanto si riusa una route letta da una casella postale.
const INBOX_ROUTE_CACHE_SECS: u64 = 10 * 60;
/// Altri nodi a cui chiedere i blocchi di un registro, oltre all'autore.
const FEED_COPIERS: usize = 3;
const DIRECT_SOURCES: usize = 5;

/// Il file passa dallo store (cartella dati) e poi va copiato nella cartella dei download: su
/// entrambi i dischi deve restare almeno il minimo libero.
fn enough_space(places: &[PathBuf], need: u64) -> Result<()> {
    for place in places {
        if let Some(free) = crate::config::free_space(place) {
            anyhow::ensure!(
                free >= need.saturating_add(crate::config::MIN_FREE_BYTES),
                "{}",
                crate::tr!("cli.app.not_enough_space", place.display())
            );
        }
    }
    Ok(())
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    getrandom::fill(&mut k).expect("generatore casuale del sistema");
    k
}

#[derive(Serialize)]
pub struct DownloadView {
    pub hash: String,
    pub kind: &'static str,
    pub name: String,
    pub state: DlState,
    pub pieces_done: usize,
    pub pieces_total: usize,
    /// Byte già scaricati (anche nelle sessioni precedenti) e in tutto.
    pub bytes: u64,
    pub bytes_total: u64,
    /// Solo quelli di questa sessione: per la velocità.
    #[serde(skip)]
    session_bytes: u64,
    pub sources: usize,
    pub error: Option<String>,
    pub path: Option<String>,
    pub reported: bool,
    /// Secondi al prossimo tentativo (stato "fonti").
    pub retry_in: Option<u64>,
    /// Nomi usati dalle fonti nel catalogo locale, con quante fonti usano ciascuno.
    pub names: Vec<(String, u64)>,
    /// Velocità attuale (byte al secondo, media mobile) e tempo stimato alla fine.
    pub rate_bps: u64,
    pub eta_secs: Option<u64>,
}

/// Download da riprendere al prossimo avvio.
#[derive(Serialize, Deserialize)]
struct SavedDownload {
    hash: String,
    name: String,
    done: bool,
    #[serde(default)]
    kind: DlKind,
    #[serde(default)]
    path: Option<PathBuf>,
    /// Pseudonimi che avevano annunciato il contenuto (per la reputazione locale).
    #[serde(default)]
    publishers: Vec<String>,
    #[serde(default)]
    wanted_sha: Option<String>,
}

/// Un contenuto servito: il compito principale (annunci) e quello che risponde alle richieste.
pub(crate) struct Provided {
    main: AbortHandle,
    serve: Arc<Mutex<Option<AbortHandle>>>,
    /// Annunciato nel catalogo (file delle cartelle condivise o cartella pubblicata).
    announced: Option<ContentKind>,
    /// Dimensione e nome con cui è annunciato (per il registro del catalogo locale).
    meta: Option<(u64, String)>,
}

/// Una voce che abbiamo annunciato nel catalogo: basta a ritirarla.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announced {
    pub hash: String,
    pub name: String,
    /// Caselle del catalogo in cui sta la voce, per ripubblicarla senza rileggere tutto.
    #[serde(default)]
    pub hints: catalog::SlotHints,
    /// Ultimo annuncio riuscito (unix). Una voce scaduta da sola non va ritirata dalla rete.
    #[serde(default)]
    pub last_ok: u64,
}

/// Una cartella dei cui file si condivide ciascuno come voce a sé.
#[derive(Debug, Clone, Serialize)]
pub struct SharedFolderView {
    pub path: String,
    pub files: usize,
    pub size: u64,
    pub exists: bool,
}

/// Una cartella pubblicata come collezione.
#[derive(Debug, Clone, Serialize)]
pub struct FolderInfo {
    pub path: String,
    pub name: String,
    pub files: usize,
    pub size: u64,
    pub hash: Option<String>,
    /// Formato cifrato trovato in almeno un file: la cartella esce "protetta".
    pub protected: Option<String>,
    pub state: String,
    /// Impronta di elenco, dimensioni e date dei file: se cambia, nuova versione.
    #[serde(skip)]
    fingerprint: [u8; 32],
    #[serde(skip)]
    _tag: Option<Arc<iroh_blobs::api::TempTag>>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RelayState {
    pub running: bool,
    pub url: Option<String>,
    pub note: String,
}

pub struct App {
    /// "Chiudi Latens" dall'interfaccia: chi tiene acceso il processo lo ascolta.
    pub quit: tokio::sync::Notify,
    pub data_dir: PathBuf,
    pub config: Mutex<Config>,
    pub store: Store,
    _fs: FsStore,
    pub control: OnceCell<Control>,
    pub net_status: Mutex<String>,
    identity: Arc<Identity>,
    /// Casella postale: chi scarica dal catalogo ci manda le richieste direttamente.
    inbox: Arc<crate::inbox::Inbox>,
    /// Pubblicatore -> chiave della sua casella postale (dalle teste lette).
    inboxes: Mutex<HashMap<Bytes32, Bytes32>>,
    /// Route lette dalle caselle postali, con l'ora della lettura (si rileggono dopo poco).
    inbox_routes: Mutex<HashMap<Bytes32, (Vec<u8>, u64)>>,
    /// Caselle che non hanno risposto da poco, con l'ora: si provano per ultime.
    silent_boxes: Mutex<HashMap<Bytes32, u64>>,
    /// Una scrittura della nostra testa alla volta.
    head_lock: tokio::sync::Mutex<()>,
    /// Il nodo può mostrarsi nel catalogo (vedi [`crate::presence`]).
    visible: tokio::sync::watch::Sender<bool>,
    /// Il nostro relay è annunciato in rete; `None` finché non si sa.
    relay_public: tokio::sync::watch::Sender<Option<bool>>,
    /// Pubblicatori accesi all'ultima lettura delle teste.
    online_publishers: Mutex<Vec<Bytes32>>,
    pub shares: Mutex<BTreeMap<PathBuf, ShareInfo>>,
    pub folders: Mutex<BTreeMap<PathBuf, FolderInfo>>,
    pub private: Mutex<Vec<PrivateShare>>,
    /// Contenuti che stiamo servendo: i compiti da fermare se smettiamo.
    provided: Mutex<HashMap<Hash, Provided>>,
    pub downloads: Mutex<Vec<Download>>,
    pub reach: Mutex<Option<Reachability>>,
    pub relay: Mutex<RelayState>,
    relay_server: Mutex<Option<(data::RelayHandle, String, u16)>>,
    /// Sveglia il giro di raggiungibilità: sono cambiate le impostazioni del relay.
    relay_wake: tokio::sync::Notify,
    /// Alla chiusura il programma riparte (vedi [`App::apply_config`]).
    restart: std::sync::atomic::AtomicBool,
    /// Pagine servite dal relay integrato: annuncio firmato ed elenco dei pari.
    relay_pages: Arc<data::RelayPages>,
    /// Identità del relay integrato (esadecimale), quando è stata caricata.
    pub relay_id: OnceCell<String>,
    /// Rubrica dei relay: configurazione più quelli verificati, con memoria su disco.
    pub relays: Arc<RelayBook>,
    /// Gettoni di contributo ricevuti dalle verifiche.
    pub wallet: Arc<Wallet>,
    /// Chiavi con cui il nostro relay firma i gettoni per gli altri.
    issuer: Arc<Issuer>,
    /// Posti in upload condivisi da tutto ciò che serviamo.
    pub slots: Arc<UploadSlots>,
    /// Reputazione locale degli pseudonimi.
    pub reputation: Reputation,
    /// Pseudonimi visti per contenuto nelle ricerche (e nei download in corso).
    publishers: Mutex<HashMap<Hash, Vec<Bytes32>>>,
    /// Per la velocità dei download: ultima lettura (istante, byte) e media mobile.
    dl_rates: Mutex<HashMap<String, (std::time::Instant, u64, f64)>>,
    /// Voci del vecchio catalogo sulla DHT ancora da ritirare o da lasciar scadere (salvate
    /// su disco): dalla fase 10 non se ne aggiungono più.
    announced: Mutex<Vec<Announced>>,
    /// L'elenco delle voci annunciate è cambiato e va salvato (lo si salva a ogni scansione e
    /// alla chiusura, non a ogni file: con migliaia di file sarebbero troppe scritture).
    announced_dirty: std::sync::atomic::AtomicBool,
    /// Avvio dell'app (per non allarmare nei primi minuti, quando i relay arrivano ancora).
    pub started_at: std::time::Instant,
    /// Una scansione delle condivisioni alla volta.
    scan_lock: tokio::sync::Mutex<()>,
    /// Catalogo locale replicato (fase 10).
    pub catalog_db: Mutex<crate::catalog_db::CatalogDb>,
    /// Per fermare una ricerca in corso (pulsante Interrompi) senza aspettare il database.
    pub catalog_interrupt: rusqlite::InterruptHandle,
    /// Il nostro registro nel catalogo locale.
    feed: Mutex<feed_sync::LocalFeed>,
    /// Nomi scelti a mano e proposte ignorate (riquadro "Release da rivedere").
    review: Mutex<review::ReviewState>,
    /// Stato del catalogo locale per la scheda Stato.
    pub catalog_status: Mutex<feed_sync::CatalogStatus>,
    /// Liste firmate degli enti e loro annunci.
    pub lists: Mutex<lists_sync::ListsState>,
}

/// Relay di avvio da usare con questa configurazione.
pub fn config_seeds(c: &Config) -> Vec<crate::relay_book::Seed> {
    let key = crate::control::effective_network_key(c.network_key.as_deref());
    let mut lines = crate::servers::effective(key.as_deref(), c.servers.as_deref()).relay_seeds;
    lines.extend(c.relay_seeds.iter().cloned());
    crate::relay_book::effective_seeds(false, &lines)
}

impl App {
    /// Righe da dare agli altri se questo nodo fa da server di ingresso: il suo relay, se è
    /// raggiungibile, e il suo record di bootstrap, se lo è.
    pub fn own_server_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        let (key, bootstrap) = {
            let c = self.config.lock().unwrap();
            let key = crate::control::effective_network_key(c.network_key.as_deref());
            (key, c.bootstrap_server)
        };
        if bootstrap {
            let dir = crate::control::veilid_dir(&self.data_dir, key.as_deref());
            if let Ok(r) = std::fs::read_to_string(dir.join("record-bootstrap.txt")) {
                out.push(r.trim().to_string());
            }
        }
        let relay = self.relay.lock().unwrap().clone();
        if let (true, Some(url), Some(id)) = (relay.running, relay.url, self.relay_id.get()) {
            out.push(format!("{id}@{url}"));
        }
        out
    }

    pub async fn start(data_dir: PathBuf) -> Result<Arc<App>> {
        if let Some(bits) = crate::control::diag_env("LATENS_POW_BITS")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            latens::pow::set_work_bits_for_testbed(bits);
        }
        crate::config::ensure_data_dir(&data_dir)?;
        let config = Config::load_or_default(&data_dir)?;
        crate::i18n::set_language(config.language.as_deref());
        config.save(&data_dir)?;
        let fs = FsStore::load(data_dir.join("blobs")).await?;
        let data_dir2 = data_dir.clone();
        let identity =
            Arc::new(tokio::task::spawn_blocking(move || Identity::load_key(&data_dir2)).await??);
        let inbox = Arc::new(crate::inbox::Inbox::load_or_create(&data_dir)?);
        let relays = RelayBook::open(config.relays.clone(), config_seeds(&config), &data_dir);
        let data_dir_for_private = data_dir.clone();
        let wallet = Wallet::load(&data_dir);
        let issuer = Issuer::new(&data_dir);
        let slots = UploadSlots::new(config.max_uploads);
        crate::data::apply_transfer_limits(config.upload_limit_mbit, config.download_limit_mbit);
        let catalog_db = crate::catalog_db::CatalogDb::open(
            &data_dir_for_private.join(feed_sync::CATALOG_DB_FILE),
        )?;
        let catalog_interrupt = catalog_db.interrupt_handle();
        let app = Arc::new(App {
            data_dir,
            config: Mutex::new(config),
            store: (*fs).clone(),
            _fs: fs,
            control: OnceCell::new(),
            net_status: Mutex::new(crate::tr!("cli.app.connecting")),
            identity,
            inbox,
            inboxes: Mutex::new(HashMap::new()),
            inbox_routes: Mutex::new(HashMap::new()),
            silent_boxes: Mutex::new(HashMap::new()),
            head_lock: Default::default(),
            visible: tokio::sync::watch::Sender::new(false),
            relay_public: tokio::sync::watch::Sender::new(None),
            online_publishers: Mutex::new(Vec::new()),
            shares: Mutex::new(BTreeMap::new()),
            folders: Mutex::new(BTreeMap::new()),
            private: Mutex::new(content::load_private(&data_dir_for_private)),
            provided: Mutex::new(HashMap::new()),
            downloads: Mutex::new(Vec::new()),
            reach: Mutex::new(None),
            relay: Mutex::new(RelayState {
                note: crate::tr!("cli.app.checking_reach"),
                ..Default::default()
            }),
            relay_server: Mutex::new(None),
            relay_wake: tokio::sync::Notify::new(),
            restart: Default::default(),
            relay_pages: Arc::default(),
            relay_id: OnceCell::new(),
            relays,
            wallet,
            issuer,
            slots,
            reputation: Reputation::load(&data_dir_for_private),
            publishers: Mutex::new(HashMap::new()),
            dl_rates: Mutex::new(HashMap::new()),
            announced: Mutex::new(load_announced(&data_dir_for_private)),
            announced_dirty: Default::default(),
            started_at: std::time::Instant::now(),
            quit: tokio::sync::Notify::new(),
            catalog_db: Mutex::new(catalog_db),
            catalog_interrupt,
            feed: Mutex::new(feed_sync::LocalFeed::load(&data_dir_for_private)),
            review: Mutex::new(review::ReviewState::load(&data_dir_for_private)),
            catalog_status: Mutex::new(Default::default()),
            lists: Mutex::new(Default::default()),
            scan_lock: tokio::sync::Mutex::new(()),
        });

        app.init_lists().await;
        for p in app.private.lock().unwrap().clone() {
            if let Some(code) = p.share_code() {
                app.provide(
                    Hash::from_bytes(code.hash),
                    p.size,
                    p.name.clone(),
                    ContentKind::File,
                    false,
                );
            }
        }
        // I download in sospeso ripartono da soli appena la rete dei messaggi è pronta.
        app.resume_downloads();
        tokio::spawn(app.clone().connect());
        tokio::spawn(app.clone().share_loop());
        tokio::spawn(app.clone().feed_loop());
        tokio::spawn(app.clone().appear());
        tokio::spawn(app.clone().reachability_loop());
        tokio::spawn(app.clone().sampling_loop());
        Ok(app)
    }

    pub fn pseudonym(&self) -> String {
        hex(&self.identity.public()[..6])
    }

    async fn connect(self: Arc<Self>) {
        let (network_key, bootstrap, records, bootstrap_server, public_host) = {
            let c = self.config.lock().unwrap();
            let key = crate::control::effective_network_key(c.network_key.as_deref());
            let mut records =
                crate::servers::effective(key.as_deref(), c.servers.as_deref()).bootstrap_records;
            crate::relays::shuffle(&mut records);
            records.truncate(crate::servers::BOOTSTRAP_PER_START);
            for r in &c.bootstrap_records {
                if !records.contains(r) {
                    records.push(r.clone());
                }
            }
            // L'IP pubblico per il record di bootstrap viene dall'URL pubblico del relay.
            let host = c
                .relay_public_url
                .as_deref()
                .and_then(|u| crate::relays::public_socket(u).ok())
                .map(|a| a.ip().to_string());
            (key, c.bootstrap.clone(), records, c.bootstrap_server, host)
        };
        let public = network_key.is_none();
        let port = self.config.lock().unwrap().veilid_port;
        let dir = crate::control::veilid_dir(&self.data_dir, network_key.as_deref());
        let settings = |listen_port| VeilidSettings {
            network_key: network_key.clone(),
            bootstrap: bootstrap.clone(),
            listen_port,
            listen_ip: None,
            bootstrap_records: records.clone(),
            public_host: public_host.clone(),
            bootstrap_server: bootstrap_server && !public && listen_port.is_some(),
            bootstrap_only: false,
        };
        let started = match VeilidControl::start(&dir, settings((port != 0).then_some(port))).await
        {
            // Porta occupata (un'altra istanza?): meglio un nodo con porta casuale che nessun nodo.
            Err(e) if port != 0 && !is_error::<crate::control::NotReady>(&e) => {
                println!(
                    "{}",
                    crate::tr!(
                        "cli.app.porta_veilid_non_utilizzabile_riprovo",
                        port,
                        format!("{e:#}")
                    )
                );
                VeilidControl::start(&dir, settings(None)).await
            }
            r => r,
        };
        match started {
            Ok(c) => {
                let control = Control::Veilid(c);
                self.relays
                    .spawn_refresh(control.clone(), DIRECTORY_REFRESH_EVERY);
                tokio::spawn(
                    self.inbox
                        .clone()
                        .run(control.clone(), self.visible.subscribe()),
                );
                let _ = self.control.set(control);
                // Appena connessi: ritira le voci rimaste da un avvio precedente che non
                // corrispondono più a file condivisi (attende la prima scansione).
                self.rescan_now();
                *self.net_status.lock().unwrap() = if public {
                    crate::tr!("cli.app.ready_public")
                } else {
                    crate::tr!("cli.app.ready_private")
                };
            }
            Err(e) => {
                *self.net_status.lock().unwrap() = crate::tr!("cli.app.errore", format!("{e:#}"))
            }
        }
    }

    // -----------------------------------------------------------------------
    // Raggiungibilità e relay integrato
    // -----------------------------------------------------------------------

    /// Ogni 5 minuti: porta sul router, indirizzo pubblico attuale, relay integrato.
    /// Se l'indirizzo cambia (IP dinamico) il relay riparte con il nuovo URL, viene
    /// riverificato da altri relay della rete e riannunciato nella directory.
    async fn reachability_loop(self: Arc<Self>) {
        let dir = self.data_dir.clone();
        let relay_id =
            match tokio::task::spawn_blocking(move || PowIdentity::load_key(&dir, "relay")).await {
                Ok(Ok(id)) => Arc::new(id),
                Ok(Err(e)) => {
                    self.relay_public.send_replace(Some(false));
                    return self.set_relay(
                        false,
                        None,
                        crate::tr!(
                            "cli.app.identita_del_relay_non_disponibile",
                            format!("{e:#}")
                        ),
                    );
                }
                Err(e) => {
                    self.relay_public.send_replace(Some(false));
                    return self.set_relay(
                        false,
                        None,
                        crate::tr!("cli.app.identita_del_relay_non_disponibile", e),
                    );
                }
            };
        // Serve per fissare questo relay come relay di avvio (`relay_seeds`) su altri nodi.
        let id_hex = hex(&relay_id.public());
        println!("{}", crate::tr!("cli.app.relay_identity", id_hex));
        let _ = self.relay_id.set(id_hex);
        // Senza prova di lavoro gli altri nodi non accettano l'annuncio.
        if !relay_id.is_proven() {
            self.set_relay(false, None, crate::tr!("cli.app.creating_identity"));
            let id = relay_id.clone();
            relays::long_work(move || {
                id.pow();
            })
            .await;
        }
        let publisher = relays::RelayPublisher::new(relay_id.clone(), self.relay_pages.clone());
        let mut probes: Option<relays::ProbeService> = None;
        let mut verified: Option<(String, std::time::Instant)> = None;
        loop {
            let (port, limit, total, manual_url) = {
                let c = self.config.lock().unwrap();
                (
                    c.relay_port,
                    c.relay_limit_mbit,
                    c.relay_total_mbit,
                    c.relay_public_url.clone(),
                )
            };
            let r = upnp::check_and_map(port).await;
            let candidate = manual_url
                .clone()
                .map(|u| latens::directory::canonical(&u))
                .or_else(|| r.external_ipv4.map(|ip| format!("http://{ip}:{port}")))
                // Un indirizzo privato o CGNAT non è raggiungibile da fuori: inutile provarci.
                .filter(|u| relays::public_socket(u).is_ok());
            let mapped = r.upnp_mapped || r.direct_ipv4;
            *self.reach.lock().unwrap() = Some(r);

            let Some(url) = candidate else {
                self.stop_relay().await;
                self.relay_public.send_replace(Some(false));
                self.set_relay(false, None, crate::tr!("cli.app.no_public_address").into());
                self.relay_pause(REACH_EVERY).await;
                continue;
            };

            // Relay integrato in ascolto con l'URL attuale (riparte se l'IP è cambiato).
            let signer = data::RelaySigner::new(relay_id.clone());
            if let Err(e) = self.ensure_relay(port, limit, total, &url, signer).await {
                self.relay_public.send_replace(Some(false));
                self.set_relay(
                    false,
                    None,
                    crate::tr!("cli.app.relay_non_avviato", format!("{e:#}")),
                );
                self.relay_pause(REACH_EVERY).await;
                continue;
            }

            let Some(control) = self.control.get().cloned() else {
                self.set_relay(true, Some(url), crate::tr!("cli.app.relay_waiting_network"));
                self.relay_pause(Duration::from_secs(10)).await;
                continue;
            };

            // Servizio di verifica per gli altri relay: si ricrea se la sua route è morta.
            if probes.as_ref().is_none_or(|p| !p.alive()) {
                probes =
                    relays::serve_probes(&control, self.issuer.clone(), Some(self.relays.clone()))
                        .await
                        .ok();
            }
            // L'annuncio firmato è pronto (e servito dal relay stesso) già prima della
            // verifica: chi ci verifica lo legge lì e ci presenta agli altri relay.
            let keys = self.issuer.public_keys().await.unwrap_or_default();
            let route = probes.as_ref().map(|p| p.route.clone()).unwrap_or_default();
            let own = publisher.prepare(std::slice::from_ref(&url), limit, &route, &keys);
            self.relays.note_own(&own);

            // Raggiungibile dall'esterno? Lo dicono altri relay, provando a collegarsi.
            let still_valid = verified
                .as_ref()
                .is_some_and(|(u, t)| *u == url && t.elapsed() < PROBE_VALID_FOR);
            let reachable = if still_valid {
                true
            } else {
                // Servono altri relay a cui chiederlo: la rubrica deve aver fatto un giro.
                if self.relays.last_refresh().is_none() {
                    self.set_relay(true, Some(url), crate::tr!("cli.app.relay_waiting_network"));
                    self.relay_pause(Duration::from_secs(10)).await;
                    continue;
                }
                let dir = self.relays.announces();
                let before = self.relay_connections();
                let res = relays::probe_from_network(
                    &control,
                    &url,
                    &dir,
                    &relay_id.public(),
                    Some((&self.wallet, &relay_id)),
                )
                .await;
                // La prova è riuscita ma al nostro relay non è arrivata nessuna connessione:
                // ha risposto un altro nodo dietro lo stesso indirizzo (stesso router, la porta
                // inoltrata a lui). Non è il nostro relay: niente annuncio.
                if res == Some(true) && self.relay_connections() == before {
                    verified = None;
                    self.relay_public.send_replace(Some(false));
                    let port = self.config.lock().unwrap().relay_port;
                    self.set_relay(
                        true,
                        Some(url),
                        crate::tr!("cli.app.relay_port_taken", port),
                    );
                    self.relay_pause(REACH_EVERY).await;
                    continue;
                }
                match res {
                    Some(ok) => ok,
                    // Nessun altro relay può verificare (rete appena nata): ci fidiamo della
                    // porta aperta a mano o dal router.
                    None => manual_url.is_some() || mapped,
                }
            };

            self.relay_public.send_replace(Some(reachable));
            if reachable {
                verified = Some((url.clone(), std::time::Instant::now()));
                if let Err(e) = publisher.publish(&control, &self.relays).await {
                    println!(
                        "{}",
                        crate::tr!("cli.app.annuncio_del_relay_fallito", format!("{e:#}"))
                    );
                }
                publisher.update_peers(&self.relays);
                let note = if !publisher.announced() {
                    crate::tr!("cli.app.relay_reachable_not_announced")
                } else if limit == 0 {
                    crate::tr!("cli.app.relay_announced_unlimited")
                } else {
                    crate::tr!("cli.app.relay_raggiungibile_e_annunciato_nella", limit)
                };
                self.set_relay(true, Some(url), note);
            } else {
                verified = None;
                self.set_relay(true, Some(url), crate::tr!("cli.app.relay_not_reachable"));
            }
            self.relay_pause(if reachable {
                REACH_EVERY
            } else {
                Duration::from_secs(60)
            })
            .await;
        }
    }

    /// Aspetta il prossimo giro, o che cambino le impostazioni del relay.
    async fn relay_pause(&self, d: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(d) => {}
            _ = self.relay_wake.notified() => {}
        }
    }

    fn set_relay(&self, running: bool, url: Option<String>, note: String) {
        *self.relay.lock().unwrap() = RelayState { running, url, note };
    }

    /// Connessioni accettate dal relay integrato (0 se non è avviato).
    fn relay_connections(&self) -> u64 {
        self.relay_server
            .lock()
            .unwrap()
            .as_ref()
            .map(|(h, ..)| h.http_connections())
            .unwrap_or(0)
    }

    /// Mette in vigore una configurazione appena salvata, senza aspettare il prossimo avvio.
    /// Restituisce `true` se per farlo il programma deve ripartire: la rete dei messaggi non
    /// cambia porta o chiave mentre è in funzione.
    pub fn apply_config(&self, old: &Config, new: &Config) -> bool {
        self.relays.set_configured(&new.relays);
        self.relays.set_seeds(config_seeds(new));
        data::apply_transfer_limits(new.upload_limit_mbit, new.download_limit_mbit);
        self.slots.set_total(new.max_uploads);
        crate::i18n::set_language(new.language.as_deref());
        // I tetti subito; porta e indirizzo con il giro di raggiungibilità, che riparte ora.
        let (per_client, total) = relay_caps(new.relay_limit_mbit, new.relay_total_mbit);
        if let Some((server, ..)) = self.relay_server.lock().unwrap().as_ref() {
            server.set_limits(per_client, total);
        }
        let relay = |c: &Config| {
            (
                c.relay_port,
                c.relay_limit_mbit,
                c.relay_total_mbit,
                c.relay_public_url.clone(),
            )
        };
        if relay(old) != relay(new) {
            self.relay_wake.notify_one();
        }
        needs_restart(old, new, self.control.get().is_some())
    }

    /// Chiude il programma in ordine e lo fa ripartire.
    pub fn request_restart(&self) {
        self.restart.store(true, Ordering::SeqCst);
        self.quit.notify_one();
    }

    pub fn restart_requested(&self) -> bool {
        self.restart.load(Ordering::SeqCst)
    }

    async fn stop_relay(&self) {
        let old = self.relay_server.lock().unwrap().take();
        if let Some((server, ..)) = old {
            server.shutdown().await;
        }
    }

    /// Avvia il relay integrato, o lo riavvia se il suo URL pubblico è cambiato.
    async fn ensure_relay(
        &self,
        port: u16,
        limit_mbit: u32,
        total_mbit: Option<u32>,
        url: &str,
        signer: data::RelaySigner,
    ) -> Result<()> {
        let (per_client, total) = relay_caps(limit_mbit, total_mbit);
        if let Some((server, u, p)) = self.relay_server.lock().unwrap().as_ref() {
            if u == url && *p == port {
                server.set_limits(per_client, total);
                return Ok(());
            }
        }
        self.stop_relay().await;
        let limits = data::RelayLimits {
            per_client,
            total,
            load: None,
            signer: Some(signer),
            pages: Some(self.relay_pages.clone()),
        };
        let (server, _) =
            data::spawn_relay(([0, 0, 0, 0], port).into(), vec![url.to_string()], limits).await?;
        *self.relay_server.lock().unwrap() = Some((server, url.to_string(), port));
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Condivisione
    // -----------------------------------------------------------------------

    async fn share_loop(self: Arc<Self>) {
        loop {
            self.scan_all().await;
            tokio::time::sleep(RESCAN_EVERY).await;
        }
    }

    /// Avvia una riscansione subito (dall'interfaccia).
    pub fn rescan_now(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move { me.scan_all().await });
    }

    /// Scandisce cartelle condivise e pubblicate, smette di servire ciò che non c'è più e
    /// ritira dal catalogo le voci che non serviamo (anche quelle rimaste da un avvio
    /// precedente).
    async fn scan_all(self: &Arc<Self>) {
        let _one = self.scan_lock.lock().await;
        self.scan_shares().await;
        self.scan_folders().await;
        self.withdraw_stale().await;
        self.save_announced_if_dirty();
        if let Err(e) = self.update_feed().await {
            eprintln!("registro: {e:#}");
        }
    }

    /// Ritira le voci annunciate che non corrispondono più a un contenuto servito.
    async fn withdraw_stale(&self) {
        let Some(control) = self.control.get().cloned() else {
            return; // rete non pronta: alla prossima scansione
        };
        let wanted: std::collections::HashSet<String> = self
            .provided
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, p)| p.announced.is_some())
            .map(|(h, _)| h.to_hex().to_string())
            .collect();
        let stale: Vec<Announced> = self
            .announced
            .lock()
            .unwrap()
            .iter()
            .filter(|a| !wanted.contains(&a.hash))
            .cloned()
            .collect();
        for a in stale {
            // Scaduta da sola nel catalogo: basta dimenticarla, senza traffico.
            if now().saturating_sub(a.last_ok) > latens::catalog::ENTRY_MAX_AGE_SECS {
                self.forget_announced(&a.hash);
                continue;
            }
            if self.withdraw_one(&control, &a).await {
                self.forget_announced(&a.hash);
            }
        }
    }

    async fn withdraw_one(&self, control: &Control, a: &Announced) -> bool {
        let Some(hash) = unhex32(&a.hash) else {
            return true;
        };
        catalog::withdraw_hinted(control, &self.identity, hash, &a.name, &[], &a.hints)
            .await
            .is_ok()
    }

    fn mark_announced_dirty(&self) {
        self.announced_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn save_announced_if_dirty(&self) {
        if self
            .announced_dirty
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            save_announced(&self.data_dir, &self.announced.lock().unwrap());
        }
    }

    fn forget_announced(&self, hash: &str) {
        self.announced.lock().unwrap().retain(|a| a.hash != hash);
        self.mark_announced_dirty();
    }

    /// Chiusura ordinata: ritira dal catalogo tutte le nostre voci, perché da spenti non
    /// possiamo servirle. Alla prossima accensione vengono annunciate di nuovo.
    pub async fn shutdown(self: &Arc<Self>) {
        let Some(control) = self.control.get().cloned() else {
            return;
        };
        // Segnale "spento": le nostre release risultano subito non scaricabili.
        let _ = tokio::time::timeout(Duration::from_secs(10), self.publish_closing(&control)).await;
        let all: Vec<Announced> = self
            .announced
            .lock()
            .unwrap()
            .iter()
            .filter(|a| now().saturating_sub(a.last_ok) <= latens::catalog::ENTRY_MAX_AGE_SECS)
            .cloned()
            .collect();
        // In parallelo: con molti file il tempo a disposizione è poco.
        let mut jobs = tokio::task::JoinSet::new();
        // Molte voci in parallelo, ma non migliaia insieme.
        let limit = Arc::new(tokio::sync::Semaphore::new(16));
        for a in all {
            let (me, control, limit) = (self.clone(), control.clone(), limit.clone());
            jobs.spawn(async move {
                let _permit = limit.acquire().await;
                if me.withdraw_one(&control, &a).await {
                    me.forget_announced(&a.hash);
                }
            });
        }
        let _ = tokio::time::timeout(SHUTDOWN_WITHDRAW, async {
            while jobs.join_next().await.is_some() {}
        })
        .await;
        self.save_announced_if_dirty();
    }

    /// Cartelle condivise file per file, con quanti file contengono.
    pub fn shared_folders(&self) -> Vec<SharedFolderView> {
        let folders = self.config.lock().unwrap().shared_folders.clone();
        let shares = self.shares.lock().unwrap();
        folders
            .into_iter()
            .map(|f| {
                let inside: Vec<&ShareInfo> = shares
                    .iter()
                    .filter(|(p, _)| p.starts_with(&f))
                    .map(|(_, s)| s)
                    .collect();
                SharedFolderView {
                    path: f.display().to_string(),
                    files: inside.len(),
                    size: inside.iter().map(|s| s.size).sum(),
                    exists: f.is_dir(),
                }
            })
            .collect()
    }

    /// Aggiunge una cartella i cui file vanno condivisi uno per uno (con le sottocartelle).
    pub fn add_shared_folder(self: &Arc<Self>, path: PathBuf) -> Result<()> {
        anyhow::ensure!(
            path.is_dir(),
            "{}",
            crate::tr!("cli.app.non_e_una_cartella", path.display())
        );
        {
            let mut c = self.config.lock().unwrap();
            if !c.shared_folders.contains(&path) {
                c.shared_folders.push(path);
                c.save(&self.data_dir)?;
            }
        }
        self.rescan_now();
        Ok(())
    }

    /// Smette di condividere i file di una cartella e ritira le loro voci.
    pub fn remove_shared_folder(self: &Arc<Self>, path: &Path) -> Result<()> {
        {
            let mut c = self.config.lock().unwrap();
            c.shared_folders.retain(|p| p != path);
            c.save(&self.data_dir)?;
        }
        self.rescan_now();
        Ok(())
    }

    /// Pubblica una cartella intera come collezione (una voce nel catalogo, un hash).
    pub fn publish_folder(self: &Arc<Self>, path: PathBuf) -> Result<()> {
        anyhow::ensure!(
            path.is_dir(),
            "{}",
            crate::tr!("cli.app.non_e_una_cartella", path.display())
        );
        {
            let mut c = self.config.lock().unwrap();
            if !c.published_folders.contains(&path) {
                c.published_folders.push(path);
                c.save(&self.data_dir)?;
            }
        }
        self.rescan_now();
        Ok(())
    }

    /// Smette di pubblicare una cartella (e ne ritira la voce dal catalogo).
    pub fn unpublish_folder(self: &Arc<Self>, path: &Path) -> Result<()> {
        {
            let mut c = self.config.lock().unwrap();
            c.published_folders.retain(|p| p != path);
            c.save(&self.data_dir)?;
        }
        if let Some(info) = self.folders.lock().unwrap().remove(path) {
            if let Some(h) = info.hash.and_then(|h| h.parse::<Hash>().ok()) {
                self.stop_providing(h);
            }
        }
        self.rescan_now();
        Ok(())
    }

    /// Ricostruisce le cartelle pubblicate cambiate: nuovo contenuto = nuova versione con un
    /// hash nuovo; la versione precedente smette di essere servita e annunciata.
    async fn scan_folders(self: &Arc<Self>) {
        let published = self.config.lock().unwrap().published_folders.clone();
        let cache: HashMap<PathBuf, CachedFolder> = if self.folders.lock().unwrap().is_empty() {
            load_json_list::<CachedFolder>(&self.data_dir.join(FOLDER_CACHE_FILE))
                .into_iter()
                .map(|c| (c.path.clone(), c))
                .collect()
        } else {
            HashMap::new()
        };
        for path in published {
            let mut files = Vec::new();
            collect_files(&path, &mut files, 0);
            files.sort();
            let mut fp = blake3::Hasher::new();
            for (p, size, modified) in &files {
                fp.update(p.to_string_lossy().as_bytes());
                fp.update(&size.to_le_bytes());
                fp.update(&modified.to_le_bytes());
            }
            let fingerprint = *fp.finalize().as_bytes();
            let previous = self
                .folders
                .lock()
                .unwrap()
                .get(&path)
                .map(|f| (f.fingerprint, f.hash.clone()));
            if previous
                .as_ref()
                .is_some_and(|(f, h)| *f == fingerprint && h.is_some())
            {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "cartella".into());
            // Stessa cartella dell'avvio precedente, indice ancora nello store: niente ricalcolo.
            if let Some(c) = cache.get(&path) {
                if let Ok(hash) = c.hash.parse::<Hash>() {
                    if c.fingerprint == blake3::Hash::from(fingerprint).to_hex().to_string()
                        && self.store.blobs().has(hash).await.unwrap_or(false)
                    {
                        let protected = match c.protected.clone() {
                            Some(p) => p,
                            None => {
                                analyze_folder(files.iter().map(|f| f.0.clone()).collect()).await
                            }
                        };
                        self.folders.lock().unwrap().insert(
                            path.clone(),
                            FolderInfo {
                                path: path.display().to_string(),
                                name: name.clone(),
                                files: c.files,
                                size: c.size,
                                hash: Some(c.hash.clone()),
                                protected: Some(protected),
                                state: crate::tr!("cli.app.published"),
                                fingerprint,
                                _tag: None,
                            },
                        );
                        self.provide(hash, c.size, name, ContentKind::Folder, true);
                        continue;
                    }
                }
            }
            self.folders.lock().unwrap().insert(
                path.clone(),
                FolderInfo {
                    path: path.display().to_string(),
                    name: name.clone(),
                    files: files.len(),
                    size: files.iter().map(|f| f.1).sum(),
                    hash: None,
                    protected: None,
                    state: crate::tr!("cli.app.preparing"),
                    fingerprint,
                    _tag: None,
                },
            );
            let built = content::build_folder(&self.store, &path).await;
            let protected = if built.is_ok() {
                Some(analyze_folder(files.iter().map(|f| f.0.clone()).collect()).await)
            } else {
                None
            };
            let mut folders = self.folders.lock().unwrap();
            let Some(info) = folders.get_mut(&path) else {
                continue;
            };
            match built {
                Ok(b) => {
                    info.hash = Some(b.root.to_hex().to_string());
                    info.files = b.files;
                    info.size = b.size;
                    info.protected = protected;
                    info.state = crate::tr!("cli.app.published");
                    info._tag = Some(Arc::new(b.tag));
                    drop(folders);
                    if let Some(old) = previous
                        .and_then(|(_, h)| h)
                        .and_then(|h| h.parse::<Hash>().ok())
                    {
                        if old != b.root {
                            self.stop_providing(old);
                        }
                    }
                    self.provide(b.root, b.size, name, ContentKind::Folder, true);
                }
                Err(e) => info.state = crate::tr!("cli.app.errore", format!("{e:#}")),
            }
        }
        self.save_folder_cache();
    }

    fn save_folder_cache(&self) {
        let list: Vec<CachedFolder> = self
            .folders
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(p, f)| {
                Some(CachedFolder {
                    path: p.clone(),
                    fingerprint: blake3::Hash::from(f.fingerprint).to_hex().to_string(),
                    hash: f.hash.clone()?,
                    files: f.files,
                    size: f.size,
                    protected: f.protected.clone(),
                })
            })
            .collect();
        if let Ok(b) = serde_json::to_vec(&list) {
            let _ = std::fs::write(self.data_dir.join(FOLDER_CACHE_FILE), b);
        }
    }

    /// Condivide un file in privato: copia cifrata, nessun annuncio, codice da passare.
    pub async fn share_private(self: &Arc<Self>, path: PathBuf) -> Result<PrivateShare> {
        let share = content::create_private(&self.store, &self.data_dir, &path).await?;
        let code = share
            .share_code()
            .with_context(|| crate::tr!("cli.app.codice_appena_creato_non_valido"))?;
        {
            let mut list = self.private.lock().unwrap();
            list.push(share.clone());
            content::save_private(&self.data_dir, &list)?;
        }
        self.provide(
            Hash::from_bytes(code.hash),
            share.size,
            share.name.clone(),
            ContentKind::File,
            false,
        );
        Ok(share)
    }

    /// Chiude una condivisione privata e cancella la sua copia cifrata.
    pub fn stop_private(&self, hash: Hash) -> Result<()> {
        let removed = {
            let mut list = self.private.lock().unwrap();
            let before = list.len();
            let mut removed = Vec::new();
            list.retain(|p| {
                let keep = p.share_code().map(|c| c.hash) != Some(*hash.as_bytes());
                if !keep {
                    removed.push(p.file.clone());
                }
                keep
            });
            anyhow::ensure!(
                list.len() < before,
                "{}",
                crate::tr!("cli.app.condivisione_privata_non_trovata")
            );
            content::save_private(&self.data_dir, &list)?;
            removed
        };
        self.stop_providing(hash);
        for f in removed {
            // La copia cifrata è nostra, nella cartella dati: si può togliere.
            let _ = std::fs::remove_file(f);
        }
        Ok(())
    }

    fn stop_providing(&self, hash: Hash) {
        if let Some(p) = self.provided.lock().unwrap().remove(&hash) {
            p.main.abort();
            if let Some(s) = p.serve.lock().unwrap().take() {
                s.abort();
            }
        }
    }

    async fn scan_shares(self: &Arc<Self>) {
        let folders = self.config.lock().unwrap().shared_folders.clone();
        // Hash calcolati negli avvii precedenti (letti una volta sola: dopo, la mappa `shares`
        // in memoria è più aggiornata).
        let cache: HashMap<PathBuf, CachedHash> = if self.shares.lock().unwrap().is_empty() {
            load_hash_cache(&self.data_dir)
                .into_iter()
                .map(|c| (c.path.clone(), c))
                .collect()
        } else {
            HashMap::new()
        };
        let mut files = Vec::new();
        for f in &folders {
            collect_files(f, &mut files, 0);
        }
        // I file di una cartella pubblicata come release unica non si condividono anche uno
        // per uno.
        let published = self.config.lock().unwrap().published_folders.clone();
        files.retain(|(p, _, _)| !published.iter().any(|f| p.starts_with(f)));
        // File spariti, spostati o di cartelle tolte: fuori dall'elenco. Le voci si ritirano
        // dopo, quando nessun altro file ha lo stesso contenuto.
        {
            let present: std::collections::HashSet<&PathBuf> =
                files.iter().map(|(p, _, _)| p).collect();
            self.shares
                .lock()
                .unwrap()
                .retain(|p, _| present.contains(p));
        }
        self.drop_unshared_files();
        let mut hashed = 0u32;
        for (path, size, modified) in files {
            let known = self
                .shares
                .lock()
                .unwrap()
                .get(&path)
                .map(|s| (s.size, s.modified, s.hash.is_some()));
            if known == Some((size, modified, true)) {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            // Stesso file dell'avvio precedente e contenuto ancora nello store: niente ricalcolo.
            if let Some(c) = cache.get(&path) {
                if let Ok(hash) = c.hash.parse::<Hash>() {
                    if c.size == size
                        && c.modified == modified
                        && self.store.blobs().has(hash).await.unwrap_or(false)
                    {
                        // Condivisioni di prima della 0.2.0: SHA-256 e controllo dei formati
                        // cifrati si fanno una volta.
                        let (sha256, protected) = match (c.sha256.clone(), c.protected.clone()) {
                            (Some(s), Some(p)) => (Some(s), p),
                            (s, _) => {
                                let (sha, p) = analyze_file(&path, s.is_none()).await;
                                (s.or(sha), p)
                            }
                        };
                        self.note_sha(&c.hash, sha256.as_ref());
                        self.shares.lock().unwrap().insert(
                            path.clone(),
                            ShareInfo {
                                path: path.display().to_string(),
                                name: name.clone(),
                                size,
                                hash: Some(c.hash.clone()),
                                sha256,
                                protected: Some(protected),
                                state: crate::tr!("cli.app.shared"),
                                modified,
                                catalog_name: None,
                            },
                        );
                        self.provide(hash, size, name, ContentKind::File, true);
                        continue;
                    }
                }
            }
            self.shares.lock().unwrap().insert(
                path.clone(),
                ShareInfo {
                    path: path.display().to_string(),
                    name: name.clone(),
                    size,
                    hash: None,
                    sha256: None,
                    protected: None,
                    state: crate::tr!("cli.app.hashing"),
                    modified,
                    catalog_name: None,
                },
            );
            // Riferimento al file nella sua posizione: nessuna copia, niente spazio raddoppiato.
            let added = self
                .store
                .blobs()
                .add_path_with_opts(AddPathOptions {
                    path: path.clone(),
                    format: BlobFormat::Raw,
                    mode: ImportMode::TryReference,
                })
                .await;
            // Lo SHA-256 in una seconda lettura del file (lo store calcola solo il BLAKE3), e
            // il controllo dei formati cifrati sulle intestazioni.
            let (sha256, protected) = if added.is_ok() {
                analyze_file(&path, true).await
            } else {
                (None, String::new())
            };
            let mut shares = self.shares.lock().unwrap();
            let Some(info) = shares.get_mut(&path) else {
                continue;
            };
            match added {
                Ok(tag) => {
                    info.hash = Some(tag.hash.to_hex().to_string());
                    self.note_sha(&tag.hash.to_hex().to_string(), sha256.as_ref());
                    info.sha256 = sha256;
                    info.protected = Some(protected);
                    info.state = crate::tr!("cli.app.shared");
                    drop(shares);
                    // Salvataggio ogni tanto: se l'app si chiude a metà di una scansione lunga,
                    // il lavoro fatto non si perde.
                    hashed += 1;
                    if hashed % 50 == 0 {
                        self.save_hash_cache();
                    }
                    self.provide(tag.hash, size, name, ContentKind::File, true);
                }
                Err(e) => info.state = crate::tr!("cli.app.errore", e),
            }
        }
        self.drop_unshared_files();
        self.save_hash_cache();
    }

    fn save_hash_cache(&self) {
        let list: Vec<CachedHash> = self
            .shares
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(p, s)| {
                Some(CachedHash {
                    path: p.clone(),
                    size: s.size,
                    modified: s.modified,
                    hash: s.hash.clone()?,
                    sha256: s.sha256.clone(),
                    protected: s.protected.clone(),
                })
            })
            .collect();
        if let Ok(b) = serde_json::to_vec(&list) {
            let _ = std::fs::write(self.data_dir.join(HASH_CACHE_FILE), b);
        }
    }

    /// Smette di servire i file condivisi che nessuna voce dell'elenco ha più (file tolti o
    /// cambiati: un file modificato ha un hash nuovo).
    fn drop_unshared_files(&self) {
        let current: std::collections::HashSet<String> = self
            .shares
            .lock()
            .unwrap()
            .values()
            .filter_map(|s| s.hash.clone())
            .collect();
        let gone: Vec<Hash> = self
            .provided
            .lock()
            .unwrap()
            .iter()
            .filter(|(h, p)| {
                p.announced == Some(ContentKind::File) && !current.contains(&h.to_hex().to_string())
            })
            .map(|(h, _)| *h)
            .collect();
        for h in gone {
            self.stop_providing(h);
        }
    }

    /// Risponde alle richieste per un contenuto e, se `announce`, lo annuncia nel catalogo.
    /// Una volta per hash.
    fn provide(
        self: &Arc<Self>,
        hash: Hash,
        size: u64,
        name: String,
        kind: ContentKind,
        announce: bool,
    ) {
        self.provide_with(hash, size, name, kind, announce, true, announce)
    }

    /// Come `provide`; con `table` falso si risponde solo alle richieste dalla casella
    /// postale, senza osservare la tabella delle richieste in rete.
    pub(crate) fn provide_with(
        self: &Arc<Self>,
        hash: Hash,
        size: u64,
        name: String,
        kind: ContentKind,
        announce: bool,
        table: bool,
        inbox: bool,
    ) {
        // Contenuto vietato da una lista attiva: non si serve né si annuncia (si ricorda,
        // per riprenderlo se la lista viene spenta).
        if let Some(why) = self.blocked_reason(hash.as_bytes()) {
            self.lists
                .lock()
                .unwrap()
                .blocked
                .insert(hash, (size, name, kind, announce, why));
            return;
        }
        let mut provided = self.provided.lock().unwrap();
        if provided.contains_key(&hash) {
            return;
        }
        let meta = announce.then(|| (size, name.clone()));
        let me = self.clone();
        let serve_slot: Arc<Mutex<Option<AbortHandle>>> = Arc::default();
        let slot = serve_slot.clone();
        let task = tokio::spawn(async move {
            // L'hash si calcola subito; l'annuncio parte quando la rete dei messaggi è pronta.
            let control = loop {
                if let Some(c) = me.control.get() {
                    break c.clone();
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            };
            let relays = me.relays.clone();
            let provider = Arc::new(Provider {
                kind: kind.clone(),
                control: control.clone(),
                store: me.store.clone(),
                relays,
                hash,
                size,
                slots: me.slots.clone(),
                table,
                inbox: inbox || !table,
            });
            let serve = tokio::spawn(provider.serve());
            *slot.lock().unwrap() = Some(serve.abort_handle());
            // Fase 10: i contenuti da annunciare entrano nel nostro registro (update_feed) e da
            // lì nel catalogo locale degli altri; il vecchio catalogo sulla DHT non si usa più.
            let _ = serve.await;
        });
        provided.insert(
            hash,
            Provided {
                main: task.abort_handle(),
                serve: serve_slot,
                announced: announce.then_some(kind),
                meta,
            },
        );
    }

    // -----------------------------------------------------------------------
    // Download
    // -----------------------------------------------------------------------

    pub fn enqueue(self: &Arc<Self>, hash: Hash, name: String, kind: DlKind) {
        self.enqueue_checked(hash, name, kind, None)
    }

    /// Come [`App::enqueue`], per un file cercato con il suo SHA-256: se quello del file
    /// scaricato è diverso, il file si scarta.
    pub fn enqueue_checked(
        self: &Arc<Self>,
        hash: Hash,
        name: String,
        kind: DlKind,
        wanted_sha: Option<Bytes32>,
    ) {
        {
            let mut dl = self.downloads.lock().unwrap();
            if dl
                .iter()
                .any(|d| d.hash == hash && d.state != DlState::Errore)
            {
                return;
            }
            dl.retain(|d| d.hash != hash);
            dl.push(Download {
                wanted_sha,
                hash,
                kind: kind.clone(),
                name: name.clone(),
                state: DlState::Attesa,
                progress: Arc::new(Progress::default()),
                error: None,
                path: None,
                added: now(),
                waits: 0,
                retry_at: None,
                task: None,
            });
        }
        self.save_downloads();
        let me = self.clone();
        let task = tokio::spawn(async move { me.run_download(hash, name, kind).await });
        if let Some(d) = self
            .downloads
            .lock()
            .unwrap()
            .iter_mut()
            .find(|d| d.hash == hash)
        {
            d.task = Some(task.abort_handle());
        }
    }

    /// Scarica un file condiviso in privato, dal suo codice.
    pub fn enqueue_code(self: &Arc<Self>, code: &str) -> Result<()> {
        let c = ShareCode::parse(code)
            .with_context(|| crate::tr!("cli.app.codice_non_valido_deve_essere"))?;
        let key = hex(&c.key);
        self.enqueue(
            Hash::from_bytes(c.hash),
            crate::tr!("cli.app.private_file"),
            DlKind::Private(key),
        );
        Ok(())
    }

    /// Riprova subito un download in errore o in attesa di fonti, con lo stesso tipo (e
    /// chiave, se privato).
    pub fn retry_download(self: &Arc<Self>, hash: Hash) -> Result<()> {
        let (name, kind, wanted) = {
            let dl = self.downloads.lock().unwrap();
            let d = dl
                .iter()
                .find(|d| d.hash == hash)
                .with_context(|| crate::tr!("cli.app.download_non_trovato"))?;
            (d.name.clone(), d.kind.clone(), d.wanted_sha)
        };
        // Un tentativo programmato (stato "fonti") va annullato, o partirebbe due volte.
        self.downloads.lock().unwrap().retain(|d| {
            if d.hash == hash {
                if let Some(t) = &d.task {
                    t.abort();
                }
                false
            } else {
                true
            }
        });
        self.enqueue_checked(hash, name, kind, wanted);
        Ok(())
    }

    /// Toglie un download dalla lista; se è in corso lo interrompe (i pezzi presi restano
    /// nello store, un nuovo download dello stesso file riparte da lì).
    pub fn remove_download(&self, hash: Hash) -> Result<()> {
        let removed = {
            let mut dl = self.downloads.lock().unwrap();
            let pos = dl
                .iter()
                .position(|d| d.hash == hash)
                .with_context(|| crate::tr!("cli.app.download_non_trovato"))?;
            dl.remove(pos)
        };
        if let Some(t) = removed.task {
            t.abort();
        }
        self.save_downloads();
        Ok(())
    }

    /// Apre la cartella che contiene un download completato, con il file selezionato.
    pub fn open_download_folder(&self, hash: Hash) -> Result<()> {
        let path = self
            .downloads
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.hash == hash)
            .and_then(|d| d.path.clone())
            .with_context(|| crate::tr!("cli.app.percorso_del_download_non_disponibile"))?;
        anyhow::ensure!(
            path.exists(),
            "{}",
            crate::tr!("cli.app.non_esiste_piu", path.display())
        );
        reveal_in_file_manager(&path)
    }

    /// Percorsi delle caselle postali di (al massimo [`DIRECT_SOURCES`]) pubblicatori vivi
    /// di un contenuto, in ordine casuale.
    /// Restituisce anche gli pseudonimi a cui appartengono.
    async fn direct_routes(
        &self,
        control: &Control,
        hash: &Bytes32,
    ) -> (Vec<Bytes32>, Vec<Vec<u8>>) {
        let mut boxes: Vec<(Bytes32, Bytes32)> = {
            let publishers = self
                .catalog_db
                .lock()
                .unwrap()
                .publishers_of(hash, now_secs())
                .unwrap_or_default();
            crate::control::count("direct_publishers", publishers.len());
            let known = self.inboxes.lock().unwrap();
            let me = self.identity.public();
            publishers
                .iter()
                .filter(|p| **p != me)
                .filter_map(|p| Some((*p, *known.get(p)?)))
                .collect()
        };
        // Ordine casuale: il carico si divide fra le fonti.
        crate::control::count("direct_with_inbox", boxes.len());
        let k = random_key();
        // Chi non ha risposto da poco (spento, ma nel catalogo fino a fine slot) va in fondo.
        let silent = self.silent_now();
        boxes.sort_by_key(|(_, b)| (silent.contains(b), *blake3::keyed_hash(&k, b).as_bytes()));
        boxes.truncate(DIRECT_SOURCES);
        let keys = boxes.iter().map(|(_, b)| *b).collect();
        let found = self.find_inbox_routes(control, keys).await;
        let out: (Vec<_>, Vec<_>) = boxes
            .into_iter()
            .filter_map(|(p, b)| Some((p, found.get(&b)?.clone())))
            .unzip();
        crate::control::count("direct_routes", out.1.len());
        out
    }

    /// Route delle caselle postali indicate, in parallelo; una route letta da meno di
    /// INBOX_ROUTE_CACHE_SECS si riusa (la casella si aggiorna ogni 30 minuti e resta valida
    /// per qualche minuto in più).
    pub(crate) async fn inbox_routes_of(
        &self,
        control: &Control,
        boxes: Vec<Bytes32>,
    ) -> Vec<Vec<u8>> {
        let mut found = self.find_inbox_routes(control, boxes.clone()).await;
        // Nell'ordine dato (per i registri l'autore è il primo).
        boxes.iter().filter_map(|b| found.remove(b)).collect()
    }

    /// Caselle che non hanno risposto negli ultimi [`crate::inbox::SILENT_SECS`].
    fn silent_now(&self) -> HashSet<Bytes32> {
        let now = now_secs();
        let mut m = self.silent_boxes.lock().unwrap();
        m.retain(|_, t| now.saturating_sub(*t) < crate::inbox::SILENT_SECS);
        m.keys().copied().collect()
    }

    async fn find_inbox_routes(
        &self,
        control: &Control,
        boxes: Vec<Bytes32>,
    ) -> HashMap<Bytes32, Vec<u8>> {
        let now = now_secs();
        let mut found: HashMap<Bytes32, Vec<u8>> = HashMap::new();
        let mut lookups = tokio::task::JoinSet::new();
        {
            let cache = self.inbox_routes.lock().unwrap();
            for b in &boxes {
                match cache.get(b) {
                    Some((r, t))
                        if now.saturating_sub(*t) < INBOX_ROUTE_CACHE_SECS
                            && !crate::inbox::dead_since(r, *t) =>
                    {
                        found.insert(*b, r.clone());
                    }
                    _ => {
                        let (c, b) = (control.clone(), *b);
                        lookups.spawn(async move {
                            let r = tokio::time::timeout(
                                Duration::from_secs(20),
                                crate::inbox::lookup(&c, &b),
                            )
                            .await
                            .ok()
                            .flatten();
                            (b, r)
                        });
                    }
                }
            }
        }
        while let Some(r) = lookups.join_next().await {
            let Ok((b, route)) = r else { continue };
            // La casella dà ancora la route che non ha risposto: il nodo è spento.
            let Some(route) = route.filter(|r| !crate::inbox::dead_recently(r)) else {
                self.silent_boxes.lock().unwrap().insert(b, now_secs());
                continue;
            };
            {
                self.inbox_routes
                    .lock()
                    .unwrap()
                    .insert(b, (route.clone(), now_secs()));
                found.insert(b, route);
            }
        }
        found
    }

    /// Caselle postali di qualche nodo acceso, a caso, a cui chiedere i blocchi di un registro
    /// quando l'autore non risponde (chi ha copiato il registro lo serve). Prima quelle di
    /// cui si ha già il percorso: non costano una lettura in rete.
    pub(crate) fn feed_copier_boxes(&self, author: &Bytes32) -> Vec<Bytes32> {
        let me = self.identity.public();
        let mut others: Vec<Bytes32> = {
            let known = self.inboxes.lock().unwrap();
            let online = self.online_publishers.lock().unwrap();
            online
                .iter()
                .filter(|p| *p != author && **p != me)
                .filter_map(|p| known.get(p).copied())
                .collect()
        };
        let k = random_key();
        let ready: std::collections::HashSet<Bytes32> = {
            let now = now_secs();
            self.inbox_routes
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, (r, t))| {
                    now.saturating_sub(*t) < INBOX_ROUTE_CACHE_SECS
                        && !crate::inbox::dead_since(r, *t)
                })
                .map(|(b, _)| *b)
                .collect()
        };
        others.sort_by_key(|b| (!ready.contains(b), *blake3::keyed_hash(&k, b).as_bytes()));
        others.truncate(FEED_COPIERS);
        others
    }

    async fn run_download(self: Arc<Self>, hash: Hash, name: String, mut kind: DlKind) {
        // Aspetta che la rete dei messaggi sia pronta.
        let control = loop {
            if let Some(c) = self.control.get() {
                break c.clone();
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let (max_sources, folder, hide_sizes) = {
            let c = self.config.lock().unwrap();
            (c.max_sources, c.download_folder.clone(), c.hide_sizes)
        };
        // Filtri attivi (liste degli enti, release protette): niente download.
        if !matches!(kind, DlKind::Private(_)) {
            if let Some(why) = self.download_blocked(hash.as_bytes()) {
                self.set_state(hash, DlState::Errore, Some(why));
                return;
            }
        }
        let relays = self.relays.clone();
        let progress = self.set_state(hash, DlState::Cerca, None);
        // Fonti note dal catalogo con una casella postale: la richiesta va prima a loro.
        let (asked, direct) = if matches!(kind, DlKind::Private(_)) {
            (Vec::new(), Vec::new())
        } else {
            self.direct_routes(&control, hash.as_bytes()).await
        };
        let direct_routes = direct.clone();
        let places = [self.data_dir.clone(), folder.clone()];
        let opts = FetchOptions {
            direct,
            direct_only: false,
            max_sources,
            max_rounds: 5,
            max_size: None,
            // La dimensione nel catalogo la dichiara chi pubblica: qui vale quella verificata
            // sul contenuto, e su quella si controlla lo spazio.
            expected_size: None,
            admit: Some(Arc::new(move |missing| enough_space(&places, missing))),
            wallet: Some(self.wallet.clone()),
            min_relays_to_spend: latens::credits::MIN_RELAYS_TO_SPEND,
            hide_sizes,
            ranges: None,
        };
        // Errori della ricerca o del trasferimento (fonti o relay assenti): si riprova più
        // tardi. Errori dopo (salvataggio del file): si resta in errore.
        let fetch_failed = std::sync::atomic::AtomicBool::new(true);
        let mut warning = None;
        let result: Result<PathBuf> = async {
            anyhow::ensure!(
                !relays.current().is_empty(),
                "{}",
                crate::tr!("cli.app.nessun_relay_noto_aggiungine_uno")
            );
            // Prima ancora di conoscere la dimensione deve esserci il minimo libero.
            enough_space(&[self.data_dir.clone(), folder.clone()], 0)?;
            let me = self.clone();
            let watcher = tokio::spawn(async move {
                // Passa a "scarica" appena arriva la prima fonte.
                loop {
                    if progress.active_sources.load(Ordering::Relaxed) > 0 {
                        me.set_state(hash, DlState::Scarica, None);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            });
            let p = self.progress_of(hash);
            let res = fetch(
                &control,
                &self.store,
                &relays,
                hash,
                kind.content(),
                &opts,
                p,
            )
            .await;
            watcher.abort();
            res?;
            // Qualcuno la dichiara cartella: l'indice di una cartella è anche un file valido, e
            // senza questa prova un tipo falso farebbe salvare l'indice al posto dei file.
            if kind == DlKind::File && self.is_folder(&control, hash, &opts).await {
                kind = DlKind::Folder;
            }
            fetch_failed.store(false, Ordering::Relaxed);
            if folder.is_file() {
                anyhow::bail!(
                    "{}",
                    crate::tr!("cli.app.la_cartella_dei_download_esiste", folder.display())
                );
            }
            std::fs::create_dir_all(&folder)
                .with_context(|| crate::tr!("cli.app.creazione", folder.display()))?;
            match &kind {
                DlKind::File => {
                    let out = unique_path(&folder, &sanitize_name(&name));
                    self.store.blobs().export(hash, &out).await?;
                    let size = std::fs::metadata(&out)?.len();
                    let wanted = self.wanted_sha(hash);
                    let (shown, declared) = {
                        let db = self.catalog_db.lock().unwrap();
                        (
                            db.release_sha(hash.as_bytes()),
                            db.sha_declared(hash.as_bytes()),
                        )
                    };
                    // Lo SHA-256 dichiarato si ricontrolla sul file vero.
                    let actual = if wanted.is_some() || declared {
                        let p = out.clone();
                        let sha = tokio::task::spawn_blocking(move || sha256_file(&p))
                            .await
                            .map_err(|e| anyhow::anyhow!("{e}"))??;
                        unhex32(&sha)
                    } else {
                        None
                    };
                    self.learn_truth(hash, 0, Some(size), actual);
                    if wanted.is_some() && wanted != actual {
                        // Cercato con l'hash del sito ufficiale: non è quel file.
                        let _ = std::fs::remove_file(&out);
                        anyhow::bail!("{}", crate::tr!("cli.app.sha_mismatch"));
                    }
                    if shown.is_some() && shown != actual {
                        warning = Some(crate::tr!("cli.app.sha_differs"));
                    }
                    Ok(out)
                }
                DlKind::Folder => {
                    let out = content::export_folder(&self.store, hash, &folder, &name).await?;
                    self.learn_truth(hash, 1, None, None);
                    Ok(out)
                }
                DlKind::Private(key) => {
                    let code = ShareCode::parse(&format!("{}#{key}", hash.to_hex()))
                        .with_context(|| crate::tr!("cli.app.chiave_non_valida"))?;
                    content::open_private(&self.store, &code, &folder).await
                }
            }
        }
        .await;
        let pubs = self.publishers_of(hash);
        match &result {
            Ok(_) => self.reputation.record_ok(hash.as_bytes(), &pubs),
            // Nessuno ha mai risposto: chi lo ha annunciato non lo aveva (o non c'è più). Conta
            // solo per chi è stato interrogato davvero, alla sua casella, e ha risposto: chi si è
            // spento resta nel catalogo fino a fine slot, e non è colpa sua.
            Err(e) if is_error::<NoProvider>(e) => {
                let asked: Vec<Bytes32> = asked
                    .iter()
                    .zip(&direct_routes)
                    .filter(|(_, r)| !crate::inbox::dead_since(r, 0))
                    .map(|(p, _)| *p)
                    .collect();
                self.reputation.record_ghost(hash.as_bytes(), &asked)
            }
            Err(_) => {}
        }
        match result {
            Ok(out) => {
                if let Some(d) = self
                    .downloads
                    .lock()
                    .unwrap()
                    .iter_mut()
                    .find(|d| d.hash == hash)
                {
                    d.state = DlState::Completato;
                    d.error = warning;
                    d.kind = kind.clone();
                    // Un file privato si chiama come l'originale solo dopo averlo aperto.
                    if matches!(d.kind, DlKind::Private(_)) {
                        if let Some(n) = out.file_name() {
                            d.name = n.to_string_lossy().to_string();
                        }
                    }
                    d.path = Some(out);
                }
            }
            Err(e) if fetch_failed.load(Ordering::Relaxed) => {
                // Le fonti non concordano sul tipo: al prossimo tentativo si prova l'altro.
                if self
                    .catalog_db
                    .lock()
                    .unwrap()
                    .kind_disputed(hash.as_bytes())
                {
                    kind = match kind {
                        DlKind::File => DlKind::Folder,
                        DlKind::Folder => DlKind::File,
                        k => k,
                    };
                }
                self.schedule_retry(hash, name, kind, format!("{e:#}"));
            }
            Err(e) => {
                self.set_state(hash, DlState::Errore, Some(format!("{e:#}")));
            }
        }
        self.save_downloads();
    }

    /// Nessuna fonte per ora: il download resta in lista e riparte da solo sempre più di
    /// rado (10, 20, 40 minuti, poi ogni ora). I pezzi già presi restano nello store.
    fn schedule_retry(self: &Arc<Self>, hash: Hash, name: String, kind: DlKind, why: String) {
        let mut dl = self.downloads.lock().unwrap();
        let Some(d) = dl.iter_mut().find(|d| d.hash == hash) else {
            return;
        };
        let delay = retry_delay(d.waits);
        d.waits += 1;
        d.kind = kind.clone();
        d.state = DlState::Fonti;
        d.error = Some(why);
        d.retry_at = Some(now() + delay.as_secs());
        let me = self.clone();
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            if let Some(d) = me
                .downloads
                .lock()
                .unwrap()
                .iter_mut()
                .find(|d| d.hash == hash)
            {
                d.state = DlState::Cerca;
                d.retry_at = None;
            }
            me.run_download(hash, name, kind).await;
        });
        d.task = Some(task.abort_handle());
    }

    fn wanted_sha(&self, hash: Hash) -> Option<Bytes32> {
        self.downloads
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.hash == hash)
            .and_then(|d| d.wanted_sha)
    }

    /// Il contenuto scaricato smentisce chi nel catalogo ha dichiarato altro: esce dalle fonti
    /// di questa release, e la colpa è solo sua.
    fn learn_truth(&self, hash: Hash, kind: u8, size: Option<u64>, sha: Option<Bytes32>) {
        let liars = self
            .catalog_db
            .lock()
            .unwrap()
            .set_truth(hash.as_bytes(), kind, size, sha)
            .unwrap_or_default();
        if !liars.is_empty() {
            self.reputation.record_false_claim(hash.as_bytes(), &liars);
            if let Some(p) = self.publishers.lock().unwrap().get_mut(&hash) {
                p.retain(|p| !liars.contains(p));
            }
        }
    }

    /// Il file appena scaricato è in realtà l'indice di una cartella? Si prova solo se qualche
    /// fonte la dichiara cartella e il contenuto può esserlo.
    async fn is_folder(&self, control: &Control, hash: Hash, opts: &FetchOptions) -> bool {
        if !self
            .catalog_db
            .lock()
            .unwrap()
            .kind_disputed(hash.as_bytes())
        {
            return false;
        }
        let size = match self.store.blobs().status(hash).await {
            Ok(iroh_blobs::api::blobs::BlobStatus::Complete { size }) => size,
            _ => return false,
        };
        if size == 0 || size % 32 != 0 || size > crate::session::MAX_FOLDER_INDEX {
            return false;
        }
        let once = FetchOptions {
            direct: opts.direct.clone(),
            wallet: opts.wallet.clone(),
            admit: opts.admit.clone(),
            ranges: None,
            max_rounds: 1,
            ..*opts
        };
        let p = self.progress_of(hash);
        fetch(
            control,
            &self.store,
            &self.relays,
            hash,
            ContentKind::Folder,
            &once,
            p,
        )
        .await
        .is_ok()
    }

    fn publishers_of(&self, hash: Hash) -> Vec<Bytes32> {
        self.publishers
            .lock()
            .unwrap()
            .get(&hash)
            .cloned()
            .unwrap_or_default()
    }

    /// Ricerca nel catalogo locale (fase 10), con il giudizio della reputazione locale. I
    /// risultati segnalati o sospetti vanno in fondo. Non usa la rete.
    /// Cerca nel catalogo. Restituisce i risultati con giudizio e bollini, e quanti risultati
    /// i filtri attivi hanno nascosto.
    #[allow(clippy::type_complexity)]
    pub fn search(
        &self,
        query: &str,
    ) -> Result<(
        Vec<(crate::catalog_db::Hit, Verdict, Vec<lists_sync::Mark>)>,
        usize,
    )> {
        let now = now_secs();
        let db = self.catalog_db.lock().unwrap();
        let hits = db.search(query, now, SEARCH_LIMIT)?;
        let mut hidden = 0usize;
        let hits: Vec<(crate::catalog_db::Hit, Vec<lists_sync::Mark>)> = hits
            .into_iter()
            .filter_map(|h| {
                let (marks, hide) = self.marks_for(&h);
                if hide {
                    hidden += 1;
                    None
                } else {
                    Some((h, marks))
                }
            })
            .collect();
        let mut seen = self.publishers.lock().unwrap();
        let mut out: Vec<_> = hits
            .into_iter()
            .map(|(h, marks)| {
                let pubs = db.publishers_of(&h.hash, now).unwrap_or_default();
                let e = seen.entry(Hash::from_bytes(h.hash)).or_default();
                for p in &pubs {
                    if !e.contains(p) {
                        e.push(*p);
                    }
                }
                let v = self.reputation.verdict(&h.hash, &pubs);
                (h, v, marks)
            })
            .collect();
        // Stabile: dentro lo stesso giudizio resta l'ordine per confidenza e fonti.
        out.sort_by_key(|(_, v, _)| *v);
        Ok((out, hidden))
    }

    /// Nomi con cui le fonti chiamano un contenuto, con quante fonti usano ciascuno.
    pub fn source_names(&self, hash: Hash) -> Vec<(String, u64)> {
        self.catalog_db
            .lock()
            .unwrap()
            .names_of(hash.as_bytes())
            .unwrap_or_default()
    }

    /// Segnala (o annulla la segnalazione di) un download: non corrisponde al nome.
    pub fn report_download(&self, hash: Hash, reported: bool) -> Result<()> {
        anyhow::ensure!(
            self.downloads
                .lock()
                .unwrap()
                .iter()
                .any(|d| d.hash == hash),
            "{}",
            crate::tr!("cli.app.download_non_trovato")
        );
        let pubs = self.publishers_of(hash);
        if reported {
            self.reputation.report(hash.as_bytes(), &pubs);
        } else {
            self.reputation.unreport(hash.as_bytes(), &pubs);
        }
        Ok(())
    }

    fn progress_of(&self, hash: Hash) -> Option<Arc<Progress>> {
        self.downloads
            .lock()
            .unwrap()
            .iter()
            .find(|d| d.hash == hash)
            .map(|d| d.progress.clone())
    }

    fn set_state(&self, hash: Hash, state: DlState, error: Option<String>) -> Arc<Progress> {
        let mut dl = self.downloads.lock().unwrap();
        let d = dl
            .iter_mut()
            .find(|d| d.hash == hash)
            .expect("download presente");
        d.state = state;
        d.error = error;
        d.progress.clone()
    }

    pub fn download_views(&self) -> Vec<DownloadView> {
        let mut v: Vec<DownloadView> = self
            .downloads
            .lock()
            .unwrap()
            .iter()
            .map(|d| DownloadView {
                hash: d.hash.to_hex().to_string(),
                kind: d.kind.label(),
                name: d.name.clone(),
                state: d.state.clone(),
                pieces_done: d.progress.pieces_done.load(Ordering::Relaxed),
                pieces_total: d.progress.pieces_total.load(Ordering::Relaxed),
                bytes: d.progress.bytes_have.load(Ordering::Relaxed)
                    + d.progress.bytes.load(Ordering::Relaxed),
                bytes_total: d.progress.bytes_total.load(Ordering::Relaxed),
                session_bytes: d.progress.bytes.load(Ordering::Relaxed),
                sources: d.progress.active_sources.load(Ordering::Relaxed),
                error: d.error.clone(),
                path: d.path.as_ref().map(|p| p.display().to_string()),
                reported: self.reputation.is_reported(d.hash.as_bytes()),
                retry_in: d.retry_at.map(|t| t.saturating_sub(now())),
                names: Vec::new(),
                rate_bps: 0,
                eta_secs: None,
            })
            .collect();
        v.reverse();
        self.fill_rates(&mut v);
        for d in v.iter_mut().filter(|d| d.kind != "privato") {
            if let Ok(h) = d.hash.parse::<Hash>() {
                d.names = self.source_names(h);
            }
        }
        v
    }

    /// Velocità e tempo stimato dei download in corso, dai byte ricevuti tra una lettura e
    /// l'altra (l'interfaccia legge ogni 2 secondi).
    fn fill_rates(&self, views: &mut [DownloadView]) {
        let mut rates = self.dl_rates.lock().unwrap();
        let t = std::time::Instant::now();
        rates.retain(|h, _| {
            views
                .iter()
                .any(|d| &d.hash == h && d.state == DlState::Scarica)
        });
        for d in views.iter_mut().filter(|d| d.state == DlState::Scarica) {
            let e = rates
                .entry(d.hash.clone())
                .or_insert((t, d.session_bytes, 0.0));
            let dt = t.duration_since(e.0).as_secs_f64();
            if dt >= 1.0 {
                let now_rate = d.session_bytes.saturating_sub(e.1) as f64 / dt;
                // Media mobile: il valore non salta a ogni lettura.
                e.2 = if e.2 == 0.0 {
                    now_rate
                } else {
                    e.2 * 0.7 + now_rate * 0.3
                };
                e.0 = t;
                e.1 = d.session_bytes;
            }
            d.rate_bps = e.2 as u64;
            if e.2 > 0.0 && d.bytes_total > d.bytes {
                d.eta_secs = Some(((d.bytes_total - d.bytes) as f64 / e.2) as u64);
            }
        }
    }

    fn save_downloads(&self) {
        let saved: Vec<SavedDownload> = self
            .downloads
            .lock()
            .unwrap()
            .iter()
            .map(|d| SavedDownload {
                hash: d.hash.to_hex().to_string(),
                name: d.name.clone(),
                done: d.state == DlState::Completato,
                kind: d.kind.clone(),
                path: d.path.clone(),
                publishers: self.publishers_of(d.hash).iter().map(|p| hex(p)).collect(),
                wanted_sha: d.wanted_sha.map(|s| hex(&s)),
            })
            .collect();
        if let Ok(json) = serde_json::to_vec_pretty(&saved) {
            let _ = std::fs::write(self.data_dir.join("downloads.json"), json);
        }
    }

    /// Riprende i download non completati all'avvio precedente (i pezzi già presi restano nello store).
    fn resume_downloads(self: &Arc<Self>) {
        let Ok(bytes) = std::fs::read(self.data_dir.join("downloads.json")) else {
            return;
        };
        let Ok(saved) = serde_json::from_slice::<Vec<SavedDownload>>(&bytes) else {
            return;
        };
        for s in saved {
            let Ok(hash) = s.hash.parse::<Hash>() else {
                continue;
            };
            let pubs: Vec<Bytes32> = s.publishers.iter().filter_map(|p| unhex32(p)).collect();
            if !pubs.is_empty() {
                self.publishers.lock().unwrap().insert(hash, pubs);
            }
            if s.done {
                self.downloads.lock().unwrap().push(Download {
                    wanted_sha: None,
                    hash,
                    kind: s.kind,
                    name: s.name,
                    state: DlState::Completato,
                    progress: Arc::new(Progress::default()),
                    error: None,
                    path: s.path,
                    added: 0,
                    waits: 0,
                    retry_at: None,
                    task: None,
                });
            } else {
                let wanted = s.wanted_sha.as_deref().and_then(unhex32);
                self.enqueue_checked(hash, s.name, s.kind, wanted);
            }
        }
    }
}

/// Apre il gestore dei file sulla cartella che contiene `path`, con il file selezionato
/// dove il sistema lo permette.
fn reveal_in_file_manager(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        // explorer vuole "/select," attaccato al percorso, come argomento unico.
        // Davanti al browser, non dietro.
        let _front = crate::foreground::Guard::new();
        let mut arg = std::ffi::OsString::from("/select,");
        arg.push(path.as_os_str());
        std::process::Command::new("explorer.exe")
            .arg(arg)
            .spawn()
            .with_context(|| crate::tr!("cli.app.apertura_di_esplora_file"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        open::that(dir).with_context(|| crate::tr!("cli.app.apertura_della_cartella"))
    }
}

/// Raccoglie i file di una cartella (e sottocartelle, fino a 16 livelli), saltando i nascosti.
pub fn collect_files(dir: &Path, out: &mut Vec<(PathBuf, u64, u64)>, depth: usize) {
    if depth > 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        if meta.is_dir() {
            collect_files(&e.path(), out, depth + 1);
        } else if meta.is_file() && meta.len() > 0 {
            let modified = meta
                .modified()
                .ok()
                .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            out.push((e.path(), meta.len(), modified));
        }
    }
}

/// Nome di file sicuro su Windows e Linux.
pub fn sanitize_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_control() || crate::feed::is_hidden_format(c) || r#"<>:"/\|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim();
    let cleaned: String = cleaned.chars().take(200).collect();
    if cleaned.is_empty() {
        return "download.bin".into();
    }
    // Nomi riservati di Windows (anche con estensione): CON, PRN, AUX, NUL, COM1-9, LPT1-9.
    let stem = cleaned
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        format!("_{cleaned}")
    } else {
        cleaned
    }
}

/// `nome.ext`, poi `nome (2).ext`, `nome (3).ext`... se esiste già.
pub fn unique_path(folder: &Path, name: &str) -> PathBuf {
    let first = folder.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    (2..)
        .map(|i| folder.join(format!("{stem} ({i}){ext}")))
        .find(|p| !p.exists())
        .expect("sequenza infinita")
}

/// Limiti del relay dalle impostazioni (Mbit/s, 0 o vuoto = nessuno) in byte al secondo.
fn relay_caps(limit_mbit: u32, total_mbit: Option<u32>) -> (Option<u32>, Option<u64>) {
    (
        (limit_mbit > 0).then(|| limit_mbit.saturating_mul(1_000_000 / 8)),
        total_mbit.map(|m| m as u64 * 1_000_000 / 8),
    )
}

/// Le impostazioni che la rete dei messaggi legge solo quando parte. L'elenco dei server di
/// ingresso serve per entrare: a chi è già in rete non cambia niente.
fn needs_restart(old: &Config, new: &Config, connected: bool) -> bool {
    old.veilid_port != new.veilid_port
        || old.network_key != new.network_key
        || old.bootstrap != new.bootstrap
        || (old.servers != new.servers && !connected)
        || (new.bootstrap_server && old.relay_public_url != new.relay_public_url)
}

/// Variabile d'ambiente di un programma che riparte da sé: riusa indirizzo e token
/// dell'interfaccia, così la pagina aperta nel browser continua a funzionare.
pub const RESTARTED_ENV: &str = "LATENS_RESTARTED";

/// Il comando per ripartire uguale a ora.
pub fn restart_command() -> Result<std::process::Command> {
    let exe = std::env::current_exe()?;
    // Su Linux, se il file è stato sostituito mentre girava.
    let exe = match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => exe,
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.args(std::env::args_os().skip(1))
        .env(RESTARTED_ENV, "1");
    Ok(cmd)
}

/// Fa ripartire il programma, dopo la chiusura ordinata. Dove si può prende il posto di
/// questo processo (per systemd è sempre lo stesso); su Windows ne parte un altro.
pub fn restart_process() -> Result<()> {
    let mut cmd = restart_command()?;
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(cmd.exec().into())
    }
    #[cfg(not(unix))]
    {
        cmd.spawn()?;
        Ok(())
    }
}

/// Avvia app e interfaccia web, apre il browser (se non headless) e resta in esecuzione.
pub async fn run_blocking_web(data_dir: PathBuf, headless: bool) -> Result<()> {
    let restarted = std::env::var_os(RESTARTED_ENV).is_some();
    if restarted {
        wait_previous(&data_dir).await;
    }
    let app = App::start(data_dir).await?;
    let url = crate::web::serve(app.clone()).await?;
    // Nel log solo l'indirizzo: il token sta nel file privato `interfaccia.txt`.
    let shown = url.split('#').next().unwrap_or(&url).to_string();
    println!("{}", crate::tr!("cli.app.interfaccia", shown));
    if !headless && !restarted {
        let url = url.clone();
        // Bloccante (piccola richiesta HTTP al nostro server): fuori dal runtime.
        let _ = tokio::task::spawn_blocking(move || open::that(crate::web::launch_url(&url))).await;
    }
    tokio::select! {
        _ = shutdown_signal() => {}
        _ = app.quit.notified() => {}
    }
    println!("{}", crate::tr!("cli.app.withdrawing"));
    app.shutdown().await;
    if app.restart_requested() {
        restart_process()?;
    }
    Ok(())
}

/// Dopo un riavvio: aspetta che il programma di prima abbia finito (al massimo mezzo minuto).
pub async fn wait_previous(data_dir: &Path) {
    for _ in 0..60 {
        let Some((addr, _)) = crate::web::saved_address(data_dir) else {
            return;
        };
        if tokio::net::TcpStream::connect(addr).await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Ctrl+C, oppure (su Linux) SIGTERM da systemd o kill.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn load_hash_cache(dir: &Path) -> Vec<CachedHash> {
    load_json_list(&dir.join(HASH_CACHE_FILE))
}

fn load_json_list<T: serde::de::DeserializeOwned>(path: &Path) -> Vec<T> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn load_announced(dir: &Path) -> Vec<Announced> {
    std::fs::read(dir.join(ANNOUNCED_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_announced(dir: &Path, list: &[Announced]) {
    if let Ok(b) = serde_json::to_vec_pretty(list) {
        let _ = std::fs::write(dir.join(ANNOUNCED_FILE), b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tentativi_sempre_piu_radi() {
        let min: Vec<u64> = (0..7).map(|w| retry_delay(w).as_secs() / 60).collect();
        assert_eq!(min, vec![10, 20, 40, 60, 60, 60, 60]);
    }

    #[test]
    fn nomi_sicuri() {
        assert_eq!(sanitize_name("a/b\\c:d*e?.mkv"), "a_b_c_d_e_.mkv");
        assert_eq!(sanitize_name("  ...  "), "download.bin");
        assert_eq!(sanitize_name("Città.mp3"), "Città.mp3");
        assert_eq!(sanitize_name("Film\u{202E}vkm.exe"), "Film_vkm.exe");
        assert_eq!(sanitize_name("con.txt"), "_con.txt");
        assert_eq!(sanitize_name("COM1"), "_COM1");
        assert_eq!(sanitize_name("console.txt"), "console.txt");
    }

    #[test]
    fn nomi_unici() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"x").unwrap();
        assert_eq!(
            unique_path(dir.path(), "f.txt"),
            dir.path().join("f (2).txt")
        );
        assert_eq!(unique_path(dir.path(), "g.txt"), dir.path().join("g.txt"));
    }
}

fn unhex32(s: &str) -> Option<Bytes32> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}
