//! L'applicazione: un nodo sempre acceso che condivide le cartelle scelte, scarica in coda,
//! fa da relay se può, e si comanda dall'interfaccia web su localhost.

use std::{
    collections::{BTreeMap, HashSet},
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
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;

use crate::{
    catalog::{self, Identity},
    config::Config,
    control::{Control, VeilidControl, VeilidSettings},
    data,
    session::{fetch, hex, FetchOptions, Progress, Provider},
    upnp::{self, Reachability},
};

/// Ogni quanto si riscandiscono le cartelle condivise.
const RESCAN_EVERY: Duration = Duration::from_secs(10 * 60);
/// Ogni quanto si riannunciano i file nel catalogo.
const REANNOUNCE_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Ogni quanto si rinnova la porta sul router (il lease UPnP dura 2 ore).
const UPNP_RENEW_EVERY: Duration = Duration::from_secs(3600);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Debug, Clone, Serialize)]
pub struct ShareInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
    pub hash: Option<String>,
    pub state: String,
    #[serde(skip)]
    pub modified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DlState {
    Attesa,
    Cerca,
    Scarica,
    Completato,
    Errore,
}

pub struct Download {
    pub hash: Hash,
    pub name: String,
    pub state: DlState,
    pub progress: Arc<Progress>,
    pub error: Option<String>,
    pub path: Option<PathBuf>,
    pub added: u64,
}

#[derive(Serialize)]
pub struct DownloadView {
    pub hash: String,
    pub name: String,
    pub state: DlState,
    pub pieces_done: usize,
    pub pieces_total: usize,
    pub bytes: u64,
    pub sources: usize,
    pub error: Option<String>,
    pub path: Option<String>,
}

/// Download da riprendere al prossimo avvio.
#[derive(Serialize, Deserialize)]
struct SavedDownload {
    hash: String,
    name: String,
    done: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RelayState {
    pub running: bool,
    pub url: Option<String>,
    pub note: String,
}

pub struct App {
    pub data_dir: PathBuf,
    pub config: Mutex<Config>,
    pub store: Store,
    _fs: FsStore,
    pub control: OnceCell<Control>,
    pub net_status: Mutex<String>,
    identity: Arc<Identity>,
    pub shares: Mutex<BTreeMap<PathBuf, ShareInfo>>,
    provided: Mutex<HashSet<Hash>>,
    pub downloads: Mutex<Vec<Download>>,
    pub reach: Mutex<Option<Reachability>>,
    pub relay: Mutex<RelayState>,
    relay_server: Mutex<Option<iroh_relay::server::Server>>,
}

impl App {
    pub async fn start(data_dir: PathBuf) -> Result<Arc<App>> {
        std::fs::create_dir_all(&data_dir)?;
        let config = Config::load_or_default(&data_dir)?;
        config.save(&data_dir)?;
        let fs = FsStore::load(data_dir.join("blobs")).await?;
        let identity = Arc::new(Identity::load_or_create(&data_dir)?);
        let app = Arc::new(App {
            data_dir,
            config: Mutex::new(config),
            store: (*fs).clone(),
            _fs: fs,
            control: OnceCell::new(),
            net_status: Mutex::new("collegamento alla rete dei messaggi...".into()),
            identity,
            shares: Mutex::new(BTreeMap::new()),
            provided: Mutex::new(HashSet::new()),
            downloads: Mutex::new(Vec::new()),
            reach: Mutex::new(None),
            relay: Mutex::new(RelayState { note: "verifica della raggiungibilità...".into(), ..Default::default() }),
            relay_server: Mutex::new(None),
        });

        tokio::spawn(app.clone().connect());
        tokio::spawn(app.clone().share_loop());
        tokio::spawn(app.clone().reachability_loop());
        Ok(app)
    }

    pub fn pseudonym(&self) -> String {
        hex(&self.identity.public()[..6])
    }

    async fn connect(self: Arc<Self>) {
        let (network_key, bootstrap) = {
            let c = self.config.lock().unwrap();
            (c.network_key.clone(), c.bootstrap.clone())
        };
        let public = network_key.is_none();
        match VeilidControl::start(&self.data_dir.join("veilid"), VeilidSettings { network_key, bootstrap }).await {
            Ok(c) => {
                let _ = self.control.set(Control::Veilid(c));
                *self.net_status.lock().unwrap() = if public {
                    "pronta (rete Veilid pubblica: solo per prove)".into()
                } else {
                    "pronta (rete privata Latens)".into()
                };
                self.resume_downloads();
            }
            Err(e) => *self.net_status.lock().unwrap() = format!("errore: {e:#}"),
        }
    }

    // -----------------------------------------------------------------------
    // Raggiungibilità e relay integrato
    // -----------------------------------------------------------------------

    async fn reachability_loop(self: Arc<Self>) {
        loop {
            let (port, limit, manual_url) = {
                let c = self.config.lock().unwrap();
                (c.relay_port, c.relay_limit_mbit, c.relay_public_url.clone())
            };
            let r = upnp::check_and_map(port).await;
            let public_url = manual_url.or_else(|| match (r.status, r.external_ipv4) {
                (upnp::Status::Verde, Some(ip)) => Some(format!("http://{ip}:{port}")),
                _ => None,
            });
            *self.reach.lock().unwrap() = Some(r);

            let running = self.relay_server.lock().unwrap().is_some();
            if !running {
                if let Some(url) = public_url {
                    let bps = limit.saturating_mul(1_000_000 / 8);
                    match data::spawn_relay(([0, 0, 0, 0], port).into(), Some(url.clone()), Some(bps)).await {
                        Ok((server, url)) => {
                            *self.relay_server.lock().unwrap() = Some(server);
                            *self.relay.lock().unwrap() = RelayState {
                                running: true,
                                url: Some(url.to_string()),
                                note: format!("relay attivo, massimo {limit} Mbit/s per client"),
                            };
                        }
                        Err(e) => {
                            *self.relay.lock().unwrap() =
                                RelayState { running: false, url: None, note: format!("relay non avviato: {e:#}") };
                        }
                    }
                } else {
                    *self.relay.lock().unwrap() = RelayState {
                        running: false,
                        url: None,
                        note: "nessun ingresso dall'esterno: il nodo partecipa solo alla rete dei messaggi".into(),
                    };
                }
            }
            tokio::time::sleep(UPNP_RENEW_EVERY).await;
        }
    }

    // -----------------------------------------------------------------------
    // Condivisione
    // -----------------------------------------------------------------------

    async fn share_loop(self: Arc<Self>) {
        loop {
            self.scan_shares().await;
            tokio::time::sleep(RESCAN_EVERY).await;
        }
    }

    /// Avvia una riscansione subito (dall'interfaccia).
    pub fn rescan_now(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move { me.scan_shares().await });
    }

    async fn scan_shares(self: &Arc<Self>) {
        let folders = self.config.lock().unwrap().shared_folders.clone();
        let mut files = Vec::new();
        for f in &folders {
            collect_files(f, &mut files, 0);
        }
        for (path, size, modified) in files {
            let known = self.shares.lock().unwrap().get(&path).map(|s| (s.size, s.modified, s.hash.is_some()));
            if known == Some((size, modified, true)) {
                continue;
            }
            let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            self.shares.lock().unwrap().insert(
                path.clone(),
                ShareInfo { path: path.display().to_string(), name: name.clone(), size, hash: None, state: "calcolo hash".into(), modified },
            );
            // Riferimento al file nella sua posizione: nessuna copia, niente spazio raddoppiato.
            let added = self
                .store
                .blobs()
                .add_path_with_opts(AddPathOptions { path: path.clone(), format: BlobFormat::Raw, mode: ImportMode::TryReference })
                .await;
            let mut shares = self.shares.lock().unwrap();
            let Some(info) = shares.get_mut(&path) else { continue };
            match added {
                Ok(tag) => {
                    info.hash = Some(tag.hash.to_hex().to_string());
                    info.state = "condiviso".into();
                    drop(shares);
                    self.provide(tag.hash, size, name);
                }
                Err(e) => info.state = format!("errore: {e}"),
            }
        }
    }

    /// Annuncia il file nel catalogo e risponde alle richieste, una volta per hash.
    fn provide(self: &Arc<Self>, hash: Hash, size: u64, name: String) {
        if !self.provided.lock().unwrap().insert(hash) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            // L'hash si calcola subito; l'annuncio parte quando la rete dei messaggi è pronta.
            let control = loop {
                if let Some(c) = me.control.get() {
                    break c.clone();
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            };
            let relays = me.config.lock().unwrap().relays.clone();
            let provider = Arc::new(Provider { control: control.clone(), store: me.store.clone(), relays, hash, size });
            tokio::spawn(provider.serve());
            let identity = me.identity.clone();
            loop {
                let _ = catalog::publish(&control, &identity, *hash.as_bytes(), size, &name, &[]).await;
                tokio::time::sleep(REANNOUNCE_EVERY).await;
            }
        });
    }

    // -----------------------------------------------------------------------
    // Download
    // -----------------------------------------------------------------------

    pub fn enqueue(self: &Arc<Self>, hash: Hash, name: String) {
        {
            let mut dl = self.downloads.lock().unwrap();
            if dl.iter().any(|d| d.hash == hash && d.state != DlState::Errore) {
                return;
            }
            dl.retain(|d| d.hash != hash);
            dl.push(Download {
                hash,
                name: name.clone(),
                state: DlState::Attesa,
                progress: Arc::new(Progress::default()),
                error: None,
                path: None,
                added: now(),
            });
        }
        self.save_downloads();
        let me = self.clone();
        tokio::spawn(async move { me.run_download(hash, name).await });
    }

    async fn run_download(self: Arc<Self>, hash: Hash, name: String) {
        // Aspetta che la rete dei messaggi sia pronta.
        let control = loop {
            if let Some(c) = self.control.get() {
                break c.clone();
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        let (relays, max_sources, folder) = {
            let c = self.config.lock().unwrap();
            (c.relays.clone(), c.max_sources, c.download_folder.clone())
        };
        let progress = self.set_state(hash, DlState::Cerca, None);
        let opts = FetchOptions { max_sources, max_rounds: 5 };
        let result: Result<PathBuf> = async {
            anyhow::ensure!(!relays.is_empty(), "nessun relay configurato nelle impostazioni");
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
            let res = fetch(&control, &self.store, &relays, hash, &opts, p).await;
            watcher.abort();
            res?;
            if folder.is_file() {
                anyhow::bail!(
                    "la cartella dei download {} esiste già come file: rinomina quel file o scegli un'altra cartella nelle impostazioni, poi premi Riprova",
                    folder.display()
                );
            }
            std::fs::create_dir_all(&folder).with_context(|| format!("creazione {}", folder.display()))?;
            let out = unique_path(&folder, &sanitize_name(&name));
            self.store.blobs().export(hash, &out).await?;
            Ok(out)
        }
        .await;
        match result {
            Ok(out) => {
                if let Some(d) = self.downloads.lock().unwrap().iter_mut().find(|d| d.hash == hash) {
                    d.state = DlState::Completato;
                    d.path = Some(out);
                }
            }
            Err(e) => {
                self.set_state(hash, DlState::Errore, Some(format!("{e:#}")));
            }
        }
        self.save_downloads();
    }

    fn progress_of(&self, hash: Hash) -> Option<Arc<Progress>> {
        self.downloads.lock().unwrap().iter().find(|d| d.hash == hash).map(|d| d.progress.clone())
    }

    fn set_state(&self, hash: Hash, state: DlState, error: Option<String>) -> Arc<Progress> {
        let mut dl = self.downloads.lock().unwrap();
        let d = dl.iter_mut().find(|d| d.hash == hash).expect("download presente");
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
                name: d.name.clone(),
                state: d.state.clone(),
                pieces_done: d.progress.pieces_done.load(Ordering::Relaxed),
                pieces_total: d.progress.pieces_total.load(Ordering::Relaxed),
                bytes: d.progress.bytes.load(Ordering::Relaxed),
                sources: d.progress.active_sources.load(Ordering::Relaxed),
                error: d.error.clone(),
                path: d.path.as_ref().map(|p| p.display().to_string()),
            })
            .collect();
        v.reverse();
        v
    }

    fn save_downloads(&self) {
        let saved: Vec<SavedDownload> = self
            .downloads
            .lock()
            .unwrap()
            .iter()
            .map(|d| SavedDownload { hash: d.hash.to_hex().to_string(), name: d.name.clone(), done: d.state == DlState::Completato })
            .collect();
        if let Ok(json) = serde_json::to_vec_pretty(&saved) {
            let _ = std::fs::write(self.data_dir.join("downloads.json"), json);
        }
    }

    /// Riprende i download non completati all'avvio precedente (i pezzi già presi restano nello store).
    fn resume_downloads(self: &Arc<Self>) {
        let Ok(bytes) = std::fs::read(self.data_dir.join("downloads.json")) else { return };
        let Ok(saved) = serde_json::from_slice::<Vec<SavedDownload>>(&bytes) else { return };
        for s in saved {
            let Ok(hash) = s.hash.parse::<Hash>() else { continue };
            if s.done {
                self.downloads.lock().unwrap().push(Download {
                    hash,
                    name: s.name,
                    state: DlState::Completato,
                    progress: Arc::new(Progress::default()),
                    error: None,
                    path: None,
                    added: 0,
                });
            } else {
                self.enqueue(hash, s.name);
            }
        }
    }
}

/// Raccoglie i file di una cartella (e sottocartelle, fino a 16 livelli), saltando i nascosti.
fn collect_files(dir: &Path, out: &mut Vec<(PathBuf, u64, u64)>, depth: usize) {
    if depth > 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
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
        .map(|c| if c.is_control() || r#"<>:"/\|?*"#.contains(c) { '_' } else { c })
        .collect();
    let cleaned = cleaned.trim().trim_matches('.').trim();
    let cleaned: String = cleaned.chars().take(200).collect();
    if cleaned.is_empty() {
        "download.bin".into()
    } else {
        cleaned
    }
}

/// `nome.ext`, poi `nome (2).ext`, `nome (3).ext`... se esiste già.
fn unique_path(folder: &Path, name: &str) -> PathBuf {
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

/// Avvia app e interfaccia web, apre il browser (se non headless) e resta in esecuzione.
pub async fn run_blocking_web(data_dir: PathBuf, headless: bool) -> Result<()> {
    let app = App::start(data_dir).await?;
    let url = crate::web::serve(app).await?;
    println!("interfaccia: {url}");
    if !headless {
        let _ = open::that(&url);
    }
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomi_sicuri() {
        assert_eq!(sanitize_name("a/b\\c:d*e?.mkv"), "a_b_c_d_e_.mkv");
        assert_eq!(sanitize_name("  ...  "), "download.bin");
        assert_eq!(sanitize_name("Città.mp3"), "Città.mp3");
    }

    #[test]
    fn nomi_unici() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f.txt"), b"x").unwrap();
        assert_eq!(unique_path(dir.path(), "f.txt"), dir.path().join("f (2).txt"));
        assert_eq!(unique_path(dir.path(), "g.txt"), dir.path().join("g.txt"));
    }
}
