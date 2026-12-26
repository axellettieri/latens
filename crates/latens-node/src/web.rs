//! Interfaccia web su localhost.
//!
//! Sicurezza: ascolta solo su 127.0.0.1; ogni chiamata all'API richiede il token casuale
//! generato all'avvio (passato nell'URL aperto dal tray, dopo il `#`, quindi mai inviato in rete);
//! l'header `Host` deve essere un nome locale, contro il DNS rebinding.

use std::sync::Arc;

use anyhow::Result;
use axum::{
    extract::{Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use iroh_blobs::Hash;
use serde::{Deserialize, Serialize};

use crate::{app::App, config::Config, session::hex};

const INDEX: &str = include_str!("web/index.html");
const FAVICON: &[u8] = include_bytes!("web/favicon.png");

#[derive(Clone)]
struct Ctx {
    app: Arc<App>,
    /// Token dell'API; cambia se qualcuno prova a riusare un codice monouso già consumato.
    token: Arc<std::sync::RwLock<String>>,
    /// Codici monouso già consumati di recente (per riconoscere chi arriva secondo).
    used: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
    /// Codici monouso per aprire l'interfaccia nel browser senza mettere il token sulla riga
    /// di comando (visibile ad altri utenti dello stesso computer): (codice, scadenza).
    boots: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
    addr: std::net::SocketAddr,
}

/// Durata di un codice monouso di apertura.
const BOOT_TTL: std::time::Duration = std::time::Duration::from_secs(120);

/// Scrive un file leggibile solo dal proprietario e dal suo gruppo (su Linux il servizio gira
/// come utente `latens`, e chi è nel gruppo `latens` può aprire l'interfaccia).
fn write_private(path: &std::path::Path, data: &[u8]) {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(path);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o640)
            .open(path)
        {
            let _ = f.write_all(data);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(path, data);
    }
}

/// File nella cartella dati con l'indirizzo dell'interfaccia e il token.
pub const GUI_URL_FILE: &str = "interfaccia.txt";

/// Indirizzo e token scritti dall'ultimo avvio.
pub fn saved_address(data_dir: &std::path::Path) -> Option<(std::net::SocketAddr, String)> {
    let url = std::fs::read_to_string(data_dir.join(GUI_URL_FILE)).ok()?;
    let (addr, token) = url.trim().strip_prefix("http://")?.split_once("/#t=")?;
    let addr: std::net::SocketAddr = addr.parse().ok()?;
    (addr.ip().is_loopback() && !token.is_empty()).then(|| (addr, token.to_string()))
}

/// Avvia il server e restituisce l'URL da aprire (con il token).
pub async fn serve(app: Arc<App>) -> Result<String> {
    let port = app.config.lock().unwrap().gui_port;
    // Dopo un riavvio chiesto dall'interfaccia: stesso indirizzo e stesso token, se si può.
    let before =
        std::env::var_os(crate::app::RESTARTED_ENV).and_then(|_| saved_address(&app.data_dir));
    let same = match &before {
        Some((addr, _)) => tokio::net::TcpListener::bind(addr).await.ok(),
        None => None,
    };
    let (listener, token) = match (same, before) {
        (Some(l), Some((_, token))) => (l, token),
        _ => (
            tokio::net::TcpListener::bind(("127.0.0.1", port)).await?,
            hex(&crate::data::random32()),
        ),
    };
    let addr = listener.local_addr()?;
    // L'indirizzo con il token anche su file (leggibile solo da chi usa la cartella dati):
    // serve a `latens diag` e a raggiungere l'interfaccia dei server senza leggere il log.
    write_private(
        &app.data_dir.join(GUI_URL_FILE),
        format!("http://{addr}/#t={token}").as_bytes(),
    );
    let ctx = Ctx {
        app,
        token: Arc::new(std::sync::RwLock::new(token.clone())),
        used: Default::default(),
        boots: Default::default(),
        addr,
    };

    let api = Router::new()
        .route("/status", get(status))
        .route("/search", get(search))
        .route("/search/cancel", post(cancel_search))
        .route("/downloads", get(downloads).post(add_download))
        .route("/downloads/remove", post(remove_download))
        .route("/downloads/retry", post(retry_download))
        .route("/downloads/open", post(open_download))
        .route("/downloads/report", post(report_download))
        .route("/shares", get(shares))
        .route("/folders", get(folders).post(add_folder))
        .route("/folders/remove", post(remove_folder))
        .route(
            "/shared-folders",
            get(shared_folders).post(add_shared_folder),
        )
        .route("/shared-folders/remove", post(remove_shared_folder))
        .route("/private", get(private_list).post(add_private))
        .route("/private/remove", post(remove_private))
        .route("/shares/rescan", post(rescan))
        .route("/review", get(review))
        .route("/debug", get(veilid_debug))
        .route("/quit", post(quit))
        .route("/autostart", get(get_autostart).post(set_autostart))
        .route("/review/name", post(review_name))
        .route("/review/ignore", post(review_ignore))
        .route("/config", get(get_config).post(set_config))
        .route("/relays", get(relays_view))
        .route("/servers", get(servers_view))
        .route("/lists", get(lists_view))
        .route("/lists/toggle", post(lists_toggle))
        .route("/lists/issuer", post(lists_add_issuer))
        .route("/lists/issuer/remove", post(lists_remove_issuer))
        .route(
            "/lists/import",
            post(lists_import).layer(axum::extract::DefaultBodyLimit::max(
                2 * crate::lists::MAX_LIST_BYTES + 1024,
            )),
        )
        .route("/i18n", get(i18n))
        .route("/pick", get(pick_available).post(pick))
        .route("/boot", post(new_boot))
        .layer(middleware::from_fn_with_state(ctx.clone(), require_token))
        // Senza token: scambia un codice monouso con il token.
        .route("/session", post(open_session));

    let router = Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route(
            "/favicon.png",
            get(|| async { ([(axum::http::header::CONTENT_TYPE, "image/png")], FAVICON) }),
        )
        .nest("/api", api)
        .layer(middleware::from_fn(local_host_only))
        .with_state(ctx);

    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(format!("http://{addr}/#t={token}"))
}

/// Rifiuta le richieste il cui `Host` non è un nome locale (protezione dal DNS rebinding).
async fn local_host_only(req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let name = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host);
    if matches!(name, "127.0.0.1" | "localhost" | "[::1]") {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            crate::tr!("cli.web.host_not_allowed"),
        )
            .into_response()
    }
}

/// Nuovo codice monouso per aprire l'interfaccia (chiede il token).
async fn new_boot(State(ctx): State<Ctx>) -> String {
    let code = hex(&crate::data::random32());
    let mut b = ctx.boots.lock().unwrap();
    let now = std::time::Instant::now();
    b.retain(|(_, until)| *until > now);
    while b.len() >= 16 {
        b.remove(0);
    }
    b.push((code.clone(), now + BOOT_TTL));
    code
}

/// Scambia un codice monouso (header `x-latens-boot`) con il token; il codice si consuma.
async fn open_session(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    let code = headers
        .get("x-latens-boot")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut b = ctx.boots.lock().unwrap();
    let now = std::time::Instant::now();
    b.retain(|(_, until)| *until > now);
    match b.iter().position(|(c, _)| !code.is_empty() && c == code) {
        Some(i) => {
            b.remove(i);
            drop(b);
            let mut used = ctx.used.lock().unwrap();
            used.retain(|(_, until)| *until > now);
            used.push((code.to_string(), now + BOOT_TTL));
            ctx.token.read().unwrap().clone().into_response()
        }
        None => {
            drop(b);
            // Un codice già consumato che torna: qualcun altro (un altro utente dello stesso
            // computer che l'ha letto dalla riga di comando del browser) l'ha usato per primo.
            // Si cambia il token, così anche quello che ha ottenuto non vale più.
            let reused =
                !code.is_empty() && ctx.used.lock().unwrap().iter().any(|(c, _)| c == code);
            if reused {
                let fresh = hex(&crate::data::random32());
                let addr = ctx.addr;
                *ctx.token.write().unwrap() = fresh.clone();
                write_private(
                    &ctx.app.data_dir.join(GUI_URL_FILE),
                    format!("http://{addr}/#t={fresh}").as_bytes(),
                );
                eprintln!("{}", crate::tr!("cli.web.token_rotated"));
            }
            (StatusCode::UNAUTHORIZED, crate::tr!("cli.web.bad_token")).into_response()
        }
    }
}

/// Indirizzo da aprire nel browser per l'interfaccia indicata in `gui_url` (con il token):
/// chiede al nodo un codice monouso e restituisce `http://…/#b=<codice>`. Il token resta nel
/// file privato e non passa sulla riga di comando del browser.
pub fn launch_url(gui_url: &str) -> String {
    use std::io::{Read, Write};
    let gui_url = gui_url.trim();
    let Some(rest) = gui_url.strip_prefix("http://") else {
        return gui_url.to_string();
    };
    let (addr, frag) = rest.split_once('/').unwrap_or((rest, ""));
    let base = format!("http://{addr}/");
    let Some(token) = frag.strip_prefix("#t=") else {
        return base;
    };
    let ask = || -> Option<String> {
        let sa: std::net::SocketAddr = addr.parse().ok()?;
        let mut s =
            std::net::TcpStream::connect_timeout(&sa, std::time::Duration::from_secs(2)).ok()?;
        s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok()?;
        let req = format!(
            "POST /api/boot HTTP/1.1\r\nHost: {addr}\r\nx-latens-token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).ok()?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).ok()?;
        if !resp.starts_with("HTTP/1.1 200") {
            return None;
        }
        let body = resp.split("\r\n\r\n").nth(1)?.trim();
        // Con il trasferimento a blocchi il corpo è preceduto dalla lunghezza in esadecimale.
        let code = body
            .lines()
            .find(|l| l.len() == 64 && l.bytes().all(|c| c.is_ascii_hexdigit()))?;
        Some(code.to_string())
    };
    match ask() {
        Some(code) => format!("{base}#b={code}"),
        None => base,
    }
}

async fn require_token(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    // Confronto a tempo costante (sugli hash, così conta anche la lunghezza).
    let ok = headers
        .get("x-latens-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|got| {
            let want = ctx.token.read().unwrap();
            blake3::hash(got.as_bytes()) == blake3::hash(want.as_bytes())
        });
    if ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, crate::tr!("cli.web.bad_token")).into_response()
    }
}

fn err(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

#[derive(Serialize)]
struct StatusView {
    /// Da quanto è acceso: dopo un riavvio la pagina capisce così che è quello nuovo.
    uptime_ms: u64,
    version: &'static str,
    network: String,
    network_ready: bool,
    pseudonym: String,
    reach: Option<crate::upnp::Reachability>,
    relay: crate::app::RelayState,
    relays_known: usize,
    relays_directory: usize,
    /// Relay nuovi verificati che aspettano fuori dalla quota.
    relays_waiting: usize,
    /// Identità del relay integrato (per fissarlo come relay di avvio su altri nodi).
    relay_id: Option<String>,
    veilid_port: u16,
    tokens: (usize, usize),
    issuers_known: usize,
    relays_skipped: usize,
    reputation: (usize, usize, usize),
    uploads: (usize, usize, usize, usize),
    veilid_traffic: Option<crate::control::VeilidTraffic>,
    shares: usize,
    catalog: crate::app::feed_sync::CatalogStatus,
    now: u64,
    /// Contenuti (file e cartelle) annunciati con successo nel catalogo.
    announced: usize,
    downloads_active: usize,
    warnings: Vec<String>,
}

#[derive(Deserialize)]
struct LangQuery {
    lang: Option<String>,
}

#[derive(Serialize)]
struct I18nView {
    /// Lingua in uso.
    lang: &'static str,
    /// Lingua scelta nelle impostazioni (`None` = automatica).
    chosen: Option<String>,
    languages: Vec<(&'static str, &'static str)>,
    strings: std::collections::HashMap<String, String>,
}

/// Testi della GUI nella lingua in uso.
async fn i18n(State(ctx): State<Ctx>, Query(q): Query<LangQuery>) -> Json<I18nView> {
    let chosen = ctx.app.config.lock().unwrap().language.clone();
    let lang = q
        .lang
        .as_deref()
        .and_then(crate::i18n::supported)
        .unwrap_or_else(crate::i18n::current);
    Json(I18nView {
        lang,
        chosen,
        languages: crate::i18n::LANGUAGES.iter().map(|l| (l.0, l.1)).collect(),
        strings: crate::i18n::gui_strings(lang),
    })
}

#[derive(Deserialize)]
struct PickBody {
    kind: String,
}

/// La finestra di scelta di file e cartelle c'è solo dove l'app ha un desktop (Windows).
async fn pick_available() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "available": cfg!(windows) }))
}

/// Apre la finestra nativa di scelta, sul computer dove gira Latens (la GUI è solo locale).
async fn pick(Json(b): Json<PickBody>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    #[cfg(windows)]
    {
        let folder = b.kind != "file";
        let title = if folder {
            crate::tr!("cli.pick.folder")
        } else {
            crate::tr!("cli.pick.file")
        };
        let path = tokio::task::spawn_blocking(move || {
            // La finestra deve comparire davanti al browser.
            crate::foreground::Guard::new().release_after(std::time::Duration::from_millis(800));
            let d = rfd::FileDialog::new().set_title(title);
            if folder {
                d.pick_folder()
            } else {
                d.pick_file()
            }
        })
        .await
        .map_err(err)?;
        Ok(Json(
            serde_json::json!({ "path": path.map(|p| p.display().to_string()) }),
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = b.kind;
        Err((
            StatusCode::NOT_IMPLEMENTED,
            crate::tr!("cli.pick.unavailable"),
        ))
    }
}

async fn status(State(ctx): State<Ctx>) -> Json<StatusView> {
    let app = &ctx.app;
    let cfg = app.config.lock().unwrap().clone();
    let mut warnings = Vec::new();
    let relays_known = app.relays.current().len();
    if relays_known == 0 {
        // Nei primi minuti i relay arrivano ancora dalla rete: non è un problema.
        if app.started_at.elapsed() < std::time::Duration::from_secs(180) {
            warnings.push(crate::tr!("cli.web.searching_relays"));
        } else {
            warnings.push(crate::tr!("cli.web.warn_no_relay"));
        }
    }
    warnings.extend(app.relays.alarms());
    if app.relays.seeds_len() == 0 {
        // Senza relay di avvio un nodo senza storia conosce solo l'indice condiviso.
        warnings.push(crate::tr!("cli.relays.no_seeds"));
    }
    if cfg.veilid_port == 0 {
        warnings.push(crate::tr!("cli.web.warn_random_port"));
    }
    if cfg.shared_folders.is_empty() {
        warnings.push(crate::tr!("cli.web.warn_no_shared"));
    }
    let downloads_active = app
        .download_views()
        .iter()
        .filter(|d| {
            !matches!(
                d.state,
                crate::app::DlState::Completato | crate::app::DlState::Errore
            )
        })
        .count();
    Json(StatusView {
        uptime_ms: app.started_at.elapsed().as_millis() as u64,
        version: env!("CARGO_PKG_VERSION"),
        network: app.net_status.lock().unwrap().clone(),
        network_ready: app.control.get().is_some(),
        pseudonym: app.pseudonym(),
        reach: app.reach.lock().unwrap().clone(),
        relay: app.relay.lock().unwrap().clone(),
        relays_known,
        relays_directory: app.relays.verified_len(),
        relays_waiting: app.relays.waiting(),
        relay_id: app.relay_id.get().cloned(),
        veilid_port: app.config.lock().unwrap().veilid_port,
        tokens: app.wallet.count(),
        issuers_known: app.relays.verifier.known_issuers(),
        relays_skipped: app.relays.skipped(),
        reputation: app.reputation.summary(),
        uploads: app.slots.status(),
        veilid_traffic: app.control.get().and_then(|c| c.traffic()),
        shares: app.shares.lock().unwrap().len(),
        catalog: app.catalog_status.lock().unwrap().clone(),
        now: crate::app::now_secs(),
        announced: app.feed_entries(),
        downloads_active,
        warnings,
    })
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
}

#[derive(Serialize)]
struct HitView {
    hash: String,
    kind: &'static str,
    name: String,
    size: u64,
    sources: u64,
    /// Percentuale di fonti il cui nome contiene le parole cercate.
    confidence: u8,
    verdict: crate::reputation::Verdict,
    /// SHA-256 dichiarato, in esadecimale.
    sha256: Option<String>,
    /// Bollini (lista di un ente, protetta) dei segni con il filtro spento.
    marks: Vec<crate::app::lists_sync::Mark>,
}

#[derive(Serialize)]
struct SearchView {
    hits: Vec<HitView>,
    /// Risultati nascosti dai filtri attivi.
    hidden: usize,
}

/// Una ricerca è in corso (solo allora `cancel` interrompe il database: l'interruzione
/// fermerebbe qualsiasi istruzione in corso sulla stessa connessione).
static SEARCHING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

async fn cancel_search(State(ctx): State<Ctx>) -> StatusCode {
    if SEARCHING.load(std::sync::atomic::Ordering::SeqCst) {
        ctx.app.catalog_interrupt.interrupt();
    }
    StatusCode::NO_CONTENT
}

async fn search(
    State(ctx): State<Ctx>,
    Query(q): Query<SearchQuery>,
) -> Result<Json<SearchView>, (StatusCode, String)> {
    // Fuori dai thread del server web (la ricerca può durare), interrompibile da
    // `/search/cancel`.
    let app = ctx.app.clone();
    let query = q.q.clone();
    let (hits, hidden) = tokio::task::spawn_blocking(move || {
        SEARCHING.store(true, std::sync::atomic::Ordering::SeqCst);
        let r = app.search(&query);
        SEARCHING.store(false, std::sync::atomic::Ordering::SeqCst);
        r
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    Ok(Json(SearchView {
        hidden,
        hits: hits
            .into_iter()
            .map(|(h, verdict, marks)| HitView {
                hash: hex(&h.hash),
                kind: if h.kind == 1 { "cartella" } else { "file" },
                name: h.name,
                size: h.size,
                sources: h.sources,
                confidence: h.confidence,
                verdict,
                sha256: h.sha256.map(|s| hex(&s)),
                marks,
            })
            .collect(),
    }))
}

#[derive(Deserialize)]
struct ReportBody {
    hash: String,
    #[serde(default = "yes")]
    reported: bool,
}

fn yes() -> bool {
    true
}

async fn report_download(
    State(ctx): State<Ctx>,
    Json(b): Json<ReportBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    let hash: iroh_blobs::Hash = b
        .hash
        .parse()
        .map_err(|_| err(crate::tr!("cli.web.bad_hash")))?;
    ctx.app.report_download(hash, b.reported).map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn downloads(State(ctx): State<Ctx>) -> Json<Vec<crate::app::DownloadView>> {
    Json(ctx.app.download_views())
}

#[derive(Deserialize)]
struct NewDownload {
    #[serde(default)]
    hash: String,
    #[serde(default)]
    name: String,
    /// "file" o "cartella", dai risultati di ricerca.
    #[serde(default)]
    kind: String,
    /// SHA-256 cercato dall'utente, se la ricerca era per SHA-256.
    #[serde(default)]
    sha256: String,
    /// Codice di una condivisione privata, in alternativa a hash e nome.
    #[serde(default)]
    code: String,
}

async fn add_download(
    State(ctx): State<Ctx>,
    Json(d): Json<NewDownload>,
) -> Result<StatusCode, (StatusCode, String)> {
    if !d.code.trim().is_empty() {
        ctx.app.enqueue_code(&d.code).map_err(err)?;
        return Ok(StatusCode::ACCEPTED);
    }
    let hash: Hash = d.hash.parse().map_err(err)?;
    if let Some(why) = ctx.app.download_blocked(hash.as_bytes()) {
        return Err((StatusCode::FORBIDDEN, why));
    }
    let kind = if d.kind == "cartella" {
        crate::app::DlKind::Folder
    } else {
        crate::app::DlKind::File
    };
    let wanted = crate::catalog_db::parse_hash_query(&d.sha256);
    ctx.app.enqueue_checked(hash, d.name, kind, wanted);
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct HashBody {
    hash: String,
}

async fn remove_download(
    State(ctx): State<Ctx>,
    Json(b): Json<HashBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .remove_download(b.hash.parse().map_err(err)?)
        .map_err(err)?;
    Ok(StatusCode::OK)
}

async fn retry_download(
    State(ctx): State<Ctx>,
    Json(b): Json<HashBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .retry_download(b.hash.parse().map_err(err)?)
        .map_err(err)?;
    Ok(StatusCode::ACCEPTED)
}

async fn open_download(
    State(ctx): State<Ctx>,
    Json(b): Json<HashBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .open_download_folder(b.hash.parse().map_err(err)?)
        .map_err(err)?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
struct PathBody {
    path: String,
}

async fn folders(State(ctx): State<Ctx>) -> Json<Vec<crate::app::FolderInfo>> {
    Json(ctx.app.folders.lock().unwrap().values().cloned().collect())
}

async fn add_folder(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .publish_folder(b.path.trim().trim_matches('"').into())
        .map_err(err)?;
    Ok(StatusCode::ACCEPTED)
}

async fn remove_folder(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .unpublish_folder(std::path::Path::new(b.path.trim()))
        .map_err(err)?;
    Ok(StatusCode::OK)
}

async fn shared_folders(State(ctx): State<Ctx>) -> Json<Vec<crate::app::SharedFolderView>> {
    Json(ctx.app.shared_folders())
}

async fn add_shared_folder(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .add_shared_folder(b.path.trim().trim_matches('"').into())
        .map_err(err)?;
    Ok(StatusCode::ACCEPTED)
}

async fn remove_shared_folder(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .remove_shared_folder(std::path::Path::new(b.path.trim()))
        .map_err(err)?;
    Ok(StatusCode::OK)
}

#[derive(Serialize)]
struct PrivateView {
    name: String,
    source: String,
    size: u64,
    code: String,
    hash: String,
}

async fn private_list(State(ctx): State<Ctx>) -> Json<Vec<PrivateView>> {
    Json(
        ctx.app
            .private
            .lock()
            .unwrap()
            .iter()
            .map(|p| PrivateView {
                name: p.name.clone(),
                source: p.source.clone(),
                size: p.size,
                code: p.code.clone(),
                hash: p.share_code().map(|c| hex(&c.hash)).unwrap_or_default(),
            })
            .collect(),
    )
}

async fn add_private(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<Json<PrivateView>, (StatusCode, String)> {
    let p = ctx
        .app
        .share_private(b.path.trim().trim_matches('"').into())
        .await
        .map_err(err)?;
    Ok(Json(PrivateView {
        hash: p.share_code().map(|c| hex(&c.hash)).unwrap_or_default(),
        name: p.name,
        source: p.source,
        size: p.size,
        code: p.code,
    }))
}

async fn remove_private(
    State(ctx): State<Ctx>,
    Json(b): Json<HashBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app
        .stop_private(b.hash.parse().map_err(err)?)
        .map_err(err)?;
    Ok(StatusCode::OK)
}

async fn shares(State(ctx): State<Ctx>) -> Json<Vec<crate::app::ShareInfo>> {
    Json(ctx.app.shares_view())
}

/// "Chiudi Latens": il processo esce dopo aver risposto (e dopo la chiusura ordinata).
async fn quit(State(ctx): State<Ctx>) -> StatusCode {
    let app = ctx.app.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        app.quit.notify_one();
    });
    StatusCode::OK
}

async fn get_autostart() -> Json<crate::autostart::State> {
    Json(crate::autostart::state())
}

#[derive(Deserialize)]
struct AutostartBody {
    on: bool,
}

async fn set_autostart(
    Json(b): Json<AutostartBody>,
) -> Result<Json<crate::autostart::State>, (StatusCode, String)> {
    crate::autostart::set(b.on).map_err(err)?;
    Ok(Json(crate::autostart::state()))
}

#[derive(Deserialize)]
struct DebugQuery {
    cmd: String,
}

/// Diagnostica della rete dei messaggi (solo su localhost, con il token come tutto il resto).
async fn veilid_debug(
    State(ctx): State<Ctx>,
    Query(q): Query<DebugQuery>,
) -> Result<String, (StatusCode, String)> {
    let Some(c) = ctx.app.control.get() else {
        return Ok(crate::tr!("cli.web.not_ready_yet"));
    };
    c.debug(&q.cmd).await.map_err(err)
}

async fn review(State(ctx): State<Ctx>) -> Json<crate::app::review::ReviewView> {
    Json(ctx.app.review_view())
}

#[derive(Deserialize)]
struct ReviewName {
    hash: String,
    name: String,
}

async fn review_name(
    State(ctx): State<Ctx>,
    Json(b): Json<ReviewName>,
) -> Result<StatusCode, (StatusCode, String)> {
    let hash: Hash = b.hash.parse().map_err(err)?;
    ctx.app
        .set_release_name(&hash.to_hex().to_string(), &b.name)
        .map_err(err)?;
    Ok(StatusCode::OK)
}

async fn review_ignore(
    State(ctx): State<Ctx>,
    Json(b): Json<PathBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    ctx.app.ignore_pack(b.path.trim().into()).map_err(err)?;
    Ok(StatusCode::OK)
}

async fn rescan(State(ctx): State<Ctx>) -> StatusCode {
    ctx.app.rescan_now();
    StatusCode::ACCEPTED
}

async fn get_config(State(ctx): State<Ctx>) -> Json<Config> {
    Json(ctx.app.config.lock().unwrap().clone())
}

/// La configurazione salvata; `restarting` = per applicarla il programma sta ripartendo.
#[derive(Serialize)]
struct SavedConfig {
    #[serde(flatten)]
    config: Config,
    restarting: bool,
}

/// Salva le impostazioni e le mette in vigore subito.
async fn set_config(
    State(ctx): State<Ctx>,
    Json(mut cfg): Json<Config>,
) -> Result<Json<SavedConfig>, (StatusCode, String)> {
    // Cartelle condivise e pubblicate si gestiscono dalla scheda Condivisi, non da qui.
    {
        let cur = ctx.app.config.lock().unwrap();
        cfg.published_folders = cur.published_folders.clone();
        cfg.shared_folders = cur.shared_folders.clone();
        // Impostazioni dei server, che l'interfaccia non mostra.
        cfg.bootstrap_server = cur.bootstrap_server;
        cfg.bootstrap_records = cur.bootstrap_records.clone();
        cfg.relay_seeds = cur.relay_seeds.clone();
        // Enti e liste si gestiscono dal riquadro delle liste.
        cfg.list_issuers = cur.list_issuers.clone();
        cfg.disabled_lists = cur.disabled_lists.clone();
    }
    cfg.servers = crate::servers::to_config(cfg.servers.as_deref().unwrap_or_default())
        .map_err(|line| err(crate::tr!("cli.web.bad_server", line)))?;
    cfg.sanitize();
    cfg.save(&ctx.app.data_dir).map_err(err)?;
    let old = std::mem::replace(&mut *ctx.app.config.lock().unwrap(), cfg.clone());
    let restarting = ctx.app.apply_config(&old, &cfg);
    ctx.app.apply_lists();
    if restarting {
        // Dopo aver risposto al browser.
        let app = ctx.app.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            app.request_restart();
        });
    }
    Ok(Json(SavedConfig {
        config: cfg,
        restarting,
    }))
}

/// Elenco predefinito dei server di ingresso, e le righe di questo nodo se ne fa parte.
#[derive(Serialize)]
struct ServersView {
    defaults: Vec<String>,
    mine: Vec<String>,
}

async fn servers_view(State(ctx): State<Ctx>) -> Json<ServersView> {
    Json(ServersView {
        defaults: crate::servers::defaults(),
        mine: ctx.app.own_server_lines(),
    })
}

/// La rubrica dei relay: lista di lavoro e conteggi (diagnostica e banco di prova).
#[derive(Serialize)]
struct RelaysView {
    /// Relay usati ora nelle trattative.
    working: Vec<String>,
    /// Di cui anziani.
    seniors: usize,
    /// Relay nuovi verificati fuori dalla quota.
    waiting: usize,
    /// Relay in memoria che rispondono ora.
    verified: usize,
    /// Relay in memoria, compresi quelli che ora non rispondono.
    remembered: usize,
    /// Relay di avvio configurati.
    seeds: usize,
}

async fn relays_view(State(ctx): State<Ctx>) -> Json<RelaysView> {
    let r = &ctx.app.relays;
    Json(RelaysView {
        working: r.current(),
        seniors: r.seniors(),
        waiting: r.waiting(),
        verified: r.verified_len(),
        remembered: r.remembered_len(),
        seeds: r.seeds_len(),
    })
}

async fn lists_view(State(ctx): State<Ctx>) -> Json<Vec<crate::lists::IssuerView>> {
    Json(ctx.app.issuers_view())
}

#[derive(Deserialize)]
struct ListToggle {
    key: String,
    enabled: bool,
}

/// Cambia la configurazione e riapplica liste e filtri.
fn update_config(ctx: &Ctx, f: impl FnOnce(&mut Config)) -> Result<(), (StatusCode, String)> {
    {
        let mut c = ctx.app.config.lock().unwrap();
        f(&mut c);
        c.save(&ctx.app.data_dir).map_err(err)?;
    }
    ctx.app.apply_lists();
    Ok(())
}

async fn lists_toggle(
    State(ctx): State<Ctx>,
    Json(b): Json<ListToggle>,
) -> Result<StatusCode, (StatusCode, String)> {
    let key =
        crate::lists::parse_key(&b.key).ok_or_else(|| err(crate::tr!("cli.lists.bad_key")))?;
    let hex = crate::lists::hex(&key);
    update_config(&ctx, |c| {
        c.disabled_lists.retain(|d| !d.eq_ignore_ascii_case(&hex));
        if !b.enabled {
            c.disabled_lists.push(hex.clone());
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct IssuerBody {
    key: String,
    #[serde(default)]
    name: String,
}

async fn lists_add_issuer(
    State(ctx): State<Ctx>,
    Json(b): Json<IssuerBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    let key =
        crate::lists::parse_key(&b.key).ok_or_else(|| err(crate::tr!("cli.lists.bad_key")))?;
    let name: String = b
        .name
        .trim()
        .chars()
        .take(crate::lists::MAX_LIST_NAME)
        .collect();
    if name.is_empty() {
        return Err(err(crate::tr!("cli.lists.need_name")));
    }
    let hex = crate::lists::hex(&key);
    update_config(&ctx, |c| {
        c.list_issuers.retain(|i| !i.key.eq_ignore_ascii_case(&hex));
        c.list_issuers.push(crate::config::ListIssuer {
            key: hex.clone(),
            name,
        });
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn lists_remove_issuer(
    State(ctx): State<Ctx>,
    Json(b): Json<IssuerBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    update_config(&ctx, |c| {
        c.list_issuers
            .retain(|i| !i.key.eq_ignore_ascii_case(b.key.trim()))
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ListImport {
    /// La lista in esadecimale.
    data: String,
}

async fn lists_import(
    State(ctx): State<Ctx>,
    Json(b): Json<ListImport>,
) -> Result<StatusCode, (StatusCode, String)> {
    let s = b.data.trim();
    if s.len() % 2 != 0 || s.len() > 2 * crate::lists::MAX_LIST_BYTES {
        return Err(err(crate::tr!("cli.lists.bad_file")));
    }
    let bytes: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<_, _>>()
        .map_err(|_| err(crate::tr!("cli.lists.bad_file")))?;
    ctx.app.import_list(&bytes).await.map_err(err)?;
    Ok(StatusCode::NO_CONTENT)
}
