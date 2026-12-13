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
    token: String,
}

/// Avvia il server e restituisce l'URL da aprire (con il token).
pub async fn serve(app: Arc<App>) -> Result<String> {
    let port = app.config.lock().unwrap().gui_port;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;
    let token = hex(&crate::data::random32());
    let ctx = Ctx {
        app,
        token: token.clone(),
    };

    let api = Router::new()
        .route("/status", get(status))
        .route("/search", get(search))
        .route("/downloads", get(downloads).post(add_download))
        .route("/downloads/remove", post(remove_download))
        .route("/downloads/retry", post(retry_download))
        .route("/downloads/open", post(open_download))
        .route("/downloads/report", post(report_download))
        .route("/shares", get(shares))
        .route("/folders", get(folders).post(add_folder))
        .route("/folders/remove", post(remove_folder))
        .route("/private", get(private_list).post(add_private))
        .route("/private/remove", post(remove_private))
        .route("/shares/rescan", post(rescan))
        .route("/config", get(get_config).post(set_config))
        .layer(middleware::from_fn_with_state(ctx.clone(), require_token));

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
        (StatusCode::FORBIDDEN, "host non consentito").into_response()
    }
}

async fn require_token(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Response {
    let ok =
        headers.get("x-latens-token").and_then(|v| v.to_str().ok()) == Some(ctx.token.as_str());
    if ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, "token mancante o errato").into_response()
    }
}

fn err(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, e.to_string())
}

#[derive(Serialize)]
struct StatusView {
    version: &'static str,
    network: String,
    pseudonym: String,
    reach: Option<crate::upnp::Reachability>,
    relay: crate::app::RelayState,
    relays_known: usize,
    relays_directory: usize,
    veilid_port: u16,
    tokens: (usize, usize),
    issuers_known: usize,
    relays_skipped: usize,
    reputation: (usize, usize, usize),
    uploads: (usize, usize, usize, usize),
    veilid_traffic: Option<crate::control::VeilidTraffic>,
    shares: usize,
    downloads_active: usize,
    warnings: Vec<String>,
}

async fn status(State(ctx): State<Ctx>) -> Json<StatusView> {
    let app = &ctx.app;
    let cfg = app.config.lock().unwrap().clone();
    let mut warnings = Vec::new();
    let relays_known = app.relays.current().len();
    if relays_known == 0 {
        warnings.push("Nessun relay noto: attendi la directory della rete o aggiungi un relay di partenza nelle impostazioni.".into());
    }
    if cfg.veilid_port == 0 {
        warnings.push("Porta della rete dei messaggi casuale: con una porta fissa aperta sul router il nodo contribuisce alla rete.".into());
    }
    if cfg.shared_folders.is_empty() {
        warnings.push("Nessuna cartella condivisa.".into());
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
        version: env!("CARGO_PKG_VERSION"),
        network: app.net_status.lock().unwrap().clone(),
        pseudonym: app.pseudonym(),
        reach: app.reach.lock().unwrap().clone(),
        relay: app.relay.lock().unwrap().clone(),
        relays_known,
        relays_directory: app.relays.directory_len(),
        veilid_port: app.config.lock().unwrap().veilid_port,
        tokens: app.wallet.count(),
        issuers_known: app.relays.verifier.known_issuers(),
        relays_skipped: app.relays.skipped(),
        reputation: app.reputation.summary(),
        uploads: app.slots.status(),
        veilid_traffic: app.control.get().and_then(|c| c.traffic()),
        shares: app.shares.lock().unwrap().len(),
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
    size_mib: u64,
    sources: usize,
    verdict: crate::reputation::Verdict,
}

async fn search(
    State(ctx): State<Ctx>,
    Query(q): Query<SearchQuery>,
) -> Result<Json<Vec<HitView>>, (StatusCode, String)> {
    let hits = ctx.app.search(&q.q).await.map_err(err)?;
    Ok(Json(
        hits.into_iter()
            .take(200)
            .map(|(h, verdict)| HitView {
                hash: hex(&h.hash),
                kind: if h.kind == latens::catalog::ContentKind::Folder {
                    "cartella"
                } else {
                    "file"
                },
                name: h.name,
                size_mib: h.size_mib,
                sources: h.publishers,
                verdict,
            })
            .collect(),
    ))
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
    let hash: iroh_blobs::Hash = b.hash.parse().map_err(|_| err("hash non valido"))?;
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
    let kind = if d.kind == "cartella" {
        crate::app::DlKind::Folder
    } else {
        crate::app::DlKind::File
    };
    ctx.app.enqueue(hash, d.name, kind);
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
    Json(ctx.app.shares.lock().unwrap().values().cloned().collect())
}

async fn rescan(State(ctx): State<Ctx>) -> StatusCode {
    ctx.app.rescan_now();
    StatusCode::ACCEPTED
}

async fn get_config(State(ctx): State<Ctx>) -> Json<Config> {
    Json(ctx.app.config.lock().unwrap().clone())
}

async fn set_config(
    State(ctx): State<Ctx>,
    Json(mut cfg): Json<Config>,
) -> Result<Json<Config>, (StatusCode, String)> {
    // Le cartelle pubblicate si gestiscono dalla scheda Condivisi, non da qui.
    cfg.published_folders = ctx.app.config.lock().unwrap().published_folders.clone();
    cfg.sanitize();
    cfg.save(&ctx.app.data_dir).map_err(err)?;
    ctx.app.relays.set_configured(&cfg.relays);
    *ctx.app.config.lock().unwrap() = cfg.clone();
    ctx.app.rescan_now();
    Ok(Json(cfg))
}
