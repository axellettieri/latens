//! Piano dati: relay iroh e endpoint che passano solo dal relay estratto.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use iroh::{
    address_lookup::AddrFilter,
    endpoint::{presets, Connection},
    protocol::{AcceptError, ProtocolHandler},
    Endpoint, EndpointId, RelayMap, RelayMode, RelayUrl, SecretKey,
};
use iroh_blobs::BlobsProtocol;
use iroh_relay::server::{RelayConfig, RelayUrls, Server, ServerConfig};
use tokio::sync::oneshot;

/// Avvia un relay. Solo HTTP per ora: il contenuto è comunque cifrato end-to-end da QUIC.
/// `limit_bytes_per_sec`: banda massima accettata da ciascun client (None = illimitata).
pub async fn spawn_relay(
    bind: SocketAddr,
    public_url: Option<String>,
    limit_bytes_per_sec: Option<u32>,
) -> Result<(Server, RelayUrl)> {
    let listener = std::net::TcpListener::bind(bind).context("bind del relay")?;
    let local = listener.local_addr()?;
    let url: RelayUrl = match public_url {
        Some(u) => u.parse().context("URL pubblico del relay non valido")?,
        None if local.ip().is_unspecified() => format!("http://127.0.0.1:{}", local.port()).parse()?,
        None => format!("http://{local}").parse()?,
    };
    let mut relay = RelayConfig::from_http_listener(listener)?;
    // Il relay accetta sia l'URL pubblico sia quello locale: il nodo che lo ospita ci si
    // collega da localhost, senza dipendere dal NAT loopback del router.
    let local: RelayUrl = format!("http://127.0.0.1:{}", local.port()).parse()?;
    if local != url {
        relay.relay_urls = Some(RelayUrls::new([url.clone(), local.clone()])?);
        set_local_alias(Some((url.clone(), local)));
    } else {
        relay.relay_urls = Some(RelayUrls::new([url.clone()])?);
    }
    if let Some(bps) = limit_bytes_per_sec.and_then(std::num::NonZeroU32::new) {
        let mut rate = iroh_relay::server::ClientRateLimit::new(bps);
        rate.max_burst_bytes = std::num::NonZeroU32::new(bps.get().saturating_mul(2));
        relay.limits.client_rx = Some(rate);
    }
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await?;
    Ok((server, url))
}

static LOCAL_ALIAS: Mutex<Option<(RelayUrl, RelayUrl)>> = Mutex::new(None);

/// Registra (o toglie) l'URL locale del relay ospitato da questo nodo.
pub fn set_local_alias(alias: Option<(RelayUrl, RelayUrl)>) {
    *LOCAL_ALIAS.lock().unwrap() = alias;
}

/// URL da comporre davvero per raggiungere `relay`: quello locale se il relay è il nostro.
pub fn dial_url(relay: &RelayUrl) -> RelayUrl {
    match &*LOCAL_ALIAS.lock().unwrap() {
        Some((public, local)) if public == relay => local.clone(),
        _ => relay.clone(),
    }
}

/// Endpoint che comunica SOLO tramite il relay indicato: nessun socket diretto,
/// nessun relay di terzi, nessun indirizzo IP pubblicato. Chiave effimera passata dal chiamante.
pub async fn relay_only_endpoint(secret: SecretKey, relay: RelayUrl, alpns: Vec<Vec<u8>>) -> Result<Endpoint> {
    let relay = dial_url(&relay);
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Custom(RelayMap::from(relay)))
        .clear_ip_transports()
        .addr_filter(AddrFilter::relay_only())
        .alpns(alpns)
        .bind()
        .await?;
    tokio::time::timeout(Duration::from_secs(20), ep.online())
        .await
        .context("relay non raggiungibile entro 20 s")?;
    Ok(ep)
}

pub fn new_secret() -> SecretKey {
    SecretKey::from_bytes(&random32())
}

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

/// Serve i blob solo al richiedente atteso, una sola connessione, poi segnala la fine.
/// Non inoltra `shutdown` allo store: lo store è condiviso tra più trasferimenti.
#[derive(Debug, Clone)]
pub struct GatedBlobs {
    blobs: BlobsProtocol,
    expected: EndpointId,
    done: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

impl GatedBlobs {
    pub fn new(blobs: BlobsProtocol, expected: EndpointId) -> (Self, oneshot::Receiver<()>) {
        let (tx, rx) = oneshot::channel();
        (Self { blobs, expected, done: Arc::new(Mutex::new(Some(tx))) }, rx)
    }
}

impl ProtocolHandler for GatedBlobs {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if conn.remote_id() != self.expected {
            conn.close(1u32.into(), b"non atteso");
            return Ok(());
        }
        let res = self.blobs.accept(conn).await;
        if let Some(tx) = self.done.lock().unwrap().take() {
            let _ = tx.send(());
        }
        res
    }
}
