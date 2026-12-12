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

/// Limiti di banda di un relay.
#[derive(Clone, Default)]
pub struct RelayLimits {
    /// Byte al secondo accettati da ciascun client (None = illimitato).
    pub per_client: Option<u32>,
    /// Byte al secondo in totale, per direzione, tra tutti i client (None = illimitato).
    /// Oltre il 90% del tetto (misurato sulla linea, traffico estraneo compreso) il relay
    /// rifiuta le connessioni nuove: i due nodi passano al relay successivo.
    pub total: Option<u64>,
    /// Misura del traffico da usare (None = contatori di sistema). Serve ai test.
    pub load: Option<Arc<crate::load::NetLoad>>,
}

/// Relay in esecuzione: il server iroh ed eventualmente il proxy che applica il tetto totale.
pub struct RelayHandle {
    server: Server,
    proxy: Option<tokio::task::JoinHandle<()>>,
}

impl RelayHandle {
    pub async fn shutdown(self) {
        if let Some(p) = self.proxy {
            p.abort();
        }
        self.server.shutdown().await.ok();
    }
}

/// Avvia un relay. Solo HTTP per ora: il contenuto è comunque cifrato end-to-end da QUIC.
/// Con un tetto totale il relay ascolta su localhost e davanti c'è un proxy TCP che divide
/// un'unica quota di banda tra tutte le connessioni.
pub async fn spawn_relay(
    bind: SocketAddr,
    public_url: Option<String>,
    limits: RelayLimits,
) -> Result<(RelayHandle, RelayUrl)> {
    let outer = std::net::TcpListener::bind(bind).context("bind del relay")?;
    let outer_addr = outer.local_addr()?;
    let has_public = public_url.is_some();
    let url: RelayUrl = match public_url {
        Some(u) => u.parse().context("URL pubblico del relay non valido")?,
        None if outer_addr.ip().is_unspecified() => {
            format!("http://127.0.0.1:{}", outer_addr.port()).parse()?
        }
        None => format!("http://{outer_addr}").parse()?,
    };
    let (listener, proxy) = match limits.total.filter(|t| *t > 0) {
        None => (outer, None),
        Some(bps) => {
            let inner =
                std::net::TcpListener::bind(("127.0.0.1", 0)).context("bind interno del relay")?;
            let inner_addr = inner.local_addr()?;
            outer.set_nonblocking(true)?;
            let outer = tokio::net::TcpListener::from_std(outer)?;
            let load = limits
                .load
                .clone()
                .unwrap_or_else(crate::load::NetLoad::spawn_monitor);
            (
                inner,
                Some(tokio::spawn(throttled_proxy(outer, inner_addr, bps, load))),
            )
        }
    };
    let local_port = listener.local_addr()?.port();
    let mut relay = RelayConfig::from_http_listener(listener)?;
    // Il relay accetta sia l'URL pubblico sia quello locale: il nodo che lo ospita ci si
    // collega da localhost, senza dipendere dal NAT loopback del router (e senza consumare
    // la quota del tetto totale).
    let local: RelayUrl = format!("http://127.0.0.1:{local_port}").parse()?;
    if has_public && local != url {
        relay.relay_urls = Some(RelayUrls::new([url.clone(), local.clone()])?);
        set_local_alias(Some((url.clone(), local)));
    } else {
        relay.relay_urls = Some(RelayUrls::new([url.clone()])?);
    }
    if let Some(bps) = limits.per_client.and_then(std::num::NonZeroU32::new) {
        let mut rate = iroh_relay::server::ClientRateLimit::new(bps);
        rate.max_burst_bytes = std::num::NonZeroU32::new(bps.get().saturating_mul(2));
        relay.limits.client_rx = Some(rate);
    }
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await?;
    Ok((RelayHandle { server, proxy }, url))
}

/// Secchiello di gettoni condiviso: al massimo `bps` byte al secondo, raffica di un secondo.
pub struct Bucket {
    bps: f64,
    state: tokio::sync::Mutex<(f64, std::time::Instant)>,
}

impl Bucket {
    pub fn new(bps: u64) -> Self {
        Self {
            bps: bps as f64,
            state: tokio::sync::Mutex::new((bps as f64, std::time::Instant::now())),
        }
    }

    /// Consuma `n` byte, aspettando se la quota è esaurita.
    pub async fn take(&self, n: usize) {
        let wait = {
            let mut st = self.state.lock().await;
            let now = std::time::Instant::now();
            st.0 = (st.0 + now.duration_since(st.1).as_secs_f64() * self.bps).min(self.bps);
            st.1 = now;
            st.0 -= n as f64;
            if st.0 < 0.0 {
                Duration::from_secs_f64(-st.0 / self.bps)
            } else {
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

async fn throttled_proxy(
    outer: tokio::net::TcpListener,
    inner: SocketAddr,
    bps: u64,
    load: Arc<crate::load::NetLoad>,
) {
    let up = Arc::new(Bucket::new(bps));
    let down = Arc::new(Bucket::new(bps));
    loop {
        let Ok((mut client, _)) = outer.accept().await else {
            continue;
        };
        let (up, down, load) = (up.clone(), down.clone(), load.clone());
        tokio::spawn(async move {
            // Linea satura: niente connessioni nuove (le verifiche /ping passano sempre,
            // altrimenti un relay pieno verrebbe scambiato per irraggiungibile).
            if crate::load::saturated(load.bytes_per_sec(), bps) {
                let mut head = [0u8; 16];
                let n = match tokio::time::timeout(Duration::from_secs(5), client.peek(&mut head))
                    .await
                {
                    Ok(Ok(n)) => n,
                    _ => return,
                };
                if !head[..n].starts_with(b"GET /ping") {
                    use tokio::io::AsyncWriteExt;
                    let _ = client
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                }
            }
            let Ok(server) = tokio::net::TcpStream::connect(inner).await else {
                return;
            };
            client.set_nodelay(true).ok();
            server.set_nodelay(true).ok();
            let (cr, cw) = client.into_split();
            let (sr, sw) = server.into_split();
            tokio::select! {
                _ = pump(cr, sw, up) => {}
                _ = pump(sr, cw, down) => {}
            }
        });
    }
}

async fn pump(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    bucket: Arc<Bucket>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        bucket.take(n).await;
        if to.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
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

/// Il relay accetta connessioni nuove? Un relay saturo risponde subito 503 (vedi
/// [`RelayLimits::total`]); qualunque altra risposta, o nessuna, lascia decidere al
/// collegamento vero.
pub async fn relay_full(relay: &RelayUrl) -> bool {
    let dial = dial_url(relay);
    let (Some(host), Some(port)) = (dial.host_str(), dial.port_or_known_default()) else {
        return false;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let fut = async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        s.write_all(b"GET /latens-ammissione HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await?;
        anyhow::Ok(buf[..n].starts_with(b"HTTP/1.1 503"))
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), fut).await,
        Ok(Ok(true))
    )
}

/// Endpoint che comunica SOLO tramite il relay indicato: nessun socket diretto,
/// nessun relay di terzi, nessun indirizzo IP pubblicato. Chiave effimera passata dal chiamante.
pub async fn relay_only_endpoint(
    secret: SecretKey,
    relay: RelayUrl,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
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
/// Come si è chiusa la connessione servita.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServeOutcome {
    /// A ha finito (o ha chiuso normalmente).
    Done,
    /// A chiede di passare al relay successivo.
    Switch,
}

#[derive(Debug, Clone)]
pub struct GatedBlobs {
    blobs: BlobsProtocol,
    expected: EndpointId,
    connected: Arc<Mutex<Option<oneshot::Sender<()>>>>,
    done: Arc<Mutex<Option<oneshot::Sender<ServeOutcome>>>>,
}

impl GatedBlobs {
    /// Restituisce il gestore, il segnale "A è arrivato" e l'esito finale.
    pub fn new(
        blobs: BlobsProtocol,
        expected: EndpointId,
    ) -> (Self, oneshot::Receiver<()>, oneshot::Receiver<ServeOutcome>) {
        let (ctx, crx) = oneshot::channel();
        let (dtx, drx) = oneshot::channel();
        (
            Self {
                blobs,
                expected,
                connected: Arc::new(Mutex::new(Some(ctx))),
                done: Arc::new(Mutex::new(Some(dtx))),
            },
            crx,
            drx,
        )
    }
}

impl ProtocolHandler for GatedBlobs {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if conn.remote_id() != self.expected {
            conn.close(1u32.into(), b"non atteso");
            return Ok(());
        }
        if let Some(tx) = self.connected.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let res = self.blobs.accept(conn.clone()).await;
        let outcome = match conn.close_reason() {
            Some(iroh::endpoint::ConnectionError::ApplicationClosed(c))
                if c.error_code.into_inner() == latens::proto::SWITCH_CODE as u64 =>
            {
                ServeOutcome::Switch
            }
            _ => ServeOutcome::Done,
        };
        if let Some(tx) = self.done.lock().unwrap().take() {
            let _ = tx.send(outcome);
        }
        res
    }
}
