//! Piano dati: relay iroh e endpoint che passano solo dal relay estratto.

use std::{
    collections::{HashMap, HashSet},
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
use iroh_blobs::{
    api::Store,
    format::collection::Collection,
    hashseq::HashSeq,
    provider::events::{
        AbortReason, ConnectMode, EventMask, EventSender, ObserveMode, ProviderMessage,
        RequestMode, ThrottleMode,
    },
    BlobsProtocol, Hash,
};
use iroh_relay::server::{RelayConfig, RelayUrls, Server, ServerConfig};
use latens::proto::Bytes32;
use tokio::sync::oneshot;

/// Limiti di banda di un relay.
#[derive(Clone, Default)]
pub struct RelayLimits {
    /// Byte al secondo accettati da ciascun client (None = illimitato).
    pub per_client: Option<u32>,
    /// Byte al secondo in totale, per direzione, tra tutti i client (None = illimitato).
    /// Quando il relay ne usa almeno il 90% rifiuta le connessioni nuove: i due nodi passano
    /// al relay successivo.
    pub total: Option<u64>,
    /// Misura del traffico da usare (None = quello del relay). Serve ai test.
    pub load: Option<Arc<crate::load::RelayLoad>>,
    /// Firma con l'identità del relay: con questa il relay risponde a `GET /latens-id?n=…`
    /// e chi lo verifica sa che all'indirizzo risponde proprio il relay annunciato.
    pub signer: Option<RelaySigner>,
    /// Pagine servite dal relay stesso: il suo annuncio firmato e l'elenco dei pari.
    pub pages: Option<Arc<RelayPages>>,
}

/// Pagine che un relay serve da sé, accanto alla prova d'identità. Il contenuto è già
/// firmato da chi lo prepara (vedi `relays::RelayPublisher`): qui sono solo byte.
#[derive(Default)]
pub struct RelayPages {
    /// `GET /latens-ann`: gli annunci firmati del relay (`RelayCard` codificata).
    pub ann: Mutex<Vec<u8>>,
    /// `GET /latens-peers`: l'elenco firmato dei relay che conosce (`PeerList` codificata).
    pub peers: Mutex<Vec<u8>>,
}

/// Percorso dell'annuncio firmato del relay.
pub const RELAY_ANN_PATH: &str = "/latens-ann";

/// Percorso dell'elenco dei pari del relay.
pub const RELAY_PEERS_PATH: &str = "/latens-peers";

pub use crate::relay_tls::{RelaySigner, Who};

/// Prefisso dei messaggi firmati dalla prova d'identità del relay.
pub const RELAY_ID_DOMAIN: &[u8] = b"latens v1 relay identity";

/// Percorso della prova d'identità.
pub const RELAY_ID_PATH: &str = "/latens-id?n=";

/// Intestazione della risposta alla prova d'identità con l'impronta dell'annuncio che il
/// relay serve in quel momento: chi lo prova ogni pochi minuti si accorge così, senza
/// altre richieste, di quando l'annuncio è cambiato (relay riavviato, route nuova) e solo
/// allora lo richiede. Non è firmata e non serve che lo sia: fa solo da campanello.
pub const RELAY_ANN_TAG_HEADER: &str = "X-Latens-Ann";

/// Impronta di un annuncio servito (i primi 8 byte di BLAKE3, in esadecimale).
pub fn ann_tag(card: &[u8]) -> String {
    blake3::hash(card).as_bytes()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Relay in esecuzione: il server iroh ed eventualmente il proxy che applica il tetto totale.
pub struct RelayHandle {
    server: Server,
    proxy: Option<tokio::task::JoinHandle<()>>,
    caps: Arc<RelayCaps>,
}

impl RelayHandle {
    /// Cambia i tetti di banda senza interrompere i trasferimenti in corso (`None` =
    /// illimitato). Vale per i relay con il proxy davanti, cioè tutti quelli dell'app.
    pub fn set_limits(&self, per_client: Option<u32>, total: Option<u64>) {
        self.caps.set(per_client, total);
    }

    /// Connessioni HTTP accettate dall'avvio: dice se una prova di raggiungibilità è arrivata
    /// davvero a questo relay e non a un altro nodo dietro lo stesso indirizzo.
    pub fn http_connections(&self) -> u64 {
        self.server.metrics().server.http_connections.get()
    }

    pub async fn shutdown(self) {
        if let Some(p) = self.proxy {
            p.abort();
        }
        self.server.shutdown().await.ok();
    }
}

/// Avvia un relay. Con un'identità (`limits.signer`) la porta accetta TLS, vedi
/// [`crate::relay_tls`]; il contenuto è comunque cifrato end-to-end da QUIC.
/// Con un tetto totale il relay ascolta su localhost e davanti c'è un proxy TCP che divide
/// un'unica quota di banda tra tutte le connessioni.
/// Più URL pubblici (es. uno IPv4 e uno IPv6) servono lo stesso relay; il primo è quello
/// restituito.
pub async fn spawn_relay(
    bind: SocketAddr,
    public_urls: Vec<String>,
    limits: RelayLimits,
) -> Result<(RelayHandle, RelayUrl)> {
    let outer = bind_tcp(bind).with_context(|| crate::tr!("cli.data.bind_del_relay"))?;
    let outer_addr = outer.local_addr()?;
    let has_public = !public_urls.is_empty();
    let publics: Vec<RelayUrl> = public_urls
        .iter()
        .map(|u| {
            u.parse()
                .with_context(|| crate::tr!("cli.data.url_pubblico_del_relay_non"))
        })
        .collect::<Result<_>>()?;
    let url: RelayUrl = match publics.first() {
        Some(u) => u.clone(),
        None if outer_addr.ip().is_unspecified() => {
            format!("http://127.0.0.1:{}", outer_addr.port()).parse()?
        }
        None => format!("http://{outer_addr}").parse()?,
    };
    // Il proxy davanti al relay serve per il tetto totale, per la prova d'identità e per le
    // pagine del relay.
    let caps = Arc::new(RelayCaps::default());
    caps.set(limits.per_client, limits.total);
    let tls = limits
        .signer
        .clone()
        .map(crate::relay_tls::server_config)
        .transpose()?;
    let (listener, proxy) =
        if limits.total.is_none() && limits.signer.is_none() && limits.pages.is_none() {
            (outer, None)
        } else {
            let inner = std::net::TcpListener::bind(("127.0.0.1", 0))
                .with_context(|| crate::tr!("cli.data.bind_interno_del_relay"))?;
            let inner_addr = inner.local_addr()?;
            outer.set_nonblocking(true)?;
            let outer = tokio::net::TcpListener::from_std(outer)?;
            let load = limits
                .load
                .clone()
                .unwrap_or_else(crate::load::RelayLoad::spawn_monitor);
            *PROXY_LOCAL.lock().unwrap() = Some(SocketAddr::new(
                [127, 0, 0, 1].into(),
                outer.local_addr()?.port(),
            ));
            (
                inner,
                Some(tokio::spawn(throttled_proxy(
                    outer,
                    inner_addr,
                    caps.clone(),
                    load,
                    limits.signer.clone(),
                    limits.pages.clone(),
                    tls,
                ))),
            )
        };
    let local_port = listener.local_addr()?.port();
    let mut relay = RelayConfig::from_http_listener(listener)?;
    // Il relay accetta sia l'URL pubblico sia quello locale: il nodo che lo ospita ci si
    // collega da localhost, senza dipendere dal NAT loopback del router (e senza consumare
    // la quota del tetto totale).
    let local: RelayUrl = format!("http://127.0.0.1:{local_port}").parse()?;
    if has_public && local != url {
        let mut all = publics.clone();
        all.extend(publics.iter().filter_map(tls_url));
        all.push(local.clone());
        relay.relay_urls = Some(RelayUrls::new(all)?);
        set_local_alias(Some((publics, local)));
    } else {
        relay.relay_urls = Some(RelayUrls::new(
            [Some(url.clone()), tls_url(&url)].into_iter().flatten(),
        )?);
    }
    // Con il proxy il limite per client lo applica lui, che lo può cambiare al volo.
    let fixed = limits.per_client.filter(|_| proxy.is_none());
    if let Some(bps) = fixed.and_then(std::num::NonZeroU32::new) {
        let mut rate = iroh_relay::server::ClientRateLimit::new(bps);
        rate.max_burst_bytes = std::num::NonZeroU32::new(bps.get().saturating_mul(2));
        relay.limits.client_rx = Some(rate);
    }
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await?;
    Ok((
        RelayHandle {
            server,
            proxy,
            caps,
        },
        url,
    ))
}

/// Limite di banda regolabile mentre l'app gira (0 = nessun limite): secchiello di gettoni
/// con al massimo un secondo di raffica. Uno per gli upload e uno per i download del nodo.
pub struct RateLimit {
    bps: std::sync::atomic::AtomicU64,
    state: std::sync::Mutex<Option<(f64, std::time::Instant)>>,
}

impl RateLimit {
    pub const fn new() -> Self {
        Self {
            bps: std::sync::atomic::AtomicU64::new(0),
            state: std::sync::Mutex::new(None),
        }
    }

    /// Byte al secondo; 0 = nessun limite.
    pub fn set(&self, bps: u64) {
        self.bps.store(bps, std::sync::atomic::Ordering::Relaxed);
    }

    /// Consuma `n` byte, aspettando se la quota è esaurita.
    pub async fn take(&self, n: u64) {
        let bps = self.bps.load(std::sync::atomic::Ordering::Relaxed) as f64;
        if bps == 0.0 {
            return;
        }
        let wait = {
            let mut st = self.state.lock().unwrap();
            let now = std::time::Instant::now();
            let (mut tokens, last) = st.unwrap_or((bps, now));
            tokens = (tokens + now.duration_since(last).as_secs_f64() * bps).min(bps) - n as f64;
            *st = Some((tokens, now));
            if tokens < 0.0 {
                Duration::from_secs_f64(-tokens / bps)
            } else {
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Banda massima dei contenuti che il nodo fornisce (upload) e scarica (download).
pub static UPLOAD_LIMIT: RateLimit = RateLimit::new();
pub static DOWNLOAD_LIMIT: RateLimit = RateLimit::new();

/// Applica i limiti della configurazione (Mbit/s, 0 = nessuno).
pub fn apply_transfer_limits(upload_mbit: u32, download_mbit: u32) {
    UPLOAD_LIMIT.set(upload_mbit as u64 * 1_000_000 / 8);
    DOWNLOAD_LIMIT.set(download_mbit as u64 * 1_000_000 / 8);
}

/// Tetti di banda del relay in byte al secondo (0 = nessuno): si cambiano mentre lavora, e
/// valgono subito anche per le connessioni già aperte.
#[derive(Default)]
struct RelayCaps {
    per_client: Arc<std::sync::atomic::AtomicU64>,
    total: Arc<std::sync::atomic::AtomicU64>,
}

impl RelayCaps {
    fn set(&self, per_client: Option<u32>, total: Option<u64>) {
        use std::sync::atomic::Ordering::Relaxed;
        self.per_client
            .store(per_client.unwrap_or(0) as u64, Relaxed);
        self.total.store(total.unwrap_or(0), Relaxed);
    }
}

/// Secchiello di gettoni condiviso: al massimo `bps` byte al secondo (0 = senza limite),
/// raffica di un secondo. Il ritmo è condiviso con chi lo può cambiare.
struct Bucket {
    bps: Arc<std::sync::atomic::AtomicU64>,
    state: Mutex<Option<(f64, std::time::Instant)>>,
}

impl Bucket {
    fn new(bps: &Arc<std::sync::atomic::AtomicU64>) -> Arc<Self> {
        Arc::new(Self {
            bps: bps.clone(),
            state: Mutex::new(None),
        })
    }

    /// Consuma `n` byte, aspettando se la quota è esaurita.
    async fn take(&self, n: usize) {
        let bps = self.bps.load(std::sync::atomic::Ordering::Relaxed) as f64;
        let wait = {
            let mut st = self.state.lock().unwrap();
            if bps == 0.0 {
                *st = None;
                return;
            }
            let now = std::time::Instant::now();
            let (left, last) = st.unwrap_or((bps, now));
            let left = (left + now.duration_since(last).as_secs_f64() * bps).min(bps) - n as f64;
            *st = Some((left, now));
            if left < 0.0 {
                Duration::from_secs_f64(-left / bps)
            } else {
                Duration::ZERO
            }
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Connessioni contemporanee al massimo verso il relay integrato, in totale e per indirizzo.
const MAX_PROXY_CONNECTIONS: usize = 2048;
const MAX_PER_IP: usize = 32;
/// Richieste al minuto, per indirizzo, a cui il proxy risponde da sé (prova d'identità,
/// annuncio, elenco dei pari). Un nodo ne fa una decina all'ora; il tetto lascia spazio a
/// molti nodi dietro lo stesso indirizzo e ferma chi vorrebbe farsi mandare l'elenco dei
/// pari migliaia di volte per consumare la banda del relay.
const LOCAL_REQUESTS_PER_MIN: u32 = 120;
/// Elenchi dei pari serviti al minuto in tutto, da qualunque indirizzo arrivino le
/// richieste: è l'unica pagina pesante (fino a una quindicina di KiB), e un nodo la chiede
/// a ogni relay una volta ogni 6 ore. Il tetto basta per decine di migliaia di nodi e limita
/// a poche decine di KiB al secondo la banda che molti indirizzi insieme possono far
/// spendere al relay.
const PEER_LISTS_PER_MIN: u32 = 300;

/// Richieste recenti alle pagine servite dal proxy: per indirizzo, e in tutto per
/// l'elenco dei pari.
#[derive(Default)]
struct LocalRate {
    hits: Mutex<HashMap<std::net::IpAddr, (std::time::Instant, u32)>>,
    peer_lists: Mutex<Option<(std::time::Instant, u32)>>,
}

impl LocalRate {
    /// Conta una richiesta; falso se l'indirizzo ha superato il tetto in questo minuto.
    /// Per IPv6 conta la /64: chi ha un prefisso intero non ha miliardi di indirizzi.
    fn allow(&self, ip: std::net::IpAddr) -> bool {
        let ip = match ip {
            std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => {
                let s = v6.segments();
                std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
            }
            other => other,
        };
        let mut hits = self.hits.lock().unwrap();
        let now = std::time::Instant::now();
        if hits.len() > 16_384 {
            hits.retain(|_, (at, _)| now.duration_since(*at) < Duration::from_secs(60));
        }
        let e = hits.entry(ip).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(60) {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= LOCAL_REQUESTS_PER_MIN
    }

    /// Conta un elenco dei pari servito; falso oltre il tetto complessivo del minuto.
    fn allow_peer_list(&self) -> bool {
        let mut slot = self.peer_lists.lock().unwrap();
        let now = std::time::Instant::now();
        let e = slot.get_or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(60) {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= PEER_LISTS_PER_MIN
    }
}
/// Una connessione senza traffico in nessuna direzione per così tanto si chiude (il relay e
/// i client si scambiano ping molto più spesso).
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Conteggio delle connessioni per indirizzo; il posto si libera quando la guardia cade.
struct PerIp {
    map: Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
    ip: std::net::IpAddr,
}

impl PerIp {
    fn enter(
        map: &Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
    ) -> Option<Self> {
        let mut m = map.lock().unwrap();
        let n = m.entry(ip).or_insert(0);
        if *n >= MAX_PER_IP {
            return None;
        }
        *n += 1;
        Some(Self {
            map: map.clone(),
            ip,
        })
    }
}

impl Drop for PerIp {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

async fn throttled_proxy(
    outer: tokio::net::TcpListener,
    inner: SocketAddr,
    caps: Arc<RelayCaps>,
    load: Arc<crate::load::RelayLoad>,
    signer: Option<RelaySigner>,
    pages: Option<Arc<RelayPages>>,
    tls: Option<Arc<rustls::ServerConfig>>,
) {
    let tls = tls.map(tokio_rustls::TlsAcceptor::from);
    let (up, down) = (Bucket::new(&caps.total), Bucket::new(&caps.total));
    // Connessioni contemporanee al massimo: oltre, le nuove si chiudono subito.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
    let per_ip: Arc<Mutex<HashMap<std::net::IpAddr, usize>>> = Default::default();
    let local_rate: Arc<LocalRate> = Arc::default();
    loop {
        let (client, peer) = match outer.accept().await {
            Ok(c) => c,
            Err(_) => {
                // Per esempio troppi file aperti: si aspetta invece di girare a vuoto.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            drop(client);
            continue;
        };
        // Al massimo `MAX_PER_IP` connessioni dallo stesso indirizzo: uno solo non deve poter
        // occupare tutti i posti con connessioni ferme.
        let ip_guard = match PerIp::enter(&per_ip, peer.ip()) {
            Some(g) => g,
            None => {
                drop(client);
                continue;
            }
        };
        let (up, down, load, signer) = (up.clone(), down.clone(), load.clone(), signer.clone());
        let (pages, tls, caps) = (pages.clone(), tls.clone(), caps.clone());
        let local_rate = local_rate.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip = ip_guard;
            client.set_nodelay(true).ok();
            let Some(mut client) = unwrap_tls(client, tls).await else {
                return;
            };
            let head = read_head(&mut client).await;
            if head.is_empty() {
                return;
            }
            if answer_local(
                &mut client,
                &head,
                signer.as_ref(),
                pages.as_deref(),
                &local_rate,
                peer.ip(),
            )
            .await
            {
                return;
            }
            // Linea satura: niente connessioni nuove (le verifiche /ping passano sempre,
            // altrimenti un relay pieno verrebbe scambiato per irraggiungibile).
            let cap = caps.total.load(std::sync::atomic::Ordering::Relaxed);
            if crate::load::saturated(load.bytes_per_sec(), cap) && !head.starts_with(b"GET /ping")
            {
                use tokio::io::AsyncWriteExt;
                let _ = client
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = client.shutdown().await;
                return;
            }
            let Ok(mut server) = tokio::net::TcpStream::connect(inner).await else {
                return;
            };
            server.set_nodelay(true).ok();
            {
                use tokio::io::AsyncWriteExt;
                if server.write_all(&head).await.is_err() {
                    return;
                }
            }
            // Quota di questo client su quello che manda; poi quella comune a tutti.
            let own_up = Bucket::new(&caps.per_client);
            let (cr, cw) = tokio::io::split(client);
            let (sr, sw) = server.into_split();
            let activity = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let idle = {
                let activity = activity.clone();
                async move {
                    let mut last = 0;
                    loop {
                        tokio::time::sleep(IDLE_TIMEOUT).await;
                        let now = activity.load(std::sync::atomic::Ordering::Relaxed);
                        if now == last {
                            return;
                        }
                        last = now;
                    }
                }
            };
            tokio::select! {
                _ = pump(cr, sw, vec![own_up, up], activity.clone(), |n| load.count_up(n)) => {}
                _ = pump(sr, cw, vec![down], activity.clone(), |n| load.count_down(n)) => {}
                _ = idle => {}
            }
        });
    }
}

/// Inizio comune delle richieste a cui risponde il proxy stesso.
const LOCAL_PREFIX: &[u8] = b"GET /latens-";

/// Tempo massimo per l'inizio della richiesta, handshake TLS escluso.
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Se il primo byte è quello di TLS completa l'handshake; altrimenti la connessione resta
/// com'è. `None` se non arriva niente o l'handshake fallisce.
async fn unwrap_tls(
    client: tokio::net::TcpStream,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Option<crate::relay_tls::BoxIo> {
    let Some(tls) = tls else {
        return Some(Box::new(client));
    };
    let mut first = [0u8; 1];
    match tokio::time::timeout(HEAD_TIMEOUT, client.peek(&mut first)).await {
        Ok(Ok(1)) => {}
        _ => return None,
    }
    if first[0] != crate::relay_tls::TLS_FIRST_BYTE {
        return Some(Box::new(client));
    }
    match tokio::time::timeout(crate::relay_tls::HANDSHAKE, tls.accept(client)).await {
        Ok(Ok(s)) => Some(Box::new(s)),
        _ => None,
    }
}

/// Legge l'inizio della richiesta: tutta l'intestazione se è per il proxy, altrimenti quanto
/// basta per capire che non lo è. Quello che si è letto va poi passato al relay.
async fn read_head(client: &mut crate::relay_tls::BoxIo) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 512];
    let read = async {
        while head.len() < 2048 {
            match client.read(&mut buf).await {
                Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                _ => return,
            }
            let k = head.len().min(LOCAL_PREFIX.len());
            let ours = head[..k] == LOCAL_PREFIX[..k];
            if !ours || head.windows(4).any(|w| w == b"\r\n\r\n") {
                return;
            }
        }
    };
    let _ = tokio::time::timeout(HEAD_TIMEOUT, read).await;
    head
}

/// Se la connessione chiede la prova d'identità o una pagina del relay, risponde e
/// restituisce `true`. `seen` è l'inizio della richiesta, già letto.
async fn answer_local(
    client: &mut crate::relay_tls::BoxIo,
    seen: &[u8],
    signer: Option<&RelaySigner>,
    pages: Option<&RelayPages>,
    rate: &LocalRate,
    peer: std::net::IpAddr,
) -> bool {
    use tokio::io::AsyncWriteExt;
    if !seen.starts_with(LOCAL_PREFIX) || !seen.contains(&b'\n') {
        return false;
    }
    let line = seen
        .split(|b| *b == b'\r' || *b == b'\n')
        .next()
        .unwrap_or(&[]);
    let path = line[4..].split(|b| *b == b' ').next().unwrap_or(&[]);
    let id_path = RELAY_ID_PATH.as_bytes();
    enum Ask {
        Identity([u8; 32]),
        Page(Vec<u8>),
        Missing,
        Bad,
        TooMany,
    }
    let ask = if let Some(hexn) = path.strip_prefix(id_path) {
        match (signer, std::str::from_utf8(hexn).ok().and_then(unhex32)) {
            (None, _) => return false,
            (Some(_), Some(nonce)) => Ask::Identity(nonce),
            (Some(_), None) => Ask::Bad,
        }
    } else if path == RELAY_ANN_PATH.as_bytes() || path == RELAY_PEERS_PATH.as_bytes() {
        let Some(pages) = pages else { return false };
        let body = if path == RELAY_ANN_PATH.as_bytes() {
            pages.ann.lock().unwrap().clone()
        } else {
            pages.peers.lock().unwrap().clone()
        };
        if body.is_empty() {
            Ask::Missing
        } else {
            Ask::Page(body)
        }
    } else {
        return false;
    };
    let peers_page = path == RELAY_PEERS_PATH.as_bytes();
    let ask = match ask {
        _ if !rate.allow(peer) => Ask::TooMany,
        Ask::Page(_) if peers_page && !rate.allow_peer_list() => Ask::TooMany,
        ask => ask,
    };
    let mut extra = String::new();
    let (status, kind, body): (&str, &str, Vec<u8>) = match ask {
        Ask::Identity(nonce) => {
            let mut msg = RELAY_ID_DOMAIN.to_vec();
            msg.extend_from_slice(&nonce);
            let signer = signer.expect("controllato sopra");
            let sig: String = signer
                .sign(&msg)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if let Some(p) = pages {
                let card = p.ann.lock().unwrap();
                if !card.is_empty() {
                    extra = format!("{RELAY_ANN_TAG_HEADER}: {}\r\n", ann_tag(&card));
                }
            }
            ("200 OK", "text/plain", sig.into_bytes())
        }
        Ask::Page(body) => ("200 OK", "application/octet-stream", body),
        Ask::Missing => ("404 Not Found", "text/plain", Vec::new()),
        Ask::Bad => ("400 Bad Request", "text/plain", Vec::new()),
        Ask::TooMany => {
            extra = "Retry-After: 60\r\n".into();
            ("429 Too Many Requests", "text/plain", Vec::new())
        }
    };
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&body);
    let _ = client.write_all(&resp).await;
    let _ = client.shutdown().await;
    true
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

async fn pump(
    mut from: impl tokio::io::AsyncRead + Unpin,
    mut to: impl tokio::io::AsyncWrite + Unpin,
    buckets: Vec<Arc<Bucket>>,
    activity: Arc<std::sync::atomic::AtomicU64>,
    count: impl Fn(usize),
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        activity.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for b in &buckets {
            b.take(n).await;
        }
        count(n);
        // Con TLS il flush serve: senza, l'ultimo record può restare in memoria.
        if to.write_all(&buf[..n]).await.is_err() || to.flush().await.is_err() {
            return;
        }
    }
}

static LOCAL_ALIAS: Mutex<Option<(Vec<RelayUrl>, RelayUrl)>> = Mutex::new(None);

/// Registra (o toglie) l'URL locale del relay ospitato da questo nodo, con i suoi URL
/// pubblici.
pub fn set_local_alias(alias: Option<(Vec<RelayUrl>, RelayUrl)>) {
    *LOCAL_ALIAS.lock().unwrap() = alias;
}

/// Indirizzo locale del proxy davanti al nostro relay (quello che risponde alla prova
/// d'identità); `None` se il relay non ha proxy.
static PROXY_LOCAL: Mutex<Option<SocketAddr>> = Mutex::new(None);

/// Indirizzo da usare per la prova d'identità del nostro relay: il proxy, non il relay
/// interno (che la prova non la conosce).
pub fn own_identity_addr() -> Option<SocketAddr> {
    *PROXY_LOCAL.lock().unwrap()
}

/// URL da comporre davvero per raggiungere `relay`: quello locale se il relay è il nostro.
pub fn dial_url(relay: &RelayUrl) -> RelayUrl {
    match &*LOCAL_ALIAS.lock().unwrap() {
        Some((publics, local)) if publics.contains(relay) => local.clone(),
        _ => relay.clone(),
    }
}

/// Lo stesso indirizzo con lo schema di TLS. Negli annunci e nelle liste l'URL di un relay
/// resta `http://IP:porta`, che lì è solo un nome: il collegamento si fa con questo.
fn tls_url(relay: &RelayUrl) -> Option<RelayUrl> {
    let s = relay.as_str().strip_prefix("http://")?;
    let v6 = relay
        .host_str()
        .and_then(|h| h.strip_prefix('[')?.strip_suffix(']')?.parse().ok());
    match v6 {
        Some(ip) => format!(
            "https://{}:{}",
            crate::relay_tls::v6_name(ip),
            relay.port_or_known_default()?
        ),
        None => format!("https://{s}"),
    }
    .parse()
    .ok()
}

/// Come collegarsi davvero a un relay: indirizzo da comporre e chi deve rispondere. `node` è
/// l'identità che ha in rubrica.
pub fn dial(relay: &RelayUrl, node: Option<Bytes32>) -> (RelayUrl, Who) {
    let url = dial_url(relay);
    if url != *relay {
        return (url, Who::Plain); // il nostro, da localhost
    }
    let loopback = relay
        .host_str()
        .and_then(|h| h.parse::<std::net::IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback());
    let who = match node {
        Some(n) => Who::Node(n),
        None if loopback => Who::Plain,
        None => Who::Any,
    };
    match tls_url(relay) {
        Some(t) if who != Who::Plain => (t, who),
        _ => (url, Who::Plain),
    }
}

/// Ascolto TCP. Su un indirizzo "tutti" (0.0.0.0 o ::) prova prima un socket doppio
/// IPv6+IPv4 (anche su Windows, dove di norma un socket IPv6 non accetta IPv4); se il
/// sistema non ha IPv6 ripiega su IPv4.
pub fn bind_tcp(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    if addr.ip().is_unspecified() {
        let dual = (|| {
            let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
            s.set_only_v6(false)?;
            s.set_reuse_address(true)?;
            let any: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, addr.port()).into();
            s.bind(&any.into())?;
            s.listen(1024)?;
            std::io::Result::Ok(std::net::TcpListener::from(s))
        })();
        match dual {
            Ok(l) => return Ok(l),
            Err(e) => println!("{}", crate::tr!("cli.data.ipv_non_disponibile_per_il", e)),
        }
        return std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, addr.port()));
    }
    std::net::TcpListener::bind(addr)
}

/// Il relay accetta connessioni nuove? Un relay saturo risponde subito 503 (vedi
/// [`RelayLimits::total`]); qualunque altra risposta, o nessuna, lascia decidere al
/// collegamento vero.
pub async fn relay_full(relay: &RelayUrl, node: Option<Bytes32>) -> bool {
    matches!(admission(relay, node).await, Some(true))
}

/// Il relay è pieno o non risponde, visto da noi: l'unica ragione per seguire l'altra parte su
/// un relay di riserva.
pub async fn relay_unusable(relay: &RelayUrl, node: Option<Bytes32>) -> bool {
    !matches!(admission(relay, node).await, Some(false))
}

/// Pieno (`Some(true)`), libero (`Some(false)`) o irraggiungibile (`None`).
async fn admission(relay: &RelayUrl, node: Option<Bytes32>) -> Option<bool> {
    let (dial, who) = dial(relay, node);
    // L'URL per iroh può avere un nome al posto dell'indirizzo: qui serve l'indirizzo.
    let dial = if who == Who::Plain {
        dial
    } else {
        relay.clone()
    };
    let (Some(host), Some(port)) = (dial.host_str(), dial.port_or_known_default()) else {
        return None;
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    // Il nostro relay: si chiede al proxy, che è quello che vedono gli altri. Il relay interno
    // non sa niente del tetto di banda e direbbe sempre che c'è posto.
    let own = (dial_url(relay) != *relay)
        .then(own_identity_addr)
        .flatten();
    let fut = async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = match own {
            Some(a) => a,
            None => tokio::net::lookup_host((host.as_str(), port))
                .await?
                .next()
                .ok_or_else(|| anyhow::anyhow!("nessun indirizzo"))?,
        };
        let mut s = crate::relay_tls::connect(addr, &who).await?;
        s.write_all(b"GET /latens-ammissione HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
            .await?;
        s.flush().await?;
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await?;
        anyhow::ensure!(n > 0, "nessuna risposta");
        anyhow::Ok(buf[..n].starts_with(b"HTTP/1.1 503"))
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()?
        .ok()
}

/// Endpoint che comunica SOLO tramite il relay indicato: nessun socket diretto,
/// nessun relay di terzi, nessun indirizzo IP pubblicato. Chiave effimera passata dal chiamante.
/// `node`: identità del relay, che il collegamento TLS pretende.
pub async fn relay_only_endpoint(
    secret: SecretKey,
    relay: RelayUrl,
    node: Option<Bytes32>,
    alpns: Vec<Vec<u8>>,
) -> Result<Endpoint> {
    let (relay, who) = dial(&relay, node);
    let ep = Endpoint::builder(presets::Minimal)
        .secret_key(secret)
        .relay_mode(RelayMode::Custom(RelayMap::from(relay)))
        .ca_tls_config(crate::relay_tls::iroh_tls(&who))
        .dns_resolver(crate::relay_tls::local_names())
        .clear_ip_transports()
        .addr_filter(AddrFilter::relay_only())
        .alpns(alpns)
        .bind()
        .await?;
    tokio::time::timeout(Duration::from_secs(20), ep.online())
        .await
        .map_err(|e| anyhow::Error::from(e).context(crate::session::RelayDown))?;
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

/// Dimensione del blocco di trasferimento e del blocco di riempimento: ogni connessione
/// verso un fornitore trasferisce un multiplo esatto di questa quantità.
pub const BLOCK_LEN: usize = 4 << 20;

/// Hash del blocco di riempimento standard (4 MiB di zeri), lo stesso per tutti i nodi.
pub fn padding_hash() -> Hash {
    static H: std::sync::OnceLock<Hash> = std::sync::OnceLock::new();
    *H.get_or_init(|| Hash::new(vec![0u8; BLOCK_LEN]))
}

/// Mette nello store il blocco di riempimento, se non c'è già.
pub async fn ensure_padding(store: &Store) -> Result<()> {
    let have = store
        .remote()
        .local(padding_hash())
        .await
        .map(|l| l.is_complete())
        .unwrap_or(false);
    if !have {
        store.add_bytes(vec![0u8; BLOCK_LEN]).await?;
    }
    Ok(())
}

/// Hash che un fornitore serve per un contenuto: il file stesso oppure, per una cartella,
/// l'indice, i nomi e i suoi file. Nient'altro del suo store.
pub async fn allowed_hashes(
    store: &Store,
    root: Hash,
    kind: latens::catalog::ContentKind,
) -> HashSet<Hash> {
    let mut set = HashSet::from([root]);
    // Solo per una cartella: un file che per caso (o ad arte) ha la forma di un indice non
    // deve aprire l'accesso ad altri blob dello store.
    if kind != latens::catalog::ContentKind::Folder {
        return set;
    }
    if let Ok(c) = Collection::load(root, store).await {
        if let Ok(links) = store.get_bytes(root).await.map(HashSeq::try_from) {
            if let Ok(links) = links {
                set.extend(links.iter());
            }
        }
        set.extend(c.iter().map(|(_, h)| *h));
    }
    set
}

/// Chunk (da 1 KiB) di un blocco.
const BLOCK_CHUNKS: u64 = (BLOCK_LEN / 1024) as u64;

/// Riempimento ammesso per connessione, in chunk: due blocchi per arrotondare più un
/// ottavo dei dati veri chiesti (la scala a gradini costa al massimo il 12,5%). Oltre, si
/// rifiuta: nessuno può usare il riempimento per far lavorare il fornitore più del dovuto.
fn padding_allowed(real_chunks: u64, pad_chunks: u64) -> bool {
    pad_chunks <= 2 * BLOCK_CHUNKS + real_chunks / 8
}

/// Chunk chiesti da una richiesta di un blob singolo (un intervallo aperto conta come un
/// blocco: i pezzi veri e il riempimento hanno sempre una fine).
fn requested_chunks(ranges: &iroh_blobs::protocol::ChunkRanges) -> u64 {
    let b = ranges.boundaries();
    let mut n = 0u64;
    for pair in b.chunks(2) {
        n += match pair {
            [start, end] => end.0.saturating_sub(start.0),
            _ => BLOCK_CHUNKS,
        };
    }
    n
}

/// Filtro delle richieste: solo blob singoli (niente figli di una sequenza di hash), solo
/// gli hash del contenuto, e il blocco di riempimento entro il limite.
fn gated_events(allowed: Arc<HashSet<Hash>>) -> EventSender {
    let mask = EventMask {
        connected: ConnectMode::None,
        get: RequestMode::Intercept,
        get_many: RequestMode::Disabled,
        push: RequestMode::Disabled,
        observe: ObserveMode::Disabled,
        // Ogni ~16 KiB inviati il fornitore chiede il permesso: è qui che vale il limite di
        // upload del nodo.
        throttle: ThrottleMode::Intercept,
    };
    let (sender, mut rx) = EventSender::channel(32, mask);
    tokio::spawn(async move {
        // Per connessione: (chunk veri chiesti, chunk di riempimento chiesti).
        let mut counts: HashMap<u64, (u64, u64)> = HashMap::new();
        while let Some(msg) = rx.recv().await {
            if let ProviderMessage::Throttle(m) = msg {
                tokio::spawn(async move {
                    UPLOAD_LIMIT.take(m.inner.size).await;
                    m.tx.send(Ok(())).await.ok();
                });
                continue;
            }
            if let ProviderMessage::GetRequestReceived(m) = msg {
                let r = &m.inner.request;
                let c = counts.entry(m.inner.connection_id).or_default();
                let chunks = r
                    .ranges
                    .as_single()
                    .filter(|(offset, _)| *offset == 0)
                    .map(|(_, cr)| requested_chunks(cr));
                let ok = match chunks {
                    None => false,
                    Some(n) if allowed.contains(&r.hash) => {
                        c.0 += n;
                        true
                    }
                    Some(n) if r.hash == padding_hash() => {
                        c.1 += n.min(BLOCK_CHUNKS);
                        padding_allowed(c.0, c.1)
                    }
                    Some(_) => false,
                };
                let answer = if ok {
                    Ok(())
                } else {
                    Err(AbortReason::Permission)
                };
                m.tx.send(answer).await.ok();
            }
        }
    });
    sender
}

impl GatedBlobs {
    /// Restituisce il gestore, il segnale "A è arrivato" e l'esito finale. Serve solo gli
    /// hash in `allowed` (e il riempimento).
    pub fn new(
        store: &Store,
        expected: EndpointId,
        allowed: Arc<HashSet<Hash>>,
    ) -> (Self, oneshot::Receiver<()>, oneshot::Receiver<ServeOutcome>) {
        let blobs = BlobsProtocol::new(store, Some(gated_events(allowed)));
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

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// La prova d'identità risponde solo con la firma dell'identità giusta, e il relay continua
    /// a funzionare normalmente dietro il proxy.
    #[tokio::test]
    async fn prova_identita_del_relay() {
        let dir = tempfile::tempdir().unwrap();
        let id = Arc::new(crate::relays::PowIdentity::load_or_create(dir.path(), "relay").unwrap());
        let other = crate::relays::PowIdentity::load_or_create(dir.path(), "altro").unwrap();
        let signer = RelaySigner::new(id.clone());
        let limits = RelayLimits {
            signer: Some(signer),
            ..Default::default()
        };
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (relay, url) = spawn_relay(bind, vec![], limits).await.unwrap();
        let addr: SocketAddr = url
            .as_str()
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .parse()
            .unwrap();
        crate::relays::check_relay(addr, &Who::Plain).await.unwrap();
        crate::relays::check_identity(addr, &id.public())
            .await
            .unwrap();
        assert!(crate::relays::check_identity(addr, &other.public())
            .await
            .is_err());
        relay.shutdown().await;
    }

    /// Le pagine che il relay serve di sé (annuncio, elenco dei pari), l'impronta dell'annuncio
    /// nella prova d'identità, e il tetto di richieste per indirizzo.
    #[tokio::test]
    async fn pagine_del_relay() {
        use crate::relays::{check_identity, check_relay, fetch_page};
        let dir = tempfile::tempdir().unwrap();
        let id = Arc::new(crate::relays::PowIdentity::load_or_create(dir.path(), "relay").unwrap());
        let signer = RelaySigner::new(id.clone());
        let pages: Arc<RelayPages> = Arc::default();
        let limits = RelayLimits {
            signer: Some(signer),
            pages: Some(pages.clone()),
            ..Default::default()
        };
        let (relay, url) = spawn_relay("127.0.0.1:0".parse().unwrap(), vec![], limits)
            .await
            .unwrap();
        let addr: SocketAddr = url
            .as_str()
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .parse()
            .unwrap();
        // Niente da servire ancora: nessuna pagina e nessuna impronta.
        assert!(fetch_page(addr, &Who::Any, RELAY_ANN_PATH, 1000)
            .await
            .is_err());
        assert_eq!(check_identity(addr, &id.public()).await.unwrap(), None);
        *pages.ann.lock().unwrap() = b"annuncio".to_vec();
        *pages.peers.lock().unwrap() = vec![7u8; 20_000];
        assert_eq!(
            fetch_page(addr, &Who::Any, RELAY_ANN_PATH, 1000)
                .await
                .unwrap(),
            b"annuncio"
        );
        assert_eq!(
            fetch_page(addr, &Who::Any, RELAY_PEERS_PATH, 32 * 1024)
                .await
                .unwrap(),
            vec![7u8; 20_000]
        );
        // Più lunga di quanto chi chiede è disposto a leggere.
        assert!(fetch_page(addr, &Who::Any, RELAY_PEERS_PATH, 1000)
            .await
            .is_err());
        // La prova d'identità dice quale annuncio il relay sta servendo.
        assert_eq!(
            check_identity(addr, &id.public()).await.unwrap(),
            Some(ann_tag(b"annuncio"))
        );
        *pages.ann.lock().unwrap() = b"annuncio nuovo".to_vec();
        assert_eq!(
            check_identity(addr, &id.public()).await.unwrap(),
            Some(ann_tag(b"annuncio nuovo"))
        );
        // Dietro il proxy il relay vero risponde come sempre.
        check_relay(addr, &Who::Plain).await.unwrap();
        // Indirizzi IPv6 della stessa /64 contano come uno; l'elenco dei pari ha anche un
        // tetto complessivo.
        let rate = LocalRate::default();
        let v6 = |last: u16| -> std::net::IpAddr {
            std::net::Ipv6Addr::new(0x2a02, 0x2479, 0x6f, 0xd00, 0, 0, 7, last).into()
        };
        for i in 0..LOCAL_REQUESTS_PER_MIN {
            assert!(rate.allow(v6(i as u16)));
        }
        assert!(!rate.allow(v6(9999)));
        assert!(rate.allow("2a02:2479:6f:d01::1".parse().unwrap()));
        for _ in 0..PEER_LISTS_PER_MIN {
            assert!(rate.allow_peer_list());
        }
        assert!(!rate.allow_peer_list());
        // Oltre il tetto di richieste al minuto il proxy non serve più quell'indirizzo...
        for _ in 0..LOCAL_REQUESTS_PER_MIN {
            let _ = fetch_page(addr, &Who::Any, RELAY_ANN_PATH, 1000).await;
        }
        assert!(fetch_page(addr, &Who::Any, RELAY_ANN_PATH, 1000)
            .await
            .is_err());
        assert!(check_identity(addr, &id.public()).await.is_err());
        // ...ma il relay resta raggiungibile: il /ping non passa di lì.
        check_relay(addr, &Who::Plain).await.unwrap();
        relay.shutdown().await;
    }

    /// La prova di raggiungibilità (GET /ping) si vede nel contatore del relay che la riceve,
    /// non in quello di un altro relay.
    #[tokio::test]
    async fn la_prova_arriva_al_relay_giusto() {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (a, url_a) = spawn_relay(bind, vec![], RelayLimits::default())
            .await
            .unwrap();
        let (b, _) = spawn_relay(bind, vec![], RelayLimits::default())
            .await
            .unwrap();
        let (a0, b0) = (a.http_connections(), b.http_connections());
        let addr: SocketAddr = url_a
            .as_str()
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .parse()
            .unwrap();
        crate::relays::check_relay(addr, &Who::Plain).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(a.http_connections() > a0);
        assert_eq!(b.http_connections(), b0);
        a.shutdown().await;
        b.shutdown().await;
    }
    use iroh::{protocol::Router, EndpointAddr, TransportAddr};
    use iroh_blobs::{
        protocol::{ChunkRanges, GetRequest},
        store::mem::MemStore,
    };

    #[test]
    fn conto_dei_chunk() {
        use bao_tree::ChunkNum;
        let r = iroh_blobs::protocol::ChunkRanges::from(ChunkNum(0)..ChunkNum(100))
            | iroh_blobs::protocol::ChunkRanges::from(ChunkNum(200)..ChunkNum(250));
        assert_eq!(requested_chunks(&r), 150);
        assert_eq!(
            requested_chunks(&iroh_blobs::protocol::ChunkRanges::all()),
            BLOCK_CHUNKS
        );
        assert!(padding_allowed(0, 2 * BLOCK_CHUNKS));
        assert!(!padding_allowed(0, 2 * BLOCK_CHUNKS + 1));
        assert!(padding_allowed(80 * BLOCK_CHUNKS, 12 * BLOCK_CHUNKS));
    }

    /// Il fornitore serve solo gli hash ammessi e il riempimento entro il limite.
    #[tokio::test]
    async fn il_fornitore_serve_solo_il_contenuto_richiesto() {
        let (relay, url) = spawn_relay(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            RelayLimits::default(),
        )
        .await
        .unwrap();
        let provider_store = MemStore::new();
        let ammesso = provider_store
            .add_bytes(vec![1u8; 1000])
            .await
            .unwrap()
            .hash;
        let segreto = provider_store
            .add_bytes(vec![2u8; 1000])
            .await
            .unwrap()
            .hash;
        ensure_padding(&provider_store).await.unwrap();

        let a_secret = new_secret();
        let b = relay_only_endpoint(
            new_secret(),
            url.clone(),
            None,
            vec![iroh_blobs::ALPN.to_vec()],
        )
        .await
        .unwrap();
        let b_id = b.id();
        let (gate, _c, _d) = GatedBlobs::new(
            &provider_store,
            a_secret.public(),
            Arc::new(HashSet::from([ammesso])),
        );
        let _router = Router::builder(b).accept(iroh_blobs::ALPN, gate).spawn();

        let a = relay_only_endpoint(a_secret, url.clone(), None, vec![])
            .await
            .unwrap();
        let addr = EndpointAddr::from_parts(b_id, [TransportAddr::Relay(dial_url(&url))]);
        let conn = a.connect(addr, iroh_blobs::ALPN).await.unwrap();
        let mine = MemStore::new();
        let get = |h: Hash| GetRequest::blob_ranges(h, ChunkRanges::all());

        assert!(mine
            .remote()
            .execute_get(conn.clone(), get(ammesso))
            .await
            .is_ok());
        assert!(mine
            .remote()
            .execute_get(conn.clone(), get(segreto))
            .await
            .is_err());
        // Dati veri chiesti: un blocco (intervallo aperto). Ammessi 2 blocchi + 1/8 di
        // riempimento: i primi due passano, il terzo viene rifiutato.
        for n in 0..3 {
            let pad = MemStore::new();
            let r = pad
                .remote()
                .execute_get(conn.clone(), get(padding_hash()))
                .await;
            assert_eq!(r.is_ok(), n < 2, "riempimento {n}: {r:?}");
        }
        relay.shutdown().await;
    }

    /// M9: verso un relay con identità si passa da TLS, e chi non ha quella chiave non entra
    /// nel mezzo. I trasferimenti funzionano anche così.
    #[tokio::test(flavor = "multi_thread")]
    async fn relay_con_tls_e_chiave_fissata() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let id = Arc::new(crate::relays::PowIdentity::load_or_create(dir.path(), "relay").unwrap());
        let limits = RelayLimits {
            signer: Some(RelaySigner::new(id.clone())),
            ..Default::default()
        };
        // L'osservatore sta davanti al relay: l'URL pubblico è il suo.
        let tap = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tap_addr = tap.local_addr().unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        // Anche nella forma di un IPv6, che per iroh ha bisogno di un nome (qui è un IPv4
        // travestito: non tutte le macchine di prova hanno IPv6).
        let via6: RelayUrl = format!("http://[::ffff:127.0.0.1]:{}", tap_addr.port())
            .parse()
            .unwrap();
        let publics = vec![
            format!("https://{tap_addr}"),
            tls_url(&via6).unwrap().to_string(),
        ];
        let (relay, _) = spawn_relay(addr, publics, limits).await.unwrap();
        let url: RelayUrl = format!("http://{addr}").parse().unwrap();
        let node = id.public();
        let (dialed, who) = dial(&url, Some(node));
        assert_eq!((dialed.scheme(), who), ("https", Who::Node(node)));

        // Chiave giusta, qualunque chiave, chiave sbagliata.
        for (who, ok) in [
            (Who::Node(node), true),
            (Who::Any, true),
            (Who::Node([9; 32]), false),
        ] {
            assert_eq!(
                crate::relays::check_relay(addr, &who).await.is_ok(),
                ok,
                "{who:?}"
            );
        }
        assert!(!relay_unusable(&url, Some(node)).await);
        assert!(relay_unusable(&url, Some([9; 32])).await);

        // Chi osserva la linea non legge né la richiesta né gli endpoint.
        let seen: Arc<Mutex<Vec<u8>>> = Default::default();
        let seen2 = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = tap.accept().await {
                let seen = seen2.clone();
                tokio::spawn(async move {
                    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
                    let (mut a, mut b) = (vec![0u8; 16384], vec![0u8; 16384]);
                    loop {
                        tokio::select! {
                            n = c.read(&mut a) => match n {
                                Ok(n) if n > 0 => {
                                    seen.lock().unwrap().extend_from_slice(&a[..n]);
                                    s.write_all(&a[..n]).await.unwrap();
                                }
                                _ => return,
                            },
                            n = s.read(&mut b) => match n {
                                Ok(n) if n > 0 => {
                                    seen.lock().unwrap().extend_from_slice(&b[..n]);
                                    if c.write_all(&b[..n]).await.is_err() { return }
                                }
                                _ => return,
                            },
                        }
                    }
                });
            }
        });
        let via: RelayUrl = format!("http://{tap_addr}").parse().unwrap();
        let echo = b"latens/prova".to_vec();
        for via in [via, via6] {
            seen.lock().unwrap().clear();
            let (via, echo) = (&via, &echo);
            let b = relay_only_endpoint(new_secret(), via.clone(), Some(node), vec![echo.clone()])
                .await
                .unwrap();
            let a = relay_only_endpoint(new_secret(), via.clone(), Some(node), vec![])
                .await
                .unwrap();
            let b_id = b.id();
            let server = tokio::spawn(async move {
                let conn = b.accept().await.unwrap().await.unwrap();
                let mut r = conn.accept_uni().await.unwrap();
                r.read_to_end(100).await.unwrap()
            });
            let to = iroh::EndpointAddr::from_parts(
                b_id,
                [iroh::TransportAddr::Relay(dial(via, Some(node)).0)],
            );
            let conn = tokio::time::timeout(Duration::from_secs(20), a.connect(to, echo))
                .await
                .unwrap()
                .unwrap();
            let mut w = conn.open_uni().await.unwrap();
            w.write_all(b"ciao").await.unwrap();
            w.finish().unwrap();
            assert_eq!(server.await.unwrap(), b"ciao");
            let seen = seen.lock().unwrap().clone();
            let has = |x: &[u8]| seen.windows(x.len()).any(|w| w == x);
            assert!(seen.len() > 1000);
            assert!(!has(b"GET ") && !has(b"HTTP/1.1"), "HTTP in chiaro");
            assert!(
                !has(b_id.as_bytes()) && !has(a.id().as_bytes()),
                "endpoint in chiaro"
            );
        }
        relay.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Il ritmo di un secchiello cambia mentre qualcuno lo sta usando.
    #[tokio::test]
    async fn il_ritmo_cambia_al_volo() {
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        let bps = Arc::new(AtomicU64::new(100_000));
        let b = Bucket::new(&bps);
        b.take(100_000).await; // la raffica iniziale
        let t = std::time::Instant::now();
        b.take(50_000).await;
        assert!(
            t.elapsed() >= Duration::from_millis(400),
            "{:?}",
            t.elapsed()
        );
        bps.store(10_000_000, Relaxed);
        let t = std::time::Instant::now();
        b.take(500_000).await;
        assert!(
            t.elapsed() < Duration::from_millis(300),
            "{:?}",
            t.elapsed()
        );
        bps.store(0, Relaxed);
        let t = std::time::Instant::now();
        b.take(1_000_000_000).await;
        assert!(t.elapsed() < Duration::from_millis(100));
    }
}
