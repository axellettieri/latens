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
    /// Firma con l'identità del relay: con questa il relay risponde a `GET /latens-id?n=…`
    /// e chi lo verifica sa che all'indirizzo risponde proprio il relay annunciato.
    pub signer: Option<RelaySigner>,
}

/// Firma con l'identità di un relay.
pub type RelaySigner = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Prefisso dei messaggi firmati dalla prova d'identità del relay.
pub const RELAY_ID_DOMAIN: &[u8] = b"latens v1 relay identity";

/// Percorso della prova d'identità.
pub const RELAY_ID_PATH: &str = "/latens-id?n=";

/// Relay in esecuzione: il server iroh ed eventualmente il proxy che applica il tetto totale.
pub struct RelayHandle {
    server: Server,
    proxy: Option<tokio::task::JoinHandle<()>>,
}

impl RelayHandle {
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

/// Avvia un relay. Solo HTTP per ora: il contenuto è comunque cifrato end-to-end da QUIC.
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
    // Il proxy davanti al relay serve per il tetto totale e per la prova d'identità.
    let bps = limits.total.unwrap_or(0);
    let (listener, proxy) = if bps == 0 && limits.signer.is_none() {
        (outer, None)
    } else {
        let inner = std::net::TcpListener::bind(("127.0.0.1", 0))
            .with_context(|| crate::tr!("cli.data.bind_interno_del_relay"))?;
        let inner_addr = inner.local_addr()?;
        outer.set_nonblocking(true)?;
        let outer = tokio::net::TcpListener::from_std(outer)?;
        let load = (bps > 0).then(|| {
            limits
                .load
                .clone()
                .unwrap_or_else(crate::load::NetLoad::spawn_monitor)
        });
        *PROXY_LOCAL.lock().unwrap() = Some(SocketAddr::new(
            [127, 0, 0, 1].into(),
            outer.local_addr()?.port(),
        ));
        (
            inner,
            Some(tokio::spawn(throttled_proxy(
                outer,
                inner_addr,
                bps,
                load,
                limits.signer.clone(),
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
        all.push(local.clone());
        relay.relay_urls = Some(RelayUrls::new(all)?);
        set_local_alias(Some((publics, local)));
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

/// Connessioni contemporanee al massimo verso il relay integrato, in totale e per indirizzo.
const MAX_PROXY_CONNECTIONS: usize = 2048;
const MAX_PER_IP: usize = 32;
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
    bps: u64,
    load: Option<Arc<crate::load::NetLoad>>,
    signer: Option<RelaySigner>,
) {
    let (up, down) = if bps > 0 {
        (
            Some(Arc::new(Bucket::new(bps))),
            Some(Arc::new(Bucket::new(bps))),
        )
    } else {
        (None, None)
    };
    // Connessioni contemporanee al massimo: oltre, le nuove si chiudono subito.
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_PROXY_CONNECTIONS));
    let per_ip: Arc<Mutex<HashMap<std::net::IpAddr, usize>>> = Default::default();
    loop {
        let (mut client, peer) = match outer.accept().await {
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
        tokio::spawn(async move {
            let _permit = permit;
            let _ip = ip_guard;
            if let Some(signer) = &signer {
                if answer_identity(&mut client, signer).await {
                    return;
                }
            }
            // Linea satura: niente connessioni nuove (le verifiche /ping passano sempre,
            // altrimenti un relay pieno verrebbe scambiato per irraggiungibile).
            if load
                .as_ref()
                .is_some_and(|l| crate::load::saturated(l.bytes_per_sec(), bps))
            {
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
                _ = pump(cr, sw, up, activity.clone()) => {}
                _ = pump(sr, cw, down, activity.clone()) => {}
                _ = idle => {}
            }
        });
    }
}

/// Se la connessione chiede la prova d'identità, risponde con la firma del numero ricevuto
/// e restituisce `true`. Le altre richieste passano al relay senza essere consumate.
async fn answer_identity(client: &mut tokio::net::TcpStream, signer: &RelaySigner) -> bool {
    use tokio::io::AsyncWriteExt;
    let want = format!("GET {RELAY_ID_PATH}");
    let mut head = [0u8; 128];
    let mut n = 0;
    for _ in 0..20 {
        n = match tokio::time::timeout(Duration::from_secs(2), client.peek(&mut head)).await {
            Ok(Ok(n)) => n,
            _ => return false,
        };
        // Basta capire se è la prova (prefisso) e, se lo è, avere tutto il numero.
        let enough_to_decide = n >= want.len() || !want.as_bytes().starts_with(&head[..n]);
        if n == 0
            || (enough_to_decide
                && (!head[..n].starts_with(want.as_bytes()) || n >= want.len() + 64))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    if !head[..n].starts_with(want.as_bytes()) || n < want.len() + 64 {
        return false;
    }
    // Si consuma la richiesta prima di rispondere: chiudere con byte non letti nel buffer
    // farebbe arrivare un reset invece della risposta.
    {
        use tokio::io::AsyncReadExt;
        let mut sink = vec![0u8; n];
        if client.read_exact(&mut sink).await.is_err() {
            return true;
        }
        let mut rest = [0u8; 512];
        while !sink.windows(4).any(|w| w == b"\r\n\r\n") && sink.len() < 2048 {
            match tokio::time::timeout(Duration::from_millis(500), client.read(&mut rest)).await {
                Ok(Ok(k)) if k > 0 => sink.extend_from_slice(&rest[..k]),
                _ => break,
            }
        }
    }
    let hexn = &head[want.len()..want.len() + 64];
    let Some(nonce) = std::str::from_utf8(hexn).ok().and_then(unhex32) else {
        let _ = client
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return true;
    };
    let mut msg = RELAY_ID_DOMAIN.to_vec();
    msg.extend_from_slice(&nonce);
    let sig: String = signer(&msg).iter().map(|b| format!("{b:02x}")).collect();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sig}",
        sig.len()
    );
    let _ = client.write_all(resp.as_bytes()).await;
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
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    bucket: Option<Arc<Bucket>>,
    activity: Arc<std::sync::atomic::AtomicU64>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        activity.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(b) = &bucket {
            b.take(n).await;
        }
        if to.write_all(&buf[..n]).await.is_err() {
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
        let signer: RelaySigner = {
            let id = id.clone();
            Arc::new(move |m: &[u8]| id.sign(m))
        };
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
        crate::relays::check_relay(addr).await.unwrap();
        crate::relays::check_identity(addr, &id.public())
            .await
            .unwrap();
        assert!(crate::relays::check_identity(addr, &other.public())
            .await
            .is_err());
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
        crate::relays::check_relay(addr).await.unwrap();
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
        let b = relay_only_endpoint(new_secret(), url.clone(), vec![iroh_blobs::ALPN.to_vec()])
            .await
            .unwrap();
        let b_id = b.id();
        let (gate, _c, _d) = GatedBlobs::new(
            &provider_store,
            a_secret.public(),
            Arc::new(HashSet::from([ammesso])),
        );
        let _router = Router::builder(b).accept(iroh_blobs::ALPN, gate).spawn();

        let a = relay_only_endpoint(a_secret, url.clone(), vec![])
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
}
