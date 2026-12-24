//! Relay lato nodo: identità, annunci firmati e i loro canali (pagine HTTP del relay,
//! record di proprietà nella DHT, indice condiviso), verifiche di raggiungibilità. La rubrica
//! dei relay da usare nelle trattative è in `relay_book`.

use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::relay_tls::Who;
use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use latens::{
    directory::{
        canonical, directory_keys, relay_record_seal, PeerList, ProbeCall, ProbeReply,
        RelayAnnounce, RelayCard, ANNOUNCE_EVERY_SECS, ANNOUNCE_MAX_AGE_SECS, DIRECTORY_SHARDS,
        DIRECTORY_SLOTS, DIRECTORY_VERSION, MAX_PEERS, PEERS_VERSION, RELAY_RECORD_SLOTS,
    },
    pow::{find_id_pow, id_pow_ok},
    proto::{decode, encode, open, seal, Bytes32},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    control::{Control, IncomingCall},
    credits::{Issuer, PendingTokens, Wallet},
    shards::{pick_slot, read_chain, shard_seed},
};

pub use crate::relay_book::RelayBook;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random24() -> [u8; 24] {
    let mut b = [0u8; 24];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

// ---------------------------------------------------------------------------
// Identità con proof-of-work
// ---------------------------------------------------------------------------

/// Chiave Ed25519 salvata su file, con la sua prova di lavoro.
/// Il nodo ne ha due distinte: lo pseudonimo del catalogo e l'identità di relay,
/// così l'IP pubblico di un relay non si collega ai file che quel nodo condivide.
pub struct PowIdentity {
    pub(crate) key: SigningKey,
    pow: std::sync::OnceLock<u64>,
    pow_path: PathBuf,
}

impl PowIdentity {
    /// Carica `<nome>.key` (e `<nome>.pow`) dalla cartella, o li crea. Se la prova di lavoro
    /// manca la calcola: blocca per qualche minuto.
    pub fn load_or_create(data_dir: &Path, name: &str) -> Result<Self> {
        let id = Self::load_key(data_dir, name)?;
        id.pow();
        Ok(id)
    }

    /// Come [`PowIdentity::load_or_create`], senza calcolare la prova se manca: la fa la prima
    /// chiamata a [`PowIdentity::pow`].
    pub fn load_key(data_dir: &Path, name: &str) -> Result<Self> {
        crate::config::ensure_data_dir(data_dir)?;
        let path = data_dir.join(format!("{name}.key"));
        let seed: [u8; 32] = match std::fs::read(&path) {
            Ok(b) => b
                .try_into()
                .map_err(|_| anyhow!(crate::tr!("cli.relays.danneggiato", path.display())))?,
            Err(_) => {
                let seed = crate::data::random32();
                crate::secret::write_secret(&path, &seed)
                    .with_context(|| crate::tr!("cli.config.scrittura", path.display()))?;
                seed
            }
        };
        let key = SigningKey::from_bytes(&seed);
        let public = key.verifying_key().to_bytes();
        let pow_path = data_dir.join(format!("{name}.pow"));
        let pow = std::sync::OnceLock::new();
        if let Some(n) = std::fs::read(&pow_path)
            .ok()
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .filter(|n| id_pow_ok(&public, *n))
        {
            let _ = pow.set(n);
        }
        Ok(Self { key, pow, pow_path })
    }

    /// La prova di lavoro c'è già: [`PowIdentity::pow`] risponde subito.
    pub fn is_proven(&self) -> bool {
        self.pow.get().is_some()
    }

    /// Prova di lavoro dell'identità. Se manca la calcola con metà dei processori, una
    /// identità alla volta: blocca per qualche minuto.
    pub fn pow(&self) -> u64 {
        *self.pow.get_or_init(|| {
            static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
            let threads = std::thread::available_parallelism().map_or(1, |n| n.get() / 2);
            let n = find_id_pow(&self.public(), threads);
            std::fs::write(&self.pow_path, n.to_le_bytes()).ok();
            n
        })
    }

    pub fn public(&self) -> Bytes32 {
        self.key.verifying_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg).to_bytes().to_vec()
    }

    /// Seme della chiave: è anche il proprietario del record DHT del relay.
    pub(crate) fn seed(&self) -> Bytes32 {
        self.key.to_bytes()
    }
}

/// Esegue un calcolo di minuti in un thread a parte. Non `spawn_blocking`: alla chiusura il
/// programma aspetterebbe la fine del calcolo.
pub(crate) async fn long_work(f: impl FnOnce() + Send + 'static) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        f();
        let _ = tx.send(());
    });
    let _ = rx.await;
}

/// Verifica Ed25519 "strict": rifiuta chiavi deboli (di ordine piccolo, con cui esistono
/// firme valide per qualunque messaggio) e firme non canoniche (più firme valide per lo
/// stesso oggetto).
pub fn verify(public: &Bytes32, msg: &[u8], signature: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let Ok(sig) = ed25519_dalek::Signature::from_slice(signature) else {
        return false;
    };
    vk.verify_strict(msg, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// Annunci firmati e i loro canali
// ---------------------------------------------------------------------------

/// Scarto massimo tra gli orologi dei nodi.
pub const MAX_CLOCK_SKEW_SECS: u64 = 600;

/// Porta minima di un relay: sotto ci sono i servizi di sistema, e nessuno deve poter far
/// bussare gli altri nodi a quelle porte annunciandole.
pub const MIN_RELAY_PORT: u16 = 1024;

/// Indirizzo di un relay: pubblico (vedi [`public_socket`]) e con una porta non riservata.
pub fn relay_socket(url: &str) -> Result<SocketAddr> {
    let addr = public_socket(url)?;
    anyhow::ensure!(
        addr.port() >= MIN_RELAY_PORT,
        "{}",
        crate::tr!("cli.relays.indirizzo_non_pubblico")
    );
    Ok(addr)
}

/// Controlli comuni a ogni annuncio, da qualunque canale arrivi: versione, date, firma e
/// proof-of-work dell'identità, indirizzo pubblico, dimensioni.
pub fn valid_announce(a: &RelayAnnounce, t: u64) -> bool {
    // Niente annunci dal futuro: non scadrebbero mai e vincerebbero sempre sugli altri.
    a.version == DIRECTORY_VERSION
        && t.saturating_sub(a.created) <= ANNOUNCE_MAX_AGE_SECS
        && a.created <= t + MAX_CLOCK_SKEW_SECS
        && a.url.len() <= 80
        && a.probe_route.len() <= 8192
        && a.issuer_keys.len() <= 4
        && a.issuer_keys.iter().all(|k| k.der.len() <= 1024)
        && verify(&a.node, &a.signing_bytes(), &a.signature)
        && relay_socket(&a.url).is_ok()
        // Per ultima: è il controllo più costoso.
        && id_pow_ok(&a.node, a.id_pow)
}

/// Firma un annuncio per `url`.
pub fn sign_announce(
    identity: &PowIdentity,
    url: &str,
    limit_mbit: u32,
    probe_route: Vec<u8>,
    issuer_keys: Vec<latens::credits::IssuerKey>,
) -> RelayAnnounce {
    let mut a = RelayAnnounce {
        version: DIRECTORY_VERSION,
        url: canonical(url),
        limit_mbit,
        probe_route,
        issuer_keys,
        created: now(),
        node: identity.public(),
        id_pow: identity.pow(),
        signature: Vec::new(),
    };
    a.signature = identity.sign(&a.signing_bytes());
    a
}

fn read_announce(seal_key: &Bytes32, data: &[u8], t: u64) -> Option<RelayAnnounce> {
    let a: RelayAnnounce = decode(&open(seal_key, data)?)?;
    valid_announce(&a, t).then_some(a)
}

/// Annunci validi presenti nell'indice condiviso: al massimo uno per identità e famiglia
/// di indirizzi (il più recente). L'indice è scrivibile da chiunque: è solo un
/// suggerimento, e ciò che manca qui non sparisce dalla rubrica di nessuno.
pub async fn read_directory(control: &Control) -> Result<Vec<RelayAnnounce>> {
    crate::control::tagged("relay", read_directory_inner(control)).await
}

async fn read_directory_inner(control: &Control) -> Result<Vec<RelayAnnounce>> {
    let keys = directory_keys();
    let t = now();
    let chain = read_chain(
        control,
        &keys.owner_seed,
        DIRECTORY_SLOTS,
        DIRECTORY_SHARDS,
        |d| read_announce(&keys.seal_key, d, t),
    )
    .await?;
    // Al massimo un URL per famiglia (IPv4, IPv6) per identità di relay: il più recente.
    // Chi ha un /64 intero non può riempire l'indice con mille indirizzi. Chi annuncia
    // l'URL di un altro con la propria identità non nasconde il vero relay: la prova
    // d'identità dirà quale dei due risponde davvero.
    let mut by_family: std::collections::HashMap<(Bytes32, bool), RelayAnnounce> =
        std::collections::HashMap::new();
    for a in chain
        .into_iter()
        .flat_map(|s| s.slots.into_iter().flatten())
    {
        let k = (a.node, latens::directory::is_v6_url(&a.url));
        if by_family.get(&k).is_none_or(|old| old.created < a.created) {
            by_family.insert(k, a);
        }
    }
    Ok(by_family.into_values().collect())
}

/// Firma e scrive nell'indice l'annuncio di un relay (prove e simulazioni; il nodo usa
/// [`RelayPublisher`]).
pub async fn announce(
    control: &Control,
    identity: &PowIdentity,
    url: &str,
    limit_mbit: u32,
    probe_route: Vec<u8>,
    issuer_keys: Vec<latens::credits::IssuerKey>,
) -> Result<()> {
    let a = sign_announce(identity, url, limit_mbit, probe_route, issuer_keys);
    write_index(control, &a).await
}

/// Scrive un annuncio nell'indice condiviso. Casella: la nostra precedente, poi una libera
/// o scaduta, infine la più vecchia.
pub async fn write_index(control: &Control, a: &RelayAnnounce) -> Result<()> {
    crate::control::tagged("relay", write_index_inner(control, a)).await
}

async fn write_index_inner(control: &Control, a: &RelayAnnounce) -> Result<()> {
    let keys = directory_keys();
    let t = now();
    let chain = read_chain(
        control,
        &keys.owner_seed,
        DIRECTORY_SLOTS,
        DIRECTORY_SHARDS,
        |d| read_announce(&keys.seal_key, d, t),
    )
    .await?;
    let (shard, idx) = pick_slot(
        &chain,
        DIRECTORY_SLOTS,
        DIRECTORY_SHARDS,
        // La nostra casella per questa famiglia (IPv4 o IPv6): se l'IP cambia (dinamico),
        // l'annuncio nuovo sostituisce il vecchio invece di aggiungersi.
        |old| {
            old.node == a.node
                && latens::directory::is_v6_url(&old.url) == latens::directory::is_v6_url(&a.url)
        },
        |old| old.created,
    );
    control
        .write_slot(
            &shard_seed(&keys.owner_seed, shard),
            DIRECTORY_SLOTS,
            idx,
            seal(&keys.seal_key, &encode(a), random24()),
        )
        .await
}

/// Annunci validi di `node` dentro una `RelayCard`: al massimo uno per famiglia.
fn card_announces(card: RelayCard, node: Option<&Bytes32>, t: u64) -> Vec<RelayAnnounce> {
    let mut out: Vec<RelayAnnounce> = Vec::new();
    for a in card.announces.into_iter().take(4) {
        if node.is_some_and(|n| *n != a.node) || !valid_announce(&a, t) {
            continue;
        }
        let v6 = latens::directory::is_v6_url(&a.url);
        if !out
            .iter()
            .any(|o| o.node == a.node && latens::directory::is_v6_url(&o.url) == v6)
        {
            out.push(a);
        }
    }
    out
}

/// Scrive gli annunci del relay nel suo record di proprietà: la chiave del record deriva
/// dall'identità del relay e Veilid accetta solo valori firmati da quella chiave, quindi
/// nessun altro può sovrascriverlo.
pub async fn write_record(
    control: &Control,
    identity: &PowIdentity,
    announces: &[RelayAnnounce],
) -> Result<()> {
    let card = RelayCard {
        announces: announces.to_vec(),
    };
    let data = seal(&relay_record_seal(), &encode(&card), random24());
    crate::control::tagged(
        "relay",
        control.write_slot(&identity.seed(), RELAY_RECORD_SLOTS, 0, data),
    )
    .await
}

/// Annunci validi nel record di proprietà del relay `node` (vuoto se il record non c'è).
pub async fn read_record(control: &Control, node: &Bytes32) -> Result<Vec<RelayAnnounce>> {
    let raw =
        crate::control::tagged("relay", control.read_by_owner(node, RELAY_RECORD_SLOTS, 0)).await?;
    Ok(raw
        .and_then(|d| open(&relay_record_seal(), &d))
        .and_then(|d| decode::<RelayCard>(&d))
        .map(|c| card_announces(c, Some(node), now()))
        .unwrap_or_default())
}

// ---------------------------------------------------------------------------
// Verifica di raggiungibilità
// ---------------------------------------------------------------------------

static SIMULATION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Solo per la simulazione in un processo: accetta relay su 127.0.0.1. Nessun comando che
/// parla con la rete vera lo attiva.
pub fn allow_loopback_relays_for_simulation() {
    SIMULATION.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// La simulazione in un processo è attiva?
pub(crate) fn simulation() -> bool {
    SIMULATION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Relay ammessi per rete (/24 IPv4, /48 IPv6) nella lista di lavoro.
pub const RELAYS_PER_NETWORK: usize = 2;

/// Tetti per rete su una lista in ordine di URL (la scelta è la stessa per tutti i nodi).
/// La rubrica applica gli stessi tetti dando la precedenza ai relay anziani.
pub fn cap_per_network(mut urls: Vec<String>) -> Vec<String> {
    urls.sort();
    urls.dedup();
    crate::relay_book::cap_networks(urls, simulation())
}

/// IP pubblico: niente reti private, loopback, link-local, CGNAT.
/// Per IPv6 solo unicast globale (2000::/3), e niente indirizzi che incorporano un IPv4
/// (::ffff:a.b.c.d, NAT64 64:ff9b::/96 e 6to4 2002::/16): servirebbero a far bussare
/// gli altri nodi a una rete privata IPv4 passando per IPv6.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && !(s[0] == 0x0064 && s[1] == 0xff9b)
                && v6.to_ipv4_mapped().is_none()
        }
    }
}

/// L'URL di un relay dev'essere `http://IP-pubblico:porta`: niente nomi (non si sa dove
/// puntano), niente indirizzi privati (un nodo non deve poter far bussare gli altri alla
/// rete di casa loro).
pub fn public_socket(url: &str) -> Result<SocketAddr> {
    let rest = canonical(url);
    let rest = rest
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!(crate::tr!("cli.relays.solo_url_http")))?;
    let addr: SocketAddr = rest
        .parse()
        .map_err(|_| anyhow!(crate::tr!("cli.relays.serve_ip_porta_non_un")))?;
    let loopback_ok =
        SIMULATION.load(std::sync::atomic::Ordering::Relaxed) && addr.ip().is_loopback();
    if !(is_public_ip(addr.ip()) || loopback_ok) || addr.port() == 0 {
        bail!("{}", crate::tr!("cli.relays.indirizzo_non_pubblico"));
    }
    Ok(addr)
}

/// Controlla che all'indirizzo risponda davvero un relay iroh (GET /ping → 200).
pub async fn check_relay(addr: SocketAddr, who: &Who) -> Result<()> {
    let fut = async {
        let mut s = crate::relay_tls::connect(addr, who).await?;
        let req = format!("GET /ping HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).await?;
        anyhow::Ok(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"))
    };
    match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(Ok(true)) => Ok(()),
        Ok(Ok(false)) => bail!("{}", crate::tr!("cli.relays.risponde_ma_non_e_un")),
        Ok(Err(e)) => bail!("{e}"),
        Err(_) => bail!("{}", crate::tr!("cli.relays.nessuna_risposta_entro_s")),
    }
}

/// Controlla che all'indirizzo risponda il relay con l'identità `node`: gli si chiede di
/// firmare un numero casuale (`GET /latens-id?n=…`). Senza questa prova chiunque potrebbe
/// annunciare l'URL di un altro relay come proprio. Restituisce l'impronta dell'annuncio
/// che il relay serve ora, se la dichiara (vedi [`crate::data::RELAY_ANN_TAG_HEADER`]).
pub async fn check_identity(addr: SocketAddr, node: &Bytes32) -> Result<Option<String>> {
    let nonce = crate::data::random32();
    let who = &Who::Node(*node);
    let hexn: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let fut = async {
        let mut s = crate::relay_tls::connect(addr, who).await?;
        let req = format!(
            "GET {}{hexn} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n",
            crate::data::RELAY_ID_PATH
        );
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;
        let mut buf = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        while buf.len() < 1024 {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        anyhow::Ok(String::from_utf8_lossy(&buf).into_owned())
    };
    let resp = match tokio::time::timeout(Duration::from_secs(5), fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => bail!("{e}"),
        Err(_) => bail!("{}", crate::tr!("cli.relays.nessuna_risposta_entro_s")),
    };
    let (head, body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let body = body.trim();
    let sig: Vec<u8> = (0..body.len() / 2)
        .filter_map(|i| u8::from_str_radix(body.get(2 * i..2 * i + 2)?, 16).ok())
        .collect();
    let mut msg = crate::data::RELAY_ID_DOMAIN.to_vec();
    msg.extend_from_slice(&nonce);
    anyhow::ensure!(
        resp.starts_with("HTTP/1.1 200") && sig.len() == 64 && verify(node, &msg, &sig),
        "{}",
        crate::tr!("cli.relays.identity_mismatch")
    );
    let tag = head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim();
        (k.trim()
            .eq_ignore_ascii_case(crate::data::RELAY_ANN_TAG_HEADER)
            && v.len() == 16
            && v.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| v.to_ascii_lowercase())
    });
    Ok(tag)
}

/// Legge una pagina servita dal relay stesso (`/latens-ann`, `/latens-peers`): al massimo
/// `max` byte di contenuto.
pub async fn fetch_page(addr: SocketAddr, who: &Who, path: &str, max: usize) -> Result<Vec<u8>> {
    let fut = async {
        let mut s = crate::relay_tls::connect(addr, who).await?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            anyhow::ensure!(buf.len() <= max + 2048, "risposta troppo lunga");
            // Intestazioni complete e contenuto arrivato tutto: non serve aspettare la chiusura.
            if let Some((head, body)) = split_http(&buf) {
                if content_length(head).is_some_and(|l| body.len() >= l) {
                    break;
                }
            }
        }
        anyhow::Ok(buf)
    };
    let buf = match tokio::time::timeout(Duration::from_secs(8), fut).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => bail!("{e}"),
        Err(_) => bail!("{}", crate::tr!("cli.relays.nessuna_risposta_entro_s")),
    };
    let (head, body) = split_http(&buf)
        .filter(|(h, _)| h.starts_with(b"HTTP/1.1 200"))
        .ok_or_else(|| anyhow!(crate::tr!("cli.relays.risponde_ma_non_e_un")))?;
    let len = content_length(head).unwrap_or(body.len()).min(body.len());
    anyhow::ensure!(len <= max, "risposta troppo lunga");
    Ok(body[..len].to_vec())
}

fn split_http(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    Some((&buf[..i], &buf[i + 4..]))
}

fn content_length(head: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(head).lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse().ok())?
    })
}

/// Annunci firmati che il relay a questo indirizzo serve di sé (`GET /latens-ann`): solo
/// quelli validi. Chi chiama controlla che l'identità sia quella attesa e fa la prova
/// d'identità: da sola, questa pagina dice solo cosa il relay dichiara.
pub async fn fetch_card(addr: SocketAddr, t: u64) -> Result<Vec<RelayAnnounce>> {
    let raw = fetch_page(addr, &Who::Any, crate::data::RELAY_ANN_PATH, 16 * 1024).await?;
    let card: RelayCard =
        decode(&raw).ok_or_else(|| anyhow!(crate::tr!("cli.relays.risponde_ma_non_e_un")))?;
    Ok(card_announces(card, None, t))
}

/// Elenco dei pari del relay `node` (`GET /latens-peers`), se firmato da lui e recente.
pub async fn fetch_peers(addr: SocketAddr, node: &Bytes32, t: u64) -> Result<PeerList> {
    let raw = fetch_page(
        addr,
        &Who::Node(*node),
        crate::data::RELAY_PEERS_PATH,
        32 * 1024,
    )
    .await?;
    let list: PeerList =
        decode(&raw).ok_or_else(|| anyhow!(crate::tr!("cli.relays.risponde_ma_non_e_un")))?;
    anyhow::ensure!(
        list.version == PEERS_VERSION
            && list.node == *node
            && list.peers.len() <= MAX_PEERS
            && t.saturating_sub(list.created) <= ANNOUNCE_MAX_AGE_SECS
            && list.created <= t + MAX_CLOCK_SKEW_SECS
            && verify(node, &list.signing_bytes(), &list.signature),
        "{}",
        crate::tr!("cli.relays.identity_mismatch")
    );
    Ok(list)
}

/// Servizio di verifica in funzione: la route da mettere nell'annuncio.
pub struct ProbeService {
    pub route: Vec<u8>,
    task: tokio::task::JoinHandle<()>,
}

impl ProbeService {
    /// Falso se la route è morta (Veilid l'ha chiusa): va creato un servizio nuovo e
    /// l'annuncio va rifatto con la route nuova.
    pub fn alive(&self) -> bool {
        !self.task.is_finished()
    }
}

impl Drop for ProbeService {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Servizio di verifica offerto dai relay: altri nodi chiedono "prova a raggiungermi".
/// Chi supera la verifica riceve gettoni di contributo firmati alla cieca da `issuer`.
/// Al massimo una verifica ogni 2 s. Con `book`, il relay appena verificato viene anche
/// presentato alla rubrica: è così che un relay nuovo si diffonde senza passare dall'indice.
pub async fn serve_probes(
    control: &Control,
    issuer: Arc<Issuer>,
    book: Option<Arc<RelayBook>>,
) -> Result<ProbeService> {
    let mut listener = control.listen().await?;
    let route = listener.route.clone();
    let task = tokio::spawn(async move {
        let mut last = Instant::now() - Duration::from_secs(10);
        while let Some(IncomingCall { msg, reply }) = listener.calls.recv().await {
            let answer = match decode::<ProbeCall>(&msg) {
                None => ProbeReply::Unreachable("richiesta illeggibile".into()),
                Some(_) if last.elapsed() < Duration::from_secs(2) => {
                    ProbeReply::Unreachable("riprova".into())
                }
                Some(p) => {
                    last = Instant::now();
                    // Al richiedente si risponde solo "raggiungibile" o "no", senza il motivo:
                    // "rifiutata" e "nessuna risposta" direbbero se una porta di un terzo è
                    // chiusa o filtrata, e la verifica diventerebbe uno scanner di porte.
                    let unreachable = || ProbeReply::Unreachable(String::new());
                    match relay_socket(&p.url) {
                        Err(_) => unreachable(),
                        // La chiamata dev'essere firmata dall'identità che chiede, e all'indirizzo
                        // deve rispondere proprio quell'identità: niente prove per URL altrui.
                        Ok(_) if !verify(&p.node, &p.signing_bytes(), &p.signature) => {
                            unreachable()
                        }
                        Ok(addr) => match async {
                            check_relay(addr, &Who::Node(p.node)).await?;
                            check_identity(addr, &p.node).await
                        }
                        .await
                        {
                            Err(_) => unreachable(),
                            Ok(_) => {
                                if let Some(b) = &book {
                                    b.hint(p.node, addr);
                                }
                                // Gettoni solo a un relay che si annuncia: in rubrica con
                                // quell'URL, oppure con un annuncio firmato valido servito a
                                // quell'indirizzo. (Che l'URL sia suo l'ha già detto la prova
                                // d'identità.)
                                let mut sigs = Vec::new();
                                if !p.blinded.is_empty() {
                                    let announced =
                                        book.as_ref().is_some_and(|b| b.knows(&p.node, &p.url))
                                            || fetch_card(addr, now()).await.is_ok_and(|c| {
                                                c.iter().any(|a| {
                                                    a.node == p.node
                                                        && canonical(&a.url) == canonical(&p.url)
                                                })
                                            });
                                    if announced {
                                        sigs = issuer
                                            .issue(addr.ip(), &p.node, p.period, &p.blinded)
                                            .await;
                                        println!("{}", crate::tr!("cli.relays.verifica_di_raggiungibile_gettoni_emessi", p.url, sigs.len(), if sigs.is_empty() {
                                                crate::tr!("cli.relays.recent_issue")
                                            } else {
                                                String::new()
                                            }));
                                    } else {
                                        println!("{}", crate::tr!("cli.relays.verifica_di_raggiungibile_niente_gettoni", p.url));
                                    }
                                }
                                ProbeReply::Reachable(sigs)
                            }
                        },
                    }
                }
            };
            let _ = reply.send(encode(&answer));
        }
    });
    Ok(ProbeService { route, task })
}

/// Chiede ad altri relay (quelli verificati della rubrica) di raggiungere `url`.
/// `Some(true)` se almeno uno ci riesce, `Some(false)` se tutti falliscono,
/// `None` se nessuno è disponibile a verificare.
/// Con `wallet`, chiede anche i gettoni di contributo e li conserva.
pub async fn probe_from_network(
    control: &Control,
    url: &str,
    dir: &[RelayAnnounce],
    me: &Bytes32,
    wallet: Option<(&Wallet, &PowIdentity)>,
) -> Option<bool> {
    let mut asked = 0;
    let mine = canonical(url);
    // Tre relay a caso, ogni volta diversi: chi fa la verifica presenta anche il relay
    // agli altri, e tre relay fissi sarebbero un punto solo da cui passare.
    let mut others: Vec<&RelayAnnounce> = dir
        .iter()
        .filter(|a| !a.probe_route.is_empty() && a.node != *me && canonical(&a.url) != mine)
        .collect();
    shuffle(&mut others);
    for a in others.into_iter().take(3) {
        asked += 1;
        let pending = wallet.and_then(|(w, _)| PendingTokens::prepare(a, w));
        let mut call = ProbeCall {
            url: mine.clone(),
            period: pending.as_ref().map(|p| p.period()).unwrap_or(0),
            blinded: pending.as_ref().map(|p| p.blinded()).unwrap_or_default(),
            node: [0; 32],
            signature: Vec::new(),
        };
        if let Some((_, id)) = wallet {
            call.node = id.public();
            call.signature = id.sign(&call.signing_bytes());
        }
        let msg = encode(&call);
        match control
            .call(&a.probe_route, msg)
            .await
            .ok()
            .and_then(|r| decode::<ProbeReply>(&r))
        {
            Some(ProbeReply::Reachable(sigs)) => {
                if let (Some((w, _)), Some(p)) = (wallet, pending) {
                    let tokens = p.finalize(&sigs);
                    if !tokens.is_empty() {
                        println!(
                            "{}",
                            crate::tr!(
                                "cli.relays.ricevuti_gettoni_di_contributo_da",
                                tokens.len(),
                                a.url
                            )
                        );
                        w.add(tokens);
                    }
                }
                return Some(true);
            }
            Some(ProbeReply::Unreachable(e)) => {
                let e = if e.is_empty() {
                    crate::tr!("cli.relays.probe_negative")
                } else {
                    e
                };
                println!("{}", crate::tr!("cli.relays.verifica_da", a.url, e))
            }
            None => {}
        }
    }
    (asked > 0).then_some(false)
}

// ---------------------------------------------------------------------------
// Il relay di questo nodo
// ---------------------------------------------------------------------------

/// Indirizzo locale del relay ospitato da questo nodo, se `url` è il suo URL pubblico.
pub(crate) fn own_local(url: &str) -> Option<SocketAddr> {
    let relay: iroh::RelayUrl = url.parse().ok()?;
    let dial = crate::data::dial_url(&relay);
    if dial == relay {
        return None;
    }
    let host = dial.host_str()?.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(host, dial.port()?))
}

/// Indirizzo a cui chiedere prova d'identità e pagine di un relay: il suo indirizzo
/// pubblico, oppure, per il relay di questo nodo, il proxy locale che gli sta davanti
/// (dall'interno della rete di casa l'IP pubblico può non essere raggiungibile).
pub(crate) fn own_side(url: &str, addr: SocketAddr) -> SocketAddr {
    match own_local(url) {
        Some(local) => crate::data::own_identity_addr().unwrap_or(local),
        None => addr,
    }
}

/// Attesa minima prima di riscrivere nell'indice un annuncio che qualcuno ha tolto, e tra
/// due versioni dell'elenco dei pari: chi sovrascrive di continuo non ci fa scrivere di
/// continuo.
const REWRITE_MIN: Duration = Duration::from_secs(30 * 60);
/// Lo stesso per l'elenco dei pari di un relay di avvio.
const SEED_PEERS_MIN: Duration = Duration::from_secs(5 * 60);
/// L'annuncio nell'indice si rinnova quando è più vecchio di così (vale 3 giorni).
const INDEX_REWRITE_SECS: u64 = 86_400;

/// Pubblica gli annunci del relay di questo nodo sui tre canali: le pagine servite dal
/// relay stesso, il record di proprietà nella DHT e l'indice condiviso.
pub struct RelayPublisher {
    identity: Arc<PowIdentity>,
    pages: Arc<crate::data::RelayPages>,
    state: Mutex<PubState>,
}

#[derive(Default)]
struct PubState {
    /// Annunci firmati correnti e impronta di ciò che dicono (senza la data di firma).
    announces: Vec<RelayAnnounce>,
    content: Option<[u8; 32]>,
    /// Data di firma degli annunci scritti nel record di proprietà.
    record: Option<u64>,
    /// Data di firma dell'ultimo annuncio scritto nell'indice, e quando.
    index: Option<(u64, Instant)>,
    /// Impronta e momento dell'ultimo elenco dei pari firmato.
    peers: Option<([u8; 32], Instant)>,
}

impl RelayPublisher {
    pub fn new(identity: Arc<PowIdentity>, pages: Arc<crate::data::RelayPages>) -> Self {
        Self {
            identity,
            pages,
            state: Mutex::default(),
        }
    }

    /// Firma gli annunci per questi URL (uno per famiglia di indirizzi) se qualcosa è
    /// cambiato o sono vecchi, e li mette sulla pagina del relay. Restituisce quelli
    /// correnti.
    pub fn prepare(
        &self,
        urls: &[String],
        limit_mbit: u32,
        probe_route: &[u8],
        issuer_keys: &[latens::credits::IssuerKey],
    ) -> Vec<RelayAnnounce> {
        let content =
            *blake3::hash(&encode(&(urls, limit_mbit, probe_route, issuer_keys))).as_bytes();
        let mut st = self.state.lock().unwrap();
        let fresh = st.content == Some(content)
            && st
                .announces
                .first()
                .is_some_and(|a| now().saturating_sub(a.created) < ANNOUNCE_EVERY_SECS);
        if !fresh {
            st.announces = urls
                .iter()
                .take(2)
                .map(|u| {
                    sign_announce(
                        &self.identity,
                        u,
                        limit_mbit,
                        probe_route.to_vec(),
                        issuer_keys.to_vec(),
                    )
                })
                .collect();
            st.content = Some(content);
            *self.pages.ann.lock().unwrap() = encode(&RelayCard {
                announces: st.announces.clone(),
            });
        }
        st.announces.clone()
    }

    /// Scrive gli annunci correnti nel record di proprietà (a ogni firma nuova) e
    /// nell'indice condiviso, ma lì solo quando serve: se all'ultima lettura della rubrica
    /// l'annuncio mancava (mai scritto, scaduto, o tolto da qualcuno), portava un altro
    /// indirizzo, o aveva più di un giorno. Un riavvio con lo stesso indirizzo non tocca
    /// l'indice: chi conosce già il relay prende l'annuncio nuovo dalla sua pagina, e ogni
    /// scrittura nell'indice è una lettura in più per tutti i nodi della rete.
    pub async fn publish(&self, control: &Control, book: &RelayBook) -> Result<()> {
        use crate::relay_book::IndexEntry;
        let (announces, record, index) = {
            let st = self.state.lock().unwrap();
            (st.announces.clone(), st.record, st.index)
        };
        let Some(created) = announces.first().map(|a| a.created) else {
            return Ok(());
        };
        let mut result = Ok(());
        if record != Some(created) {
            match write_record(control, &self.identity, &announces).await {
                Ok(()) => self.state.lock().unwrap().record = Some(created),
                Err(e) => result = Err(e),
            }
        }
        let t = now();
        // Questi stessi annunci li abbiamo appena scritti (la rubrica non ha ancora
        // riletto l'indice), oppure abbiamo scritto da poco: chi li toglie di continuo non
        // ci fa scrivere di continuo.
        let same = index.is_some_and(|(c, at)| c == created && at.elapsed() < REWRITE_MIN);
        let recent = index.is_some_and(|(_, at)| at.elapsed() < REWRITE_MIN);
        let mut wrote = false;
        for a in &announces {
            let url = canonical(&a.url);
            let v6 = latens::directory::is_v6_url(&url);
            let due = !same
                && match book.index_entry(&a.node, v6) {
                    IndexEntry::Unknown => false,
                    IndexEntry::Missing => !recent,
                    IndexEntry::Present {
                        url: there,
                        created,
                    } => {
                        there != url || (!recent && t.saturating_sub(created) >= INDEX_REWRITE_SECS)
                    }
                };
            if due {
                match write_index(control, a).await {
                    Ok(()) => wrote = true,
                    Err(e) => result = Err(e),
                }
            }
        }
        if wrote {
            self.state.lock().unwrap().index = Some((created, Instant::now()));
        }
        result
    }

    /// Gli annunci correnti sono stati pubblicati nella rete (record di proprietà).
    pub fn announced(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.announces
            .first()
            .is_some_and(|a| st.record == Some(a.created))
    }

    /// Aggiorna la pagina con l'elenco dei pari: i relay verificati dalla rubrica. Si
    /// rifirma quando l'elenco cambia (non più di una volta ogni mezz'ora; un relay di avvio,
    /// da cui i nodi nuovi imparano chi è anziano, ogni 5 minuti) e comunque ogni
    /// tanto, perché un elenco troppo vecchio non viene accettato.
    pub fn update_peers(&self, book: &RelayBook) {
        // Solo un relay di avvio dice anche da quanto conosce gli altri relay.
        let seed = book.is_seed(&self.identity.public());
        let min = if seed { SEED_PEERS_MIN } else { REWRITE_MIN };
        let peers = book.peer_entries(seed);
        let digest = *blake3::hash(&encode(&peers)).as_bytes();
        let mut st = self.state.lock().unwrap();
        let due = match st.peers {
            None => true,
            Some((d, at)) => {
                (d != digest && at.elapsed() >= min)
                    || at.elapsed().as_secs() >= ANNOUNCE_EVERY_SECS
            }
        };
        if !due {
            return;
        }
        let mut list = PeerList {
            version: PEERS_VERSION,
            created: now(),
            node: self.identity.public(),
            peers,
            signature: Vec::new(),
        };
        list.signature = self.identity.sign(&list.signing_bytes());
        *self.pages.peers.lock().unwrap() = encode(&list);
        st.peers = Some((digest, Instant::now()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MemControl;

    #[test]
    fn solo_indirizzi_pubblici() {
        assert!(public_socket("http://94.165.167.39:3340").is_ok());
        assert!(public_socket("http://94.165.167.39:3340/").is_ok());
        assert!(public_socket("http://[2a01:4f8::1]:3340").is_ok());
        for bad in [
            "http://192.168.178.9:3340",
            "http://127.0.0.1:3340",
            "http://100.70.1.1:3340",
            "http://relay.example:3340",
            "https://94.165.167.39:3340",
            "http://[fe80::1]:3340",
            "http://94.165.167.39:0",
        ] {
            assert!(public_socket(bad).is_err(), "{bad} accettato");
        }
    }

    #[tokio::test]
    async fn annuncio_letto_dalla_directory_e_ripubblicato_nella_stessa_casella() {
        let control = Control::Mem(MemControl::default());
        let dir = tempfile::tempdir().unwrap();
        let id = PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        // Stessa identità ricaricata: stesso proof-of-work dal file.
        assert_eq!(
            PowIdentity::load_or_create(dir.path(), "relay")
                .unwrap()
                .pow(),
            id.pow()
        );

        announce(
            &control,
            &id,
            "http://94.165.167.39:3340",
            50,
            vec![],
            vec![],
        )
        .await
        .unwrap();
        announce(
            &control,
            &id,
            "http://94.165.167.40:3340/",
            50,
            vec![],
            vec![],
        )
        .await
        .unwrap();
        let other = PowIdentity::load_or_create(dir.path(), "altro").unwrap();
        announce(
            &control,
            &other,
            "http://203.0.113.7:3340",
            20,
            vec![],
            vec![],
        )
        .await
        .unwrap();

        let mut urls: Vec<String> = read_directory(&control)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.url)
            .collect();
        urls.sort();
        // Il primo annuncio è stato sostituito dal secondo (IP cambiato), non duplicato.
        assert_eq!(
            urls,
            vec!["http://203.0.113.7:3340", "http://94.165.167.40:3340"]
        );
    }

    #[tokio::test]
    async fn annuncio_falsificato_ignorato() {
        let control = Control::Mem(MemControl::default());
        let dir = tempfile::tempdir().unwrap();
        let id = PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        let keys = directory_keys();
        let mut a = sign_announce(&id, "http://203.0.113.9:3340", 10, vec![], vec![]);
        assert!(valid_announce(&a, now()));
        a.url = "http://203.0.113.10:3340".into(); // alterato dopo la firma
        control
            .write_slot(
                &keys.owner_seed,
                DIRECTORY_SLOTS,
                0,
                seal(&keys.seal_key, &encode(&a), random24()),
            )
            .await
            .unwrap();
        assert!(read_directory(&control).await.unwrap().is_empty());
    }

    #[test]
    fn annunci_non_validi() {
        let dir = tempfile::tempdir().unwrap();
        let id = PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        let t = now();
        let sign = |mut a: RelayAnnounce| {
            a.signature = id.sign(&a.signing_bytes());
            a
        };
        let good = sign_announce(&id, "http://203.0.113.9:3340", 0, vec![], vec![]);
        assert!(valid_announce(&good, t));
        // Scaduto: firmato da più di tre giorni.
        assert!(!valid_announce(&good, t + ANNOUNCE_MAX_AGE_SECS + 60));
        // Firmato "nel futuro": non scadrebbe mai.
        let mut a = good.clone();
        a.created = t + MAX_CLOCK_SKEW_SECS + 60;
        assert!(!valid_announce(&sign(a), t));
        // Porta di sistema: nessuno deve far bussare gli altri lì.
        let mut a = good.clone();
        a.url = "http://203.0.113.9:443".into();
        assert!(!valid_announce(&sign(a), t));
        // Indirizzo privato.
        let mut a = good.clone();
        a.url = "http://192.168.1.10:3340".into();
        assert!(!valid_announce(&sign(a), t));
        // Versione vecchia.
        let mut a = good.clone();
        a.version = DIRECTORY_VERSION - 1;
        assert!(!valid_announce(&sign(a), t));
    }

    #[test]
    fn annuncio_firmato_una_volta_e_servito_dal_relay() {
        let dir = tempfile::tempdir().unwrap();
        let id = Arc::new(PowIdentity::load_or_create(dir.path(), "relay").unwrap());
        let pages: Arc<crate::data::RelayPages> = Arc::default();
        let p = RelayPublisher::new(id.clone(), pages.clone());
        let urls = [
            "http://50.60.1.1:3340".to_string(),
            "http://[2a02:2479:6f:d00::1]:3340".to_string(),
        ];
        let first = p.prepare(&urls, 0, b"route", &[]);
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|a| valid_announce(a, now())));
        // L'annuncio è sulla pagina del relay.
        let card: RelayCard = decode(&pages.ann.lock().unwrap()).unwrap();
        assert_eq!(card.announces, first);
        let tag = crate::data::ann_tag(&pages.ann.lock().unwrap());
        // Niente di cambiato: stessa firma, stessa pagina.
        assert_eq!(p.prepare(&urls, 0, b"route", &[]), first);
        assert_eq!(crate::data::ann_tag(&pages.ann.lock().unwrap()), tag);
        // Route nuova: annuncio nuovo, e l'impronta della pagina cambia.
        let second = p.prepare(&urls, 0, b"altra route", &[]);
        assert_eq!(second[0].probe_route, b"altra route");
        assert_ne!(crate::data::ann_tag(&pages.ann.lock().unwrap()), tag);
        assert!(!p.announced());
    }

    #[tokio::test]
    async fn record_di_proprieta_letto_per_identita() {
        let control = Control::Mem(MemControl::default());
        let dir = tempfile::tempdir().unwrap();
        let id = PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        let other = PowIdentity::load_or_create(dir.path(), "altro").unwrap();
        let mine = sign_announce(&id, "http://203.0.113.9:3340", 0, vec![], vec![]);
        let mine6 = sign_announce(&id, "http://[2a02:2479:6f:d00::1]:3340", 0, vec![], vec![]);
        // Nel record di un relay contano solo gli annunci firmati da lui: quello di un
        // altro, infilato lì, viene scartato.
        let foreign = sign_announce(&other, "http://203.0.113.50:3340", 0, vec![], vec![]);
        write_record(&control, &id, &[mine.clone(), foreign, mine6.clone()])
            .await
            .unwrap();
        assert_eq!(
            read_record(&control, &id.public()).await.unwrap(),
            vec![mine, mine6]
        );
        // Chi non ha un record non ha annunci.
        assert!(read_record(&control, &other.public())
            .await
            .unwrap()
            .is_empty());
    }
}

#[cfg(test)]
mod ipv6_tests {
    use super::*;

    #[test]
    fn indirizzi_ipv6_pubblici() {
        for ok in [
            "http://[2a02:2479:6f:d00::1]:3340",
            "http://[2607:b500:404:1c00::1]:3340/",
            "http://217.160.210.204:3340",
        ] {
            assert!(public_socket(ok).is_ok(), "{ok}");
        }
        for no in [
            "http://[::1]:3340",
            "http://[fe80::1]:3340",
            "http://[fd00::1]:3340",
            "http://[::ffff:192.168.1.1]:3340",
            "http://[64:ff9b::c0a8:101]:3340",
            "http://[2002:c0a8:101::1]:3340",
            "http://[2001:db8::1]:3340",
            "http://[ff02::1]:3340",
            "http://[2a02:2479:6f:d00::1]:0",
            "http://2a02:2479:6f:d00::1:3340",
        ] {
            assert!(public_socket(no).is_err(), "{no}");
        }
    }

    #[test]
    fn al_massimo_due_relay_per_rete() {
        let mut urls: Vec<String> = (1..=10)
            .map(|i| format!("http://[2a02:2479:6f:d00::{i}]:3340"))
            .collect();
        urls.push("http://217.160.210.204:3340".into());
        urls.push("http://217.160.210.9:3340".into());
        urls.push("http://217.160.210.10:3340".into());
        urls.push("http://74.208.188.119:3340".into());
        let kept = cap_per_network(urls);
        assert_eq!(kept.len(), 2 + 2 + 1);
    }

    #[tokio::test]
    async fn un_url_per_famiglia_per_relay() {
        let control = Control::Mem(crate::control::MemControl::default());
        let dir = tempfile::tempdir().unwrap();
        let id = PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        for url in [
            "http://217.160.210.204:3340",
            "http://[2a02:2479:6f:d00::1]:3340",
            "http://[2a02:2479:6f:d00::2]:3340",
            "http://[2a02:2479:6f:d00::3]:3340",
        ] {
            announce(&control, &id, url, 0, vec![], vec![])
                .await
                .unwrap();
            // Riannunciare lo stesso URL non occupa una casella nuova.
            announce(&control, &id, url, 0, vec![], vec![])
                .await
                .unwrap();
        }
        let d = read_directory(&control).await.unwrap();
        assert_eq!(
            d.len(),
            2,
            "un IPv4 e un IPv6: {:?}",
            d.iter().map(|a| &a.url).collect::<Vec<_>>()
        );
        assert!(d.iter().any(|a| a.url == "http://217.160.210.204:3340"));
        assert!(d.iter().any(|a| latens::directory::is_v6_url(&a.url)));
    }
}

pub(crate) fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        v.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
    }
}
