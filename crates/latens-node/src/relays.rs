//! Directory dei relay lato nodo: annunci, verifiche di raggiungibilità e la rubrica
//! dei relay da usare nelle trattative.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use latens::{
    directory::{
        canonical, directory_keys, normalize_relays, ProbeCall, ProbeReply, RelayAnnounce,
        ANNOUNCE_MAX_AGE_SECS, DIRECTORY_SHARDS, DIRECTORY_SLOTS, DIRECTORY_VERSION,
    },
    pow::{find_id_pow, id_pow_ok, ID_POW_BITS},
    proto::{decode, encode, open, seal, Bytes32},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    control::{Control, IncomingCall},
    credits::{Issuer, PendingTokens, Verifier as TokenVerifier, Wallet},
    shards::{pick_slot, read_chain, shard_seed},
};

fn now() -> u64 {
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

/// Chiave Ed25519 salvata su file, con il suo proof-of-work.
/// Il nodo ne ha due distinte: lo pseudonimo del catalogo e l'identità di relay,
/// così l'IP pubblico di un relay non si collega ai file che quel nodo condivide.
pub struct PowIdentity {
    pub(crate) key: SigningKey,
    pub pow: u64,
}

impl PowIdentity {
    /// Carica `<nome>.key` (e `<nome>.pow`) dalla cartella, o li crea. Il primo calcolo
    /// del proof-of-work richiede qualche secondo.
    pub fn load_or_create(data_dir: &Path, name: &str) -> Result<Self> {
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
        let cached = std::fs::read(&pow_path)
            .ok()
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .filter(|n| id_pow_ok(&public, *n, ID_POW_BITS));
        let pow = match cached {
            Some(n) => n,
            None => {
                let n = find_id_pow(&public, ID_POW_BITS);
                std::fs::write(&pow_path, n.to_le_bytes()).ok();
                n
            }
        };
        Ok(Self { key, pow })
    }

    pub fn public(&self) -> Bytes32 {
        self.key.verifying_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.key.sign(msg).to_bytes().to_vec()
    }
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
// Directory nella DHT
// ---------------------------------------------------------------------------

/// Scarto massimo tra gli orologi dei nodi.
pub const MAX_CLOCK_SKEW_SECS: u64 = 600;

fn read_announce(seal_key: &Bytes32, data: &[u8], t: u64) -> Option<RelayAnnounce> {
    let a: RelayAnnounce = decode(&open(seal_key, data)?)?;
    // Niente annunci dal futuro: non scadrebbero mai e vincerebbero sempre sugli altri.
    if a.version != DIRECTORY_VERSION
        || t.saturating_sub(a.created) > ANNOUNCE_MAX_AGE_SECS
        || a.created > t + MAX_CLOCK_SKEW_SECS
    {
        return None;
    }
    if !id_pow_ok(&a.node, a.id_pow, ID_POW_BITS)
        || !verify(&a.node, &a.signing_bytes(), &a.signature)
    {
        return None;
    }
    public_socket(&a.url).ok()?;
    Some(a)
}

/// Annunci validi presenti nella directory: uno per URL (il più recente).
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
    // Uno per URL e identità: chi annuncia l'URL di un altro non nasconde il vero relay,
    // e la prova d'identità dirà quale dei due risponde davvero.
    let mut by_url: HashMap<(String, Bytes32), RelayAnnounce> = HashMap::new();
    for a in chain
        .into_iter()
        .flat_map(|s| s.slots.into_iter().flatten())
    {
        let key = (canonical(&a.url), a.node);
        if by_url.get(&key).is_none_or(|old| old.created < a.created) {
            by_url.insert(key, a);
        }
    }
    // Al massimo un URL per famiglia (IPv4, IPv6) per identità di relay: il più recente.
    // Chi ha un /64 intero non può riempire la directory con mille indirizzi.
    let mut by_family: HashMap<(Bytes32, bool), RelayAnnounce> = HashMap::new();
    for a in by_url.into_values() {
        let v6 = public_socket(&a.url).map(|s| s.is_ipv6()).unwrap_or(false);
        let k = (a.node, v6);
        if by_family.get(&k).is_none_or(|old| old.created < a.created) {
            by_family.insert(k, a);
        }
    }
    Ok(by_family.into_values().collect())
}

/// Pubblica l'annuncio del nostro relay. Casella: la nostra precedente, poi una libera
/// o scaduta, infine la più vecchia.
pub async fn announce(
    control: &Control,
    identity: &PowIdentity,
    url: &str,
    limit_mbit: u32,
    probe_route: Vec<u8>,
    issuer_keys: Vec<latens::credits::IssuerKey>,
) -> Result<()> {
    crate::control::tagged("relay", announce_inner(control, identity, url, limit_mbit, probe_route, issuer_keys)).await
}

async fn announce_inner(
    control: &Control,
    identity: &PowIdentity,
    url: &str,
    limit_mbit: u32,
    probe_route: Vec<u8>,
    issuer_keys: Vec<latens::credits::IssuerKey>,
) -> Result<()> {
    let mut a = RelayAnnounce {
        version: DIRECTORY_VERSION,
        url: canonical(url),
        limit_mbit,
        probe_route,
        issuer_keys,
        created: now(),
        node: identity.public(),
        id_pow: identity.pow,
        signature: Vec::new(),
    };
    a.signature = identity.sign(&a.signing_bytes());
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
            seal(&keys.seal_key, &encode(&a), random24()),
        )
        .await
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

/// Relay ammessi per rete (/24 IPv4, /48 IPv6) nella lista di lavoro.
pub const RELAYS_PER_NETWORK: usize = 2;

/// Al massimo [`RELAYS_PER_NETWORK`] relay per rete: chi ha una subnet intera (un /48 IPv6
/// sono 2^80 indirizzi) non può riempire la lista di lavoro di tutti con relay suoi, che
/// vedrebbero gli IP di entrambe le parti di molti trasferimenti. A parità, restano quelli
/// in ordine di URL: la scelta è la stessa per tutti i nodi.
pub fn cap_per_network(mut urls: Vec<String>) -> Vec<String> {
    if SIMULATION.load(std::sync::atomic::Ordering::Relaxed) {
        return urls;
    }
    urls.sort();
    urls.dedup();
    let mut per: HashMap<String, usize> = HashMap::new();
    urls.retain(|u| match public_socket(u) {
        Ok(a) => {
            let n = per
                .entry(crate::credits::network_prefix(a.ip()))
                .or_default();
            *n += 1;
            *n <= RELAYS_PER_NETWORK
        }
        Err(_) => false,
    });
    urls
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
pub async fn check_relay(addr: SocketAddr) -> Result<()> {
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        let req = format!("GET /ping HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await?;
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
/// annunciare l'URL di un altro relay come proprio.
pub async fn check_identity(addr: SocketAddr, node: &Bytes32) -> Result<()> {
    let nonce = crate::data::random32();
    let hexn: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let fut = async {
        let mut s = tokio::net::TcpStream::connect(addr).await?;
        let req = format!(
            "GET {}{hexn} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n",
            crate::data::RELAY_ID_PATH
        );
        s.write_all(req.as_bytes()).await?;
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
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("").trim();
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
    Ok(())
}

/// Servizio di verifica offerto dai relay: altri nodi chiedono "prova a raggiungermi".
/// Chi supera la verifica riceve gettoni di contributo firmati alla cieca da `issuer`.
/// Restituisce la route da mettere nell'annuncio. Al massimo una verifica ogni 2 s.
pub async fn serve_probes(control: &Control, issuer: Arc<Issuer>) -> Result<Vec<u8>> {
    let mut listener = control.listen().await?;
    let route = listener.route.clone();
    let control = control.clone();
    tokio::spawn(async move {
        let mut last = Instant::now() - Duration::from_secs(10);
        // Copia della directory per controllare chi chiede i gettoni (riletta ogni tanto).
        let mut dir: Vec<RelayAnnounce> = Vec::new();
        let mut dir_read: Option<Instant> = None;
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
                    match public_socket(&p.url).and_then(|a| {
                        anyhow::ensure!(a.port() >= 1024, "porta riservata");
                        Ok(a)
                    }) {
                        Err(_) => unreachable(),
                        // La chiamata dev'essere firmata dall'identità che chiede, e all'indirizzo
                        // deve rispondere proprio quell'identità: niente prove per URL altrui.
                        Ok(_) if !verify(&p.node, &p.signing_bytes(), &p.signature) => {
                            unreachable()
                        }
                        Ok(addr) => match async {
                            check_relay(addr).await?;
                            check_identity(addr, &p.node).await
                        }
                        .await
                        {
                            Err(_) => unreachable(),
                            Ok(()) => {
                                // Gettoni solo al proprietario dell'URL: la richiesta deve essere
                                // firmata dall'identità che la directory associa a quell'URL.
                                let mut sigs = Vec::new();
                                if !p.blinded.is_empty() {
                                    let mut owner = owns_url(&dir, &p);
                                    if !owner
                                        && dir_read
                                            .is_none_or(|t| t.elapsed() > Duration::from_secs(60))
                                    {
                                        dir = read_directory(&control).await.unwrap_or_default();
                                        dir_read = Some(Instant::now());
                                        owner = owns_url(&dir, &p);
                                    }
                                    if owner {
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
    Ok(route)
}

/// La richiesta viene dal relay che la directory associa a quell'URL?
fn owns_url(dir: &[RelayAnnounce], p: &ProbeCall) -> bool {
    dir.iter()
        .any(|a| canonical(&a.url) == canonical(&p.url) && a.node == p.node)
        && verify(&p.node, &p.signing_bytes(), &p.signature)
}

/// Chiede ad altri relay della directory di raggiungere `url`.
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
    for a in dir
        .iter()
        .filter(|a| !a.probe_route.is_empty() && a.node != *me && canonical(&a.url) != mine)
        .take(3)
    {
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
// Rubrica dei relay
// ---------------------------------------------------------------------------

/// Relay noti al nodo: quelli in configurazione più quelli della directory che rispondono.
pub struct RelayBook {
    configured: Mutex<Vec<String>>,
    state: Mutex<BookState>,
    /// Chiavi di emissione dei relay della directory, per verificare i gettoni.
    pub verifier: TokenVerifier,
}

#[derive(Default)]
struct BookState {
    directory: Vec<String>,
    /// Esito dell'ultimo controllo per URL, con il momento.
    /// Esito dell'ultima prova per URL: (raggiungibile, quando, fallimenti di fila).
    checked: HashMap<String, (bool, Instant, u32)>,
    /// Fallimenti per indirizzo, qualunque identità l'abbia annunciato: chi annuncia lo
    /// stesso indirizzo di una vittima con identità sempre nuove non azzera l'attesa.
    target_fail: HashMap<String, (Instant, u32)>,
    last_refresh: Option<Instant>,
    /// Trasferimenti falliti di recente per relay (memoria locale, mai condivisa).
    failures: HashMap<String, (u32, Instant)>,
}

/// Dopo tanti fallimenti ravvicinati un relay viene messo da parte per un po'.
const FAILURES_TO_SKIP: u32 = 2;
const FAILURE_MEMORY: Duration = Duration::from_secs(30 * 60);

/// Indirizzo locale del relay ospitato da questo nodo, se `url` è il suo URL pubblico.
fn own_local(url: &str) -> Option<SocketAddr> {
    let relay: iroh::RelayUrl = url.parse().ok()?;
    let dial = crate::data::dial_url(&relay);
    if dial == relay {
        return None;
    }
    let host = dial.host_str()?.parse::<IpAddr>().ok()?;
    Some(SocketAddr::new(host, dial.port()?))
}

const RECHECK: Duration = Duration::from_secs(10 * 60);
/// Prove al massimo per giro e quante insieme. La directory la può riempire chiunque: gli
/// indirizzi che falliscono (anche quelli di vittime annunciate apposta) si riprovano sempre
/// più di rado, fino a una volta ogni 12 ore. Il tetto per giro è alto perché tutti i nodi
/// devono arrivare a conoscere gli stessi relay (il relay di un trasferimento si sceglie tra
/// quelli in comune); prima si riprovano quelli già riusciti, poi gli altri a caso.
const MAX_CHECKS_PER_REFRESH: usize = 256;
const PARALLEL_CHECKS: usize = 8;

/// Dopo `fails` fallimenti di fila si riprova dopo 10 minuti, poi 20, 40... fino a 12 ore.
fn recheck_after(ok: bool, fails: u32) -> Duration {
    if ok || fails == 0 {
        RECHECK
    } else {
        (RECHECK * 2u32.pow(fails.min(7) - 1)).min(Duration::from_secs(12 * 3600))
    }
}

impl RelayBook {
    pub fn new(configured: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            configured: Mutex::new(normalize_relays(&configured)),
            state: Mutex::default(),
            verifier: TokenVerifier::default(),
        })
    }

    /// Sostituisce i relay presi dalla configurazione (cambiati dall'interfaccia).
    pub fn set_configured(&self, relays: &[String]) {
        *self.configured.lock().unwrap() = normalize_relays(relays);
    }

    /// Lista canonica da usare ora nelle trattative. I relay che negli ultimi 30 minuti non
    /// hanno risposto più volte restano fuori (al massimo un quarto della lista).
    pub fn current(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let mut v = self.configured.lock().unwrap().clone();
        v.extend(st.directory.iter().cloned());
        let v = normalize_relays(&v);
        // Al massimo un quarto della lista messo da parte (i più guasti): nessuno può
        // svuotarci la lista facendo fallire i relay uno dopo l'altro.
        let mut bad: Vec<(u32, &String)> = v
            .iter()
            .filter_map(|u| {
                st.failures
                    .get(u)
                    .filter(|(n, at)| *n >= FAILURES_TO_SKIP && at.elapsed() <= FAILURE_MEMORY)
                    .map(|(n, _)| (*n, u))
            })
            .collect();
        bad.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        bad.truncate(v.len() / 4);
        let skip: std::collections::HashSet<&String> = bad.into_iter().map(|(_, u)| u).collect();
        v.iter().filter(|u| !skip.contains(u)).cloned().collect()
    }

    /// Il relay non ha risposto (non raggiungibile o pieno).
    pub fn report_failure(&self, url: &str) {
        let mut st = self.state.lock().unwrap();
        let e = st
            .failures
            .entry(canonical(url))
            .or_insert((0, Instant::now()));
        if e.1.elapsed() > FAILURE_MEMORY {
            e.0 = 0;
        }
        e.0 += 1;
        e.1 = Instant::now();
    }

    /// Un trasferimento su questo relay è andato a buon fine: si dimenticano i fallimenti.
    pub fn report_success(&self, url: &str) {
        self.state.lock().unwrap().failures.remove(&canonical(url));
    }

    /// Relay messi da parte ora per fallimenti recenti.
    pub fn skipped(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.failures
            .values()
            .filter(|(n, at)| *n >= FAILURES_TO_SKIP && at.elapsed() <= FAILURE_MEMORY)
            .count()
    }

    pub fn directory_len(&self) -> usize {
        self.state.lock().unwrap().directory.len()
    }

    pub fn last_refresh(&self) -> Option<Duration> {
        self.state.lock().unwrap().last_refresh.map(|t| t.elapsed())
    }

    /// Rilegge la directory e tiene i relay che rispondono davvero.
    pub async fn refresh(&self, control: &Control) -> Result<Vec<RelayAnnounce>> {
        let dir = read_directory(control).await?;
        self.verifier.update(&dir);
        let mut alive = Vec::new();
        let mut checks = tokio::task::JoinSet::new();
        let mut to_check = Vec::new();
        let mut node_of: HashMap<String, (String, Bytes32)> = HashMap::new();
        let mut fresh_ok: std::collections::HashSet<String> = Default::default();
        for a in &dir {
            let url = canonical(&a.url);
            let key = format!("{url}|{}", crate::session::hex(&a.node));
            node_of.insert(key.clone(), (url.clone(), a.node));
            let cached = self.state.lock().unwrap().checked.get(&key).copied();
            match cached {
                Some((ok, at, fails)) if at.elapsed() < recheck_after(ok, fails) => {
                    if ok {
                        fresh_ok.insert(url.clone());
                        alive.push(url);
                    }
                }
                Some((ok, _, _)) => {
                    // Scaduto: si conta come prima finché non si riprova.
                    if ok {
                        alive.push(url.clone());
                    }
                    to_check.push((!ok, key));
                }
                None => {
                    let blocked = self
                        .state
                        .lock()
                        .unwrap()
                        .target_fail
                        .get(&url)
                        .is_some_and(|(at, f)| at.elapsed() < recheck_after(false, *f));
                    if !blocked {
                        to_check.push((true, key));
                    }
                }
            }
        }
        to_check.sort();
        to_check.dedup();
        shuffle(&mut to_check);
        to_check.sort_by_key(|(untested, _)| *untested);
        to_check.truncate(MAX_CHECKS_PER_REFRESH);
        let to_check: Vec<String> = to_check.into_iter().map(|(_, k)| k).collect();
        let slots = Arc::new(tokio::sync::Semaphore::new(PARALLEL_CHECKS));
        for key in to_check {
            let Some((url, node)) = node_of.get(&key).cloned() else {
                continue;
            };
            {
                let slots = slots.clone();
                {
                    checks.spawn(async move {
                        let _p = slots.acquire().await;
                        let ok = match public_socket(&url) {
                            // Il nostro relay si controlla da localhost: dall'interno della rete
                            // di casa l'IP pubblico può non essere raggiungibile (NAT loopback).
                            Ok(addr) => {
                                // Il nostro relay da localhost: /ping al relay interno, la prova
                                // d'identità al proxy che gli sta davanti.
                                let local = own_local(&url);
                                let target = local.unwrap_or(addr);
                                let id_target = match local {
                                    Some(_) => crate::data::own_identity_addr().unwrap_or(target),
                                    None => addr,
                                };
                                check_relay(target).await.is_ok()
                                    && check_identity(id_target, &node).await.is_ok()
                            }
                            Err(_) => false,
                        };
                        (key, url, ok)
                    });
                }
            }
        }
        let mut failed = Vec::new();
        let mut verified_now: std::collections::HashSet<String> = Default::default();
        while let Some(Ok((key, url, ok))) = checks.join_next().await {
            let mut st = self.state.lock().unwrap();
            let fails = match st.checked.get(&key) {
                Some((_, _, f)) if !ok => f + 1,
                _ if !ok => 1,
                _ => 0,
            };
            st.checked.insert(key, (ok, Instant::now(), fails));
            if ok {
                st.target_fail.remove(&url);
            } else {
                let e = st
                    .target_fail
                    .entry(url.clone())
                    .or_insert((Instant::now(), 0));
                e.0 = Instant::now();
                e.1 = (e.1 + 1).min(8);
            }
            // Le mappe non crescono senza limite con le identità di chi attacca.
            if st.checked.len() > 8192 {
                st.checked
                    .retain(|_, (ok, at, _)| *ok || at.elapsed() < Duration::from_secs(12 * 3600));
            }
            if st.target_fail.len() > 8192 {
                st.target_fail
                    .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(12 * 3600));
            }
            drop(st);
            if ok {
                verified_now.insert(url.clone());
                alive.push(url);
            } else {
                failed.push(url);
            }
        }
        // Un URL è vivo se almeno un'identità ha superato la prova: chi l'ha annunciato
        // senza esserne il proprietario fallisce, il vero relay resta.
        for u in failed {
            if !fresh_ok.contains(&u) && !verified_now.contains(&u) {
                alive.retain(|a| a != &u);
            }
        }
        alive.sort();
        alive.dedup();
        let alive = normalize_relays(&cap_per_network(alive));
        let mut st = self.state.lock().unwrap();
        st.directory = alive;
        st.last_refresh = Some(Instant::now());
        Ok(dir)
    }

    /// Aggiorna la rubrica ogni `every`, per sempre.
    pub fn spawn_refresh(self: &Arc<Self>, control: Control, every: Duration) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = me.refresh(&control).await {
                    println!(
                        "{}",
                        crate::tr!(
                            "cli.relays.lettura_della_directory_dei_relay",
                            format!("{e:#}")
                        )
                    );
                }
                tokio::time::sleep(every).await;
            }
        });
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
                .pow,
            id.pow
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
        let mut a = RelayAnnounce {
            version: DIRECTORY_VERSION,
            url: "http://203.0.113.9:3340".into(),
            limit_mbit: 10,
            probe_route: vec![],
            issuer_keys: vec![],
            created: now(),
            node: id.public(),
            id_pow: id.pow,
            signature: vec![],
        };
        a.signature = id.sign(&a.signing_bytes());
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
    fn gettoni_solo_al_proprietario_dell_url() {
        let dir = tempfile::tempdir().unwrap();
        let owner = PowIdentity::load_or_create(dir.path(), "proprietario").unwrap();
        let other = PowIdentity::load_or_create(dir.path(), "altro").unwrap();
        let entry = RelayAnnounce {
            version: DIRECTORY_VERSION,
            url: "http://203.0.113.9:3340".into(),
            limit_mbit: 0,
            probe_route: vec![],
            issuer_keys: vec![],
            created: now(),
            node: owner.public(),
            id_pow: owner.pow,
            signature: vec![],
        };
        let call = |id: &PowIdentity, url: &str| {
            let mut c = ProbeCall {
                url: url.into(),
                period: 1,
                blinded: vec![vec![1]],
                node: id.public(),
                signature: vec![],
            };
            c.signature = id.sign(&c.signing_bytes());
            c
        };
        let dir_list = vec![entry];
        assert!(owns_url(
            &dir_list,
            &call(&owner, "http://203.0.113.9:3340/")
        ));
        // Un altro nodo che chiede gettoni per l'URL del proprietario.
        assert!(!owns_url(
            &dir_list,
            &call(&other, "http://203.0.113.9:3340")
        ));
        // Firma del proprietario ma richiesta alterata (altri messaggi da firmare).
        let mut forged = call(&owner, "http://203.0.113.9:3340");
        forged.blinded.push(vec![2]);
        assert!(!owns_url(&dir_list, &forged));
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

fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        v.swap(i, (u64::from_le_bytes(b) % (i as u64 + 1)) as usize);
    }
}
