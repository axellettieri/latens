//! Piano di controllo: tabella delle richieste e messaggi anonimi.
//!
//! Due implementazioni con la stessa interfaccia:
//! - [`MemControl`]: tutto in memoria, per la demo locale e per i test;
//! - [`VeilidControl`]: rete Veilid (private route + DHT), per l'uso reale.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use latens::proto::{table_keys, Bytes32, REQUEST_SLOTS};
use tokio::sync::{mpsc, oneshot};
use veilid_core::{
    api_startup, AttachmentState, BareKeyPair, BarePublicKey, BareSecretKey, DHTReportScope,
    DHTSchema, KeyPair, PublicKey, RecordKey, RouteId, RoutingContext, Target, VeilidAPI,
    VeilidAPIError, VeilidAPIResult, VeilidConfig, VeilidStateAttachmentCondition, VeilidUpdate,
    CRYPTO_KIND_VLD0,
};

/// Tempo massimo per una singola chiamata sulla rete dei messaggi.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Una chiamata in arrivo: il messaggio e il canale su cui rispondere.
pub struct IncomingCall {
    pub msg: Vec<u8>,
    pub reply: oneshot::Sender<Vec<u8>>,
}

/// Indirizzo anonimo su cui si ricevono chiamate.
pub struct Listener {
    /// Blob opaco da pubblicare: chi lo conosce può chiamarci, senza sapere chi siamo.
    pub route: Vec<u8>,
    pub calls: mpsc::Receiver<IncomingCall>,
}

#[derive(Clone)]
pub enum Control {
    Mem(MemControl),
    Veilid(VeilidControl),
}

impl Control {
    pub async fn listen(&self) -> Result<Listener> {
        match self {
            Control::Mem(c) => Ok(c.listen()),
            Control::Veilid(c) => c.listen().await,
        }
    }

    pub async fn call(&self, route: &[u8], msg: Vec<u8>) -> Result<Vec<u8>> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                c.call(route, msg).await
            }
            Control::Veilid(c) => c.call(route, msg).await,
        }
    }

    /// Pubblica una richiesta in una casella a caso della Tabella 2; restituisce la casella
    /// (se la tabella ne ha) per poterla togliere con [`Control::clear_request`].
    pub async fn publish_request(
        &self,
        file_hash: &Bytes32,
        sealed: Vec<u8>,
    ) -> Result<Option<u16>> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                c.publish(file_hash, sealed);
                Ok(None)
            }
            Control::Veilid(c) => tagged("richieste", c.publish_request(file_hash, sealed)).await.map(Some),
        }
    }

    /// Sovrascrive la casella di una richiesta con byte casuali, che i fornitori scartano.
    pub async fn clear_request(&self, file_hash: &Bytes32, slot: u16) -> Result<()> {
        match self {
            Control::Mem(_) => Ok(()),
            Control::Veilid(c) => c.clear_request(file_hash, slot).await,
        }
    }

    /// Flusso delle richieste (cifrate) pubblicate per un file, senza duplicati.
    /// `inbox`: riceve anche le richieste dalla casella postale. Falso per ciò che il nodo
    /// non annuncia (condivisioni private, file scaricati e non condivisi): altrimenti la
    /// casella direbbe a chiunque conosca l'hash che questo pseudonimo lo serve.
    pub async fn watch_requests(
        &self,
        file_hash: &Bytes32,
        inbox: bool,
    ) -> Result<mpsc::Receiver<Vec<u8>>> {
        match self {
            Control::Mem(c) => Ok(c.watch(file_hash)),
            Control::Veilid(c) => tagged("richieste", c.watch_requests(file_hash, inbox)).await,
        }
    }

    /// Flusso delle sole richieste arrivate alla casella postale per un file: per i contenuti
    /// che non serve annunciare nella tabella in rete (i blocchi dei registri copiati).
    pub fn listen_local(&self, file_hash: &Bytes32) -> mpsc::Receiver<Vec<u8>> {
        match self {
            Control::Mem(c) => c.listen_local(file_hash),
            Control::Veilid(c) => c.listen_local(file_hash),
        }
    }

    /// Legge tutte le caselle di un record condiviso (proprietario derivato da `owner_seed`).
    pub async fn read_slots(
        &self,
        owner_seed: &Bytes32,
        slots: u16,
    ) -> Result<Vec<Option<Vec<u8>>>> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                Ok(c.read_slots(owner_seed, slots))
            }
            Control::Veilid(c) => c.read_slots(owner_seed, slots).await,
        }
    }

    /// Legge una sola casella di un record condiviso.
    pub async fn read_slot(
        &self,
        owner_seed: &Bytes32,
        slots: u16,
        idx: u16,
    ) -> Result<Option<Vec<u8>>> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                Ok(c.read_slots(owner_seed, slots)
                    .get(idx as usize)
                    .cloned()
                    .flatten())
            }
            Control::Veilid(c) => c.read_slot(owner_seed, slots, idx).await,
        }
    }

    /// Scrive una casella di un record condiviso.
    pub async fn write_slot(
        &self,
        owner_seed: &Bytes32,
        slots: u16,
        idx: u16,
        data: Vec<u8>,
    ) -> Result<()> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                c.write_slot(owner_seed, slots, idx, data);
                Ok(())
            }
            Control::Veilid(c) => c.write_slot(owner_seed, slots, idx, data).await,
        }
    }

    /// Legge una casella del record di un altro, conoscendone solo la chiave pubblica del
    /// proprietario (sola lettura). `None` se il record o la casella non esistono.
    pub async fn read_by_owner(
        &self,
        owner_public: &Bytes32,
        slots: u16,
        idx: u16,
    ) -> Result<Option<Vec<u8>>> {
        match self {
            Control::Mem(c) => {
                c.delay().await;
                Ok(c.read_by_owner(owner_public, idx))
            }
            Control::Veilid(c) => c.read_by_owner(owner_public, slots, idx).await,
        }
    }

    /// Consegna una richiesta arrivata alla casella postale come se fosse stata letta dalla
    /// tabella del suo gruppo: la ricevono i fornitori di quel gruppo, che tengono solo ciò
    /// che sanno decifrare.
    pub fn inject_request(&self, bucket: u16, sealed: Vec<u8>) -> bool {
        match self {
            Control::Mem(c) => c.inject(bucket, sealed),
            Control::Veilid(c) => c.inject_request(bucket, sealed),
        }
    }

    /// Comando di diagnostica di Veilid (`entries`, `nodeinfo`, `route list`...), per la
    /// scheda di diagnostica e per i server senza interfaccia.
    pub async fn debug(&self, cmd: &str) -> Result<String> {
        match self {
            Control::Mem(_) => Ok(String::new()),
            Control::Veilid(c) => c
                .api
                .debug(cmd.to_string())
                .await
                .map_err(|e| anyhow!("{e}")),
        }
    }

    /// Traffico della rete dei messaggi (solo Veilid).
    pub fn traffic(&self) -> Option<VeilidTraffic> {
        match self {
            Control::Mem(_) => None,
            Control::Veilid(c) => Some(c.state.lock().unwrap().traffic),
        }
    }

    pub async fn shutdown(self) {
        if let Control::Veilid(c) = self {
            c.api.shutdown().await;
        }
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

// ---------------------------------------------------------------------------
// In memoria
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct MemControl {
    inner: Arc<Mutex<MemState>>,
    /// Ritardo simulato di ogni operazione (min, max in ms), come la rete multi-hop.
    latency: Option<(u64, u64)>,
}

#[derive(Default)]
struct MemState {
    routes: HashMap<Vec<u8>, mpsc::Sender<IncomingCall>>,
    tables: HashMap<Bytes32, Vec<Vec<u8>>>,
    watchers: HashMap<Bytes32, Vec<mpsc::Sender<Vec<u8>>>>,
    shared: HashMap<Bytes32, Vec<Option<Vec<u8>>>>,
    /// Chiave pubblica del proprietario -> seme, per leggere un record conoscendo solo la prima.
    by_public: HashMap<Bytes32, Bytes32>,
    /// Fornitori senza tabella (solo casella postale), per gruppo.
    local: HashMap<u16, Vec<(Bytes32, mpsc::Sender<Vec<u8>>)>>,
}

/// Consegna una richiesta della casella ai fornitori del gruppo che sanno decifrarla, cioè
/// a quelli del file chiesto. Vero se almeno uno l'ha ricevuta.
fn deliver_local(subs: &mut Vec<(Bytes32, mpsc::Sender<Vec<u8>>)>, sealed: &[u8]) -> bool {
    subs.retain(|(_, s)| !s.is_closed());
    let mut any = false;
    for (fh, s) in subs.iter() {
        if latens::proto::open(&latens::proto::table_keys(fh).seal_key, sealed).is_some()
            && s.try_send(sealed.to_vec()).is_ok()
        {
            any = true;
        }
    }
    any
}

impl MemControl {
    /// Rete in memoria con un ritardo casuale per operazione (simulazioni).
    pub fn with_latency(min_ms: u64, max_ms: u64) -> Self {
        Self {
            latency: Some((min_ms, max_ms.max(min_ms))),
            ..Default::default()
        }
    }

    async fn delay(&self) {
        if let Some((a, b)) = self.latency {
            let r = u64::from_le_bytes(random::<8>());
            tokio::time::sleep(Duration::from_millis(a + r % (b - a + 1))).await;
        }
    }

    fn listen(&self) -> Listener {
        let route = random::<16>().to_vec();
        let (tx, rx) = mpsc::channel(16);
        self.inner.lock().unwrap().routes.insert(route.clone(), tx);
        Listener { route, calls: rx }
    }

    async fn call(&self, route: &[u8], msg: Vec<u8>) -> Result<Vec<u8>> {
        let tx = self
            .inner
            .lock()
            .unwrap()
            .routes
            .get(route)
            .cloned()
            .ok_or_else(|| anyhow!(crate::tr!("cli.control.route_sconosciuta")))?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(IncomingCall {
            msg,
            reply: reply_tx,
        })
        .await
        .map_err(|_| anyhow!(crate::tr!("cli.control.destinatario_non_in_ascolto")))?;
        Ok(tokio::time::timeout(CALL_TIMEOUT, reply_rx).await??)
    }

    fn publish(&self, file_hash: &Bytes32, sealed: Vec<u8>) {
        let mut st = self.inner.lock().unwrap();
        st.tables
            .entry(*file_hash)
            .or_default()
            .push(sealed.clone());
        if let Some(ws) = st.watchers.get_mut(file_hash) {
            ws.retain(|w| w.try_send(sealed.clone()).is_ok());
        }
    }

    fn read_slots(&self, owner_seed: &Bytes32, slots: u16) -> Vec<Option<Vec<u8>>> {
        let st = self.inner.lock().unwrap();
        st.shared
            .get(owner_seed)
            .cloned()
            .unwrap_or_else(|| vec![None; slots as usize])
    }

    fn write_slot(&self, owner_seed: &Bytes32, slots: u16, idx: u16, data: Vec<u8>) {
        let mut st = self.inner.lock().unwrap();
        let public = ed25519_dalek::SigningKey::from_bytes(owner_seed)
            .verifying_key()
            .to_bytes();
        st.by_public.insert(public, *owner_seed);
        let rec = st
            .shared
            .entry(*owner_seed)
            .or_insert_with(|| vec![None; slots as usize]);
        if let Some(slot) = rec.get_mut(idx as usize) {
            *slot = Some(data);
        }
    }

    /// Richieste scritte nella tabella di un file (prove).
    pub fn table_len(&self, file_hash: &Bytes32) -> usize {
        self.inner.lock().unwrap().tables.get(file_hash).map_or(0, |t| t.len())
    }

    fn read_by_owner(&self, owner_public: &Bytes32, idx: u16) -> Option<Vec<u8>> {
        let st = self.inner.lock().unwrap();
        let seed = st.by_public.get(owner_public)?;
        st.shared.get(seed)?.get(idx as usize)?.clone()
    }

    fn inject(&self, bucket: u16, sealed: Vec<u8>) -> bool {
        let mut st = self.inner.lock().unwrap();
        let mut any = false;
        for (fh, ws) in st.watchers.iter_mut() {
            if latens::proto::request_bucket(fh) == bucket
                && latens::proto::open(&latens::proto::table_keys(fh).seal_key, &sealed).is_some()
            {
                ws.retain(|w| w.try_send(sealed.clone()).is_ok());
                any |= !ws.is_empty();
            }
        }
        any | deliver_local(st.local.entry(bucket).or_default(), &sealed)
    }

    fn listen_local(&self, file_hash: &Bytes32) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(64);
        let mut st = self.inner.lock().unwrap();
        st.local
            .entry(latens::proto::request_bucket(file_hash))
            .or_default()
            .push((*file_hash, tx));
        rx
    }

    fn watch(&self, file_hash: &Bytes32) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(64);
        let mut st = self.inner.lock().unwrap();
        for item in st.tables.get(file_hash).cloned().unwrap_or_default() {
            let _ = tx.try_send(item);
        }
        st.watchers.entry(*file_hash).or_default().push(tx);
        rx
    }
}

// ---------------------------------------------------------------------------
// Veilid
// ---------------------------------------------------------------------------

/// Impostazioni della rete Veilid.
pub struct VeilidSettings {
    /// Chiave della rete privata di Latens. `None` = rete Veilid pubblica (scelta attuale finché la rete Latens è piccola).
    pub network_key: Option<String>,
    /// Nodi di bootstrap, es. `udp://217.160.210.204:5150`. Vuoto = quelli di default di Veilid.
    pub bootstrap: Vec<String>,
    /// Porta fissa UDP/TCP del nodo Veilid, da aprire sul router o sul firewall perché il
    /// nodo sia raggiungibile anche in entrata (nodo completo); `None` = scelta automatica.
    pub listen_port: Option<u16>,
    /// Indirizzo IP su cui ascoltare (più nodi sulla stessa macchina, uno per indirizzo);
    /// `None` = tutti gli indirizzi.
    pub listen_ip: Option<std::net::IpAddr>,
    /// Il nodo fa da bootstrap della rete privata: risponde ai nodi nuovi e parte anche se
    /// è il primo della rete.
    pub bootstrap_server: bool,
    /// Record di bootstrap della rete privata (stampati dal nodo di bootstrap): bastano a
    /// unirsi senza chiedere niente a nessuno, anche se il bootstrap non conosce ancora
    /// nessun altro nodo.
    pub bootstrap_records: Vec<String>,
    /// Indirizzo pubblico (IP) del nodo di bootstrap, per scriverne il record.
    pub public_host: Option<String>,
    /// Nodo di solo bootstrap (server a traffico limitato): non fa da relay per i messaggi
    /// degli altri, non fa passare route private e non conserva dati della DHT.
    pub bootstrap_only: bool,
}

/// Chiave della rete Veilid privata di Latens. Non è un segreto (sta in ogni eseguibile):
/// è il nome della rete, che la separa dalla rete Veilid pubblica e da ogni altra.
pub const LATENS_NETWORK_KEY: &str = "latens-v1-2a7513049754fad55a969e12313b0c08";

/// Consenso della DHT nella rete privata (vedi `VeilidControl::start`).
const PRIVATE_SET_VALUE_COUNT: u32 = 3;
const PRIVATE_GET_VALUE_COUNT: u32 = 2;

/// Valore di `network_key` nella configurazione che sceglie la rete Veilid pubblica (prove).
pub const PUBLIC_NETWORK: &str = "public";

/// Record dei nodi di bootstrap della rete privata, inclusi nell'app. Altri si aggiungono
/// dalla configurazione (`bootstrap_records`) o dalla riga di comando.
pub const LATENS_BOOTSTRAP_RECORDS: &[&str] = &[
    // SHM, P-Server, M-Server (IONOS): nodi completi
    "0|0|VLD0:mk7Jiy9jhM5VqqPSCs92UErtxToLJ7KMvHXL4CS_zQI|194.164.58.46|T5150,U5150",
    "0|0|VLD0:VT7TZ7nmLpHt-cB2hBXvNuaSI9k-dnKs3-5Z91MZ_oQ|217.160.210.204|T5150,U5150",
    "0|0|VLD0:i7Fx40gEWO0Te5nzG_Fke83A1HH7Wwf1LAoAmcjsvC8|74.208.188.119|T5150,U5150",
    // OOMM, thelampposter (Aruba): solo bootstrap
    "0|0|VLD0:HhesIooHfLMerT5AWvOl-pxUHhLkInBjDzDUIY00YLw|217.61.59.112|T5150,U5150",
    "0|0|VLD0:oC_JXQxeTR1ZfpR5gQyOKlBB01RsmDZRPxE74T-qZ6Q|209.227.229.84|T5150,U5150",
];

/// Chiave di rete effettiva da una scelta della configurazione: niente = rete di Latens,
/// "public" = rete Veilid pubblica, altro = una rete privata diversa.
pub fn effective_network_key(configured: Option<&str>) -> Option<String> {
    match configured.map(str::trim) {
        None | Some("") => Some(LATENS_NETWORK_KEY.to_string()),
        Some(PUBLIC_NETWORK) => None,
        Some(k) => Some(k.to_string()),
    }
}

/// Record di bootstrap da usare: quelli inclusi (solo per la rete di Latens) più quelli dati.
pub fn effective_bootstrap_records(network_key: Option<&str>, extra: &[String]) -> Vec<String> {
    let mut out: Vec<String> = if network_key == Some(LATENS_NETWORK_KEY) {
        LATENS_BOOTSTRAP_RECORDS
            .iter()
            .map(|r| r.to_string())
            .collect()
    } else {
        Vec::new()
    };
    for r in extra {
        if !out.contains(r) {
            out.push(r.clone());
        }
    }
    out
}

/// Quante operazioni Latens chiede a Veilid, per tipo: (numero, byte di dati). Servono a capire
/// quanta parte del traffico di Veilid nasce dalle richieste di Latens.
mod ops {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    tokio::task_local! {
        pub static PURPOSE: &'static str;
    }
    static OPS: Mutex<BTreeMap<String, (u64, u64)>> = Mutex::new(BTreeMap::new());
    /// Conta un'operazione; con uno scopo attivo (vedi `tagged`) la registra come nome@scopo.
    pub fn add(name: &str, bytes: usize) {
        let key = match PURPOSE.try_with(|p| *p) {
            Ok(p) => format!("{name}@{p}"),
            Err(_) => name.to_string(),
        };
        let mut m = OPS.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.entry(key).or_default();
        e.0 += 1;
        e.1 += bytes as u64;
    }
    pub fn snapshot() -> String {
        let m = OPS.lock().unwrap_or_else(|e| e.into_inner());
        m.iter().map(|(k, (n, b))| format!("{k}={n}/{b}B")).collect::<Vec<_>>().join(" ")
    }
}

/// Conta un evento di diagnostica (nelle righe "latens ops"), con una quantità.
pub fn count(name: &str, amount: usize) {
    ops::add(name, amount);
}

/// Esegue `f` attribuendo allo scopo `tag` le operazioni Veilid che fa (diagnostica).
pub async fn tagged<F: std::future::Future>(tag: &'static str, f: F) -> F::Output {
    ops::PURPOSE.scope(tag, f).await
}

/// Variabile d'ambiente diagnostica: letta solo nei binari compilati con la feature
/// `diagnostica` (banco di prova). Nei binari di rilascio non esiste: nessuna variabile può
/// togliere i percorsi di sicurezza o cambiare il consenso della DHT di un nodo normale.
pub(crate) fn diag_env(name: &str) -> Result<String, std::env::VarError> {
    if cfg!(feature = "diagnostica") {
        std::env::var(name)
    } else {
        Err(std::env::VarError::NotPresent)
    }
}

/// Diagnostica: con LATENS_VEILID_STATS=<secondi> scrive periodicamente su stderr quanto
/// tiene Veilid in memoria (nodi conosciuti, percorsi anonimi, record della DHT), come righe
/// "veilid stats". Spento se la variabile manca.
fn spawn_veilid_stats(api: VeilidAPI) {
    let Some(every) = diag_env("LATENS_VEILID_STATS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|v| *v > 0)
    else {
        return;
    };
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(every)).await;
            eprintln!("latens ops t={} {}", started.elapsed().as_secs(), ops::snapshot());
            for cmd in ["entries", "route list", "record list local", "record list remote"] {
                match api.debug(cmd.to_string()).await {
                    Ok(out) => {
                        let t = started.elapsed().as_secs();
                        eprintln!("veilid stats t={t} {cmd}: {} lines, {} bytes", out.lines().count(), out.len());
                        // I riepiloghi brevi (contatori dei record) per intero, su una riga.
                        if cmd.starts_with("record") && out.len() < 600 {
                            eprintln!("veilid stats t={t} {cmd} | {}", out.split_whitespace().collect::<Vec<_>>().join(" "));
                        }
                    }
                    Err(e) => eprintln!("veilid stats {cmd}: {e}"),
                }
            }
            // Statistiche interne di Veilid (RPC per tipo, archivio): una riga per voce,
            // per confrontare i campioni e capire dove va il traffico che Latens non chiede.
            if let Ok(out) = api.debug("stats".to_string()).await {
                let t = started.elapsed().as_secs();
                let line = serde_json::from_str::<serde_json::Value>(&out)
                    .map(|v| v.to_string())
                    .unwrap_or_else(|_| out.split_whitespace().collect::<Vec<_>>().join(" "));
                eprintln!("veilid rpc t={t} {line}");
            }
        }
    });
}

/// Diagnostica (solo prove): LATENS_VEILID_TUNE="chiave=valore,..." cambia alcuni parametri
/// di Veilid, per misurarne l'effetto sul traffico.
fn apply_veilid_tune(config: &mut VeilidConfig) {
    let Ok(spec) = diag_env("LATENS_VEILID_TUNE") else {
        return;
    };
    let mut internal = config.internal.clone().unwrap_or_default();
    for kv in spec.split(',').filter(|s| !s.is_empty()) {
        let Some((k, v)) = kv.split_once('=') else { continue };
        let Ok(v) = v.trim().parse::<u32>() else { continue };
        let d = &mut internal.network.dht;
        let slot = match k.trim() {
            "max_connections" => &mut config.network.max_connections,
            "max_find_node_count" => &mut d.max_find_node_count,
            "resolve_node_fanout" => &mut d.resolve_node_fanout,
            "get_value_fanout" => &mut d.get_value_fanout,
            "set_value_fanout" => &mut d.set_value_fanout,
            "consensus_width" => &mut d.consensus_width,
            "min_peer_count" => &mut d.min_peer_count,
            "get_value_count" => &mut d.get_value_count,
            "set_value_count" => &mut d.set_value_count,
            other => {
                eprintln!("LATENS_VEILID_TUNE: parametro sconosciuto {other}");
                continue;
            }
        };
        *slot = v;
        eprintln!("LATENS_VEILID_TUNE: {} = {v}", k.trim());
    }
    config.internal = Some(internal);
}

/// Connessioni aperte al massimo verso gli altri nodi (Veilid: 32). Con 75 nodi accesi 32 non
/// bastano: ogni nodo ne chiudeva e riapriva centinaia al minuto (590, con 128 sono 34), e ogni
/// riapertura è una voce in più nel router di casa. Il traffico non cambia; con 256 nemmeno.
const MAX_CONNECTIONS: u32 = 128;

/// Schede di nodi allegate a una risposta della DHT nella rete privata (Veilid: 20).
const PRIVATE_MAX_FIND_NODE_COUNT: u32 = 5;

/// Con l'osservazione attiva, ogni quanto (s) si confronta comunque una tabella delle
/// richieste con la rete, nel caso si perda una notifica. È una riserva della riserva: le
/// richieste vanno prima alle caselle postali, e Veilid controlla già da solo le tabelle
/// osservate (al più ogni 5 minuti). Diagnostica: LATENS_WATCH_FALLBACK.
const WATCH_FALLBACK_SECS: u64 = 600;

fn watch_fallback() -> Duration {
    Duration::from_secs(
        diag_env("LATENS_WATCH_FALLBACK")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(WATCH_FALLBACK_SECS),
    )
}

/// Senza osservazione attiva (Veilid ne accetta al massimo 32 per record), ogni quanto (s) si
/// confronta una tabella delle richieste con la rete. Una richiesta vale 3 minuti e il primo
/// giro del richiedente ne aspetta 30 s: a 20 s la si vede in tempo.
const UNWATCHED_POLL_SECS: u64 = 20;

/// Tetto, in MB, a ciascuna delle due cache in memoria dei valori della DHT di Veilid.
const DHT_CACHE_MB: u32 = 32;

/// Indirizzi da contattare per entrare nella rete, ricavati dai record di bootstrap nel
/// vecchio formato `0|0|<chiave>|<host>|T<porta>,U<porta>`: un URL `tcp://` e uno `udp://` per
/// record. URL espliciti e non "host:porta": un nome nudo Veilid 0.6 lo prova solo su WSS e
/// WebTransport (i suoi `bootstrap_protocols`), che i nostri bootstrap non hanno con un
/// certificato valido. Le righe di altri formati sono ignorate.
pub fn bootstrap_entries_from_records(records: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for r in records {
        let f: Vec<&str> = r.trim().split('|').collect();
        if f.len() < 5 || f[0] != "0" || f[3].is_empty() {
            continue;
        }
        let host = if f[3].contains(':') && !f[3].starts_with('[') {
            format!("[{}]", f[3])
        } else {
            f[3].to_string()
        };
        for p in f[4].split(',') {
            let (scheme, port) = match p.split_at_checked(1) {
                Some(("T", n)) => ("tcp", n),
                Some(("U", n)) => ("udp", n),
                _ => continue,
            };
            let Ok(port) = port.parse::<u16>() else {
                continue;
            };
            let entry = format!("{scheme}://{host}:{port}");
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

#[derive(Clone)]
pub struct VeilidControl {
    api: VeilidAPI,
    rc: RoutingContext,
    /// Salti delle route private (0 = il valore predefinito di Veilid).
    hops: usize,
    state: Arc<Mutex<VeilidState>>,
}

/// Chiamate in arrivo gestite contemporaneamente al massimo.
const MAX_PENDING_CALLS: usize = 256;

#[derive(Default)]
struct VeilidState {
    /// Route locali -> canale delle chiamate in arrivo.
    routes: HashMap<String, mpsc::Sender<IncomingCall>>,
    /// Route locali per id, per rilasciarle quando chi ascolta se ne va.
    route_ids: HashMap<String, RouteId>,
    /// Record osservati -> canale delle notifiche di cambiamento.
    /// Per ogni tabella osservata: caselle cambiate e, se Veilid lo allega, il nuovo valore
    /// della prima (risparmia una lettura dalla rete).
    watches: HashMap<String, mpsc::Sender<(Vec<u32>, Option<Vec<u8>>)>>,
    /// Tabelle delle richieste osservate -> chi serve file di quel gruppo. Un solo
    /// osservatore per tabella, che si ferma quando nessuno la usa più.
    request_subs: HashMap<String, Vec<mpsc::Sender<Vec<u8>>>>,
    /// Gruppo delle richieste -> chi serve file di quel gruppo (con l'hash del file), per le
    /// richieste arrivate alla casella postale. Ci sono anche i fornitori che non osservano la
    /// tabella in rete (i blocchi dei registri copiati).
    local_subs: HashMap<u16, Vec<(Bytes32, mpsc::Sender<Vec<u8>>)>>,
    /// Route remote importate, per hash del blob: si riusano fra una chiamata e l'altra
    /// (importare e rilasciare a ogni chiamata fa perdere lo stato che Veilid tiene sulla
    /// route, e con chiamate concorrenti verso la stessa casella la prima che finisce
    /// rilascerebbe la route usata dalle altre).
    imported: HashMap<Bytes32, (RouteId, std::time::Instant)>,
    /// Id della route remota -> hash del blob, per i cambi di route segnalati da Veilid.
    imported_ids: HashMap<String, Bytes32>,
    /// Record condivisi già aperti (seme del proprietario, caselle): non si riaprono a ogni
    /// lettura. Ogni apertura di un record già noto fa partire in Veilid un controllo che la
    /// rete lo conservi ancora (al massimo ogni 5 minuti per record), con il suo traffico.
    opened: HashMap<(Bytes32, u16), RecordKey>,
    traffic: VeilidTraffic,
}

/// Opzioni di apertura dei record. Diagnostica: LATENS_REHYDRATE=0 apre senza il controllo
/// di Veilid che la rete conservi ancora il record (per misurarne il costo sul banco di prova).
fn open_options() -> Option<veilid_core::OpenDHTRecordOptions> {
    static OFF: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| diag_env("LATENS_REHYDRATE").is_ok_and(|v| v == "0"));
    OFF.then(|| veilid_core::OpenDHTRecordOptions {
        rehydrate: Some(false),
    })
}

/// Salti delle route private e di sicurezza nella rete privata di Latens: esattamente due, sia
/// per la DHT sia per le chiamate. Con uno solo il nodo intermedio di una route sa a quale nodo
/// consegna (e la casella postale pubblica una route legata allo pseudonimo).
const ROUTE_HOPS: u8 = 2;

/// Diagnostica: LATENS_ROUTE_HOPS cambia il valore.
fn route_hops() -> u8 {
    diag_env("LATENS_ROUTE_HOPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=4).contains(n))
        .unwrap_or(ROUTE_HOPS)
}

/// Per quanto si riusa una route remota importata.
const IMPORTED_ROUTE_TTL: Duration = Duration::from_secs(10 * 60);
/// Route remote tenute importate al massimo.
const MAX_IMPORTED_ROUTES: usize = 256;

/// Traffico della rete dei messaggi misurato da Veilid stesso.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct VeilidTraffic {
    /// Byte al secondo adesso.
    pub bps_down: u64,
    pub bps_up: u64,
    /// Byte totali dall'avvio (somma delle misure).
    pub total_down: u64,
    pub total_up: u64,
    /// Secondi coperti dai totali.
    pub seconds: u64,
    #[serde(skip)]
    elapsed: f64,
    /// Nodi con cui si è parlato di recente.
    pub peers: usize,
    /// Stima di Veilid dei nodi raggiungibili nella rete intera.
    pub network_size: u64,
    #[serde(skip)]
    last: Option<std::time::Instant>,
}

/// La rete Veilid non è diventata pronta in tempo (riconosciuto per tipo, non dal testo).
#[derive(Debug)]
pub struct NotReady(pub String);
impl std::fmt::Display for NotReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::tr!("cli.err.not_ready", &self.0))
    }
}
impl std::error::Error for NotReady {}

/// Seme dell'identità del nodo di bootstrap, creato una volta e tenuto su file.
fn bootstrap_seed(path: &Path) -> Result<[u8; 32]> {
    match std::fs::read(path) {
        // Un file che c'è ma non è valido non si sostituisce in silenzio: cambierebbe
        // l'identità del nodo di bootstrap (e il record di bootstrap da distribuire).
        Ok(b) => <[u8; 32]>::try_from(b.as_slice())
            .map_err(|_| anyhow!(crate::tr!("cli.relays.danneggiato", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| anyhow!("{e}"))?;
            crate::secret::write_secret(path, &seed)?;
            Ok(seed)
        }
        Err(e) => Err(e.into()),
    }
}

/// Cartella dello stato Veilid per una rete: ogni chiave di rete ha la sua, così i nodi
/// conosciuti su una rete non finiscono nella tabella di un'altra.
pub fn veilid_dir(data_dir: &Path, network_key: Option<&str>) -> std::path::PathBuf {
    match network_key {
        None => data_dir.join("veilid"),
        Some(k) => data_dir.join(format!(
            "veilid-{}",
            &blake3::hash(k.as_bytes()).to_hex()[..12]
        )),
    }
}

impl VeilidControl {
    pub async fn start(data_dir: &Path, settings: VeilidSettings) -> Result<Self> {
        crate::config::ensure_data_dir(data_dir)?;
        let (tx, mut rx) = mpsc::unbounded_channel::<VeilidUpdate>();
        let callback = Arc::new(move |u: VeilidUpdate| {
            let _ = tx.send(u);
        });

        let mut config = VeilidConfig::new(
            "latens",
            "latens",
            "net",
            Some(
                data_dir
                    .to_str()
                    .with_context(|| crate::tr!("cli.control.percorso_dati_non_utf"))?,
            ),
            None,
        );
        // Chiavi del nodo su file nella cartella dati (funziona anche su VPS senza portachiavi).
        config.protected_store.always_use_insecure_storage = true;
        config.protected_store.allow_insecure_fallback = true;
        if let Some(k) = settings.network_key.clone() {
            config.network.network_key_password = Some(k);
        }
        let private = settings.network_key.is_some();
        if private {
            // Rete privata ancora piccola: una scrittura nella DHT vale quando l'accettano 3
            // nodi (5 nella rete pubblica), una lettura quando ne rispondono 2. Con 5 servono
            // più nodi DHT di quanti la rete ne abbia all'inizio, e le scritture falliscono.
            let mut internal = config.internal.clone().unwrap_or_default();
            internal.network.dht.set_value_count = PRIVATE_SET_VALUE_COUNT;
            internal.network.dht.get_value_count = PRIVATE_GET_VALUE_COUNT;
            // Ogni risposta della DHT allega al massimo 5 schede di nodi invece di 20: nel
            // banco di prova a 50 nodi il traffico dei nodi scende del 45%, senza effetti su
            // teste e catalogo.
            internal.network.dht.max_find_node_count = PRIVATE_MAX_FIND_NODE_COUNT;
            config.internal = Some(internal);
        }
        if private {
            // Il valore predefinito di Veilid resta 1: verso una destinazione che non è una route
            // privata (cioè per tutta la DHT) Veilid usa il doppio dei salti, e con 2 qui
            // diventavano 4: il doppio del traffico, e con meno di 6 nodi vicini nessuna
            // operazione possibile. I salti si chiedono per ogni operazione: vedi `route_hops`.
            config.network.rpc.default_route_hop_count = route_hops().div_ceil(2);
        }
        config.network.max_connections = MAX_CONNECTIONS;
        apply_veilid_tune(&mut config);
        if !settings.bootstrap.is_empty() {
            config.network.routing_table.bootstrap = settings.bootstrap.clone();
            if private {
                // Rete privata: i record di bootstrap non sono firmati dalla Veilid Foundation.
                config.network.routing_table.bootstrap_keys = Vec::new();
            }
        }
        let port = settings.listen_port.unwrap_or(5150);
        match settings.listen_ip {
            Some(ip) => {
                let addr = std::net::SocketAddr::new(ip, port).to_string();
                config.network.protocol.udp.listen_address = addr.clone();
                config.network.protocol.tcp.listen_address = addr;
                // Più nodi sulla stessa macchina: niente WebSocket, che ascolterebbero tutti
                // sulla porta predefinita.
                config.network.protocol.ws.listen = false;
            }
            None if settings.listen_port.is_some() => {
                config.network.protocol.udp.listen_address = format!(":{port}");
                config.network.protocol.tcp.listen_address = format!(":{port}");
            }
            None => {}
        }
        if settings.bootstrap_server {
            config.network.routing_table.serve_direct_bootstrap = true;
        }
        if settings.bootstrap_only {
            // Restano le quattro capacità di "connettività" (RLAY, SGNL, ROUT, DIAL): Veilid
            // conta come nodi utili solo quelli che le hanno tutte, e un nodo con meno di 4
            // nodi così resta "in attesa di bootstrap" e non diventa mai pronto. Si spengono
            // la DHT e i messaggi delle app; il resto del traffico lo limita il sistema (tc).
            config.capabilities.disable = [*b"TUNL", *b"DHTV", *b"APPM", *b"BLOC"]
                .into_iter()
                .map(veilid_core::VeilidCapability::new)
                .collect();
        }
        // Rete privata: un relay che conosce il proprio IP pubblico lo dichiara come
        // indirizzo fisso. Senza, un nodo aspetta che altri nodi gli confermino l'indirizzo,
        // e in una rete appena nata nessuno può farlo: nessuno viene presentato agli altri.
        if private {
            if let Some(ip) = settings
                .public_host
                .as_deref()
                .and_then(|h| h.parse::<std::net::IpAddr>().ok())
            {
                let addr = std::net::SocketAddr::new(ip, port).to_string();
                config.network.protocol.udp.public_address = Some(addr.clone());
                config.network.protocol.tcp.public_address = Some(addr);
                config.network.detect_address_changes = Some(false);
            }
        }
        // Cache dei valori della DHT in memoria: Veilid la dimensiona a 1/32 della RAM ciascuna
        // (locale e remota: ~2 GB per processo su una macchina da 32 GB) e la riempie man mano
        // che legge e ospita record. I record di Latens sono piccoli: 32 MB bastano.
        config.network.dht.local_max_subkey_cache_memory_mb =
            config.network.dht.local_max_subkey_cache_memory_mb.min(DHT_CACHE_MB);
        config.network.dht.remote_max_subkey_cache_memory_mb =
            config.network.dht.remote_max_subkey_cache_memory_mb.min(DHT_CACHE_MB);
        if !settings.bootstrap_records.is_empty() {
            config.network.routing_table.bootstrap_records = settings.bootstrap_records.clone();
            if private {
                config.network.routing_table.bootstrap_keys = Vec::new();
                // Solo i record: niente nomi della rete pubblica da interrogare.
                if settings.bootstrap.is_empty() {
                    config.network.routing_table.bootstrap = Vec::new();
                }
                // Veilid 0.6 non parte più dai record nel vecchio formato ("0|..."): li
                // offre agli altri ma non li usa per entrare nella rete. Gli indirizzi dei
                // nodi di bootstrap vanno quindi anche nell'elenco da contattare direttamente.
                for entry in bootstrap_entries_from_records(&settings.bootstrap_records) {
                    if !config.network.routing_table.bootstrap.contains(&entry) {
                        config.network.routing_table.bootstrap.push(entry);
                    }
                }
            }
        }
        // Il nodo di bootstrap di una rete privata ha un'identità fissa (su file) e scrive il
        // proprio record: chi lo riceve si unisce direttamente, senza dipendere dalla lista
        // dei nodi che il bootstrap conosce (vuota quando la rete parte da zero).
        if settings.bootstrap_server && private {
            let seed = bootstrap_seed(&data_dir.join("bootstrap-nodo.chiave"))?;
            let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
            let public = PublicKey::new(
                CRYPTO_KIND_VLD0,
                BarePublicKey::new(&signing.verifying_key().to_bytes()),
            );
            let mut pks = veilid_core::PublicKeyGroup::new();
            pks.add(public.clone());
            let mut sks = veilid_core::SecretKeyGroup::new();
            sks.add(veilid_core::SecretKey::new(
                CRYPTO_KIND_VLD0,
                BareSecretKey::new(&seed),
            ));
            config.network.routing_table.public_keys = pks;
            config.network.routing_table.secret_keys = sks;
            if let Some(host) = &settings.public_host {
                let port = settings.listen_port.unwrap_or(5150);
                let record = format!("0|0|{public}|{host}|T{port},U{port}");
                std::fs::write(data_dir.join("record-bootstrap.txt"), &record)?;
                println!("{}", crate::tr!("cli.control.record_di_bootstrap", record));
                config.network.routing_table.bootstrap_records.push(record);
            }
        }

        let api = api_startup(callback, config)
            .await
            .map_err(|e| anyhow!(crate::tr!("cli.control.avvio_veilid", e)))?;
        if let Err(e) = api.attach().await {
            api.shutdown().await;
            bail!("{}", crate::tr!("cli.control.attach_veilid", e));
        }
        let ready = VeilidStateAttachmentCondition {
            opt_min_state: Some(AttachmentState::AttachedWeak),
            opt_max_state: None,
            opt_public_internet_ready: Some(true),
            opt_local_network_ready: None,
        };
        if settings.bootstrap_server {
            // Nodo di bootstrap: può essere il primo della rete, nessuno da aspettare.
            // Attende al massimo 20 s che arrivi qualcuno, poi parte comunque.
            let _ = api
                .wait_for_attachment_condition(Some(ready), Some(Duration::from_secs(20)))
                .await;
        } else if let Err(e) = api
            .wait_for_attachment_condition(Some(ready), Some(Duration::from_secs(120)))
            .await
        {
            if private {
                // Rete privata appena nata: i nodi arrivano insieme e si convalidano a
                // vicenda; ci vuole più di due minuti. Si resta accesi, si completerà.
                println!(
                    "{}",
                    crate::tr!("cli.control.rete_privata_non_ancora_pronta")
                );
            } else {
                api.shutdown().await;
                return Err(anyhow::Error::new(NotReady(e.to_string())));
            }
        }

        // Diagnostica (solo prove): LATENS_UNSAFE_ROUTING=1 manda le operazioni senza percorsi
        // di sicurezza, per misurare quanto traffico aggiungono. Mai in uso normale.
        let unsafe_routing = !settings.bootstrap_only
            && diag_env("LATENS_UNSAFE_ROUTING").is_ok_and(|v| v == "1");
        let rc = api
            .routing_context()
            .and_then(|rc| {
                if unsafe_routing {
                    eprintln!("ATTENZIONE: LATENS_UNSAFE_ROUTING=1, operazioni senza percorsi di sicurezza (solo prove)");
                    rc.with_safety(veilid_core::SafetySelection::Unsafe(veilid_core::Sequencing::PreferOrdered))
                } else if private {
                    rc.with_safety(veilid_core::SafetySelection::Safe(veilid_core::SafetySpec {
                        preferred_route: None,
                        hop_count: route_hops() as usize,
                        stability: veilid_core::Stability::Reliable,
                        sequencing: veilid_core::Sequencing::PreferOrdered,
                    }))
                } else {
                    rc.with_default_safety()
                }
            })
            .map_err(|e| anyhow!(crate::tr!("cli.control.routing_context", e)))?;
        let state = Arc::new(Mutex::new(VeilidState::default()));

        // Smista gli aggiornamenti di Veilid: chiamate in arrivo e cambi nei record osservati.
        let (api2, state2) = (api.clone(), state.clone());
        // Chiamate in arrivo gestite insieme al massimo: oltre, si risponde subito a vuoto.
        let call_slots = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_CALLS));
        tokio::spawn(async move {
            while let Some(update) = rx.recv().await {
                match update {
                    VeilidUpdate::AppCall(call) => {
                        ops::add("app_call_in", call.message().len());
                        let target = call.route_id().and_then(|r| {
                            state2.lock().unwrap().routes.get(&r.to_string()).cloned()
                        });
                        let id = call.id();
                        let msg = call.message().to_vec();
                        let api3 = api2.clone();
                        let Ok(permit) = call_slots.clone().try_acquire_owned() else {
                            tokio::spawn(async move {
                                let _ = api3.app_call_reply(id, Vec::new()).await;
                            });
                            continue;
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            let reply = match target {
                                Some(tx) => {
                                    let (rtx, rrx) = oneshot::channel();
                                    // Coda della route piena: risposta vuota subito, senza
                                    // tenere occupato un posto (una route inondata non deve
                                    // bloccare le chiamate per le altre).
                                    if tx.try_send(IncomingCall { msg, reply: rtx }).is_ok() {
                                        rrx.await.unwrap_or_default()
                                    } else {
                                        Vec::new()
                                    }
                                }
                                None => Vec::new(),
                            };
                            let _ = api3.app_call_reply(id, reply).await;
                        });
                    }
                    VeilidUpdate::ValueChange(change) => {
                        ops::add("dht_watch_change", 0);
                        let key = format!("{:?}", change.key.opaque());
                        let tx = state2.lock().unwrap().watches.get(&key).cloned();
                        if let Some(tx) = tx {
                            let subkeys: Vec<u32> = (0..change.subkeys.len() as usize)
                                .filter_map(|i| change.subkeys.nth_subkey(i))
                                .collect();
                            let first = change.value.as_ref().map(|v| v.data().to_vec());
                            let _ = tx.try_send((subkeys, first));
                        }
                    }
                    VeilidUpdate::Network(n) => {
                        let mut st = state2.lock().unwrap();
                        let t = &mut st.traffic;
                        let (down, up) = (n.bps_down.as_u64(), n.bps_up.as_u64());
                        if let Some(last) = t.last {
                            let dt = last.elapsed().as_secs_f64();
                            t.total_down += (down as f64 * dt) as u64;
                            t.total_up += (up as f64 * dt) as u64;
                            // Le misure arrivano ogni secondo e poco più: sommando solo i secondi
                            // interi se ne perdeva quasi un terzo, e il traffico al giorno
                            // risultava più alto del vero.
                            t.elapsed += dt;
                            t.seconds = t.elapsed as u64;
                        }
                        t.last = Some(std::time::Instant::now());
                        t.bps_down = down;
                        t.bps_up = up;
                        t.peers = n.peers.len();
                    }
                    // Route morte: le nostre si chiudono (chi ascolta se ne accorge e ne crea
                    // una nuova, la casella la ripubblica subito); quelle remote si dimenticano
                    // e la casella non le riusa.
                    VeilidUpdate::RouteChange(rc) => {
                        let mut st = state2.lock().unwrap();
                        for id in &rc.dead_routes {
                            let k = id.to_string();
                            if st.routes.remove(&k).is_some() {
                                ops::add("route_dead_own", 0);
                            }
                            st.route_ids.remove(&k);
                        }
                        for id in &rc.dead_remote_routes {
                            if let Some(h) = st.imported_ids.remove(&id.to_string()) {
                                ops::add("route_dead_remote", 0);
                                st.imported.remove(&h);
                                crate::inbox::mark_dead_hash(&h);
                            }
                        }
                    }
                    VeilidUpdate::Attachment(a) => {
                        state2.lock().unwrap().traffic.network_size =
                            a.estimated_network_size.as_u64();
                    }
                    VeilidUpdate::Shutdown => break,
                    _ => {}
                }
            }
        });

        spawn_veilid_stats(api.clone());
        let hops = if private { route_hops() as usize } else { 0 };
        Ok(Self {
            api,
            rc,
            hops,
            state,
        })
    }

    async fn listen(&self) -> Result<Listener> {
        ops::add("route_new", 0);
        let blob = retry(|| {
            self.api
                .new_custom_private_route(veilid_core::PrivateSpec {
                    hop_count: self.hops,
                    ..Default::default()
                })
        })
            .await
            .with_context(|| crate::tr!("cli.control.creazione_private_route"))?;
        let (tx, rx) = mpsc::channel(16);
        {
            let mut st = self.state.lock().unwrap();
            // Le route di chi non ascolta più si rilasciano: ogni giro di download ne crea una,
            // e senza pulizia crescerebbero per sempre su un nodo acceso a lungo.
            let gone: Vec<String> = st
                .routes
                .iter()
                .filter(|(_, tx)| tx.is_closed())
                .map(|(k, _)| k.clone())
                .collect();
            for k in gone {
                st.routes.remove(&k);
                if let Some(id) = st.route_ids.remove(&k) {
                    ops::add("route_release", 0);
                    let _ = self.api.release_private_route(id);
                }
            }
            let key = blob.route_id.to_string();
            st.routes.insert(key.clone(), tx);
            st.route_ids.insert(key, blob.route_id.clone());
        }
        Ok(Listener {
            route: blob.blob,
            calls: rx,
        })
    }

    async fn call(&self, route: &[u8], msg: Vec<u8>) -> Result<Vec<u8>> {
        ops::add("app_call", msg.len());
        let h = *blake3::hash(route).as_bytes();
        let cached = {
            let st = self.state.lock().unwrap();
            st.imported
                .get(&h)
                .filter(|(_, t)| t.elapsed() < IMPORTED_ROUTE_TTL)
                .map(|(id, _)| id.clone())
        };
        let route_id: RouteId = match cached {
            Some(id) => id,
            None => {
                ops::add("route_import", route.len());
                let id = self
                    .api
                    .import_remote_private_route(route.to_vec())
                    .map_err(|e| anyhow!(crate::tr!("cli.control.route_non_valida", e)))?;
                let mut st = self.state.lock().unwrap();
                // Scadute o troppe: si rilasciano le più vecchie.
                if st.imported.len() >= MAX_IMPORTED_ROUTES {
                    let mut old: Vec<(Bytes32, std::time::Instant)> =
                        st.imported.iter().map(|(k, (_, t))| (*k, *t)).collect();
                    old.sort_by_key(|(_, t)| *t);
                    for (k, _) in old.into_iter().take(MAX_IMPORTED_ROUTES / 4) {
                        if let Some((rid, _)) = st.imported.remove(&k) {
                            st.imported_ids.remove(&rid.to_string());
                            let _ = self.api.release_private_route(rid);
                        }
                    }
                }
                if let Some((old, _)) = st.imported.insert(h, (id.clone(), std::time::Instant::now())) {
                    st.imported_ids.remove(&old.to_string());
                }
                st.imported_ids.insert(id.to_string(), h);
                id
            }
        };
        let res = tokio::time::timeout(
            CALL_TIMEOUT,
            self.rc.app_call(Target::RouteId(route_id.clone()), msg),
        )
        .await;
        // Chiamata fallita: la route non si riusa (la prossima volta si reimporta).
        if !matches!(res, Ok(Ok(_))) {
            let mut st = self.state.lock().unwrap();
            if st.imported.get(&h).is_some_and(|(id, _)| *id == route_id) {
                st.imported.remove(&h);
                st.imported_ids.remove(&route_id.to_string());
                drop(st);
                let _ = self.api.release_private_route(route_id);
            }
        }
        let reply = res
            .map_err(|_| {
                anyhow!(crate::tr!(
                    "cli.control.nessuna_risposta_entro_s",
                    CALL_TIMEOUT.as_secs()
                ))
            })?
            .map_err(|e| anyhow!(crate::tr!("cli.control.chiamata_fallita", e)))?;
        if reply.is_empty() {
            bail!(
                "{}",
                crate::tr!("cli.control.il_destinatario_non_conosce_piu")
            );
        }
        Ok(reply)
    }

    /// Apre (o crea, se non esiste) il record DHT condiviso che fa da Tabella 2 per un file.
    /// Proprietario e posizione derivano dall'hash del file: chiunque lo conosca trova la stessa tabella.
    async fn open_table(&self, file_hash: &Bytes32) -> Result<RecordKey> {
        self.open_shared(&table_keys(file_hash).owner_seed, REQUEST_SLOTS)
            .await
    }

    /// Apre (o crea) un record condiviso il cui proprietario è derivato da un seme noto
    /// a chi deve usarlo. Il contenuto lo cifriamo noi, quindi niente cifratura Veilid.
    async fn open_shared(&self, owner_seed: &Bytes32, slots: u16) -> Result<RecordKey> {
        if let Some(k) = self.state.lock().unwrap().opened.get(&(*owner_seed, slots)) {
            return Ok(k.clone());
        }
        let key = self.open_shared_net(owner_seed, slots).await?;
        self.state
            .lock()
            .unwrap()
            .opened
            .insert((*owner_seed, slots), key.clone());
        Ok(key)
    }

    async fn open_shared_net(&self, owner_seed: &Bytes32, slots: u16) -> Result<RecordKey> {
        let signing = ed25519_dalek::SigningKey::from_bytes(owner_seed);
        let public = signing.verifying_key().to_bytes();
        let owner = KeyPair::new(
            CRYPTO_KIND_VLD0,
            BareKeyPair::new(BarePublicKey::new(&public), BareSecretKey::new(owner_seed)),
        );
        let schema = DHTSchema::dflt(slots).map_err(|e| anyhow!("{e}"))?;
        let key = self
            .api
            .get_dht_record_key(
                schema.clone(),
                PublicKey::new(CRYPTO_KIND_VLD0, BarePublicKey::new(&public)),
                None,
            )
            .await
            .map_err(|e| anyhow!(crate::tr!("cli.control.chiave_record", e)))?;

        for _ in 0..30 {
            ops::add("dht_open", 0);
            match self
                .rc
                .open_dht_record(key.clone(), Some(owner.clone()), open_options())
                .await
            {
                Ok(_) => return Ok(key),
                Err(VeilidAPIError::KeyNotFound { .. }) => {
                    // Primo uso in assoluto di questo record: lo creiamo noi.
                    ops::add("dht_create", 0);
                    match self
                        .rc
                        .create_dht_record(CRYPTO_KIND_VLD0, schema.clone(), Some(owner.clone()))
                        .await
                    {
                        Ok(desc) => {
                            let _ = self.rc.close_dht_record(desc.key()).await;
                        }
                        Err(e) => tracing_note(&crate::tr!("cli.control.creazione_record", e)),
                    }
                }
                Err(VeilidAPIError::TryAgain { .. }) => {
                    tokio::time::sleep(Duration::from_secs(2)).await
                }
                Err(e) => bail!("{}", crate::tr!("cli.control.apertura_record", e)),
            }
        }
        bail!(
            "{}",
            crate::tr!("cli.control.record_non_disponibile_dopo_s")
        )
    }

    async fn read_slots(&self, owner_seed: &Bytes32, slots: u16) -> Result<Vec<Option<Vec<u8>>>> {
        let key = self.open_shared(owner_seed, slots).await?;
        // Un giro per sapere quali caselle esistono in rete e quali abbiamo già uguali in
        // copia locale: dalla rete scarichiamo solo quelle cambiate, le altre le legge la copia.
        ops::add("dht_inspect", 0);
        let present: Vec<(u32, bool)> = match self
            .rc
            .inspect_dht_record(key.clone(), None, DHTReportScope::SyncGet)
            .await
        {
            Ok(report) => report
                .network_seqs()
                .iter()
                .zip(report.local_seqs())
                .enumerate()
                .filter_map(|(i, (net, local))| {
                    let net = Option::<u32>::from(*net)?;
                    let fresh = Option::<u32>::from(*local).is_some_and(|l| l >= net);
                    Some((i as u32, !fresh))
                })
                .collect(),
            // Confronto fallito (rete lenta o sovraccarica): si usa la copia locale, senza 64
            // letture dalla rete che peggiorerebbero il sovraccarico. Al giro dopo si riprova.
            Err(_) => {
                ops::add("dht_inspect_failed", 0);
                (0..slots as u32).map(|i| (i, false)).collect()
            }
        };
        let mut reads = tokio::task::JoinSet::new();
        for (subkey, refresh) in present {
            let (rc, key) = (self.rc.clone(), key.clone());
            ops::add(if refresh { "dht_get_net" } else { "dht_get_local" }, 0);
            reads.spawn(async move { (subkey, rc.get_dht_value(key, subkey, refresh).await) });
        }
        let mut out = vec![None; slots as usize];
        while let Some(res) = reads.join_next().await {
            if let Ok((i, Ok(Some(v)))) = res {
                out[i as usize] = Some(v.data().to_vec());
            }
        }
        Ok(out)
    }

    async fn read_slot(
        &self,
        owner_seed: &Bytes32,
        slots: u16,
        idx: u16,
    ) -> Result<Option<Vec<u8>>> {
        let key = self.open_shared(owner_seed, slots).await?;
        ops::add("dht_get_net", 0);
        Ok(self
            .rc
            .get_dht_value(key, idx as u32, true)
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(|v| v.data().to_vec()))
    }

    async fn write_slot(
        &self,
        owner_seed: &Bytes32,
        slots: u16,
        idx: u16,
        data: Vec<u8>,
    ) -> Result<()> {
        let key = self.open_shared(owner_seed, slots).await?;
        self.set_checked(&key, idx as u32, data)
            .await
            .with_context(|| crate::tr!("cli.control.scrittura_record"))
    }

    /// Scrive una casella e verifica che la scrittura sia passata davvero. Veilid risponde
    /// `Some(valore)` se nella rete c'è già un valore più recente per quella casella: in quel
    /// caso la nostra scrittura è stata scartata. Ora conosciamo il numero di versione
    /// aggiornato, quindi riscrivendo la versione nuova supera quella in rete.
    async fn set_checked(&self, key: &RecordKey, subkey: u32, data: Vec<u8>) -> Result<()> {
        for attempt in 0..4 {
            ops::add("dht_set", data.len());
            match self
                .rc
                .set_dht_value(key.clone(), subkey, data.clone(), None)
                .await
            {
                Ok(None) => return Ok(()),
                Ok(Some(newer)) if newer.data() == data.as_slice() => return Ok(()),
                Ok(Some(newer)) => {
                    println!(
                        "{}",
                        crate::tr!(
                            "cli.control.casella_gia_occupata_da_una",
                            subkey,
                            format!("{:?}", newer.seq()),
                            attempt + 2
                        )
                    );
                }
                Err(e) => bail!("{e}"),
            }
        }
        bail!(
            "{}",
            crate::tr!("cli.control.la_casella_non_accetta_la", subkey)
        )
    }

    async fn publish_request(&self, file_hash: &Bytes32, sealed: Vec<u8>) -> Result<u16> {
        let key = self.open_table(file_hash).await?;
        let slot = u16::from_le_bytes(random::<2>()) % REQUEST_SLOTS;
        self.set_checked(&key, slot as u32, sealed)
            .await
            .with_context(|| crate::tr!("cli.control.pubblicazione_richiesta"))?;
        Ok(slot)
    }

    async fn clear_request(&self, file_hash: &Bytes32, slot: u16) -> Result<()> {
        let key = self.open_table(file_hash).await?;
        self.set_checked(&key, slot as u32, random::<16>().to_vec())
            .await
            .with_context(|| crate::tr!("cli.control.rimozione_richiesta"))?;
        Ok(())
    }

    fn inject_request(&self, bucket: u16, sealed: Vec<u8>) -> bool {
        let mut st = self.state.lock().unwrap();
        deliver_local(st.local_subs.entry(bucket).or_default(), &sealed)
    }

    /// Fornitore che riceve solo le richieste dalla casella postale: niente tabella in rete.
    fn listen_local(&self, file_hash: &Bytes32) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel(64);
        let mut st = self.state.lock().unwrap();
        let subs = st
            .local_subs
            .entry(latens::proto::request_bucket(file_hash))
            .or_default();
        subs.retain(|(_, s)| !s.is_closed());
        subs.push((*file_hash, tx));
        rx
    }

    async fn read_by_owner(
        &self,
        owner_public: &Bytes32,
        slots: u16,
        idx: u16,
    ) -> Result<Option<Vec<u8>>> {
        let schema = DHTSchema::dflt(slots).map_err(|e| anyhow!("{e}"))?;
        let key = self
            .api
            .get_dht_record_key(
                schema,
                PublicKey::new(CRYPTO_KIND_VLD0, BarePublicKey::new(owner_public)),
                None,
            )
            .await
            .map_err(|e| anyhow!(crate::tr!("cli.control.chiave_record", e)))?;
        ops::add("dht_open", 0);
        match self.rc.open_dht_record(key.clone(), None, open_options()).await {
            Ok(_) => {}
            Err(VeilidAPIError::KeyNotFound { .. }) => return Ok(None),
            Err(e) => bail!("{}", crate::tr!("cli.control.apertura_record", e)),
        }
        ops::add("dht_get_net", 0);
        let v = self
            .rc
            .get_dht_value(key.clone(), idx as u32, true)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let _ = self.rc.close_dht_record(key).await;
        Ok(v.map(|v| v.data().to_vec()))
    }

    async fn watch_requests(
        &self,
        file_hash: &Bytes32,
        inbox: bool,
    ) -> Result<mpsc::Receiver<Vec<u8>>> {
        let key = self.open_table(file_hash).await?;
        let id = format!("{:?}", key.opaque());
        let (out_tx, out_rx) = mpsc::channel(64);
        let first = {
            let mut st = self.state.lock().unwrap();
            if inbox {
                let local = st
                    .local_subs
                    .entry(latens::proto::request_bucket(file_hash))
                    .or_default();
                local.retain(|(_, s)| !s.is_closed());
                local.push((*file_hash, out_tx.clone()));
            }
            let subs = st.request_subs.entry(id.clone()).or_default();
            subs.push(out_tx);
            subs.len() == 1
        };
        if first {
            let me = self.clone();
            tokio::spawn(tagged("richieste", async move { me.watch_bucket(key, id).await }));
        }
        Ok(out_rx)
    }
}

impl VeilidControl {
    /// Osserva una tabella delle richieste e ne passa il contenuto nuovo a tutti quelli che
    /// servono file del suo gruppo (ognuno tiene solo ciò che sa decifrare). Termina quando
    /// non ci sono più interessati.
    async fn watch_bucket(&self, key: RecordKey, id: String) {
        let (change_tx, mut change_rx) = mpsc::channel::<(Vec<u32>, Option<Vec<u8>>)>(64);
        self.state
            .lock()
            .unwrap()
            .watches
            .insert(id.clone(), change_tx);
        self.fill_empty_table(&key).await;
        let mut watching = self.start_watch(&key).await;
        let mut seen: HashSet<Bytes32> = HashSet::new();
        let all: Vec<u32> = (0..REQUEST_SLOTS as u32).collect();
        // Versione in rete già gestita per casella: una casella svuotata dal richiedente
        // resta "più nuova" della copia locale per sempre (la lettura non dà valore), e senza
        // questo la si rileggerebbe a ogni confronto.
        let mut handled: HashMap<u32, u32> = HashMap::new();
        // Al primo giro si leggono solo le caselle che esistono in rete, non tutte e 64.
        let mut next: Vec<u32> = self.newer_subkeys(&key, &mut handled).await;
        let mut given: Option<Vec<u8>> = None;
        loop {
            // Nessuno serve più file di questo gruppo: si smette di osservare.
            let (alive, buckets) = {
                let mut st = self.state.lock().unwrap();
                let alive = match st.request_subs.get_mut(&id) {
                    Some(subs) => {
                        subs.retain(|s| !s.is_closed());
                        !subs.is_empty()
                    }
                    None => false,
                };
                if !alive {
                    st.request_subs.remove(&id);
                    st.watches.remove(&id);
                }
                (alive, st.request_subs.len())
            };
            if !alive {
                let _ = self.rc.cancel_dht_watch(key.clone(), None).await;
                return;
            }
            // Il valore allegato alla notifica (prima casella cambiata) non va riletto.
            let mut found: Vec<Vec<u8>> = Vec::new();
            if let Some(data) = given.take() {
                ops::add("dht_watch_value", data.len());
                found.push(data);
                if !next.is_empty() {
                    next.remove(0);
                }
            }
            // Una notifica può elencare molte caselle (anche già lette o svuotate): con più di
            // due si chiede prima a Veilid quali sono davvero nuove (un'operazione sola).
            if next.len() > 2 && next.len() < all.len() {
                ops::add("dht_inspect_notify", 0);
                if let Ok(report) = self
                    .rc
                    .inspect_dht_record(key.clone(), None, DHTReportScope::UpdateGet)
                    .await
                {
                    let newer = report.newer_online_subkeys();
                    let mut keep = Vec::new();
                    for (sk, nseq) in report.subkeys().iter().zip(report.network_seqs()) {
                        let Some(n) = nseq.to_option() else { continue };
                        if next.contains(&sk)
                            && newer.contains(sk)
                            && !handled.get(&sk).is_some_and(|h| *h >= n)
                        {
                            handled.insert(sk, n);
                            keep.push(sk);
                        }
                    }
                    next = keep;
                }
            }
            // Legge le altre caselle indicate in parallelo: un giro di rete per tutte.
            let mut reads = tokio::task::JoinSet::new();
            for subkey in next.drain(..) {
                let (rc, key) = (self.rc.clone(), key.clone());
                ops::add("dht_get_watch", 0);
                reads.spawn(async move { rc.get_dht_value(key, subkey, true).await });
            }
            while let Some(res) = reads.join_next().await {
                if let Ok(Ok(Some(v))) = res {
                    found.push(v.data().to_vec());
                }
            }
            for data in found {
                if seen.insert(*blake3::hash(&data).as_bytes()) {
                    let subs = self
                        .state
                        .lock()
                        .unwrap()
                        .request_subs
                        .get(&id)
                        .cloned()
                        .unwrap_or_default();
                    for s in subs {
                        let _ = s.try_send(data.clone());
                    }
                }
            }
            if seen.len() > 4096 {
                seen.clear(); // le richieste vecchie scadono comunque da sole
            }
            // Attende una notifica di cambiamento. Il confronto con la rete (solo numeri di
            // versione) resta come riserva: raro se le notifiche funzionano, frequente se
            // l'osservazione non è attiva. Con molte tabelle si dirada comunque.
            let fallback = if watching {
                watch_fallback()
            } else {
                // Veilid accetta pochi osservatori per record: chi resta fuori confronta la
                // tabella con la rete, ma non più spesso di così.
                let _ = buckets;
                Duration::from_secs(UNWATCHED_POLL_SECS)
            };
            tokio::select! {
                changed = change_rx.recv() => match changed {
                    Some((subkeys, value)) if !subkeys.is_empty() => {
                        next = subkeys;
                        given = value;
                    }
                    // Osservazione scaduta o caduta: si riattiva e si rilegge tutto, ma non più
                    // di una volta ogni WATCH_FALLBACK_SECS: un'osservazione che cade di
                    // continuo (nodo appena riacceso, record pieno di osservatori) altrimenti
                    // costa 64 letture a ogni notifica. Nel frattempo basta il confronto.
                    Some(_) => {
                        ops::add("dht_watch_lost", 0);
                        watching = self.start_watch(&key).await;
                        next = self.newer_subkeys(&key, &mut handled).await;
                    }
                    None => next = Vec::new(),
                },
                _ = tokio::time::sleep(fallback) => {
                    if watching {
                        // I nodi che ne avevano una copia possono essersi spenti tutti.
                        self.fill_empty_table(&key).await;
                    }
                    if !watching {
                        watching = self.start_watch(&key).await;
                    }
                    next = self.newer_subkeys(&key, &mut handled).await;
                }
            }
        }
    }

    /// Caselle di una tabella delle richieste con una versione in rete più nuova della copia
    /// locale e non ancora gestita (`handled`). Un'operazione sola; vuoto se fallisce.
    async fn newer_subkeys(&self, key: &RecordKey, handled: &mut HashMap<u32, u32>) -> Vec<u32> {
        ops::add("dht_inspect_watch", 0);
        match self
            .rc
            .inspect_dht_record(key.clone(), None, DHTReportScope::UpdateGet)
            .await
        {
            Ok(report) => {
                let newer = report.newer_online_subkeys();
                let mut out = Vec::new();
                for (sk, nseq) in report.subkeys().iter().zip(report.network_seqs()) {
                    let Some(n) = nseq.to_option() else { continue };
                    if !newer.contains(sk) || handled.get(&sk).is_some_and(|h| *h >= n) {
                        continue;
                    }
                    handled.insert(sk, n);
                    out.push(sk);
                }
                out
            }
            Err(_) => {
                ops::add("dht_inspect_watch_failed", 0);
                Vec::new()
            }
        }
    }

    /// Se nessun nodo ha una copia della tabella, ci scrive una casella di riempimento.
    ///
    /// Veilid rifiuta l'osservazione di un record che nessuno conserva e la ritenta ogni
    /// minuto, per sempre, con un giro completo sulla rete: con decine di tabelle quasi sempre
    /// vuote era gran parte del traffico. Dopo una scrittura l'osservazione si rinnova da sola
    /// ogni 10 minuti circa. Il riempimento è identico a quello di una richiesta ritirata.
    async fn fill_empty_table(&self, key: &RecordKey) {
        if diag_env("LATENS_TABLE_FILL").is_ok_and(|v| v == "0") {
            return;
        }
        ops::add("dht_inspect_empty", 0);
        // Se la lettura fallisce non si sa: non si scrive.
        let Ok(report) = self
            .rc
            .inspect_dht_record(key.clone(), None, DHTReportScope::UpdateGet)
            .await
        else {
            return;
        };
        // Una richiesta vera in rete non viene mai toccata.
        if report.network_seqs().iter().any(|s| s.to_option().is_some()) {
            return;
        }
        let slot = u16::from_le_bytes(random::<2>()) % REQUEST_SLOTS;
        ops::add("dht_table_fill", 0);
        let _ = self.set_checked(key, slot as u32, random::<16>().to_vec()).await;
    }

    /// Attiva (o rinnova) l'osservazione di una tabella; dice se è attiva.
    async fn start_watch(&self, key: &RecordKey) -> bool {
        ops::add("dht_watch", 0);
        match self.rc.watch_dht_values(key.clone(), None, None, None).await {
            Ok(active) => active,
            Err(e) => {
                tracing_note(&crate::tr!("cli.control.watch_non_attivo_uso_solo", e));
                false
            }
        }
    }
}

fn tracing_note(msg: &str) {
    eprintln!("{}", crate::tr!("cli.control.veilid", msg));
}

/// Ritenta le operazioni Veilid che rispondono TryAgain, per circa 60 s.
async fn retry<T, F, Fut>(mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = VeilidAPIResult<T>>,
{
    let mut last = String::new();
    for _ in 0..30 {
        match f().await {
            Ok(v) => return Ok(v),
            Err(VeilidAPIError::TryAgain { message }) => {
                last = message;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => return Err(anyhow!("{e}")),
        }
    }
    Err(anyhow!(crate::tr!(
        "cli.control.ancora_tryagain_dopo_s",
        last
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indirizzi_dai_record_di_bootstrap() {
        let r = |x: &str| x.to_string();
        let got = bootstrap_entries_from_records(&[
            r("0|0|VLD0:abc|194.164.58.46|T5150,U5150"),
            r("0|0|VLD0:def|10.0.0.1|U6000"),
            r("0|0|VLD0:ghi|2001:db8::1|T5150"),
            r("0|0|VLD0:abc|194.164.58.46|T5150,U5150"),
            r("2|qualcosa"),
            r("0|0|VLD0:x||T5150"),
        ]);
        assert_eq!(
            got,
            [
                "tcp://194.164.58.46:5150",
                "udp://194.164.58.46:5150",
                "udp://10.0.0.1:6000",
                "tcp://[2001:db8::1]:5150",
            ]
        );
    }

    #[tokio::test]
    async fn mem_chiamata_andata_e_ritorno() {
        let c = MemControl::default();
        let mut l = c.listen();
        tokio::spawn(async move {
            let call = l.calls.recv().await.unwrap();
            let _ = call.reply.send([b"ok:".as_slice(), &call.msg].concat());
        });
        let reply = c.call(&l.route, b"ciao".to_vec()).await.unwrap();
        assert_eq!(reply, b"ok:ciao");
    }

    #[tokio::test]
    async fn mem_watch_vede_richieste_vecchie_e_nuove() {
        let c = MemControl::default();
        c.publish(&[1; 32], vec![1]);
        let mut w = c.watch(&[1; 32]);
        c.publish(&[1; 32], vec![2]);
        c.publish(&[2; 32], vec![3]);
        assert_eq!(w.recv().await.unwrap(), vec![1]);
        assert_eq!(w.recv().await.unwrap(), vec![2]);
        assert!(w.try_recv().is_err());
    }
}
