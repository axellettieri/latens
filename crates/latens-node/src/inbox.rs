//! Casella postale dei pubblicatori.
//!
//! Ogni nodo tiene un percorso anonimo di Veilid (nessun indirizzo IP) e lo pubblica in un record
//! della DHT tutto suo. La chiave pubblica di quel record va nella testa, firmata con lo
//! pseudonimo. Chi scarica un file trovato nel catalogo sa già quali pubblicatori lo offrono:
//! legge le loro caselle e manda la richiesta direttamente a loro, invece di scriverla nella
//! tabella del gruppo, che arriva a tutti i fornitori del gruppo. Le tabelle restano come riserva.
//!
//! La richiesta è la stessa delle tabelle (cifrata con la chiave del file): il fornitore la
//! riceve sullo stesso canale e la tratta allo stesso modo. Per lui non cambia nulla.

use crate::control::{Control, IncomingCall, Listener};
use anyhow::{Context, Result};
use latens::proto::{decode, encode, Bytes32};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Caselle del record della casella postale: una sola, con il percorso attuale.
pub const INBOX_SLOTS: u16 = 1;
const INBOX_VERSION: u8 = 1;
/// Ogni quanto si crea un percorso nuovo e si aggiorna il record.
pub const REFRESH: Duration = Duration::from_secs(30 * 60);
/// Un percorso sostituito resta in ascolto ancora un po', per chi l'ha appena letto.
const OVERLAP: Duration = Duration::from_secs(5 * 60);
/// Voce più vecchia di così: il pubblicatore ha smesso di rinnovarla (spento o sparito).
const MAX_AGE_SECS: u64 = 90 * 60;
/// L'ora nel record è arrotondata: non dice quando il nodo si è acceso.
const TIME_STEP: u64 = 10 * 60;
/// Richieste accettate al minuto in tutto; oltre, "occupato" (chi scarica passa alla tabella).
const MAX_PER_MINUTE: u32 = 240;
/// Dimensione massima di una richiesta cifrata (quelle vere stanno sotto i 2 KB).
pub const MAX_SEALED: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Entry {
    version: u8,
    time: u64,
    route: Vec<u8>,
}

/// Messaggio alla casella postale.
#[derive(Serialize, Deserialize)]
pub enum InboxMsg {
    /// Richiesta per un file del gruppo `bucket`, cifrata come quelle delle tabelle.
    Request { bucket: u16, sealed: Vec<u8> },
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum InboxReply {
    /// Consegnata a chi serve file di quel gruppo.
    Accepted,
    /// Troppe richieste in questo momento.
    Busy,
    /// Nessun file di quel gruppo qui, o messaggio non valido.
    Unknown,
}

pub struct Inbox {
    seed: Bytes32,
    public: Bytes32,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Inbox {
    /// Chiave della casella: casuale, creata la prima volta e tenuta nella cartella dei dati.
    pub fn load_or_create(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("casella.key");
        let seed: Bytes32 = match std::fs::read(&path) {
            Ok(b) => b.try_into().map_err(|_| {
                anyhow::anyhow!(crate::tr!("cli.relays.danneggiato", path.display()))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut s = [0u8; 32];
                getrandom::fill(&mut s).expect("generatore casuale del sistema");
                crate::secret::write_secret(&path, &s)
                    .with_context(|| path.display().to_string())?;
                s
            }
            Err(e) => return Err(e).with_context(|| path.display().to_string()),
        };
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        Ok(Self { seed, public })
    }

    /// Chiave pubblica del record della casella (va nella testa).
    pub fn public(&self) -> Bytes32 {
        self.public
    }

    /// Tiene la casella aperta: un percorso nuovo ogni [`REFRESH`], pubblicato nel record.
    /// Comincia quando `visible` diventa vero (vedi [`crate::presence`]). Non termina.
    pub async fn run(
        self: Arc<Self>,
        control: Control,
        mut visible: tokio::sync::watch::Receiver<bool>,
    ) {
        let rate = Arc::new(Mutex::new((Instant::now(), 0u32)));
        loop {
            if visible.wait_for(|v| *v).await.is_err() {
                return;
            }
            match control.listen().await {
                Ok(listener) => {
                    let entry = Entry {
                        version: INBOX_VERSION,
                        time: now() / TIME_STEP * TIME_STEP,
                        route: listener.route.clone(),
                    };
                    let written = control
                        .write_slot(&self.seed, INBOX_SLOTS, 0, encode(&entry))
                        .await;
                    if let Err(e) = &written {
                        eprintln!("{}", crate::tr!("cli.inbox.write_failed", format!("{e:#}")));
                    }
                    // Periodo irregolare (±30%): la cadenza non deve rivelare l'ora di avvio.
                    let refresh =
                        REFRESH * 7 / 10 + crate::presence::random_up_to(REFRESH * 6 / 10);
                    let until = Instant::now() + refresh + OVERLAP;
                    let mut served =
                        tokio::spawn(serve(control.clone(), listener, until, rate.clone()));
                    // Scrittura fallita: si riprova presto, non fra mezz'ora.
                    let wait = if written.is_ok() { refresh } else { Duration::from_secs(60) };
                    // Se la route muore prima (Veilid la chiude), se ne pubblica subito un'altra.
                    tokio::select! {
                        _ = tokio::time::sleep(wait) => {}
                        r = &mut served => {
                            if matches!(r, Ok(true)) {
                                crate::control::count("inbox_route_died", 0);
                                tokio::time::sleep(Duration::from_secs(5)).await;
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{}", crate::tr!("cli.inbox.write_failed", format!("{e:#}")));
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
        }
    }
}

/// Vero se la route è morta prima della scadenza.
async fn serve(
    control: Control,
    mut listener: Listener,
    until: Instant,
    rate: Arc<Mutex<(Instant, u32)>>,
) -> bool {
    let deadline = tokio::time::Instant::from_std(until);
    loop {
        tokio::select! {
            call = listener.calls.recv() => {
                let Some(IncomingCall { msg, reply }) = call else { return true };
                let answer = handle(&control, &msg, &rate);
                let _ = reply.send(encode(&answer));
            }
            _ = tokio::time::sleep_until(deadline) => return false,
        }
    }
}

fn handle(control: &Control, msg: &[u8], rate: &Mutex<(Instant, u32)>) -> InboxReply {
    let Some(InboxMsg::Request { bucket, sealed }) = decode::<InboxMsg>(msg) else {
        return InboxReply::Unknown;
    };
    if sealed.len() > MAX_SEALED || bucket >= latens::proto::REQUEST_BUCKETS {
        return InboxReply::Unknown;
    }
    // Il tetto conta solo le richieste consegnate (cioè decifrabili con un file servito):
    // messaggi qualsiasi, che non costano nulla a chi li manda, non saturano la casella.
    {
        let mut r = rate.lock().unwrap();
        if r.0.elapsed() >= Duration::from_secs(60) {
            *r = (Instant::now(), 0);
        }
        if r.1 >= MAX_PER_MINUTE {
            return InboxReply::Busy;
        }
    }
    let delivered = control.inject_request(bucket, sealed);
    if delivered {
        rate.lock().unwrap().1 += 1;
    }
    crate::control::count(if delivered { "inbox_in_ok" } else { "inbox_in_unknown" }, 0);
    if delivered {
        InboxReply::Accepted
    } else {
        InboxReply::Unknown
    }
}

/// Percorso attuale della casella di un pubblicatore, se la voce è recente.
pub async fn lookup(control: &Control, inbox_public: &Bytes32) -> Option<Vec<u8>> {
    let raw = match control.read_by_owner(inbox_public, INBOX_SLOTS, 0).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            crate::control::count("inbox_lookup_missing", 0);
            return None;
        }
        Err(_) => {
            crate::control::count("inbox_lookup_error", 0);
            return None;
        }
    };
    let e: Entry = decode(&raw)?;
    let t = now();
    if e.version != INBOX_VERSION
        || t.saturating_sub(e.time) > MAX_AGE_SECS
        || e.time > t + crate::relays::MAX_CLOCK_SKEW_SECS
        || e.route.is_empty()
    {
        crate::control::count("inbox_lookup_stale", 0);
        return None;
    }
    Some(e.route)
}

/// Manda una richiesta a una casella; `true` se il fornitore l'ha presa in carico.
pub async fn send(control: &Control, route: &[u8], bucket: u16, sealed: Vec<u8>) -> bool {
    let msg = encode(&InboxMsg::Request { bucket, sealed });
    let (ok, name) = match control.call(route, msg).await {
        Ok(raw) if decode::<InboxReply>(&raw) == Some(InboxReply::Accepted) => (true, "inbox_send_ok"),
        Ok(_) => (false, "inbox_send_refused"),
        Err(_) => {
            mark_dead(route);
            (false, "inbox_send_error")
        }
    };
    crate::control::count(name, 0);
    ok
}

/// Route di caselle che non hanno risposto (nodo spento o route scaduta), con l'ora: chi
/// tiene route in memoria le rilegge dalla casella invece di riusarle.
static DEAD: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<[u8; 32], u64>>> =
    std::sync::LazyLock::new(Default::default);

fn mark_dead(route: &[u8]) {
    mark_dead_hash(blake3::hash(route).as_bytes());
}

/// Come `mark_dead`, con l'hash del blob della route (cambi di route segnalati da Veilid).
pub fn mark_dead_hash(h: &[u8; 32]) {
    let now = crate::app::now_secs();
    let mut m = DEAD.lock().unwrap();
    if m.len() > 4096 {
        m.retain(|_, t| now.saturating_sub(*t) < 3600);
    }
    m.insert(*h, now);
}

/// La route non ha risposto da poco: inutile riprovarla subito.
pub fn dead_recently(route: &[u8]) -> bool {
    dead_since(route, crate::app::now_secs().saturating_sub(SILENT_SECS))
}

/// Per quanto una casella che non risponde si lascia per ultima: chi si è spento resta nel
/// catalogo fino alla fine dello slot, e chi scarica non deve aspettarlo ogni volta.
pub const SILENT_SECS: u64 = 20 * 60;

/// Vero se la route non ha risposto dopo `since` (secondi Unix).
pub fn dead_since(route: &[u8], since: u64) -> bool {
    DEAD.lock()
        .unwrap()
        .get(blake3::hash(route).as_bytes())
        .is_some_and(|t| *t >= since)
}
