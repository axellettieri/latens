//! Rubrica dei relay: l'archivio locale dei relay verificati e la lista di lavoro per le
//! trattative. Il progetto è in `docs/progetto-rubrica-relay.md`; in breve:
//!
//! - un relay verificato **resta** in rubrica finché risponde alla prova diretta, qualunque
//!   cosa succeda all'indice condiviso della DHT (che chiunque può sovrascrivere);
//! - i relay si scoprono **sommando** più fonti (memoria, relay di avvio, indice, elenchi
//!   dei pari, presentazioni): nessuna fonte può cancellare ciò che arriva dalle altre;
//! - ogni conoscenza entra solo come annuncio firmato dall'identità del relay, seguito
//!   dalla prova diretta a quell'indirizzo;
//! - la lista di lavoro privilegia i relay conosciuti da tempo: un'ondata di relay nuovi
//!   ne occupa al massimo un terzo, e nella sua rete un relay non viene scalzato da chi è
//!   arrivato dopo;
//! - l'anzianità è di un'identità in una rete, e non la dichiara il relay: la stabiliscono
//!   ciò che il nodo ha visto e, per chi non ha storia, i relay di avvio.

use crate::relay_tls::Who;
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use latens::{
    directory::{
        canonical, current_epoch, epoch_rank, is_v6_url, normalize_relays, normalize_relays_at,
        PeerEntry, RelayAnnounce, ANNOUNCE_MAX_AGE_SECS, MAX_PEERS, MAX_RELAYS, WEEK_SECS,
    },
    proto::Bytes32,
};
use serde::{Deserialize, Serialize};

use crate::{
    control::Control,
    credits::Verifier as TokenVerifier,
    relays::{
        check_identity, check_relay, fetch_card, fetch_peers, now, own_side, read_directory,
        read_record, relay_socket, shuffle, simulation, valid_announce, RELAYS_PER_NETWORK,
    },
};

/// Dopo tanti fallimenti ravvicinati un relay viene messo da parte per un po'.
const FAILURES_TO_SKIP: u32 = 2;
const FAILURE_MEMORY: Duration = Duration::from_secs(30 * 60);

/// Ogni quanto si riprova un relay che risponde.
const RECHECK: Duration = Duration::from_secs(10 * 60);
/// Prove al massimo per giro e quante insieme. Tutti i nodi devono arrivare a conoscere gli
/// stessi relay (il relay di un trasferimento si sceglie tra quelli in comune): il tetto per
/// giro è alto, e prima si riprovano quelli già riusciti.
const MAX_CHECKS_PER_REFRESH: usize = 256;
const PARALLEL_CHECKS: usize = 8;
/// I relay mai verificati (indirizzi annunciati da chiunque) si provano dopo gli altri, con
/// un tempo massimo per prova e per giro: chi annuncia indirizzi che non rispondono, o che
/// rispondono lentissimi, non ritarda il controllo dei relay conosciuti né il giro.
const UNPROVEN_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const UNPROVEN_BUDGET: Duration = Duration::from_secs(60);
/// Attesa massima tra le prove di un relay che non risponde: breve se in passato è stato
/// verificato (un computer di casa torna la sera), lunga se non ha mai risposto.
const VERIFIED_RETRY_MAX: Duration = Duration::from_secs(2 * 3600);
const UNVERIFIED_RETRY_MAX: Duration = Duration::from_secs(12 * 3600);

/// Un relay è anziano dopo tanto servizio.
pub const PROBATION_SECS: u64 = 3 * 86_400;
/// La parola dei relay di avvio vale per i relay che il nodo incontra mentre "si mette in
/// pari": per tanto tempo da quando la rubrica è nata, o da quando il nodo è tornato dopo
/// essere rimasto spento (o senza linea) per più di [`AWAY_SECS`]. Per gli altri relay il
/// nodo era lì a guardare, e vale ciò che ha visto: così un relay di avvio compromesso non
/// può far passare per anziani dei relay appena nati agli occhi dei nodi che erano in rete.
const CATCH_UP_SECS: u64 = 6 * 3600;
const AWAY_SECS: u64 = 3600;
/// Relay di avvio consultati da un nodo. L'elenco può averne migliaia: ogni nodo ne usa
/// pochi, scelti a caso, in reti diverse e sempre gli stessi finché rispondono. Così il
/// costo non cresce con l'elenco, e chi ne controlla una minoranza difficilmente ha la
/// maggioranza nel campione di un nodo.
pub const ACTIVE_SEEDS: usize = 9;
/// Con meno anziani di così la rete è appena nata: si usano tutti i relay.
const YOUNG_NETWORK: usize = 3;
/// Posti minimi per i relay nuovi quando gli anziani bastano.
const JUNIOR_MIN: usize = 2;
/// Relay ammessi per rete larga (/16 IPv4, /32 IPv6) nella lista di lavoro.
pub const RELAYS_PER_WIDE_NETWORK: usize = 4;

/// Un relay verificato che non risponde più viene dimenticato dopo tanto.
const RETENTION_SECS: u64 = 7 * 86_400;
/// Un relay annunciato che non ha mai risposto viene dimenticato dopo tanto.
const UNVERIFIED_RETENTION_SECS: u64 = 86_400;
/// Voci al massimo in rubrica (verificate e no).
const MAX_KNOWN: usize = 2048;
/// Voci al massimo per rete larga (/16, o /32 per IPv6). La lista di lavoro ne ammette 4:
/// il resto è scorta. Senza questo tetto basterebbe un indirizzo solo, con migliaia di
/// identità su porte diverse, per riempire la rubrica di tutti e impedire loro di
/// conoscere relay nuovi.
const KNOWN_PER_WIDE: usize = 16;

/// Ogni quanto si richiede a un relay il suo annuncio firmato (chiavi dei gettoni, route).
const CARD_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Ogni quanto si rilegge l'elenco dei pari di uno stesso relay.
const PEERS_EVERY: Duration = Duration::from_secs(6 * 3600);
/// Un nodo che si sta mettendo in pari dipende dalla parola dei relay di avvio per sapere chi è
/// anziano, e intanto i relay lo diventano: rilegge i loro elenchi più spesso.
const PEERS_EVERY_CATCHING_UP: Duration = Duration::from_secs(20 * 60);
/// Elenchi dei pari letti per giro: di più finché la rubrica è piccola.
const PEER_LISTS_PER_REFRESH: usize = 3;
const PEER_LISTS_AT_START: usize = 8;
const SMALL_BOOK: usize = 8;

/// Suggerimenti (identità e indirizzo da verificare) in coda, accettati per elenco (da
/// quello di un relay di avvio si accettano tutti), provati per passata, tentativi per
/// ciascuno, e passate per giro finché restano suggerimenti dei relay di avvio.
const MAX_HINTS: usize = 512;
const HINTS_PER_LIST: usize = 32;
const MAX_HINT_PROBES: usize = 64;
const HINT_TRIES: u32 = 3;
const HINT_PASSES: usize = 4;
/// Un suggerimento qualunque (non di un relay di avvio) ha meno tentativi, un tempo
/// massimo per la verifica, e per passata se ne provano al più tanti quanti relay la lista
/// di lavoro ammette nella stessa rete: un elenco pieno di indirizzi di una vittima fa
/// aprire ai nodi poche connessioni, non centinaia.
const HINT_TRIES_UNTRUSTED: u32 = 2;
const HINT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Letture del record di proprietà (DHT) per giro: in tutto, e per i relay che non
/// rispondono più. Ogni lettura costa traffico, e un relay che non risponde di solito è
/// solo spento: se ne cerca uno per giro, al più ogni 6 ore lo stesso, e solo finché è
/// sparito da meno di un giorno. Poi restano gli altri canali (indice, elenchi dei pari).
const MAX_RECORD_READS: usize = 2;
const LOST_READS_PER_REFRESH: usize = 1;
const LOST_FOR_SECS: u64 = 86_400;
const RECORD_EVERY: Duration = Duration::from_secs(6 * 3600);
const SEED_EVERY: Duration = Duration::from_secs(30 * 60);

/// La memoria si riscrive quando cambia qualcosa che conta, e comunque ogni tanto.
const SAVE_EVERY: Duration = Duration::from_secs(30 * 60);
const BOOK_FILE: &str = "rubrica.json";

/// Allarme: finestra di confronto, durata dell'avviso, relay minimi perché abbia senso.
const ALARM_WINDOW_SECS: u64 = 3600;
const ALARM_SHOWN_SECS: u64 = 86_400;
const ALARM_MIN: usize = 4;
/// Una rubrica più giovane di così sta ancora scoprendo la rete: molti relay nuovi in
/// un'ora sono normali e non fanno scattare l'avviso.
const ALARM_NEW_BOOK_SECS: u64 = 6 * 3600;

/// Relay di avvio della rete di Latens, inclusi nell'app: `identità` o `identità@URL`
/// (identità = chiave pubblica del relay in esadecimale). Sono la radice di fiducia di un
/// nodo senza storia, come i nodi di bootstrap lo sono per entrare nella rete.
pub const LATENS_RELAY_SEEDS: &[&str] = &[
    "b709fc6c530c482b3f6a95683ab542c3d601561a8f86d5e4e5a3818eace9f70b@http://194.164.58.46:3340",
    "8fe352f9f592ff2a5b461ecdff2c7dceaf7e9c685a6db4bc5bf15bc5be91fb1b@http://217.160.210.204:3340",
    "af06396255ab3ab59b9ec4a2f9bbf1f0e914f839e071352e54fbbcdec8d4eaec@http://74.208.188.119:3340",
];

/// L'annuncio di un relay nell'indice condiviso, all'ultima lettura.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexEntry {
    /// Indice non ancora letto, o illeggibile.
    Unknown,
    /// Non c'è: mai scritto, scaduto, o tolto da qualcuno.
    Missing,
    Present {
        url: String,
        created: u64,
    },
}

/// Un relay di avvio: identità fissata, indirizzo solo come suggerimento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub node: Bytes32,
    pub addr: Option<SocketAddr>,
}

/// `identità` o `identità@http://IP:porta`.
pub fn parse_seed(s: &str) -> Option<Seed> {
    let (id, url) = match s.trim().split_once('@') {
        Some((id, url)) => (id, Some(url)),
        None => (s.trim(), None),
    };
    if id.len() != 64 {
        return None;
    }
    let mut node = [0u8; 32];
    for (i, b) in node.iter_mut().enumerate() {
        *b = u8::from_str_radix(id.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    let addr = match url {
        Some(u) => Some(relay_socket(u).ok()?),
        None => None,
    };
    Some(Seed { node, addr })
}

/// Seed da usare: quelli inclusi (solo per la rete di Latens) più quelli della configurazione.
pub fn effective_seeds(latens_network: bool, extra: &[String]) -> Vec<Seed> {
    let builtin = if latens_network {
        LATENS_RELAY_SEEDS
    } else {
        &[]
    };
    let mut out: Vec<Seed> = Vec::new();
    let mut seen = HashSet::new();
    for s in builtin
        .iter()
        .map(|s| s.to_string())
        .chain(extra.iter().cloned())
    {
        if let Some(seed) = parse_seed(&s) {
            if seen.insert(seed.node) {
                out.push(seed);
            }
        }
    }
    out
}

/// Esito dell'ultima prova diretta di un relay, e quando rifarla.
#[derive(Clone, Copy)]
struct Check {
    ok: bool,
    fails: u32,
    next: Instant,
}

impl Check {
    /// `verified`: il relay ha risposto almeno una volta in passato.
    fn new(ok: bool, fails: u32, verified: bool) -> Self {
        let wait = if ok || fails == 0 {
            RECHECK
        } else {
            // 10 minuti, poi 20, 40... Un relay già verificato si riprova più spesso (un
            // computer di casa torna la sera) di uno che non ha mai risposto.
            let cap = if verified {
                VERIFIED_RETRY_MAX
            } else {
                UNVERIFIED_RETRY_MAX
            };
            (RECHECK * 2u32.pow(fails.min(8) - 1)).min(cap)
        };
        Self {
            ok,
            fails,
            next: Instant::now() + wait,
        }
    }
}

/// Un relay conosciuto: una voce per identità e famiglia di indirizzi.
struct Known {
    node: Bytes32,
    url: String,
    /// Rete larga dell'indirizzo (vuota se l'URL non si legge).
    net: String,
    /// Ultimo annuncio firmato visto (manca dopo un riavvio, finché non lo si richiede).
    announce: Option<RelayAnnounce>,
    /// Data di firma dell'ultimo annuncio accettato.
    created: u64,
    /// Prima prova diretta riuscita nella rete larga in cui si trova ora (0 = mai).
    first_seen: u64,
    /// Quella prima prova è avvenuta mentre il nodo si metteva in pari (rubrica appena
    /// nata, o nodo appena tornato): prima il nodo non guardava, e su questo relay vale la
    /// parola dei relay di avvio.
    caught_up: bool,
    /// Cosa ne dicono i relay di avvio, in questa rete larga.
    vouched: Votes,
    /// Ultima prova diretta riuscita (0 = mai).
    last_ok: u64,
    /// Quando ne abbiamo sentito parlare la prima volta.
    heard: u64,
    check: Option<Check>,
    card_at: Option<Instant>,
    /// Impronta dell'annuncio che il relay serviva quando l'abbiamo letto l'ultima volta.
    card_tag: Option<String>,
    peers_at: Option<Instant>,
    /// Turno in cui è stato letto l'ultima volta il suo elenco dei pari.
    peers_epoch: u64,
    record_at: Option<Instant>,
}

impl Known {
    fn ok(&self) -> bool {
        self.check.is_some_and(|c| c.ok)
    }

    fn due(&self) -> bool {
        self.check.is_none_or(|c| Instant::now() >= c.next)
    }
}

/// La parola di un relay di avvio su un relay: lo vede in servizio da abbastanza per essere
/// anziano, e la settimana in cui l'ha visto la prima volta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Vouch {
    senior: bool,
    week: u32,
}

/// Le parole di più relay di avvio sullo stesso relay: l'ultima di ciascuno.
type Votes = Vec<(Bytes32, Vouch)>;

fn add_vote(votes: &mut Votes, seed: Bytes32, v: Vouch) -> bool {
    match votes.iter_mut().find(|(s, _)| *s == seed) {
        Some((_, old)) if *old == v => false,
        Some((_, old)) => {
            *old = v;
            true
        }
        None => {
            votes.push((seed, v));
            true
        }
    }
}

/// Esito del voto: `voters` sono i relay di avvio consultati che hanno risposto con un elenco
/// utile. Serve più della metà di loro, sia per l'anzianità sia per la settimana (vale la più
/// vecchia su cui concorda la maggioranza): nessuno, da solo, decide per gli altri.
fn verdict(votes: &Votes, voters: &HashSet<Bytes32>) -> Option<Vouch> {
    let need = voters.len() / 2 + 1;
    let v: Vec<Vouch> = votes
        .iter()
        .filter(|(s, _)| voters.contains(s))
        .map(|(_, v)| *v)
        .collect();
    let mut weeks: Vec<u32> = v.iter().map(|v| v.week).collect();
    weeks.sort_unstable();
    Some(Vouch {
        senior: v.iter().filter(|v| v.senior).count() >= need,
        week: *weeks.get(need - 1)?,
    })
}

/// Sceglie i relay di avvio da consultare: prima quelli di `keep` ancora in elenco, poi altri
/// a caso, al più uno per rete larga, mai quelli di `avoid`.
fn choose_seeds(seeds: &[Seed], keep: &[Bytes32], avoid: &HashSet<Bytes32>) -> Vec<Seed> {
    let mut rest: Vec<&Seed> = seeds.iter().filter(|s| !keep.contains(&s.node)).collect();
    shuffle(&mut rest);
    let kept: Vec<&Seed> = keep
        .iter()
        .filter_map(|n| seeds.iter().find(|s| s.node == *n))
        .collect();
    let mut nets = HashSet::new();
    let mut out: Vec<Seed> = Vec::new();
    for s in kept.into_iter().chain(rest) {
        if out.len() >= ACTIVE_SEEDS {
            break;
        }
        let new_net = s
            .addr
            .is_none_or(|a| simulation() || nets.insert(wide_prefix(a.ip())));
        if new_net && !avoid.contains(&s.node) {
            out.push(s.clone());
        }
    }
    out
}

/// Identità e indirizzo da verificare, arrivati da un elenco dei pari, da una presentazione
/// o da un seed. Non creano mai una voce da soli.
struct Hint {
    node: Bytes32,
    addr: SocketAddr,
    tries: u32,
    next: Instant,
    /// Viene da un relay di avvio (è lui, o sta nel suo elenco): si prova per primo e non
    /// esce dalla coda per far posto ad altri.
    trusted: bool,
    /// Cosa dicono del relay i relay di avvio che l'hanno suggerito a questo indirizzo.
    vouched: Votes,
}

#[derive(Default)]
struct BookState {
    known: HashMap<(Bytes32, bool), Known>,
    hints: Vec<Hint>,
    /// Relay verificati dentro i tetti per rete, in ordine di precedenza: gli anziani e i
    /// nuovi (tutti, anche quelli che la quota lascia fuori).
    pool_seniors: Vec<String>,
    pool_juniors: Vec<String>,
    /// Lista di lavoro ricavata dai due gruppi per il turno `working_epoch`: tutti gli
    /// anziani, la quota dei nuovi, e al massimo 64 relay.
    working: Vec<String>,
    working_epoch: u64,
    /// Relay nuovi verificati rimasti fuori dalla quota.
    waiting: usize,
    /// Fallimenti per indirizzo, qualunque identità l'abbia annunciato: chi annuncia lo
    /// stesso indirizzo di una vittima con identità sempre nuove non azzera l'attesa.
    target_fail: HashMap<String, (Instant, u32)>,
    last_refresh: Option<Instant>,
    /// Trasferimenti falliti di recente per relay (memoria locale, mai condivisa).
    failures: HashMap<String, (u32, Instant)>,
    /// Annunci presenti nell'indice all'ultima lettura (`None` = non letto): per identità
    /// e famiglia di indirizzi, URL e data di firma.
    index_seen: Option<HashMap<(Bytes32, bool), (String, u64)>>,
    /// Giri di fila in cui tutte le prove sono fallite insieme.
    offline_rounds: u32,
    seeds_at: Option<Instant>,
    /// Relay di avvio che questo nodo consulta (vedi [`ACTIVE_SEEDS`]), quelli che hanno dato
    /// un elenco con almeno un anziano (gli altri non hanno ancora visto abbastanza per
    /// votare), e i tentativi falliti di raggiungerli.
    active: Vec<Seed>,
    voters: HashSet<Bytes32>,
    seed_fails: HashMap<Bytes32, u32>,
    seed_record_at: HashMap<Bytes32, Instant>,
    /// Quando la rubrica ha conosciuto i primi relay (0 = non ancora).
    born: u64,
    /// Ultimo giro riuscito (con la linea su), e inizio dell'ultimo periodo in cui il nodo
    /// si è messo in pari.
    alive_at: u64,
    catch_up_from: u64,
    /// Relay dentro i tetti all'ultimo confronto per l'allarme, con la data.
    baseline: Option<(u64, Vec<String>)>,
    /// (quando, comparsi, spariti, totale).
    alarm_changed: Option<(u64, usize, usize, usize)>,
    /// (quando, in attesa).
    alarm_flood: Option<(u64, usize)>,
    dirty: bool,
    saved_at: Option<Instant>,
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    version: u8,
    #[serde(default)]
    born: u64,
    #[serde(default)]
    alive_at: u64,
    #[serde(default)]
    catch_up_from: u64,
    /// Relay di avvio consultati: identità, e se hanno già votato.
    #[serde(default)]
    seeds: Vec<(String, bool)>,
    relays: Vec<SavedRelay>,
}

#[derive(Serialize, Deserialize)]
struct SavedRelay {
    node: String,
    url: String,
    first: u64,
    created: u64,
    last_ok: u64,
    #[serde(default)]
    caught_up: bool,
    /// Parole dei relay di avvio: chi, anziano, settimana.
    #[serde(default)]
    votes: Vec<(String, bool, u32)>,
}

/// Relay noti al nodo: quelli in configurazione più quelli verificati.
pub struct RelayBook {
    configured: Mutex<Vec<String>>,
    seeds: Mutex<Vec<Seed>>,
    state: Mutex<BookState>,
    /// Chiavi di emissione dei relay verificati, per controllare i gettoni.
    pub verifier: TokenVerifier,
    /// File della memoria (`None` = solo in memoria: comandi di prova e simulazioni).
    store: Option<PathBuf>,
    probation: u64,
}

fn probation_secs() -> u64 {
    // Diagnostica (banco di prova): anzianità accorciata per provarla in poche ore.
    crate::control::diag_env("LATENS_RELAY_PROBATION_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(PROBATION_SECS)
}

impl RelayBook {
    /// Rubrica solo in memoria.
    pub fn new(configured: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            configured: Mutex::new(normalize_relays(&configured)),
            seeds: Mutex::default(),
            state: Mutex::default(),
            verifier: TokenVerifier::default(),
            store: None,
            probation: probation_secs(),
        })
    }

    /// Rubrica con la memoria su file nella cartella dati e i relay di avvio.
    pub fn open(
        configured: Vec<String>,
        seeds: Vec<Seed>,
        data_dir: &std::path::Path,
    ) -> Arc<Self> {
        let path = data_dir.join(BOOK_FILE);
        let mut state = BookState::default();
        let mut keep: Vec<Bytes32> = Vec::new();
        if let Some(saved) = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Saved>(&b).ok())
            .filter(|s| s.version == 1)
        {
            let t = now();
            state.born = saved.born.min(t);
            state.alive_at = saved.alive_at.min(t);
            state.catch_up_from = saved.catch_up_from.min(t);
            for (id, voted) in &saved.seeds {
                if let Some(s) = parse_seed(id) {
                    keep.push(s.node);
                    if *voted {
                        state.voters.insert(s.node);
                    }
                }
            }
            for r in saved.relays.into_iter().take(MAX_KNOWN) {
                let Some(seed) = parse_seed(&r.node) else {
                    continue;
                };
                if relay_socket(&r.url).is_err() {
                    continue;
                }
                let url = canonical(&r.url);
                state.known.insert(
                    (seed.node, is_v6_url(&url)),
                    Known {
                        node: seed.node,
                        net: wide_of(&url).unwrap_or_default(),
                        url,
                        announce: None,
                        created: r.created,
                        first_seen: r.first.min(t),
                        caught_up: r.caught_up,
                        vouched: r
                            .votes
                            .iter()
                            .take(ACTIVE_SEEDS)
                            .filter_map(|(id, senior, week)| {
                                let v = Vouch {
                                    senior: *senior,
                                    week: *week,
                                };
                                Some((parse_seed(id)?.node, v))
                            })
                            .collect(),
                        last_ok: r.last_ok.min(t),
                        heard: r.first.min(t),
                        check: None,
                        card_at: None,
                        card_tag: None,
                        peers_at: None,
                        peers_epoch: 0,
                        record_at: None,
                    },
                );
            }
        }
        state.active = choose_seeds(&seeds, &keep, &HashSet::new());
        Arc::new(Self {
            configured: Mutex::new(normalize_relays(&configured)),
            seeds: Mutex::new(seeds),
            state: Mutex::new(state),
            verifier: TokenVerifier::default(),
            store: Some(path),
            probation: probation_secs(),
        })
    }

    /// Sostituisce i relay presi dalla configurazione (cambiati dall'interfaccia).
    pub fn set_configured(&self, relays: &[String]) {
        *self.configured.lock().unwrap() = normalize_relays(relays);
    }

    /// Sostituisce i relay di avvio.
    pub fn set_seeds(&self, seeds: Vec<Seed>) {
        let mut st = self.state.lock().unwrap();
        let keep: Vec<Bytes32> = st.active.iter().map(|s| s.node).collect();
        st.active = choose_seeds(&seeds, &keep, &HashSet::new());
        st.seed_fails.clear();
        st.seeds_at = None;
        st.dirty = true;
        drop(st);
        *self.seeds.lock().unwrap() = seeds;
    }

    /// Lista canonica da usare ora nelle trattative. I relay che negli ultimi 30 minuti non
    /// hanno risposto più volte restano fuori (al massimo un quarto della lista).
    pub fn current(&self) -> Vec<String> {
        let mut st = self.state.lock().unwrap();
        // Al cambio di turno tutti i nodi passano alla lista nuova nello stesso momento,
        // senza aspettare il prossimo giro della rubrica: altrimenti per qualche minuto,
        // con più di 64 relay, due nodi avrebbero liste di turni diversi.
        let epoch = current_epoch();
        if st.working_epoch != epoch {
            st.set_epoch(epoch);
        }
        let mut v = self.configured.lock().unwrap().clone();
        v.extend(st.working.iter().cloned());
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
        let skip: HashSet<&String> = bad.into_iter().map(|(_, u)| u).collect();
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

    /// Relay verificati nella lista di lavoro.
    pub fn directory_len(&self) -> usize {
        self.state.lock().unwrap().working.len()
    }

    /// Relay nuovi verificati che aspettano fuori dalla quota.
    pub fn waiting(&self) -> usize {
        self.state.lock().unwrap().waiting
    }

    /// Relay anziani tra quelli verificati dentro i tetti per rete.
    pub fn seniors(&self) -> usize {
        self.state.lock().unwrap().pool_seniors.len()
    }

    /// Relay in memoria che rispondono ora alla prova diretta (anche fuori dai tetti).
    pub fn verified_len(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.known.values().filter(|k| k.ok()).count()
    }

    /// Relay in memoria, compresi quelli che ora non rispondono.
    pub fn remembered_len(&self) -> usize {
        let st = self.state.lock().unwrap();
        st.known.values().filter(|k| k.last_ok > 0).count()
    }

    pub fn last_refresh(&self) -> Option<Duration> {
        self.state.lock().unwrap().last_refresh.map(|t| t.elapsed())
    }

    /// Annunci non scaduti dei relay verificati (per chiedere una verifica, per i gettoni).
    pub fn announces(&self) -> Vec<RelayAnnounce> {
        self.state.lock().unwrap().live_announces(now())
    }

    /// Relay di avvio configurati.
    pub fn seeds_len(&self) -> usize {
        self.seeds.lock().unwrap().len()
    }

    /// Questa identità è uno dei relay di avvio configurati?
    pub fn is_seed(&self, node: &Bytes32) -> bool {
        self.seeds.lock().unwrap().iter().any(|s| s.node == *node)
    }

    /// Il relay con questa identità è in rubrica con questo URL?
    pub fn knows(&self, node: &Bytes32, url: &str) -> bool {
        let url = canonical(url);
        let st = self.state.lock().unwrap();
        st.known
            .get(&(*node, is_v6_url(&url)))
            .is_some_and(|k| k.url == url)
    }

    /// Identità del relay verificato a questo URL: chi si collega la pretende (vedi
    /// [`crate::relay_tls`]).
    pub fn node_of(&self, url: &str) -> Option<Bytes32> {
        let url = canonical(url);
        let st = self.state.lock().unwrap();
        st.known
            .values()
            .find(|k| k.url == url && k.ok())
            .map(|k| k.node)
    }

    /// Com'era nell'indice condiviso, all'ultima lettura, l'annuncio di questa identità per
    /// questa famiglia di indirizzi: chi pubblica decide da qui se riscriverlo.
    pub fn index_entry(&self, node: &Bytes32, v6: bool) -> IndexEntry {
        let st = self.state.lock().unwrap();
        match &st.index_seen {
            None => IndexEntry::Unknown,
            Some(seen) => match seen.get(&(*node, v6)) {
                None => IndexEntry::Missing,
                Some((url, created)) => IndexEntry::Present {
                    url: url.clone(),
                    created: *created,
                },
            },
        }
    }

    /// Voci per il proprio elenco dei pari: i relay verificati dentro i tetti per rete (con i
    /// tetti l'elenco non si riempie dei relay di una rete sola). In testa la lista di lavoro
    /// del turno: chi legge l'elenco di un relay di avvio senza conoscere altro arriva alla
    /// stessa lista di tutti, anche con molti più relay di quanti l'elenco ne contenga.
    ///
    /// `attest`: dire anche da quanto si conosce ciascun relay (anziano o no, e la settimana
    /// del primo incontro). Lo fa solo chi è un relay di avvio, perché solo la sua parola
    /// conta per chi legge: per tutti gli altri sarebbe un dato pubblicato per niente.
    pub fn peer_entries(&self, attest: bool) -> Vec<PeerEntry> {
        let st = self.state.lock().unwrap();
        let mut by_url: HashMap<&str, &Known> = HashMap::new();
        for k in st.known.values().filter(|k| k.ok() && k.first_seen > 0) {
            let e = by_url.entry(k.url.as_str()).or_insert(k);
            if (k.first_seen, k.node) < (e.first_seen, e.node) {
                *e = k;
            }
        }
        let working: HashSet<&String> = st.working.iter().collect();
        let kept = || st.pool_seniors.iter().chain(st.pool_juniors.iter());
        let t = now();
        // Si attesta solo ciò che si è visto di persona, mai la parola di altri.
        let entry = |u: &String| {
            let k = by_url.get(u.as_str())?;
            Some(PeerEntry {
                node: k.node,
                addr: relay_socket(&k.url).ok()?,
                senior: attest && t.saturating_sub(k.first_seen) >= self.probation,
                week: if attest {
                    (k.first_seen / WEEK_SECS) as u32
                } else {
                    0
                },
            })
        };
        let mut v: Vec<PeerEntry> = kept()
            .filter(|u| working.contains(u))
            .filter_map(entry)
            .take(MAX_PEERS)
            .collect();
        let mut rest: Vec<PeerEntry> = kept()
            .filter(|u| !working.contains(u))
            .filter_map(entry)
            .collect();
        let room = MAX_PEERS - v.len();
        if rest.len() > room {
            // Troppi: restano i più anziani (in testa) e, per un ottavo dell'elenco, gli
            // ultimi arrivati (in coda), che altrimenti non si diffonderebbero mai.
            let newest = (MAX_PEERS / 8).min(room);
            let tail = rest.split_off(rest.len() - newest);
            rest.truncate(room - newest);
            rest.extend(tail);
        }
        v.extend(rest);
        v
    }

    /// Avvisi per la scheda Stato (già tradotti).
    pub fn alarms(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        let t = now();
        let mut out = Vec::new();
        if let Some((at, added, removed, total)) = st.alarm_changed {
            if t.saturating_sub(at) <= ALARM_SHOWN_SECS {
                out.push(crate::tr!(
                    "cli.relays.alarm_changed",
                    added,
                    removed,
                    total
                ));
            }
        }
        if let Some((at, n)) = st.alarm_flood {
            if t.saturating_sub(at) <= ALARM_SHOWN_SECS {
                out.push(crate::tr!(
                    "cli.relays.alarm_flood",
                    n,
                    self.probation.div_ceil(86_400)
                ));
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Fonti
    // -----------------------------------------------------------------------

    /// Un suggerimento da verificare: a questo indirizzo dovrebbe rispondere il relay con
    /// questa identità (da un elenco dei pari, da una verifica appena fatta, da un seed).
    pub fn hint(&self, node: Bytes32, addr: SocketAddr) {
        self.state.lock().unwrap().add_hint(node, addr, false, None);
    }

    /// Gli annunci del relay di questo nodo entrano in rubrica senza passare dalla rete.
    pub fn note_own(&self, announces: &[RelayAnnounce]) {
        let t = now();
        let mut st = self.state.lock().unwrap();
        for a in announces {
            st.absorb(a.clone(), t, false);
        }
    }

    /// Rilegge le fonti, riprova i relay in scadenza e ricalcola la lista di lavoro.
    /// L'errore riguarda solo l'indice condiviso: il resto del giro si fa comunque.
    pub async fn refresh(&self, control: &Control) -> Result<()> {
        let t = now();
        // 1. Indice condiviso: solo un suggerimento.
        let index = read_directory(control).await;
        let index_err = match index {
            Ok(dir) => {
                let mut st = self.state.lock().unwrap();
                st.index_seen = Some(
                    dir.iter()
                        .map(|a| {
                            let url = canonical(&a.url);
                            ((a.node, is_v6_url(&url)), (url, a.created))
                        })
                        .collect(),
                );
                for a in dir {
                    st.absorb(a, t, false);
                }
                None
            }
            Err(e) => {
                // Indice non letto: non si sa chi c'è e chi manca.
                self.state.lock().unwrap().index_seen = None;
                Some(e)
            }
        };
        // 2. Relay di avvio, e record di proprietà dei relay che non si trovano più.
        for node in self.plan_lookups() {
            if let Ok(found) = read_record(control, &node).await {
                crate::control::count("relay_record_read", found.len());
                let mut st = self.state.lock().unwrap();
                for a in found {
                    st.absorb(a, t, false);
                }
            }
        }
        // 3. Prove dirette dei relay conosciuti.
        let offline = self.run_checks(t).await;
        // 4. Suggerimenti in coda (relay di avvio, presentazioni), elenchi dei pari di qualche
        //    relay verificato e suggerimenti che ne escono. Finché ne restano dall'elenco di
        //    un relay di avvio si continua: un nodo nuovo riempie la rubrica al primo giro.
        self.run_hints(t).await;
        for _ in 0..HINT_PASSES {
            self.read_peer_lists(t).await;
            if !self.run_hints(t).await {
                break;
            }
        }
        // 5. Lista di lavoro, allarme, memoria.
        self.rebuild(t, offline);
        self.save_if_needed();
        index_err.map_or(Ok(()), Err)
    }

    /// Identità di cui leggere ora il record di proprietà: i seed non ancora verificati e i
    /// relay già verificati che non rispondono più (possono aver cambiato indirizzo).
    fn plan_lookups(&self) -> Vec<Bytes32> {
        let seeds = self.seeds.lock().unwrap().clone();
        let mut st = self.state.lock().unwrap();
        let mut out: Vec<Bytes32> = Vec::new();
        let verified = |st: &BookState, node: &Bytes32| {
            [false, true]
                .iter()
                .any(|v6| st.known.get(&(*node, *v6)).is_some_and(|k| k.ok()))
        };
        // Finché nessuno risponde e in elenco ce ne sono altri si insiste a ogni giro.
        let hurry =
            seeds.len() > st.active.len() && !st.active.iter().any(|s| verified(&st, &s.node));
        let seeds_due = hurry || st.seeds_at.is_none_or(|t| t.elapsed() >= SEED_EVERY);
        if seeds_due {
            st.seeds_at = Some(Instant::now());
            for s in st.active.clone() {
                if verified(&st, &s.node) {
                    st.seed_fails.remove(&s.node);
                } else {
                    let n = st.seed_fails.get(&s.node).map_or(0, |n| n + 1);
                    st.seed_fails.insert(s.node, n);
                }
            }
            // Chi non risponde da più tentativi si sostituisce con un altro dell'elenco, ma
            // solo se la linea funziona: altrimenti sembrerebbero spenti tutti.
            let online =
                st.known.values().any(|k| k.ok()) || st.known.values().all(|k| k.last_ok == 0);
            let gone: HashSet<Bytes32> = st
                .seed_fails
                .iter()
                .filter(|(_, n)| **n >= 2)
                .map(|(s, _)| *s)
                .collect();
            if online && st.active.iter().any(|s| gone.contains(&s.node)) {
                let old = st.active.clone();
                let keep: Vec<Bytes32> = old
                    .iter()
                    .map(|s| s.node)
                    .filter(|n| !gone.contains(n))
                    .collect();
                let mut next = choose_seeds(&seeds, &keep, &gone);
                if next.len() <= keep.len() {
                    // Provati tutti: si ricomincia da capo.
                    st.seed_fails.clear();
                }
                for s in old {
                    if next.len() < ACTIVE_SEEDS && !next.contains(&s) {
                        next.push(s);
                    }
                }
                st.active = next;
                st.dirty = true;
            }
            for s in st.active.clone() {
                if verified(&st, &s.node) {
                    continue;
                }
                if let Some(addr) = s.addr {
                    st.add_hint(s.node, addr, true, None);
                }
                if out.len() < MAX_RECORD_READS
                    && st
                        .seed_record_at
                        .get(&s.node)
                        .is_none_or(|t| t.elapsed() >= SEED_EVERY)
                {
                    st.seed_record_at.insert(s.node, Instant::now());
                    out.push(s.node);
                }
            }
        }
        let t = now();
        let mut lost: Vec<(u64, Bytes32, bool)> = st
            .known
            .values()
            .filter(|k| {
                k.last_ok > 0
                    && t.saturating_sub(k.last_ok) <= LOST_FOR_SECS
                    && k.check.is_some_and(|c| !c.ok && c.fails >= 2)
                    && k.record_at.is_none_or(|t| t.elapsed() >= RECORD_EVERY)
            })
            .map(|k| (k.last_ok, k.node, is_v6_url(&k.url)))
            .collect();
        // Prima quelli visti vivi più di recente.
        lost.sort_by_key(|l| std::cmp::Reverse(l.0));
        for (_, node, v6) in lost.into_iter().take(LOST_READS_PER_REFRESH) {
            if out.len() >= MAX_RECORD_READS {
                break;
            }
            if let Some(k) = st.known.get_mut(&(node, v6)) {
                k.record_at = Some(Instant::now());
            }
            if !out.contains(&node) {
                out.push(node);
            }
        }
        out
    }

    /// Prova diretta dei relay in scadenza. Vero se il giro non conta: tutti i relay già
    /// verificati hanno smesso di rispondere insieme, cioè con ogni probabilità è caduta la
    /// nostra linea.
    async fn run_checks(&self, t: u64) -> bool {
        let mut due: Vec<Due> = {
            let st = self.state.lock().unwrap();
            st.known
                .iter()
                .filter(|(_, k)| k.due())
                .filter(|(_, k)| {
                    // Mai verificato: vale anche l'attesa per indirizzo.
                    k.last_ok > 0 || st.target_ready(&k.url)
                })
                .map(|(key, k)| Due {
                    proven: k.last_ok > 0,
                    was_ok: k.ok(),
                    key: *key,
                    url: k.url.clone(),
                    want_card: k.announce.is_none()
                        || k.card_at.is_none_or(|c| c.elapsed() >= CARD_EVERY),
                    tag: k.card_tag.clone(),
                })
                .collect()
        };
        shuffle(&mut due);
        let (mut proven, mut unproven): (Vec<Due>, Vec<Due>) =
            due.into_iter().partition(|d| d.proven);
        proven.truncate(MAX_CHECKS_PER_REFRESH);
        unproven.truncate(MAX_CHECKS_PER_REFRESH - proven.len());

        // 1. I relay che in passato hanno risposto: tutti, con i tempi larghi.
        let results = run_probes(proven, None).await;
        let outage = {
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            // La linea è caduta se smettono di rispondere insieme i relay che fino a un
            // momento fa rispondevano (almeno tre) e nessun altro risponde. Non contano gli
            // indirizzi mai verificati, che falliscono anche quando la linea funziona, e
            // non bastano i relay già dati per spenti. Una volta caduta, resta tale finché
            // non risponde qualcuno.
            let all_failed = results.len() >= 3 && results.iter().all(|r| !r.ok);
            let outage = all_failed
                && (st.offline_rounds > 0 || results.iter().filter(|r| r.was_ok).count() >= 3);
            if outage {
                st.offline_rounds += 1;
                // Un giro o due così non contano. Se dura, la lista si svuota (non c'è niente
                // di raggiungibile), ma senza allungare le attese: quando la linea torna, al
                // giro dopo torna tutto.
                if st.offline_rounds < 3 {
                    return true;
                }
            } else if results.iter().any(|r| r.ok) {
                st.offline_rounds = 0;
            }
            st.apply_checks(results, t, outage);
            outage
        };
        if outage {
            return true;
        }
        // 2. Quelli mai verificati, a tempo contato.
        let results = run_probes(unproven, Some(UNPROVEN_BUDGET)).await;
        let mut st = self.state.lock().unwrap();
        st.apply_checks(results, t, false);
        if st.target_fail.len() > 8192 {
            st.target_fail
                .retain(|_, (at, _)| at.elapsed() < UNVERIFIED_RETRY_MAX);
        }
        false
    }

    /// Legge l'elenco dei pari di qualche relay verificato: ne escono solo suggerimenti da
    /// verificare. In più, l'elenco di un relay di avvio dice da quanto tempo lui conosce
    /// ciascun relay: è l'anzianità per chi non ha abbastanza storia propria.
    async fn read_peer_lists(&self, t: u64) {
        let picks: Vec<((Bytes32, bool), String)> = {
            let st = self.state.lock().unwrap();
            let verified = st.known.values().filter(|k| k.ok()).count();
            let n = if verified < SMALL_BOOK {
                PEER_LISTS_AT_START
            } else {
                PEER_LISTS_PER_REFRESH
            };
            // L'elenco di un relay di avvio si rilegge anche a ogni cambio di turno: in testa
            // porta la lista di lavoro del turno, che con molti relay cambia ogni volta.
            let epoch = current_epoch();
            let active: HashSet<Bytes32> = st.active.iter().map(|s| s.node).collect();
            let seed_every = if t.saturating_sub(st.catch_up_from) < CATCH_UP_SECS {
                PEERS_EVERY_CATCHING_UP
            } else {
                PEERS_EVERY
            };
            let mut v: Vec<((Bytes32, bool), String)> = st
                .known
                .iter()
                .filter(|(key, k)| {
                    k.ok()
                        && (k.peers_at.is_none_or(|p| p.elapsed() >= PEERS_EVERY)
                            || (active.contains(&key.0)
                                && (k.peers_epoch != epoch
                                    || k.peers_at.is_none_or(|p| p.elapsed() >= seed_every))))
                })
                .map(|(key, k)| (*key, k.url.clone()))
                .collect();
            shuffle(&mut v);
            // Prima gli elenchi dei relay di avvio consultati, e tutti: il voto si fa insieme.
            v.sort_by_key(|(key, _)| !active.contains(&key.0));
            let votes = v.iter().filter(|(key, _)| active.contains(&key.0)).count();
            v.truncate(n.max(votes));
            v
        };
        let mut reads = tokio::task::JoinSet::new();
        for (key, url) in picks {
            reads.spawn(async move {
                let list = match relay_socket(&url) {
                    Ok(addr) => fetch_peers(own_side(&url, addr), &key.0, t).await.ok(),
                    Err(_) => None,
                };
                (key, list)
            });
        }
        while let Some(r) = reads.join_next().await {
            let Ok((key, list)) = r else { continue };
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            let trusted = st.active.iter().any(|s| s.node == key.0);
            if let Some(k) = st.known.get_mut(&key) {
                k.peers_at = Some(Instant::now());
                k.peers_epoch = current_epoch();
            }
            let Some(list) = list else { continue };
            crate::control::count("relay_peer_list", list.peers.len());
            let mut peers = list.peers;
            if trusted {
                if peers.iter().any(|p| p.senior) {
                    st.voters.insert(key.0);
                } else {
                    st.voters.remove(&key.0);
                }
                // La parola di un relay di avvio sui relay che conosciamo già, nella stessa
                // rete larga in cui li conosce lui.
                for p in &peers {
                    if let Some(k) = st.known.get_mut(&(p.node, p.addr.is_ipv6())) {
                        let same_net = relay_socket(&k.url)
                            .is_ok_and(|a| wide_prefix(a.ip()) == wide_prefix(p.addr.ip()));
                        if same_net && add_vote(&mut k.vouched, key.0, vouch_of(p)) {
                            st.dirty = true;
                        }
                    }
                }
            } else {
                // Voci a caso, non le prime: gli elenchi onesti sono ordinati allo stesso
                // modo e darebbero tutti gli stessi suggerimenti.
                shuffle(&mut peers);
            }
            let cap = if trusted { MAX_PEERS } else { HINTS_PER_LIST };
            let mut taken = 0;
            for p in peers {
                if taken >= cap {
                    break;
                }
                let vouched = trusted.then(|| (key.0, vouch_of(&p)));
                if st.add_hint(p.node, p.addr, trusted, vouched) {
                    taken += 1;
                }
            }
        }
    }

    /// Verifica i suggerimenti in scadenza: annuncio firmato preso a quell'indirizzo, poi
    /// prova d'identità. Vero se ne restano da provare tra quelli dei relay di avvio.
    async fn run_hints(&self, t: u64) -> bool {
        let (due, more) = {
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            // Suggerimenti superati: il relay è già in rubrica a quell'indirizzo e risponde.
            // Resta la parola del relay di avvio, se c'era.
            let known = &mut st.known;
            st.hints.retain(|h| {
                let Some(k) = known.get_mut(&(h.node, h.addr.is_ipv6())) else {
                    return true;
                };
                if !(k.ok() && k.url == format!("http://{}", h.addr)) {
                    return true;
                }
                for (s, v) in &h.vouched {
                    add_vote(&mut k.vouched, *s, *v);
                }
                false
            });
            let st = &*st;
            let now_i = Instant::now();
            let mut v: Vec<&Hint> = st
                .hints
                .iter()
                .filter(|h| h.next <= now_i)
                // L'attesa per indirizzo protegge i terzi dai suggerimenti di chiunque: non
                // serve per quelli che vengono da un relay di avvio.
                .filter(|h| h.trusted || st.target_ready(&format!("http://{}", h.addr)))
                .collect();
            // Prima quelli dei relay di avvio, poi i mai provati: i suggerimenti falsi, che
            // falliscono, non tolgono il turno a quelli buoni.
            v.sort_by_key(|h| (!h.trusted, h.tries));
            // Dei suggerimenti qualunque, per passata, al più tanti per rete quanti relay
            // la lista di lavoro ne ammette lì.
            let capped = !simulation();
            let mut per_net: HashMap<String, usize> = HashMap::new();
            let mut due: Vec<(Bytes32, SocketAddr)> = Vec::new();
            let mut more = false;
            for h in v {
                if due.len() >= MAX_HINT_PROBES {
                    more |= h.trusted;
                    continue;
                }
                if capped && !h.trusted {
                    let n = per_net
                        .entry(crate::credits::network_prefix(h.addr.ip()))
                        .or_default();
                    if *n >= RELAYS_PER_NETWORK {
                        continue;
                    }
                    *n += 1;
                }
                due.push((h.node, h.addr));
            }
            (due, more)
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(PARALLEL_CHECKS));
        let mut probes = tokio::task::JoinSet::new();
        for (node, addr) in due {
            let slots = slots.clone();
            probes.spawn(async move {
                let _p = slots.acquire().await;
                let found = tokio::time::timeout(HINT_PROBE_TIMEOUT, probe_hint(&node, addr, t))
                    .await
                    .ok()
                    .flatten();
                (node, addr, found)
            });
        }
        while let Some(r) = probes.join_next().await {
            let Ok((node, addr, found)) = r else { continue };
            let url = format!("http://{addr}");
            let mut guard = self.state.lock().unwrap();
            let st = &mut *guard;
            match found {
                Some((card, tag)) => {
                    crate::control::count("relay_hint_ok", 0);
                    let vouched = st
                        .hints
                        .iter()
                        .find(|h| h.node == node && h.addr == addr)
                        .map(|h| h.vouched.clone())
                        .unwrap_or_default();
                    st.hints.retain(|h| !(h.node == node && h.addr == addr));
                    st.target_fail.remove(&url);
                    for a in card {
                        if a.node == node {
                            st.absorb(a, t, true);
                        }
                    }
                    // La prova d'identità è appena riuscita a questo indirizzo.
                    if let Some(k) = st.known.get_mut(&(node, addr.is_ipv6())) {
                        if k.url == url {
                            k.check = Some(Check::new(true, 0, true));
                            k.last_ok = t;
                            if k.first_seen == 0 {
                                k.first_seen = t;
                            }
                            k.card_at = Some(Instant::now());
                            k.card_tag = tag;
                            for (s, v) in vouched {
                                add_vote(&mut k.vouched, s, v);
                            }
                            st.dirty = true;
                        }
                    }
                }
                None => {
                    crate::control::count("relay_hint_fail", 0);
                    let e = st.target_fail.entry(url).or_insert((Instant::now(), 0));
                    e.0 = Instant::now();
                    e.1 = (e.1 + 1).min(8);
                    if let Some(h) = st
                        .hints
                        .iter_mut()
                        .find(|h| h.node == node && h.addr == addr)
                    {
                        h.tries += 1;
                        h.next = Instant::now() + RECHECK * 2u32.pow(h.tries.min(6));
                    }
                    st.hints.retain(|h| {
                        h.tries
                            < if h.trusted {
                                HINT_TRIES
                            } else {
                                HINT_TRIES_UNTRUSTED
                            }
                    });
                }
            }
        }
        more
    }

    /// Ricalcola la lista di lavoro dai relay verificati.
    fn rebuild(&self, t: u64, offline: bool) {
        let epoch = current_epoch();
        let mut guard = self.state.lock().unwrap();
        let st = &mut *guard;
        // Contano solo i relay di avvio che il nodo consulta: gli altri dell'elenco, che
        // possono essere migliaia, valgono come relay qualunque.
        let seeds: HashSet<Bytes32> = st.active.iter().map(|s| s.node).collect();
        st.voters.retain(|s| seeds.contains(s));
        for k in st.known.values_mut() {
            k.vouched.retain(|(s, _)| seeds.contains(s));
        }
        // Chi non risponde da troppo viene dimenticato.
        let before = st.known.len();
        st.known.retain(|_, k| {
            if k.last_ok > 0 {
                t.saturating_sub(k.last_ok) <= RETENTION_SECS
            } else {
                t.saturating_sub(k.heard) <= UNVERIFIED_RETENTION_SECS
            }
        });
        if st.known.len() != before {
            st.dirty = true;
        }
        if !offline {
            // Il nodo torna a guardare dopo un'assenza (o comincia ora): per un po' si mette
            // in pari. I relay verificati per la prima volta in questo giro lo ricordano.
            if st.alive_at == 0 || t.saturating_sub(st.alive_at) >= AWAY_SECS {
                st.catch_up_from = t;
            }
            st.alive_at = t;
            let catching_up = t.saturating_sub(st.catch_up_from) < CATCH_UP_SECS;
            for k in st.known.values_mut().filter(|k| k.first_seen == t) {
                k.caught_up = catching_up;
            }
        }
        let cands: Vec<Cand> = st
            .known
            .values()
            .filter(|k| k.ok() && k.first_seen > 0)
            .map(|k| {
                // La parola dei relay di avvio vale finché ce ne sono di configurati, e
                // solo per i relay incontrati mentre il nodo si metteva in pari.
                let vouched = verdict(&k.vouched, &st.voters).filter(|_| k.caught_up);
                standing(
                    k.url.clone(),
                    k.first_seen,
                    vouched,
                    seeds.contains(&k.node),
                    t,
                    self.probation,
                )
            })
            .collect();
        let (seniors, juniors) = pools(cands, simulation());
        if st.pool_seniors != seniors || st.pool_juniors != juniors {
            st.dirty = true;
        }
        st.pool_seniors = seniors;
        st.pool_juniors = juniors;
        st.set_epoch(epoch);
        self.verifier.update(&st.live_announces(t));
        // Allarmi. Si guarda ai relay dentro i tetti, non alla lista di lavoro: quella, con
        // molti relay, cambia per intero a ogni turno ed è normale.
        let kept: Vec<String> = st
            .pool_seniors
            .iter()
            .chain(st.pool_juniors.iter())
            .cloned()
            .collect();
        if !offline && !kept.is_empty() {
            if st.born == 0 {
                st.born = t;
                st.dirty = true;
            }
            let settled = t.saturating_sub(st.born) >= ALARM_NEW_BOOK_SECS;
            let flood = st.pool_seniors.len() >= YOUNG_NETWORK
                && st.waiting >= st.pool_seniors.len().max(ALARM_MIN);
            let due = st
                .baseline
                .as_ref()
                .is_none_or(|(at, _)| t.saturating_sub(*at) >= ALARM_WINDOW_SECS);
            if due {
                // Rispetto a un'ora fa: più di metà spariti, o più di metà comparsi. I
                // comparsi li segnala già l'avviso dell'ondata, quando c'è, e sono normali
                // per una rubrica appena nata.
                let changed = st.baseline.as_ref().and_then(|(_, base)| {
                    let old: HashSet<&String> = base.iter().collect();
                    let new: HashSet<&String> = kept.iter().collect();
                    let added = new.difference(&old).count();
                    let removed = old.difference(&new).count();
                    (base.len() >= ALARM_MIN
                        && (removed * 2 > old.len()
                            || (added * 2 > new.len() && !flood && settled)))
                        .then_some((added, removed, new.len()))
                });
                if let Some((added, removed, total)) = changed {
                    st.alarm_changed = Some((t, added, removed, total));
                    println!(
                        "{}",
                        crate::tr!("cli.relays.alarm_changed", added, removed, total)
                    );
                }
                st.baseline = Some((t, kept));
            }
            if flood {
                let fresh = st
                    .alarm_flood
                    .is_none_or(|(at, _)| t.saturating_sub(at) >= ALARM_WINDOW_SECS);
                if fresh {
                    println!(
                        "{}",
                        crate::tr!(
                            "cli.relays.alarm_flood",
                            st.waiting,
                            self.probation.div_ceil(86_400)
                        )
                    );
                }
                st.alarm_flood = Some((t, st.waiting));
            }
        }
        st.last_refresh = Some(Instant::now());
    }

    fn save_if_needed(&self) {
        let Some(path) = &self.store else { return };
        let saved = {
            let mut st = self.state.lock().unwrap();
            let periodic = st.saved_at.is_none_or(|t| t.elapsed() >= SAVE_EVERY);
            if !(st.dirty || periodic) {
                return;
            }
            st.dirty = false;
            st.saved_at = Some(Instant::now());
            Saved {
                version: 1,
                born: st.born,
                alive_at: st.alive_at,
                catch_up_from: st.catch_up_from,
                seeds: st
                    .active
                    .iter()
                    .map(|s| (crate::session::hex(&s.node), st.voters.contains(&s.node)))
                    .collect(),
                relays: st
                    .known
                    .values()
                    .filter(|k| k.last_ok > 0)
                    .map(|k| SavedRelay {
                        node: crate::session::hex(&k.node),
                        url: k.url.clone(),
                        first: k.first_seen,
                        created: k.created,
                        last_ok: k.last_ok,
                        caught_up: k.caught_up,
                        votes: k
                            .vouched
                            .iter()
                            .map(|(s, v)| (crate::session::hex(s), v.senior, v.week))
                            .collect(),
                    })
                    .collect(),
            }
        };
        if let Ok(b) = serde_json::to_vec(&saved) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, b).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    /// Solo per le prove: come se la rubrica avesse verificato `secs` secondi prima i relay
    /// che conosce.
    #[doc(hidden)]
    pub fn age_for_test(&self, secs: u64) {
        let mut st = self.state.lock().unwrap();
        for k in st.known.values_mut() {
            if k.first_seen > 0 {
                k.first_seen = k.first_seen.saturating_sub(secs);
            }
            k.heard = k.heard.saturating_sub(secs);
        }
        st.dirty = true;
    }

    /// Solo per le prove: come se fossero passati i dieci minuti tra una prova diretta e
    /// l'altra (e nient'altro).
    #[doc(hidden)]
    pub fn recheck_for_test(&self) {
        let mut st = self.state.lock().unwrap();
        for k in st.known.values_mut() {
            if let Some(c) = &mut k.check {
                c.next = Instant::now();
            }
        }
    }

    /// Solo per le prove: come se fosse passato il tempo di ogni attesa (prove dirette,
    /// letture degli elenchi e dei record, suggerimenti).
    #[doc(hidden)]
    pub fn expire_waits_for_test(&self) {
        let mut st = self.state.lock().unwrap();
        let now_i = Instant::now();
        for k in st.known.values_mut() {
            if let Some(c) = &mut k.check {
                c.next = now_i;
            }
            k.card_at = None;
            k.card_tag = None;
            k.peers_at = None;
            k.peers_epoch = 0;
            k.record_at = None;
        }
        for h in &mut st.hints {
            h.next = now_i;
        }
        st.target_fail.clear();
        st.seeds_at = None;
        st.seed_record_at.clear();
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

impl BookState {
    /// Registra l'esito delle prove dirette. `outage`: la linea è giù da un pezzo, i
    /// fallimenti non allungano le attese.
    fn apply_checks(&mut self, results: Vec<Probed>, t: u64, outage: bool) {
        for r in results {
            if r.ok {
                self.target_fail.remove(&r.url);
            } else if !outage {
                let e = self
                    .target_fail
                    .entry(r.url.clone())
                    .or_insert((Instant::now(), 0));
                e.0 = Instant::now();
                e.1 = (e.1 + 1).min(8);
            }
            if let Some(k) = self.known.get_mut(&r.key) {
                // L'indirizzo può essere cambiato mentre la prova era in corso.
                if k.url == r.url {
                    let before = k.check.map_or(0, |c| c.fails);
                    k.check = Some(if r.ok {
                        Check::new(true, 0, true)
                    } else if outage {
                        Check {
                            ok: false,
                            fails: (before + 1).min(2),
                            next: Instant::now(),
                        }
                    } else {
                        Check::new(false, before + 1, k.last_ok > 0)
                    });
                    if r.ok {
                        k.last_ok = t;
                        if k.first_seen == 0 {
                            k.first_seen = t;
                            self.dirty = true;
                        }
                        if r.card.is_some() {
                            k.card_at = Some(Instant::now());
                            k.card_tag = r.tag;
                        }
                    }
                }
            }
            for a in r.card.unwrap_or_default() {
                // Dal relay si accettano solo i suoi annunci.
                if a.node == r.key.0 {
                    self.absorb(a, t, true);
                }
            }
        }
    }

    /// Ricava la lista di lavoro del turno dai due gruppi.
    fn set_epoch(&mut self, epoch: u64) {
        let (working, waiting) = assemble(&self.pool_seniors, &self.pool_juniors, epoch);
        self.working = working;
        self.waiting = waiting;
        self.working_epoch = epoch;
    }

    /// Annunci non scaduti dei relay che rispondono. Un relay può restare in rubrica con un
    /// annuncio scaduto (risponde, ma non rifirma): la sua route e le sue chiavi dei gettoni
    /// però non valgono più.
    fn live_announces(&self, t: u64) -> Vec<RelayAnnounce> {
        self.known
            .values()
            .filter(|k| k.ok())
            .filter_map(|k| k.announce.as_ref())
            .filter(|a| t.saturating_sub(a.created) <= ANNOUNCE_MAX_AGE_SECS)
            .cloned()
            .collect()
    }

    /// L'indirizzo non è in attesa dopo prove fallite.
    fn target_ready(&self, url: &str) -> bool {
        self.target_fail
            .get(url)
            .is_none_or(|(at, f)| at.elapsed() >= unverified_wait(*f))
    }

    /// Accoglie un annuncio firmato, da qualunque canale arrivi. `direct`: l'abbiamo preso
    /// dal relay stesso.
    fn absorb(&mut self, a: RelayAnnounce, t: u64, direct: bool) {
        if !valid_announce(&a, t) {
            return;
        }
        let url = canonical(&a.url);
        let key = (a.node, is_v6_url(&url));
        match self.known.get_mut(&key) {
            Some(k) => {
                if a.created <= k.created {
                    // Stesso annuncio o più vecchio: serve solo se quello non lo avevamo più.
                    if a.created == k.created && k.announce.is_none() && k.url == url {
                        k.announce = Some(a);
                    }
                    return;
                }
                k.created = a.created;
                if k.url != url {
                    // Indirizzo cambiato (IP dinamico): a quello nuovo va rifatta la prova.
                    // Nella stessa rete larga l'anzianità resta; in un'altra riparte da
                    // zero. L'anzianità è di un'identità *in una rete*: altrimenti si
                    // potrebbero far maturare mille identità su un indirizzo solo e
                    // spargerle poi, già anziane, su mille reti in un giorno.
                    let net = wide_of(&url).unwrap_or_default();
                    if k.net != net {
                        k.first_seen = 0;
                        k.caught_up = false;
                        k.vouched.clear();
                        k.net = net;
                    }
                    k.url = url;
                    k.check = None;
                    k.peers_at = None;
                    self.dirty = true;
                } else if k.check.is_some_and(|c| !c.ok) {
                    // Annuncio nuovo di un relay che non rispondeva: probabilmente è tornato.
                    k.check = None;
                }
                if direct {
                    k.card_at = Some(Instant::now());
                }
                k.announce = Some(a);
            }
            None => {
                let net = wide_of(&url).unwrap_or_default();
                // Rete o rubrica piena: esce la voce mai verificata più vecchia (della
                // stessa rete, o di tutte), se c'è; altrimenti l'annuncio nuovo si scarta.
                // Le voci verificate non escono mai per far posto ad altre.
                let net_full = !simulation()
                    && self.known.values().filter(|k| k.net == net).count() >= KNOWN_PER_WIDE;
                if net_full || self.known.len() >= MAX_KNOWN {
                    let victim = self
                        .known
                        .iter()
                        .filter(|(_, k)| k.last_ok == 0 && (!net_full || k.net == net))
                        .min_by_key(|(_, k)| k.heard)
                        .map(|(key, _)| *key);
                    match victim {
                        Some(v) => {
                            self.known.remove(&v);
                        }
                        None => return,
                    }
                }
                self.known.insert(
                    key,
                    Known {
                        node: a.node,
                        net,
                        url,
                        created: a.created,
                        first_seen: 0,
                        caught_up: false,
                        vouched: Vec::new(),
                        last_ok: 0,
                        heard: t,
                        check: None,
                        card_at: direct.then(Instant::now),
                        card_tag: None,
                        peers_at: None,
                        peers_epoch: 0,
                        record_at: None,
                        announce: Some(a),
                    },
                );
            }
        }
    }

    /// Mette in coda un suggerimento. Vero se è stato accettato. `trusted`: viene da un
    /// relay di avvio, con la data da cui dichiara di conoscere il relay.
    fn add_hint(
        &mut self,
        node: Bytes32,
        addr: SocketAddr,
        trusted: bool,
        vouched: Option<(Bytes32, Vouch)>,
    ) -> bool {
        let url = format!("http://{addr}");
        if relay_socket(&url).is_err() {
            return false;
        }
        // Già in rubrica a quell'indirizzo, o in rubrica e funzionante altrove: non serve.
        if let Some(k) = self.known.get(&(node, addr.is_ipv6())) {
            if k.url == url || k.ok() {
                return false;
            }
        }
        if let Some(h) = self
            .hints
            .iter_mut()
            .find(|h| h.node == node && h.addr == addr)
        {
            // Già in coda: la parola di un relay di avvio si aggiunge.
            if trusted {
                h.trusted = true;
                if let Some((s, v)) = vouched {
                    add_vote(&mut h.vouched, s, v);
                }
            }
            return false;
        }
        if self.hints.len() >= MAX_HINTS {
            // Coda piena: esce il suggerimento con più tentativi falliti (mai uno di un relay
            // di avvio). Per uno qualunque si fa posto solo togliendone uno già fallito:
            // chi riempie la coda di indirizzi falsi non butta fuori quelli ancora da provare.
            let victim = self
                .hints
                .iter()
                .enumerate()
                .filter(|(_, h)| !h.trusted && (trusted || h.tries > 0))
                .max_by_key(|(i, h)| (h.tries, std::cmp::Reverse(*i)))
                .map(|(i, _)| i);
            match victim {
                Some(i) => {
                    self.hints.remove(i);
                }
                None => return false,
            }
        }
        self.hints.push(Hint {
            node,
            addr,
            tries: 0,
            next: Instant::now(),
            trusted,
            vouched: vouched.into_iter().collect(),
        });
        true
    }
}

/// Rete larga dell'indirizzo di un URL di relay.
fn wide_of(url: &str) -> Option<String> {
    relay_socket(url).ok().map(|a| wide_prefix(a.ip()))
}

/// Una prova diretta da fare.
struct Due {
    /// Il relay ha già risposto almeno una volta in passato.
    proven: bool,
    /// Alla prova precedente rispondeva.
    was_ok: bool,
    key: (Bytes32, bool),
    url: String,
    /// Richiedere comunque l'annuncio firmato.
    want_card: bool,
    /// Impronta dell'annuncio letto l'ultima volta.
    tag: Option<String>,
}

/// L'esito di una prova diretta.
struct Probed {
    key: (Bytes32, bool),
    url: String,
    was_ok: bool,
    ok: bool,
    card: Option<Vec<RelayAnnounce>>,
    tag: Option<String>,
}

/// Esegue le prove, poche alla volta. Con `budget` ogni prova ha un tempo massimo e allo
/// scadere del tempo totale quelle non finite si abbandonano (restano da fare al prossimo
/// giro): si usa per i relay mai verificati.
async fn run_probes(due: Vec<Due>, budget: Option<Duration>) -> Vec<Probed> {
    let slots = Arc::new(tokio::sync::Semaphore::new(PARALLEL_CHECKS));
    let mut checks = tokio::task::JoinSet::new();
    let limited = budget.is_some();
    for d in due {
        let slots = slots.clone();
        checks.spawn(async move {
            let _p = slots.acquire().await;
            let probing = probe(&d.url, &d.key.0, d.want_card, d.tag);
            let (ok, card, tag) = if limited {
                tokio::time::timeout(UNPROVEN_PROBE_TIMEOUT, probing)
                    .await
                    .unwrap_or((false, None, None))
            } else {
                probing.await
            };
            Probed {
                key: d.key,
                url: d.url,
                was_ok: d.was_ok,
                ok,
                card,
                tag,
            }
        });
    }
    let deadline = budget.map(|b| tokio::time::Instant::now() + b);
    let mut results = Vec::new();
    loop {
        let next = match deadline {
            Some(d) => match tokio::time::timeout_at(d, checks.join_next()).await {
                Ok(n) => n,
                Err(_) => break,
            },
            None => checks.join_next().await,
        };
        match next {
            Some(Ok(r)) => results.push(r),
            Some(Err(_)) => {}
            None => break,
        }
    }
    checks.abort_all();
    results
}

/// Attesa per un indirizzo che non ha mai risposto: 10 minuti, poi 20, 40... fino a 12 ore.
fn unverified_wait(fails: u32) -> Duration {
    if fails == 0 {
        Duration::ZERO
    } else {
        (RECHECK * 2u32.pow(fails.min(8) - 1)).min(UNVERIFIED_RETRY_MAX)
    }
}

/// Prova diretta di un relay conosciuto: risponde un relay, e firma con quell'identità.
/// Il suo annuncio firmato si richiede con `want_card`, o quando l'impronta che dichiara
/// nella prova d'identità è diversa da quella nota (`known_tag`): è cambiato qualcosa.
/// Restituisce l'esito, gli annunci letti (`None` = non richiesti o non arrivati) e
/// l'impronta dichiarata.
async fn probe(
    url: &str,
    node: &Bytes32,
    want_card: bool,
    known_tag: Option<String>,
) -> (bool, Option<Vec<RelayAnnounce>>, Option<String>) {
    let Ok(addr) = relay_socket(url) else {
        return (false, None, None);
    };
    // Il nostro relay si controlla da localhost: dall'interno della rete di casa l'IP
    // pubblico può non essere raggiungibile (NAT loopback). Il /ping va al relay interno,
    // prova d'identità e pagine al proxy che gli sta davanti.
    let target = crate::relays::own_local(url).unwrap_or(addr);
    let side = own_side(url, addr);
    let who = if target == addr {
        Who::Node(*node)
    } else {
        Who::Plain
    };
    if check_relay(target, &who).await.is_err() {
        return (false, None, None);
    }
    let Ok(tag) = check_identity(side, node).await else {
        return (false, None, None);
    };
    let changed = tag.is_some() && tag != known_tag;
    let card = if want_card || changed {
        fetch_card(side, now()).await.ok()
    } else {
        None
    };
    (true, card, tag)
}

/// Verifica di un suggerimento: all'indirizzo c'è un relay che serve un annuncio valido di
/// quell'identità per quell'indirizzo, e che firma con quell'identità.
async fn probe_hint(
    node: &Bytes32,
    addr: SocketAddr,
    t: u64,
) -> Option<(Vec<RelayAnnounce>, Option<String>)> {
    check_relay(addr, &Who::Node(*node)).await.ok()?;
    let card = fetch_card(addr, t).await.ok()?;
    card.iter()
        .any(|a| a.node == *node && relay_socket(&a.url).ok() == Some(addr))
        .then_some(())?;
    let tag = check_identity(addr, node).await.ok()?;
    Some((card, tag))
}

// ---------------------------------------------------------------------------
// Anzianità e lista di lavoro (funzioni pure)
// ---------------------------------------------------------------------------

/// Ciò che un relay di avvio dice di un relay nel suo elenco dei pari.
fn vouch_of(p: &PeerEntry) -> Vouch {
    Vouch {
        senior: p.senior,
        week: p.week,
    }
}

/// Anzianità e precedenza di un relay verificato, per questo nodo.
///
/// Nessuna data la dichiara il relay. Conta la prima volta in cui l'ha visto, nella rete
/// in cui si trova, qualcuno di cui il nodo si fida: il nodo stesso (`first_seen`), o un
/// relay di avvio a maggioranza (`vouched`, vedi [`verdict`]), che è il modo in cui un nodo senza storia distingue subito i
/// relay vecchi dai nuovi. Un relay di avvio è anziano per definizione.
///
/// La precedenza nei tetti per rete va a settimane (quella più vecchia tra le due fonti) e
/// poi al giorno in cui l'ha visto il nodo: abbastanza per non farsi scalzare da chi arriva
/// dopo, e uguale per tutti i nodi che ascoltano gli stessi relay di avvio.
fn standing(
    url: String,
    first_seen: u64,
    vouched: Option<Vouch>,
    seed: bool,
    t: u64,
    probation: u64,
) -> Cand {
    let first = first_seen.min(t);
    let own_week = first / WEEK_SECS;
    Cand {
        url,
        senior: seed || t.saturating_sub(first) >= probation || vouched.is_some_and(|v| v.senior),
        week: if seed {
            0
        } else {
            vouched.map_or(own_week, |v| own_week.min(v.week as u64))
        },
        day: first / 86_400,
    }
}

/// Un relay verificato, candidato alla lista di lavoro (vedi [`standing`]).
pub(crate) struct Cand {
    pub url: String,
    pub senior: bool,
    pub week: u64,
    pub day: u64,
}

#[cfg(test)]
pub(crate) struct Selection {
    /// Lista di lavoro.
    pub working: Vec<String>,
    /// Relay dentro i tetti per rete, in ordine di precedenza (anziani e nuovi, anche
    /// quelli fuori quota).
    pub kept: Vec<String>,
    pub seniors: usize,
    /// Relay nuovi rimasti fuori dalla quota.
    pub waiting: usize,
}

/// Rete larga di un indirizzo: /16 per IPv4, /32 per IPv6.
pub(crate) fn wide_prefix(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}::/32", s[0], s[1])
        }
    }
}

/// Applica i tetti per rete a una lista già in ordine di precedenza: al massimo
/// [`RELAYS_PER_NETWORK`] per /24 (o /48) e [`RELAYS_PER_WIDE_NETWORK`] per /16 (o /32).
/// Chi ha un blocco intero di indirizzi non riempie la lista di lavoro di tutti con relay
/// suoi, che vedrebbero gli IP di entrambe le parti di molti trasferimenti.
pub(crate) fn cap_networks(urls: Vec<String>, simulation: bool) -> Vec<String> {
    if simulation {
        return urls;
    }
    let mut narrow: HashMap<String, usize> = HashMap::new();
    let mut wide: HashMap<String, usize> = HashMap::new();
    let mut seen: HashSet<String> = HashSet::new();
    urls.into_iter()
        .filter(|u| {
            let Ok(a) = relay_socket(u) else { return false };
            if !seen.insert(u.clone()) {
                return false;
            }
            let n = narrow
                .get(&crate::credits::network_prefix(a.ip()))
                .copied()
                .unwrap_or(0);
            let w = wide.get(&wide_prefix(a.ip())).copied().unwrap_or(0);
            if n >= RELAYS_PER_NETWORK || w >= RELAYS_PER_WIDE_NETWORK {
                return false;
            }
            *narrow
                .entry(crate::credits::network_prefix(a.ip()))
                .or_default() += 1;
            *wide.entry(wide_prefix(a.ip())).or_default() += 1;
            true
        })
        .collect()
}

/// I relay verificati che stanno dentro i tetti per rete, divisi in anziani e nuovi, ogni
/// gruppo in ordine di precedenza. La regola è la stessa per tutti i nodi, così le liste
/// restano compatibili.
pub(crate) fn pools(mut cands: Vec<Cand>, simulation: bool) -> (Vec<String>, Vec<String>) {
    // Precedenza nei tetti per rete: prima gli anziani, e in ogni gruppo prima chi è in
    // servizio da più tempo. Con l'ordine per URL basterebbe scegliere un indirizzo che
    // viene prima per scalzare un relay onesto dalla sua rete; così chi arriva dopo aspetta.
    cands.sort_by(|a, b| {
        b.senior
            .cmp(&a.senior)
            .then(a.week.cmp(&b.week))
            .then(a.day.cmp(&b.day))
            .then_with(|| a.url.cmp(&b.url))
    });
    let senior_urls: HashSet<String> = cands
        .iter()
        .filter(|c| c.senior)
        .map(|c| c.url.clone())
        .collect();
    cap_networks(cands.into_iter().map(|c| c.url).collect(), simulation)
        .into_iter()
        .partition(|u| senior_urls.contains(u))
}

/// Lista di lavoro del turno `epoch`: gli anziani e, dei nuovi, al massimo un terzo della
/// lista (a rotazione, nello stesso ordine per tutti i nodi). Con pochi anziani la rete è
/// appena nata e si usano tutti. Restituisce anche quanti relay nuovi restano fuori.
///
/// Quando anziani e nuovi insieme superano i 64 relay del turno, i posti si dividono tra i
/// due gruppi in proporzione (ai nuovi mai più di un terzo) e ogni gruppo sceglie i suoi per
/// ordine di turno. Scegliere i 64 da un mucchio unico avrebbe due difetti: i relay nuovi
/// potrebbero prendersi tutta la lista quando capitano in testa all'ordine, e due nodi che
/// conoscono relay nuovi diversi sceglierebbero anziani diversi, fino a non avere più
/// abbastanza relay in comune per trattare. Così gli anziani scelti dipendono solo dagli
/// anziani che un nodo conosce.
pub(crate) fn assemble(seniors: &[String], juniors: &[String], epoch: u64) -> (Vec<String>, usize) {
    let lowest = |v: &[String], n: usize| -> Vec<String> {
        let mut v = v.to_vec();
        if v.len() > n {
            v.sort_by_cached_key(|u| epoch_rank(u, epoch));
            v.truncate(n);
        }
        v
    };
    if seniors.len() < YOUNG_NETWORK {
        let mut all = seniors.to_vec();
        all.extend_from_slice(juniors);
        return (normalize_relays_at(&all, epoch), 0);
    }
    let quota = JUNIOR_MIN.max(seniors.len().div_ceil(2)).min(juniors.len());
    let (s, j) = if seniors.len() + quota <= MAX_RELAYS {
        (seniors.len(), quota)
    } else {
        let total = seniors.len() + quota;
        let j = ((MAX_RELAYS * quota + total / 2) / total)
            .min(MAX_RELAYS / 3)
            .min(quota);
        let s = seniors.len().min(MAX_RELAYS - j);
        // Anziani che non bastano a riempire la loro parte: il resto torna ai nuovi.
        (s, quota.min(MAX_RELAYS - s))
    };
    let mut working = lowest(seniors, s);
    working.extend(lowest(juniors, j));
    (normalize_relays_at(&working, epoch), juniors.len() - j)
}

/// Dai relay verificati alla lista di lavoro (le due funzioni qui sopra, insieme).
#[cfg(test)]
pub(crate) fn select(cands: Vec<Cand>, epoch: u64, simulation: bool) -> Selection {
    let (seniors, juniors) = pools(cands, simulation);
    let (working, waiting) = assemble(&seniors, &juniors, epoch);
    let mut kept = seniors.clone();
    kept.extend(juniors);
    Selection {
        working,
        kept,
        seniors: seniors.len(),
        waiting,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const WEEK: u64 = 7 * DAY;
    const T: u64 = 2_000_000_000;

    /// Un relay visto dal nodo `age_days` giorni fa, senza parola dei relay di avvio.
    fn seen(url: String, age_days: u64) -> Cand {
        standing(url, T - age_days * DAY, None, false, T, PROBATION_SECS)
    }

    fn cand(i: usize, age_days: u64) -> Cand {
        // Ognuno in una rete /16 diversa.
        seen(
            format!("http://{}.{}.0.1:3340", 20 + i / 250, i % 250),
            age_days,
        )
    }

    #[test]
    fn rete_appena_nata_usa_tutti_i_relay() {
        let cands: Vec<Cand> = (0..10).map(|i| cand(i, 0)).collect();
        let s = select(cands, 7, false);
        assert_eq!(s.working.len(), 10);
        assert_eq!((s.seniors, s.waiting), (0, 0));
    }

    #[test]
    fn un_ondata_di_relay_nuovi_occupa_al_massimo_un_terzo() {
        let mut cands: Vec<Cand> = (0..30).map(|i| cand(i, 10)).collect();
        cands.extend((30..530).map(|i| cand(i, 0)));
        let s = select(cands, 7, false);
        assert_eq!(s.seniors, 30);
        // 30 anziani + 15 nuovi.
        assert_eq!(s.working.len(), 45);
        assert_eq!(s.waiting, 485);
        let old: HashSet<String> = (0..30).map(|i| cand(i, 10).url).collect();
        assert_eq!(s.working.iter().filter(|u| old.contains(*u)).count(), 30);
        // Stesso turno, stessa scelta: i nodi restano compatibili tra loro.
        let mut again: Vec<Cand> = (30..530).map(|i| cand(i, 0)).collect();
        again.extend((0..30).map(|i| cand(i, 10)));
        assert_eq!(select(again, 7, false).working, s.working);
        // Chi conosce solo una parte dei relay nuovi ne sceglie altri, ma gli anziani sono
        // gli stessi: le due liste si coprono per almeno due terzi, più della metà che
        // serve perché una trattativa accetti la lista comune.
        let mut partial: Vec<Cand> = (0..30).map(|i| cand(i, 10)).collect();
        partial.extend((200..400).map(|i| cand(i, 0)));
        let p = select(partial, 7, false);
        let common = latens::directory::intersect(&s.working, &p.working);
        assert!(common.len() >= 30);
        assert!(latens::directory::acceptable(&s.working, &common));
        assert!(latens::directory::acceptable(&p.working, &common));
    }

    #[test]
    fn con_piu_di_64_relay_i_nuovi_restano_un_terzo_e_le_liste_compatibili() {
        // Cento anziani e un'ondata di cinquecento relay nuovi.
        let seniors: Vec<Cand> = (0..100).map(|i| cand(i, 10)).collect();
        let senior_urls: HashSet<String> = seniors.iter().map(|c| c.url.clone()).collect();
        let with = |juniors: std::ops::Range<usize>| {
            let mut c: Vec<Cand> = (0..100).map(|i| cand(i, 10)).collect();
            c.extend(juniors.map(|i| cand(i, 0)));
            c
        };
        let count = |list: &[String]| list.iter().filter(|u| senior_urls.contains(*u)).count();
        for epoch in 0..40 {
            let a = select(with(100..600), epoch, false);
            assert_eq!(a.working.len(), MAX_RELAYS);
            // Qualunque sia l'ordine del turno, ai nuovi va al massimo un terzo dei posti:
            // nessuno di loro prende la lista capitando (o mettendosi) in testa all'ordine.
            assert_eq!(
                count(&a.working),
                MAX_RELAYS - MAX_RELAYS / 3,
                "turno {epoch}"
            );
            // Un nodo che conosce altri relay nuovi (nessuno in comune) sceglie gli stessi
            // anziani: le due liste si coprono per due terzi e la trattativa si fa.
            let b = select(with(600..1100), epoch, false);
            let common = latens::directory::intersect(&a.working, &b.working);
            assert_eq!(common.len(), MAX_RELAYS - MAX_RELAYS / 3);
            assert!(latens::directory::acceptable(&a.working, &common));
            assert!(latens::directory::acceptable(&b.working, &common));
            // E così un nodo che i relay nuovi non li ha ancora visti affatto.
            let c = select(with(0..0), epoch, false);
            let common = latens::directory::intersect(&a.working, &c.working);
            assert!(latens::directory::acceptable(&a.working, &common));
            assert!(latens::directory::acceptable(&c.working, &common));
        }
        // Pochi relay nuovi rispetto agli anziani: posti in proporzione, non un terzo.
        let few = select(with(100..110), 3, false);
        assert_eq!(count(&few.working), MAX_RELAYS - 6);
        assert_eq!(few.waiting, 4);
    }

    #[test]
    fn rubriche_quasi_uguali_danno_liste_compatibili() {
        // Trecento anziani; ogni nodo ne conosce una parte a caso (relay che a lui in quel
        // momento non rispondono, o che non ha ancora scoperto). Finché le rubriche
        // coincidono per nove decimi le liste restano compatibili; è il motivo per cui la
        // scoperta somma più fonti invece di fidarsi di una.
        let all: Vec<Cand> = (0..300).map(|i| cand(i, 10)).collect();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut rand = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut subset = |keep_pct: u64| -> Vec<Cand> {
            all.iter()
                .filter(|_| rand() % 100 < keep_pct)
                .map(|c| Cand {
                    url: c.url.clone(),
                    ..*c
                })
                .collect()
        };
        let mut worst = usize::MAX;
        for round in 0..200 {
            let a = select(subset(90), round % 7, false).working;
            let b = select(subset(90), round % 7, false).working;
            let common = latens::directory::intersect(&a, &b);
            worst = worst.min(common.len());
            assert!(
                latens::directory::acceptable(&a, &common),
                "{}",
                common.len()
            );
            assert!(
                latens::directory::acceptable(&b, &common),
                "{}",
                common.len()
            );
        }
        assert!(
            worst >= MAX_RELAYS * 2 / 3,
            "copertura minima {worst} su {MAX_RELAYS}"
        );
    }

    #[test]
    fn pochi_relay_nuovi_entrano_subito() {
        let mut cands: Vec<Cand> = (0..12).map(|i| cand(i, 10)).collect();
        cands.extend((12..16).map(|i| cand(i, 1)));
        let s = select(cands, 7, false);
        assert_eq!((s.working.len(), s.waiting), (16, 0));
    }

    #[test]
    fn tetti_per_rete_con_precedenza_a_chi_c_era_prima() {
        let mk = |c: u8, d: u8, age: u64| seen(format!("http://50.60.{c}.{d}:3340"), age);
        // Sei relay nella stessa /16 (tre /24 da due): ne passano quattro, e l'anziano
        // passa anche se il suo URL viene dopo in ordine alfabetico.
        let cands = vec![
            mk(1, 1, 0),
            mk(1, 2, 0),
            mk(2, 1, 0),
            mk(2, 2, 0),
            mk(3, 1, 0),
            mk(9, 9, 30),
        ];
        let s = select(cands, 7, false);
        assert_eq!(s.kept.len(), 4);
        assert_eq!(s.kept[0], "http://50.60.9.9:3340");
        // Più di due nella stessa /24: ne restano due.
        let same24: Vec<Cand> = (1..=5).map(|d| mk(7, d, 0)).collect();
        assert_eq!(select(same24, 7, false).kept.len(), 2);
        // Un relay onesto anziano non viene scalzato dalla sua /24 da relay arrivati dopo,
        // nemmeno quando sono anziani anche loro e hanno URL che vengono prima...
        let honest = "http://50.60.5.200:3340".to_string();
        let s = select(
            vec![mk(5, 200, 60), mk(5, 1, 20), mk(5, 2, 20), mk(5, 3, 20)],
            7,
            false,
        );
        assert_eq!(
            s.kept,
            vec![honest.clone(), "http://50.60.5.1:3340".to_string()]
        );
        // ...e dalla sua /16 nemmeno da quattro relay più giovani sparsi in altre /24.
        let mut all = vec![mk(5, 200, 60)];
        all.extend((10..14).map(|c| mk(c, 1, 20)));
        let s = select(all, 7, false);
        assert_eq!(s.kept.len(), 4);
        assert!(s.kept.contains(&honest));
        // Tra relay nuovi vale lo stesso: chi è arrivato prima (qui, il giorno prima)
        // tiene il posto.
        let s = select(
            vec![mk(6, 9, 2), mk(6, 1, 1), mk(6, 2, 1), mk(6, 3, 0)],
            7,
            false,
        );
        assert_eq!(s.kept[0], "http://50.60.6.9:3340");
        assert_eq!(s.kept.len(), 2);
    }

    #[test]
    fn anzianita_da_cio_che_si_e_visto_e_dai_relay_di_avvio() {
        let u = || "http://50.60.1.1:3340".to_string();
        let week = |t: u64| (t / WEEK) as u32;
        // Visto di persona da più di tre giorni: anziano.
        let c = standing(u(), T - 4 * DAY, None, false, T, PROBATION_SECS);
        assert!(c.senior);
        assert_eq!((c.week, c.day), ((T - 4 * DAY) / WEEK, (T - 4 * DAY) / DAY));
        // Visto un minuto fa (nodo appena installato) e nessuno ne dice nulla: nuovo.
        let c = standing(u(), T - 60, None, false, T, PROBATION_SECS);
        assert!(!c.senior);
        // Visto un minuto fa, ma un relay di avvio lo conosce da un mese: anziano, con la
        // precedenza della settimana in cui l'ha visto lui.
        let v = Vouch {
            senior: true,
            week: week(T - 30 * DAY),
        };
        let c = standing(u(), T - 60, Some(v), false, T, PROBATION_SECS);
        assert!(c.senior);
        assert_eq!(c.week, (T - 30 * DAY) / WEEK);
        // Il relay di avvio lo conosce da ieri: nuovo anche per lui.
        let v = Vouch {
            senior: false,
            week: week(T - DAY),
        };
        assert!(!standing(u(), T - 60, Some(v), false, T, PROBATION_SECS).senior);
        // Il relay di avvio l'ha visto dopo di noi: vale ciò che abbiamo visto noi.
        let c = standing(u(), T - 40 * DAY, Some(v), false, T, PROBATION_SECS);
        assert!(c.senior);
        assert_eq!(c.week, (T - 40 * DAY) / WEEK);
        // Un relay di avvio è anziano per definizione, e passa per primo.
        let c = standing(u(), T - 60, None, true, T, PROBATION_SECS);
        assert!(c.senior && c.week == 0);
    }

    #[test]
    fn seed_in_esadecimale_con_indirizzo_facoltativo() {
        let id = "ab".repeat(32);
        assert_eq!(parse_seed(&id).unwrap().node, [0xab; 32]);
        let s = parse_seed(&format!("{id}@http://203.0.113.9:3340")).unwrap();
        assert_eq!(s.addr.unwrap().port(), 3340);
        assert!(parse_seed("abc").is_none());
        assert!(parse_seed(&format!("{id}@http://192.168.1.1:3340")).is_none());
        assert_eq!(effective_seeds(false, &[id.clone(), id]).len(), 1);
    }

    /// L'app non deve uscire senza relay di avvio validi, in reti diverse: senza, un nodo
    /// nuovo dipende dal solo indice condiviso.
    #[test]
    fn relay_di_avvio_inclusi_validi() {
        let seeds = effective_seeds(true, &[]);
        assert_eq!(seeds.len(), LATENS_RELAY_SEEDS.len());
        assert!(seeds.len() >= 3);
        let nets: HashSet<String> = seeds
            .iter()
            .map(|s| wide_prefix(s.addr.expect("indirizzo").ip()))
            .collect();
        assert_eq!(nets.len(), seeds.len());
        for s in &seeds {
            assert!(ed25519_dalek::VerifyingKey::from_bytes(&s.node).is_ok_and(|k| !k.is_weak()));
        }
        // Le reti private non li ereditano.
        assert!(effective_seeds(false, &[]).is_empty());
    }

    fn id(n: u16) -> Bytes32 {
        let mut b = [0u8; 32];
        b[..2].copy_from_slice(&n.to_le_bytes());
        b
    }

    /// Voce già verificata, messa in rubrica senza passare dalla rete.
    fn known(st: &mut BookState, node: u16, url: &str, first_seen: u64, vouched: Option<Vouch>) {
        st.known.insert(
            (id(node), false),
            Known {
                node: id(node),
                net: wide_of(url).unwrap_or_default(),
                url: url.into(),
                announce: None,
                created: 100,
                first_seen,
                // Come un nodo appena installato: vale la parola dei relay di avvio.
                caught_up: true,
                vouched: vouched.map(|v| (id(200), v)).into_iter().collect(),
                last_ok: now(),
                heard: first_seen,
                check: Some(Check::new(true, 0, true)),
                card_at: None,
                card_tag: None,
                peers_at: None,
                peers_epoch: 0,
                record_at: None,
            },
        );
    }

    #[test]
    fn elenco_dei_pari_in_ordine_di_anzianita() {
        let book = RelayBook::new(vec![]);
        let t = now();
        {
            let mut st = book.state.lock().unwrap();
            known(&mut st, 1, "http://50.1.0.1:3340", t - 30 * DAY, None);
            known(&mut st, 2, "http://50.2.0.1:3340", t - 60 * DAY, None);
            known(&mut st, 3, "http://50.3.0.1:3340", t - 60, None);
            // Uno che non risponde più non si consiglia agli altri.
            known(&mut st, 4, "http://50.4.0.1:3340", t - 90 * DAY, None);
            st.known.get_mut(&(id(4), false)).unwrap().check = Some(Check::new(false, 1, true));
        }
        book.rebuild(t, false);
        let peers = book.peer_entries(true);
        assert_eq!(
            peers.iter().map(|p| p.node[0]).collect::<Vec<_>>(),
            vec![2, 1, 3]
        );
        assert_eq!((book.verified_len(), book.remembered_len()), (3, 4));
        // Un relay di avvio dice di ciascuno se è anziano, e solo la settimana in cui l'ha
        // visto la prima volta.
        assert_eq!(
            peers.iter().map(|p| p.senior).collect::<Vec<_>>(),
            vec![true, true, false]
        );
        assert_eq!(peers[0].week as u64, (t - 60 * DAY) / WEEK);
        // Gli altri relay danno solo identità e indirizzi, nello stesso ordine.
        let plain = book.peer_entries(false);
        assert_eq!(
            plain.iter().map(|p| p.node[0]).collect::<Vec<_>>(),
            vec![2, 1, 3]
        );
        assert!(plain.iter().all(|p| !p.senior && p.week == 0));
        assert_eq!(book.current().len(), 3);
    }

    #[test]
    fn nodo_nuovo_sotto_un_ondata_di_relay_nuovi() {
        let book = RelayBook::new(vec![]);
        book.set_seeds(vec![Seed {
            node: id(200),
            addr: None,
        }]);
        let t = now();
        let week = |t: u64| (t / WEEK) as u32;
        let honest: Vec<String> = (0..5).map(|i| format!("http://41.{i}.0.1:3340")).collect();
        {
            // Il nodo ha verificato tutti un minuto fa, per la prima volta.
            let mut st = book.state.lock().unwrap();
            st.voters.insert(id(200));
            let first = t - 60;
            known(&mut st, 200, "http://40.0.0.1:3340", first, None);
            // Cinque relay che il relay di avvio conosce da dieci giorni.
            let old = Vouch {
                senior: true,
                week: week(t - 10 * DAY),
            };
            for (i, url) in honest.iter().enumerate() {
                known(&mut st, i as u16, url, first, Some(old));
            }
            // Quaranta relay comparsi da poco: il relay di avvio non li ha ancora visti, o
            // li ha visti oggi.
            let new = Vouch {
                senior: false,
                week: week(t),
            };
            for i in 0..40u16 {
                let vouched = (i % 2 == 0).then_some(new);
                known(
                    &mut st,
                    100 + i,
                    &format!("http://42.{i}.0.1:3340"),
                    first,
                    vouched,
                );
            }
        }
        book.rebuild(t, false);
        // Sei anziani (il relay di avvio e i suoi cinque) e tre posti per i nuovi.
        let list = book.current();
        assert_eq!((list.len(), book.seniors(), book.waiting()), (9, 6, 37));
        assert!(honest.iter().all(|u| list.contains(u)));
        assert!(list.contains(&"http://40.0.0.1:3340".to_string()));
        assert_eq!(book.alarms().len(), 1, "ondata segnalata");
        // Lo stesso nodo senza relay di avvio non ha modo di distinguerli: per lui la rete
        // è appena nata e li usa tutti. È il limite dichiarato nel progetto, e il motivo
        // per cui l'app deve avere dei relay di avvio inclusi.
        book.set_seeds(vec![]);
        book.rebuild(t, false);
        assert_eq!(
            (book.current().len(), book.seniors(), book.waiting()),
            (46, 0, 0)
        );
    }

    #[test]
    fn la_parola_dei_relay_di_avvio_non_vale_per_chi_era_in_rete() {
        // Un relay di avvio (compromesso) dice anziani quaranta relay appena comparsi.
        let t = now();
        let lie = Vouch {
            senior: true,
            week: 1,
        };
        let book = |caught_up: bool| {
            let book = RelayBook::new(vec![]);
            book.set_seeds(vec![Seed {
                node: id(200),
                addr: None,
            }]);
            {
                let mut st = book.state.lock().unwrap();
                st.voters.insert(id(200));
                // Il nodo conosce da un mese il relay di avvio e altri cinque relay.
                for i in 0..5u16 {
                    known(
                        &mut st,
                        i,
                        &format!("http://41.{i}.0.1:3340"),
                        t - 30 * DAY,
                        None,
                    );
                }
                known(&mut st, 200, "http://40.0.0.1:3340", t - 30 * DAY, None);
                for i in 100..140u16 {
                    known(
                        &mut st,
                        i,
                        &format!("http://42.{i}.0.1:3340"),
                        t - 60,
                        Some(lie),
                    );
                    st.known.get_mut(&(id(i), false)).unwrap().caught_up = caught_up;
                }
            }
            book.rebuild(t, false);
            book
        };
        // Un nodo che era in rete li ha visti nascere: per lui sono nuovi, tre posti su nove.
        let watching = book(false);
        assert_eq!((watching.seniors(), watching.current().len()), (6, 9));
        assert_eq!(watching.waiting(), 37);
        // Un nodo appena installato o appena tornato non può saperlo e si fida.
        let fresh = book(true);
        assert_eq!((fresh.seniors(), fresh.waiting()), (46, 0));
    }

    #[test]
    fn mettersi_in_pari_alla_nascita_e_al_ritorno() {
        let t = now();
        let book = RelayBook::new(vec![]);
        let add = |n: u16, at: u64| {
            let mut st = book.state.lock().unwrap();
            known(&mut st, n, &format!("http://43.{n}.0.1:3340"), at, None);
            st.known.get_mut(&(id(n), false)).unwrap().caught_up = false;
        };
        let caught = |n: u16| book.state.lock().unwrap().known[&(id(n), false)].caught_up;
        // Rubrica appena nata: il primo relay è incontrato mettendosi in pari...
        add(1, t);
        book.rebuild(t, false);
        assert!(caught(1));
        // ...e così quelli delle prime ore, a nodo sempre acceso.
        let mut now_t = t;
        for _ in 0..5 {
            now_t += 1800;
            book.rebuild(now_t, false);
        }
        add(2, now_t);
        book.rebuild(now_t, false);
        assert!(caught(2));
        // Dopo sei ore il nodo guarda da sé: un relay nuovo è nuovo.
        for _ in 0..10 {
            now_t += 1800;
            book.rebuild(now_t, false);
        }
        add(3, now_t);
        book.rebuild(now_t, false);
        assert!(!caught(3));
        // I giri senza linea non contano come "guardare"...
        for _ in 0..4 {
            now_t += 1800;
            book.rebuild(now_t, true);
        }
        // ...quindi al ritorno, dopo due ore, il nodo si rimette in pari.
        add(4, now_t);
        book.rebuild(now_t, false);
        assert!(caught(4));
        assert!(caught(1) && !caught(3));
    }

    /// Rubrica con `n` relay anziani, ognuno in una rete sua.
    fn big_book(n: u16, t: u64) -> Arc<RelayBook> {
        let book = RelayBook::new(vec![]);
        {
            let mut st = book.state.lock().unwrap();
            for i in 0..n {
                let url = format!("http://{}.{}.0.1:3340", 60 + i / 200, i % 200);
                known(&mut st, i, &url, t - (10 + i as u64 % 50) * DAY, None);
            }
        }
        book.rebuild(t, false);
        book
    }

    #[test]
    fn con_molti_relay_la_lista_cambia_a_ogni_turno_per_tutti_insieme() {
        let t = now();
        let book = big_book(300, t);
        let now_list = book.current();
        assert_eq!(now_list.len(), latens::directory::MAX_RELAYS);
        assert_eq!((book.seniors(), book.waiting()), (300, 0));
        // Il turno dopo, senza che la rubrica abbia fatto un altro giro: un'altra lista,
        // la stessa che calcolerebbe chiunque conosca gli stessi relay.
        let mut st = book.state.lock().unwrap();
        let next = st.working_epoch + 1;
        st.set_epoch(next);
        assert_eq!(st.working.len(), latens::directory::MAX_RELAYS);
        assert_ne!(st.working, now_list);
        let all: Vec<String> = st.pool_seniors.clone();
        assert_eq!(st.working, normalize_relays_at(&all, next));
        // `current()` si accorge da sola che il turno è cambiato.
        st.working_epoch = 1;
        drop(st);
        assert_eq!(book.current(), now_list);
        // Il cambio di turno non è un allarme: i relay conosciuti sono gli stessi.
        book.state.lock().unwrap().baseline.as_mut().unwrap().0 = t - 2 * ALARM_WINDOW_SECS;
        book.rebuild(t, false);
        assert!(book.alarms().is_empty());
    }

    #[test]
    fn dall_elenco_di_un_relay_di_avvio_la_stessa_lista_di_tutti() {
        // Più relay di quanti un elenco ne contenga: in testa all'elenco c'è la lista di
        // lavoro del turno, quindi chi conosce solo quell'elenco arriva alla stessa lista.
        let t = now();
        let seed_book = big_book(600, t);
        let list = seed_book.peer_entries(true);
        assert_eq!(list.len(), MAX_PEERS);
        let working = seed_book.current();
        for p in list.iter().take(working.len()) {
            assert!(working.contains(&format!("http://{}", p.addr)));
        }
        let fresh = RelayBook::new(vec![]);
        fresh.set_seeds(vec![Seed {
            node: id(200),
            addr: None,
        }]);
        {
            // Il nodo nuovo ha appena verificato i relay dell'elenco: per lui sono anziani
            // perché lo dice il relay di avvio.
            let mut st = fresh.state.lock().unwrap();
            st.voters.insert(id(200));
            for (i, p) in list.iter().enumerate() {
                let url = format!("http://{}", p.addr);
                known(&mut st, i as u16, &url, t - 30, Some(vouch_of(p)));
            }
        }
        fresh.rebuild(t, false);
        assert_eq!(fresh.seniors(), MAX_PEERS);
        assert_eq!(fresh.current(), working);
    }

    #[test]
    fn allarmi() {
        let t = now();
        let hour_ago = |book: &RelayBook| {
            book.state.lock().unwrap().baseline.as_mut().unwrap().0 = t - 2 * ALARM_WINDOW_SECS;
        };
        let flood = |book: &RelayBook| {
            let mut st = book.state.lock().unwrap();
            for i in 100..140u16 {
                known(&mut st, i, &format!("http://90.{i}.0.1:3340"), t - 60, None);
            }
        };
        // Otto relay anziani; poi ne spariscono cinque insieme.
        let book = big_book(8, t);
        assert!(book.alarms().is_empty());
        hour_ago(&book);
        for i in 0..5 {
            book.state
                .lock()
                .unwrap()
                .known
                .get_mut(&(id(i), false))
                .unwrap()
                .check = Some(Check::new(false, 1, true));
        }
        book.rebuild(t, false);
        assert_eq!(book.alarms().len(), 1);
        assert_eq!(
            book.state
                .lock()
                .unwrap()
                .alarm_changed
                .map(|a| (a.1, a.2, a.3)),
            Some((0, 5, 3))
        );
        // Se è la nostra linea a essere caduta non è un allarme.
        let book = big_book(8, t);
        hour_ago(&book);
        for k in book.state.lock().unwrap().known.values_mut() {
            k.check = Some(Check::new(false, 1, true));
        }
        book.rebuild(t, true);
        assert!(book.alarms().is_empty());
        // Un'ondata di relay nuovi: un solo avviso, quello dell'ondata.
        let book = big_book(8, t);
        hour_ago(&book);
        flood(&book);
        book.rebuild(t, false);
        assert_eq!((book.seniors(), book.waiting()), (8, 36));
        assert_eq!(book.current().len(), 12);
        let st = book.state.lock().unwrap();
        assert!(st.alarm_flood.is_some() && st.alarm_changed.is_none());
        drop(st);
        // In una rete appena nata (nessun anziano) la quota non c'è: avvisa il cambiamento.
        let book = RelayBook::new(vec![]);
        {
            let mut st = book.state.lock().unwrap();
            for i in 0..4u16 {
                known(&mut st, i, &format!("http://91.{i}.0.1:3340"), t - 60, None);
            }
        }
        book.rebuild(t, false);
        hour_ago(&book);
        flood(&book);
        book.rebuild(t, false);
        // Una rubrica nata da poco sta ancora scoprendo la rete: nessun avviso.
        assert!(book.alarms().is_empty());
        let mut st = book.state.lock().unwrap();
        st.born = t - 2 * ALARM_NEW_BOOK_SECS;
        st.baseline.as_mut().unwrap().1.truncate(4);
        st.baseline.as_mut().unwrap().0 = t - 2 * ALARM_WINDOW_SECS;
        drop(st);
        book.rebuild(t, false);
        let st = book.state.lock().unwrap();
        assert!(st.alarm_flood.is_none());
        let (added, removed, total) = st.alarm_changed.map(|a| (a.1, a.2, a.3)).unwrap();
        assert_eq!((added, removed, total), (40, 0, 44));
    }

    #[test]
    fn cambio_di_rete_azzera_l_anzianita() {
        let dir = tempfile::tempdir().unwrap();
        let id = crate::relays::PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        let t = now();
        let signed = |url: &str, created: u64| {
            let mut a = RelayAnnounce {
                version: latens::directory::DIRECTORY_VERSION,
                url: url.into(),
                limit_mbit: 0,
                probe_route: vec![],
                issuer_keys: vec![],
                created,
                node: id.public(),
                id_pow: id.pow(),
                signature: vec![],
            };
            a.signature = id.sign(&a.signing_bytes());
            a
        };
        let key = (id.public(), false);
        let vouch = Vouch {
            senior: true,
            week: 7,
        };
        let mut st = BookState::default();
        st.absorb(signed("http://50.60.1.1:3340", t - 300), t, false);
        {
            let k = st.known.get_mut(&key).unwrap();
            assert_eq!((k.first_seen, k.last_ok), (0, 0));
            // Verificato dieci giorni fa, attestato da un relay di avvio.
            k.first_seen = t - 10 * DAY;
            k.last_ok = t;
            k.vouched = vec![([9; 32], vouch)];
            k.check = Some(Check::new(true, 0, true));
        }
        // Nuovo indirizzo nella stessa /16: va riprovato, ma l'anzianità resta.
        st.absorb(signed("http://50.60.200.7:3340", t - 200), t, false);
        let k = &st.known[&key];
        assert_eq!(k.url, "http://50.60.200.7:3340");
        assert!(k.check.is_none());
        assert_eq!(
            (k.first_seen, k.vouched.clone()),
            (t - 10 * DAY, vec![([9; 32], vouch)])
        );
        // Un annuncio più vecchio (replica) non riporta indietro l'indirizzo.
        st.absorb(signed("http://50.60.1.1:3340", t - 300), t, false);
        assert_eq!(st.known[&key].url, "http://50.60.200.7:3340");
        // Nuovo indirizzo in un'altra /16: l'anzianità riparte da zero.
        st.absorb(signed("http://50.61.1.1:3340", t - 100), t, false);
        let k = &st.known[&key];
        assert_eq!(k.url, "http://50.61.1.1:3340");
        assert_eq!((k.first_seen, k.vouched.clone()), (0, vec![]));
        assert_eq!(st.known.len(), 1);
    }

    #[test]
    fn un_indirizzo_solo_non_riempie_la_rubrica() {
        let dir = tempfile::tempdir().unwrap();
        let t = now();
        let signed = |id: &crate::relays::PowIdentity, url: &str| {
            let mut a = RelayAnnounce {
                version: latens::directory::DIRECTORY_VERSION,
                url: url.into(),
                limit_mbit: 0,
                probe_route: vec![],
                issuer_keys: vec![],
                created: t,
                node: id.public(),
                id_pow: id.pow(),
                signature: vec![],
            };
            a.signature = id.sign(&a.signing_bytes());
            a
        };
        let newcomer = crate::relays::PowIdentity::load_or_create(dir.path(), "relay").unwrap();
        // Una rete larga già piena di voci verificate: l'annuncio di un'identità nuova in
        // quella rete non entra, in un'altra rete sì.
        let mut st = BookState::default();
        for i in 0..KNOWN_PER_WIDE as u16 {
            known(
                &mut st,
                i,
                &format!("http://50.60.{i}.1:{}", 2000 + i),
                t - 60,
                None,
            );
        }
        st.absorb(signed(&newcomer, "http://50.60.99.1:3340"), t, false);
        assert_eq!(st.known.len(), KNOWN_PER_WIDE);
        st.absorb(signed(&newcomer, "http://50.61.99.1:3340"), t, false);
        assert_eq!(st.known.len(), KNOWN_PER_WIDE + 1);
        // Rete piena di voci mai verificate (annunci di chiunque): esce la più vecchia e
        // l'annuncio nuovo entra.
        let mut st = BookState::default();
        for i in 0..KNOWN_PER_WIDE as u16 {
            known(&mut st, i, &format!("http://50.60.{i}.1:3340"), 0, None);
            let k = st.known.get_mut(&(id(i), false)).unwrap();
            k.last_ok = 0;
            k.heard = t - 1000 + i as u64;
            k.check = None;
        }
        st.absorb(signed(&newcomer, "http://50.60.99.1:3340"), t, false);
        assert_eq!(st.known.len(), KNOWN_PER_WIDE);
        assert!(st.known.contains_key(&(newcomer.public(), false)));
        assert!(!st.known.contains_key(&(id(0), false)));
    }

    #[test]
    fn serve_la_maggioranza_dei_relay_di_avvio() {
        let v = |senior, week| Vouch { senior, week };
        let voters: HashSet<Bytes32> = (1..=3).map(id).collect();
        // Uno su tre mente: né l'anzianità né la settimana passano.
        let one: Votes = vec![(id(1), v(true, 1))];
        assert_eq!(verdict(&one, &voters), None);
        let one: Votes = vec![
            (id(1), v(true, 1)),
            (id(2), v(false, 90)),
            (id(3), v(false, 91)),
        ];
        assert_eq!(verdict(&one, &voters), Some(v(false, 90)));
        // Due su tre concordano.
        let two: Votes = vec![(id(1), v(true, 50)), (id(2), v(true, 60))];
        assert_eq!(verdict(&two, &voters), Some(v(true, 60)));
        // Chi non è tra quelli consultati non vota, e due su quattro non bastano.
        let alien: Votes = vec![(id(1), v(true, 1)), (id(9), v(true, 1))];
        assert_eq!(verdict(&alien, &voters), None);
        let four: HashSet<Bytes32> = (1..=4).map(id).collect();
        assert_eq!(verdict(&two, &four), None);
        // Con un solo relay di avvio decide lui; con nessuno, nessuno.
        assert_eq!(verdict(&one, &HashSet::from([id(1)])), Some(v(true, 1)));
        assert_eq!(verdict(&one, &HashSet::new()), None);
        // La parola nuova di un relay di avvio sostituisce la sua vecchia.
        let mut votes = two.clone();
        assert!(add_vote(&mut votes, id(2), v(false, 60)));
        assert!(!add_vote(&mut votes, id(2), v(false, 60)));
        assert_eq!(votes.len(), 2);
    }

    #[test]
    fn con_migliaia_di_relay_di_avvio_se_ne_consultano_pochi() {
        let seeds: Vec<Seed> = (0..5000u16)
            .map(|i| Seed {
                node: id(i),
                addr: format!("{}.{}.{}.1:3340", 60 + i % 5, i / 5 % 200, i / 1000)
                    .parse()
                    .ok(),
            })
            .collect();
        let none = HashSet::new();
        let a = choose_seeds(&seeds, &[], &none);
        assert_eq!(a.len(), ACTIVE_SEEDS);
        let nets: HashSet<String> = a
            .iter()
            .map(|s| wide_prefix(s.addr.unwrap().ip()))
            .collect();
        assert_eq!(nets.len(), ACTIVE_SEEDS);
        // Sempre gli stessi finché ci sono; un altro nodo ne sceglie altri.
        let keep: Vec<Bytes32> = a.iter().map(|s| s.node).collect();
        assert_eq!(choose_seeds(&seeds, &keep, &none), a);
        assert_ne!(choose_seeds(&seeds, &[], &none), a);
        // Mille voci in una sola rete larga valgono per una.
        let same: Vec<Seed> = (0..1000u16)
            .map(|i| Seed {
                node: id(i),
                addr: format!("60.1.{}.{}:3340", i / 250, i % 250 + 1)
                    .parse()
                    .ok(),
            })
            .collect();
        assert_eq!(choose_seeds(&same, &[], &none).len(), 1);

        // Chi non risponde viene sostituito, chi risponde resta.
        let book = RelayBook::new(vec![]);
        book.set_seeds(seeds);
        let good = {
            let mut st = book.state.lock().unwrap();
            let s = st.active[0].clone();
            let n = u16::from_le_bytes([s.node[0], s.node[1]]);
            known(
                &mut st,
                n,
                &format!("http://{}", s.addr.unwrap()),
                now(),
                None,
            );
            s
        };
        let before = book.state.lock().unwrap().active.clone();
        for _ in 0..3 {
            book.state.lock().unwrap().seeds_at = None;
            book.plan_lookups();
        }
        let after = book.state.lock().unwrap().active.clone();
        assert_eq!(after.len(), ACTIVE_SEEDS);
        assert!(after.contains(&good));
        assert_eq!(after.iter().filter(|s| before.contains(s)).count(), 1);
    }

    #[test]
    fn coda_dei_suggerimenti_piena() {
        let mut st = BookState::default();
        let addr = |i: usize| -> SocketAddr {
            format!("60.{}.{}.1:3340", i / 250, i % 250)
                .parse()
                .unwrap()
        };
        let v = |week| ([8; 32], Vouch { senior: true, week });
        for i in 0..MAX_HINTS {
            assert!(st.add_hint([1; 32], addr(i), false, None));
        }
        // Piena di suggerimenti ancora da provare: uno qualunque in più non entra...
        assert!(!st.add_hint([2; 32], addr(MAX_HINTS), false, None));
        // ...quello di un relay di avvio sì, e non esce più per far posto ad altri.
        assert!(st.add_hint([3; 32], addr(MAX_HINTS + 1), true, Some(v(5))));
        assert_eq!(st.hints.len(), MAX_HINTS);
        // Appena uno fallisce, è lui a far posto.
        st.hints[7].tries = 2;
        let failed = st.hints[7].addr;
        assert!(st.add_hint([2; 32], addr(MAX_HINTS), false, None));
        assert!(st.hints.iter().all(|h| h.addr != failed));
        assert!(st
            .hints
            .iter()
            .any(|h| h.trusted && h.vouched == vec![v(5)]));
        // Lo stesso suggerimento ripetuto da un relay di avvio diventa fidato.
        assert!(!st.add_hint([2; 32], addr(MAX_HINTS), true, Some(v(9))));
        let h = st.hints.iter().find(|h| h.node == [2; 32]).unwrap();
        assert!(h.trusted && h.vouched == vec![v(9)]);
    }
}
