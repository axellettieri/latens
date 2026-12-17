"""Parametri del modello, con la fonte di ciascuno.

Tre tipi di valore:
- CODICE: costanti prese dal codice di Latens 0.2.0 (file e riga indicati). Se il codice
  cambia, vanno aggiornate qui.
- MISURA: dati di reti reali (articoli citati in docs/simulazione/FONTI.md).
- STIMA: valori ragionevoli senza una fonte precisa, da tarare con il banco di prova
  (sim/testbed) o da esplorare con l'analisi di sensibilità.
"""

from dataclasses import dataclass, field, asdict, replace

DAY = 86400
HOUR = 3600
MINUTE = 60


@dataclass
class Params:
    # ---------------------------------------------------------------- scenario
    users: int = 10_000            # utenti finali a regime
    days: float = 30.0             # durata simulata (30 = si vede la scadenza dei pubblicatori)
    step: int = MINUTE             # passo dell'orologio simulato, secondi
    seed: int = 1
    # Crescita: all'inizio c'è questa frazione degli utenti, il resto arriva in modo lineare
    # entro growth_days. 1.0 = rete già piena dal primo minuto.
    initial_fraction: float = 1.0
    growth_days: float = 0.0
    # Ondata dopo un post: al giorno flash_day arrivano flash_users utenti in flash_hours ore.
    flash_day: float = -1.0
    flash_users: int = 0
    flash_hours: float = 6.0

    # ---------------------------------------------------------------- utenti (MISURA/STIMA)
    # Quota di chi condivide almeno un file. Gnutella 2000 (Adar e Huberman): ~70% non
    # condivide nulla.
    sharer_fraction: float = 0.30
    # Nodi sempre accesi (server, VPS, NAS). STIMA: 2–5%.
    always_on_fraction: float = 0.03
    # Raggiungibili dall'esterno (porta aperta, UPnP, IP pubblico). IPv6 e IPFS (Trautwein et
    # al. 2022): circa la metà dei nodi sta dietro NAT.
    reachable_fraction: float = 0.45
    # Sessioni: Weibull (Stutzbach e Rejaie 2006: Weibull o log-normale). Scala in ore e
    # forma (<1 = molte sessioni brevi, poche lunghissime). IPFS 2022: 87,6% sotto le 8 ore.
    session_scale_h: float = 3.0
    session_shape: float = 0.55
    # Pause tra una sessione e l'altra (log-normale): mediana in ore e dispersione.
    offline_median_h: float = 14.0
    offline_sigma: float = 1.2
    # Andamento giornaliero: ampiezza della modulazione degli arrivi (0 = piatto). Mainline
    # DHT 2013: escursione giornaliera di oltre un terzo dei nodi contemporanei.
    diurnal_amplitude: float = 0.6
    # Fusi orari: quota di utenti per scarto da UTC (lancio dall'Italia: soprattutto +1).
    timezones: dict = field(default_factory=lambda: {1: 0.75, 0: 0.08, 2: 0.07, -5: 0.06, 8: 0.04})

    # ---------------------------------------------------------------- contenuti (MISURA/STIMA)
    # File per chi condivide: log-normale (eDonkey, Kazaa: da decine a centinaia, coda lunga).
    files_median: float = 60.0
    files_sigma: float = 1.3
    files_max: int = 50_000        # CODICE catalog_db.rs MAX_SOURCES_PER_PUBLISHER
    # Nuove release al giorno per chi condivide (aggiunte al suo registro).
    adds_per_sharer_day: float = 0.5
    removes_per_sharer_day: float = 0.1
    # Popolarità: Mandelbrot-Zipf (Saleh e Hefeeda 2006) con "scarica al massimo una volta"
    # (Gummadi et al. 2003).
    zipf_alpha: float = 0.8
    zipf_q: float = 50.0
    # Copie: quota di download che restano condivisi da chi li ha scaricati (se condivide).
    keep_sharing: float = 0.7
    # Dimensioni (MB): miscela di piccoli (musica, documenti), medi (video), grandi (ISO,
    # cartelle). BitTorrent 2004: mediana sopra i 600 MB.
    size_mix: dict = field(default_factory=lambda: {
        "piccolo": (0.45, 6.0, 1.0),     # (quota, mediana MB, sigma log-normale)
        "medio": (0.40, 900.0, 0.8),
        "grande": (0.15, 4500.0, 0.6),
    })
    # Ricerche e download per utente acceso all'ora.
    searches_per_hour: float = 1.0
    downloads_per_hour: float = 0.3

    # ---------------------------------------------------------------- banda (MISURA)
    # Classi di connessione: (quota, download Mbit/s, upload Mbit/s). Ookla gen. 2025: mediana
    # fissa mondiale 97,6/52,8; Italia (SpeedOf.Me 2026) 50/20; FWA e rame più lenti.
    bandwidth: dict = field(default_factory=lambda: {
        "fibra": (0.35, 500.0, 200.0),
        "fttc": (0.30, 80.0, 20.0),
        "fwa": (0.15, 150.0, 30.0),
        "mobile": (0.15, 60.0, 15.0),
        "server": (0.05, 1000.0, 1000.0),
    })

    # ---------------------------------------------------------------- Latens (CODICE)
    head_groups: int = 64          # heads.rs HEAD_GROUPS
    head_shards: int = 8           # heads.rs HEAD_SHARDS
    head_slots: int = 64           # heads.rs HEAD_SLOTS
    head_max_age: int = 7 * DAY    # heads.rs HEAD_MAX_AGE_SECS
    heartbeat: int = 3 * HOUR      # heads.rs HEARTBEAT_SECS
    sync_every: int = 10 * MINUTE  # feed_sync.rs SYNC_EVERY
    sync_budget: int = 8 * MINUTE  # feed_sync.rs SYNC_BUDGET
    fetch_parallel: int = 4        # feed_sync.rs FETCH_PARALLEL
    publisher_expiry: int = 30 * DAY  # feed_sync.rs PUBLISHER_EXPIRY_SECS
    liveness: int = 6 * HOUR       # catalog_db.rs LIVENESS_SECS
    new_publisher_cap: int = 1000  # catalog_db.rs MAX_SOURCES_NEW_PUBLISHER
    request_buckets: int = 64      # proto.rs REQUEST_BUCKETS
    request_slots: int = 64        # proto.rs REQUEST_SLOTS
    request_max_age: int = 180     # session.rs REQUEST_MAX_AGE
    dir_shards: int = 16           # directory.rs DIRECTORY_SHARDS
    dir_slots: int = 64            # directory.rs DIRECTORY_SLOTS
    announce_every: int = 10 * MINUTE  # directory.rs ANNOUNCE_EVERY_SECS
    relay_client_mbit: float = 8.0  # limite per client predefinito del relay integrato
    max_sources: int = 4           # config.rs max_sources predefinito
    entry_bytes: int = 150         # voce media di un registro codificata (nome ~60 B + hash)
    db_bytes_per_source: int = 120  # misura del catalogo (fase 12, sezione 7)
    catalog_share: float = 0.25    # config.rs CATALOG_SHARE
    disk_free_gb_median: float = 200.0  # STIMA: spazio libero mediano dei nodi
    # Osservazione delle tabelle delle richieste: oltre public_watch_limit osservatori per
    # record Veilid ricade sul controllo periodico (control.rs watch_bucket).
    public_watch_limit: int = 32   # veilid-core 0.6 VeilidConfigDHT public_watch_limit

    # ---------------------------------------------------------------- Veilid (CODICE/STIMA)
    set_count: int = 3             # control.rs PRIVATE_SET_VALUE_COUNT
    get_count: int = 2             # control.rs PRIVATE_GET_VALUE_COUNT
    route_hops: int = 1            # veilid-core default_route_hop_count (instradamento sicuro)
    msg_overhead: int = 450        # STIMA: busta, firme e cifratura di un messaggio RPC, byte
    head_bytes: int = 320          # testa sigillata (testa ~250 B + nonce e tag)
    inspect_bytes: int = 600       # risposta di un inspect su 64 caselle (numeri di sequenza)
    peers_target: int = 40         # STIMA: pari tenuti nella tabella di instradamento
    ping_interval: float = 60.0    # veilid: 10 s all'inizio, poi fino a 120 s
    ping_bytes: int = 350
    route_tests_per_min: float = 24.0  # 4 route di fondo, test ogni 10 s (route_spec_store)
    # Traffico di base non spiegato dai conti sopra, byte/s per nodo. MISURA: 8–30 GB/giorno
    # per nodo con 7 nodi. Si tara con il banco di prova; 0 = solo il modello esplicito.
    veilid_base_bps: float = 0.0
    # Come cresce il traffico di base con la rete: "costante", "pari" (∝ pari) o "rete" (∝ N).
    veilid_base_scaling: str = "costante"

    # ---------------------------------------------------------------- attacchi
    vandals: int = 0               # nodi che sovrascrivono caselle delle teste con spazzatura
    vandal_writes_per_min: float = 10.0
    sybils: int = 0                # pseudonimi falsi che occupano caselle con teste valide
    eclipse_groups: int = 0        # gruppi delle teste i cui record sono trattenuti da chi li ospita
    ghost_publishers: int = 0      # pseudonimi che annunciano release ma non le servono

    def scaled(self, **kw):
        return replace(self, **kw)

    def as_dict(self):
        return asdict(self)


# Scenari con nome: punti di partenza per le prove e per i confronti nel rapporto.
SCENARI = {
    "rete_attuale": dict(users=7, always_on_fraction=0.7, reachable_fraction=1.0,
                         sharer_fraction=0.6, days=3),
    "piccola": dict(users=100),
    "media": dict(users=1_000),
    "grande": dict(users=10_000),
    "molto_grande": dict(users=100_000, days=14),
    "enorme": dict(users=1_000_000, days=7),
    "crescita": dict(users=20_000, initial_fraction=0.02, growth_days=25),
    "ondata": dict(users=5_000, flash_day=10, flash_users=20_000, flash_hours=8),
    "vandalo": dict(users=10_000, vandals=1, vandal_writes_per_min=30),
    "vandali_molti": dict(users=10_000, vandals=50, vandal_writes_per_min=30),
    "sybil": dict(users=10_000, sybils=40_000),
    "eclissi": dict(users=10_000, eclipse_groups=8),
    "fantasmi": dict(users=10_000, ghost_publishers=2_000),
    "pochi_attivi": dict(users=10_000, reachable_fraction=0.1, always_on_fraction=0.005),
    "molti_attivi": dict(users=10_000, reachable_fraction=0.8, always_on_fraction=0.1),
}

# Variabili dell'analisi di sensibilità: (nome, minimo, massimo, scala log?).
SENSIBILITA = [
    ("users", 100, 200_000, True),
    ("sharer_fraction", 0.1, 0.6, False),
    ("always_on_fraction", 0.005, 0.15, True),
    ("reachable_fraction", 0.1, 0.9, False),
    ("session_scale_h", 0.5, 12.0, True),
    ("files_median", 10.0, 500.0, True),
    ("downloads_per_hour", 0.05, 2.0, True),
    ("vandals", 0, 50, False),
    ("sybils", 0, 50_000, False),
]
