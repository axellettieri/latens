#![recursion_limit = "256"]
//! La rubrica dei relay sotto attacco (vedi `docs/progetto-rubrica-relay.md`): relay veri su
//! 127.0.0.1, rete dei messaggi in memoria.

use std::sync::{Arc, OnceLock};

use latens::directory::{canonical, directory_keys, RelayAnnounce, RelayCard, DIRECTORY_SLOTS};
use latens::proto::encode;
use latens_node::control::{Control, MemControl};
use latens_node::credits::{Issuer, Wallet};
use latens_node::data::{self, RelayHandle, RelayLimits, RelayPages, RelaySigner};
use latens_node::relay_book::{IndexEntry, RelayBook, Seed};
use latens_node::relays::{self, PowIdentity, RelayPublisher};
use latens_node::shards::shard_seed;

const DAY: u64 = 86_400;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Identità di relay con la prova di lavoro già fatta: si calcolano una volta e restano su
/// disco per le esecuzioni successive.
async fn identity(i: usize) -> Arc<PowIdentity> {
    static IDS: OnceLock<Vec<Arc<PowIdentity>>> = OnceLock::new();
    tokio::task::spawn_blocking(move || {
        IDS.get_or_init(|| {
            let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rubrica-identita");
            let threads: Vec<_> = (0..8)
                .map(|i| {
                    let dir = dir.clone();
                    std::thread::spawn(move || {
                        Arc::new(PowIdentity::load_or_create(&dir, &format!("relay-{i}")).unwrap())
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        })[i]
            .clone()
    })
    .await
    .unwrap()
}

/// Un relay con la sua cartella dati, le sue pagine e la sua rubrica.
struct Relay {
    id: Arc<PowIdentity>,
    url: String,
    pages: Arc<RelayPages>,
    publisher: RelayPublisher,
    book: Arc<RelayBook>,
    handle: Option<RelayHandle>,
    dir: tempfile::TempDir,
}

impl Relay {
    async fn start(id: Arc<PowIdentity>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pages: Arc<RelayPages> = Arc::default();
        let (handle, url) = spawn(&id, &pages).await;
        let publisher = RelayPublisher::new(id.clone(), pages.clone());
        let book = RelayBook::open(vec![], vec![], dir.path());
        Self {
            id,
            url,
            pages,
            publisher,
            book,
            handle: Some(handle),
            dir,
        }
    }

    /// Firma l'annuncio corrente e lo mette sulla pagina del relay.
    fn sign(&self, probe_route: &[u8]) -> RelayAnnounce {
        self.publisher
            .prepare(std::slice::from_ref(&self.url), 0, probe_route, &[])
            .remove(0)
    }

    /// Pagina, record di proprietà e indice (dopo aver visto che nell'indice non c'è).
    async fn publish(&self, control: &Control) {
        self.sign(&[]);
        let _ = self.book.refresh(control).await;
        self.publisher.publish(control, &self.book).await.unwrap();
    }

    fn seed(&self) -> Seed {
        Seed {
            node: self.id.public(),
            addr: Some(relays::relay_socket(&self.url).unwrap()),
        }
    }

    async fn stop(&mut self) {
        if let Some(h) = self.handle.take() {
            h.shutdown().await;
        }
    }
}

async fn spawn(id: &Arc<PowIdentity>, pages: &Arc<RelayPages>) -> (RelayHandle, String) {
    let signer = RelaySigner::new(id.clone());
    let limits = RelayLimits {
        signer: Some(signer),
        pages: Some(pages.clone()),
        ..Default::default()
    };
    let (handle, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], limits)
        .await
        .unwrap();
    (handle, canonical(url.as_str()))
}

/// Il vandalo: riempie tutte le caselle dell'indice condiviso (due record) di byte suoi.
async fn vandalize(control: &Control) {
    let keys = directory_keys();
    for shard in 0..2 {
        for slot in 0..DIRECTORY_SLOTS {
            control
                .write_slot(
                    &shard_seed(&keys.owner_seed, shard),
                    DIRECTORY_SLOTS,
                    slot,
                    vec![0xAA; 300],
                )
                .await
                .unwrap();
        }
    }
}

/// Un giro di rubrica come se fossero scadute tutte le attese.
async fn round(book: &RelayBook, control: &Control) {
    book.expire_waits_for_test();
    // L'errore riguarda solo l'indice (illeggibile o vandalizzato): il giro si fa comunque.
    let _ = book.refresh(control).await;
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

/// Il caso della revisione di sicurezza: l'attaccante cancella dall'indice gli annunci degli
/// altri, mette in rete relay suoi, e resta l'unico a comparire nell'indice. Fino alla 0.2.3
/// al giro successivo ogni nodo aveva in rubrica solo i relay dell'attaccante.
#[tokio::test(flavor = "multi_thread")]
async fn il_vandalo_dell_indice_non_conquista_la_rubrica() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());

    // Quattro relay onesti in servizio da dieci giorni, che si conoscono tra loro.
    let mut honest = Vec::new();
    for i in 0..4 {
        honest.push(Relay::start(identity(i).await).await);
    }
    // Il primo è il relay di avvio della rete: lo è per tutti, lui compreso (è così che sa
    // di dover dire, nel suo elenco dei pari, da quanto conosce gli altri relay).
    let seed = honest[0].seed();
    for r in &honest {
        r.book.set_seeds(vec![seed.clone()]);
        r.publish(&control).await;
    }
    for r in &honest {
        r.book.refresh(&control).await.unwrap();
        r.book.age_for_test(10 * DAY);
        r.publisher.update_peers(&r.book);
    }
    // Solo il relay di avvio attesta l'anzianità; gli altri danno identità e indirizzi.
    assert!(honest[0].book.peer_entries(true).iter().all(|p| p.senior));
    let served = |r: &Relay| {
        let raw = r.pages.peers.lock().unwrap().clone();
        latens::proto::decode::<latens::directory::PeerList>(&raw).unwrap()
    };
    assert_eq!(served(&honest[0]).peers.len(), 4);
    assert!(served(&honest[0])
        .peers
        .iter()
        .all(|p| p.senior && p.week > 0));
    assert!(served(&honest[1])
        .peers
        .iter()
        .all(|p| !p.senior && p.week == 0));
    let honest_urls = sorted(honest.iter().map(|r| r.url.clone()).collect());

    // Un nodo acceso da dieci giorni.
    let old_dir = tempfile::tempdir().unwrap();
    let old = RelayBook::open(vec![], vec![], old_dir.path());
    old.refresh(&control).await.unwrap();
    old.age_for_test(10 * DAY);
    round(&old, &control).await;
    assert_eq!(sorted(old.current()), honest_urls);

    // L'attacco: indice cancellato, tre relay dell'attaccante, e un quarto annuncio che
    // spaccia per proprio l'indirizzo di un relay onesto.
    vandalize(&control).await;
    let mut attackers = Vec::new();
    for i in 4..7 {
        let a = Relay::start(identity(i).await).await;
        a.publish(&control).await;
        attackers.push(a);
    }
    let thief = identity(7).await;
    let stolen = relays::sign_announce(&thief, &honest[0].url, 0, vec![], vec![]);
    relays::write_index(&control, &stolen).await.unwrap();
    let attacker_urls: Vec<String> = attackers.iter().map(|r| r.url.clone()).collect();
    let in_index = sorted(
        relays::read_directory(&control)
            .await
            .unwrap()
            .into_iter()
            .map(|a| a.url)
            .collect(),
    );
    let mut expected = attacker_urls.clone();
    expected.push(honest[0].url.clone());
    assert_eq!(
        in_index,
        sorted(expected),
        "nell'indice restano solo gli annunci dell'attaccante"
    );

    // Il nodo con storia: i relay onesti restano tutti, perché rispondono alla prova diretta;
    // i relay dell'attaccante sono nuovi e ne entrano due su tre; l'annuncio con
    // l'indirizzo rubato non supera la prova d'identità.
    round(&old, &control).await;
    let list = old.current();
    assert!(honest_urls.iter().all(|u| list.contains(u)), "{list:?}");
    assert_eq!((list.len(), old.waiting()), (6, 1));
    assert!(old.announces().iter().all(|a| a.node != thief.public()));

    // Lo stesso nodo riavviato durante l'attacco: riparte dalla memoria su disco.
    drop(old);
    let old = RelayBook::open(vec![], vec![], old_dir.path());
    let _ = old.refresh(&control).await;
    let list = old.current();
    assert!(honest_urls.iter().all(|u| list.contains(u)), "{list:?}");
    assert_eq!((list.len(), old.waiting()), (6, 1));
    // Gli annunci firmati dei relay onesti (route, chiavi dei gettoni) tornano dalle loro
    // pagine, non dall'indice.
    let known: Vec<_> = old.announces().iter().map(|a| a.node).collect();
    assert!(honest.iter().all(|r| known.contains(&r.id.public())));

    // Un nodo appena installato che ha un relay di avvio: lo raggiunge all'indirizzo
    // fissato, e dal suo elenco dei pari scopre gli altri relay onesti e che sono anziani.
    // Arriva alla stessa lista del nodo con storia.
    let new_dir = tempfile::tempdir().unwrap();
    let new = RelayBook::open(vec![], vec![honest[0].seed()], new_dir.path());
    let _ = new.refresh(&control).await;
    assert_eq!(sorted(new.current()), sorted(old.current()));
    assert_eq!(new.waiting(), 1);

    // Lo stesso con la sola identità del relay di avvio: l'indirizzo arriva dal suo record
    // di proprietà nella DHT, che il vandalo non può sovrascrivere.
    let by_id_dir = tempfile::tempdir().unwrap();
    let by_id = RelayBook::open(
        vec![],
        vec![Seed {
            node: honest[0].id.public(),
            addr: None,
        }],
        by_id_dir.path(),
    );
    let _ = by_id.refresh(&control).await;
    assert_eq!(sorted(by_id.current()), sorted(old.current()));

    // Il limite dichiarato nel progetto: un nodo senza storia e senza relay di avvio
    // conosce solo ciò che sta nell'indice, cioè i relay dell'attaccante.
    let alone_dir = tempfile::tempdir().unwrap();
    let alone = RelayBook::open(vec![], vec![], alone_dir.path());
    let _ = alone.refresh(&control).await;
    assert_eq!(sorted(alone.current()), sorted(attacker_urls));

    // I relay onesti vedono che il loro annuncio è sparito dall'indice e lo riscrivono
    // (qui dopo un riavvio: tra due scritture passa almeno mezz'ora).
    let r = &honest[1];
    round(&r.book, &control).await;
    assert_eq!(
        r.book.index_entry(&r.id.public(), false),
        IndexEntry::Missing
    );
    let restarted = RelayPublisher::new(r.id.clone(), r.pages.clone());
    restarted.prepare(std::slice::from_ref(&r.url), 0, &[], &[]);
    restarted.publish(&control, &r.book).await.unwrap();
    round(&r.book, &control).await;
    assert!(matches!(
        r.book.index_entry(&r.id.public(), false),
        IndexEntry::Present { .. }
    ));
    round(&alone, &control).await;
    assert!(alone.current().contains(&r.url));
}

/// Un relay cambia indirizzo mentre l'indice è fuori uso: chi lo conosceva lo ritrova dal
/// suo record di proprietà, e l'anzianità resta (stessa rete).
#[tokio::test(flavor = "multi_thread")]
async fn relay_che_cambia_indirizzo_ritrovato_dal_suo_record() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let mut moving = Relay::start(identity(0).await).await;
    let stable = Relay::start(identity(1).await).await;
    moving.publish(&control).await;
    stable.publish(&control).await;

    let dir = tempfile::tempdir().unwrap();
    let book = RelayBook::open(vec![], vec![], dir.path());
    book.refresh(&control).await.unwrap();
    book.age_for_test(10 * DAY);
    round(&book, &control).await;
    assert_eq!((book.current().len(), book.seniors()), (2, 2));
    let old_url = moving.url.clone();

    // Indice cancellato; il relay riparte su un altro indirizzo e pubblica lì il suo
    // annuncio (pagina e record di proprietà), senza riuscire a scrivere nell'indice.
    vandalize(&control).await;
    moving.stop().await;
    let (handle, url) = spawn(&moving.id, &moving.pages).await;
    moving.handle = Some(handle);
    moving.url = url;
    assert_ne!(moving.url, old_url);
    // La data di firma è in secondi: l'annuncio nuovo deve risultare più recente.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let moved = moving.sign(&[]);
    relays::write_record(&control, &moving.id, std::slice::from_ref(&moved))
        .await
        .unwrap();

    // Primo giro: il relay non risponde più al vecchio indirizzo ed esce dalla lista di
    // lavoro, ma resta in memoria.
    round(&book, &control).await;
    assert_eq!(book.current(), vec![stable.url.clone()]);
    // Dopo il secondo fallimento il nodo lo cerca nel suo record di proprietà: trova il
    // nuovo indirizzo, lo verifica e lo rimette in lista.
    round(&book, &control).await;
    assert_eq!(book.current(), vec![stable.url.clone()]);
    round(&book, &control).await;
    assert_eq!(
        sorted(book.current()),
        sorted(vec![stable.url.clone(), moving.url.clone()])
    );
    assert!(book.knows(&moving.id.public(), &moving.url));
    assert!(!book.knows(&moving.id.public(), &old_url));
    // Stessa rete: resta anziano.
    assert_eq!(book.seniors(), 2);
}

/// Un relay che riparte allo stesso indirizzo non riscrive l'indice (ogni scrittura lì è una
/// lettura in più per tutti i nodi): chi lo conosce si accorge dell'annuncio nuovo alla
/// prova diretta successiva e lo prende dalla pagina del relay.
#[tokio::test(flavor = "multi_thread")]
async fn riavvio_di_un_relay_senza_passare_dall_indice() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let relay = Relay::start(identity(0).await).await;
    relay.sign(b"route di prima");
    relay.book.refresh(&control).await.unwrap();
    relay
        .publisher
        .publish(&control, &relay.book)
        .await
        .unwrap();
    let in_index = || async {
        let mut d = relays::read_directory(&control).await.unwrap();
        assert_eq!(d.len(), 1);
        d.remove(0)
    };
    let first = in_index().await;
    assert_eq!(first.probe_route, b"route di prima");

    let dir = tempfile::tempdir().unwrap();
    let node = RelayBook::open(vec![], vec![], dir.path());
    node.refresh(&control).await.unwrap();
    assert_eq!(node.announces()[0].probe_route, b"route di prima");

    // Riavvio: firma nuova con una route nuova, stesso indirizzo.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let restarted = RelayPublisher::new(relay.id.clone(), relay.pages.clone());
    let second = restarted
        .prepare(std::slice::from_ref(&relay.url), 0, b"route nuova", &[])
        .remove(0);
    assert!(second.created > first.created);
    relay.book.refresh(&control).await.unwrap();
    restarted.publish(&control, &relay.book).await.unwrap();
    // Nell'indice c'è ancora l'annuncio di prima; nel record di proprietà quello nuovo.
    assert_eq!(in_index().await, first);
    assert_eq!(
        relays::read_record(&control, &relay.id.public())
            .await
            .unwrap(),
        vec![second.clone()]
    );

    // Alla prova diretta successiva il nodo vede che l'annuncio servito è cambiato e lo
    // rilegge, anche se quello che aveva è recente.
    node.recheck_for_test();
    node.refresh(&control).await.unwrap();
    assert_eq!(node.announces(), vec![second]);

    // Un nodo che scopre il relay dall'indice (annuncio vecchio) arriva comunque a quello
    // nuovo, perché lo legge dal relay alla prima prova.
    let dir2 = tempfile::tempdir().unwrap();
    let late = RelayBook::open(vec![], vec![], dir2.path());
    late.refresh(&control).await.unwrap();
    assert_eq!(late.announces()[0].probe_route, b"route nuova");
}

/// Un relay nuovo che non riesce a scrivere nell'indice si diffonde lo stesso: chi verifica
/// che è raggiungibile lo mette nella propria rubrica e nel proprio elenco dei pari.
#[tokio::test(flavor = "multi_thread")]
async fn relay_nuovo_presentato_da_chi_lo_verifica() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let verifier = Relay::start(identity(0).await).await;
    let other = Relay::start(identity(1).await).await;

    // Il relay che fa le verifiche: servizio di prova collegato alla sua rubrica.
    let issuer = Issuer::new(verifier.dir.path());
    let probes = relays::serve_probes(&control, issuer, Some(verifier.book.clone()))
        .await
        .unwrap();
    let verifier_card = verifier.sign(&probes.route);
    verifier.book.refresh(&control).await.unwrap();
    verifier
        .publisher
        .publish(&control, &verifier.book)
        .await
        .unwrap();
    other.publish(&control).await;

    // Un nodo che conosce i due relay; poi l'indice viene cancellato.
    let dir = tempfile::tempdir().unwrap();
    let node = RelayBook::open(vec![], vec![], dir.path());
    node.refresh(&control).await.unwrap();
    assert_eq!(node.current().len(), 2);
    verifier.book.refresh(&control).await.unwrap();
    vandalize(&control).await;

    // Il relay nuovo: annuncio sulla propria pagina, poi chiede la verifica.
    let fresh = Relay::start(identity(2).await).await;
    fresh.sign(&[]);
    let wallet = Wallet::load(fresh.dir.path());
    let reachable = relays::probe_from_network(
        &control,
        &fresh.url,
        std::slice::from_ref(&verifier_card),
        &fresh.id.public(),
        Some((&wallet, &fresh.id)),
    )
    .await;
    assert_eq!(reachable, Some(true));

    // Chi dichiara come proprio l'indirizzo di un altro relay non passa la verifica: a
    // quell'indirizzo risponde un'altra identità.
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let thief = identity(3).await;
    let stolen = relays::probe_from_network(
        &control,
        &other.url,
        std::slice::from_ref(&verifier_card),
        &thief.public(),
        Some((&wallet, &thief)),
    )
    .await;
    assert_eq!(stolen, Some(false));

    // Chi ha fatto la verifica lo mette in rubrica (dopo aver letto il suo annuncio firmato)
    // e nel proprio elenco dei pari.
    round(&verifier.book, &control).await;
    assert!(verifier.book.knows(&fresh.id.public(), &fresh.url));
    assert!(!verifier.book.knows(&thief.public(), &other.url));
    verifier.publisher.update_peers(&verifier.book);

    // Il nodo legge l'elenco dei pari, va a prendere l'annuncio firmato del relay nuovo
    // al suo indirizzo, fa la prova d'identità: il relay entra senza passare dall'indice.
    assert!(!node.current().contains(&fresh.url));
    round(&node, &control).await;
    assert!(node.current().contains(&fresh.url), "{:?}", node.current());
    assert_eq!(node.current().len(), 3);
}

/// Un elenco dei pari non fa entrare nessuno da solo: le voci false (identità inventate,
/// indirizzi di altri) non superano la verifica.
#[tokio::test(flavor = "multi_thread")]
async fn elenco_dei_pari_con_voci_false() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let honest = Relay::start(identity(0).await).await;
    let liar = Relay::start(identity(1).await).await;
    honest.publish(&control).await;
    liar.publish(&control).await;

    // L'elenco del bugiardo: l'indirizzo del relay onesto sotto un'altra identità, e un
    // indirizzo dove non risponde nessuno.
    let fake = identity(2).await;
    let list = {
        use latens::directory::{PeerEntry, PeerList, PEERS_VERSION};
        let mut l = PeerList {
            version: PEERS_VERSION,
            created: now(),
            node: liar.id.public(),
            peers: vec![
                PeerEntry {
                    node: fake.public(),
                    addr: relays::relay_socket(&honest.url).unwrap(),
                    senior: true,
                    week: 1,
                },
                PeerEntry {
                    node: fake.public(),
                    addr: "127.0.0.1:9".parse().unwrap(),
                    senior: true,
                    week: 1,
                },
                PeerEntry {
                    node: [7; 32],
                    addr: "127.0.0.1:1025".parse().unwrap(),
                    senior: true,
                    week: 1,
                },
                // Anche i relay veri, spacciati per anziani.
                PeerEntry {
                    node: honest.id.public(),
                    addr: relays::relay_socket(&honest.url).unwrap(),
                    senior: true,
                    week: 1,
                },
                PeerEntry {
                    node: liar.id.public(),
                    addr: relays::relay_socket(&liar.url).unwrap(),
                    senior: true,
                    week: 1,
                },
            ],
            signature: Vec::new(),
        };
        l.signature = liar.id.sign(&l.signing_bytes());
        l
    };
    *liar.pages.peers.lock().unwrap() = encode(&list);
    // Sulla propria pagina il bugiardo mette anche un annuncio firmato da un'altra identità.
    let foreign = relays::sign_announce(&fake, &liar.url, 0, vec![], vec![]);
    *liar.pages.ann.lock().unwrap() = encode(&RelayCard {
        announces: vec![liar.sign(&[]), foreign],
    });

    let dir = tempfile::tempdir().unwrap();
    let node = RelayBook::open(vec![], vec![], dir.path());
    node.refresh(&control).await.unwrap();
    for _ in 0..3 {
        round(&node, &control).await;
    }
    assert_eq!(
        sorted(node.current()),
        sorted(vec![honest.url.clone(), liar.url.clone()])
    );
    let nodes: Vec<_> = node.announces().iter().map(|a| a.node).collect();
    assert_eq!(nodes.len(), 2);
    assert!(!nodes.contains(&fake.public()));
    // Nemmeno l'anzianità che l'elenco dichiara conta: il bugiardo non è un relay di avvio.
    assert_eq!(node.seniors(), 0);
    assert!(node
        .peer_entries(true)
        .iter()
        .all(|p| !p.senior && p.week > 1));
}

/// Quando cade la linea del nodo tutti i relay smettono di rispondere insieme: la rubrica
/// non li dimentica, e appena tornano raggiungibili la lista è quella di prima.
#[tokio::test(flavor = "multi_thread")]
async fn linea_caduta_e_tornata() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let mut all = Vec::new();
    for i in 0..3 {
        let r = Relay::start(identity(i).await).await;
        r.publish(&control).await;
        all.push(r);
    }
    let dir = tempfile::tempdir().unwrap();
    let book = RelayBook::open(vec![], vec![], dir.path());
    book.refresh(&control).await.unwrap();
    let before = sorted(book.current());
    assert_eq!(before.len(), 3);

    // Relay irraggiungibili (qui: spenti) e indice cancellato.
    vandalize(&control).await;
    let addrs: Vec<std::net::SocketAddr> = all
        .iter()
        .map(|r| relays::relay_socket(&r.url).unwrap())
        .collect();
    for r in &mut all {
        r.stop().await;
    }
    // I primi due giri non contano: la lista resta com'è.
    round(&book, &control).await;
    round(&book, &control).await;
    assert_eq!(sorted(book.current()), before);
    // Se dura, la lista si svuota, ma i relay restano in memoria.
    round(&book, &control).await;
    assert!(book.current().is_empty());

    // I relay tornano agli stessi indirizzi: al giro dopo la lista è quella di prima,
    // senza bisogno dell'indice.
    for (r, addr) in all.iter_mut().zip(addrs) {
        let signer = RelaySigner::new(r.id.clone());
        let limits = RelayLimits {
            signer: Some(signer),
            pages: Some(r.pages.clone()),
            ..Default::default()
        };
        let (handle, url) = data::spawn_relay(addr, vec![], limits).await.unwrap();
        assert_eq!(canonical(url.as_str()), r.url);
        r.handle = Some(handle);
    }
    // Senza far scadere le attese: dopo un guasto della linea non ce ne sono.
    let _ = book.refresh(&control).await;
    assert_eq!(sorted(book.current()), before);
}

/// Relay già dati per spenti che continuano a non rispondere non sono una caduta della linea:
/// quando si spegne anche l'ultimo acceso, la lista lo perde subito.
#[tokio::test(flavor = "multi_thread")]
async fn relay_gia_spenti_non_sono_una_linea_caduta() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let mut all = Vec::new();
    for i in 0..4 {
        let r = Relay::start(identity(i).await).await;
        r.publish(&control).await;
        all.push(r);
    }
    let dir = tempfile::tempdir().unwrap();
    let book = RelayBook::open(vec![], vec![], dir.path());
    book.refresh(&control).await.unwrap();
    assert_eq!(book.current().len(), 4);
    // Tre si spengono, uno risponde ancora: la linea funziona, i tre escono dalla lista.
    let last = all.pop().unwrap();
    for r in &mut all {
        r.stop().await;
    }
    round(&book, &control).await;
    assert_eq!(book.current(), vec![last.url.clone()]);
    // Si spegne anche l'ultimo. Falliscono tutti e quattro, ma solo uno rispondeva: non è
    // il segno di una linea caduta, e la lista si aggiorna subito.
    let mut last = last;
    last.stop().await;
    round(&book, &control).await;
    assert!(book.current().is_empty());
    assert_eq!(book.remembered_len(), 4);
}

/// Un nodo entrato quando il relay di avvio non conosceva ancora nessun anziano: riletto
/// l'elenco, li riconosce senza aspettare di averli visti lui stesso per tre giorni.
#[tokio::test(flavor = "multi_thread")]
async fn nodo_nuovo_impara_chi_e_diventato_anziano() {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let mut all = Vec::new();
    for i in 0..5 {
        all.push(Relay::start(identity(i).await).await);
    }
    let seed = all[0].seed();
    for r in &all {
        r.book.set_seeds(vec![seed.clone()]);
        r.publish(&control).await;
    }
    all[0].book.refresh(&control).await.unwrap();
    all[0].publisher.update_peers(&all[0].book);

    let dir = tempfile::tempdir().unwrap();
    let node = RelayBook::open(vec![], vec![seed.clone()], dir.path());
    round(&node, &control).await;
    assert_eq!((node.verified_len(), node.seniors()), (5, 1));

    all[0].book.age_for_test(4 * DAY);
    round(&all[0].book, &control).await;
    // Pagina nuova: un publisher appena creato la firma subito.
    let publisher = RelayPublisher::new(all[0].id.clone(), all[0].pages.clone());
    publisher.update_peers(&all[0].book);
    round(&node, &control).await;
    assert_eq!(node.seniors(), 5);
}
