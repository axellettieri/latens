#![recursion_limit = "256"]
//! Controparti ostili nella trattativa (A1, A5 e M4 della revisione di sicurezza): relay veri
//! su 127.0.0.1 e rete dei messaggi in memoria.

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh_blobs::store::mem::MemStore;
use iroh_blobs::Hash;
use latens::catalog::ContentKind;
use latens::proto::{
    commit, decode, encode, open, pair_context, seal, table_keys, Call, Reply, Request, Role,
    VERSION,
};
use latens_node::control::{Control, IncomingCall, MemControl};
use latens_node::credits::UploadSlots;
use latens_node::data::{self, RelayLimits};
use latens_node::relays::{self, RelayBook};
use latens_node::session::{fetch, FetchOptions, Provider};

struct Scene {
    control: Control,
    urls: Vec<String>,
    _relays: Vec<Box<dyn std::any::Any + Send + Sync>>,
    hash: Hash,
    size: u64,
    bytes: Vec<u8>,
    _store: MemStore,
}

async fn scene(slots: usize) -> Scene {
    scene_with(slots, None).await
}

/// `lie`: dimensione che il fornitore dichiara nelle offerte, al posto di quella vera.
async fn scene_with(slots: usize, lie: Option<u64>) -> Scene {
    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let mut urls = Vec::new();
    let mut keep: Vec<Box<dyn std::any::Any + Send + Sync>> = Vec::new();
    for _ in 0..3 {
        let (r, url) =
            data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], RelayLimits::default())
                .await
                .unwrap();
        urls.push(latens::directory::canonical(url.as_str()));
        keep.push(Box::new(r));
    }
    let mut bytes = vec![0u8; 300_000];
    getrandom::fill(&mut bytes).unwrap();
    let store = MemStore::new();
    let hash = store.add_bytes(bytes.clone()).await.unwrap().hash;
    let p = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (*store).clone(),
        relays: RelayBook::new(urls.clone()),
        hash,
        size: lie.unwrap_or(bytes.len() as u64),
        slots: UploadSlots::new(slots),
        table: true,
        inbox: false,
    });
    tokio::spawn(p.serve());
    tokio::time::sleep(Duration::from_millis(500)).await;
    Scene {
        control,
        urls,
        _relays: keep,
        hash,
        size: bytes.len() as u64,
        bytes,
        _store: store,
    }
}

fn opts(size: u64) -> FetchOptions {
    FetchOptions {
        max_sources: 1,
        max_rounds: 1,
        max_size: Some(size),
        expected_size: Some(size),
        admit: None,
        wallet: None,
        min_relays_to_spend: usize::MAX,
        hide_sizes: false,
        ranges: None,
        direct: Vec::new(),
        direct_only: false,
    }
}

async fn download(s: &Scene) -> Duration {
    let mem = MemStore::new();
    let book = RelayBook::new(s.urls.clone());
    let t = Instant::now();
    let o = opts(s.size);
    tokio::time::timeout(
        Duration::from_secs(40),
        fetch(&s.control, &mem, &book, s.hash, ContentKind::File, &o, None),
    )
    .await
    .expect("download bloccato")
    .unwrap();
    assert_eq!(&mem.get_bytes(s.hash).await.unwrap()[..], &s.bytes[..]);
    t.elapsed()
}

/// Richiedente finto: porta la trattativa fino in fondo e non si presenta sul relay.
/// Restituisce i messaggi ricevuti dopo la rivelazione, entro `wait`.
async fn no_show(s: &Scene, wait: Duration) -> Vec<Call> {
    let mut l = s.control.listen().await.unwrap();
    let h = *s.hash.as_bytes();
    let session = data::random32()[..16].try_into().unwrap();
    let req = Request {
        version: VERSION,
        session,
        route: l.route.clone(),
        created: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let nonce = data::random32()[..24].try_into().unwrap();
    let sealed = seal(&table_keys(&h).seal_key, &encode(&req), nonce);
    s.control.publish_request(&h, sealed).await.unwrap();
    let reveal_a = [7u8; 32];
    let mut after = Vec::new();
    let end = tokio::time::Instant::now() + wait;
    while let Ok(Some(IncomingCall { msg, reply })) =
        tokio::time::timeout_at(end, l.calls.recv()).await
    {
        let call: Call = decode(&msg).unwrap();
        let answer = match &call {
            Call::Offer { offer, relays, .. } => Reply::Accept {
                commit_a: commit(&reveal_a, Role::Requester, &pair_context(&session, offer)),
                endpoint_a: *data::new_secret().public().as_bytes(),
                relays: relays.clone(),
                token: None,
            },
            Call::Reveal { .. } => Reply::Revealed { reveal_a },
            Call::Switch { .. } => {
                after.push(call);
                Reply::Switched
            }
        };
        let _ = reply.send(encode(&answer));
    }
    after
}

/// A1: chi non si presenta non porta il fornitore su un secondo e un terzo relay.
#[tokio::test(flavor = "multi_thread")]
async fn richiedente_assente_non_fa_cambiare_relay() {
    let s = scene(4).await;
    let after = no_show(&s, Duration::from_secs(55)).await;
    assert!(
        after.is_empty(),
        "il fornitore ha cambiato relay: {after:?}"
    );
}

/// M4: richieste false non occupano i posti in upload.
#[tokio::test(flavor = "multi_thread")]
async fn richieste_false_non_occupano_i_posti() {
    let s = Arc::new(scene(1).await);
    for _ in 0..8 {
        let s = s.clone();
        tokio::spawn(async move { no_show(&s, Duration::from_secs(30)).await });
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let t = download(&s).await;
    assert!(t < Duration::from_secs(20), "download in {t:?}");
}

/// A5: offerte finte, in coda o mai rivelate, non bloccano il download.
#[tokio::test(flavor = "multi_thread")]
async fn offerte_finte_non_bloccano_il_download() {
    let s = scene(4).await;
    let h = *s.hash.as_bytes();
    let mut requests = s.control.watch_requests(&h, false).await.unwrap();
    let (control, urls, size) = (s.control.clone(), s.urls.clone(), s.size);
    tokio::spawn(async move {
        while let Some(sealed) = requests.recv().await {
            let Some(req) =
                open(&table_keys(&h).seal_key, &sealed).and_then(|p| decode::<Request>(&p))
            else {
                continue;
            };
            for i in 0..12u8 {
                let msg = encode(&Call::Offer {
                    session: req.session,
                    offer: [i; 16],
                    commit_b: [i; 32],
                    size,
                    relays: urls.clone(),
                    queued: i % 2 == 0,
                });
                let _ = control.call(&req.route, msg).await;
            }
        }
    });
    let t = download(&s).await;
    assert!(t < Duration::from_secs(20), "download in {t:?}");
}

/// A4: la dimensione scritta nell'offerta non conta, vale quella verificata sul contenuto.
#[tokio::test(flavor = "multi_thread")]
async fn dimensione_falsa_nell_offerta() {
    for lie in [1u64, 5_000_000_000] {
        let s = scene_with(4, Some(lie)).await;
        let mem = MemStore::new();
        let book = RelayBook::new(s.urls.clone());
        let mut o = opts(s.size);
        o.expected_size = None;
        o.max_size = None;
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let seen2 = seen.clone();
        o.admit = Some(Arc::new(move |n| {
            seen2.store(n, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }));
        fetch(&s.control, &mem, &book, s.hash, ContentKind::File, &o, None)
            .await
            .unwrap();
        assert_eq!(&mem.get_bytes(s.hash).await.unwrap()[..], &s.bytes[..]);
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), s.size);
    }
}

/// Senza spazio per la dimensione vera il download si ferma subito, con quel motivo.
#[tokio::test(flavor = "multi_thread")]
async fn senza_spazio_si_ferma() {
    let s = scene(4).await;
    let mem = MemStore::new();
    let book = RelayBook::new(s.urls.clone());
    let mut o = opts(s.size);
    o.expected_size = None;
    o.max_rounds = 5;
    o.admit = Some(Arc::new(|_| anyhow::bail!("disco pieno")));
    let r = tokio::time::timeout(
        Duration::from_secs(30),
        fetch(&s.control, &mem, &book, s.hash, ContentKind::File, &o, None),
    )
    .await
    .expect("download non fermato");
    assert_eq!(r.err().unwrap().to_string(), "disco pieno");
}
