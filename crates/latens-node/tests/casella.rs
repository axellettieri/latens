#![recursion_limit = "256"]
//! Richiesta diretta alla casella postale di una fonte, senza passare dalla tabella del gruppo
//! (relay vero su 127.0.0.1, in un processo a parte come `campione.rs`).

use std::sync::Arc;
use std::time::Duration;

use iroh_blobs::store::mem::MemStore;
use latens::catalog::ContentKind;
use latens_node::control::{Control, MemControl};
use latens_node::credits::UploadSlots;
use latens_node::data::{self, RelayLimits};
use latens_node::inbox::{self, Inbox};
use latens_node::relays::{self, RelayBook};
use latens_node::session::{fetch, FetchOptions, Provider};

#[tokio::test(flavor = "multi_thread")]
async fn download_con_richiesta_diretta_alla_casella() {
    caso(true).await;
}

/// Fornitore che non osserva la tabella (blocchi dei registri copiati): solo la casella.
#[tokio::test(flavor = "multi_thread")]
async fn fornitore_senza_tabella_raggiunto_dalla_casella() {
    caso(false).await;
}

async fn caso(table: bool) {
    relays::allow_loopback_relays_for_simulation();
    let mem_control = MemControl::default();
    let control = Control::Mem(mem_control.clone());
    let (_relay, url) =
        data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], RelayLimits::default())
            .await
            .unwrap();
    let url = latens::directory::canonical(url.as_str());

    let mut bytes = vec![0u8; 300_000];
    getrandom::fill(&mut bytes).unwrap();
    let size = bytes.len() as u64;
    let provider_store = MemStore::new();
    let hash = provider_store.add_bytes(bytes.clone()).await.unwrap().hash;
    let p = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (*provider_store).clone(),
        relays: RelayBook::new(vec![url.clone()]),
        hash,
        size,
        slots: UploadSlots::new(4),
        table,
        inbox: true,
    });
    let serve = tokio::spawn(p.serve());
    // Il fornitore si mette in ascolto dopo aver preparato l'elenco di ciò che serve.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Casella del fornitore: percorso pubblicato nel suo record.
    let dir = tempfile::tempdir().unwrap();
    let ib = Arc::new(Inbox::load_or_create(dir.path()).unwrap());
    let public = ib.public();
    let (visible, rx) = tokio::sync::watch::channel(false);
    let run = tokio::spawn(ib.run(control.clone(), rx));
    // A3: finché il nodo non può mostrarsi, la casella non è in rete.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(inbox::lookup(&control, &public).await.is_none());
    visible.send_replace(true);
    let mut route = None;
    for _ in 0..50 {
        route = inbox::lookup(&control, &public).await;
        if route.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let route = route.expect("casella pubblicata");

    // Una richiesta che nessun fornitore del gruppo sa decifrare non viene accettata.
    let bucket = latens::proto::request_bucket(hash.as_bytes());
    assert!(!inbox::send(&control, &route, bucket, vec![1, 2, 3]).await);

    // Un solo giro con richiesta diretta: la tabella del gruppo non deve servire.
    let mem = MemStore::new();
    let opts = FetchOptions {
        max_sources: 1,
        max_rounds: 1,
        max_size: Some(size),
        expected_size: Some(size),
        admit: None,
        wallet: None,
        min_relays_to_spend: usize::MAX,
        hide_sizes: false,
        ranges: None,
        direct: vec![route],
        direct_only: false,
    };
    let book = RelayBook::new(vec![url]);
    let rep = fetch(&control, &mem, &book, hash, ContentKind::File, &opts, None)
        .await
        .unwrap();
    assert!(rep.bytes >= size, "scaricati {} byte su {}", rep.bytes, size);
    let got = mem.blobs().get_bytes(hash).await.unwrap();
    assert_eq!(&got[..], &bytes[..]);
    assert_eq!(mem_control.table_len(hash.as_bytes()), 0, "richiesta finita nella tabella");

    // Solo fonti dirette (blocchi dei registri): se rifiutano, o non ce ne sono, si rinuncia
    // subito senza scrivere nella tabella.
    let absent = iroh_blobs::Hash::from_bytes([0x5a; 32]);
    let t0 = std::time::Instant::now();
    for direct in [vec![opts.direct[0].clone()], Vec::new()] {
        let o = FetchOptions {
            max_sources: 1,
            max_rounds: 2,
            max_size: None,
            expected_size: None,
            admit: None,
            wallet: None,
            min_relays_to_spend: usize::MAX,
            hide_sizes: false,
            ranges: None,
            direct,
            direct_only: true,
        };
        let r = fetch(&control, &mem, &book, absent, ContentKind::File, &o, None).await;
        assert!(r.is_err());
    }
    assert_eq!(mem_control.table_len(absent.as_bytes()), 0);
    assert!(t0.elapsed() < Duration::from_secs(5));

    // Una casella che non serve file di quel gruppo risponde "sconosciuta", non accetta.
    let other = [0xffu8; 32];
    assert!(inbox::lookup(&control, &other).await.is_none());
    serve.abort();
    run.abort();
}
