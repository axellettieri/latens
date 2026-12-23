#![recursion_limit = "256"]
//! Campionamento dalla rete con un relay vero su 127.0.0.1 (in un processo a parte: il
//! permesso per i relay locali vale per tutto il processo e cambierebbe gli altri test).

use std::sync::Arc;

use iroh_blobs::store::mem::MemStore;
use latens::catalog::ContentKind;
use latens_node::control::{Control, MemControl};
use latens_node::credits::UploadSlots;
use latens_node::data::{self, RelayLimits};
use latens_node::protect::{self, SampleSource, Verdict, SAMPLE_BYTES};
use latens_node::relays::{self, RelayBook};
use latens_node::session::{fetch, FetchOptions, Provider};

/// Un archivio ZIP cifrato di 1 MB servito da un fornitore: il campione scarica solo i
/// due pezzi da 64 KiB in uno store in memoria, e basta a riconoscerlo.
#[tokio::test(flavor = "multi_thread")]
async fn campione_di_un_zip_cifrato_via_relay() {
    let ok = std::process::Command::new("sh")
        .arg("-c")
        .arg("command -v zip")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let st = std::process::Command::new("sh")
        .arg("-c")
        .arg("head -c 1000000 /dev/urandom > a.bin && zip -q -0 -P x enc.zip a.bin")
        .current_dir(d.path())
        .status()
        .unwrap();
    assert!(st.success());
    let bytes = std::fs::read(d.path().join("enc.zip")).unwrap();
    let size = bytes.len() as u64;

    relays::allow_loopback_relays_for_simulation();
    let control = Control::Mem(MemControl::default());
    let (_relay, url) =
        data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], RelayLimits::default())
            .await
            .unwrap();
    let url = latens::directory::canonical(url.as_str());
    let provider_store = MemStore::new();
    let hash = provider_store.add_bytes(bytes).await.unwrap().hash;
    let p = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (*provider_store).clone(),
        relays: RelayBook::new(vec![url.clone()]),
        hash,
        size,
        slots: UploadSlots::new(4),
        table: true,
        inbox: true,
    });
    let serve = tokio::spawn(p.serve());

    let n = SAMPLE_BYTES;
    let mem = MemStore::new();
    let opts = FetchOptions {
        max_sources: 1,
        max_rounds: 2,
        max_size: Some(size),
        expected_size: Some(size),
        admit: None,
        wallet: None,
        min_relays_to_spend: usize::MAX,
        hide_sizes: false,
        ranges: Some(vec![(0, n), (size - n, size)]),
        direct: Vec::new(),
        direct_only: false,
    };
    let book = RelayBook::new(vec![url]);
    let rep = fetch(&control, &mem, &book, hash, ContentKind::File, &opts, None)
        .await
        .unwrap();
    // Solo i due pezzi (con l'arrotondamento ai gruppi di chunk), non il megabyte intero.
    assert!(rep.bytes < 400 * 1024, "scaricati {} byte", rep.bytes);
    let head = mem
        .blobs()
        .export_ranges(hash, 0..n)
        .concatenate()
        .await
        .unwrap();
    let tail = mem
        .blobs()
        .export_ranges(hash, size - n..size)
        .concatenate()
        .await
        .unwrap();
    let mut src = SampleSource { size, head, tail };
    assert_eq!(protect::check(&mut src, false), Verdict::Protected("zip"));
    serve.abort();
}
