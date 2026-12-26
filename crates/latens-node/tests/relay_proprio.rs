//! Un nodo che ospita un relay ci si collega da localhost, saltando il proxy che fa rispettare
//! il tetto di banda. L'ammissione però va chiesta al proxy: è quello che vede l'altra parte.
//! Altrimenti il nodo crede libero un relay che agli altri risponde 503, rifiuta il cambio di
//! relay proposto dal fornitore e lo aspetta dove non può arrivare.
//!
//! In un processo suo, perché l'indirizzo locale del proprio relay vale per tutto il processo.

use iroh::RelayUrl;
use latens_node::{
    data::{relay_full, relay_unusable, spawn_relay, RelayLimits},
    load::RelayLoad,
};
use std::sync::Arc;

/// Il proprio relay è uno per processo: le prove vanno una alla volta.
static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn il_proprio_relay_saturo_si_vede_come_dagli_altri() {
    let _one = ONE.lock().await;
    let load = Arc::new(RelayLoad::default());
    let limits = RelayLimits {
        total: Some(1_000_000),
        load: Some(load.clone()),
        ..Default::default()
    };
    // Indirizzo riservato alla documentazione: se si provasse a comporlo, la prova fallirebbe.
    let public = "http://203.0.113.7:3340".to_string();
    let (relay, _) = spawn_relay("127.0.0.1:0".parse().unwrap(), vec![public.clone()], limits)
        .await
        .unwrap();
    let url: RelayUrl = public.parse().unwrap();

    assert!(!relay_unusable(&url, Some([7; 32])).await, "relay libero");
    load.set(u64::MAX);
    assert!(relay_full(&url, Some([7; 32])).await, "relay saturo");
    assert!(relay_unusable(&url, Some([7; 32])).await);
    load.set(0);
    assert!(
        !relay_unusable(&url, Some([7; 32])).await,
        "di nuovo libero"
    );
    relay.shutdown().await;
}

/// La misura del carico è quella dei byte che passano dal relay: a riposo è zero, con il tetto
/// usato per intero il relay è pieno, e quando il traffico finisce torna libero.
#[tokio::test(flavor = "multi_thread")]
async fn il_carico_e_quello_del_relay() {
    let _one = ONE.lock().await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let load = RelayLoad::spawn_monitor();
    let cap = 1_000_000u64; // 8 Mbit/s
    let full = || latens_node::load::saturated(load.bytes_per_sec(), cap);
    let limits = RelayLimits {
        total: Some(cap),
        load: Some(load.clone()),
        ..Default::default()
    };
    let (relay, url) = spawn_relay("127.0.0.1:0".parse().unwrap(), vec![], limits)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert_eq!(load.bytes_per_sec(), 0, "a riposo");

    // Quello che passa dal proxy si conta.
    let at = (url.host_str().unwrap().to_string(), url.port().unwrap());
    let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
    s.write_all(b"GET /ping HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    s.read_to_end(&mut Vec::new()).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert!(load.bytes_per_sec() > 0, "richiesta contata");

    let feed = |secs: u64| {
        let load = load.clone();
        async move {
            for _ in 0..secs * 10 {
                load.count_down(cap as usize / 10);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    };
    feed(16).await;
    assert!(full(), "tetto usato: {}", load.bytes_per_sec());
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    assert!(!full(), "fermo: {}", load.bytes_per_sec());
    relay.shutdown().await;
}

/// I tetti si cambiano a relay acceso e valgono anche per le connessioni già aperte.
#[tokio::test(flavor = "multi_thread")]
async fn i_tetti_cambiano_a_relay_acceso() {
    let _one = ONE.lock().await;
    use tokio::io::AsyncWriteExt;
    let load = Arc::new(RelayLoad::default());
    let limits = RelayLimits {
        total: Some(100_000),
        load: Some(load.clone()),
        ..Default::default()
    };
    let (relay, url) = spawn_relay("127.0.0.1:0".parse().unwrap(), vec![], limits)
        .await
        .unwrap();
    let at = (url.host_str().unwrap().to_string(), url.port().unwrap());
    // Pieno con il tetto basso, libero appena lo si alza, senza riavviare niente.
    load.set(100_000);
    let get = |path: &'static str| {
        let at = at.clone();
        async move {
            use tokio::io::AsyncReadExt;
            let mut s = tokio::net::TcpStream::connect(at).await.unwrap();
            s.write_all(
                format!("GET {path} HTTP/1.1\r\nHost: relay\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
            let mut b = Vec::new();
            s.read_to_end(&mut b).await.unwrap();
            String::from_utf8_lossy(&b).starts_with("HTTP/1.1 503")
        }
    };
    assert!(get("/relay").await, "saturo con il tetto di prima");
    relay.set_limits(None, Some(10_000_000));
    assert!(!get("/relay").await, "libero con il tetto nuovo");
    relay.set_limits(None, Some(100_000));
    assert!(get("/relay").await, "di nuovo saturo");
    relay.set_limits(None, None);
    assert!(!get("/relay").await, "senza tetto");
    relay.shutdown().await;
}
