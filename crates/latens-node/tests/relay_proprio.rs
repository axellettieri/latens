//! Un nodo che ospita un relay ci si collega da localhost, saltando il proxy che fa rispettare
//! il tetto di banda. L'ammissione però va chiesta al proxy: è quello che vede l'altra parte.
//! Altrimenti il nodo crede libero un relay che agli altri risponde 503, rifiuta il cambio di
//! relay proposto dal fornitore e lo aspetta dove non può arrivare.
//!
//! In un processo suo, perché l'indirizzo locale del proprio relay vale per tutto il processo.

use iroh::RelayUrl;
use latens_node::{
    data::{relay_full, relay_unusable, spawn_relay, RelayLimits},
    load::NetLoad,
};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread")]
async fn il_proprio_relay_saturo_si_vede_come_dagli_altri() {
    let load = Arc::new(NetLoad::default());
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
    assert!(!relay_unusable(&url, Some([7; 32])).await, "di nuovo libero");
    relay.shutdown().await;
}
