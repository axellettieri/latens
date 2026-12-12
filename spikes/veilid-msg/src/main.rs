//! Spike Fase 0: rete dei messaggi su Veilid.
//!
//! Riproduce in piccolo la trattativa del design:
//! - `listen` (fa da A, il richiedente): crea una private route, la pubblica in un record DHT
//!   e stampa la chiave del record. È l'equivalente di una riga della Tabella 2.
//! - `call` (fa da B, il fornitore): legge il record, importa la route e manda N messaggi
//!   AppCall ad A passando per la propria safety route. Misura il tempo di andata e ritorno.
//!
//! Nessuno dei due conosce l'IP dell'altro: il traffico passa da salti scelti da entrambi.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use tokio::sync::mpsc;
use veilid_core::{
    api_startup, AttachmentState, DHTSchema, RecordKey, Target, VeilidAPI, VeilidConfig,
    VeilidStateAttachmentCondition, VeilidUpdate, CRYPTO_KIND_VLD0,
};

#[derive(Parser)]
#[command(about = "Latens spike: messaggi anonimi via Veilid")]
struct Cli {
    /// Cartella dei dati Veilid (una diversa per ogni istanza sulla stessa macchina)
    #[arg(long, global = true, default_value = "./veilid-data")]
    data: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pubblica una private route in un record DHT e risponde ai messaggi
    Listen,
    /// Legge il record, importa la route e manda messaggi misurando il tempo
    Call {
        /// Chiave del record stampata da `listen`
        #[arg(long)]
        record: String,
        /// Numero di messaggi da inviare
        #[arg(long, default_value_t = 5)]
        count: u32,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.data)?;

    // Gli aggiornamenti di Veilid arrivano su una callback: li inoltriamo su un canale.
    let (tx, mut rx) = mpsc::unbounded_channel::<VeilidUpdate>();
    let callback = Arc::new(move |u: VeilidUpdate| {
        let _ = tx.send(u);
    });

    let mut config = VeilidConfig::new(
        "latens-spike",
        "latens",
        "net",
        Some(cli.data.to_str().context("percorso non UTF-8")?),
        None,
    );
    // Lo spike gira anche su VPS senza portachiavi di sistema: le chiavi del nodo
    // vanno in un file nella cartella dati. Nel client vero useremo il portachiavi.
    config.protected_store.always_use_insecure_storage = true;
    config.protected_store.allow_insecure_fallback = true;
    let api = api_startup(callback, config)
        .await
        .map_err(|e| anyhow!("avvio Veilid: {e}"))?;

    let t0 = Instant::now();
    api.attach().await.map_err(|e| anyhow!("attach: {e}"))?;
    println!("collegamento alla rete Veilid...");
    let ready = VeilidStateAttachmentCondition {
        opt_min_state: Some(AttachmentState::AttachedWeak),
        opt_max_state: None,
        opt_public_internet_ready: Some(true),
        opt_local_network_ready: None,
    };
    let _ = api
        .wait_for_attachment_condition(Some(ready), Some(Duration::from_secs(120)))
        .await
        .map_err(|e| anyhow!("rete non pronta entro 120 s: {e}"))?;
    println!("rete pronta in {:.1} s", t0.elapsed().as_secs_f64());

    let result = match cli.cmd {
        Cmd::Listen => listen(&api, &mut rx).await,
        Cmd::Call { record, count } => call(&api, &record, count).await,
    };

    api.shutdown().await;
    result
}

/// Lato A: crea la private route, la pubblica nel DHT e risponde a ogni AppCall.
async fn listen(api: &VeilidAPI, rx: &mut mpsc::UnboundedReceiver<VeilidUpdate>) -> Result<()> {
    let t = Instant::now();
    let route = retry(|| api.new_private_route())
        .await
        .context("creazione private route")?;
    println!("private route creata in {:.1} s", t.elapsed().as_secs_f64());

    let rc = api
        .routing_context()
        .and_then(|rc| rc.with_default_safety())
        .map_err(|e| anyhow!("routing context: {e}"))?;
    let schema = DHTSchema::dflt(1).map_err(|e| anyhow!("{e}"))?;
    let desc = rc
        .create_dht_record(CRYPTO_KIND_VLD0, schema, None)
        .await
        .map_err(|e| anyhow!("creazione record: {e}"))?;
    let key = desc.key();

    let t = Instant::now();
    rc.set_dht_value(key.clone(), 0, route.blob.clone(), None)
        .await
        .map_err(|e| anyhow!("scrittura record: {e}"))?;
    println!(
        "route pubblicata nel DHT in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    println!();
    println!("sull'altra macchina lancia:");
    println!("  spike-veilid-msg --data ./veilid-b call --record {key}");
    println!();
    println!("in ascolto (Ctrl+C per uscire)...");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            update = rx.recv() => match update {
                Some(VeilidUpdate::AppCall(call)) => {
                    let msg = String::from_utf8_lossy(call.message()).to_string();
                    println!("ricevuto: {msg}");
                    let reply = format!("ok: {msg}").into_bytes();
                    if let Err(e) = api.app_call_reply(call.id(), reply).await {
                        eprintln!("risposta fallita: {e}");
                    }
                }
                Some(VeilidUpdate::Shutdown) | None => break,
                _ => {}
            }
        }
    }
    let _ = rc.close_dht_record(key).await;
    Ok(())
}

/// Lato B: legge la route di A dal DHT e gli scrive passando per la propria safety route.
async fn call(api: &VeilidAPI, record: &str, count: u32) -> Result<()> {
    let key: RecordKey = record
        .parse()
        .map_err(|e| anyhow!("chiave record non valida: {e}"))?;
    let rc = api
        .routing_context()
        .and_then(|rc| rc.with_default_safety())
        .map_err(|e| anyhow!("routing context: {e}"))?;

    let t = Instant::now();
    let _ = retry(|| rc.open_dht_record(key.clone(), None, None))
        .await
        .context("apertura record")?;
    let value = retry(|| rc.get_dht_value(key.clone(), 0, true))
        .await
        .context("lettura record")?
        .ok_or_else(|| anyhow!("record vuoto"))?;
    println!("route letta dal DHT in {:.1} s", t.elapsed().as_secs_f64());

    let route_id = api
        .import_remote_private_route(value.data().to_vec())
        .map_err(|e| anyhow!("import route: {e}"))?;

    let mut rtts = Vec::new();
    for i in 1..=count {
        let msg = format!("messaggio {i}");
        let t = Instant::now();
        match rc
            .app_call(Target::RouteId(route_id.clone()), msg.into_bytes())
            .await
        {
            Ok(reply) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                rtts.push(ms);
                println!("{i}: {:.0} ms -> {}", ms, String::from_utf8_lossy(&reply));
            }
            Err(e) => println!("{i}: errore {e}"),
        }
    }
    if !rtts.is_empty() {
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        println!(
            "andata e ritorno: min {:.0} ms, mediana {:.0} ms, max {:.0} ms ({} su {} riusciti)",
            rtts[0],
            rtts[rtts.len() / 2],
            rtts[rtts.len() - 1],
            rtts.len(),
            count
        );
    }
    let _ = rc.close_dht_record(key).await;
    Ok(())
}

/// Ritenta le operazioni che Veilid segnala come temporanee (TryAgain) per circa 60 s.
async fn retry<T, F, Fut>(mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = veilid_core::VeilidAPIResult<T>>,
{
    let mut last = None;
    for _ in 0..30 {
        match f().await {
            Ok(v) => return Ok(v),
            Err(veilid_core::VeilidAPIError::TryAgain { message }) => {
                last = Some(message);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => return Err(anyhow!("{e}")),
        }
    }
    Err(anyhow!(
        "ancora TryAgain dopo 60 s: {}",
        last.unwrap_or_default()
    ))
}
