//! `latens` — nodo della rete Latens (Fase 1: un trasferimento completo da una fonte).

mod control;
mod data;
mod session;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use iroh_blobs::{store::fs::FsStore, Hash};

use control::{Control, MemControl, VeilidControl, VeilidSettings};
use session::{fetch, Provider};

#[derive(Parser)]
#[command(name = "latens", version, about = "Latens: file sharing P2P difficile da monitorare")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct NetOpts {
    /// Cartella dei dati del nodo (store dei blob e stato Veilid)
    #[arg(long, default_value = "./latens-data")]
    data: PathBuf,
    /// URL dei relay dati, separati da virgola. Deve essere la stessa lista su tutti i nodi.
    #[arg(long, value_delimiter = ',', required = true)]
    relays: Vec<String>,
    /// Chiave della rete Veilid privata di Latens. Senza, si usa la rete Veilid pubblica (solo prove).
    #[arg(long)]
    network_key: Option<String>,
    /// Nodi di bootstrap Veilid, separati da virgola
    #[arg(long, value_delimiter = ',')]
    bootstrap: Vec<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Avvia un relay dati
    Relay {
        #[arg(long, default_value = "0.0.0.0:3340")]
        bind: SocketAddr,
        /// URL con cui gli altri nodi raggiungono questo relay, es. http://relay.example:3340
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Condivide un file e serve le richieste finché non si preme Ctrl+C
    Share {
        file: PathBuf,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Scarica un file dato il suo hash
    Get {
        hash: String,
        /// File di destinazione
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Prova completa in un solo processo: relay locali, rete dei messaggi in memoria
    Demo {
        #[arg(long, default_value_t = 256)]
        size_mb: u64,
        #[arg(long, default_value_t = 3)]
        relays: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Relay { bind, public_url } => {
            let (_server, url) = data::spawn_relay(bind, public_url).await?;
            println!("relay attivo: {url}");
            tokio::signal::ctrl_c().await?;
        }
        Cmd::Share { file, net } => {
            let store = FsStore::load(net.data.join("blobs")).await?;
            println!("calcolo l'hash di {}...", file.display());
            let path = std::path::absolute(&file)?;
            let size = std::fs::metadata(&path)?.len();
            let tag = store.blobs().add_path(path).await?;
            println!("hash: {}", tag.hash.to_hex());
            println!("dimensione: {:.1} MiB", size as f64 / 1048576.0);
            let control = start_control(&net).await?;
            println!("in ascolto delle richieste (Ctrl+C per uscire)");
            let provider = Arc::new(Provider {
                control: control.clone(),
                store: (*store).clone(),
                relays: net.relays.clone(),
                hash: tag.hash,
                size,
            });
            tokio::select! {
                r = provider.serve() => r?,
                _ = tokio::signal::ctrl_c() => {}
            }
            control.shutdown().await;
        }
        Cmd::Get { hash, out, net } => {
            let hash: Hash = hash.parse().context("hash non valido")?;
            let store = FsStore::load(net.data.join("blobs")).await?;
            let control = start_control(&net).await?;
            let res = fetch(&control, &store, &net.relays, hash).await;
            control.shutdown().await;
            let report = res?;
            store.blobs().export(hash, std::path::absolute(&out)?).await?;
            print_report(&report);
            println!("salvato in {}", out.display());
        }
        Cmd::Demo { size_mb, relays } => demo(size_mb, relays).await?,
    }
    Ok(())
}

async fn start_control(net: &NetOpts) -> Result<Control> {
    if net.network_key.is_none() {
        println!("attenzione: nessuna --network-key, uso la rete Veilid pubblica (solo per prove)");
    }
    println!("collegamento alla rete dei messaggi...");
    let t = Instant::now();
    let c = VeilidControl::start(
        &net.data.join("veilid"),
        VeilidSettings { network_key: net.network_key.clone(), bootstrap: net.bootstrap.clone() },
    )
    .await?;
    println!("rete dei messaggi pronta in {:.1} s", t.elapsed().as_secs_f64());
    Ok(Control::Veilid(c))
}

fn print_report(r: &session::FetchReport) {
    let mib = r.bytes as f64 / 1048576.0;
    let secs = r.transfer.as_secs_f64();
    println!("trattativa: {:.2} s, relay: {}", r.negotiation.as_secs_f64(), r.relay);
    println!(
        "trasferiti {:.1} MiB in {:.2} s = {:.1} MiB/s ({:.0} Mbit/s), verificati BLAKE3",
        mib,
        secs,
        mib / secs,
        r.bytes as f64 * 8.0 / 1e6 / secs
    );
}

/// Tutto il flusso in un processo: utile per sviluppo e test senza rete.
async fn demo(size_mb: u64, n_relays: usize) -> Result<()> {
    if n_relays == 0 {
        bail!("serve almeno un relay");
    }
    let tmp = std::env::temp_dir().join(format!("latens-demo-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    let mut servers = Vec::new();
    let mut relays = Vec::new();
    for _ in 0..n_relays {
        let (s, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), None).await?;
        relays.push(url.to_string());
        servers.push(s);
    }
    println!("relay locali: {}", relays.join(", "));

    // File di prova pseudo-casuale (contenuto diverso a ogni esecuzione).
    let src = tmp.join("sorgente.bin");
    {
        use std::io::Write;
        let mut f = std::io::BufWriter::new(std::fs::File::create(&src)?);
        let seed = data::random32();
        let mut xof = blake3::Hasher::new_keyed(&seed).finalize_xof();
        let mut buf = vec![0u8; 1 << 20];
        for _ in 0..size_mb {
            xof.fill(&mut buf);
            f.write_all(&buf)?;
        }
    }

    let control = Control::Mem(MemControl::default());
    let store_b = FsStore::load(tmp.join("b")).await?;
    let tag = store_b.blobs().add_path(&src).await?;
    println!("file di prova: {size_mb} MiB, hash {}", tag.hash.to_hex());

    let provider = Arc::new(Provider {
        control: control.clone(),
        store: (*store_b).clone(),
        relays: relays.clone(),
        hash: tag.hash,
        size: size_mb << 20,
    });
    tokio::spawn(provider.serve());

    let store_a = FsStore::load(tmp.join("a")).await?;
    let report = fetch(&control, &store_a, &relays, tag.hash).await?;
    let out = tmp.join("ricevuto.bin");
    store_a.blobs().export(tag.hash, &out).await?;
    print_report(&report);

    let same = blake3::hash(&std::fs::read(&src)?) == blake3::hash(&std::fs::read(&out)?);
    println!("file ricevuto identico all'originale: {}", if same { "sì" } else { "NO" });
    std::fs::remove_dir_all(&tmp).ok();
    if !same {
        bail!("il file ricevuto è diverso");
    }
    Ok(())
}
