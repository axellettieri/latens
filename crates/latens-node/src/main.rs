//! `latens` — nodo della rete Latens da riga di comando.


use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use iroh_blobs::{store::fs::FsStore, Hash};

use latens_node::{
    catalog,
    control::{Control, MemControl, VeilidControl, VeilidSettings},
    data,
    relays::{self, PowIdentity, RelayBook},
    session::{self, fetch, FetchOptions, Provider},
};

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
    /// Relay dati di partenza, separati da virgola. Gli altri arrivano dalla directory della rete.
    #[arg(long, value_delimiter = ',')]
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
    /// Avvia un relay dati. Con --announce entra anche nella rete dei messaggi, si annuncia
    /// nella directory e verifica la raggiungibilità degli altri relay (con --veilid-port fa
    /// anche da bootstrap della rete privata).
    Relay {
        #[arg(long, default_value = "0.0.0.0:3340")]
        bind: SocketAddr,
        /// URL con cui gli altri nodi raggiungono questo relay, es. http://203.0.113.7:3340
        #[arg(long)]
        public_url: Option<String>,
        /// Banda massima per client in Mbit/s
        #[arg(long)]
        limit_mbit: Option<u32>,
        /// Banda massima totale del relay in Mbit/s, per direzione
        #[arg(long)]
        total_mbit: Option<u32>,
        /// Annuncia il relay nella directory della rete
        #[arg(long)]
        announce: bool,
        /// Porta fissa UDP/TCP del nodo Veilid (da aprire sul firewall: nodo completo)
        #[arg(long)]
        veilid_port: Option<u16>,
        /// Fa da bootstrap della rete privata (richiede --veilid-port e --network-key)
        #[arg(long)]
        bootstrap_server: bool,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Condivide un file, lo annuncia nel catalogo e serve le richieste finché non si preme Ctrl+C
    Share {
        file: PathBuf,
        /// Parole chiave aggiuntive oltre a quelle ricavate dal nome del file
        #[arg(long, value_delimiter = ',')]
        keywords: Vec<String>,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Cerca nel catalogo i file che contengono tutte le parole indicate
    Search {
        query: String,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Scarica un file dato il suo hash
    Get {
        hash: String,
        /// File di destinazione
        #[arg(long)]
        out: PathBuf,
        /// Fornitori in parallelo al massimo
        #[arg(long, default_value_t = 4)]
        max_sources: usize,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Avvia il nodo completo con interfaccia web (sui VPS: --headless)
    App {
        #[arg(long, default_value = "./latens-data")]
        data: PathBuf,
        /// Non aprire il browser
        #[arg(long)]
        headless: bool,
    },
    /// Prova completa in un solo processo: relay locali, rete dei messaggi in memoria
    Demo {
        #[arg(long, default_value_t = 256)]
        size_mb: u64,
        #[arg(long, default_value_t = 5)]
        relays: usize,
        /// Quanti fornitori hanno il file
        #[arg(long, default_value_t = 3)]
        providers: usize,
        /// Interrompe il primo download dopo questi millisecondi e poi lo riprende
        #[arg(long)]
        interrupt_ms: Option<u64>,
        /// Spegne il primo fornitore dopo questi millisecondi dall'inizio del download
        #[arg(long)]
        kill_provider_ms: Option<u64>,
        /// Tetto di banda totale di ciascun relay locale, in Mbit/s
        #[arg(long)]
        relay_total_mbit: Option<u32>,
        /// Quanti relay simulare come saturi (rifiutano le connessioni nuove)
        #[arg(long, default_value_t = 0)]
        saturated_relays: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Relay { bind, public_url, limit_mbit, total_mbit, announce, veilid_port, bootstrap_server, net } => {
            let limits = data::RelayLimits {
                per_client: limit_mbit.map(|m| m.max(latens_node::config::MIN_RELAY_MBIT).saturating_mul(1_000_000 / 8)),
                total: total_mbit.map(|m| m.max(latens_node::config::MIN_RELAY_MBIT) as u64 * 1_000_000 / 8),
                load: None,
            };
            let (_server, url) = data::spawn_relay(bind, public_url.clone(), limits).await?;
            println!("relay attivo: {url}");
            if !announce {
                tokio::signal::ctrl_c().await?;
                return Ok(());
            }
            let public = public_url.context("--announce richiede --public-url")?;
            relays::public_socket(&public).context("--public-url dev'essere http://IP-pubblico:porta")?;
            let dir = net.data.clone();
            let id = tokio::task::spawn_blocking(move || PowIdentity::load_or_create(&dir, "relay")).await??;
            if bootstrap_server && (veilid_port.is_none() || net.network_key.is_none()) {
                bail!("--bootstrap-server richiede --veilid-port e --network-key");
            }
            let control = start_control_on(&net, veilid_port, bootstrap_server).await?;
            let every = std::time::Duration::from_secs(latens::directory::ANNOUNCE_EVERY_SECS);
            let mut route: Option<Vec<u8>> = None;
            loop {
                // Il primo nodo di una rete nuova non può creare route finché non arriva qualcun
                // altro: si annuncia senza verifiche e riprova al giro dopo.
                if route.is_none() {
                    match relays::serve_probes(&control).await {
                        Ok(r) => {
                            println!("verifiche di raggiungibilità attive per gli altri relay");
                            route = Some(r);
                        }
                        Err(e) => println!("verifiche non ancora disponibili: {e:#}"),
                    }
                }
                if let Some(t) = control.traffic().filter(|t| t.seconds > 0) {
                    let day = 86_400.0 / t.seconds as f64;
                    println!(
                        "traffico Veilid: {:.1}/{:.1} KB/s adesso, {:.1} MB scaricati / {:.1} MB inviati in {} min (≈ {:.0} MB al giorno), {} nodi",
                        t.bps_down as f64 / 1e3,
                        t.bps_up as f64 / 1e3,
                        t.total_down as f64 / 1e6,
                        t.total_up as f64 / 1e6,
                        t.seconds / 60,
                        (t.total_down + t.total_up) as f64 / 1e6 * day,
                        t.peers
                    );
                }
                let wait = match relays::announce(&control, &id, &public, limit_mbit.unwrap_or(0), route.clone().unwrap_or_default()).await {
                    Ok(()) => {
                        match relays::read_directory(&control).await {
                            Ok(d) => println!("annunciato; relay nella directory: {}", d.len()),
                            Err(_) => println!("annunciato"),
                        }
                        if route.is_some() { every } else { std::time::Duration::from_secs(30) }
                    }
                    Err(e) => {
                        println!("annuncio fallito: {e:#} (riprovo tra 30 s)");
                        std::time::Duration::from_secs(30)
                    }
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
            control.shutdown().await;
        }
        Cmd::Share { file, keywords, net } => {
            let store = FsStore::load(net.data.join("blobs")).await?;
            println!("calcolo l'hash di {}...", file.display());
            let path = std::path::absolute(&file)?;
            let size = std::fs::metadata(&path)?.len();
            let tag = store.blobs().add_path(path).await?;
            println!("hash: {}", tag.hash.to_hex());
            println!("dimensione: {:.1} MiB", size as f64 / 1048576.0);
            let control = start_control(&net).await?;
            let identity = catalog::Identity::load_or_create(&net.data)?;
            let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            // Annuncio nel catalogo ora e poi ogni 6 ore, finché il file resta condiviso.
            {
                let (control, hash, name) = (control.clone(), *tag.hash.as_bytes(), name.clone());
                tokio::spawn(async move {
                    loop {
                        match catalog::publish(&control, &identity, hash, size, &name, &keywords).await {
                            Ok(n) => println!("annunciato nel catalogo sotto {n} parole chiave"),
                            Err(e) => println!("annuncio nel catalogo fallito: {e:#}"),
                        }
                        tokio::time::sleep(std::time::Duration::from_secs(6 * 3600)).await;
                    }
                });
            }
            let book = relay_book(&net, &control).await?;
            println!("in ascolto delle richieste (Ctrl+C per uscire)");
            let provider = Arc::new(Provider {
                control: control.clone(),
                store: (*store).clone(),
                relays: book,
                hash: tag.hash,
                size,
            });
            tokio::select! {
                r = provider.serve() => r?,
                _ = tokio::signal::ctrl_c() => {}
            }
            control.shutdown().await;
        }
        Cmd::Search { query, net } => {
            let control = start_control(&net).await?;
            let t = Instant::now();
            let res = catalog::search(&control, &query).await;
            control.shutdown().await;
            let hits = res?;
            println!("{} risultati in {:.1} s", hits.len(), t.elapsed().as_secs_f64());
            for h in hits.iter().take(50) {
                println!(
                    "{}  {:>7} MiB  {:>2} fonti  {}",
                    session::hex(&h.hash),
                    h.size_mib,
                    h.publishers,
                    h.name
                );
            }
        }
        Cmd::Get { hash, out, max_sources, net } => {
            let hash: Hash = hash.parse().context("hash non valido")?;
            let store = FsStore::load(net.data.join("blobs")).await?;
            let control = start_control(&net).await?;
            let book = relay_book(&net, &control).await?;
            let opts = FetchOptions { max_sources, max_rounds: 5 };
            let res = fetch(&control, &store, &book, hash, &opts, None).await;
            control.shutdown().await;
            let report = res?;
            store.blobs().export(hash, std::path::absolute(&out)?).await?;
            print_report(&report);
            println!("salvato in {}", out.display());
        }
        Cmd::App { data, headless } => latens_node::app::run_blocking_web(data, headless).await?,
        Cmd::Demo { size_mb, relays, providers, interrupt_ms, kill_provider_ms, relay_total_mbit, saturated_relays } => {
            demo(size_mb, relays, providers, interrupt_ms, kill_provider_ms, relay_total_mbit, saturated_relays).await?
        }
    }
    Ok(())
}

/// Relay da usare: quelli passati con --relays più quelli vivi della directory.
async fn relay_book(net: &NetOpts, control: &Control) -> Result<Arc<RelayBook>> {
    let book = RelayBook::new(net.relays.clone());
    if let Err(e) = book.refresh(control).await {
        println!("directory dei relay non leggibile: {e:#}");
    }
    let list = book.current();
    if list.is_empty() {
        bail!("nessun relay noto: passa --relays o attendi che qualcuno si annunci nella directory");
    }
    println!("relay noti: {} ({} dalla directory)", list.len(), book.directory_len());
    book.spawn_refresh(control.clone(), std::time::Duration::from_secs(300));
    Ok(book)
}

async fn start_control(net: &NetOpts) -> Result<Control> {
    start_control_on(net, None, false).await
}

async fn start_control_on(net: &NetOpts, listen_port: Option<u16>, bootstrap_server: bool) -> Result<Control> {
    match &net.network_key {
        None => println!("collegamento alla rete dei messaggi (Veilid pubblica)..."),
        Some(_) => println!("collegamento alla rete dei messaggi (rete privata Latens)..."),
    }
    let t = Instant::now();
    let c = VeilidControl::start(
        &latens_node::control::veilid_dir(&net.data, net.network_key.as_deref()),
        VeilidSettings { network_key: net.network_key.clone(), bootstrap: net.bootstrap.clone(), listen_port, bootstrap_server },
    )
    .await?;
    println!("rete dei messaggi pronta in {:.1} s", t.elapsed().as_secs_f64());
    Ok(Control::Veilid(c))
}

fn print_report(r: &session::FetchReport) {
    let mib = r.bytes as f64 / 1048576.0;
    let secs = r.transfer.as_secs_f64().max(1e-3);
    if let Some(n) = r.first_negotiation {
        println!("prima trattativa conclusa a {:.2} s", n.as_secs_f64());
    }
    if r.resumed_pieces > 0 {
        println!("ripresi da locale {}/{} pezzi", r.resumed_pieces, r.total_pieces);
    }
    println!(
        "trasferiti {:.1} MiB in {:.2} s = {:.1} MiB/s ({:.0} Mbit/s), verificati BLAKE3",
        mib,
        secs,
        mib / secs,
        r.bytes as f64 * 8.0 / 1e6 / secs
    );
    for s in &r.sources {
        let state = s.error.as_deref().map(|e| format!(" — interrotto: {e}")).unwrap_or_default();
        println!("  {:>7.1} MiB da un fornitore via {}{state}", s.bytes as f64 / 1048576.0, s.relay);
    }
}

/// Tutto il flusso in un processo: utile per sviluppo e test senza rete.
async fn demo(
    size_mb: u64,
    n_relays: usize,
    n_providers: usize,
    interrupt_ms: Option<u64>,
    kill_provider_ms: Option<u64>,
    relay_total_mbit: Option<u32>,
    saturated_relays: usize,
) -> Result<()> {
    if n_relays == 0 || n_providers == 0 {
        bail!("servono almeno un relay e un fornitore");
    }
    let tmp = std::env::temp_dir().join(format!("latens-demo-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;

    let mut servers = Vec::new();
    let mut relays = Vec::new();
    for i in 0..n_relays {
        let limits = if i < saturated_relays {
            // Relay saturo: tetto di 10 Mbit/s e una linea che risulta sempre piena.
            let load = Arc::new(latens_node::load::NetLoad::default());
            load.set(u64::MAX / 4);
            data::RelayLimits { per_client: None, total: Some(10_000_000 / 8), load: Some(load) }
        } else {
            data::RelayLimits { per_client: None, total: relay_total_mbit.map(|m| m as u64 * 1_000_000 / 8), load: None }
        };
        let (s, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), None, limits).await?;
        if i < saturated_relays {
            println!("relay {url} simulato saturo");
        }
        relays.push(url.to_string());
        servers.push(s);
    }
    println!("relay locali: {}", relays.len());

    // File di prova pseudo-casuale (contenuto diverso a ogni esecuzione).
    let src = tmp.join("Latens Demo - Prova Città.bin");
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
    let mut hash = None;
    let mut first_store = None;
    for i in 0..n_providers {
        let store = FsStore::load(tmp.join(format!("b{i}"))).await?;
        if i == 0 {
            first_store = Some((*store).clone());
        }
        let tag = store.blobs().add_path(&src).await?;
        hash = Some(tag.hash);
        let ident = catalog::Identity::load_or_create(&tmp.join(format!("id{i}")))?;
        catalog::publish(&control, &ident, *tag.hash.as_bytes(), size_mb << 20, "Latens Demo - Prova Città.bin", &[]).await?;
        let provider = Arc::new(Provider {
            control: control.clone(),
            store: (*store).clone(),
            relays: RelayBook::new(relays.clone()),
            hash: tag.hash,
            size: size_mb << 20,
        });
        tokio::spawn(provider.serve());
    }
    let hash = hash.expect("almeno un fornitore");
    println!("file di prova: {size_mb} MiB su {n_providers} fornitori, hash {}", hash.to_hex());

    let hits = catalog::search(&control, "prova citta").await?;
    let found = hits.first().ok_or_else(|| anyhow::anyhow!("la ricerca non trova il file"))?;
    println!(
        "ricerca \"prova citta\": {} risultato, \"{}\" da {} fonti, hash {}",
        hits.len(),
        found.name,
        found.publishers,
        session::hex(&found.hash[..8])
    );
    if found.hash != *hash.as_bytes() {
        bail!("la ricerca ha restituito un hash diverso");
    }

    let store_a = FsStore::load(tmp.join("a")).await?;
    let book_a = RelayBook::new(relays.clone());
    let opts = FetchOptions { max_sources: 4, max_rounds: 3 };
    if let (Some(ms), Some(victim)) = (kill_provider_ms, first_store) {
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
            println!("--- spengo il primo fornitore ---");
            victim.shutdown().await.ok();
        });
    }
    if let Some(ms) = interrupt_ms {
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(ms),
            fetch(&control, &store_a, &book_a, hash, &opts, None),
        )
        .await;
        println!("primo download interrotto dopo {ms} ms ({})", if first.is_err() { "a metà" } else { "già finito" });
    }
    let report = fetch(&control, &store_a, &book_a, hash, &opts, None).await?;
    let out = tmp.join("ricevuto.bin");
    store_a.blobs().export(hash, &out).await?;
    print_report(&report);

    let same = blake3::hash(&std::fs::read(&src)?) == blake3::hash(&std::fs::read(&out)?);
    println!("file ricevuto identico all'originale: {}", if same { "sì" } else { "NO" });
    std::fs::remove_dir_all(&tmp).ok();
    if !same {
        bail!("il file ricevuto è diverso");
    }
    Ok(())
}
