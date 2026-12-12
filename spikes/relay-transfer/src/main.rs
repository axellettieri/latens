//! Spike Fase 0: trasferimento dati forzato attraverso un relay iroh proprio.
//!
//! Verifica tre cose:
//! 1. iroh può essere forzato a non usare mai connessioni dirette (solo relay);
//! 2. i relay possono essere nostri, al posto di quelli di n0;
//! 3. quanta banda si ottiene passando dal relay.
//!
//! Comandi:
//!   relay    avvia un relay HTTP (solo per prove, niente TLS)
//!   provide  attende una connessione e invia N MB
//!   fetch    si collega al fornitore tramite il relay e misura la velocità
//!   local    relay + fornitore + richiedente nello stesso processo

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use iroh::{
    address_lookup::AddrFilter, endpoint::presets, Endpoint, EndpointAddr, EndpointId, RelayMap,
    RelayMode, RelayUrl, TransportAddr,
};
use iroh_relay::server::{RelayConfig, RelayUrls, Server, ServerConfig};

const ALPN: &[u8] = b"latens/spike-relay/0";
const CHUNK: usize = 1 << 20; // 1 MiB, come i blocchi previsti nel design

#[derive(Parser)]
#[command(about = "Latens spike: trasferimento forzato tramite relay")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Avvia un relay HTTP senza TLS (solo per prove)
    Relay {
        /// Indirizzo su cui ascoltare
        #[arg(long, default_value = "0.0.0.0:3340")]
        bind: SocketAddr,
        /// URL pubblico con cui i client raggiungono il relay, es. http://1.2.3.4:3340
        #[arg(long)]
        public_url: Option<String>,
    },
    /// Attende un richiedente e gli invia N MiB attraverso il relay
    Provide {
        #[arg(long)]
        relay: RelayUrl,
        #[arg(long, default_value_t = 1024)]
        size_mb: u64,
    },
    /// Scarica dal fornitore indicato attraverso il relay e misura la velocità
    Fetch {
        #[arg(long)]
        relay: RelayUrl,
        /// EndpointId stampato da `provide`
        #[arg(long)]
        peer: EndpointId,
    },
    /// Relay, fornitore e richiedente nello stesso processo
    Local {
        #[arg(long, default_value_t = 256)]
        size_mb: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Relay { bind, public_url } => {
            let (_server, url) = spawn_relay(bind, public_url).await?;
            println!("relay attivo: {url}");
            tokio::signal::ctrl_c().await?;
        }
        Cmd::Provide { relay, size_mb } => {
            let ep = relay_only_endpoint(relay).await?;
            println!("fornitore pronto, id: {}", ep.id());
            println!("sul richiedente: fetch --relay <url> --peer {}", ep.id());
            provide(&ep, size_mb).await?;
            ep.close().await;
        }
        Cmd::Fetch { relay, peer } => {
            let ep = relay_only_endpoint(relay.clone()).await?;
            fetch(&ep, peer, relay).await?;
            ep.close().await;
        }
        Cmd::Local { size_mb } => {
            let (_server, url) = spawn_relay((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
            println!("relay locale: {url}");
            let provider = relay_only_endpoint(url.clone()).await?;
            let fetcher = relay_only_endpoint(url.clone()).await?;
            let peer = provider.id();
            let p = provider.clone();
            let task = tokio::spawn(async move { provide(&p, size_mb).await });
            fetch(&fetcher, peer, url).await?;
            task.await??;
            fetcher.close().await;
            provider.close().await;
        }
    }
    Ok(())
}

/// Avvia un relay iroh solo HTTP. In produzione il relay userà TLS.
async fn spawn_relay(bind: SocketAddr, public_url: Option<String>) -> Result<(Server, RelayUrl)> {
    let listener = std::net::TcpListener::bind(bind).context("bind del relay")?;
    let local = listener.local_addr()?;
    let url: RelayUrl = match public_url {
        Some(u) => u.parse().context("public_url non valido")?,
        None if local.ip().is_unspecified() => {
            format!("http://127.0.0.1:{}", local.port()).parse()?
        }
        None => format!("http://{local}").parse()?,
    };
    let mut relay = RelayConfig::from_http_listener(listener)?;
    relay.relay_urls = Some(RelayUrls::new([url.clone()])?);
    let mut config = ServerConfig::default();
    config.relay = Some(relay);
    let server = Server::spawn(config).await?;
    Ok((server, url))
}

/// Endpoint che può comunicare SOLO attraverso il relay indicato:
/// nessun socket UDP diretto, nessun relay di n0, nessun indirizzo IP pubblicato.
/// La chiave è generata a ogni avvio, quindi effimera.
async fn relay_only_endpoint(relay: RelayUrl) -> Result<Endpoint> {
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(RelayMap::from(relay)))
        .clear_ip_transports()
        .addr_filter(AddrFilter::relay_only())
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await?;
    tokio::time::timeout(Duration::from_secs(15), ep.online())
        .await
        .context("relay non raggiungibile entro 15 s")?;
    Ok(ep)
}

async fn provide(ep: &Endpoint, size_mb: u64) -> Result<()> {
    let incoming = ep.accept().await.context("endpoint chiuso")?;
    let conn = incoming.await?;
    println!("richiedente collegato: {}", conn.remote_id());
    let mut send = conn.open_uni().await?;
    let block = vec![0x5Au8; CHUNK];
    for _ in 0..size_mb {
        send.write_all(&block).await?;
    }
    send.finish()?;
    // Attende che il richiedente chiuda dopo aver letto tutto.
    conn.closed().await;
    Ok(())
}

async fn fetch(ep: &Endpoint, peer: EndpointId, relay: RelayUrl) -> Result<()> {
    let addr = EndpointAddr::from_parts(peer, [TransportAddr::Relay(relay)]);
    let t0 = Instant::now();
    let conn = ep.connect(addr, ALPN).await?;
    let handshake = t0.elapsed();

    let mut recv = conn.accept_uni().await?;
    let mut buf = vec![0u8; CHUNK];
    let mut total: u64 = 0;
    let t1 = Instant::now();
    while let Some(n) = recv.read(&mut buf).await? {
        total += n as u64;
    }
    let secs = t1.elapsed().as_secs_f64();

    let paths = conn.paths();
    let direct = paths.iter().any(|p| p.is_ip());
    conn.close(0u32.into(), b"done");

    println!("handshake: {:.0} ms", handshake.as_secs_f64() * 1000.0);
    println!(
        "ricevuti {:.1} MiB in {:.2} s = {:.1} MiB/s ({:.0} Mbit/s)",
        total as f64 / CHUNK as f64,
        secs,
        total as f64 / CHUNK as f64 / secs,
        total as f64 * 8.0 / 1e6 / secs
    );
    println!(
        "percorsi: {} aperti, diretto: {}",
        paths.len(),
        if direct { "SÌ" } else { "no" }
    );
    if direct {
        bail!("trovato un percorso diretto: il relay-only non è rispettato");
    }
    Ok(())
}
