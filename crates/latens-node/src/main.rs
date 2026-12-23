#![recursion_limit = "256"]
//! `latens` — nodo della rete Latens da riga di comando.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Instant};

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use iroh_blobs::{store::fs::FsStore, Hash};
use latens::catalog::ContentKind;

use latens_node::{
    catalog,
    control::{Control, MemControl, VeilidControl, VeilidSettings},
    credits::{UploadSlots, Wallet},
    data,
    relays::{self, PowIdentity, RelayBook},
    session::{self, fetch, FetchOptions, Provider},
};

#[derive(Parser)]
#[command(
    name = "latens",
    version,
    about = "Latens: file sharing P2P difficile da monitorare"
)]
struct Cli {
    /// Lingua dei messaggi (en, it, es, fr, de, pt, nl, pl, ru, uk, ja, zh); predefinita: inglese, o LATENS_LANG
    #[arg(long, global = true)]
    language: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

/// Mette un contenuto nel catalogo locale replicato (fase 10): un registro di un solo
/// blocco firmato con l'identità della cartella dati, servito come una release, e la sua
/// testa nella directory con il segnale di vita. Restituisce la casella della testa.
async fn announce_in_feed(
    control: &Control,
    store: &FsStore,
    relays: Arc<RelayBook>,
    identity: &Arc<catalog::Identity>,
    hash: [u8; 32],
    kind: ContentKind,
    size: u64,
    name: &str,
) -> Result<Arc<FeedHead>> {
    use latens_node::feed::{build_blocks, Op};
    let now = latens_node::app::now_secs();
    // La sequenza è l'ora: sempre più alta di quella di un avvio precedente.
    let seq = now;
    let ops = vec![Op::Add {
        hash,
        kind: u8::from(kind == ContentKind::Folder),
        size,
        name: name.to_string(),
        sha256: None,
        flags: 0,
        ext: Vec::new(),
    }];
    let block = build_blocks(identity, seq, None, now, true, ops)?
        .pop()
        .context("blocco")?;
    let bytes = block.encode();
    let tag = store.add_bytes(bytes.clone()).await?;
    let provider = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (**store).clone(),
        relays,
        hash: tag.hash,
        size: bytes.len() as u64,
        slots: UploadSlots::new(4),
        table: true,
        inbox: true,
    });
    tokio::spawn(provider.serve());
    let fh = Arc::new(FeedHead {
        seq,
        block: block.hash(),
        slot: std::sync::Mutex::new(None),
    });
    let (c, id, f) = (control.clone(), identity.clone(), fh.clone());
    tokio::spawn(async move {
        loop {
            match f.publish(&c, &id, true).await {
                Ok(()) => println!("{}", latens_node::tr!("cli.main.in_catalog")),
                Err(e) => println!(
                    "{}",
                    latens_node::tr!("cli.main.annuncio_nel_catalogo_fallito", format!("{e:#}"))
                ),
            }
            tokio::time::sleep(std::time::Duration::from_secs(
                latens_node::heads::HEARTBEAT_SECS,
            ))
            .await;
        }
    });
    Ok(fh)
}

/// La testa del registro di un solo blocco di `share` e `publish`.
struct FeedHead {
    seq: u64,
    block: [u8; 32],
    slot: std::sync::Mutex<Option<(u16, u16)>>,
}

impl FeedHead {
    async fn publish(
        &self,
        control: &Control,
        identity: &catalog::Identity,
        online: bool,
    ) -> Result<()> {
        let now = latens_node::app::now_secs();
        let head = latens_node::heads::Head::new(
            identity,
            self.seq,
            Some(self.block),
            Some((self.seq, self.block)),
            now,
            online,
        );
        let hint = *self.slot.lock().unwrap();
        let slot = latens_node::heads::publish_head(control, &head, hint, now).await?;
        *self.slot.lock().unwrap() = Some(slot);
        Ok(())
    }

    /// Alla chiusura: segnale "spento", le nostre release risultano subito non scaricabili.
    async fn offline(&self, control: &Control, identity: &catalog::Identity) {
        println!("{}", latens_node::tr!("cli.app.withdrawing"));
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            self.publish(control, identity, false),
        )
        .await;
    }
}

/// GET minimale su 127.0.0.1 (l'interfaccia del nodo stesso), senza dipendenze in più.
async fn http_get_local(addr: &str, path: &str, token: &str) -> Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nx-latens-token: {token}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(120), s.read_to_end(&mut buf)).await??;
    let text = String::from_utf8_lossy(&buf).to_string();
    Ok(match text.split_once("\r\n\r\n") {
        Some((_, body)) => body.to_string(),
        None => text,
    })
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Lingua scelta prima di leggere gli argomenti (serve anche per tradurre l'aiuto).
fn early_language() -> &'static str {
    let args: Vec<String> = std::env::args().collect();
    let requested = args.iter().enumerate().find_map(|(i, a)| {
        a.strip_prefix("--language=")
            .map(str::to_string)
            .or_else(|| {
                (a == "--language")
                    .then(|| args.get(i + 1).cloned())
                    .flatten()
            })
    });
    // La riga di comando è in inglese, salvo --language o LATENS_LANG.
    let env = std::env::var("LATENS_LANG").ok();
    latens_node::i18n::set_language(requested.or(env).as_deref().or(Some("en")))
}

/// Testi di aiuto: chiave per il comando principale, i sottocomandi e le opzioni.
fn help_key(sub: Option<&str>, arg: Option<&str>) -> String {
    match (sub, arg) {
        (None, None) => "help.about".into(),
        (None, Some(a)) => format!("help.arg.{a}"),
        (Some(s), None) => format!("help.cmd.{s}"),
        (Some(s), Some(a)) => format!("help.cmd.{s}.{a}"),
    }
}

/// Sostituisce i testi di aiuto (scritti in italiano nel codice) con quelli della lingua.
/// Per un'opzione si cerca prima la chiave del sottocomando, poi quella generica.
fn translate_help(mut cmd: clap::Command) -> clap::Command {
    use latens_node::i18n::t_opt;
    if let Some(t) = t_opt(&help_key(None, None)) {
        cmd = cmd.about(t);
    }
    cmd = cmd.mut_args(
        |a| match t_opt(&help_key(None, Some(a.get_id().as_str()))) {
            Some(t) => a.help(t),
            None => a,
        },
    );
    let subs: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for name in subs {
        cmd = cmd.mut_subcommand(&name, |mut sc| {
            if let Some(t) = t_opt(&help_key(Some(&name), None)) {
                sc = sc.about(t);
            }
            sc.mut_args(|a| {
                let id = a.get_id().as_str().to_string();
                match t_opt(&help_key(Some(&name), Some(&id)))
                    .or_else(|| t_opt(&help_key(None, Some(&id))))
                {
                    Some(t) => a.help(t),
                    None => a,
                }
            })
        });
    }
    cmd
}

#[derive(Args, Clone)]
struct NetOpts {
    /// Cartella dei dati del nodo (store dei blob e stato Veilid)
    #[arg(long, default_value = "./latens-data")]
    data: PathBuf,
    /// Relay dati di partenza, separati da virgola. Gli altri arrivano dalla directory della rete.
    #[arg(long, value_delimiter = ',')]
    relays: Vec<String>,
    /// Rete Veilid: senza, la rete privata di Latens; "public" per la rete Veilid pubblica (prove)
    #[arg(long)]
    network_key: Option<String>,
    /// Indirizzo IP su cui ascolta il nodo Veilid (per più nodi sulla stessa macchina)
    #[arg(long)]
    veilid_ip: Option<std::net::IpAddr>,
    /// Record di bootstrap della rete privata, come lo stampa il nodo di bootstrap
    /// ("0|0|VLD0:...|IP|T5150,U5150"); si può ripetere
    #[arg(long)]
    bootstrap_record: Vec<String>,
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
        /// Indirizzo di ascolto; [::]:porta ascolta su IPv6 e IPv4 insieme
        #[arg(long, default_value = "[::]:3340")]
        bind: SocketAddr,
        /// URL con cui gli altri nodi raggiungono questo relay, es. http://203.0.113.7:3340;
        /// più URL separati da virgola (IPv4 e IPv6: http://[2001:db8::1]:3340)
        #[arg(long, value_delimiter = ',')]
        public_url: Vec<String>,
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
        #[command(flatten)]
        net: NetOpts,
    },
    /// Pubblica una cartella intera (una voce nel catalogo, un hash) e la serve fino a Ctrl+C
    Publish {
        dir: PathBuf,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Condivide un file in privato: stampa il codice da passare, non lo annuncia, lo serve fino a Ctrl+C
    SharePrivate {
        file: PathBuf,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Scarica un file condiviso in privato dal suo codice latens:<hash>#<chiave>
    GetCode {
        code: String,
        /// Cartella in cui salvarlo (il nome è quello originale)
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Nodo di solo bootstrap della rete privata, per server a traffico limitato: niente relay dati né condivisioni, e nella rete dei messaggi solo l'accoglienza dei nodi nuovi
    Bootstrap {
        /// Porta UDP/TCP del nodo Veilid, da aprire sul firewall
        #[arg(long, default_value_t = 5150)]
        veilid_port: u16,
        /// IP pubblico del server, scritto nel record di bootstrap
        #[arg(long)]
        public_host: String,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Stampa l'identità del relay di questo nodo (la crea se manca). Serve per indicarlo come relay di avvio ad altri nodi: "relay_seeds": ["IDENTITÀ@http://IP:PORTA"] nel loro config.json
    RelayId {
        /// Cartella dei dati del nodo
        #[arg(long, default_value = "./latens-data")]
        data: PathBuf,
    },
    /// Per gli enti: crea una chiave per firmare liste di hash (file privato da custodire) e
    /// stampa la chiave pubblica da far aggiungere ai nodi
    ListKey {
        /// File in cui scrivere la chiave privata
        out: PathBuf,
    },
    /// Per gli enti: firma un elenco di hash SHA-256 o BLAKE3 (uno per riga) in una lista da
    /// distribuire nella rete (la si importa in un nodo dalle impostazioni)
    ListSign {
        /// File della chiave privata (da `list-key`)
        #[arg(long)]
        key: PathBuf,
        /// Nome dell'ente
        #[arg(long)]
        name: String,
        /// Numero della lista: deve crescere a ogni nuova versione
        #[arg(long)]
        seq: u64,
        /// Elenco degli hash in testo
        input: PathBuf,
        /// File della lista firmata
        out: PathBuf,
    },
    /// Apre nel browser l'interfaccia del nodo acceso (anche il servizio di sistema su Linux)
    Open {
        /// Cartella dati del nodo; senza, quella del servizio o quella dell'utente
        #[arg(long)]
        data: Option<PathBuf>,
    },
    /// Diagnostica della rete dei messaggi di un nodo avviato (`latens app`) sulla cartella dati
    Diag {
        /// Comandi di diagnostica di Veilid; senza, una serie di comandi utili
        cmd: Vec<String>,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Elenca le teste dei registri del catalogo locale presenti nella rete (fase 10)
    Heads {
        #[command(flatten)]
        net: NetOpts,
    },
    /// Diagnostica: solo il nodo Veilid con le capacità di un nodo app (DHT, messaggi), senza
    /// nessuna attività di Latens. Serve a misurare il traffico che Veilid fa da solo.
    #[command(hide = true)]
    Idle {
        #[command(flatten)]
        net: NetOpts,
        /// Porta UDP/TCP del nodo Veilid
        #[arg(long)]
        veilid_port: Option<u16>,
        /// Indirizzo pubblico del nodo (rete privata senza altri che lo confermino)
        #[arg(long)]
        public_host: Option<String>,
    },
    /// Cerca nel catalogo locale della cartella dati (lo tiene aggiornato un nodo completo, `latens app`) i file che contengono tutte le parole indicate
    Search {
        /// Parole da cercare (anche senza virgolette)
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Scarica un file (o con --folder una cartella pubblicata) dato il suo hash
    Get {
        hash: String,
        /// File di destinazione (con --folder: cartella in cui ricrearla)
        #[arg(long)]
        out: PathBuf,
        /// L'hash è quello di una cartella pubblicata
        #[arg(long)]
        folder: bool,
        /// Fornitori in parallelo al massimo
        #[arg(long, default_value_t = 4)]
        max_sources: usize,
        /// Arrotonda il volume di ogni connessione a una scala a gradini (fino a +12,5%)
        #[arg(long)]
        hide_sizes: bool,
        #[command(flatten)]
        net: NetOpts,
    },
    /// Simulazione con molti nodi in un processo: relay veri su 127.0.0.1, rete dei
    /// messaggi in memoria con ritardi, caos a metà prova (fornitori e relay spenti)
    Simulate {
        #[arg(long, default_value_t = 70)]
        relays: usize,
        #[arg(long, default_value_t = 80)]
        files: usize,
        #[arg(long, default_value_t = 40)]
        downloads: usize,
        #[arg(long, default_value_t = 9216)]
        max_file_kib: u64,
        #[arg(long, default_value_t = 20)]
        kill_providers_pct: u32,
        #[arg(long, default_value_t = 10)]
        kill_relays: usize,
    },
    /// Prova in locale cartella pubblicata e condivisione privata (tutto in memoria)
    DemoContent {
        #[arg(long, default_value_t = 2)]
        providers: usize,
        #[arg(long, default_value_t = 1)]
        saturated_relays: usize,
        /// Interrompe il primo download della cartella dopo questi millisecondi, poi riprende
        #[arg(long)]
        interrupt_ms: Option<u64>,
    },
    /// Prova in locale la coda con precedenza: un fornitore con un solo posto, due richiedenti
    /// in attesa, uno con un gettone di contributo
    DemoCredits,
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
        /// Scala a gradini sul volume delle connessioni
        #[arg(long)]
        hide_sizes: bool,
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
    // Diagnostica: LATENS_LOG=veilid_core=debug (sintassi di RUST_LOG) scrive su stderr i
    // messaggi interni di Veilid e di Latens. Spento se la variabile manca.
    if let Ok(filter) = std::env::var("LATENS_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .try_init();
    }
    // Console di Windows: testi in UTF-8 (accenti, ü, giapponese...), non nella code page OEM.
    #[cfg(windows)]
    {
        extern "system" {
            fn SetConsoleOutputCP(code_page: u32) -> i32;
        }
        // SAFETY: funzione di kernel32 senza puntatori; 65001 = UTF-8.
        unsafe {
            SetConsoleOutputCP(65001);
        }
    }
    early_language();
    let matches = translate_help(<Cli as clap::CommandFactory>::command()).get_matches();
    let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches)?;
    if cli.language.is_some() {
        latens_node::i18n::set_language(cli.language.as_deref());
    }
    match cli.cmd {
        Cmd::Relay {
            bind,
            public_url,
            limit_mbit,
            total_mbit,
            announce,
            veilid_port,
            bootstrap_server,
            net,
        } => {
            let dir = net.data.clone();
            let id = Arc::new(
                tokio::task::spawn_blocking(move || PowIdentity::load_or_create(&dir, "relay"))
                    .await??,
            );
            let signer: data::RelaySigner = {
                let id = id.clone();
                Arc::new(move |m: &[u8]| id.sign(m))
            };
            // Pagine servite dal relay stesso: annuncio firmato ed elenco dei pari.
            let pages: Arc<data::RelayPages> = Arc::default();
            let limits = data::RelayLimits {
                per_client: limit_mbit.map(|m| {
                    m.max(latens_node::config::MIN_RELAY_MBIT)
                        .saturating_mul(1_000_000 / 8)
                }),
                total: total_mbit
                    .map(|m| m.max(latens_node::config::MIN_RELAY_MBIT) as u64 * 1_000_000 / 8),
                load: None,
                signer: Some(signer),
                pages: Some(pages.clone()),
            };
            let (_server, url) = data::spawn_relay(bind, public_url.clone(), limits).await?;
            println!("{}", latens_node::tr!("cli.main.relay_attivo", url));
            // Serve per fissare questo relay come relay di avvio (`relay_seeds`) su altri nodi.
            println!(
                "{}",
                latens_node::tr!(
                    "cli.app.relay_identity",
                    latens_node::session::hex(&id.public())
                )
            );
            if !announce {
                tokio::signal::ctrl_c().await?;
                return Ok(());
            }
            anyhow::ensure!(
                !public_url.is_empty(),
                "{}",
                latens_node::tr!("cli.main.announce_richiede_public_url")
            );
            for u in &public_url {
                relays::public_socket(u)
                    .with_context(|| latens_node::tr!("cli.main.public_url_dev_essere_http", u))?;
            }
            let net_key = latens_node::control::effective_network_key(net.network_key.as_deref());
            if bootstrap_server && (veilid_port.is_none() || net_key.is_none()) {
                bail!(
                    "{}",
                    latens_node::tr!("cli.main.bootstrap_server_richiede_veilid_port")
                );
            }
            // Per il record di bootstrap: l'IP pubblico, IPv4 se c'è.
            let host = public_url
                .iter()
                .filter_map(|u| relays::public_socket(u).ok())
                .min_by_key(|a| a.is_ipv6())
                .map(|a| a.ip().to_string());
            let control =
                start_control_on(&net, veilid_port, bootstrap_server, host, false).await?;
            let issuer = latens_node::credits::Issuer::new(&net.data);
            // Rubrica: serve per l'elenco dei pari da pubblicare e per presentare agli
            // altri i relay che verifichiamo.
            let seeds = latens_node::relay_book::effective_seeds(
                net_key.as_deref() == Some(latens_node::control::LATENS_NETWORK_KEY),
                &[],
            );
            let book = RelayBook::open(net.relays.clone(), seeds, &net.data);
            book.spawn_refresh(control.clone(), std::time::Duration::from_secs(300));
            let publisher = relays::RelayPublisher::new(id.clone(), pages);
            let every = std::time::Duration::from_secs(300);
            let mut probes: Option<relays::ProbeService> = None;
            loop {
                // Il primo nodo di una rete nuova non può creare route finché non arriva qualcun
                // altro: si annuncia senza verifiche e riprova al giro dopo. Una route morta
                // si sostituisce (e l'annuncio si rifirma con quella nuova).
                if probes.as_ref().is_none_or(|p| !p.alive()) {
                    match relays::serve_probes(&control, issuer.clone(), Some(book.clone())).await
                    {
                        Ok(p) => {
                            println!(
                                "{}",
                                latens_node::tr!(
                                    "cli.main.verifiche_di_raggiungibilita_attive_per"
                                )
                            );
                            probes = Some(p);
                        }
                        Err(e) => {
                            probes = None;
                            println!(
                                "{}",
                                latens_node::tr!(
                                    "cli.main.verifiche_non_ancora_disponibili",
                                    format!("{e:#}")
                                )
                            )
                        }
                    }
                }
                if let Some(t) = control.traffic().filter(|t| t.seconds > 0) {
                    // La stima giornaliera solo dopo 10 minuti: all'avvio Veilid riempie la sua
                    // tabella e il traffico dei primi secondi, moltiplicato per un giorno,
                    // darebbe numeri senza senso.
                    let stima = if t.seconds >= 600 {
                        let day = 86_400.0 / t.seconds as f64;
                        latens_node::tr!(
                            "cli.main.mb_al_giorno",
                            format!("{:.0}", (t.total_down + t.total_up) as f64 / 1e6 * day)
                        )
                    } else {
                        String::new()
                    };
                    println!(
                        "{}",
                        latens_node::tr!(
                            "cli.main.traffico_veilid_kb_s_adesso",
                            format!("{:.1}", t.bps_down as f64 / 1e3),
                            format!("{:.1}", t.bps_up as f64 / 1e3),
                            format!("{:.1}", t.total_down as f64 / 1e6),
                            format!("{:.1}", t.total_up as f64 / 1e6),
                            t.seconds / 60,
                            stima,
                            t.peers
                        )
                    );
                }
                // Un annuncio per URL (IPv4 e IPv6), stessa identità: sulla pagina del relay,
                // nel suo record di proprietà e nell'indice condiviso.
                let route = probes.as_ref().map(|p| p.route.clone()).unwrap_or_default();
                let own = publisher.prepare(
                    &public_url,
                    limit_mbit.unwrap_or(0),
                    &route,
                    &issuer.public_keys().await.unwrap_or_default(),
                );
                book.note_own(&own);
                let wait = match publisher.publish(&control, &book).await {
                    Ok(()) => {
                        publisher.update_peers(&book);
                        println!(
                            "{}",
                            latens_node::tr!(
                                "cli.main.annunciato_relay_nella_directory",
                                book.directory_len()
                            )
                        );
                        if probes.is_some() {
                            every
                        } else {
                            std::time::Duration::from_secs(30)
                        }
                    }
                    Err(e) => {
                        println!(
                            "{}",
                            latens_node::tr!(
                                "cli.main.annuncio_fallito_riprovo_tra_s",
                                format!("{e:#}")
                            )
                        );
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
        Cmd::Share { file, net } => {
            let store = FsStore::load(net.data.join("blobs")).await?;
            println!(
                "{}",
                latens_node::tr!("cli.main.calcolo_l_hash_di", file.display())
            );
            let path = std::path::absolute(&file)?;
            let size = std::fs::metadata(&path)?.len();
            let tag = store.blobs().add_path(path).await?;
            println!("{}", latens_node::tr!("cli.main.hash", tag.hash.to_hex()));
            println!(
                "{}",
                latens_node::tr!(
                    "cli.main.dimensione_mib",
                    format!("{:.1}", size as f64 / 1048576.0)
                )
            );
            let control = start_control(&net).await?;
            let identity = Arc::new(catalog::Identity::load_or_create(&net.data)?);
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let book = relay_book(&net, &control).await?;
            let fh = announce_in_feed(
                &control,
                &store,
                book.clone(),
                &identity,
                *tag.hash.as_bytes(),
                ContentKind::File,
                size,
                &name,
            )
            .await?;
            println!(
                "{}",
                latens_node::tr!("cli.main.in_ascolto_delle_richieste_ctrl")
            );
            let provider = Arc::new(Provider {
                kind: ContentKind::File,
                control: control.clone(),
                store: (*store).clone(),
                relays: book,
                hash: tag.hash,
                size,
                slots: UploadSlots::new(8),
                table: true,
                inbox: true,
            });
            tokio::select! {
                r = provider.serve() => r?,
                _ = latens_node::app::shutdown_signal() => {}
            }
            fh.offline(&control, &identity).await;
            control.shutdown().await;
        }
        Cmd::Publish { dir, net } => {
            let dir = std::path::absolute(&dir)?;
            let store = FsStore::load(net.data.join("blobs")).await?;
            println!(
                "{}",
                latens_node::tr!("cli.main.preparo_la_cartella", dir.display())
            );
            let built = latens_node::content::build_folder(&store, &dir).await?;
            println!("{}", latens_node::tr!("cli.main.hash", built.root.to_hex()));
            println!(
                "{}",
                latens_node::tr!(
                    "cli.main.file_mib",
                    built.files,
                    format!("{:.1}", built.size as f64 / 1048576.0)
                )
            );
            let control = start_control(&net).await?;
            let identity = Arc::new(catalog::Identity::load_or_create(&net.data)?);
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "cartella".into());
            let book = relay_book(&net, &control).await?;
            let fh = announce_in_feed(
                &control,
                &store,
                book.clone(),
                &identity,
                *built.root.as_bytes(),
                ContentKind::Folder,
                built.size,
                &name,
            )
            .await?;
            println!(
                "{}",
                latens_node::tr!("cli.main.in_ascolto_delle_richieste_ctrl")
            );
            let provider = Arc::new(Provider {
                kind: ContentKind::Folder,
                control: control.clone(),
                store: (*store).clone(),
                relays: book,
                hash: built.root,
                size: built.size,
                slots: UploadSlots::new(8),
                table: true,
                inbox: true,
            });
            tokio::select! {
                r = provider.serve() => r?,
                _ = latens_node::app::shutdown_signal() => {}
            }
            fh.offline(&control, &identity).await;
            drop(built.tag);
            control.shutdown().await;
        }
        Cmd::SharePrivate { file, net } => {
            let store = FsStore::load(net.data.join("blobs")).await?;
            let share = latens_node::content::create_private(
                &store,
                &net.data,
                &std::path::absolute(&file)?,
            )
            .await?;
            let code = share
                .share_code()
                .with_context(|| latens_node::tr!("cli.main.codice_non_valido"))?;
            println!(
                "{}",
                latens_node::tr!("cli.main.codice_da_passare_al_destinatario", share.code)
            );
            println!("{}", latens_node::tr!("cli.main.la_parte_dopo_e_la"));
            let control = start_control(&net).await?;
            let book = relay_book(&net, &control).await?;
            println!(
                "{}",
                latens_node::tr!("cli.main.in_ascolto_delle_richieste_ctrl")
            );
            let provider = Arc::new(Provider {
                kind: ContentKind::File,
                control: control.clone(),
                store: (*store).clone(),
                relays: book,
                hash: Hash::from_bytes(code.hash),
                size: share.size,
                slots: UploadSlots::new(8),
                table: true,
                inbox: true,
            });
            tokio::select! {
                r = provider.serve() => r?,
                _ = tokio::signal::ctrl_c() => {}
            }
            control.shutdown().await;
        }
        Cmd::GetCode { code, out, net } => {
            let code = latens::private::ShareCode::parse(&code)
                .with_context(|| latens_node::tr!("cli.main.codice_non_valido_latens_hash"))?;
            let hash = Hash::from_bytes(code.hash);
            let store = FsStore::load(net.data.join("blobs")).await?;
            let control = start_control(&net).await?;
            let book = relay_book(&net, &control).await?;
            let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
                max_sources: 4,
                max_rounds: 5,
                max_size: None,
                expected_size: None,
                admit: None,
                wallet: Some(Wallet::load(&net.data)),
                min_relays_to_spend: latens::credits::MIN_RELAYS_TO_SPEND,
                hide_sizes: false,
                ranges: None,
            };
            let res = fetch(
                &control,
                &store,
                &book,
                hash,
                ContentKind::File,
                &opts,
                None,
            )
            .await;
            control.shutdown().await;
            let report = res?;
            let saved =
                latens_node::content::open_private(&store, &code, &std::path::absolute(&out)?)
                    .await?;
            print_report(&report);
            println!(
                "{}",
                latens_node::tr!("cli.main.decifrato_e_salvato_in", saved.display())
            );
        }
        Cmd::Bootstrap {
            veilid_port,
            public_host,
            net,
        } => {
            if latens_node::control::effective_network_key(net.network_key.as_deref()).is_none() {
                bail!("{}", latens_node::tr!("cli.main.bootstrap_needs_private"));
            }
            let control =
                start_control_on(&net, Some(veilid_port), true, Some(public_host), true).await?;
            let v = &control;
            loop {
                tokio::select! {
                    _ = latens_node::app::shutdown_signal() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(600)) => {
                        if let Some(t) = v.traffic() {
                            println!(
                                "{}",
                                latens_node::tr!(
                                    "cli.main.bootstrap_status",
                                    t.peers,
                                    t.network_size,
                                    format!("{:.1}", t.bps_down as f64 / 1024.0),
                                    format!("{:.1}", t.bps_up as f64 / 1024.0)
                                )
                            );
                        }
                    }
                }
            }
        }
        Cmd::RelayId { data } => {
            // Solo la chiave pubblica: il file relay.key resta dov'è.
            let id =
                tokio::task::spawn_blocking(move || PowIdentity::load_or_create(&data, "relay"))
                    .await??;
            println!("{}", latens_node::session::hex(&id.public()));
        }
        Cmd::ListKey { out } => {
            anyhow::ensure!(
                !out.exists(),
                "{}",
                latens_node::tr!("cli.lists.key_exists", out.display())
            );
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("generatore casuale del sistema");
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            let hex = latens_node::lists::hex(&seed);
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&out)?
                    .write_all(hex.as_bytes())?;
            }
            #[cfg(not(unix))]
            std::fs::write(&out, hex.as_bytes())?;
            println!(
                "{}",
                latens_node::tr!(
                    "cli.lists.key_written",
                    out.display(),
                    latens_node::lists::hex(&key.verifying_key().to_bytes())
                )
            );
        }
        Cmd::ListSign {
            key,
            name,
            seq,
            input,
            out,
        } => {
            let seed = latens_node::lists::parse_key(&std::fs::read_to_string(&key)?)
                .with_context(|| latens_node::tr!("cli.lists.bad_key"))?;
            let key = ed25519_dalek::SigningKey::from_bytes(&seed);
            let entries = latens_node::lists::parse_hash_lines(&std::fs::read_to_string(&input)?)?;
            let list = latens_node::lists::SignedList::sign(
                &key,
                name.trim(),
                seq,
                latens_node::app::now_secs(),
                entries,
            )?;
            std::fs::write(&out, list.encode())?;
            println!(
                "{}",
                latens_node::tr!(
                    "cli.lists.signed",
                    out.display(),
                    list.entries.len(),
                    list.seq
                )
            );
        }
        Cmd::Open { data } => {
            let mut dirs: Vec<PathBuf> = data.into_iter().collect();
            dirs.push(PathBuf::from("/var/lib/latens"));
            if let Some(local) = std::env::var_os("LOCALAPPDATA") {
                dirs.push(PathBuf::from(local).join("Latens"));
            }
            if let Some(home) = std::env::var_os("HOME") {
                dirs.push(PathBuf::from(home).join(".local/share/latens"));
            }
            let url = dirs
                .iter()
                .find_map(|d| std::fs::read_to_string(d.join(latens_node::web::GUI_URL_FILE)).ok())
                .with_context(|| latens_node::tr!("cli.main.open_no_node"))?;
            let url = url.trim().to_string();
            println!("{url}");
            let _ = open::that(latens_node::web::launch_url(&url));
        }
        Cmd::Diag { cmd, net } => {
            let url = std::fs::read_to_string(net.data.join(latens_node::web::GUI_URL_FILE))
                .with_context(|| latens_node::tr!("cli.main.diag_no_app", net.data.display()))?;
            let (base, token) = url.trim().split_once("/#t=").context("interfaccia.txt")?;
            let addr = base.trim_start_matches("http://").to_string();
            let cmds = if cmd.is_empty() {
                vec![
                    "nodeinfo".to_string(),
                    "dialinfo".to_string(),
                    "entries".to_string(),
                    "route list".to_string(),
                ]
            } else {
                vec![cmd.join(" ")]
            };
            for c in cmds {
                println!("===== {c} =====");
                println!(
                    "{}",
                    http_get_local(&addr, &format!("/api/debug?cmd={}", urlencode(&c)), token)
                        .await?
                );
            }
        }
        Cmd::Idle { net, veilid_port, public_host } => {
            let control = start_control_on(&net, veilid_port, false, public_host, false).await?;
            tokio::signal::ctrl_c().await.ok();
            control.shutdown().await;
        }
        Cmd::Heads { net } => {
            let control = start_control(&net).await?;
            let t = Instant::now();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let (heads, failed, _) = latens_node::heads::read_all(&control, now, 8).await;
            control.shutdown().await;
            println!(
                "{}",
                latens_node::tr!(
                    "cli.main.heads_read",
                    heads.len(),
                    failed,
                    format!("{:.1}", t.elapsed().as_secs_f64())
                )
            );
            for h in &heads {
                println!(
                    "{}  seq {:>5}  {:>6} min  {}",
                    &session::hex(&h.publisher)[..12],
                    h.seq,
                    now.saturating_sub(h.time) / 60,
                    if h.online { "online" } else { "offline" }
                );
            }
        }
        Cmd::Search { query, net } => {
            // Fase 10: si cerca nel catalogo locale della cartella dati, che tiene aggiornato
            // un nodo completo (`latens app`) avviato su quella cartella.
            let path = net.data.join("catalogo.sqlite");
            if !path.exists() {
                bail!(
                    "{}",
                    latens_node::tr!("cli.main.no_local_catalog", net.data.display())
                );
            }
            let db = latens_node::catalog_db::CatalogDb::open(&path)?;
            let t = Instant::now();
            let hits = db.search(&query.join(" "), latens_node::app::now_secs(), 200)?;
            println!(
                "{}",
                latens_node::tr!(
                    "cli.main.risultati_in_s",
                    hits.len(),
                    format!("{:.1}", t.elapsed().as_secs_f64())
                )
            );
            for h in hits.iter().take(50) {
                println!(
                    "{}",
                    latens_node::tr!(
                        "cli.main.search_hit",
                        session::hex(&h.hash),
                        format!("{:>7}", h.size.div_ceil(1 << 20)),
                        format!("{:>2}", h.sources),
                        format!("{:>3}", h.confidence),
                        if h.kind == 1 {
                            latens_node::tr!("cli.main.folder_tag")
                        } else {
                            String::new()
                        },
                        h.name
                    )
                );
            }
        }
        Cmd::Get {
            hash,
            out,
            folder,
            max_sources,
            hide_sizes,
            net,
        } => {
            let hash: Hash = hash
                .parse()
                .with_context(|| latens_node::tr!("cli.main.hash_non_valido"))?;
            let store = FsStore::load(net.data.join("blobs")).await?;
            let control = start_control(&net).await?;
            let book = relay_book(&net, &control).await?;
            let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
                max_sources,
                max_rounds: 5,
                max_size: None,
                expected_size: None,
                admit: None,
                wallet: Some(Wallet::load(&net.data)),
                min_relays_to_spend: latens::credits::MIN_RELAYS_TO_SPEND,
                hide_sizes,
                ranges: None,
            };
            let kind = if folder {
                ContentKind::Folder
            } else {
                ContentKind::File
            };
            let res = fetch(&control, &store, &book, hash, kind, &opts, None).await;
            control.shutdown().await;
            let report = res?;
            let saved = if folder {
                let out = std::path::absolute(&out)?;
                let name = out
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "cartella".into());
                let parent = out
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| out.clone());
                latens_node::content::export_folder(&store, hash, &parent, &name).await?
            } else {
                let out = std::path::absolute(&out)?;
                store.blobs().export(hash, &out).await?;
                out
            };
            print_report(&report);
            println!(
                "{}",
                latens_node::tr!("cli.main.salvato_in", saved.display())
            );
        }
        Cmd::App { data, headless } => latens_node::app::run_blocking_web(data, headless).await?,
        Cmd::DemoCredits => demo_credits().await?,
        Cmd::DemoContent {
            providers,
            saturated_relays,
            interrupt_ms,
        } => demo_content(providers, saturated_relays, interrupt_ms).await?,
        Cmd::Simulate {
            relays,
            files,
            downloads,
            max_file_kib,
            kill_providers_pct,
            kill_relays,
        } => {
            latens_node::sim::simulate(latens_node::sim::SimConfig {
                relays,
                files,
                downloads,
                max_file_kib,
                kill_providers_pct,
                kill_relays,
                publishers: files.div_ceil(3).max(1),
                ..Default::default()
            })
            .await?
        }
        Cmd::Demo {
            size_mb,
            relays,
            providers,
            interrupt_ms,
            kill_provider_ms,
            relay_total_mbit,
            saturated_relays,
            hide_sizes,
        } => {
            demo(
                size_mb,
                relays,
                providers,
                interrupt_ms,
                kill_provider_ms,
                relay_total_mbit,
                saturated_relays,
                hide_sizes,
            )
            .await?
        }
    }
    Ok(())
}

/// Relay da usare: quelli passati con --relays più quelli vivi della directory.
async fn relay_book(net: &NetOpts, control: &Control) -> Result<Arc<RelayBook>> {
    let book = RelayBook::new(net.relays.clone());
    if let Err(e) = book.refresh(control).await {
        println!(
            "{}",
            latens_node::tr!(
                "cli.main.directory_dei_relay_non_leggibile",
                format!("{e:#}")
            )
        );
    }
    let list = book.current();
    if list.is_empty() {
        bail!(
            "{}",
            latens_node::tr!("cli.main.nessun_relay_noto_passa_relays")
        );
    }
    println!(
        "{}",
        latens_node::tr!(
            "cli.main.relay_noti_dalla_directory",
            list.len(),
            book.directory_len()
        )
    );
    book.spawn_refresh(control.clone(), std::time::Duration::from_secs(300));
    Ok(book)
}

async fn start_control(net: &NetOpts) -> Result<Control> {
    start_control_on(net, None, false, None, false).await
}

async fn start_control_on(
    net: &NetOpts,
    listen_port: Option<u16>,
    bootstrap_server: bool,
    public_host: Option<String>,
    bootstrap_only: bool,
) -> Result<Control> {
    let net_key = latens_node::control::effective_network_key(net.network_key.as_deref());
    match &net_key {
        None => println!(
            "{}",
            latens_node::tr!("cli.main.collegamento_alla_rete_dei_messaggi")
        ),
        Some(_) => println!(
            "{}",
            latens_node::tr!("cli.main.collegamento_alla_rete_dei_messaggi_2")
        ),
    }
    let t = Instant::now();
    let records = latens_node::control::effective_bootstrap_records(
        net_key.as_deref(),
        &net.bootstrap_record,
    );
    let c = VeilidControl::start(
        &latens_node::control::veilid_dir(&net.data, net_key.as_deref()),
        VeilidSettings {
            network_key: net_key.clone(),
            bootstrap: net.bootstrap.clone(),
            listen_port,
            listen_ip: net.veilid_ip,
            bootstrap_server,
            bootstrap_records: records,
            public_host,
            bootstrap_only,
        },
    )
    .await?;
    println!(
        "{}",
        latens_node::tr!(
            "cli.main.rete_dei_messaggi_pronta_in",
            format!("{:.1}", t.elapsed().as_secs_f64())
        )
    );
    Ok(Control::Veilid(c))
}

fn print_report(r: &session::FetchReport) {
    let mib = r.bytes as f64 / 1048576.0;
    let secs = r.transfer.as_secs_f64().max(1e-3);
    if let Some(n) = r.first_negotiation {
        println!(
            "{}",
            latens_node::tr!(
                "cli.main.prima_trattativa_conclusa_a_s",
                format!("{:.2}", n.as_secs_f64())
            )
        );
    }
    if r.resumed_pieces > 0 {
        println!(
            "{}",
            latens_node::tr!(
                "cli.main.ripresi_da_locale_pezzi",
                r.resumed_pieces,
                r.total_pieces
            )
        );
    }
    println!(
        "{}",
        latens_node::tr!(
            "cli.main.trasferiti_mib_in_s_mib",
            format!("{:.1}", mib),
            format!("{:.2}", secs),
            format!("{:.1}", mib / secs),
            format!("{:.0}", r.bytes as f64 * 8.0 / 1e6 / secs)
        )
    );
    for s in &r.sources {
        let state = s
            .error
            .as_deref()
            .map(|e| latens_node::tr!("cli.main.interrotto", e))
            .unwrap_or_default();
        println!(
            "{}",
            latens_node::tr!(
                "cli.main.mib_da_un_fornitore_via",
                format!("{:>7.1}", s.bytes as f64 / 1048576.0),
                s.relay,
                state
            )
        );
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
    hide_sizes: bool,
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
            data::RelayLimits {
                per_client: None,
                total: Some(10_000_000 / 8),
                load: Some(load),
                signer: None,
                pages: None,
            }
        } else {
            data::RelayLimits {
                per_client: None,
                total: relay_total_mbit.map(|m| m as u64 * 1_000_000 / 8),
                load: None,
                signer: None,
                pages: None,
            }
        };
        let (s, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], limits).await?;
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
        catalog::publish(
            &control,
            &ident,
            *tag.hash.as_bytes(),
            size_mb << 20,
            "Latens Demo - Prova Città.bin",
            &[],
        )
        .await?;
        let provider = Arc::new(Provider {
            kind: ContentKind::File,
            control: control.clone(),
            store: (*store).clone(),
            relays: RelayBook::new(relays.clone()),
            hash: tag.hash,
            size: size_mb << 20,
            slots: UploadSlots::new(8),
            table: true,
            inbox: true,
        });
        tokio::spawn(provider.serve());
    }
    let hash = hash.expect("almeno un fornitore");
    println!(
        "file di prova: {size_mb} MiB su {n_providers} fornitori, hash {}",
        hash.to_hex()
    );

    let hits = catalog::search(&control, "prova citta").await?;
    let found = hits
        .first()
        .ok_or_else(|| anyhow::anyhow!("la ricerca non trova il file"))?;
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
    let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
        max_sources: 4,
        max_rounds: 3,
        max_size: None,
        expected_size: None,
        admit: None,
        wallet: None,
        min_relays_to_spend: latens::credits::MIN_RELAYS_TO_SPEND,
        hide_sizes,
        ranges: None,
    };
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
            fetch(
                &control,
                &store_a,
                &book_a,
                hash,
                ContentKind::File,
                &opts,
                None,
            ),
        )
        .await;
        println!(
            "primo download interrotto dopo {ms} ms ({})",
            if first.is_err() {
                "a metà"
            } else {
                "già finito"
            }
        );
    }
    let report = fetch(
        &control,
        &store_a,
        &book_a,
        hash,
        ContentKind::File,
        &opts,
        None,
    )
    .await?;
    let out = tmp.join("ricevuto.bin");
    store_a.blobs().export(hash, &out).await?;
    print_report(&report);

    let same = blake3::hash(&std::fs::read(&src)?) == blake3::hash(&std::fs::read(&out)?);
    println!(
        "file ricevuto identico all'originale: {}",
        if same { "sì" } else { "NO" }
    );
    std::fs::remove_dir_all(&tmp).ok();
    if !same {
        bail!("il file ricevuto è diverso");
    }
    Ok(())
}

/// Cartella con sottocartelle e file di misure diverse, pubblicata da più fornitori e
/// scaricata come collezione; poi un file condiviso in privato e scaricato dal codice.
async fn demo_content(
    n_providers: usize,
    saturated: usize,
    interrupt_ms: Option<u64>,
) -> Result<()> {
    use latens_node::content;
    let tmp = std::env::temp_dir().join(format!("latens-demo-content-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let mut servers = Vec::new();
    let mut relays = Vec::new();
    for i in 0..3 {
        let limits = if i < saturated {
            let load = Arc::new(latens_node::load::NetLoad::default());
            load.set(u64::MAX / 4);
            data::RelayLimits {
                per_client: None,
                total: Some(10_000_000 / 8),
                load: Some(load),
                signer: None,
                pages: None,
            }
        } else {
            data::RelayLimits::default()
        };
        let (s, url) = data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], limits).await?;
        relays.push(url.to_string());
        servers.push(s);
    }

    // Cartella di prova: 3 file in 2 livelli, uno grande (più pezzi), uno piccolo, uno vuoto-ish.
    let src = tmp.join("Vacanze Città 2026");
    std::fs::create_dir_all(src.join("foto").join("mare"))?;
    let write_random = |path: std::path::PathBuf, len: usize| -> Result<()> {
        let mut buf = vec![0u8; len];
        blake3::Hasher::new_keyed(&data::random32())
            .finalize_xof()
            .fill(&mut buf);
        std::fs::write(path, buf)?;
        Ok(())
    };
    write_random(src.join("video.bin"), 22 << 20)?;
    write_random(src.join("foto").join("mare").join("spiaggia.jpg"), 3 << 20)?;
    write_random(src.join("foto").join("note.txt"), 1234)?;

    let control = Control::Mem(MemControl::default());
    let mut root = None;
    let mut tags = Vec::new();
    for i in 0..n_providers {
        let store = FsStore::load(tmp.join(format!("b{i}"))).await?;
        let built = content::build_folder(&store, &src).await?;
        root = Some((built.root, built.size));
        let ident = catalog::Identity::load_or_create(&tmp.join(format!("id{i}")))?;
        catalog::publish_kind(
            &control,
            &ident,
            *built.root.as_bytes(),
            ContentKind::Folder,
            built.size,
            "Vacanze Città 2026",
            &[],
        )
        .await?;
        let provider = Arc::new(Provider {
            kind: ContentKind::Folder,
            control: control.clone(),
            store: (*store).clone(),
            relays: RelayBook::new(relays.clone()),
            hash: built.root,
            size: built.size,
            slots: UploadSlots::new(8),
            table: true,
            inbox: true,
        });
        tokio::spawn(provider.serve());
        tags.push((built.tag, store));
    }
    let (root, size) = root.expect("almeno un fornitore");
    let hits = catalog::search(&control, "vacanze citta").await?;
    let hit = hits
        .first()
        .ok_or_else(|| anyhow::anyhow!("la ricerca non trova la cartella"))?;
    println!(
        "ricerca: \"{}\" tipo {:?}, {} fonti, {:.1} MiB",
        hit.name,
        hit.kind,
        hit.publishers,
        size as f64 / 1048576.0
    );
    anyhow::ensure!(
        hit.kind == ContentKind::Folder && hit.hash == *root.as_bytes(),
        "risultato sbagliato"
    );

    let store_a = FsStore::load(tmp.join("a")).await?;
    let book = RelayBook::new(relays.clone());
    let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
        max_sources: 4,
        max_rounds: 3,
        max_size: None,
        expected_size: None,
        admit: None,
        wallet: None,
        min_relays_to_spend: latens::credits::MIN_RELAYS_TO_SPEND,
        hide_sizes: false,
        ranges: None,
    };
    if let Some(ms) = interrupt_ms {
        let first = tokio::time::timeout(
            std::time::Duration::from_millis(ms),
            fetch(
                &control,
                &store_a,
                &book,
                root,
                ContentKind::Folder,
                &opts,
                None,
            ),
        )
        .await;
        println!(
            "primo download interrotto dopo {ms} ms ({})",
            if first.is_err() {
                "a metà"
            } else {
                "già finito"
            }
        );
    }
    let report = fetch(
        &control,
        &store_a,
        &book,
        root,
        ContentKind::Folder,
        &opts,
        None,
    )
    .await?;
    print_report(&report);
    let out = content::export_folder(&store_a, root, &tmp.join("scaricati"), &hit.name).await?;
    let mut same = true;
    for rel in ["video.bin", "foto/mare/spiaggia.jpg", "foto/note.txt"] {
        let a = std::fs::read(src.join(rel))?;
        let b = std::fs::read(out.join(rel))?;
        same &= a == b;
    }
    println!(
        "cartella ricevuta in {}: identica all'originale: {}",
        out.display(),
        if same { "sì" } else { "NO" }
    );

    // Condivisione privata dal primo fornitore.
    let (_, store_b) = &tags[0];
    let share = content::create_private(
        store_b,
        &tmp.join("id0"),
        &src.join("foto").join("mare").join("spiaggia.jpg"),
    )
    .await?;
    let code = share.share_code().context("codice")?;
    println!("codice privato: {}", share.code);
    let provider = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (**store_b).clone(),
        relays: RelayBook::new(relays.clone()),
        hash: Hash::from_bytes(code.hash),
        size: share.size,
        slots: UploadSlots::new(8),
        table: true,
        inbox: true,
    });
    tokio::spawn(provider.serve());
    let private_hits = catalog::search(&control, "spiaggia").await?;
    println!(
        "il file privato è nel catalogo? {}",
        if private_hits.is_empty() {
            "no"
        } else {
            "SÌ (errore)"
        }
    );
    fetch(
        &control,
        &store_a,
        &book,
        Hash::from_bytes(code.hash),
        ContentKind::File,
        &opts,
        None,
    )
    .await?;
    let opened = content::open_private(&store_a, &code, &tmp.join("privati")).await?;
    let same = std::fs::read(&opened)?
        == std::fs::read(src.join("foto").join("mare").join("spiaggia.jpg"))?;
    println!(
        "file privato aperto come {}: identico: {}",
        opened.display(),
        if same { "sì" } else { "NO" }
    );
    drop(servers);
    Ok(())
}

async fn demo_credits() -> Result<()> {
    use latens_node::credits::{Issuer, PendingTokens};
    let tmp = std::env::temp_dir().join(format!("latens-demo-credits-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let (_server, url) =
        data::spawn_relay(([127, 0, 0, 1], 0).into(), vec![], Default::default()).await?;
    let relays = vec![url.to_string()];

    // Un relay della rete con la sua chiave di emissione, come la vedrebbe la directory.
    let issuer = Issuer::new(&tmp.join("relay"));
    let announce = latens::directory::RelayAnnounce {
        version: latens::directory::DIRECTORY_VERSION,
        url: "http://203.0.113.1:3340".into(),
        limit_mbit: 0,
        probe_route: vec![],
        issuer_keys: issuer.public_keys().await?,
        created: 0,
        node: [7; 32],
        id_pow: 0,
        signature: vec![],
    };
    // Il terzo richiedente ha superato una verifica e ha ricevuto i suoi gettoni.
    let wallet = Wallet::load(&tmp.join("c"));
    let pending = PendingTokens::prepare(&announce, &wallet).context("chiave di emissione")?;
    let sigs = issuer
        .issue(
            "198.51.100.7".parse()?,
            &[7; 32],
            pending.period(),
            &pending.blinded(),
        )
        .await;
    wallet.add(pending.finalize(&sigs));
    // Nel demo non aspettiamo il ritardo casuale (1-6 ore) prima della spesa.
    wallet.make_all_usable();
    println!("il richiedente C ha {} gettoni", wallet.count().0);

    // File da 48 MiB su un fornitore con un solo posto in upload.
    let src = tmp.join("grande.bin");
    let mut buf = vec![0u8; 48 << 20];
    blake3::Hasher::new_keyed(&data::random32())
        .finalize_xof()
        .fill(&mut buf);
    std::fs::write(&src, &buf)?;
    let control = Control::Mem(MemControl::default());
    let store = FsStore::load(tmp.join("b")).await?;
    let tag = store.blobs().add_path(&src).await?;
    let book = RelayBook::new(relays.clone());
    book.verifier.update(&[announce]);
    let slots = UploadSlots::new(1);
    let provider = Arc::new(Provider {
        kind: ContentKind::File,
        control: control.clone(),
        store: (*store).clone(),
        relays: book,
        hash: tag.hash,
        size: buf.len() as u64,
        slots: slots.clone(),
        table: true,
        inbox: true,
    });
    tokio::spawn(provider.serve());

    let t0 = Instant::now();
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut tasks = Vec::new();
    for (name, delay_ms, w) in [
        ("A", 0u64, None),
        ("B", 300, None),
        ("C", 800, Some(wallet.clone())),
    ] {
        let (control, relays, order, tmp) =
            (control.clone(), relays.clone(), order.clone(), tmp.clone());
        let hash = tag.hash;
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
            println!(
                "--- {name} chiede il file a {:.1} s",
                t0.elapsed().as_secs_f64()
            );
            let store = FsStore::load(tmp.join(format!("r-{name}"))).await?;
            let book = RelayBook::new(relays);
            // Rete di prova minuscola: soglia abbassata solo per far vedere la precedenza.
            let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
                max_sources: 1,
                max_rounds: 3,
                max_size: None,
                expected_size: None,
                admit: None,
                wallet: w,
                min_relays_to_spend: 0,
                hide_sizes: false,
                ranges: None,
            };
            fetch(
                &control,
                &store,
                &book,
                hash,
                ContentKind::File,
                &opts,
                None,
            )
            .await?;
            println!("--- {name} ha finito a {:.1} s", t0.elapsed().as_secs_f64());
            order.lock().unwrap().push(name);
            anyhow::Ok(())
        }));
    }
    for t in tasks {
        t.await??;
    }
    let order = order.lock().unwrap().clone();
    println!("ordine di arrivo: {}", order.join(", "));
    println!(
        "C (con gettone) è passato davanti a B: {}",
        if order == ["A", "C", "B"] {
            "sì"
        } else {
            "NO"
        }
    );
    println!("gettoni rimasti a C: {}", wallet.count().0);
    Ok(())
}

#[cfg(test)]
mod help_tests {
    use super::*;

    /// Con LATENS_DUMP_HELP=file scrive i testi di aiuto italiani (chiave → testo) da tradurre.
    #[test]
    fn testi_di_aiuto() {
        let cmd = <Cli as clap::CommandFactory>::command();
        let mut out = std::collections::BTreeMap::new();
        let mut generic: std::collections::HashMap<String, String> = Default::default();
        if let Some(a) = cmd.get_about() {
            out.insert(help_key(None, None), a.to_string());
        }
        for sc in cmd.get_subcommands() {
            let name = sc.get_name();
            if let Some(a) = sc.get_about() {
                out.insert(help_key(Some(name), None), a.to_string());
            }
            for a in sc.get_arguments() {
                let Some(h) = a.get_help() else { continue };
                let id = a.get_id().as_str();
                let h = h.to_string();
                match generic.get(id) {
                    None => {
                        generic.insert(id.to_string(), h.clone());
                        out.insert(help_key(None, Some(id)), h);
                    }
                    Some(g) if *g == h => {}
                    Some(_) => {
                        out.insert(help_key(Some(name), Some(id)), h);
                    }
                }
            }
        }
        for a in cmd.get_arguments() {
            if let Some(h) = a.get_help() {
                out.insert(help_key(None, Some(a.get_id().as_str())), h.to_string());
            }
        }
        if let Ok(path) = std::env::var("LATENS_DUMP_HELP") {
            std::fs::write(path, serde_json::to_string_pretty(&out).unwrap()).unwrap();
        }
        assert!(out.len() > 20);
    }
}
