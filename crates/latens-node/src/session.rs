//! La trattativa tra richiedente (A) e fornitore (B), e il trasferimento che ne segue.

use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use iroh::{protocol::Router, EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use iroh_blobs::{api::Store, BlobsProtocol, Hash};
use latens::proto::{
    commit, decode, encode, open, relays_digest, seal, select_relay, table_keys, Bytes32, Call, Reply,
    Request, Role, SessionId, VERSION,
};
use crate::{
    control::{Control, IncomingCall},
    data::{new_secret, random32, relay_only_endpoint, GatedBlobs},
};

/// Quanto il richiedente aspetta un'offerta.
const OFFER_TIMEOUT: Duration = Duration::from_secs(180);
/// Una richiesta vale finché il richiedente aspetta: dopo viene ignorata.
const REQUEST_MAX_AGE: Duration = OFFER_TIMEOUT;
/// Durata massima di un trasferimento lato fornitore.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(3 * 60 * 60);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random16() -> SessionId {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

fn random24() -> [u8; 24] {
    let mut b = [0u8; 24];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    b
}

fn parse_relay(relays: &[String], idx: usize) -> Result<RelayUrl> {
    relays[idx].parse().with_context(|| format!("URL relay non valido: {}", relays[idx]))
}

// ---------------------------------------------------------------------------
// Fornitore (B)
// ---------------------------------------------------------------------------

pub struct Provider {
    pub control: Control,
    pub store: Store,
    pub relays: Vec<String>,
    pub hash: Hash,
    pub size: u64,
}

impl Provider {
    /// Ascolta le richieste per il file e serve ciascuna in parallelo. Non termina da sola.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let file_hash: Bytes32 = *self.hash.as_bytes();
        let keys = table_keys(&file_hash);
        let mut requests = self.control.watch_requests(&file_hash).await?;
        while let Some(sealed) = requests.recv().await {
            let Some(req) = open(&keys.seal_key, &sealed).and_then(|pt| decode::<Request>(&pt)) else {
                continue; // non decifrabile: rumore o spam
            };
            if req.version != VERSION || now().saturating_sub(req.created) > REQUEST_MAX_AGE.as_secs() {
                continue;
            }
            let me = self.clone();
            tokio::spawn(async move {
                let s = hex(&req.session[..4]);
                match me.handle(req).await {
                    Ok(Some(rate)) => println!("[{s}] trasferimento servito ({rate})"),
                    Ok(None) => println!("[{s}] il richiedente ha scelto un altro fornitore"),
                    Err(e) => println!("[{s}] sessione fallita: {e:#}"),
                }
            });
        }
        Ok(())
    }

    async fn handle(&self, req: Request) -> Result<Option<String>> {
        let session = req.session;
        let tag = hex(&session[..4]);
        println!("[{tag}] richiesta vista {} s dopo la pubblicazione", now().saturating_sub(req.created));
        let t = Instant::now();
        let reveal_b = random32();
        let secret = new_secret();
        let endpoint_b = *secret.public().as_bytes();

        // 1. Offerta con il nostro impegno.
        let offer = Call::Offer {
            session,
            commit_b: commit(&reveal_b, Role::Provider, &session),
            size: self.size,
            relays_digest: relays_digest(&self.relays),
        };
        let reply: Reply = decode(&self.control.call(&req.route, encode(&offer)).await?)
            .ok_or_else(|| anyhow!("risposta all'offerta illeggibile"))?;
        let (reveal_a, endpoint_a) = match reply {
            Reply::Accept { reveal_a, endpoint_a } => (reveal_a, endpoint_a),
            Reply::Busy => return Ok(None),
            Reply::Error(e) => bail!("rifiutata dal richiedente: {e}"),
            Reply::Ack => bail!("risposta inattesa"),
        };
        if commit(&reveal_a, Role::Requester, &session) != req.commit_a {
            bail!("il richiedente ha rivelato un valore che non corrisponde al suo impegno");
        }
        println!("[{tag}] offerta accettata in {:.1} s", t.elapsed().as_secs_f64());

        // 2. Relay estratto: lo calcoliamo prima di rivelare, così l'endpoint è pronto quando A si collega.
        let relay = parse_relay(&self.relays, select_relay(&self.relays, &reveal_a, &reveal_b, &session))?;
        let expected = EndpointId::from_bytes(&endpoint_a).context("endpoint del richiedente non valido")?;
        let ep = relay_only_endpoint(secret, relay.clone(), vec![iroh_blobs::ALPN.to_vec()]).await?;
        let (gate, done) = GatedBlobs::new(BlobsProtocol::new(&self.store, None), expected);
        let router = Router::builder(ep).accept(iroh_blobs::ALPN, gate).spawn();

        // 3. Rivelazione.
        let reveal = Call::Reveal { session, reveal_b, endpoint_b };
        let reply: Reply = decode(&self.control.call(&req.route, encode(&reveal)).await?)
            .ok_or_else(|| anyhow!("risposta alla rivelazione illeggibile"))?;
        if reply != Reply::Ack {
            router.shutdown().await.ok();
            bail!("rivelazione non accettata: {reply:?}");
        }
        println!("[{tag}] relay estratto: {relay} (trattativa {:.1} s)", t.elapsed().as_secs_f64());

        // 4. Serve il file finché il richiedente non ha finito.
        let t = Instant::now();
        let res = tokio::time::timeout(TRANSFER_TIMEOUT, done).await;
        router.shutdown().await.ok();
        res.context("trasferimento oltre il tempo massimo")?.ok();
        Ok(Some(format!("{:.1} s", t.elapsed().as_secs_f64())))
    }
}

// ---------------------------------------------------------------------------
// Richiedente (A)
// ---------------------------------------------------------------------------

pub struct FetchReport {
    pub negotiation: Duration,
    pub transfer: Duration,
    pub bytes: u64,
    pub relay: RelayUrl,
}

pub async fn fetch(control: &Control, store: &Store, relays: &[String], hash: Hash) -> Result<FetchReport> {
    let t0 = Instant::now();
    let file_hash: Bytes32 = *hash.as_bytes();
    let keys = table_keys(&file_hash);
    let session = random16();
    let reveal_a = random32();
    let secret = new_secret();
    let endpoint_a = *secret.public().as_bytes();
    let my_digest = relays_digest(relays);

    // 1. Indirizzo anonimo su cui ricevere le offerte, e richiesta nella tabella.
    let mut listener = control.listen().await?;
    println!("  route anonima pronta: {:.1} s", t0.elapsed().as_secs_f64());
    let req = Request {
        version: VERSION,
        session,
        commit_a: commit(&reveal_a, Role::Requester, &session),
        route: listener.route.clone(),
        created: now(),
    };
    control
        .publish_request(&file_hash, seal(&keys.seal_key, &encode(&req), random24()))
        .await?;
    println!("  richiesta pubblicata: {:.1} s, attendo un fornitore...", t0.elapsed().as_secs_f64());

    // 2. Trattativa con il primo fornitore che si presenta.
    let negotiated = tokio::time::timeout(OFFER_TIMEOUT, async {
        let mut commit_b: Option<Bytes32> = None;
        while let Some(IncomingCall { msg, reply }) = listener.calls.recv().await {
            let answer = match (decode::<Call>(&msg), commit_b) {
                (Some(Call::Offer { session: s, commit_b: c, relays_digest: d, .. }), None) if s == session => {
                    if d != my_digest {
                        Reply::Error("lista dei relay diversa".into())
                    } else {
                        commit_b = Some(c);
                        println!("  offerta ricevuta: {:.1} s", t0.elapsed().as_secs_f64());
                        Reply::Accept { reveal_a, endpoint_a }
                    }
                }
                (Some(Call::Reveal { session: s, reveal_b, endpoint_b }), Some(c)) if s == session => {
                    if commit(&reveal_b, Role::Provider, &session) != c {
                        let _ = reply.send(encode(&Reply::Error("impegno non rispettato".into())));
                        commit_b = None; // il fornitore ha barato: si aspetta il prossimo
                        continue;
                    }
                    let _ = reply.send(encode(&Reply::Ack));
                    return Ok((reveal_b, endpoint_b));
                }
                _ => Reply::Busy,
            };
            let _ = reply.send(encode(&answer));
        }
        Err(anyhow!("canale dei messaggi chiuso"))
    })
    .await
    .map_err(|_| anyhow!("nessun fornitore entro {} s", OFFER_TIMEOUT.as_secs()))??;
    let (reveal_b, endpoint_b) = negotiated;

    // Altri fornitori che arrivano in ritardo ricevono "occupato".
    tokio::spawn(async move {
        while let Some(call) = listener.calls.recv().await {
            let _ = call.reply.send(encode(&Reply::Busy));
        }
    });

    // 3. Relay estratto e connessione al fornitore attraverso di esso.
    let relay = parse_relay(relays, select_relay(relays, &reveal_a, &reveal_b, &session))?;
    let negotiation = t0.elapsed();
    let ep = relay_only_endpoint(secret, relay.clone(), vec![]).await?;
    let peer = EndpointId::from_bytes(&endpoint_b).context("endpoint del fornitore non valido")?;
    let addr = EndpointAddr::from_parts(peer, [TransportAddr::Relay(relay.clone())]);
    let mut conn = None;
    for _ in 0..15 {
        match ep.connect(addr.clone(), iroh_blobs::ALPN).await {
            Ok(c) => {
                conn = Some(c);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
    let conn = conn.ok_or_else(|| anyhow!("impossibile collegarsi al fornitore tramite {relay}"))?;
    if conn.paths().iter().any(|p| p.is_ip()) {
        bail!("percorso diretto rilevato: violazione del relay-only");
    }

    // 4. Trasferimento verificato BLAKE3 blocco per blocco.
    let t1 = Instant::now();
    let stats = store
        .remote()
        .fetch(conn.clone(), hash)
        .complete()
        .await
        .map_err(|e| anyhow!("trasferimento fallito: {e}"))?;
    let transfer = t1.elapsed();
    conn.close(0u32.into(), b"fatto");
    ep.close().await;

    Ok(FetchReport { negotiation, transfer, bytes: stats.payload_bytes_read, relay })
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
