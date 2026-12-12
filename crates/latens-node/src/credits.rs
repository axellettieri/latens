//! Gettoni di contributo lato nodo: emissione (relay), portafoglio (chi li riceve),
//! verifica e spesa (fornitori), posti in upload con priorità.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use blind_rsa_signatures::{
    BlindSignature, BlindingResult, DefaultRng, KeyPairSha384PSSRandomized as KeyPair,
    MessageRandomizer, PublicKeySha384PSSRandomized as PublicKey,
    SecretKeySha384PSSRandomized as SecretKey, Signature,
};
use latens::{
    credits::{
        period_of, period_valid, IssuerKey, Token, ISSUE_EVERY_SECS, MAX_PER_ISSUER_PER_HOUR,
        TOKENS_PER_PROBE,
    },
    directory::RelayAnnounce,
    proto::Bytes32,
};
use tokio::sync::oneshot;

use crate::control::Control;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Emissione (relay)
// ---------------------------------------------------------------------------

/// Chiavi di emissione di un relay, una per periodo, salvate in `emissione/<periodo>.der`.
pub struct Issuer {
    dir: PathBuf,
    keys: Mutex<HashMap<u32, Arc<SecretKey>>>,
    /// Ultima emissione per prefisso di rete (/24 o /48): niente gettoni a raffica.
    last_issue: Mutex<HashMap<String, Instant>>,
}

impl Issuer {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            dir: data_dir.join("emissione"),
            keys: Mutex::default(),
            last_issue: Mutex::default(),
        })
    }

    /// Chiave del periodo: dal disco, o generata (qualche secondo, una volta a settimana).
    async fn key(&self, period: u32) -> Result<Arc<SecretKey>> {
        if let Some(k) = self.keys.lock().unwrap().get(&period) {
            return Ok(k.clone());
        }
        let path = self.dir.join(format!("{period}.der"));
        let dir = self.dir.clone();
        let sk = tokio::task::spawn_blocking(move || -> Result<SecretKey> {
            if let Ok(der) = std::fs::read(&path) {
                return SecretKey::from_der(&der)
                    .map_err(|e| anyhow!("chiave di emissione illeggibile: {e}"));
            }
            std::fs::create_dir_all(&dir)?;
            let kp = KeyPair::generate(&mut DefaultRng, 2048)
                .map_err(|e| anyhow!("generazione chiave: {e}"))?;
            let der = kp.sk.to_der().map_err(|e| anyhow!("{e}"))?;
            std::fs::write(&path, der)?;
            Ok(kp.sk)
        })
        .await??;
        let sk = Arc::new(sk);
        let mut keys = self.keys.lock().unwrap();
        keys.retain(|p, _| p + 1 >= period);
        keys.insert(period, sk.clone());
        Ok(sk)
    }

    /// Chiavi pubbliche da mettere nell'annuncio: periodo corrente e, se c'è, precedente.
    pub async fn public_keys(&self) -> Result<Vec<IssuerKey>> {
        let current = period_of(now());
        let mut out = Vec::new();
        let previous_exists = self
            .dir
            .join(format!("{}.der", current.saturating_sub(1)))
            .exists();
        for p in [current.saturating_sub(1), current] {
            if p == current || previous_exists {
                let pk = self
                    .key(p)
                    .await?
                    .public_key()
                    .map_err(|e| anyhow!("{e}"))?;
                out.push(IssuerKey {
                    period: p,
                    der: pk.to_der().map_err(|e| anyhow!("{e}"))?,
                });
            }
        }
        out.dedup_by_key(|k| k.period);
        Ok(out)
    }

    /// Firma alla cieca i gettoni di un nodo appena verificato, se per il suo prefisso di
    /// rete non l'ha già fatto da poco. Restituisce le firme cieche (anche vuote).
    pub async fn issue(&self, ip: IpAddr, period: u32, blinded: &[Vec<u8>]) -> Vec<Vec<u8>> {
        if blinded.is_empty() || period != period_of(now()) {
            return Vec::new();
        }
        let prefix = network_prefix(ip);
        {
            let mut last = self.last_issue.lock().unwrap();
            if last
                .get(&prefix)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(ISSUE_EVERY_SECS))
            {
                return Vec::new();
            }
            last.insert(prefix, Instant::now());
        }
        let Ok(sk) = self.key(period).await else {
            return Vec::new();
        };
        blinded
            .iter()
            .take(TOKENS_PER_PROBE)
            .filter_map(|b| sk.blind_sign(b).ok().map(|s| s.0))
            .collect()
    }
}

/// /24 per IPv4, /48 per IPv6: più nodi sulla stessa rete contano come uno.
pub fn network_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

// ---------------------------------------------------------------------------
// Richiesta (chi viene verificato)
// ---------------------------------------------------------------------------

/// Gettoni in preparazione: messaggi casuali accecati per la chiave di un emittente.
pub struct PendingTokens {
    issuer: Bytes32,
    period: u32,
    pk: PublicKey,
    items: Vec<(Bytes32, BlindingResult)>,
}

impl PendingTokens {
    /// Prepara `TOKENS_PER_PROBE` gettoni per l'emittente, se pubblica una chiave del periodo corrente.
    pub fn prepare(issuer: &RelayAnnounce) -> Option<Self> {
        let period = period_of(now());
        let key = issuer.issuer_keys.iter().find(|k| k.period == period)?;
        let pk = PublicKey::from_der(&key.der).ok()?;
        let items = (0..TOKENS_PER_PROBE)
            .filter_map(|_| {
                let msg = crate::data::random32();
                pk.blind(&mut DefaultRng, msg).ok().map(|b| (msg, b))
            })
            .collect();
        Some(Self {
            issuer: issuer.node,
            period,
            pk,
            items,
        })
    }

    pub fn period(&self) -> u32 {
        self.period
    }

    pub fn blinded(&self) -> Vec<Vec<u8>> {
        self.items
            .iter()
            .map(|(_, b)| b.blind_message.0.clone())
            .collect()
    }

    /// Toglie l'accecamento dalle firme ricevute: gettoni pronti e verificati.
    pub fn finalize(self, sigs: &[Vec<u8>]) -> Vec<Token> {
        self.items
            .iter()
            .zip(sigs)
            .filter_map(|((msg, b), sig)| {
                let s = self
                    .pk
                    .finalize(&BlindSignature(sig.clone()), b, msg)
                    .ok()?;
                Some(Token {
                    issuer: self.issuer,
                    period: self.period,
                    msg: *msg,
                    randomizer: b.msg_randomizer.as_ref()?.0,
                    signature: s.0,
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Portafoglio
// ---------------------------------------------------------------------------

/// Gettoni ricevuti, in `gettoni.json`. Quelli scaduti si scartano da soli.
pub struct Wallet {
    path: PathBuf,
    tokens: Mutex<Vec<Token>>,
}

impl Wallet {
    pub fn load(data_dir: &Path) -> Arc<Self> {
        let path = data_dir.join("gettoni.json");
        let tokens = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Arc::new(Self {
            path,
            tokens: Mutex::new(tokens),
        })
    }

    fn save(&self, tokens: &[Token]) {
        if let Ok(json) = serde_json::to_vec(tokens) {
            let _ = std::fs::write(&self.path, json);
        }
    }

    fn prune(tokens: &mut Vec<Token>) {
        let current = period_of(now());
        tokens.retain(|t| period_valid(t.period, current));
    }

    pub fn add(&self, new: Vec<Token>) {
        let mut tokens = self.tokens.lock().unwrap();
        tokens.extend(new);
        Self::prune(&mut tokens);
        self.save(&tokens);
    }

    /// Prende un gettone da spendere (il più vecchio, che scade prima).
    pub fn take(&self) -> Option<Token> {
        let mut tokens = self.tokens.lock().unwrap();
        Self::prune(&mut tokens);
        tokens.sort_by_key(|t| t.period);
        let t = if tokens.is_empty() {
            None
        } else {
            Some(tokens.remove(0))
        };
        self.save(&tokens);
        t
    }

    pub fn count(&self) -> usize {
        let mut tokens = self.tokens.lock().unwrap();
        Self::prune(&mut tokens);
        tokens.len()
    }
}

// ---------------------------------------------------------------------------
// Verifica e spesa (fornitore)
// ---------------------------------------------------------------------------

/// Verifica i gettoni presentati: firma valida di un relay della directory, periodo valido,
/// non già speso nella rete, non oltre il tetto orario per emittente.
pub struct Verifier {
    /// Chiavi pubbliche note: (emittente, periodo) -> chiave. Aggiornate dalla directory.
    keys: Mutex<HashMap<(Bytes32, u32), Arc<PublicKey>>>,
    per_issuer: Mutex<HashMap<Bytes32, (u64, usize)>>,
}

impl Default for Verifier {
    fn default() -> Self {
        Self {
            keys: Mutex::default(),
            per_issuer: Mutex::default(),
        }
    }
}

impl Verifier {
    pub fn update(&self, dir: &[RelayAnnounce]) {
        let current = period_of(now());
        let mut keys = HashMap::new();
        for a in dir {
            for k in &a.issuer_keys {
                if period_valid(k.period, current) {
                    if let Ok(pk) = PublicKey::from_der(&k.der) {
                        keys.insert((a.node, k.period), Arc::new(pk));
                    }
                }
            }
        }
        *self.keys.lock().unwrap() = keys;
    }

    pub fn known_issuers(&self) -> usize {
        self.keys.lock().unwrap().len()
    }

    /// Controlla il gettone e lo segna come speso. `Ok` = vale la precedenza.
    pub async fn spend(&self, control: &Control, token: &Token) -> Result<()> {
        if !period_valid(token.period, period_of(now())) {
            bail!("gettone scaduto");
        }
        let pk = self
            .keys
            .lock()
            .unwrap()
            .get(&(token.issuer, token.period))
            .cloned()
            .context("emittente sconosciuto")?;
        pk.verify(
            &Signature(token.signature.clone()),
            Some(MessageRandomizer(token.randomizer)),
            token.msg,
        )
        .map_err(|_| anyhow!("firma del gettone non valida"))?;
        {
            let hour = now() / 3600;
            let mut per = self.per_issuer.lock().unwrap();
            let e = per.entry(token.issuer).or_insert((hour, 0));
            if e.0 != hour {
                *e = (hour, 0);
            }
            if e.1 >= MAX_PER_ISSUER_PER_HOUR {
                bail!("troppi gettoni dello stesso emittente in quest'ora");
            }
            e.1 += 1;
        }
        let seed = token.spent_owner_seed();
        let slots = control.read_slots(&seed, 1).await?;
        if slots.first().is_some_and(|s| s.is_some()) {
            bail!("gettone già speso");
        }
        control.write_slot(&seed, 1, 0, vec![1]).await?;
        Ok(())
    }
}

pub fn encode_token(t: &Token) -> Vec<u8> {
    latens::proto::encode(t)
}

pub fn decode_token(b: &[u8]) -> Option<Token> {
    latens::proto::decode(b)
}

// ---------------------------------------------------------------------------
// Posti in upload
// ---------------------------------------------------------------------------

/// Posti in upload di un nodo, condivisi da tutti i contenuti che serve. Quando sono pieni
/// le richieste aspettano: prima quelle con un gettone valido, poi le altre.
pub struct UploadSlots {
    state: Mutex<SlotState>,
}

struct SlotState {
    free: usize,
    total: usize,
    priority: VecDeque<oneshot::Sender<()>>,
    normal: VecDeque<oneshot::Sender<()>>,
}

/// Un posto occupato: liberato quando esce di scena.
pub struct SlotPermit {
    slots: Arc<UploadSlots>,
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        self.slots.release();
    }
}

impl UploadSlots {
    pub fn new(total: usize) -> Arc<Self> {
        let total = total.max(1);
        Arc::new(Self {
            state: Mutex::new(SlotState {
                free: total,
                total,
                priority: VecDeque::new(),
                normal: VecDeque::new(),
            }),
        })
    }

    pub fn try_acquire(self: &Arc<Self>) -> Option<SlotPermit> {
        let mut st = self.state.lock().unwrap();
        if st.free > 0 {
            st.free -= 1;
            Some(SlotPermit {
                slots: self.clone(),
            })
        } else {
            None
        }
    }

    /// Aspetta un posto; `priority` = ha presentato un gettone valido.
    pub async fn acquire(self: &Arc<Self>, priority: bool) -> SlotPermit {
        let rx = {
            let mut st = self.state.lock().unwrap();
            if st.free > 0 {
                st.free -= 1;
                return SlotPermit {
                    slots: self.clone(),
                };
            }
            let (tx, rx) = oneshot::channel();
            if priority {
                st.priority.push_back(tx);
            } else {
                st.normal.push_back(tx);
            }
            rx
        };
        // Il posto ci viene passato direttamente da chi lo libera.
        let _ = rx.await;
        SlotPermit {
            slots: self.clone(),
        }
    }

    fn release(&self) {
        let mut st = self.state.lock().unwrap();
        loop {
            let next = st.priority.pop_front().or_else(|| st.normal.pop_front());
            match next {
                // Passa il posto a chi aspetta (se nel frattempo ha rinunciato, al prossimo).
                Some(tx) => {
                    if tx.send(()).is_ok() {
                        return;
                    }
                }
                None => {
                    st.free = (st.free + 1).min(st.total);
                    return;
                }
            }
        }
    }

    /// (occupati, totale, in coda con gettone, in coda senza)
    pub fn status(&self) -> (usize, usize, usize, usize) {
        let st = self.state.lock().unwrap();
        (
            st.total - st.free,
            st.total,
            st.priority.len(),
            st.normal.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::MemControl;

    fn announce(issuer: &Issuer, keys: Vec<IssuerKey>) -> RelayAnnounce {
        let _ = issuer;
        RelayAnnounce {
            version: latens::directory::DIRECTORY_VERSION,
            url: "http://203.0.113.1:3340".into(),
            limit_mbit: 0,
            probe_route: vec![],
            issuer_keys: keys,
            created: now(),
            node: [7; 32],
            id_pow: 0,
            signature: vec![],
        }
    }

    #[tokio::test]
    async fn emissione_cieca_spesa_e_doppia_spesa() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = Issuer::new(tmp.path());
        let a = announce(&issuer, issuer.public_keys().await.unwrap());
        // Chi viene verificato prepara gettoni accecati; l'emittente firma senza vederli.
        let pending = PendingTokens::prepare(&a).unwrap();
        let ip: IpAddr = "94.165.167.39".parse().unwrap();
        let sigs = issuer.issue(ip, pending.period(), &pending.blinded()).await;
        assert_eq!(sigs.len(), TOKENS_PER_PROBE);
        // Stessa /24 subito dopo: niente.
        let again = PendingTokens::prepare(&a).unwrap();
        assert!(issuer
            .issue(
                "94.165.167.40".parse().unwrap(),
                again.period(),
                &again.blinded()
            )
            .await
            .is_empty());
        let tokens = pending.finalize(&sigs);
        assert_eq!(tokens.len(), TOKENS_PER_PROBE);

        let wallet = Wallet::load(tmp.path());
        wallet.add(tokens);
        assert_eq!(Wallet::load(tmp.path()).count(), TOKENS_PER_PROBE);

        let verifier = Verifier::default();
        verifier.update(&[a]);
        let control = Control::Mem(MemControl::default());
        let t = wallet.take().unwrap();
        verifier.spend(&control, &t).await.unwrap();
        assert!(
            verifier.spend(&control, &t).await.is_err(),
            "doppia spesa accettata"
        );
        let mut forged = wallet.take().unwrap();
        forged.msg[0] ^= 1;
        assert!(
            verifier.spend(&control, &forged).await.is_err(),
            "gettone alterato accettato"
        );
        assert_eq!(wallet.count(), TOKENS_PER_PROBE - 2);
    }

    #[tokio::test]
    async fn posti_con_priorita() {
        let slots = UploadSlots::new(1);
        let busy = slots.try_acquire().unwrap();
        assert!(slots.try_acquire().is_none());
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = Vec::new();
        for (name, prio) in [("senza", false), ("con", true)] {
            let (s, o) = (slots.clone(), order.clone());
            tasks.push(tokio::spawn(async move {
                let _p = s.acquire(prio).await;
                o.lock().unwrap().push(name);
            }));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(slots.status(), (1, 1, 1, 1));
        drop(busy);
        for t in tasks {
            t.await.unwrap();
        }
        // Chi ha il gettone passa davanti anche se è arrivato dopo.
        assert_eq!(*order.lock().unwrap(), vec!["con", "senza"]);
        assert_eq!(slots.status(), (0, 1, 0, 0));
    }

    #[test]
    fn prefissi_di_rete() {
        assert_eq!(
            network_prefix("94.165.167.39".parse().unwrap()),
            "94.165.167.0/24"
        );
        assert_eq!(
            network_prefix("2a01:4f8:1:2::5".parse().unwrap()),
            "2a01:4f8:1::/48"
        );
    }
}
