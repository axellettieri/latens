//! Gettoni di contributo lato nodo: emissione (relay), portafoglio (chi li riceve),
//! verifica e spesa (fornitori), posti in upload con priorità.

use std::{
    collections::{HashMap, HashSet, VecDeque},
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
        key_fingerprint, period_of, period_valid, IssuerKey, Token, ISSUE_EVERY_SECS,
        MAX_PER_ISSUER_PER_HOUR, SPEND_DELAY_SECS, TOKENS_PER_PROBE,
    },
    directory::RelayAnnounce,
    proto::Bytes32,
};
use serde::{Deserialize, Serialize};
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
                return SecretKey::from_der(&der).map_err(|e| {
                    anyhow!(crate::tr!("cli.credits.chiave_di_emissione_illeggibile", e))
                });
            }
            std::fs::create_dir_all(&dir)?;
            let kp = KeyPair::generate(&mut DefaultRng, 2048)
                .map_err(|e| anyhow!(crate::tr!("cli.credits.generazione_chiave", e)))?;
            let der = kp.sk.to_der().map_err(|e| anyhow!("{e}"))?;
            crate::secret::write_secret(&path, &der)?;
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

    /// Firma alla cieca i gettoni di un nodo appena verificato, se né per il suo prefisso
    /// di rete né per la sua identità di relay l'ha già fatto da poco: un relay con IPv4 e
    /// IPv6 riceve come uno solo. Restituisce le firme cieche (anche vuote).
    pub async fn issue(
        &self,
        ip: IpAddr,
        node: &Bytes32,
        period: u32,
        blinded: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        if blinded.is_empty() || period != period_of(now()) {
            return Vec::new();
        }
        let keys = [
            network_prefix(ip),
            format!("nodo:{}", crate::session::hex(node)),
        ];
        {
            let mut last = self.last_issue.lock().unwrap();
            let recent = |k: &String| {
                last.get(k)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(ISSUE_EVERY_SECS))
            };
            if keys.iter().any(recent) {
                return Vec::new();
            }
            for k in keys {
                last.insert(k, Instant::now());
            }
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
    /// Prepara `TOKENS_PER_PROBE` gettoni per l'emittente, se pubblica una chiave del periodo
    /// corrente e se è la stessa già vista in questo periodo (vedi [`Wallet::pin_key`]).
    pub fn prepare(issuer: &RelayAnnounce, wallet: &Wallet) -> Option<Self> {
        let period = period_of(now());
        let key = issuer.issuer_keys.iter().find(|k| k.period == period)?;
        if !wallet.pin_key(&issuer.node, period, &key.der) {
            println!(
                "{}",
                crate::tr!("cli.credits.l_emittente_ha_cambiato_chiave", issuer.url)
            );
            return None;
        }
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

/// Un gettone in portafoglio, con il momento da cui si può spendere.
#[derive(Clone, Serialize, Deserialize)]
struct Stored {
    token: Token,
    usable_after: u64,
}

/// Gettoni ricevuti, in `gettoni.json`; impronte delle chiavi di emissione viste, in
/// `chiavi-emittenti.json`. I gettoni scaduti si scartano da soli.
pub struct Wallet {
    path: PathBuf,
    tokens: Mutex<Vec<Stored>>,
    pins_path: PathBuf,
    /// "emittente:periodo" -> impronta della prima chiave vista.
    pins: Mutex<HashMap<String, String>>,
}

impl Wallet {
    pub fn load(data_dir: &Path) -> Arc<Self> {
        let path = data_dir.join("gettoni.json");
        let tokens = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let pins_path = data_dir.join("chiavi-emittenti.json");
        let pins = std::fs::read(&pins_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Arc::new(Self {
            path,
            tokens: Mutex::new(tokens),
            pins_path,
            pins: Mutex::new(pins),
        })
    }

    fn save(&self, tokens: &[Stored]) {
        if let Ok(json) = serde_json::to_vec(tokens) {
            let _ = crate::secret::write_secret(&self.path, &json);
        }
    }

    fn prune(tokens: &mut Vec<Stored>) {
        let current = period_of(now());
        tokens.retain(|t| period_valid(t.token.period, current));
    }

    /// Un emittente deve usare una sola chiave per periodo: chiavi diverse per destinatari
    /// diversi servirebbero a riconoscerli quando spendono. La prima vista vale; se cambia,
    /// niente gettoni da quell'emittente per il resto del periodo.
    pub fn pin_key(&self, issuer: &Bytes32, period: u32, der: &[u8]) -> bool {
        let id = format!("{}:{period}", crate::session::hex(issuer));
        let fp = crate::session::hex(&key_fingerprint(der));
        let mut pins = self.pins.lock().unwrap();
        if let Some(seen) = pins.get(&id) {
            return *seen == fp;
        }
        let current = period_of(now());
        pins.retain(|k, _| {
            k.rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u32>().ok())
                .is_some_and(|p| period_valid(p, current))
        });
        pins.insert(id, fp);
        if let Ok(json) = serde_json::to_vec(&*pins) {
            let _ = std::fs::write(&self.pins_path, json);
        }
        true
    }

    /// Aggiunge gettoni appena ricevuti: ciascuno diventa spendibile dopo un ritardo casuale.
    pub fn add(&self, new: Vec<Token>) {
        let t = now();
        let (lo, hi) = SPEND_DELAY_SECS;
        let mut tokens = self.tokens.lock().unwrap();
        for token in new {
            let r = u64::from_le_bytes(crate::data::random32()[..8].try_into().expect("8 byte"));
            tokens.push(Stored {
                token,
                usable_after: t + lo + r % (hi - lo),
            });
        }
        Self::prune(&mut tokens);
        self.save(&tokens);
    }

    /// Prende un gettone spendibile adesso (il più vecchio, che scade prima).
    pub fn take(&self) -> Option<Token> {
        let t = now();
        let mut tokens = self.tokens.lock().unwrap();
        Self::prune(&mut tokens);
        tokens.sort_by_key(|s| s.token.period);
        let pos = tokens.iter().position(|s| s.usable_after <= t)?;
        let taken = tokens.remove(pos).token;
        self.save(&tokens);
        Some(taken)
    }

    /// (totale, spendibili adesso)
    pub fn count(&self) -> (usize, usize) {
        let t = now();
        let mut tokens = self.tokens.lock().unwrap();
        Self::prune(&mut tokens);
        (
            tokens.len(),
            tokens.iter().filter(|s| s.usable_after <= t).count(),
        )
    }

    /// Solo per test e demo: rende subito spendibili i gettoni.
    pub fn make_all_usable(&self) {
        let mut tokens = self.tokens.lock().unwrap();
        for s in tokens.iter_mut() {
            s.usable_after = 0;
        }
        self.save(&tokens);
    }
}

// ---------------------------------------------------------------------------
// Verifica e spesa (fornitore)
// ---------------------------------------------------------------------------

/// Verifica i gettoni presentati: firma valida di un relay della directory, periodo valido,
/// non già speso nella rete, non oltre il tetto orario per emittente.
#[derive(Default)]
pub struct Verifier {
    /// Chiavi pubbliche note: (emittente, periodo) -> chiave. Aggiornate dalla directory.
    keys: Mutex<HashMap<(Bytes32, u32), Arc<PublicKey>>>,
    per_issuer: Mutex<HashMap<Bytes32, (u64, usize)>>,
    /// Impronta della prima chiave vista per (emittente, periodo).
    seen: Mutex<HashMap<(Bytes32, u32), Bytes32>>,
    /// Emittenti che hanno usato più chiavi nello stesso periodo: gettoni rifiutati.
    equivocating: Mutex<HashSet<(Bytes32, u32)>>,
}

impl Verifier {
    pub fn update(&self, dir: &[RelayAnnounce]) {
        let current = period_of(now());
        let mut keys = HashMap::new();
        let mut seen = self.seen.lock().unwrap();
        let mut bad = self.equivocating.lock().unwrap();
        seen.retain(|(_, p), _| period_valid(*p, current));
        bad.retain(|(_, p)| period_valid(*p, current));
        for a in dir {
            for k in &a.issuer_keys {
                if !period_valid(k.period, current) {
                    continue;
                }
                let id = (a.node, k.period);
                let fp = key_fingerprint(&k.der);
                if *seen.entry(id).or_insert(fp) != fp && bad.insert(id) {
                    println!(
                        "{}",
                        crate::tr!("cli.credits.l_emittente_ha_due_chiavi", a.url)
                    );
                }
                if bad.contains(&id) {
                    continue;
                }
                if let Ok(pk) = PublicKey::from_der(&k.der) {
                    keys.insert(id, Arc::new(pk));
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
            bail!("{}", crate::tr!("cli.credits.gettone_scaduto"));
        }
        let pk = self
            .keys
            .lock()
            .unwrap()
            .get(&(token.issuer, token.period))
            .cloned()
            .with_context(|| crate::tr!("cli.credits.emittente_sconosciuto"))?;
        pk.verify(
            &Signature(token.signature.clone()),
            Some(MessageRandomizer(token.randomizer)),
            token.msg,
        )
        .map_err(|_| anyhow!(crate::tr!("cli.credits.firma_del_gettone_non_valida")))?;
        {
            let hour = now() / 3600;
            let mut per = self.per_issuer.lock().unwrap();
            let e = per.entry(token.issuer).or_insert((hour, 0));
            if e.0 != hour {
                *e = (hour, 0);
            }
            if e.1 >= MAX_PER_ISSUER_PER_HOUR {
                bail!(
                    "{}",
                    crate::tr!("cli.credits.troppi_gettoni_dello_stesso_emittente")
                );
            }
            e.1 += 1;
        }
        let seed = token.spent_owner_seed();
        let slots = control.read_slots(&seed, 1).await?;
        if slots.first().is_some_and(|s| s.is_some()) {
            bail!("{}", crate::tr!("cli.credits.gettone_gia_speso"));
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
    /// Trattative aperte senza ancora una connessione: contate a parte, perché una richiesta
    /// non costa nulla e chi non si presenta non deve occupare i posti in upload.
    talks: Arc<tokio::sync::Semaphore>,
}

/// Trattative contemporanee senza connessione al massimo.
const MAX_TALKS: usize = 32;
/// Richieste in coda senza gettone al massimo.
const MAX_QUEUE: usize = 64;

struct SlotState {
    free: usize,
    total: usize,
    /// Posti da togliere quando si liberano: il totale è stato abbassato con upload in corso.
    debt: usize,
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
                debt: 0,
                priority: VecDeque::new(),
                normal: VecDeque::new(),
            }),
            talks: Arc::new(tokio::sync::Semaphore::new(MAX_TALKS)),
        })
    }

    /// Cambia il numero di posti. Se aumentano, chi è in coda entra subito; se diminuiscono, gli
    /// upload in corso finiscono e i posti in più spariscono man mano che si liberano.
    pub fn set_total(&self, total: usize) {
        let total = total.max(1);
        let mut st = self.state.lock().unwrap();
        let busy = st.total + st.debt - st.free;
        st.total = total;
        st.free = total.saturating_sub(busy);
        st.debt = busy.saturating_sub(total);
        while st.free > 0 {
            let Some(tx) = st.priority.pop_front().or_else(|| st.normal.pop_front()) else {
                return;
            };
            if tx.send(()).is_ok() {
                st.free -= 1;
            }
        }
    }

    /// Permesso di aprire una trattativa; `None` = ce ne sono già troppe.
    pub fn try_talk(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.talks.clone().try_acquire_owned().ok()
    }

    pub fn full(&self) -> bool {
        self.state.lock().unwrap().free == 0
    }

    /// La coda di chi non ha un gettone è già troppo lunga.
    pub fn queue_full(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.normal.iter().filter(|tx| !tx.is_closed()).count() >= MAX_QUEUE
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
        if st.debt > 0 {
            st.debt -= 1;
            return;
        }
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
            st.total + st.debt - st.free,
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
    async fn i_posti_cambiano_al_volo() {
        let s = UploadSlots::new(2);
        let (a, b) = (s.try_acquire().unwrap(), s.try_acquire().unwrap());
        assert!(s.full());
        // Meno posti di quelli occupati: nessuno viene interrotto, ma non se ne danno altri.
        s.set_total(1);
        assert_eq!((s.status().0, s.status().1), (2, 1));
        drop(a);
        assert!(s.try_acquire().is_none());
        // Più posti: chi aspetta entra subito.
        let wait = tokio::spawn({
            let s = s.clone();
            async move { s.acquire(false).await }
        });
        while s.status().3 == 0 {
            tokio::task::yield_now().await;
        }
        s.set_total(3);
        let c = wait.await.unwrap();
        assert_eq!((s.status().0, s.status().1), (2, 3));
        drop((b, c));
        assert_eq!((s.status().0, s.status().1), (0, 3));
    }

    #[tokio::test]
    async fn emissione_cieca_spesa_e_doppia_spesa() {
        let tmp = tempfile::tempdir().unwrap();
        let issuer = Issuer::new(tmp.path());
        let a = announce(&issuer, issuer.public_keys().await.unwrap());
        // Chi viene verificato prepara gettoni accecati; l'emittente firma senza vederli.
        let wallet = Wallet::load(tmp.path());
        let pending = PendingTokens::prepare(&a, &wallet).unwrap();
        let ip: IpAddr = "1.2.3.39".parse().unwrap();
        let sigs = issuer
            .issue(ip, &[1; 32], pending.period(), &pending.blinded())
            .await;
        assert_eq!(sigs.len(), TOKENS_PER_PROBE);
        // Stesso relay dal suo indirizzo IPv6 subito dopo: niente.
        let v6 = PendingTokens::prepare(&a, &wallet).unwrap();
        assert!(issuer
            .issue(
                "2a02:2479:6f:d00::1".parse().unwrap(),
                &[1; 32],
                v6.period(),
                &v6.blinded()
            )
            .await
            .is_empty());
        // Stessa /24 subito dopo: niente.
        let again = PendingTokens::prepare(&a, &wallet).unwrap();
        assert!(issuer
            .issue(
                "1.2.3.40".parse().unwrap(),
                &[2; 32],
                again.period(),
                &again.blinded()
            )
            .await
            .is_empty());
        let tokens = pending.finalize(&sigs);
        assert_eq!(tokens.len(), TOKENS_PER_PROBE);

        wallet.add(tokens);
        assert_eq!(Wallet::load(tmp.path()).count(), (TOKENS_PER_PROBE, 0));
        // Appena ricevuti non si spendono: c'è un ritardo casuale.
        assert!(wallet.take().is_none());
        wallet.make_all_usable();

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
        assert_eq!(wallet.count(), (TOKENS_PER_PROBE - 2, TOKENS_PER_PROBE - 2));
    }

    #[tokio::test]
    async fn emittente_con_due_chiavi_nella_stessa_settimana() {
        let tmp = tempfile::tempdir().unwrap();
        let (i1, i2) = (
            Issuer::new(&tmp.path().join("1")),
            Issuer::new(&tmp.path().join("2")),
        );
        // Stesso emittente (stesso nodo), chiave diversa nello stesso periodo.
        let a1 = announce(&i1, i1.public_keys().await.unwrap());
        let a2 = announce(&i2, i2.public_keys().await.unwrap());
        let wallet = Wallet::load(tmp.path());
        assert!(PendingTokens::prepare(&a1, &wallet).is_some());
        assert!(
            PendingTokens::prepare(&a2, &wallet).is_none(),
            "chiave cambiata accettata dal portafoglio"
        );

        let pending = PendingTokens::prepare(&a1, &wallet).unwrap();
        let sigs = i1
            .issue(
                "198.51.100.1".parse().unwrap(),
                &[3; 32],
                pending.period(),
                &pending.blinded(),
            )
            .await;
        let token = pending.finalize(&sigs).remove(0);
        let verifier = Verifier::default();
        verifier.update(&[a1]);
        verifier.update(&[a2]);
        let control = Control::Mem(MemControl::default());
        assert!(
            verifier.spend(&control, &token).await.is_err(),
            "gettone di un emittente con due chiavi accettato"
        );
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
            network_prefix("1.2.3.39".parse().unwrap()),
            "1.2.3.0/24"
        );
        assert_eq!(
            network_prefix("2a01:4f8:1:2::5".parse().unwrap()),
            "2a01:4f8:1::/48"
        );
    }
}
