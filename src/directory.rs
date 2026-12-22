//! Directory dei relay.
//!
//! Ogni nodo raggiungibile dall'esterno fa da relay e firma un annuncio ("biglietto"): a
//! questo URL c'è un relay, con questo limite di banda, e questa è la private route a cui
//! chiedere una verifica di raggiungibilità. L'annuncio è firmato dall'identità del relay
//! (con proof-of-work) e viaggia su tre canali:
//!
//! - il relay stesso lo serve via HTTP (`/latens-ann`): canale normale, nessun costo in DHT;
//! - un record della DHT **di proprietà del relay** (la chiave deriva dalla sua identità,
//!   solo lui può scriverlo): la riserva autorevole per ritrovarne l'indirizzo;
//! - l'indice condiviso (stesso schema delle tabelle: proprietario derivato da un seme noto,
//!   quindi scrivibile da chiunque): solo un suggerimento per scoprire in fretta i relay
//!   nuovi. Chi lo sovrascrive non toglie nessun relay dalla rubrica degli altri nodi, che
//!   è un archivio locale (vedi `docs/progetto-rubrica-relay.md`).
//!
//! Gli indirizzi dei relay sono pubblici per natura; quello che resta nascosto è *chi
//! trasferisce cosa*, perché il relay di ogni trasferimento lo estraggono le due parti.

use serde::{Deserialize, Serialize};

use crate::proto::Bytes32;

pub const DIRECTORY_VERSION: u8 = 4;

/// Caselle del record della directory.
pub const DIRECTORY_SLOTS: u16 = 64;

/// Record al massimo della directory (catena di shard): fino a 1024 relay.
pub const DIRECTORY_SHARDS: u16 = 16;

/// Un annuncio più vecchio di così è scaduto. Non decide se un relay è vivo (lo dice la
/// prova diretta): limita solo per quanto può circolare un annuncio superato.
pub const ANNOUNCE_MAX_AGE_SECS: u64 = 3 * 86_400;

/// Ogni quanto un relay rifirma e ripubblica il proprio annuncio (e subito, a ogni avvio o
/// se cambia qualcosa: indirizzo, route delle verifiche, chiavi dei gettoni).
pub const ANNOUNCE_EVERY_SECS: u64 = 12 * 3600;

/// Caselle del record di proprietà di un relay: la 0 porta i suoi annunci, la 1 è riservata.
/// Il numero entra nella chiave del record: non si può cambiare senza cambiare versione.
pub const RELAY_RECORD_SLOTS: u16 = 2;

/// Voci al massimo in un elenco dei pari.
pub const MAX_PEERS: usize = 256;

/// Versione dell'elenco dei pari.
pub const PEERS_VERSION: u8 = 1;

/// Relay al massimo in una lista scambiata durante la trattativa.
pub const MAX_RELAYS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAnnounce {
    pub version: u8,
    /// URL pubblico del relay, es. `http://94.165.167.39:3340`.
    pub url: String,
    /// Banda massima per client in Mbit/s.
    pub limit_mbit: u32,
    /// Private route Veilid a cui chiedere verifiche di raggiungibilità (vuota = non le offre).
    pub probe_route: Vec<u8>,
    /// Chiavi pubbliche con cui firma i gettoni di contributo: periodo corrente e precedente.
    pub issuer_keys: Vec<crate::credits::IssuerKey>,
    /// Secondi Unix della firma. L'annuncio non dice da quanto tempo il relay è in
    /// servizio: l'anzianità la stabilisce chi osserva (vedi la rubrica), e una data di
    /// primo avvio pubblicata aiuterebbe a collegare il relay allo pseudonimo dello stesso
    /// nodo, che ha cominciato a pubblicare nello stesso momento.
    pub created: u64,
    /// Chiave pubblica Ed25519 dell'identità del nodo.
    pub node: Bytes32,
    /// Proof-of-work dell'identità (vedi [`crate::pow`]).
    pub id_pow: u64,
    /// Firma Ed25519 di [`RelayAnnounce::signing_bytes`].
    pub signature: Vec<u8>,
}

impl RelayAnnounce {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = (
            self.version,
            &self.url,
            self.limit_mbit,
            &self.probe_route,
            &self.issuer_keys,
            self.created,
            &self.node,
            self.id_pow,
        );
        let mut out = b"latens v3 relay announce".to_vec();
        out.extend(postcard::to_allocvec(&unsigned).expect("serializzazione in memoria"));
        out
    }
}

/// Annunci di un relay, come li serve lui stesso e come stanno nel suo record di proprietà:
/// al massimo uno per famiglia di indirizzi (IPv4, IPv6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCard {
    pub announces: Vec<RelayAnnounce>,
}

/// Un relay conosciuto da chi pubblica l'elenco.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    /// Identità del relay.
    pub node: Bytes32,
    /// Indirizzo a cui rispondeva. È solo un suggerimento: chi legge ci va a prendere
    /// l'annuncio firmato e fa la prova d'identità.
    pub addr: std::net::SocketAddr,
    /// Chi pubblica lo vede in servizio, nella rete in cui si trova ora, da almeno il
    /// tempo che fa di un relay un anziano. Conta solo negli elenchi dei relay di avvio,
    /// di cui chi legge si fida: è così che un nodo senza storia distingue i relay vecchi
    /// dai nuovi.
    pub senior: bool,
    /// Settimana (secondi Unix / 604800) in cui chi pubblica l'ha verificato la prima
    /// volta in quella rete: decide chi ha la precedenza quando una rete ha più relay dei
    /// posti ammessi. Solo la settimana, per lo stesso motivo per cui l'annuncio non
    /// porta date di servizio.
    pub week: u32,
}

/// Secondi in una settimana (vedi [`PeerEntry::week`]).
pub const WEEK_SECS: u64 = 7 * 86_400;

/// Elenco dei relay verificati da un relay, firmato dalla sua identità e servito via HTTP
/// (`/latens-peers`). Chi lo legge ne ricava solo suggerimenti da verificare: è il modo in
/// cui i relay si scoprono anche quando l'indice condiviso è stato sovrascritto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerList {
    pub version: u8,
    /// Secondi Unix della firma.
    pub created: u64,
    /// Identità del relay che pubblica l'elenco.
    pub node: Bytes32,
    pub peers: Vec<PeerEntry>,
    /// Firma Ed25519 di [`PeerList::signing_bytes`].
    pub signature: Vec<u8>,
}

impl PeerList {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = (self.version, self.created, &self.node, &self.peers);
        let mut out = b"latens v1 relay peers".to_vec();
        out.extend(postcard::to_allocvec(&unsigned).expect("serializzazione in memoria"));
        out
    }
}

/// Chiave con cui è sigillato il record di proprietà di un relay (uguale per tutti: come
/// per l'indice, serve solo a chi non conosce il protocollo).
pub fn relay_record_seal() -> Bytes32 {
    blake3::derive_key("latens v1 relay record seal", b"record")
}

/// Chiavi dell'indice condiviso dei relay: uguali per tutti i nodi della rete.
pub struct DirectoryKeys {
    pub owner_seed: Bytes32,
    pub seal_key: Bytes32,
}

pub fn directory_keys() -> DirectoryKeys {
    DirectoryKeys {
        owner_seed: blake3::derive_key("latens v2 relay directory owner", b"directory"),
        seal_key: blake3::derive_key("latens v2 relay directory seal", b"directory"),
    }
}

/// Richiesta di verifica: "prova a collegarti a questo URL", con i gettoni da firmare alla
/// cieca se la verifica riesce (chiave di emissione del periodo indicato).
/// I gettoni vengono emessi solo se la richiesta è firmata dall'identità di relay che la
/// directory associa a quell'URL: nessuno può incassare i gettoni di un relay altrui.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeCall {
    pub url: String,
    pub period: u32,
    pub blinded: Vec<Vec<u8>>,
    /// Identità di relay di chi chiede (vuota = solo verifica, niente gettoni).
    pub node: Bytes32,
    pub signature: Vec<u8>,
}

impl ProbeCall {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"latens v1 probe call".to_vec();
        out.extend(
            postcard::to_allocvec(&(&self.url, self.period, &self.blinded, &self.node))
                .expect("in memoria"),
        );
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeReply {
    /// Raggiungibile; firme cieche dei gettoni (vuote se l'emissione non è dovuta ora).
    Reachable(Vec<Vec<u8>>),
    Unreachable(String),
}

/// Forma canonica di un URL di relay: senza barra finale.
pub fn canonical(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

/// Durata di un turno di selezione dei relay quando ce ne sono più di [`MAX_RELAYS`].
pub const RELAY_EPOCH_SECS: u64 = 6 * 3600;

/// Lista canonica: URL canonici, ordinati, senza duplicati, al massimo [`MAX_RELAYS`].
/// Con più relay di così, tutti i nodi tengono lo stesso sottoinsieme del turno corrente
/// (vedi [`epoch_rank`]): le liste restano compatibili tra fornitore e richiedente, e il
/// carico ruota su tutti i relay invece di cadere sempre sui primi.
pub fn normalize_relays(list: &[String]) -> Vec<String> {
    normalize_relays_at(list, current_epoch())
}

pub fn normalize_relays_at(list: &[String], epoch: u64) -> Vec<String> {
    let mut v: Vec<String> = list
        .iter()
        .map(|s| canonical(s))
        .filter(|s| !s.is_empty())
        .collect();
    v.sort_unstable();
    v.dedup();
    if v.len() > MAX_RELAYS {
        v.sort_by_cached_key(|u| epoch_rank(u, epoch));
        v.truncate(MAX_RELAYS);
        v.sort_unstable();
    }
    v
}

/// Turno corrente della selezione dei relay.
pub fn current_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / RELAY_EPOCH_SECS
}

/// Rete larga di un indirizzo: /16 per IPv4, /32 per IPv6. È l'unità con cui si contano i
/// relay di uno stesso gestore (tetti per rete, anzianità, ordine del turno).
pub fn wide_network(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}::/32", s[0], s[1])
        }
    }
}

/// Posto di un relay nell'ordine del turno: uguale per tutti i nodi, diverso a ogni turno.
///
/// Conta prima la **rete** del relay (/16, o /32 per IPv6) e solo dopo l'URL. Se contasse
/// l'URL, a un relay basterebbe cambiare porta a ogni turno, provando finché l'hash viene
/// basso, per trovarsi sempre tra i 64 scelti e tra i relay nuovi ammessi; la rete in cui si
/// trova non la sceglie con la stessa facilità (e cambiarla azzera la sua anzianità). I
/// relay di una stessa rete hanno quindi lo stesso posto e si distinguono solo tra loro.
pub fn epoch_rank(url: &str, epoch: u64) -> ([u8; 32], [u8; 32]) {
    let hash = |what: &[u8], part: &str| {
        let mut h = blake3::Hasher::new_derive_key("latens v2 relay epoch");
        h.update(&epoch.to_le_bytes());
        h.update(what);
        h.update(part.as_bytes());
        *h.finalize().as_bytes()
    };
    let url = canonical(url);
    let net = url
        .strip_prefix("http://")
        .and_then(|r| r.parse::<std::net::SocketAddr>().ok())
        .map(|a| wide_network(a.ip()));
    // Un URL che non è `http://IP:porta` (non dovrebbe arrivare fin qui) fa rete a sé.
    (
        hash(b"net", net.as_deref().unwrap_or(&url)),
        hash(b"url", &url),
    )
}

/// Relay in comune tra la propria lista e quella dell'altro, in forma canonica.
pub fn intersect(mine: &[String], theirs: &[String]) -> Vec<String> {
    let mine = normalize_relays(mine);
    let theirs = normalize_relays(theirs);
    mine.into_iter()
        .filter(|r| theirs.binary_search(r).is_ok())
        .collect()
}

/// Regola di accettazione di una lista comune proposta dall'altra parte: dev'essere
/// contenuta nella nostra, avere almeno 3 relay (o tutti i nostri, se ne abbiamo meno) e
/// coprire almeno metà dei nostri relay in totale. Così nessuno dei due può restringere la
/// scelta a pochi relay suoi: al massimo raddoppia le proprie probabilità.
///
/// L'unica eccezione è per chi non ha IPv6 (caso frequente): se la lista comune non ha
/// relay IPv6, basta che copra metà dei nostri relay IPv4. Non vale il contrario (solo
/// IPv6): con poche decine di relay IPv6 in rete, chi ne controllasse metà potrebbe
/// proporre una lista fatta solo dei suoi.
pub fn acceptable(mine: &[String], common: &[String]) -> bool {
    let mine = normalize_relays(mine);
    let common = normalize_relays(common);
    if common.is_empty() || !common.iter().all(|r| mine.binary_search(r).is_ok()) {
        return false;
    }
    if common.len() < mine.len().min(3) {
        return false;
    }
    if common.len() * 2 >= mine.len() {
        return true;
    }
    let m4 = mine.iter().filter(|u| !is_v6_url(u)).count();
    let c4 = common.iter().filter(|u| !is_v6_url(u)).count();
    let c6 = common.len() - c4;
    c6 == 0 && m4 > 0 && c4 * 2 >= m4
}

/// URL con un indirizzo IPv6 letterale (`http://[2001:db8::1]:3340`).
pub fn is_v6_url(url: &str) -> bool {
    canonical(url)
        .strip_prefix("http://")
        .is_some_and(|r| r.starts_with('['))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ordine_del_turno_per_rete() {
        // Stessa rete /16: stesso posto nel turno, qualunque indirizzo e porta.
        let a = epoch_rank("http://50.60.1.1:3340", 9);
        let b = epoch_rank("http://50.60.200.7:40001/", 9);
        assert_eq!(a.0, b.0);
        assert_ne!(a.1, b.1);
        assert_ne!(a.0, epoch_rank("http://50.61.1.1:3340", 9).0);
        // A ogni turno l'ordine cambia.
        assert_ne!(a.0, epoch_rank("http://50.60.1.1:3340", 10).0);
        // IPv6: conta la /32.
        assert_eq!(
            epoch_rank("http://[2a02:2479:6f:d00::1]:3340", 9).0,
            epoch_rank("http://[2a02:2479:ffff::9]:1234", 9).0
        );
        // Cento reti da quattro relay: i 64 del turno sono sedici reti intere, e cambiare
        // porta a un relay escluso non lo fa entrare.
        let all: Vec<String> = (0..100)
            .flat_map(|n| (0..4).map(move |i| format!("http://60.{n}.{i}.1:3340")))
            .collect();
        let chosen = normalize_relays_at(&all, 9);
        assert_eq!(chosen.len(), MAX_RELAYS);
        let nets: std::collections::HashSet<&str> = chosen
            .iter()
            .map(|u| u.split('.').nth(1).unwrap())
            .collect();
        assert_eq!(nets.len(), 16);
        let out = all.iter().find(|u| !chosen.contains(u)).unwrap();
        for port in 1024..1124 {
            let moved = out.replace(":3340", &format!(":{port}"));
            let mut with = all.clone();
            with.push(moved.clone());
            assert!(!normalize_relays_at(&with, 9).contains(&moved));
        }
    }

    #[test]
    fn intersezione_canonica() {
        let a = l(&["http://b:1/", "http://a:1", "http://c:1"]);
        let b = l(&["http://a:1/", "http://c:1", "http://d:1"]);
        assert_eq!(intersect(&a, &b), l(&["http://a:1", "http://c:1"]));
    }

    #[test]
    fn lista_comune_troppo_ristretta_rifiutata() {
        let mine = l(&["http://a:1", "http://b:1", "http://c:1", "http://d:1"]);
        // Meno di 3 relay in comune: no, anche se sono metà dei miei.
        assert!(!acceptable(&mine, &l(&["http://a:1", "http://b:1"])));
        assert!(acceptable(&mine, &l(&["http://a:1", "http://b:1", "http://c:1"])));
        assert!(!acceptable(&mine, &l(&["http://a:1"])));
        assert!(!acceptable(&mine, &l(&["http://a:1", "http://x:1"])));
        assert!(!acceptable(&mine, &[]));
        assert!(acceptable(&l(&["http://a:1"]), &l(&["http://a:1/"])));
    }

    #[test]
    fn annuncio_firmabile_e_codificabile() {
        let a = RelayAnnounce {
            version: DIRECTORY_VERSION,
            url: "http://1.2.3.4:3340".into(),
            limit_mbit: 50,
            probe_route: vec![1, 2, 3],
            issuer_keys: vec![],
            created: 10,
            node: [7; 32],
            id_pow: 99,
            signature: vec![],
        };
        let mut b = a.clone();
        b.url = "http://1.2.3.5:3340".into();
        assert_ne!(a.signing_bytes(), b.signing_bytes());
        assert_eq!(
            crate::proto::decode::<RelayAnnounce>(&crate::proto::encode(&a)),
            Some(a)
        );
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;

    #[test]
    fn sottoinsieme_uguale_per_tutti_e_a_rotazione() {
        let all: Vec<String> = (0..300)
            .map(|i| format!("http://198.51.100.{}:{}", i % 250, 3000 + i))
            .collect();
        let mut rev = all.clone();
        rev.reverse();
        let a = normalize_relays_at(&all, 7);
        assert_eq!(a.len(), MAX_RELAYS);
        assert_eq!(a, normalize_relays_at(&rev, 7));
        assert_ne!(a, normalize_relays_at(&all, 8));
        let few: Vec<String> = all[..10].to_vec();
        assert_eq!(normalize_relays_at(&few, 7).len(), 10);
    }
}

#[cfg(test)]
mod family_tests {
    use super::*;

    #[test]
    fn copertura_per_famiglia() {
        let v4: Vec<String> = (1..=4)
            .map(|i| format!("http://198.51.100.{i}:3340"))
            .collect();
        let v6: Vec<String> = (1..=6)
            .map(|i| format!("http://[2001:db8::{i}]:3340"))
            .collect();
        let mine: Vec<String> = v4.iter().chain(&v6).cloned().collect();
        // L'altro ha solo IPv4: la lista comune sono i 4 relay IPv4, va bene.
        assert!(acceptable(&mine, &v4));
        // Solo 1 relay IPv6 su 6: no.
        assert!(!acceptable(&mine, &v6[..1]));
        // Solo IPv6, anche metà: no (chi controlla metà dei relay IPv6 sceglierebbe lui).
        assert!(!acceptable(&mine, &v6[..3]));
        // Metà del totale, misto: sì.
        let half: Vec<String> = v4[..2].iter().chain(&v6[..3]).cloned().collect();
        assert!(acceptable(&mine, &half));
        // Un relay che non conosco: no.
        assert!(!acceptable(
            &mine,
            &["http://198.51.100.99:3340".to_string()]
        ));
        // Con pochi relay serve averli tutti in comune.
        assert!(acceptable(&v4[..2], &v4[..2]));
        assert!(!acceptable(&v4[..2], &v4[..1]));
        assert!(!acceptable(&v4, &v4[..1]));
        assert!(is_v6_url("http://[2a02:2479:6f:d00::1]:3340/"));
    }
}
