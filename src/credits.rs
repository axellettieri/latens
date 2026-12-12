//! Gettoni anonimi di contributo.
//!
//! I relay verificati si controllano a vicenda la raggiungibilità; chi supera una verifica
//! riceve dal relay che l'ha fatta alcuni gettoni firmati alla cieca (RFC 9474): il relay
//! firma senza vedere il gettone, quindi quando viene speso non può ricondurlo a chi l'ha
//! ricevuto. Un gettone si spende presso un fornitore per passare davanti nella sua coda;
//! un segno nella DHT impedisce di spenderlo due volte.
//!
//! Le chiavi di emissione cambiano ogni settimana (periodo) e la directory pubblica quella
//! corrente e la precedente: un gettone vale al massimo due settimane.

use serde::{Deserialize, Serialize};

use crate::proto::Bytes32;

/// Durata di un periodo di emissione.
pub const PERIOD_SECS: u64 = 7 * 86_400;

/// Gettoni chiesti a ogni verifica superata.
pub const TOKENS_PER_PROBE: usize = 10;

/// Un relay emette al massimo una volta in questo intervallo per lo stesso IP o /24 (/48 in IPv6).
pub const ISSUE_EVERY_SECS: u64 = 50 * 60;

/// Gettoni accettati al massimo da un fornitore per emittente all'ora: un relay disonesto
/// che si fabbrica gettoni da solo guadagna poco.
pub const MAX_PER_ISSUER_PER_HOUR: usize = 30;

/// Un gettone dice "sono un relay verificato da questo emittente questa settimana": con pochi
/// relay nella rete basta a riconoscere chi lo spende. Sotto questa soglia di relay verificati
/// nella directory i gettoni non si spendono e si aspetta in coda come tutti.
pub const MIN_RELAYS_TO_SPEND: usize = 20;

/// Un gettone diventa spendibile solo dopo un ritardo casuale in questo intervallo
/// dall'emissione: emissione e spesa non si possono accostare nel tempo.
pub const SPEND_DELAY_SECS: (u64, u64) = (3600, 6 * 3600);

/// Impronta di una chiave di emissione, per accorgersi se un emittente ne usa più d'una
/// nello stesso periodo (potrebbe servire a riconoscere i destinatari).
pub fn key_fingerprint(der: &[u8]) -> Bytes32 {
    blake3::derive_key("latens v1 issuer key fingerprint", der)
}

pub fn period_of(unix_secs: u64) -> u32 {
    (unix_secs / PERIOD_SECS) as u32
}

/// Un periodo vale se è il corrente o il precedente.
pub fn period_valid(period: u32, now_period: u32) -> bool {
    period == now_period || period + 1 == now_period
}

/// Chiave pubblica di emissione di un relay per un periodo (DER, RSA-2048).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerKey {
    pub period: u32,
    pub der: Vec<u8>,
}

/// Un gettone pronto da spendere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// Identità di relay dell'emittente (la sua chiave è nella directory).
    pub issuer: Bytes32,
    pub period: u32,
    /// Messaggio casuale scelto da chi ha ricevuto il gettone.
    pub msg: Bytes32,
    /// Randomizzatore del messaggio (variante randomizzata della RFC 9474).
    pub randomizer: Bytes32,
    pub signature: Vec<u8>,
}

impl Token {
    /// Identificativo per il segno di "speso": non rivela nulla del gettone.
    pub fn spent_id(&self) -> Bytes32 {
        let mut h = blake3::Hasher::new_derive_key("latens v1 token spent id");
        h.update(&self.issuer);
        h.update(&self.period.to_le_bytes());
        h.update(&self.msg);
        *h.finalize().as_bytes()
    }

    /// Seme del record DHT che segna il gettone come speso.
    pub fn spent_owner_seed(&self) -> Bytes32 {
        blake3::derive_key("latens v1 token spent owner", &self.spent_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periodi() {
        assert_eq!(period_of(0), 0);
        assert_eq!(period_of(PERIOD_SECS * 3 + 5), 3);
        assert!(period_valid(10, 10) && period_valid(9, 10));
        assert!(!period_valid(8, 10) && !period_valid(11, 10));
    }

    #[test]
    fn segno_di_speso_dipende_dal_gettone() {
        let t = Token {
            issuer: [1; 32],
            period: 5,
            msg: [2; 32],
            randomizer: [3; 32],
            signature: vec![],
        };
        let mut u = t.clone();
        u.msg[0] = 9;
        assert_ne!(t.spent_owner_seed(), u.spent_owner_seed());
        // Il randomizzatore e la firma non contano: stesso gettone, stesso segno.
        let mut v = t.clone();
        v.signature = vec![1];
        assert_eq!(t.spent_id(), v.spent_id());
    }
}
