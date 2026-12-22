//! Server di ingresso: i nodi a cui ci si rivolge per entrare nella rete senza avere storia.
//!
//! Latens non ha un proprietario, quindi non c'è una lista ufficiale firmata da qualcuno.
//! L'app porta un elenco predefinito come semplice comodità; ognuno può **sostituirlo per
//! intero** dalle impostazioni con quello che gli dà una persona o un sito di cui si fida.
//!
//! Un elenco è testo, una riga per voce, di due tipi:
//! - nodo di bootstrap della rete dei messaggi: `0|0|VLD0:<chiave>|<IP>|T5150,U5150`;
//! - relay di avvio: `<identità>` o `<identità>@http://<IP>:<porta>`.
//!
//! Le righe vuote e quelle che cominciano con `#` si ignorano, così un elenco si può
//! pubblicare con i commenti e incollare com'è.

use crate::control::{bootstrap_entries_from_records, LATENS_BOOTSTRAP_RECORDS, LATENS_NETWORK_KEY};
use crate::relay_book::{parse_seed, LATENS_RELAY_SEEDS};

/// Voci al massimo in un elenco.
pub const MAX_SERVERS: usize = 20_000;

/// Nodi di bootstrap contattati a ogni avvio, a caso tra quelli dell'elenco: ne basta uno, e
/// con elenchi lunghi il carico si divide. (Dei relay di avvio il campione lo fa la rubrica.)
pub const BOOTSTRAP_PER_START: usize = 16;

/// Un elenco diviso per tipo.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Servers {
    pub bootstrap_records: Vec<String>,
    pub relay_seeds: Vec<String>,
}

/// Elenco predefinito dell'app (solo per la rete di Latens).
pub fn defaults() -> Vec<String> {
    LATENS_BOOTSTRAP_RECORDS
        .iter()
        .chain(LATENS_RELAY_SEEDS)
        .map(|s| s.to_string())
        .collect()
}

fn is_bootstrap(line: &str) -> bool {
    !bootstrap_entries_from_records(&[line.to_string()]).is_empty()
}

/// Righe utili di un elenco, senza commenti né doppioni. `Err` = la prima riga non valida.
pub fn clean(lines: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for l in lines.iter().map(|l| l.trim()) {
        if l.is_empty() || l.starts_with('#') || !seen.insert(l) {
            continue;
        }
        if !(is_bootstrap(l) || parse_seed(l).is_some()) || out.len() >= MAX_SERVERS {
            return Err(l.to_string());
        }
        out.push(l.to_string());
    }
    Ok(out)
}

/// Da ciò che l'utente ha scritto a ciò che si salva: un elenco vuoto o uguale al
/// predefinito vale "predefinito" (`None`), così segue gli aggiornamenti dell'app.
pub fn to_config(lines: &[String]) -> Result<Option<Vec<String>>, String> {
    let v = clean(lines)?;
    let d = defaults();
    let same = v.len() == d.len() && v.iter().all(|l| d.contains(l));
    Ok((!v.is_empty() && !same).then_some(v))
}

/// Server da usare. L'elenco dell'utente sostituisce quello predefinito, non si aggiunge.
pub fn effective(network_key: Option<&str>, configured: Option<&[String]>) -> Servers {
    let lines = match configured {
        Some(v) => v.to_vec(),
        None if network_key == Some(LATENS_NETWORK_KEY) => defaults(),
        None => Vec::new(),
    };
    let mut out = Servers::default();
    for l in lines {
        if is_bootstrap(&l) {
            out.bootstrap_records.push(l);
        } else if parse_seed(&l).is_some() {
            out.relay_seeds.push(l);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const REC: &str = "0|0|VLD0:abc|203.0.113.5|T5150,U5150";

    #[test]
    fn elenco_predefinito_valido_e_solo_per_latens() {
        assert_eq!(clean(&defaults()).unwrap(), defaults());
        let s = effective(Some(LATENS_NETWORK_KEY), None);
        assert_eq!(s.bootstrap_records.len(), LATENS_BOOTSTRAP_RECORDS.len());
        assert_eq!(s.relay_seeds.len(), LATENS_RELAY_SEEDS.len());
        assert_eq!(effective(Some("altra"), None), Servers::default());
    }

    #[test]
    fn l_elenco_dell_utente_sostituisce_il_predefinito() {
        let seed = format!("{}@http://203.0.113.5:3340", "ab".repeat(32));
        let text: Vec<String> = ["# elenco di Tizio", "", REC, &seed, REC]
            .map(String::from)
            .to_vec();
        let cfg = to_config(&text).unwrap();
        assert_eq!(cfg, Some(vec![REC.to_string(), seed.clone()]));
        let s = effective(Some(LATENS_NETWORK_KEY), cfg.as_deref());
        assert_eq!(s.bootstrap_records, vec![REC.to_string()]);
        assert_eq!(s.relay_seeds, vec![seed]);
    }

    #[test]
    fn vuoto_o_uguale_vale_predefinito_e_gli_errori_si_segnalano() {
        assert_eq!(to_config(&[]), Ok(None));
        let mut d = defaults();
        d.reverse();
        assert_eq!(to_config(&d), Ok(None));
        for bad in ["ciao", "http://203.0.113.5:3340", "0|0|VLD0:abc||T5150"] {
            assert_eq!(to_config(&[bad.to_string()]), Err(bad.to_string()));
        }
    }
}
