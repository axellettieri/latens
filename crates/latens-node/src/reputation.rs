//! Reputazione locale degli pseudonimi che pubblicano.
//!
//! Tutto resta su questo nodo: niente viene scritto in rete, nessun altro nodo vede le
//! nostre segnalazioni. Serve a non ricadere due volte nello stesso inganno: un file
//! segnalato ("non corrisponde al nome") e gli pseudonimi che lo hanno annunciato vengono
//! marcati nelle ricerche successive; lo stesso per chi annuncia file che non ha mai
//! nessuno.

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
};

use latens::proto::Bytes32;
use serde::{Deserialize, Serialize};

/// Annunci "fantasma" (nessuna fonte, mai un download riuscito) prima di diventare sospetto.
pub const GHOSTS_FOR_SUSPECT: u32 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublisherStats {
    /// Download riusciti di suoi contenuti (uno per contenuto).
    pub ok: u32,
    /// Suoi contenuti per cui nessuna fonte ha mai risposto (uno per contenuto).
    pub ghost: u32,
    /// Suoi contenuti che abbiamo segnalato come non corrispondenti al nome.
    pub flagged: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Sospetto,
    Segnalato,
}

#[derive(Default, Serialize, Deserialize)]
struct Data {
    publishers: HashMap<String, PublisherStats>,
    /// Contenuti segnalati da noi.
    reported: HashSet<String>,
    /// Coppie pseudonimo:contenuto già contate (ok / ghost / flag), per non contare due volte.
    counted: HashSet<String>,
}

pub struct Reputation {
    path: Option<PathBuf>,
    data: Mutex<Data>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Chiave su disco: un'impronta, non l'hash in chiaro. Il file non elenca cosa hai
/// scaricato o segnalato (chi ha già un hash può solo verificare se c'è).
fn key(parts: &[&[u8]]) -> String {
    let mut h = blake3::Hasher::new_derive_key("latens v1 reputazione locale");
    for p in parts {
        h.update(&(p.len() as u32).to_le_bytes());
        h.update(p);
    }
    hex(&h.finalize().as_bytes()[..16])
}

impl PublisherStats {
    pub fn verdict(&self) -> Verdict {
        if self.flagged > 0 && self.flagged >= self.ok {
            Verdict::Segnalato
        } else if self.flagged > 0 || (self.ghost >= GHOSTS_FOR_SUSPECT && self.ok == 0) {
            Verdict::Sospetto
        } else {
            Verdict::Ok
        }
    }
}

impl Reputation {
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("reputazione.json");
        let data = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            path: Some(path),
            data: Mutex::new(data),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            data: Mutex::new(Data::default()),
        }
    }

    fn save(&self, d: &Data) {
        if let Some(p) = &self.path {
            if let Ok(b) = serde_json::to_vec_pretty(d) {
                let tmp = p.with_extension("json.tmp");
                if std::fs::write(&tmp, b).is_ok() {
                    let _ = std::fs::rename(&tmp, p);
                }
            }
        }
    }

    fn bump(
        &self,
        content: &Bytes32,
        publishers: &[Bytes32],
        kind: &str,
        f: impl Fn(&mut PublisherStats),
    ) {
        let mut d = self.data.lock().unwrap();
        for p in publishers {
            let k = key(&[kind.as_bytes(), p, content]);
            if d.counted.insert(k) {
                f(d.publishers.entry(key(&[p])).or_default());
            }
        }
        self.save(&d);
    }

    /// Download completato e verificato.
    pub fn record_ok(&self, content: &Bytes32, publishers: &[Bytes32]) {
        self.bump(content, publishers, "ok", |s| s.ok += 1);
    }

    /// Tutti i giri di richiesta senza nessuna fonte.
    pub fn record_ghost(&self, content: &Bytes32, publishers: &[Bytes32]) {
        self.bump(content, publishers, "ghost", |s| s.ghost += 1);
    }

    /// L'utente segnala che il contenuto non corrisponde al nome.
    pub fn report(&self, content: &Bytes32, publishers: &[Bytes32]) {
        self.data.lock().unwrap().reported.insert(key(&[content]));
        self.bump(content, publishers, "flag", |s| s.flagged += 1);
    }

    /// Dati falsi nel catalogo (dimensione, tipo o SHA-256), smentiti dal contenuto scaricato:
    /// la colpa è solo di chi li ha dichiarati, non del contenuto.
    pub fn record_false_claim(&self, content: &Bytes32, publishers: &[Bytes32]) {
        self.bump(content, publishers, "falso", |s| s.flagged += 1);
    }

    /// Annulla una segnalazione (errore dell'utente).
    pub fn unreport(&self, content: &Bytes32, publishers: &[Bytes32]) {
        let mut d = self.data.lock().unwrap();
        d.reported.remove(&key(&[content]));
        for p in publishers {
            if d.counted.remove(&key(&[b"flag", p, content])) {
                if let Some(s) = d.publishers.get_mut(&key(&[p])) {
                    s.flagged = s.flagged.saturating_sub(1);
                }
            }
        }
        self.save(&d);
    }

    pub fn is_reported(&self, content: &Bytes32) -> bool {
        self.data
            .lock()
            .unwrap()
            .reported
            .contains(&key(&[content]))
    }

    pub fn stats(&self, publisher: &Bytes32) -> PublisherStats {
        self.data
            .lock()
            .unwrap()
            .publishers
            .get(&key(&[publisher]))
            .cloned()
            .unwrap_or_default()
    }

    /// Giudizio su un risultato di ricerca: segnalato da noi, oppure il migliore tra i suoi
    /// pseudonimi (basta uno pseudonimo affidabile perché il contenuto non sia marcato).
    pub fn verdict(&self, content: &Bytes32, publishers: &[Bytes32]) -> Verdict {
        if self.is_reported(content) {
            return Verdict::Segnalato;
        }
        publishers
            .iter()
            .map(|p| self.stats(p).verdict())
            .min()
            .unwrap_or(Verdict::Ok)
    }

    /// Contatori complessivi per la pagina di stato: (pseudonimi noti, segnalati, sospetti).
    pub fn summary(&self) -> (usize, usize, usize) {
        let d = self.data.lock().unwrap();
        let mut seg = 0;
        let mut sos = 0;
        for s in d.publishers.values() {
            match s.verdict() {
                Verdict::Segnalato => seg += 1,
                Verdict::Sospetto => sos += 1,
                Verdict::Ok => {}
            }
        }
        (d.publishers.len(), seg, sos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segnalazioni_e_fantasmi() {
        let dir = tempfile::tempdir().unwrap();
        let r = Reputation::load(dir.path());
        let (falso, onesto) = ([1u8; 32], [2u8; 32]);
        let (file_a, file_b) = ([10u8; 32], [11u8; 32]);
        assert_eq!(r.verdict(&file_a, &[falso]), Verdict::Ok);

        // Segnalare il file marca il file e lo pseudonimo; contare due volte non serve.
        r.report(&file_a, &[falso]);
        r.report(&file_a, &[falso]);
        assert_eq!(r.stats(&falso).flagged, 1);
        assert_eq!(r.verdict(&file_a, &[falso]), Verdict::Segnalato);
        assert_eq!(r.verdict(&file_b, &[falso]), Verdict::Segnalato);
        // Un altro contenuto con anche uno pseudonimo pulito non viene nascosto.
        assert_eq!(r.verdict(&file_b, &[falso, onesto]), Verdict::Ok);

        // Annunci senza mai una fonte: sospetto dal terzo contenuto diverso.
        let fantasma = [3u8; 32];
        for i in 0..3u8 {
            r.record_ghost(&[20 + i; 32], &[fantasma]);
            r.record_ghost(&[20 + i; 32], &[fantasma]);
        }
        assert_eq!(r.stats(&fantasma).ghost, 3);
        assert_eq!(r.verdict(&[99; 32], &[fantasma]), Verdict::Sospetto);
        r.record_ok(&[30; 32], &[fantasma]);
        assert_eq!(r.verdict(&[99; 32], &[fantasma]), Verdict::Ok);

        // Annullare la segnalazione, e tutto sopravvive al riavvio.
        r.unreport(&file_a, &[falso]);
        assert_eq!(r.verdict(&file_a, &[falso]), Verdict::Ok);
        r.report(&file_a, &[falso]);
        let r2 = Reputation::load(dir.path());
        assert_eq!(r2.verdict(&file_a, &[falso]), Verdict::Segnalato);
    }
}
