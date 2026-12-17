//! Liste firmate di hash (fase 12): un ente (per esempio un'autorità che si occupa di
//! materiale pedopornografico) pubblica l'elenco degli hash dei contenuti da non diffondere,
//! firmato con la sua chiave ed25519. Ogni nodo accetta solo le liste degli enti che conosce
//! (inclusi nell'app o aggiunti nelle impostazioni), le controlla e le applica:
//! - le release in lista non si pubblicano, non si scaricano, non si servono e non compaiono
//!   nella ricerca;
//! - chi disattiva la lista di un ente nelle impostazioni le vede di nuovo, con il bollino
//!   dell'ente (un ente che segnalasse tutto si può spegnere da solo, senza spegnere gli altri).
//!
//! Le liste viaggiano nella rete come le release: chi ne ha una annuncia (ente, numero, hash)
//! nella sua testa, gli altri la scaricano se è più nuova della loro. Nessuna richiesta parte
//! verso gli enti, e nessuno può chiedere ai nodi che cosa hanno: si ricevono solo elenchi.
//!
//! Gli hash sono BLAKE3 (quello delle release) o SHA-256 (quello dichiarato dei file): due
//! algoritmi senza collisioni note. MD5 e SHA-1 non si accettano, perché con quelli si possono
//! fabbricare file innocui con lo stesso hash di uno in lista.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use latens::proto::{decode, encode, Bytes32};
use serde::{Deserialize, Serialize};

use crate::feed::Ext;
use crate::relays::verify;

pub const LIST_VERSION: u8 = 1;
/// Dimensione massima di una lista codificata: circa 250.000 hash.
pub const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// Lunghezza massima del nome dell'ente nella lista.
pub const MAX_LIST_NAME: usize = 64;
/// Cartella delle liste nella cartella dati.
pub const LISTS_DIR: &str = "liste";
/// Etichetta del campo della testa che annuncia una lista.
pub const HEAD_EXT_LIST: u16 = 1;
/// Liste annunciate al massimo in una testa.
pub const MAX_LISTS_IN_HEAD: usize = 4;

/// Enti inclusi nell'app: (nome, chiave pubblica ed25519 in esadecimale). Vuoto finché un ente
/// non accetta di firmare.
pub const BUILTIN_ISSUERS: &[(&str, &str)] = &[];

/// Una lista firmata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedList {
    pub version: u8,
    /// Chiave pubblica dell'ente.
    pub issuer: Bytes32,
    /// Nome dell'ente (informativo: nei bollini vale quello configurato).
    pub name: String,
    /// Numero della lista: cresce a ogni nuova versione, che sostituisce le precedenti.
    pub seq: u64,
    pub time: u64,
    /// Hash BLAKE3 o SHA-256 dei contenuti.
    pub entries: Vec<Bytes32>,
    pub ext: Ext,
    pub signature: Vec<u8>,
}

impl SignedList {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"latens v1 hash list".to_vec();
        out.extend(encode(&(
            self.version,
            &self.issuer,
            &self.name,
            self.seq,
            self.time,
            &self.entries,
            &self.ext,
        )));
        out
    }

    /// Crea e firma una lista (strumento per gli enti: `latens list-sign`).
    pub fn sign(
        key: &ed25519_dalek::SigningKey,
        name: &str,
        seq: u64,
        time: u64,
        mut entries: Vec<Bytes32>,
    ) -> Result<Self> {
        use ed25519_dalek::Signer;
        if name.len() > MAX_LIST_NAME {
            bail!("nome oltre {MAX_LIST_NAME} byte");
        }
        entries.sort_unstable();
        entries.dedup();
        let mut l = SignedList {
            version: LIST_VERSION,
            issuer: key.verifying_key().to_bytes(),
            name: name.to_string(),
            seq,
            time,
            entries,
            ext: Vec::new(),
            signature: Vec::new(),
        };
        l.signature = key.sign(&l.signing_bytes()).to_bytes().to_vec();
        if l.encode().len() > MAX_LIST_BYTES {
            bail!("lista oltre {MAX_LIST_BYTES} byte");
        }
        Ok(l)
    }

    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// Decodifica e controlla: formato, dimensione, firma dell'ente.
    pub fn decode_checked(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_LIST_BYTES {
            bail!("lista troppo grande");
        }
        let l: SignedList =
            decode(bytes).ok_or_else(|| anyhow::anyhow!(crate::tr!("cli.lists.bad_file")))?;
        if l.version != LIST_VERSION {
            bail!("versione della lista sconosciuta");
        }
        if l.name.len() > MAX_LIST_NAME {
            bail!("nome dell'ente troppo lungo");
        }
        if !verify(&l.issuer, &l.signing_bytes(), &l.signature) {
            bail!("{}", crate::tr!("cli.lists.bad_signature"));
        }
        Ok(l)
    }

    pub fn hash(&self) -> Bytes32 {
        *blake3::hash(&self.encode()).as_bytes()
    }
}

/// Numero corto della lista di un ente (colonna `banned.list` del catalogo).
pub fn list_number(issuer: &Bytes32) -> u32 {
    u32::from_le_bytes(issuer[..4].try_into().expect("4 byte"))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn parse_key(s: &str) -> Option<Bytes32> {
    crate::catalog_db::parse_hash_query(s)
}

/// Un ente noto e lo stato del suo filtro.
#[derive(Debug, Clone, Serialize)]
pub struct IssuerView {
    pub key: String,
    pub name: String,
    pub builtin: bool,
    pub enabled: bool,
    /// Lista che abbiamo: numero, data, quanti hash.
    pub seq: Option<u64>,
    pub time: Option<u64>,
    pub entries: Option<usize>,
}

/// Annuncio di una lista nella testa di un nodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPointer {
    pub issuer: Bytes32,
    pub seq: u64,
    /// Hash BLAKE3 della lista codificata: si scarica come un blob.
    pub blob: Bytes32,
    pub size: u64,
}

/// Annunci di liste in una testa (campo [`HEAD_EXT_LIST`]).
pub fn pointers_in(ext: &Ext) -> Vec<ListPointer> {
    ext.iter()
        .filter(|(t, _)| *t == HEAD_EXT_LIST)
        .filter_map(|(_, v)| decode::<ListPointer>(v))
        .filter(|p| p.size as usize <= MAX_LIST_BYTES)
        .take(MAX_LISTS_IN_HEAD)
        .collect()
}

pub fn pointer_ext(p: &ListPointer) -> (u16, Vec<u8>) {
    (HEAD_EXT_LIST, encode(p))
}

/// Le liste che questo nodo conosce, salvate in `liste/<ente>.lista`.
#[derive(Default)]
pub struct ListStore {
    dir: PathBuf,
    /// Ente → lista più recente.
    pub lists: BTreeMap<Bytes32, SignedList>,
}

impl ListStore {
    pub fn load(data_dir: &Path, trusted: &[Bytes32]) -> Self {
        let dir = data_dir.join(LISTS_DIR);
        let mut lists = BTreeMap::new();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten() {
                if let Ok(b) = std::fs::read(e.path()) {
                    if let Ok(l) = SignedList::decode_checked(&b) {
                        if trusted.contains(&l.issuer) {
                            lists.insert(l.issuer, l);
                        }
                    }
                }
            }
        }
        ListStore { dir, lists }
    }

    /// Aggiunge una lista se viene da un ente noto ed è più nuova di quella che abbiamo.
    /// true = cambiata.
    pub fn offer(&mut self, l: SignedList, trusted: &[Bytes32]) -> Result<bool> {
        if !trusted.contains(&l.issuer) {
            bail!("{}", crate::tr!("cli.lists.unknown_issuer"));
        }
        if self
            .lists
            .get(&l.issuer)
            .is_some_and(|old| old.seq >= l.seq)
        {
            return Ok(false);
        }
        crate::config::ensure_data_dir(&self.dir)?;
        let path = self.dir.join(format!("{}.lista", hex(&l.issuer)));
        std::fs::write(&path, l.encode())
            .with_context(|| format!("scrittura {}", path.display()))?;
        self.lists.insert(l.issuer, l);
        Ok(true)
    }

    pub fn seq_of(&self, issuer: &Bytes32) -> Option<u64> {
        self.lists.get(issuer).map(|l| l.seq)
    }
}

/// Enti accettati: quelli inclusi nell'app più quelli aggiunti nelle impostazioni.
pub fn trusted_issuers(cfg: &crate::config::Config) -> Vec<(Bytes32, String, bool)> {
    let mut out: Vec<(Bytes32, String, bool)> = BUILTIN_ISSUERS
        .iter()
        .filter_map(|(n, k)| Some((parse_key(k)?, n.to_string(), true)))
        .collect();
    for i in &cfg.list_issuers {
        if let Some(k) = parse_key(&i.key) {
            if !out.iter().any(|(o, _, _)| *o == k) {
                out.push((k, i.name.clone(), false));
            }
        }
    }
    out
}

/// La lista di questo ente è attiva (filtro acceso).
pub fn enabled(cfg: &crate::config::Config, issuer: &Bytes32) -> bool {
    let h = hex(issuer);
    !cfg.disabled_lists
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&h))
}

/// Legge un elenco di hash in testo, uno per riga (64 caratteri esadecimali; righe vuote e
/// commenti con # ignorati). Rifiuta gli hash di altra lunghezza (MD5, SHA-1).
pub fn parse_hash_lines(text: &str) -> Result<Vec<Bytes32>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        match parse_key(l) {
            Some(h) => out.push(h),
            None => bail!("{}", crate::tr!("cli.lists.bad_hash_line", n + 1)),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[n; 32])
    }

    #[test]
    fn lista_firmata_controllata() {
        let k = key(1);
        let l =
            SignedList::sign(&k, "Ente di prova", 3, 100, vec![[9; 32], [1; 32], [9; 32]]).unwrap();
        assert_eq!(l.entries, vec![[1; 32], [9; 32]]);
        let back = SignedList::decode_checked(&l.encode()).unwrap();
        assert_eq!(back, l);
        // Una voce aggiunta dopo la firma: la firma non vale più.
        let mut forged = l.clone();
        forged.entries.push([7; 32]);
        assert!(SignedList::decode_checked(&forged.encode()).is_err());
        // Firmata da un altro con il nome del primo: non vale.
        let mut other = SignedList::sign(&key(2), "Ente di prova", 3, 100, vec![]).unwrap();
        other.issuer = l.issuer;
        assert!(SignedList::decode_checked(&other.encode()).is_err());
    }

    #[test]
    fn solo_enti_noti_e_liste_piu_nuove() {
        let d = tempfile::tempdir().unwrap();
        let k = key(1);
        let trusted = vec![k.verifying_key().to_bytes()];
        let mut st = ListStore::load(d.path(), &trusted);
        let l2 = SignedList::sign(&k, "E", 2, 1, vec![[1; 32]]).unwrap();
        assert!(st.offer(l2.clone(), &trusted).unwrap());
        let l1 = SignedList::sign(&k, "E", 1, 1, vec![[2; 32]]).unwrap();
        assert!(!st.offer(l1, &trusted).unwrap());
        let stranger = SignedList::sign(&key(5), "X", 9, 1, vec![]).unwrap();
        assert!(st.offer(stranger, &trusted).is_err());
        // Ricaricata dal disco.
        let st = ListStore::load(d.path(), &trusted);
        assert_eq!(st.seq_of(&trusted[0]), Some(2));
        // Senza fidarsi dell'ente, la lista su disco si ignora.
        assert!(ListStore::load(d.path(), &[]).lists.is_empty());
    }

    #[test]
    fn annunci_nella_testa() {
        let p = ListPointer {
            issuer: [3; 32],
            seq: 7,
            blob: [4; 32],
            size: 1000,
        };
        let ext = vec![pointer_ext(&p), (99, vec![1]), pointer_ext(&p)];
        assert_eq!(pointers_in(&ext), vec![p, p]);
        let big = ListPointer {
            size: MAX_LIST_BYTES as u64 + 1,
            ..p
        };
        assert!(pointers_in(&vec![pointer_ext(&big)]).is_empty());
    }

    #[test]
    fn hash_in_testo() {
        let h = "ab".repeat(32);
        let t = format!("# lista\n{h}\n\n{} # commento\n", h.to_uppercase());
        assert_eq!(parse_hash_lines(&t).unwrap().len(), 2);
        // MD5 (32 caratteri): rifiutato.
        assert!(parse_hash_lines("d41d8cd98f00b204e9800998ecf8427e").is_err());
    }
}
