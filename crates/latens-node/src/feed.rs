//! Registro di un pubblicatore (fase 10): una catena di blocchi firmati che dicono quali
//! contenuti aggiunge e quali toglie. I blocchi viaggiano come le release; su Veilid sta solo
//! la testa (vedi il documento di progetto, sezione "Catalogo locale replicato").

use anyhow::{bail, Result};
use latens::proto::{decode, encode, Bytes32};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;

use crate::catalog::Identity;
use crate::relays::verify;

/// Versione del formato dei blocchi.
pub const FEED_VERSION: u8 = 3;

/// Dimensione massima di un blocco codificato.
pub const MAX_BLOCK_BYTES: usize = 256 * 1024;

/// Lunghezza massima di un nome, in byte UTF-8.
pub const MAX_NAME_BYTES: usize = 160;

/// Campi aggiuntivi (tipo, valore) per gli usi futuri: chi non conosce un tipo lo ignora, così
/// aggiungere un campo non rompe la compatibilità. Entro [`MAX_OP_EXT_BYTES`] per voce e
/// [`MAX_BLOCK_EXT_BYTES`] per blocco.
pub type Ext = Vec<(u16, Vec<u8>)>;
pub const MAX_OP_EXT_BYTES: usize = 64;
pub const MAX_BLOCK_EXT_BYTES: usize = 1024;

/// Segni dichiarati da chi pubblica, nel campo `flags` di una voce. I bit sconosciuti si
/// conservano e si ignorano.
pub mod flags {
    /// Contenuto cifrato o protetto da password (lo rileva il client di chi pubblica).
    pub const PROTECTED: u32 = 1 << 0;
}

fn ext_len(ext: &Ext) -> usize {
    ext.iter().map(|(_, v)| 2 + v.len()).sum()
}

/// Una modifica del registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// Il pubblicatore condivide questo contenuto con questo nome.
    Add {
        hash: Bytes32,
        /// 0 = file, 1 = cartella pubblicata.
        kind: u8,
        size: u64,
        name: String,
        /// SHA-256 del file (solo per i file), dichiarato da chi pubblica: serve a cercare un
        /// file con l'hash pubblicato dal sito ufficiale. Chi scarica lo ricontrolla.
        sha256: Option<Bytes32>,
        /// Segni dichiarati da chi pubblica (vedi [`flags`]).
        flags: u32,
        ext: Ext,
    },
    /// Il pubblicatore non lo condivide più.
    Remove { hash: Bytes32 },
}

/// Un blocco del registro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub version: u8,
    pub publisher: Bytes32,
    pub id_pow: u64,
    /// 1 per il primo blocco, poi +1.
    pub seq: u64,
    /// Hash del blocco precedente (None solo per il primo o per una fotografia).
    pub prev: Option<Bytes32>,
    /// Ora di creazione (unix, secondi).
    pub time: u64,
    /// Fotografia: le operazioni sono l'elenco completo delle voci attive, e sostituiscono
    /// tutto ciò che il registro diceva prima.
    pub snapshot: bool,
    pub ops: Vec<Op>,
    pub ext: Ext,
    pub signature: Vec<u8>,
}

impl Block {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = b"latens v1 feed block".to_vec();
        out.extend(encode(&(
            self.version,
            &self.publisher,
            self.id_pow,
            self.seq,
            &self.prev,
            self.time,
            self.snapshot,
            &self.ops,
            &self.ext,
        )));
        out
    }

    /// Crea e firma un blocco. I nomi vengono normalizzati e tagliati al limite.
    pub fn new(
        identity: &Identity,
        seq: u64,
        prev: Option<Bytes32>,
        time: u64,
        snapshot: bool,
        ops: Vec<Op>,
    ) -> Result<Self> {
        let ops = ops
            .into_iter()
            .map(|op| match op {
                Op::Add {
                    hash,
                    kind,
                    size,
                    name,
                    sha256,
                    flags,
                    ext,
                } => Op::Add {
                    hash,
                    kind,
                    size,
                    name: normalize_name(&name).0,
                    sha256,
                    flags,
                    ext,
                },
                other => other,
            })
            .collect();
        let mut b = Block {
            version: FEED_VERSION,
            publisher: identity.public(),
            id_pow: identity.pow(),
            seq,
            prev,
            time,
            snapshot,
            ops,
            ext: Vec::new(),
            signature: Vec::new(),
        };
        b.signature = identity.sign(&b.signing_bytes());
        for op in &b.ops {
            if let Op::Add { ext, .. } = op {
                if ext_len(ext) > MAX_OP_EXT_BYTES {
                    bail!("campi aggiuntivi della voce oltre il limite");
                }
            }
        }
        if b.encode().len() > MAX_BLOCK_BYTES {
            bail!("blocco oltre {MAX_BLOCK_BYTES} byte: dividere le operazioni");
        }
        Ok(b)
    }

    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// Decodifica e controlla un blocco ricevuto: formato, dimensione, firma, prova di lavoro
    /// dello pseudonimo, nomi entro il limite.
    pub fn decode_checked(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BLOCK_BYTES {
            bail!("blocco troppo grande");
        }
        let b: Block = decode(bytes).ok_or_else(|| anyhow::anyhow!("blocco illeggibile"))?;
        if b.version != FEED_VERSION {
            bail!("versione del blocco sconosciuta");
        }
        if !latens::pow::id_pow_ok(&b.publisher, b.id_pow, latens::pow::ID_POW_BITS) {
            bail!("pseudonimo senza prova di lavoro");
        }
        if !verify(&b.publisher, &b.signing_bytes(), &b.signature) {
            bail!("firma del blocco non valida");
        }
        if ext_len(&b.ext) > MAX_BLOCK_EXT_BYTES {
            bail!("campi aggiuntivi del blocco oltre il limite");
        }
        for op in &b.ops {
            if let Op::Add { name, ext, .. } = op {
                if name.len() > MAX_NAME_BYTES || name.is_empty() {
                    bail!("nome fuori dal limite");
                }
                if ext_len(ext) > MAX_OP_EXT_BYTES {
                    bail!("campi aggiuntivi della voce oltre il limite");
                }
            }
        }
        Ok(b)
    }

    /// Hash del blocco codificato: è anche l'hash con cui il blocco si scarica.
    pub fn hash(&self) -> Bytes32 {
        *blake3::hash(&self.encode()).as_bytes()
    }
}

/// Divide le operazioni in blocchi firmati e incatenati che stanno nel limite di dimensione.
pub fn build_blocks(
    identity: &Identity,
    mut seq: u64,
    mut prev: Option<Bytes32>,
    time: u64,
    snapshot: bool,
    ops: Vec<Op>,
) -> Result<Vec<Block>> {
    // Una voce occupa al massimo ~32 + 1 + 10 + 2 + 160 + 33 + 5 + 64 + qualche byte di
    // lunghezze, sotto i 320: 800 voci stanno in 256 KiB.
    const PER_BLOCK: usize = 800;
    let mut out = Vec::new();
    let chunks: Vec<Vec<Op>> = if ops.is_empty() {
        vec![Vec::new()]
    } else {
        ops.chunks(PER_BLOCK).map(|c| c.to_vec()).collect()
    };
    for (i, chunk) in chunks.into_iter().enumerate() {
        // Una fotografia lunga: il primo blocco azzera, i successivi aggiungono.
        let b = Block::new(identity, seq, prev, time, snapshot && i == 0, chunk)?;
        prev = Some(b.hash());
        seq += 1;
        out.push(b);
    }
    Ok(out)
}

/// Normalizza un nome (Unicode NFC, niente caratteri di controllo) e lo taglia a
/// [`MAX_NAME_BYTES`] tra un carattere e l'altro, conservando l'estensione.
/// Restituisce il nome e se è stato tagliato.
/// Caratteri invisibili o che cambiano il verso del testo: un nome come
/// "Film\u{202E}vkm.exe" apparirebbe "Filmexe.mkv". Fuori dai nomi.
pub fn is_hidden_format(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}')
}

pub fn normalize_name(name: &str) -> (String, bool) {
    let clean: String = name
        .nfc()
        .filter(|c| !c.is_control() && !is_hidden_format(*c))
        .collect();
    let clean = clean.trim().to_string();
    if clean.len() <= MAX_NAME_BYTES {
        return (clean, false);
    }
    // Estensione: l'ultima parte dopo un punto, se breve.
    let ext = clean
        .rfind('.')
        .map(|i| &clean[i..])
        .filter(|e| e.len() <= 10 && e.len() > 1)
        .unwrap_or("");
    let budget = MAX_NAME_BYTES - ext.len();
    let stem = &clean[..clean.len() - ext.len()];
    let mut cut = 0;
    for (i, c) in stem.char_indices() {
        if i + c.len_utf8() > budget {
            break;
        }
        cut = i + c.len_utf8();
    }
    (format!("{}{}", stem[..cut].trim_end(), ext), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path()).unwrap()
    }

    #[test]
    fn nomi_normalizzati_e_tagliati() {
        let (n, cut) = normalize_name("  Città\u{0}.mkv ");
        assert_eq!(n, "Città.mkv");
        assert!(!cut);
        // "a" + accento combinante diventa un solo carattere (NFC).
        assert_eq!(normalize_name("Citta\u{300}").0, "Città");
        let long = format!("{}.mkv", "Война и мир ".repeat(20));
        let (n, cut) = normalize_name(&long);
        assert!(cut);
        assert!(n.len() <= MAX_NAME_BYTES);
        assert!(n.ends_with(".mkv"));
        assert!(std::str::from_utf8(n.as_bytes()).is_ok());
    }

    #[test]
    fn blocco_firmato_e_controllato() {
        let id = ident();
        let b = Block::new(
            &id,
            1,
            None,
            100,
            false,
            vec![Op::Add {
                hash: [1; 32],
                kind: 0,
                size: 10,
                name: "debian-13.iso".into(),
                sha256: None,
                flags: 0,
                ext: Vec::new(),
            }],
        )
        .unwrap();
        let bytes = b.encode();
        assert_eq!(Block::decode_checked(&bytes).unwrap(), b);
        // Un byte cambiato: firma non valida o blocco illeggibile.
        let mut bad = bytes.clone();
        let last = bad.len() - 70;
        bad[last] ^= 1;
        assert!(Block::decode_checked(&bad).is_err());
    }

    #[test]
    fn segni_e_campi_aggiuntivi_viaggiano_firmati() {
        let id = ident();
        let op = |ext: Ext| Op::Add {
            hash: [2; 32],
            kind: 0,
            size: 5,
            name: "x.7z".into(),
            sha256: None,
            // Un bit che oggi non conosciamo: si conserva.
            flags: flags::PROTECTED | (1 << 20),
            ext,
        };
        let b = Block::new(&id, 1, None, 1, false, vec![op(vec![(9, vec![1, 2, 3])])]).unwrap();
        let back = Block::decode_checked(&b.encode()).unwrap();
        assert_eq!(back, b);
        assert!(Block::new(&id, 1, None, 1, false, vec![op(vec![(1, vec![0; 100])])]).is_err());
        // Il caso peggiore sta nel limite del blocco.
        let worst: Vec<Op> = (0..800u32)
            .map(|i| Op::Add {
                hash: *blake3::hash(&i.to_le_bytes()).as_bytes(),
                kind: 1,
                size: u64::MAX,
                name: "é".repeat(80),
                sha256: Some([7; 32]),
                flags: u32::MAX,
                ext: vec![(u16::MAX, vec![0; 62])],
            })
            .collect();
        assert_eq!(build_blocks(&id, 1, None, 1, true, worst).unwrap().len(), 1);
    }

    #[test]
    fn molte_voci_in_piu_blocchi_incatenati() {
        let id = ident();
        let ops: Vec<Op> = (0..2500u32)
            .map(|i| Op::Add {
                hash: *blake3::hash(&i.to_le_bytes()).as_bytes(),
                kind: 0,
                size: 1,
                name: format!("file {i}.bin"),
                sha256: None,
                flags: 0,
                ext: Vec::new(),
            })
            .collect();
        let blocks = build_blocks(&id, 1, None, 1, false, ops).unwrap();
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[1].prev, Some(blocks[0].hash()));
        assert_eq!(blocks[3].seq, 4);
        for b in &blocks {
            assert!(b.encode().len() <= MAX_BLOCK_BYTES);
        }
    }
}
