//! Tabella 1 — catalogo.
//!
//! Per ogni parola chiave esiste un record condiviso nella DHT, con posizione e cifratura
//! derivate dalla parola stessa (come i keyword block di GNUnet): chi conserva il record
//! non sa quale parola indicizza, e solo chi la conosce può leggerne le voci.
//!
//! Ogni voce dice: questo hash ha questo nome, queste parole chiave, questa dimensione
//! (arrotondata), ed è firmata dalla chiave pseudonima di chi l'ha pubblicata.

use serde::{Deserialize, Serialize};

use crate::proto::Bytes32;

pub const CATALOG_VERSION: u8 = 3;

/// Cosa indica una voce del catalogo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ContentKind {
    /// Un file: l'hash è quello del suo contenuto.
    #[default]
    File,
    /// Una cartella pubblicata: l'hash è quello della collezione (indice con nomi e file).
    Folder,
}

/// Voci dello stesso pseudonimo considerate al massimo in un record: oltre è spam.
pub const MAX_PER_PUBLISHER: usize = 4;

/// Caselle del record di una parola chiave: voci per parola, le più vecchie vengono rimpiazzate.
pub const CATALOG_SLOTS: u16 = 64;

/// Record al massimo per parola chiave (catena di shard): fino a 512 voci.
pub const CATALOG_SHARDS: u16 = 8;

/// Una voce viene ripubblicata da chi condivide ogni tanto; oltre questa età è considerata scaduta.
/// Breve, così le voci di chi si è spento di colpo spariscono presto.
pub const ENTRY_MAX_AGE_SECS: u64 = 2 * 3600;

/// Ogni quanto chi condivide ripubblica le sue voci (ben dentro [`ENTRY_MAX_AGE_SECS`]).
pub const REANNOUNCE_SECS: u64 = 40 * 60;

/// Parole chiave per voce al massimo.
pub const MAX_KEYWORDS: usize = 12;

/// Voce del catalogo, come viaggia (cifrata) nella DHT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub version: u8,
    pub hash: Bytes32,
    pub kind: ContentKind,
    /// Dimensione arrotondata al MiB superiore (indicativa: quella vera arriva con l'offerta).
    pub size_mib: u64,
    pub name: String,
    pub keywords: Vec<String>,
    /// Secondi Unix della pubblicazione.
    pub created: u64,
    /// Chiave pubblica Ed25519 dello pseudonimo che pubblica.
    pub publisher: Bytes32,
    /// Proof-of-work dello pseudonimo (vedi [`crate::pow`]).
    pub id_pow: u64,
    /// Firma Ed25519 di [`CatalogEntry::signing_bytes`].
    pub signature: Vec<u8>,
}

impl CatalogEntry {
    /// Byte firmati: tutto tranne la firma.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = (
            self.version,
            &self.hash,
            self.kind,
            self.size_mib,
            &self.name,
            &self.keywords,
            self.created,
            &self.publisher,
            self.id_pow,
        );
        let mut out = b"latens v3 catalog entry".to_vec();
        out.extend(postcard::to_allocvec(&unsigned).expect("serializzazione in memoria"));
        out
    }
}

pub fn size_mib(bytes: u64) -> u64 {
    bytes.div_ceil(1 << 20).max(1)
}

/// Chiavi del record di una parola chiave.
pub struct KeywordKeys {
    pub owner_seed: Bytes32,
    pub seal_key: Bytes32,
}

/// Le chiavi derivano dall'hash della parola: la parola in chiaro non va mai in rete.
pub fn keyword_keys(keyword: &str) -> KeywordKeys {
    let h = blake3::hash(keyword.as_bytes());
    KeywordKeys {
        owner_seed: blake3::derive_key("latens v1 keyword owner", h.as_bytes()),
        seal_key: blake3::derive_key("latens v1 keyword seal", h.as_bytes()),
    }
}

/// Estrae le parole chiave da un testo (nome file o ricerca): minuscole, senza accenti
/// comuni, separate da qualunque carattere non alfanumerico, almeno 2 caratteri,
/// senza estensioni tecniche e parole vuote, senza duplicati, in ordine.
pub fn normalize_keywords(text: &str) -> Vec<String> {
    const STOP: &[&str] = &[
        "il", "lo", "la", "le", "gli", "un", "una", "di", "da", "in", "con", "su", "per", "tra",
        "fra", "e", "ed", "the", "of", "and", "an", "to", "a",
    ];
    const TECH: &[&str] = &[
        "mkv", "mp4", "avi", "mp3", "flac", "zip", "rar", "7z", "pdf", "epub", "iso", "bin", "m4a",
        "wav", "ogg", "opus", "aac", "wma", "mov", "webm", "wmv", "jpg", "jpeg", "png", "gif",
        "txt", "nfo", "doc", "docx", "tar", "gz", "xz", "img",
    ];
    // Parole che compaiono in migliaia di titoli e non aiutano a cercare: riempirebbero le
    // stesse caselle del catalogo, che si scavalcherebbero a vicenda.
    const COMMON: &[&str] = &[
        "feat",
        "ft",
        "featuring",
        "remix",
        "mix",
        "edit",
        "version",
        "remastered",
        "remaster",
        "live",
        "original",
        "radio",
        "official",
        "audio",
        "video",
        "lyrics",
        "hd",
        "hq",
        "cd",
        "disc",
        "track",
        "part",
        "vol",
    ];
    let mut out: Vec<String> = Vec::new();
    for word in text.split(|c: char| !c.is_alphanumeric()) {
        let w: String = word
            .chars()
            .flat_map(fold_char)
            .collect::<String>()
            .to_lowercase();
        // Numeri brevi (numeri di traccia "01", "12"): uno per ogni album, nessun aiuto a cercare.
        let short_number = w.len() < 3 && w.chars().all(|c| c.is_ascii_digit());
        if w.chars().count() < 2
            || short_number
            || STOP.contains(&w.as_str())
            || TECH.contains(&w.as_str())
            || COMMON.contains(&w.as_str())
        {
            continue;
        }
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Toglie gli accenti più comuni delle lingue europee.
fn fold_char(c: char) -> Vec<char> {
    let mapped = match c {
        'à' | 'á' | 'â' | 'ä' | 'ã' | 'å' | 'À' | 'Á' | 'Â' | 'Ä' | 'Ã' | 'Å' => 'a',
        'è' | 'é' | 'ê' | 'ë' | 'È' | 'É' | 'Ê' | 'Ë' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'Ì' | 'Í' | 'Î' | 'Ï' => 'i',
        'ò' | 'ó' | 'ô' | 'ö' | 'õ' | 'Ò' | 'Ó' | 'Ô' | 'Ö' | 'Õ' => 'o',
        'ù' | 'ú' | 'û' | 'ü' | 'Ù' | 'Ú' | 'Û' | 'Ü' => 'u',
        'ç' | 'Ç' => 'c',
        'ñ' | 'Ñ' => 'n',
        'ß' => return vec!['s', 's'],
        other => other,
    };
    vec![mapped]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parole_chiave_da_nome_file() {
        assert_eq!(
            normalize_keywords("01 - Artista feat. Altro - Canzone (Radio Edit).m4a"),
            vec!["artista", "altro", "canzone"]
        );
        let k = normalize_keywords("La.Città.Incantata.2001.1080p.ITA-ENG.mkv");
        assert_eq!(k, vec!["citta", "incantata", "2001", "1080p", "ita", "eng"]);
    }

    #[test]
    fn ricerca_e_nome_danno_le_stesse_parole() {
        assert_eq!(
            normalize_keywords("CITTÀ incantata"),
            normalize_keywords("citta_incantata")
        );
    }

    #[test]
    fn chiavi_diverse_per_parole_diverse() {
        assert_ne!(
            keyword_keys("citta").owner_seed,
            keyword_keys("incantata").owner_seed
        );
        assert_ne!(
            keyword_keys("citta").owner_seed,
            keyword_keys("citta").seal_key
        );
    }

    #[test]
    fn la_firma_copre_tutti_i_campi() {
        let e = CatalogEntry {
            version: CATALOG_VERSION,
            hash: [1; 32],
            kind: ContentKind::File,
            size_mib: 200,
            name: "prova.bin".into(),
            keywords: vec!["prova".into()],
            created: 1,
            publisher: [2; 32],
            id_pow: 0,
            signature: vec![],
        };
        let mut f = e.clone();
        f.name = "altro.bin".into();
        assert_ne!(e.signing_bytes(), f.signing_bytes());
    }

    #[test]
    fn dimensione_arrotondata() {
        assert_eq!(size_mib(1), 1);
        assert_eq!(size_mib(1 << 20), 1);
        assert_eq!(size_mib((1 << 20) + 1), 2);
    }
}
