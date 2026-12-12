//! Condivisione privata: un file cifrato con una chiave casuale, non annunciato nel catalogo.
//!
//! Chi condivide ottiene un codice `latens:<hash>#<chiave>`. La parte prima di `#` dice dove
//! trovare il file (l'hash del contenuto cifrato), quella dopo serve ad aprirlo: si possono
//! mandare su canali diversi. Senza l'hash il file non si trova; con l'hash ma senza la
//! chiave si scaricano solo byte casuali. L'integrità è garantita dall'hash stesso: BLAKE3
//! verifica ogni pezzo del contenuto cifrato.
//!
//! Formato del contenuto in chiaro: `LATENSP1`, lunghezza del nome (u16 LE), nome UTF-8,
//! poi i byte del file. Il tutto è cifrato con il flusso BLAKE3 in modalità chiave.

use crate::proto::Bytes32;

pub const MAGIC: &[u8; 8] = b"LATENSP1";
const MAX_NAME: usize = 255;

/// Codice da passare al destinatario.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareCode {
    pub hash: Bytes32,
    pub key: Bytes32,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<Bytes32> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl ShareCode {
    /// Legge `latens:<hash>#<chiave>`, anche senza il prefisso e con spazi attorno.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let s = s.strip_prefix("latens:").unwrap_or(s);
        let (h, k) = s.split_once('#')?;
        Some(Self {
            hash: unhex32(h)?,
            key: unhex32(k)?,
        })
    }
}

impl std::fmt::Display for ShareCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "latens:{}#{}", hex(&self.hash), hex(&self.key))
    }
}

/// Flusso di cifratura: XOR con l'uscita estesa di BLAKE3 con chiave.
/// Ogni condivisione ha una chiave nuova, quindi il flusso non si ripete mai.
pub struct Keystream(blake3::OutputReader);

impl Keystream {
    pub fn new(key: &Bytes32) -> Self {
        let mut h = blake3::Hasher::new_keyed(key);
        h.update(b"latens private v1");
        Self(h.finalize_xof())
    }

    /// Cifra o decifra (è la stessa operazione) i prossimi byte del flusso.
    pub fn apply(&mut self, buf: &mut [u8]) {
        let mut ks = [0u8; 4096];
        for chunk in buf.chunks_mut(ks.len()) {
            let ks = &mut ks[..chunk.len()];
            self.0.fill(ks);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
        }
    }
}

/// Intestazione in chiaro (prima della cifratura) con il nome del file.
pub fn header(name: &str) -> Vec<u8> {
    let mut name = name.to_string();
    while name.len() > MAX_NAME {
        name.pop();
    }
    let mut out = MAGIC.to_vec();
    out.extend((name.len() as u16).to_le_bytes());
    out.extend(name.as_bytes());
    out
}

/// Legge l'intestazione dai primi byte decifrati: nome del file e lunghezza
/// dell'intestazione. `None` se la chiave è sbagliata o i dati non sono un file privato.
pub fn parse_header(buf: &[u8]) -> Option<(String, usize)> {
    if buf.len() < 10 || &buf[..8] != MAGIC {
        return None;
    }
    let len = u16::from_le_bytes([buf[8], buf[9]]) as usize;
    let name = std::str::from_utf8(buf.get(10..10 + len)?)
        .ok()?
        .to_string();
    Some((name, 10 + len))
}

/// Byte da leggere all'inizio per essere sicuri di avere tutta l'intestazione.
pub const HEADER_MAX: usize = 10 + MAX_NAME;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codice_andata_e_ritorno() {
        let c = ShareCode {
            hash: [0xab; 32],
            key: [0x01; 32],
        };
        let s = c.to_string();
        assert!(s.starts_with("latens:abab"));
        assert_eq!(ShareCode::parse(&s), Some(c));
        assert_eq!(ShareCode::parse(&format!("  {}  ", &s[7..])), Some(c));
        assert_eq!(ShareCode::parse("latens:abc#def"), None);
    }

    #[test]
    fn cifra_e_decifra_a_pezzi() {
        let key = [9u8; 32];
        let mut data = header("relazione finale.pdf");
        data.extend((0..10_000u32).map(|i| (i % 251) as u8));
        let plain = data.clone();
        // Cifratura in un colpo, decifratura in pezzi di misure diverse: stesso flusso.
        Keystream::new(&key).apply(&mut data);
        assert_ne!(data, plain);
        let mut ks = Keystream::new(&key);
        let (a, b) = data.split_at_mut(777);
        ks.apply(a);
        ks.apply(b);
        assert_eq!(data, plain);
        let (name, len) = parse_header(&data).unwrap();
        assert_eq!((name.as_str(), len), ("relazione finale.pdf", 10 + 20));
    }

    #[test]
    fn chiave_sbagliata_riconosciuta() {
        let mut data = header("x.bin");
        Keystream::new(&[1; 32]).apply(&mut data);
        Keystream::new(&[2; 32]).apply(&mut data);
        assert!(parse_header(&data).is_none());
    }
}
