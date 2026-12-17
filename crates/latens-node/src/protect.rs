//! Riconoscimento dei contenuti cifrati o protetti da password (fase 12).
//!
//! Nel catalogo pubblico vanno contenuti in chiaro: un archivio cifrato non si può controllare
//! (né dalle liste degli enti né da chi lo trova), quindi si marca come "protetto". Il controllo
//! guarda solo le intestazioni dei formati più comuni, all'inizio e alla fine del file:
//! - ZIP (anche AES di WinZip): bit di cifratura nelle voci;
//! - RAR 4 e 5: intestazioni cifrate o record di cifratura dei file;
//! - 7z: codificatore AES nell'intestazione (anche dentro l'intestazione compressa LZMA);
//! - PDF: dizionario `/Encrypt`;
//! - Office protetto (OOXML dentro un contenitore OLE): flusso `EncryptedPackage`;
//! - OpenPGP (`gpg -c`, `gpg -e`) e age.
//!
//! Non riconosce i dati cifrati senza intestazione (un contenitore VeraCrypt sembra rumore,
//! come un file compresso) né i vecchi .doc/.xls protetti: è una regola chiara per i client
//! onesti, non una garanzia. Lo stesso controllo, sui soli primi e ultimi [`SAMPLE_BYTES`],
//! serve al campionamento dalla rete.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Byte letti all'inizio e alla fine di un file nel campionamento dalla rete.
pub const SAMPLE_BYTES: u64 = 64 * 1024;
/// Intestazioni lette al massimo (directory ZIP, intestazione 7z): oltre si rinuncia.
const MAX_HEADER_BYTES: u64 = 16 * 1024 * 1024;
/// Contenitori OLE letti per intero al massimo, in locale.
const MAX_OLE_SCAN: u64 = 256 * 1024 * 1024;

/// Esito del controllo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Cifrato: il formato riconosciuto.
    Protected(&'static str),
    /// Formato riconosciuto, in chiaro (o formato che non sappiamo controllare).
    Plain,
    /// Mancano dati per decidere (campionamento: intestazione fuori dai pezzi letti).
    Unknown,
}

impl Verdict {
    pub fn is_protected(&self) -> bool {
        matches!(self, Verdict::Protected(_))
    }
}

/// Da dove leggere: un file intero, o solo i pezzi campionati.
pub trait Source {
    fn size(&self) -> u64;
    /// `len` byte da `off`; None se non disponibili (fuori dai pezzi campionati o errore).
    fn read(&mut self, off: u64, len: u64) -> Option<Vec<u8>>;
}

/// Un file su disco.
pub struct FileSource {
    file: std::fs::File,
    size: u64,
}

impl FileSource {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let file = std::fs::File::open(path)?;
        let size = file.metadata()?.len();
        Ok(FileSource { file, size })
    }
}

impl Source for FileSource {
    fn size(&self) -> u64 {
        self.size
    }
    fn read(&mut self, off: u64, len: u64) -> Option<Vec<u8>> {
        let end = off.checked_add(len)?;
        if end > self.size {
            return None;
        }
        self.file.seek(SeekFrom::Start(off)).ok()?;
        let mut buf = vec![0u8; len as usize];
        self.file.read_exact(&mut buf).ok()?;
        Some(buf)
    }
}

/// Solo l'inizio e la fine di un file (campionamento dalla rete).
pub struct SampleSource {
    pub size: u64,
    pub head: Vec<u8>,
    pub tail: Vec<u8>,
}

impl Source for SampleSource {
    fn size(&self) -> u64 {
        self.size
    }
    fn read(&mut self, off: u64, len: u64) -> Option<Vec<u8>> {
        let end = off.checked_add(len)?;
        if end > self.size {
            return None;
        }
        if end <= self.head.len() as u64 {
            return Some(self.head[off as usize..end as usize].to_vec());
        }
        let tail_start = self.size.saturating_sub(self.tail.len() as u64);
        // File piccolo: inizio e fine insieme coprono tutto.
        if self.head.len() as u64 >= tail_start {
            let mut all = self.head[..tail_start as usize].to_vec();
            all.extend_from_slice(&self.tail);
            return all.get(off as usize..end as usize).map(|b| b.to_vec());
        }
        if off >= tail_start {
            let a = (off - tail_start) as usize;
            return Some(self.tail[a..a + len as usize].to_vec());
        }
        None
    }
}

/// Controlla un file su disco.
pub fn check_file(path: &Path) -> Verdict {
    match FileSource::open(path) {
        Ok(mut s) => check(&mut s, true),
        Err(_) => Verdict::Unknown,
    }
}

/// Controlla una sorgente. `full` = si può leggere ovunque (file locale).
pub fn check(src: &mut dyn Source, full: bool) -> Verdict {
    let size = src.size();
    let Some(head) = src.read(0, size.min(4096)) else {
        return Verdict::Unknown;
    };
    if head.starts_with(b"age-encryption.org/v1\n")
        || head.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        return Verdict::Protected("age");
    }
    if head.starts_with(b"-----BEGIN PGP MESSAGE-----") || is_openpgp_encrypted(&head) {
        return Verdict::Protected("openpgp");
    }
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        return zip(src, &head);
    }
    if head.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return rar5(&head);
    }
    if head.starts_with(b"Rar!\x1a\x07\x00") {
        return rar4(&head);
    }
    if head.starts_with(b"7z\xBC\xAF\x27\x1C") {
        return seven_zip(src, &head);
    }
    if head[..head.len().min(1024)]
        .windows(5)
        .any(|w| w == b"%PDF-")
    {
        return pdf(src, &head);
    }
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return ole(src, full);
    }
    Verdict::Plain
}

// --- OpenPGP -----------------------------------------------------------------------------

/// Un messaggio OpenPGP cifrato comincia con un pacchetto di chiave di sessione: cifrata con
/// una chiave pubblica (tag 1) o con una password (tag 3). Si controllano anche versione e
/// algoritmi, perché un solo byte iniziale capiterebbe per caso in tanti file.
fn is_openpgp_encrypted(h: &[u8]) -> bool {
    let Some(&b0) = h.first() else {
        return false;
    };
    if b0 & 0x80 == 0 {
        return false;
    }
    let (tag, body) = if b0 & 0x40 == 0 {
        // Formato vecchio: lunghezza su 1, 2 o 4 byte.
        let lt = (b0 & 3) as usize;
        let n = [1, 2, 4, 0][lt];
        if n == 0 || h.len() < 1 + n {
            return false;
        }
        ((b0 >> 2) & 0x0F, &h[1 + n..])
    } else {
        // Formato nuovo: lunghezza su 1, 2 o 5 byte.
        let Some(&l0) = h.get(1) else {
            return false;
        };
        let skip = match l0 {
            0..=191 => 1,
            192..=223 => 2,
            255 => 5,
            _ => return false,
        };
        if h.len() < 1 + skip {
            return false;
        }
        (b0 & 0x3F, &h[1 + skip..])
    };
    match tag {
        // Chiave di sessione cifrata con chiave pubblica: versione 3 (id chiave + algoritmo) o 6.
        1 => match body {
            [3, rest @ ..] if rest.len() >= 9 => {
                matches!(rest[8], 1 | 2 | 16 | 18 | 22 | 25 | 26)
            }
            [6, ..] => true,
            _ => false,
        },
        // Chiave di sessione da password: versione 4 (algoritmo + tipo S2K) o 5/6.
        3 => match body {
            [4, cipher, s2k, ..] => (1..=13).contains(cipher) && matches!(s2k, 0 | 1 | 3 | 4),
            [5 | 6, ..] => true,
            _ => false,
        },
        _ => false,
    }
}

// --- ZIP ---------------------------------------------------------------------------------

fn u16le(b: &[u8], o: usize) -> Option<u64> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as u64)
}
fn u32le(b: &[u8], o: usize) -> Option<u64> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as u64)
}
fn u64le(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

fn zip(src: &mut dyn Source, head: &[u8]) -> Verdict {
    // La prima voce: bit 0 dei flag = cifrata.
    let first_encrypted = head.starts_with(b"PK\x03\x04") && u16le(head, 6).unwrap_or(0) & 1 == 1;
    if first_encrypted {
        return Verdict::Protected("zip");
    }
    // La directory centrale, alla fine: tutte le voci.
    let size = src.size();
    // Il record finale sta negli ultimi 22 byte più il commento (quasi sempre vuoto).
    let tail_len = size.min(SAMPLE_BYTES);
    let Some(tail) = src.read(size - tail_len, tail_len) else {
        return Verdict::Unknown;
    };
    let Some(eocd) = tail.windows(4).rposition(|w| w == b"PK\x05\x06") else {
        return Verdict::Unknown;
    };
    let (mut cd_size, mut cd_off) = (
        u32le(&tail, eocd + 12).unwrap_or(0),
        u32le(&tail, eocd + 16).unwrap_or(0),
    );
    if cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        // ZIP64: il localizzatore sta 20 byte prima.
        let Some(loc) = eocd.checked_sub(20) else {
            return Verdict::Unknown;
        };
        if tail.get(loc..loc + 4) != Some(b"PK\x06\x07") {
            return Verdict::Unknown;
        }
        let Some(rec_off) = u64le(&tail, loc + 8) else {
            return Verdict::Unknown;
        };
        let Some(rec) = src.read(rec_off, 56) else {
            return Verdict::Unknown;
        };
        if !rec.starts_with(b"PK\x06\x06") {
            return Verdict::Unknown;
        }
        cd_size = u64le(&rec, 40).unwrap_or(0);
        cd_off = u64le(&rec, 48).unwrap_or(0);
    }
    if cd_size == 0 {
        return Verdict::Plain;
    }
    if cd_size > MAX_HEADER_BYTES {
        return Verdict::Unknown;
    }
    let Some(cd) = src.read(cd_off, cd_size) else {
        return Verdict::Unknown;
    };
    let mut p = 0usize;
    while p + 46 <= cd.len() && &cd[p..p + 4] == b"PK\x01\x02" {
        if u16le(&cd, p + 8).unwrap_or(0) & 1 == 1 {
            return Verdict::Protected("zip");
        }
        let n = u16le(&cd, p + 28).unwrap_or(0) as usize;
        let e = u16le(&cd, p + 30).unwrap_or(0) as usize;
        let c = u16le(&cd, p + 32).unwrap_or(0) as usize;
        p += 46 + n + e + c;
    }
    Verdict::Plain
}

// --- RAR ---------------------------------------------------------------------------------

/// Intero a lunghezza variabile di RAR 5 (7 bit per byte).
fn vint(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let x = *b.get(*p)?;
        *p += 1;
        v |= ((x & 0x7F) as u64) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn rar5(h: &[u8]) -> Verdict {
    let mut p = 8usize;
    // Le prime intestazioni: principale, poi i file. Basta la prima voce di file.
    for _ in 0..8 {
        let start = p;
        if h.len() < p + 4 {
            return Verdict::Unknown;
        }
        p += 4; // CRC32
        let Some(hsize) = vint(h, &mut p) else {
            return Verdict::Unknown;
        };
        let body = p;
        let end = body + hsize as usize;
        let Some(htype) = vint(h, &mut p) else {
            return Verdict::Unknown;
        };
        // Tipo 4: intestazioni cifrate, anche i nomi.
        if htype == 4 {
            return Verdict::Protected("rar");
        }
        let Some(flags) = vint(h, &mut p) else {
            return Verdict::Unknown;
        };
        let extra = if flags & 1 != 0 {
            vint(h, &mut p)
        } else {
            Some(0)
        };
        let data = if flags & 2 != 0 {
            vint(h, &mut p)
        } else {
            Some(0)
        };
        let (Some(extra), Some(data)) = (extra, data) else {
            return Verdict::Unknown;
        };
        if end > h.len() {
            return Verdict::Unknown;
        }
        if htype == 2 {
            // Voce di file: record di cifratura (tipo 1) nell'area extra, in fondo all'intestazione.
            let mut q = end.saturating_sub(extra as usize).max(body);
            while q < end {
                let Some(rsize) = vint(h, &mut q) else {
                    return Verdict::Unknown;
                };
                let rstart = q;
                let Some(rtype) = vint(h, &mut q) else {
                    return Verdict::Unknown;
                };
                if rtype == 1 {
                    return Verdict::Protected("rar");
                }
                q = rstart + rsize as usize;
            }
            return Verdict::Plain;
        }
        if htype == 5 {
            return Verdict::Plain;
        }
        p = end + data as usize;
        if p <= start {
            return Verdict::Unknown;
        }
    }
    Verdict::Unknown
}

fn rar4(h: &[u8]) -> Verdict {
    // Intestazione principale a 7: CRC16, tipo 0x73, flag (0x0080 = intestazioni cifrate).
    let mut p = 7usize;
    for _ in 0..8 {
        let (Some(t), Some(flags), Some(size)) = (h.get(p + 2), u16le(h, p + 3), u16le(h, p + 5))
        else {
            return Verdict::Unknown;
        };
        match t {
            0x73 if flags & 0x0080 != 0 => return Verdict::Protected("rar"),
            // Voce di file: 0x0004 = cifrata.
            0x74 => {
                return if flags & 0x0004 != 0 {
                    Verdict::Protected("rar")
                } else {
                    Verdict::Plain
                }
            }
            _ => {}
        }
        let mut next = p + size as usize;
        if flags & 0x8000 != 0 {
            next += u32le(h, p + 7).unwrap_or(0) as usize;
        }
        if size < 7 {
            return Verdict::Unknown;
        }
        p = next;
    }
    Verdict::Unknown
}

// --- 7z ----------------------------------------------------------------------------------

/// Identificativo del codificatore AES-256 + SHA-256 di 7-Zip.
const SEVENZ_AES: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];
const SEVENZ_LZMA: [u8; 3] = [0x03, 0x01, 0x01];

fn has_aes(b: &[u8]) -> bool {
    b.windows(4).any(|w| w == SEVENZ_AES)
}

/// Numero a lunghezza variabile di 7z.
fn number(b: &[u8], p: &mut usize) -> Option<u64> {
    let first = *b.get(*p)?;
    *p += 1;
    let mut mask = 0x80u8;
    let mut v = 0u64;
    for i in 0..8 {
        if first & mask == 0 {
            let high = (first & mask.wrapping_sub(1)) as u64;
            return Some(v | (high << (8 * i)));
        }
        v |= (*b.get(*p)? as u64) << (8 * i);
        *p += 1;
        mask >>= 1;
    }
    Some(v)
}

fn seven_zip(src: &mut dyn Source, head: &[u8]) -> Verdict {
    let (Some(off), Some(len)) = (u64le(head, 12), u64le(head, 20)) else {
        return Verdict::Unknown;
    };
    if len == 0 {
        return Verdict::Plain;
    }
    if len > MAX_HEADER_BYTES {
        return Verdict::Unknown;
    }
    let Some(hdr) = off.checked_add(32).and_then(|o| src.read(o, len)) else {
        return Verdict::Unknown;
    };
    match hdr.first() {
        // Intestazione in chiaro: i codificatori si leggono direttamente.
        Some(0x01) => {
            if has_aes(&hdr) {
                Verdict::Protected("7z")
            } else {
                Verdict::Plain
            }
        }
        // Intestazione compressa (o cifrata, con -mhe).
        Some(0x17) => {
            if has_aes(&hdr) {
                return Verdict::Protected("7z");
            }
            match encoded_header(src, &hdr) {
                Some(plain) if has_aes(&plain) => Verdict::Protected("7z"),
                Some(_) => Verdict::Plain,
                None => Verdict::Unknown,
            }
        }
        _ => Verdict::Unknown,
    }
}

/// Decomprime un'intestazione 7z codificata con LZMA (il caso normale di 7-Zip).
fn encoded_header(src: &mut dyn Source, h: &[u8]) -> Option<Vec<u8>> {
    let mut p = 1usize;
    // PackInfo
    if *h.get(p)? != 0x06 {
        return None;
    }
    p += 1;
    let pack_pos = number(h, &mut p)?;
    if number(h, &mut p)? != 1 {
        return None;
    }
    let mut pack_size = None;
    loop {
        match *h.get(p)? {
            0x00 => {
                p += 1;
                break;
            }
            0x09 => {
                p += 1;
                pack_size = Some(number(h, &mut p)?);
            }
            _ => return None,
        }
    }
    let pack_size = pack_size?;
    // UnpackInfo con una cartella e un codificatore LZMA.
    if h.get(p..p + 2)? != [0x07, 0x0B] {
        return None;
    }
    p += 2;
    if number(h, &mut p)? != 1 || *h.get(p)? != 0 {
        return None;
    }
    p += 1;
    if number(h, &mut p)? != 1 {
        return None;
    }
    let flag = *h.get(p)?;
    p += 1;
    let id_len = (flag & 0x0F) as usize;
    let id = h.get(p..p + id_len)?;
    p += id_len;
    if id != SEVENZ_LZMA || flag & 0x10 != 0 || flag & 0x20 == 0 {
        return None;
    }
    let props_len = number(h, &mut p)? as usize;
    let props = h.get(p..p + props_len)?.to_vec();
    p += props_len;
    if props.len() != 5 || *h.get(p)? != 0x0C {
        return None;
    }
    p += 1;
    let unpack = number(h, &mut p)?;
    if unpack > MAX_HEADER_BYTES || pack_size > MAX_HEADER_BYTES {
        return None;
    }
    let packed = src.read(32u64.checked_add(pack_pos)?, pack_size)?;
    let mut input = props;
    input.extend_from_slice(&packed);
    let mut out = Vec::new();
    let opts = lzma_rs::decompress::Options {
        unpacked_size: lzma_rs::decompress::UnpackedSize::UseProvided(Some(unpack)),
        memlimit: Some(64 * 1024 * 1024),
        allow_incomplete: false,
    };
    lzma_rs::lzma_decompress_with_options(&mut &input[..], &mut out, &opts).ok()?;
    Some(out)
}

// --- PDF ---------------------------------------------------------------------------------

fn has_encrypt_key(b: &[u8]) -> bool {
    b.windows(9).any(|w| {
        &w[..8] == b"/Encrypt"
            && matches!(
                w[8],
                b' ' | b'\r' | b'\n' | b'\t' | b'0'..=b'9' | b'/' | b'<'
            )
    })
}

fn pdf(src: &mut dyn Source, head: &[u8]) -> Verdict {
    // Il dizionario /Encrypt sta nel trailer (in fondo) o, nei PDF linearizzati, all'inizio.
    let size = src.size();
    let n = size.min(SAMPLE_BYTES);
    let start = src.read(0, n);
    let tail = src.read(size - n, n);
    if start.is_none() && tail.is_none() {
        return Verdict::Unknown;
    }
    if has_encrypt_key(head)
        || start.as_deref().is_some_and(has_encrypt_key)
        || tail.as_deref().is_some_and(has_encrypt_key)
    {
        Verdict::Protected("pdf")
    } else {
        Verdict::Plain
    }
}

// --- Office (contenitore OLE) ------------------------------------------------------------

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect()
}

fn ole(src: &mut dyn Source, full: bool) -> Verdict {
    // Un documento Office moderno protetto da password è un contenitore OLE con i flussi
    // "EncryptionInfo" e "EncryptedPackage": i nomi stanno nella directory, in UTF-16.
    let needle = utf16("EncryptedPackage");
    let size = src.size();
    let found = |b: &[u8]| b.windows(needle.len()).any(|w| w == &needle[..]);
    if full && size <= MAX_OLE_SCAN {
        const CHUNK: u64 = 1 << 20;
        let mut off = 0u64;
        while off < size {
            let len = (CHUNK + needle.len() as u64).min(size - off);
            let Some(b) = src.read(off, len) else {
                return Verdict::Unknown;
            };
            if found(&b) {
                return Verdict::Protected("office");
            }
            off += CHUNK;
        }
        return Verdict::Plain;
    }
    let n = size.min(SAMPLE_BYTES);
    let a = src.read(0, n);
    let z = src.read(size - n, n);
    if a.as_deref().is_some_and(found) || z.as_deref().is_some_and(found) {
        Verdict::Protected("office")
    } else {
        // La directory può stare nel mezzo: non si può dire.
        Verdict::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn tool(cmd: &str) -> bool {
        Command::new("sh")
            .arg("-c")
            .arg(format!("command -v {cmd}"))
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn sample(path: &Path) -> Verdict {
        let b = std::fs::read(path).unwrap();
        let size = b.len() as u64;
        let n = SAMPLE_BYTES.min(size) as usize;
        let mut s = SampleSource {
            size,
            head: b[..n].to_vec(),
            tail: b[b.len() - n..].to_vec(),
        };
        check(&mut s, false)
    }

    fn sh(dir: &Path, script: &str) {
        let ok = Command::new("sh")
            .arg("-c")
            .arg(script)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{script}: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    #[test]
    fn file_qualsiasi_in_chiaro() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7919 % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(check_file(&p), Verdict::Plain);
        std::fs::write(&p, b"").unwrap();
        assert_eq!(check_file(&p), Verdict::Plain);
    }

    #[test]
    fn zip_con_e_senza_password() {
        if !tool("zip") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        sh(d.path(), "head -c 300000 /dev/urandom > a.bin && echo ciao > b.txt && zip -q plain.zip a.bin b.txt && zip -q -P segreta enc.zip a.bin b.txt && zip -q mix.zip b.txt && zip -q -P x mix.zip a.bin");
        assert_eq!(check_file(&d.path().join("plain.zip")), Verdict::Plain);
        assert_eq!(
            check_file(&d.path().join("enc.zip")),
            Verdict::Protected("zip")
        );
        // Solo la seconda voce cifrata: la trova la directory centrale.
        assert_eq!(
            check_file(&d.path().join("mix.zip")),
            Verdict::Protected("zip")
        );
        assert_eq!(sample(&d.path().join("mix.zip")), Verdict::Protected("zip"));
        assert_eq!(sample(&d.path().join("plain.zip")), Verdict::Plain);
    }

    #[test]
    fn gpg_e_age() {
        let d = tempfile::tempdir().unwrap();
        sh(d.path(), "head -c 100000 /dev/urandom > a.bin");
        if tool("gpg") {
            sh(d.path(), "gpg --batch --quiet --homedir . --pinentry-mode loopback --passphrase x -c -o a.gpg a.bin && gpg --batch --quiet --homedir . --pinentry-mode loopback --passphrase x -c -a -o a.asc a.bin");
            assert_eq!(
                check_file(&d.path().join("a.gpg")),
                Verdict::Protected("openpgp")
            );
            assert_eq!(
                check_file(&d.path().join("a.asc")),
                Verdict::Protected("openpgp")
            );
        }
        if tool("age") {
            sh(
                d.path(),
                "age-keygen -o k.txt 2>/dev/null && age -r $(age-keygen -y k.txt) -o a.age a.bin",
            );
            assert_eq!(
                check_file(&d.path().join("a.age")),
                Verdict::Protected("age")
            );
        }
        // Byte iniziali da pacchetto OpenPGP ma senza il resto: non basta.
        let p = d.path().join("finto");
        std::fs::write(&p, [0x8C, 0x0D, 0x09, 0x09, 0x09]).unwrap();
        assert_eq!(check_file(&p), Verdict::Plain);
    }

    #[test]
    fn pdf_cifrato() {
        if !tool("qpdf") {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        sh(
            d.path(),
            "qpdf --empty plain.pdf && qpdf --encrypt u o 256 -- plain.pdf enc.pdf",
        );
        assert_eq!(check_file(&d.path().join("plain.pdf")), Verdict::Plain);
        assert_eq!(
            check_file(&d.path().join("enc.pdf")),
            Verdict::Protected("pdf")
        );
        assert_eq!(sample(&d.path().join("enc.pdf")), Verdict::Protected("pdf"));
    }

    fn vint_bytes(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn rar5_header(htype: u64, flags: u64, extra: &[u8]) -> Vec<u8> {
        let mut body = vint_bytes(htype);
        body.extend(vint_bytes(flags));
        if flags & 1 != 0 {
            body.extend(vint_bytes(extra.len() as u64));
        }
        body.extend([0u8; 6]); // campi del tipo
        body.extend(extra);
        let mut h = vec![0u8; 4];
        h.extend(vint_bytes(body.len() as u64));
        h.extend(body);
        h
    }

    #[test]
    fn rar_sintetici() {
        let sig5 = b"Rar!\x1a\x07\x01\x00".to_vec();
        let main = rar5_header(1, 0, &[]);
        // File con record di cifratura (dimensione 3, tipo 1, ...).
        let enc_file = rar5_header(2, 1, &[3, 1, 0, 0]);
        let plain_file = rar5_header(2, 1, &[3, 7, 0, 0]);
        let check5 = |parts: &[&[u8]]| {
            let b: Vec<u8> = parts.concat();
            rar5(&b)
        };
        assert_eq!(
            check5(&[&sig5, &main, &enc_file]),
            Verdict::Protected("rar")
        );
        assert_eq!(check5(&[&sig5, &main, &plain_file]), Verdict::Plain);
        assert_eq!(
            check5(&[&sig5, &rar5_header(4, 0, &[])]),
            Verdict::Protected("rar")
        );
        // RAR 4: intestazione principale cifrata.
        let mut r4 = b"Rar!\x1a\x07\x00".to_vec();
        r4.extend([0, 0, 0x73, 0x80, 0x00, 13, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(rar4(&r4), Verdict::Protected("rar"));
        let mut r4 = b"Rar!\x1a\x07\x00".to_vec();
        r4.extend([0, 0, 0x73, 0x00, 0x00, 13, 0, 0, 0, 0, 0, 0, 0]);
        r4.extend([0, 0, 0x74, 0x04, 0x80, 7, 0]);
        assert_eq!(rar4(&r4), Verdict::Protected("rar"));
        // Pezzi troncati: niente panico, solo "non si sa".
        for n in 0..r4.len() {
            let _ = rar4(&r4[..n]);
        }
        let all = [sig5.clone(), main, enc_file].concat();
        for n in 0..all.len() {
            let _ = rar5(&all[..n]);
        }
    }

    #[test]
    fn sette_zip_se_disponibile() {
        let have = if tool("7z") {
            Some("7z")
        } else if tool("7za") {
            Some("7za")
        } else {
            None
        };
        let Some(z) = have else {
            return;
        };
        let d = tempfile::tempdir().unwrap();
        sh(d.path(), &format!("head -c 200000 /dev/urandom > a.bin && echo ciao > b.txt && {z} a -bd plain.7z a.bin b.txt >/dev/null && {z} a -bd -psegreta enc.7z a.bin b.txt >/dev/null && {z} a -bd -psegreta -mhe=on hdr.7z a.bin b.txt >/dev/null"));
        assert_eq!(check_file(&d.path().join("plain.7z")), Verdict::Plain);
        assert_eq!(
            check_file(&d.path().join("enc.7z")),
            Verdict::Protected("7z")
        );
        assert_eq!(
            check_file(&d.path().join("hdr.7z")),
            Verdict::Protected("7z")
        );
        assert_eq!(sample(&d.path().join("enc.7z")), Verdict::Protected("7z"));
    }

    #[test]
    fn office_sintetico() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("doc.docx");
        let mut b = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        b.extend(vec![0u8; 300_000]);
        b.extend(utf16("EncryptedPackage"));
        b.extend(vec![0u8; 300_000]);
        std::fs::write(&p, &b).unwrap();
        assert_eq!(check_file(&p), Verdict::Protected("office"));
        // Nel campione la directory non c'è: non si sa.
        assert_eq!(sample(&p), Verdict::Unknown);
    }

    #[test]
    fn decoder_robusto_a_dati_casuali() {
        let mut seed = 12345u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let prefixes: [&[u8]; 6] = [
            b"PK\x03\x04",
            b"Rar!\x1a\x07\x01\x00",
            b"Rar!\x1a\x07\x00",
            b"7z\xBC\xAF\x27\x1C",
            b"%PDF-",
            &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1],
        ];
        for i in 0..20_000 {
            let len = (rnd() % 600) as usize;
            let mut b = prefixes[i % prefixes.len()].to_vec();
            b.extend((0..len).map(|_| rnd() as u8));
            let mut s = SampleSource {
                size: b.len() as u64,
                head: b.clone(),
                tail: b.clone(),
            };
            let _ = check(&mut s, false);
        }
    }
}
