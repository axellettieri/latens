//! Scrittura dei file segreti (chiavi, gettoni, codici delle condivisioni private).

use std::io::Write;
use std::path::Path;

/// Scrive un file segreto in modo atomico e leggibile solo dal proprietario: file
/// temporaneo nella stessa cartella creato con permessi 0600, `fsync`, poi rinomina sopra
/// quello vecchio. Un arresto a metà lascia il file precedente intatto, mai uno troncato.
pub fn write_secret(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    #[test]
    fn scrive_e_sostituisce() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k.key");
        super::write_secret(&p, b"uno").unwrap();
        super::write_secret(&p, b"due").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"due");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 1);
    }
}
