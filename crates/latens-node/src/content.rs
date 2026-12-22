//! Contenuti oltre il file singolo: cartelle pubblicate (collezioni) e condivisioni private.

use std::{
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use iroh_blobs::{
    api::{
        blobs::{AddPathOptions, ImportMode},
        Store, TempTag,
    },
    format::collection::Collection,
    BlobFormat, Hash,
};
use latens::private::{header, parse_header, Keystream, ShareCode, HEADER_MAX};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::app::{sanitize_name, unique_path};

// ---------------------------------------------------------------------------
// Cartelle
// ---------------------------------------------------------------------------

/// Cartella importata come collezione.
pub struct BuiltFolder {
    pub root: Hash,
    pub size: u64,
    pub files: usize,
    /// Tiene in vita i blob nello store finché la cartella è pubblicata.
    pub tag: TempTag,
}

/// Importa tutti i file di `dir` (riferimento al file originale, nessuna copia) e ne fa
/// una collezione: nomi con percorso relativo e separatore `/`, in ordine.
pub async fn build_folder(store: &Store, dir: &Path) -> Result<BuiltFolder> {
    let mut files = Vec::new();
    crate::app::collect_files(dir, &mut files, 0);
    if files.is_empty() {
        bail!(
            "{}",
            crate::tr!("cli.content.la_cartella_non_contiene_file", dir.display())
        );
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut collection = Collection::default();
    let mut size = 0;
    for (path, len, _) in &files {
        let rel = path
            .strip_prefix(dir)
            .with_context(|| crate::tr!("cli.content.percorso_fuori_dalla_cartella"))?;
        let name = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        let tag = store
            .blobs()
            .add_path_with_opts(AddPathOptions {
                path: path.clone(),
                format: BlobFormat::Raw,
                mode: ImportMode::TryReference,
            })
            .await
            .with_context(|| crate::tr!("cli.content.importazione_di", path.display()))?;
        collection.push(name, tag.hash);
        size += len;
    }
    let n = collection.len();
    let tag = collection
        .store(store)
        .await
        .map_err(|e| anyhow!(crate::tr!("cli.content.salvataggio_della_cartella", e)))?;
    Ok(BuiltFolder {
        root: tag.hash(),
        size,
        files: n,
        tag,
    })
}

/// Percorso relativo sicuro da un nome della collezione: niente `..`, niente percorsi
/// assoluti o unità, ogni parte ripulita come un nome di file.
pub fn safe_relative(name: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        let part = part.trim();
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        out.push(sanitize_name(part));
    }
    if out.as_os_str().is_empty() {
        out.push("file.bin");
    }
    debug_assert!(out.components().all(|c| matches!(c, Component::Normal(_))));
    out
}

/// Ricrea la cartella scaricata dentro `folder`, con il suo nome e le sottocartelle.
pub async fn export_folder(
    store: &Store,
    root: Hash,
    folder: &Path,
    name: &str,
) -> Result<PathBuf> {
    let collection = Collection::load(root, store)
        .await
        .map_err(|e| anyhow!(crate::tr!("cli.content.cartella_non_valida", e)))?;
    let base = unique_path(folder, &sanitize_name(name));
    std::fs::create_dir_all(&base)
        .with_context(|| crate::tr!("cli.app.creazione", base.display()))?;
    for (rel, hash) in collection.iter() {
        let out = base.join(safe_relative(rel));
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)?;
        }
        store
            .blobs()
            .export(*hash, &out)
            .await
            .with_context(|| crate::tr!("cli.content.scrittura_di", out.display()))?;
    }
    Ok(base)
}

// ---------------------------------------------------------------------------
// Condivisioni private
// ---------------------------------------------------------------------------

/// Una condivisione privata attiva, salvata in `privati.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateShare {
    /// Nome del file originale.
    pub name: String,
    /// File originale (solo per mostrarlo nell'interfaccia).
    pub source: String,
    /// Copia cifrata nella cartella dati, servita agli altri.
    pub file: PathBuf,
    pub size: u64,
    pub code: String,
    pub created: u64,
}

impl PrivateShare {
    pub fn share_code(&self) -> Option<ShareCode> {
        ShareCode::parse(&self.code)
    }
}

pub fn load_private(data_dir: &Path) -> Vec<PrivateShare> {
    std::fs::read(data_dir.join("privati.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_private(data_dir: &Path, list: &[PrivateShare]) -> Result<()> {
    // Contiene le chiavi delle condivisioni private.
    crate::secret::write_secret(
        &data_dir.join("privati.json"),
        &serde_json::to_vec_pretty(list)?,
    )?;
    Ok(())
}

/// Cifra `src` in una copia dentro `data_dir/privati`, la importa nello store e restituisce
/// la condivisione con il suo codice.
pub async fn create_private(store: &Store, data_dir: &Path, src: &Path) -> Result<PrivateShare> {
    let meta = std::fs::metadata(src)
        .with_context(|| crate::tr!("cli.content.non_trovato", src.display()))?;
    if !meta.is_file() {
        bail!("{}", crate::tr!("cli.content.non_e_un_file", src.display()));
    }
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file.bin".into());
    let key = crate::data::random32();
    let dir = data_dir.join("privati");
    std::fs::create_dir_all(&dir)?;
    let file = dir.join(format!(
        "{}.lpv",
        crate::session::hex(&crate::data::random32()[..8])
    ));
    let (src2, file2, name2) = (src.to_path_buf(), file.clone(), name.clone());
    let size =
        tokio::task::spawn_blocking(move || encrypt_file(&src2, &file2, &name2, &key)).await??;
    let tag = store
        .blobs()
        .add_path_with_opts(AddPathOptions {
            path: file.clone(),
            format: BlobFormat::Raw,
            mode: ImportMode::TryReference,
        })
        .await
        .with_context(|| crate::tr!("cli.content.importazione_della_copia_cifrata"))?;
    let code = ShareCode {
        hash: *tag.hash.as_bytes(),
        key,
    }
    .to_string();
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(PrivateShare {
        name,
        source: src.display().to_string(),
        file,
        size,
        code,
        created,
    })
}

fn encrypt_file(src: &Path, dst: &Path, name: &str, key: &[u8; 32]) -> Result<u64> {
    let mut input = std::io::BufReader::new(std::fs::File::open(src)?);
    let mut output = std::io::BufWriter::new(std::fs::File::create(dst)?);
    let mut ks = Keystream::new(key);
    let mut head = header(name);
    ks.apply(&mut head);
    output.write_all(&head)?;
    let mut total = head.len() as u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ks.apply(&mut buf[..n]);
        output.write_all(&buf[..n])?;
        total += n as u64;
    }
    output.flush()?;
    Ok(total)
}

/// Decifra un file privato scaricato e lo salva in `folder` con il suo nome originale.
pub async fn open_private(store: &Store, code: &ShareCode, folder: &Path) -> Result<PathBuf> {
    let hash = Hash::from_bytes(code.hash);
    let mut reader = store.blobs().reader(hash);
    let mut ks = Keystream::new(&code.key);
    // Intestazione: al massimo HEADER_MAX byte (meno se il file è più corto).
    let mut head = Vec::with_capacity(HEADER_MAX);
    let mut buf = vec![0u8; 1 << 16];
    while head.len() < HEADER_MAX {
        let n = reader.read(&mut buf[..HEADER_MAX - head.len()]).await?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    ks.apply(&mut head);
    let (name, used) = parse_header(&head)
        .ok_or_else(|| anyhow!(crate::tr!("cli.content.chiave_errata_il_file_non")))?;
    std::fs::create_dir_all(folder)?;
    let out = unique_path(folder, &sanitize_name(&name));
    let mut file = std::io::BufWriter::new(std::fs::File::create(&out)?);
    file.write_all(&head[used..])?;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        ks.apply(&mut buf[..n]);
        file.write_all(&buf[..n])?;
    }
    file.flush()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_blobs::store::fs::FsStore;

    #[test]
    fn percorsi_relativi_sicuri() {
        assert_eq!(
            safe_relative("foto/2026/mare.jpg"),
            PathBuf::from("foto").join("2026").join("mare.jpg")
        );
        assert_eq!(
            safe_relative("../../etc/passwd"),
            PathBuf::from("etc").join("passwd")
        );
        assert_eq!(
            safe_relative("/C:/x\\y.txt"),
            PathBuf::from("C_").join("x").join("y.txt")
        );
        assert_eq!(safe_relative(".."), PathBuf::from("file.bin"));
    }

    #[tokio::test]
    async fn cartella_e_privato_andata_e_ritorno() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FsStore::load(tmp.path().join("blobs")).await.unwrap();
        let src = tmp.path().join("sorgente");
        std::fs::create_dir_all(src.join("sotto")).unwrap();
        std::fs::write(src.join("a.txt"), b"ciao").unwrap();
        std::fs::write(src.join("sotto").join("b.bin"), vec![7u8; 100_000]).unwrap();

        let built = build_folder(&store, &src).await.unwrap();
        assert_eq!((built.files, built.size), (2, 100_004));
        let out = export_folder(
            &store,
            built.root,
            &tmp.path().join("scaricati"),
            "Mia cartella",
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"ciao");
        assert_eq!(
            std::fs::read(out.join("sotto").join("b.bin")).unwrap(),
            vec![7u8; 100_000]
        );

        let share = create_private(&store, tmp.path(), &src.join("sotto").join("b.bin"))
            .await
            .unwrap();
        let code = share.share_code().unwrap();
        // Il contenuto servito è cifrato: non contiene il file in chiaro.
        let served = store.get_bytes(Hash::from_bytes(code.hash)).await.unwrap();
        assert_ne!(&served[served.len() - 1000..], &[7u8; 1000][..]);
        let opened = open_private(&store, &code, &tmp.path().join("privati-aperti"))
            .await
            .unwrap();
        assert_eq!(opened.file_name().unwrap(), "b.bin");
        assert_eq!(std::fs::read(&opened).unwrap(), vec![7u8; 100_000]);
        let wrong = ShareCode {
            key: [0; 32],
            ..code
        };
        assert!(open_private(&store, &wrong, tmp.path()).await.is_err());
    }
}
