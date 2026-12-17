//! Riquadro "Release da rivedere" (fase 10): nomi tagliati al limite di 160 byte, da
//! correggere a mano, e cartelle con tanti file piccoli, da pubblicare come una release sola.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::App;
use crate::feed::{normalize_name, MAX_NAME_BYTES};

/// Scelte dell'utente, salvate nella cartella dati.
const REVIEW_FILE: &str = "revisione.json";
/// Una cartella si propone come release unica da questo numero di file in su...
const PACK_MIN_FILES: usize = 30;
/// ...se in media i file sono più piccoli di così.
const PACK_MAX_AVG: u64 = 1024 * 1024;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ReviewState {
    /// Nome scelto a mano per un contenuto: hash (esadecimale) → nome.
    #[serde(default)]
    pub names: BTreeMap<String, String>,
    /// Cartelle per cui la proposta di release unica è stata ignorata.
    #[serde(default)]
    pub ignored: Vec<PathBuf>,
}

impl ReviewState {
    pub fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(REVIEW_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> Result<()> {
        std::fs::write(dir.join(REVIEW_FILE), serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

/// Un nome tagliato da rivedere.
#[derive(Debug, Clone, Serialize)]
pub struct NameItem {
    pub hash: String,
    /// Dove si trova (file condiviso o cartella pubblicata).
    pub path: String,
    /// Nome originale, più lungo del limite.
    pub original: String,
    /// Come viene annunciato adesso (tagliato).
    pub announced: String,
}

/// Una cartella con tanti file piccoli.
#[derive(Debug, Clone, Serialize)]
pub struct PackItem {
    pub path: String,
    pub files: usize,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewView {
    pub max_bytes: usize,
    pub names: Vec<NameItem>,
    pub packs: Vec<PackItem>,
}

impl App {
    /// Nome con cui annunciare un contenuto: quello scelto a mano, se c'è.
    pub(super) fn announced_name(&self, hash_hex: &str, name: &str) -> String {
        self.review
            .lock()
            .unwrap()
            .names
            .get(hash_hex)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    /// Le condivisioni per la scheda Condivisi, con il nome nel catalogo quando è diverso.
    pub fn shares_view(&self) -> Vec<super::ShareInfo> {
        let review = self.review.lock().unwrap();
        self.shares
            .lock()
            .unwrap()
            .values()
            .cloned()
            .map(|mut s| {
                let in_catalog = s
                    .hash
                    .as_ref()
                    .and_then(|h| review.names.get(h).cloned())
                    .unwrap_or_else(|| normalize_name(&s.name).0);
                if in_catalog != s.name {
                    s.catalog_name = Some(in_catalog);
                }
                if let Some(why) = s.hash.as_deref().and_then(|h| self.own_blocked(h)) {
                    s.state = crate::tr!("cli.lists.share_blocked", why);
                }
                s
            })
            .collect()
    }

    pub fn review_view(&self) -> ReviewView {
        let review = self.review.lock().unwrap().clone();
        let mut names = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for s in self.shares.lock().unwrap().values() {
            let Some(h) = &s.hash else { continue };
            if review.names.contains_key(h) || !seen.insert(h.clone()) {
                continue;
            }
            let (announced, cut) = normalize_name(&s.name);
            if cut {
                names.push(NameItem {
                    hash: h.clone(),
                    path: s.path.clone(),
                    original: s.name.clone(),
                    announced,
                });
            }
        }
        for f in self.folders.lock().unwrap().values() {
            let Some(h) = &f.hash else { continue };
            if review.names.contains_key(h) || !seen.insert(h.clone()) {
                continue;
            }
            let (announced, cut) = normalize_name(&f.name);
            if cut {
                names.push(NameItem {
                    hash: h.clone(),
                    path: f.path.clone(),
                    original: f.name.clone(),
                    announced,
                });
            }
        }
        names.sort_by(|a, b| a.path.cmp(&b.path));

        let published = self.config.lock().unwrap().published_folders.clone();
        let mut dirs: HashMap<PathBuf, (usize, u64)> = HashMap::new();
        for s in self.shares.lock().unwrap().values() {
            if let Some(parent) = Path::new(&s.path).parent() {
                let e = dirs.entry(parent.to_path_buf()).or_default();
                e.0 += 1;
                e.1 += s.size;
            }
        }
        let mut packs: Vec<PackItem> = dirs
            .into_iter()
            .filter(|(p, (n, size))| {
                *n >= PACK_MIN_FILES
                    && size / (*n as u64) < PACK_MAX_AVG
                    && !review.ignored.contains(p)
                    && !published.iter().any(|f| p.starts_with(f))
            })
            .map(|(p, (files, size))| PackItem {
                path: p.display().to_string(),
                files,
                size,
            })
            .collect();
        packs.sort_by(|a, b| a.path.cmp(&b.path));
        ReviewView {
            max_bytes: MAX_NAME_BYTES,
            names,
            packs,
        }
    }

    /// Nome scelto a mano per un contenuto: deve stare nel limite, senza tagli.
    pub fn set_release_name(self: &Arc<Self>, hash_hex: &str, name: &str) -> Result<()> {
        let (clean, cut) = normalize_name(name);
        anyhow::ensure!(!clean.is_empty(), "{}", crate::tr!("cli.review.name_empty"));
        anyhow::ensure!(
            !cut,
            "{}",
            crate::tr!("cli.review.name_too_long", MAX_NAME_BYTES)
        );
        {
            let mut r = self.review.lock().unwrap();
            r.names.insert(hash_hex.to_string(), clean);
            r.save(&self.data_dir)?;
        }
        self.rescan_now();
        Ok(())
    }

    /// Non proporre più la cartella come release unica.
    pub fn ignore_pack(&self, path: PathBuf) -> Result<()> {
        let mut r = self.review.lock().unwrap();
        if !r.ignored.contains(&path) {
            r.ignored.push(path);
            r.save(&self.data_dir)?;
        }
        Ok(())
    }
}
