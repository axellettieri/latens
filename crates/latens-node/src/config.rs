//! Impostazioni del nodo, salvate in `config.json` nella cartella dati.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Limite minimo di banda per il relay: il relay è obbligatorio e non si può azzerare.
pub const MIN_RELAY_MBIT: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Cartelle i cui file vengono condivisi (anche le sottocartelle).
    pub shared_folders: Vec<PathBuf>,
    /// Cartelle pubblicate intere, come collezioni (una voce nel catalogo ciascuna).
    pub published_folders: Vec<PathBuf>,
    /// Dove finiscono i file scaricati.
    pub download_folder: PathBuf,
    /// Relay dati noti. Tutti i nodi devono usare la stessa lista (finché non arriva l'elenco nella rete).
    pub relays: Vec<String>,
    /// Server di ingresso (nodi di bootstrap e relay di avvio), una riga per voce: vedi
    /// [`crate::servers`]. `None` = l'elenco predefinito dell'app; altrimenti questo elenco
    /// lo **sostituisce**.
    pub servers: Option<Vec<String>>,
    /// Relay di avvio in più, oltre a quelli di `servers`: `identità` o `identità@URL`
    /// (identità = chiave pubblica del relay in esadecimale). Da loro un nodo senza storia
    /// ricostruisce la rubrica anche se l'indice condiviso è stato sovrascritto.
    pub relay_seeds: Vec<String>,
    /// Rete Veilid: vuota = la rete privata di Latens (chiave inclusa nell'app); "public" =
    /// rete Veilid pubblica (prove); altro = la chiave di un'altra rete privata.
    pub network_key: Option<String>,
    pub bootstrap: Vec<String>,
    /// Record di bootstrap in più, oltre a quelli di `servers`.
    pub bootstrap_records: Vec<String>,
    /// Il nodo fa anche da bootstrap della rete (serve la porta Veilid aperta e
    /// `relay_public_url` con l'IP pubblico).
    pub bootstrap_server: bool,
    /// Porta TCP del relay integrato.
    pub relay_port: u16,
    /// Porta UDP/TCP del nodo Veilid (0 = casuale). Aperta sul router, rende il nodo
    /// raggiungibile in entrata: un nodo completo della rete dei messaggi.
    pub veilid_port: u16,
    /// Banda massima che il relay integrato accetta da ciascun client, in Mbit/s (minimo 2;
    /// 0 = nessun limite per client, vale solo il tetto totale).
    pub relay_limit_mbit: u32,
    /// Banda massima totale del relay integrato, in Mbit/s per direzione (vuoto = nessun tetto).
    pub relay_total_mbit: Option<u32>,
    /// URL pubblico del relay integrato, se la porta è aperta a mano (redirect sul router).
    pub relay_public_url: Option<String>,
    /// Porta dell'interfaccia web su localhost (0 = scelta a caso).
    pub gui_port: u16,
    /// Banda massima dei contenuti forniti agli altri, in Mbit/s (0 = nessun limite). Non
    /// tocca il relay integrato, che ha i suoi limiti.
    pub upload_limit_mbit: u32,
    /// Banda massima dei propri download, in Mbit/s (0 = nessun limite).
    pub download_limit_mbit: u32,
    /// Fornitori in parallelo per ogni download.
    pub max_sources: usize,
    /// Upload contemporanei al massimo (tutti i contenuti insieme); oltre, si fa la coda
    /// e chi porta un gettone di contributo passa davanti.
    pub max_uploads: usize,
    /// Nasconde al relay anche la dimensione approssimativa dei download: il volume di ogni
    /// connessione viene arrotondato a una scala a gradini (fino a +12,5% di traffico).
    pub hide_sizes: bool,
    /// Lingua dell'interfaccia (codice, es. "it"); `None` = quella del sistema.
    pub language: Option<String>,
    /// Filtro delle release cifrate o protette da password: attivo, non si vedono nella
    /// ricerca, non si scaricano e non si servono.
    pub filter_protected: bool,
    /// Liste firmate disattivate (chiave dell'ente in esadecimale): le loro release si vedono
    /// con il bollino invece di sparire.
    pub disabled_lists: Vec<String>,
    /// Enti in più di cui accettare le liste, oltre a quelli inclusi nell'app.
    pub list_issuers: Vec<ListIssuer>,
    /// Campionamento dalla rete: inizio e fine di qualche release, per riconoscere quelle
    /// cifrate anche se chi pubblica non lo dichiara. Solo in memoria.
    pub sample_network: bool,
}

/// Un ente che firma liste di hash.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListIssuer {
    /// Chiave pubblica ed25519, in esadecimale.
    pub key: String,
    /// Nome mostrato nei bollini.
    pub name: String,
}

/// Porte per un'installazione nuova: scelte a caso una volta (la coppia 5150/3340 sarebbe una
/// firma riconoscibile). I bootstrap restano sulle porte note, scritte nell'app.
pub fn random_ports() -> (u16, u16) {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    let pick = |x: u16| 20000 + x % 40000;
    let veilid = pick(u16::from_le_bytes([b[0], b[1]]));
    let mut relay = pick(u16::from_le_bytes([b[2], b[3]]));
    if relay == veilid {
        relay = 20000 + (relay - 20000 + 1) % 40000;
    }
    (veilid, relay)
}

impl Default for Config {
    fn default() -> Self {
        Self {
            shared_folders: Vec::new(),
            published_folders: Vec::new(),
            download_folder: default_download_folder(),
            relays: Vec::new(),
            servers: None,
            relay_seeds: Vec::new(),
            network_key: None,
            bootstrap: Vec::new(),
            bootstrap_records: Vec::new(),
            bootstrap_server: false,
            upload_limit_mbit: 0,
            download_limit_mbit: 0,
            relay_port: 3340,
            veilid_port: 5150,
            relay_limit_mbit: 0,
            relay_total_mbit: None,
            relay_public_url: None,
            gui_port: 0,
            max_sources: 4,
            max_uploads: 4,
            hide_sizes: false,
            language: None,
            filter_protected: true,
            disabled_lists: Vec::new(),
            list_issuers: Vec::new(),
            sample_network: true,
        }
    }
}

fn default_download_folder() -> PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    home.map(|h| h.join("Downloads").join("Latens"))
        .unwrap_or_else(|| PathBuf::from("Latens-download"))
}

impl Config {
    pub fn load_or_default(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("config.json");
        let mut cfg: Config = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| crate::tr!("cli.config.non_valido", path.display()))?,
            // Prima installazione: porte scelte a caso (modificabili nelle impostazioni).
            Err(_) => {
                let (veilid_port, relay_port) = random_ports();
                Config {
                    veilid_port,
                    relay_port,
                    ..Config::default()
                }
            }
        };
        cfg.sanitize();
        Ok(cfg)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        ensure_data_dir(data_dir)?;
        let path = data_dir.join("config.json");
        std::fs::write(&path, serde_json::to_vec_pretty(self)?)
            .with_context(|| crate::tr!("cli.config.scrittura", path.display()))
    }

    /// Riporta i valori nei limiti ammessi.
    pub fn sanitize(&mut self) {
        // 0 = nessun limite per client (vale solo il tetto totale); altrimenti almeno il minimo.
        if self.relay_limit_mbit != 0 {
            self.relay_limit_mbit = self.relay_limit_mbit.max(MIN_RELAY_MBIT);
        }
        self.relay_total_mbit = self
            .relay_total_mbit
            .filter(|t| *t > 0)
            .map(|t| t.max(MIN_RELAY_MBIT));
        self.max_sources = self.max_sources.clamp(1, 16);
        self.max_uploads = self.max_uploads.clamp(1, 32);
        self.relays.retain(|r| !r.trim().is_empty());
        if self
            .network_key
            .as_deref()
            .is_some_and(|k| k.trim().is_empty())
        {
            self.network_key = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn il_limite_del_relay_resta_sopra_il_minimo() {
        let mut c = Config {
            relay_limit_mbit: 1,
            max_sources: 0,
            ..Config::default()
        };
        c.sanitize();
        assert_eq!(c.relay_limit_mbit, MIN_RELAY_MBIT);
        assert_eq!(c.max_sources, 1);
    }

    #[test]
    fn salva_e_ricarica() {
        let dir = tempfile::tempdir().unwrap();
        let c = Config {
            relays: vec!["http://r:1".into()],
            ..Config::default()
        };
        c.save(dir.path()).unwrap();
        let d = Config::load_or_default(dir.path()).unwrap();
        assert_eq!(d.relays, c.relays);
    }
}

/// Crea la cartella dati (se manca) e la rende privata: chiavi, gettoni e codici delle
/// condivisioni private non devono essere leggibili da altri utenti dello stesso computer.
/// Il servizio Linux (`LATENS_SERVICE`) la lascia a systemd (0750, gruppo `latens`).
pub fn ensure_data_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    if !crate::autostart::is_service() {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
        if mode != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Spazio libero minimo da lasciare sul disco: sotto, niente scritture del catalogo né
/// download nuovi.
pub const MIN_FREE_BYTES: u64 = 1 << 30;

/// Quota del disco che il catalogo può usare: 25% dello spazio disponibile (libero più
/// quanto occupa già il catalogo).
pub const CATALOG_SHARE: f64 = 0.25;

/// Spazio libero sul filesystem che contiene `path` (il punto di montaggio più lungo che lo
/// contiene). `None` se non si riesce a saperlo.
pub fn free_space(path: &std::path::Path) -> Option<u64> {
    let path = std::fs::canonicalize(path).ok()?;
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    (&disks)
        .into_iter()
        .filter(|d| path.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| d.available_space())
}
