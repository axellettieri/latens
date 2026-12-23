//! Catalogo locale (fase 10): i registri di tutti i pubblicatori fusi in un database SQLite,
//! cercato senza rete. Schema compatto: hash e pseudonimi compaiono una volta sola, le fonti
//! usano numeri interni, i nomi uguali sono salvati una volta sola.

use std::path::Path;

use anyhow::{bail, Context, Result};
use latens::proto::Bytes32;
use rusqlite::{params, Connection, OptionalExtension};

use crate::feed::{Block, Op};

/// Voci attive al massimo per pubblicatore (tetto per registro).
pub const MAX_SOURCES_PER_PUBLISHER: u64 = 50_000;
/// Voci al massimo per un pubblicatore visto da meno di [`NEW_PUBLISHER_SECS`].
pub const MAX_SOURCES_NEW_PUBLISHER: u64 = 1_000;
pub const NEW_PUBLISHER_SECS: u64 = 24 * 3600;
/// Un pubblicatore è vivo se il suo ultimo segnale ha meno di questi secondi (2 periodi da 3 ore).
pub const LIVENESS_SECS: u64 = 6 * 3600;
/// Blocchi altrui conservati e serviti al massimo per pubblicatore.
pub const MAX_KEPT_BLOCKS_PER_PUBLISHER: u64 = 128;
/// Lo stesso per i pubblicatori visti da meno di [`NEW_PUBLISHER_SECS`].
pub const MAX_KEPT_BLOCKS_NEW_PUBLISHER: u64 = 16;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = OFF;
CREATE TABLE IF NOT EXISTS releases (
    id    INTEGER PRIMARY KEY,
    hash  BLOB NOT NULL,
    hk    INTEGER NOT NULL,          -- primi 8 byte dell'hash: indice corto invece di 32 byte
    size  INTEGER NOT NULL,
    kind  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS releases_by_hk ON releases(hk);
CREATE TABLE IF NOT EXISTS publishers (
    id          INTEGER PRIMARY KEY,
    pubkey      BLOB UNIQUE NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    online      INTEGER NOT NULL DEFAULT 1,
    head_seq    INTEGER NOT NULL DEFAULT 0,
    head_block  BLOB,
    active      INTEGER NOT NULL DEFAULT 0,  -- voci attive (per il tetto, senza contare ogni volta)
    blocked     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS names (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL,
    nh    INTEGER NOT NULL           -- impronta di 8 byte del nome: indice corto invece del testo
);
CREATE INDEX IF NOT EXISTS names_by_nh ON names(nh);
CREATE TABLE IF NOT EXISTS sources (
    release   INTEGER NOT NULL,
    publisher INTEGER NOT NULL,
    name      INTEGER NOT NULL,
    PRIMARY KEY (release, publisher)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sources_by_name ON sources(name);
CREATE TABLE IF NOT EXISTS kept_blocks (   -- blocchi dei registri altrui che conserviamo e serviamo
    publisher INTEGER NOT NULL,
    seq       INTEGER NOT NULL,
    hash      BLOB NOT NULL,
    PRIMARY KEY (publisher, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS banned (        -- hash delle liste firmate (BLAKE3 o SHA-256)
    hk    INTEGER NOT NULL,
    hash  BLOB NOT NULL,
    list  INTEGER NOT NULL,            -- numero della lista (vedi crate::lists)
    PRIMARY KEY (hk, hash, list)
) WITHOUT ROWID;
CREATE VIRTUAL TABLE IF NOT EXISTS names_fts USING fts5(
    name, content='names', content_rowid='id', columnsize=0,
    tokenize='unicode61 remove_diacritics 2'
);
CREATE TRIGGER IF NOT EXISTS names_ai AFTER INSERT ON names BEGIN
    INSERT INTO names_fts(rowid, name) VALUES (new.id, new.name);
END;
CREATE TRIGGER IF NOT EXISTS names_ad AFTER DELETE ON names BEGIN
    INSERT INTO names_fts(names_fts, rowid, name) VALUES ('delete', old.id, old.name);
END;
";

/// Un risultato di ricerca.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Hit {
    pub hash: Bytes32,
    pub size: u64,
    pub kind: u8,
    /// Il nome usato dal maggior numero di fonti vive.
    pub name: String,
    /// Fonti vive in tutto.
    pub sources: u64,
    /// Percentuale di fonti vive il cui nome contiene le parole cercate.
    pub confidence: u8,
    /// SHA-256 dichiarato, se c'è.
    pub sha256: Option<Bytes32>,
    /// Fonti vive che dichiarano il contenuto cifrato o protetto.
    pub declared_protected: u64,
    /// Segni decisi da questo nodo (vedi [`local_flags`]).
    pub local_flags: u32,
    /// Liste firmate che contengono questo contenuto (numeri delle liste).
    pub lists: Vec<u32>,
}

/// Segni decisi da questo nodo per una release (colonna `releases.lflags`): restano qui.
pub mod local_flags {
    /// Campionata dalla rete: inizio e fine controllati.
    pub const SAMPLED: u32 = 1 << 0;
    /// Il campione ha mostrato un formato cifrato.
    pub const SAMPLED_PROTECTED: u32 = 1 << 1;
    /// Campionamento tentato senza esito (fornitore assente, intestazione fuori dai pezzi,
    /// cartella): non si riprova.
    pub const SAMPLE_TRIED: u32 = 1 << 2;
    /// Scaricata da questo nodo: dimensione e tipo sono quelli veri.
    pub const VERIFIED: u32 = 1 << 3;
    /// Anche lo SHA-256 è stato calcolato sul file vero.
    pub const SHA_VERIFIED: u32 = 1 << 4;
}

impl Hit {
    /// Protetta (cifrata): decide il nostro campione se c'è, altrimenti la maggioranza delle
    /// fonti (il controllo di chi pubblica dà lo stesso esito su tutti i client onesti).
    pub fn is_protected(&self) -> bool {
        if self.local_flags & local_flags::SAMPLED != 0 {
            return self.local_flags & local_flags::SAMPLED_PROTECTED != 0;
        }
        self.declared_protected * 2 > self.sources
    }
}

/// L'hash in esadecimale (64 caratteri), se la ricerca è un hash.
pub fn parse_hash_query(q: &str) -> Option<Bytes32> {
    let q = q.trim();
    if q.len() != 64 || !q.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&q[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Esito dell'applicazione di un blocco.
#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// Applicato; numero di voci attive del pubblicatore dopo il blocco.
    Ok { active: u64 },
    /// Blocco già visto (sequenza non nuova): ignorato.
    Old,
}

pub struct CatalogDb {
    conn: Connection,
}

impl CatalogDb {
    pub fn open(path: &Path) -> Result<Self> {
        let conn =
            Connection::open(path).with_context(|| format!("apertura {}", path.display()))?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn })
    }

    fn publisher_id(&self, pubkey: &Bytes32, now: u64) -> Result<i64> {
        self.conn.execute(
            "INSERT OR IGNORE INTO publishers(pubkey, first_seen, last_seen) VALUES (?1, ?2, ?2)",
            params![&pubkey[..], now as i64],
        )?;
        Ok(self.conn.query_row(
            "SELECT id FROM publishers WHERE pubkey = ?1",
            [&pubkey[..]],
            |r| r.get(0),
        )?)
    }

    /// Fin dove abbiamo copiato il registro di un pubblicatore: (sequenza, hash dell'ultimo blocco).
    pub fn head(&self, pubkey: &Bytes32) -> Result<Option<(u64, Option<Bytes32>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT head_seq, head_block FROM publishers WHERE pubkey = ?1",
                [&pubkey[..]],
                |r| {
                    let seq: i64 = r.get(0)?;
                    let block: Option<Vec<u8>> = r.get(1)?;
                    Ok((seq as u64, block.and_then(|b| b.try_into().ok())))
                },
            )
            .optional()?)
    }

    /// Applica un blocco già controllato ([`Block::decode_checked`]). I blocchi di un registro
    /// vanno applicati in ordine; una fotografia può arrivare dopo qualunque sequenza.
    pub fn apply_block(&mut self, b: &Block, now: u64) -> Result<Applied> {
        let pid = self.publisher_id(&b.publisher, now)?;
        let (head_seq, head_block, blocked, first_seen): (i64, Option<Vec<u8>>, bool, i64) =
            self.conn.query_row(
                "SELECT head_seq, head_block, blocked, first_seen FROM publishers WHERE id = ?1",
                [pid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
        if blocked {
            bail!("pubblicatore bloccato");
        }
        if b.seq <= head_seq as u64 {
            return Ok(Applied::Old);
        }
        if !b.snapshot {
            if b.seq != head_seq as u64 + 1 {
                bail!(
                    "blocco fuori sequenza: atteso {}, arrivato {}",
                    head_seq + 1,
                    b.seq
                );
            }
            let prev_ok = match (&b.prev, &head_block) {
                (None, None) => true,
                (Some(p), Some(h)) => &p[..] == h.as_slice(),
                _ => false,
            };
            if !prev_ok {
                bail!("blocco che non segue l'ultimo copiato");
            }
        }
        let cap = if now.saturating_sub(first_seen as u64) < NEW_PUBLISHER_SECS {
            MAX_SOURCES_NEW_PUBLISHER
        } else {
            MAX_SOURCES_PER_PUBLISHER
        };

        let tx = self.conn.transaction()?;
        if b.snapshot {
            tx.execute("DELETE FROM sources WHERE publisher = ?1", [pid])?;
        }
        // Le cancellazioni per pubblicatore (fotografia, blocco) sono rare: scorrono la tabella
        // invece di tenere un indice in più su milioni di righe.
        let mut active: u64 = if b.snapshot {
            0
        } else {
            tx.query_row("SELECT active FROM publishers WHERE id = ?1", [pid], |r| {
                r.get::<_, i64>(0)
            })? as u64
        };
        for op in &b.ops {
            match op {
                Op::Add {
                    hash,
                    kind,
                    size,
                    name,
                    sha256,
                    flags,
                    ..
                } => {
                    let rid = release_id(&tx, hash, Some((*size, *kind)))?.unwrap_or(0);
                    let exists: bool = tx
                        .query_row(
                            "SELECT 1 FROM sources WHERE release = ?1 AND publisher = ?2",
                            params![rid, pid],
                            |_| Ok(()),
                        )
                        .optional()?
                        .is_some();
                    if !exists && active >= cap {
                        continue; // oltre il tetto: la voce non viene copiata
                    }
                    // Il nome arriva dalla rete: si normalizza di nuovo (NFC, niente caratteri
                    // invisibili o di inversione del testo) anche se l'ha già fatto chi pubblica.
                    let (name, _) = crate::feed::normalize_name(name);
                    if name.is_empty() {
                        continue;
                    }
                    // Dimensione, tipo e SHA-256 valgono per la fonte che li dichiara, non per
                    // la release: chi arriva per primo non decide per tutti.
                    let said = Declared {
                        size: *size as i64,
                        kind: *kind as i64,
                        sha: sha256.filter(|_| *kind == 0),
                    };
                    let Some(claim) = claim_id(&tx, rid, pid, &said)? else {
                        continue; // smentita da ciò che abbiamo scaricato davvero
                    };
                    let nid = name_id(&tx, &name)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO sources(release, publisher, name, flags, claim)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![rid, pid, nid, *flags as i64, claim],
                    )?;
                    if claim != 0 {
                        settle(&tx, rid, now)?;
                    }
                    if !exists {
                        active += 1;
                    }
                }
                Op::Remove { hash } => {
                    let n = match release_id(&tx, hash, None)? {
                        Some(rid) => tx.execute(
                            "DELETE FROM sources WHERE publisher = ?1 AND release = ?2",
                            params![pid, rid],
                        )?,
                        None => 0,
                    };
                    active = active.saturating_sub(n as u64);
                }
            }
        }
        tx.execute(
            "UPDATE publishers SET head_seq = ?1, head_block = ?2, active = ?3 WHERE id = ?4",
            params![b.seq as i64, &b.hash()[..], active as i64, pid],
        )?;
        tx.commit()?;
        Ok(Applied::Ok { active })
    }

    /// Ricorda un blocco conservato (per servirlo agli altri). Se è una fotografia, i blocchi
    /// precedenti dello stesso registro non servono più: restituisce i loro hash da buttare.
    pub fn keep_block(&self, b: &Block, now: u64) -> Result<Vec<Bytes32>> {
        let pid = self.publisher_id(&b.publisher, now)?;
        let mut dropped = Vec::new();
        if b.snapshot {
            let mut stmt = self
                .conn
                .prepare("SELECT hash FROM kept_blocks WHERE publisher = ?1 AND seq < ?2")?;
            let rows = stmt.query_map(params![pid, b.seq as i64], |r| r.get::<_, Vec<u8>>(0))?;
            for h in rows {
                if let Ok(h) = h?.try_into() {
                    dropped.push(h);
                }
            }
            self.conn.execute(
                "DELETE FROM kept_blocks WHERE publisher = ?1 AND seq < ?2",
                params![pid, b.seq as i64],
            )?;
        }
        self.conn.execute(
            "INSERT OR REPLACE INTO kept_blocks(publisher, seq, hash) VALUES (?1, ?2, ?3)",
            params![pid, b.seq as i64, &b.hash()[..]],
        )?;
        // Tetto ai blocchi conservati per pubblicatore: un registro onesto si accorcia con le
        // fotografie (al più ~120 blocchi), uno spammer non le fa e riempirebbe il disco di
        // tutti. Oltre il tetto si lasciano andare i più vecchi.
        let first_seen: i64 = self.conn.query_row(
            "SELECT first_seen FROM publishers WHERE id = ?1",
            [pid],
            |r| r.get(0),
        )?;
        let cap = if (now as i64).saturating_sub(first_seen) < NEW_PUBLISHER_SECS as i64 {
            MAX_KEPT_BLOCKS_NEW_PUBLISHER
        } else {
            MAX_KEPT_BLOCKS_PER_PUBLISHER
        };
        let mut stmt = self.conn.prepare(
            "SELECT seq, hash FROM kept_blocks WHERE publisher = ?1 ORDER BY seq DESC LIMIT -1 OFFSET ?2",
        )?;
        let extra: Vec<(i64, Vec<u8>)> = stmt
            .query_map(params![pid, cap as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        for (seq, h) in extra {
            self.conn.execute(
                "DELETE FROM kept_blocks WHERE publisher = ?1 AND seq = ?2",
                params![pid, seq],
            )?;
            if let Ok(h) = h.try_into() {
                dropped.push(h);
            }
        }
        Ok(dropped)
    }

    /// Tutti i blocchi conservati, con la loro sequenza: da servire all'avvio.
    pub fn kept_blocks(&self) -> Result<Vec<Bytes32>> {
        let mut stmt = self.conn.prepare(
            "SELECT k.hash FROM kept_blocks k JOIN publishers p ON p.id = k.publisher
             WHERE p.blocked = 0",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows
            .filter_map(|h| h.ok().and_then(|h| h.try_into().ok()))
            .collect())
    }

    /// Pubblicatori bloccati (per non scaricarne i blocchi).
    /// Dimensione di una release nel catalogo, se c'è.
    pub fn release_size(&self, hash: &[u8; 32]) -> Option<u64> {
        self.conn
            .query_row(
                "SELECT size FROM releases WHERE hk = ?1 AND hash = ?2",
                params![hk(hash), &hash[..]],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .map(|s| s.max(0) as u64)
    }

    /// Da quando conosciamo un pubblicatore (orologio locale), se lo conosciamo.
    pub fn known_since(&self, pubkey: &Bytes32) -> Option<u64> {
        self.conn
            .query_row(
                "SELECT first_seen FROM publishers WHERE pubkey = ?1",
                [&pubkey[..]],
                |r| r.get::<_, i64>(0),
            )
            .ok()
            .map(|t| t.max(0) as u64)
    }

    pub fn is_blocked(&self, pubkey: &Bytes32) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT blocked FROM publishers WHERE pubkey = ?1",
                [&pubkey[..]],
                |r| r.get::<_, bool>(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    /// Segnale di vita letto dalla testa di un pubblicatore. Una testa più vecchia dell'ultima
    /// già vista non cambia nulla e dà `false`: chiunque può rimettere in rete una testa vera
    /// ma superata, per esempio quella di una chiusura, per far sembrare spento un nodo.
    pub fn heartbeat(&self, pubkey: &Bytes32, time: u64, online: bool) -> Result<bool> {
        // `first_seen` dall'orologio locale: l'ora della testa la sceglie il pubblicatore, e
        // retrodatandola potrebbe saltare il tetto per i pubblicatori nuovi.
        self.publisher_id(pubkey, local_now())?;
        let n = self.conn.execute(
            "UPDATE publishers SET last_seen = ?1, head_time = ?1, online = ?2
             WHERE pubkey = ?3 AND head_time <= ?1",
            params![time as i64, online, &pubkey[..]],
        )?;
        Ok(n > 0)
    }

    /// Il pubblicatore risulta acceso dall'ultima testa valida vista.
    pub fn is_online(&self, pubkey: &Bytes32, now: u64) -> bool {
        self.conn
            .query_row(
                "SELECT online = 1 AND last_seen >= ?2 FROM publishers WHERE pubkey = ?1",
                params![&pubkey[..], now.saturating_sub(LIVENESS_SECS) as i64],
                |r| r.get(0),
            )
            .unwrap_or(false)
    }

    /// Blocca un pubblicatore (spam): le sue fonti spariscono e i suoi blocchi non si applicano più.
    pub fn block_publisher(&self, pubkey: &Bytes32) -> Result<()> {
        self.conn.execute(
            "UPDATE publishers SET blocked = 1, active = 0 WHERE pubkey = ?1",
            [&pubkey[..]],
        )?;
        self.conn.execute(
            "DELETE FROM sources WHERE publisher = (SELECT id FROM publishers WHERE pubkey = ?1)",
            [&pubkey[..]],
        )?;
        self.conn.execute(
            "DELETE FROM kept_blocks WHERE publisher = (SELECT id FROM publishers WHERE pubkey = ?1)",
            [&pubkey[..]],
        )?;
        Ok(())
    }

    /// Toglie release senza fonti e nomi non più usati.
    /// Maniglia per interrompere una ricerca in corso da un altro thread.
    pub fn interrupt_handle(&self) -> rusqlite::InterruptHandle {
        self.conn.get_interrupt_handle()
    }

    /// Spazio occupato dal catalogo, stimato dal numero di righe (misure sul database reale:
    /// circa 116 byte per fonte con nomi e indice di ricerca, 59 per lo SHA-256 di una
    /// release). Le pagine del file non si liberano subito quando si cancellano righe, quindi
    /// la dimensione del file non direbbe quanto spazio si è recuperato.
    pub fn used_bytes(&self) -> u64 {
        let q = |sql: &str| -> u64 {
            self.conn
                .query_row(sql, [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                .max(0) as u64
        };
        q("SELECT COUNT(*) FROM sources") * 120
            + q("SELECT COUNT(*) FROM releases WHERE sha IS NOT NULL") * 60
            + q("SELECT COUNT(*) FROM claims") * 100
    }

    /// Toglie dal catalogo locale il registro di un pubblicatore (voci e blocchi conservati) e
    /// restituisce gli hash dei blocchi da non servire più. Il pubblicatore resta noto.
    fn drop_register(&self, pid: i64, evicted: bool) -> Result<Vec<Bytes32>> {
        let mut stmt = self
            .conn
            .prepare("SELECT hash FROM kept_blocks WHERE publisher = ?1")?;
        let hashes: Vec<Bytes32> = stmt
            .query_map([pid], |r| r.get::<_, Vec<u8>>(0))?
            .filter_map(|h| h.ok().and_then(|h| h.try_into().ok()))
            .collect();
        drop(stmt);
        self.conn
            .execute("DELETE FROM sources WHERE publisher = ?1", [pid])?;
        self.conn
            .execute("DELETE FROM kept_blocks WHERE publisher = ?1", [pid])?;
        self.conn.execute(
            "UPDATE publishers SET head_seq = 0, head_block = NULL, active = 0, evicted = ?2 WHERE id = ?1",
            params![pid, evicted as i64],
        )?;
        Ok(hashes)
    }

    /// Cancella i registri dei pubblicatori non visti da più di `max_age` secondi.
    pub fn expire_publishers(&self, now: u64, max_age: u64) -> Result<Vec<Bytes32>> {
        let before = now.saturating_sub(max_age) as i64;
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM publishers WHERE last_seen < ?1 AND blocked = 0")?;
        let ids: Vec<i64> = stmt
            .query_map([before], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        let mut out = Vec::new();
        for id in ids {
            out.extend(self.drop_register(id, false)?);
            self.conn
                .execute("DELETE FROM publishers WHERE id = ?1", [id])?;
        }
        Ok(out)
    }

    /// Il registro torna nel catalogo (c'è di nuovo posto).
    pub fn unevict(&self, pubkey: &Bytes32) -> Result<()> {
        self.conn.execute(
            "UPDATE publishers SET evicted = 0 WHERE pubkey = ?1",
            [&pubkey[..]],
        )?;
        Ok(())
    }

    /// Il registro di questo pubblicatore è stato lasciato andare per spazio.
    pub fn is_evicted(&self, pubkey: &Bytes32) -> bool {
        self.conn
            .query_row(
                "SELECT evicted FROM publishers WHERE pubkey = ?1",
                [&pubkey[..]],
                |r| r.get::<_, i64>(0),
            )
            .map(|e| e != 0)
            .unwrap_or(false)
    }

    /// Lascia andare registri finché il catalogo non sta sotto `cap` byte. Ordine: prima i
    /// pubblicatori spenti (da chi manca da più tempo), poi i registri più ridondanti (quota
    /// più alta di release presenti anche in altri registri), per ultimi quelli con meno
    /// release uniche. Così restano le release fresche e quelle rare.
    pub fn evict_to(&self, cap: u64, now: u64) -> Result<Vec<Bytes32>> {
        let mut out = Vec::new();
        if self.used_bytes() <= cap {
            return Ok(out);
        }
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        // (id, spento, ultima volta visto, quota ridondante, release uniche)
        let mut stmt = self.conn.prepare(
            "SELECT p.id,
                    (p.online = 0 OR p.last_seen < ?1) AS off,
                    p.last_seen,
                    COALESCE(AVG(CASE WHEN (SELECT COUNT(*) FROM sources o WHERE o.release = s.release) > 1
                                      THEN 1.0 ELSE 0.0 END), 0) AS redundant,
                    COALESCE(SUM(CASE WHEN (SELECT COUNT(*) FROM sources o WHERE o.release = s.release) = 1
                                      THEN 1 ELSE 0 END), 0) AS uniq
             FROM publishers p JOIN sources s ON s.publisher = p.id
             WHERE p.blocked = 0
             GROUP BY p.id",
        )?;
        let mut rows: Vec<(i64, bool, i64, f64, i64)> = stmt
            .query_map([alive_since], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        rows.sort_by(|a, b| {
            // Spenti prima, e fra loro chi manca da più tempo.
            b.1.cmp(&a.1)
                .then_with(|| {
                    if a.1 && b.1 {
                        a.2.cmp(&b.2)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                // Poi i più ridondanti, poi chi ha meno release uniche.
                .then_with(|| b.3.partial_cmp(&a.3).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| a.4.cmp(&b.4))
        });
        for (id, ..) in rows {
            if self.used_bytes() <= cap {
                break;
            }
            out.extend(self.drop_register(id, true)?);
            self.cleanup()?;
        }
        Ok(out)
    }

    pub fn cleanup(&self) -> Result<()> {
        self.conn.execute_batch(
            "DELETE FROM releases WHERE id NOT IN (SELECT DISTINCT release FROM sources);
             DELETE FROM names WHERE id NOT IN (SELECT DISTINCT name FROM sources);
             DELETE FROM claims WHERE release NOT IN (SELECT id FROM releases);",
        )?;
        // Release con dichiarazioni discordi: qualche fonte può essere sparita, o essere
        // diventata abbastanza anziana da contare di più.
        let ids: Vec<i64> = self
            .conn
            .prepare("SELECT DISTINCT release FROM claims")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let now = local_now();
        for id in ids {
            settle(&self.conn, id, now)?;
        }
        Ok(())
    }

    /// Cerca nel catalogo. Le parole vanno trovate tutte (anche come inizio di parola), senza
    /// accenti; contano solo le fonti di pubblicatori vivi e non bloccati.
    /// Release con questo hash BLAKE3 o con questo SHA-256 dichiarato, se hanno fonti vive.
    pub fn search_hash(&self, h: &Bytes32, now: u64) -> Result<Vec<Hit>> {
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        // `said`: fonti vive che dichiarano uno SHA-256; `same`: quelle che dichiarano questo.
        let mut stmt = self.conn.prepare(
            "WITH cand AS (
                 SELECT id FROM releases WHERE hk = ?1 AND hash = ?2
                 UNION SELECT id FROM releases WHERE sk = ?1 AND sha = ?2
                 UNION SELECT release FROM claims WHERE sk = ?1 AND sha = ?2),
             live AS (
                 SELECT s.release, s.flags,
                        CASE WHEN s.claim = 0 THEN r.sha ELSE c.sha END AS sha
                 FROM sources s JOIN publishers p ON p.id = s.publisher
                 JOIN releases r ON r.id = s.release LEFT JOIN claims c ON c.id = s.claim
                 WHERE s.release IN (SELECT id FROM cand) AND p.blocked = 0 AND p.online = 1
                       AND p.last_seen >= ?3)
             SELECT r.id, r.hash, r.size, r.kind, COUNT(*), SUM(live.flags & 1),
                    SUM(live.sha IS NOT NULL), SUM(COALESCE(live.sha = ?2, 0))
             FROM live JOIN releases r ON r.id = live.release GROUP BY r.id",
        )?;
        type Row = (i64, Vec<u8>, i64, i64, i64, i64, i64, i64);
        let rows: Vec<Row> = stmt
            .query_map(params![hk(h), &h[..], alive_since], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        let mut out = Vec::new();
        for (rid, hash, size, kind, live, prot, said, same) in rows {
            let hash: Bytes32 = hash.try_into().unwrap_or([0; 32]);
            let by_sha = hash != *h;
            if by_sha && same == 0 {
                continue; // chi lo dichiarava è spento
            }
            out.push(Hit {
                hash,
                size: size as u64,
                kind: kind as u8,
                name: self.top_name(rid, alive_since)?.unwrap_or_default(),
                sources: live as u64,
                confidence: if by_sha {
                    (same * 100 / said.max(1)) as u8
                } else {
                    100
                },
                // Cercando per SHA-256 si mostra quello cercato: chi scarica lo ricontrolla.
                sha256: if by_sha {
                    Some(*h)
                } else {
                    self.release_sha(&hash)
                },
                declared_protected: prot as u64,
                local_flags: self.local_flags(&hash),
                lists: self.lists_of(&hash),
            });
        }
        Ok(out)
    }

    /// Segni decisi da questo nodo per una release.
    pub fn local_flags(&self, hash: &Bytes32) -> u32 {
        self.conn
            .query_row(
                "SELECT lflags FROM releases WHERE hk = ?1 AND hash = ?2",
                params![hk(hash), &hash[..]],
                |r| r.get::<_, i64>(0),
            )
            .map(|v| v as u32)
            .unwrap_or(0)
    }

    /// Aggiunge segni locali a una release (esito del campionamento).
    pub fn set_local_flags(&self, hash: &Bytes32, set: u32, clear: u32) -> Result<()> {
        self.conn.execute(
            "UPDATE releases SET lflags = (lflags & ~?3) | ?4 WHERE hk = ?1 AND hash = ?2",
            params![hk(hash), &hash[..], clear as i64, set as i64],
        )?;
        Ok(())
    }

    /// Liste firmate che contengono la release, per il suo BLAKE3 o il suo SHA-256.
    pub fn lists_of(&self, hash: &Bytes32) -> Vec<u32> {
        let sha = self.release_sha(hash);
        let mut out = Vec::new();
        for h in std::iter::once(*hash).chain(sha) {
            if let Ok(mut st) = self
                .conn
                .prepare_cached("SELECT list FROM banned WHERE hk = ?1 AND hash = ?2")
            {
                if let Ok(rows) = st.query_map(params![hk(&h), &h[..]], |r| r.get::<_, i64>(0)) {
                    out.extend(rows.flatten().map(|l| l as u32));
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Liste che contengono uno di questi hash (BLAKE3 o SHA-256), anche fuori dal catalogo.
    pub fn banned_for(&self, hashes: &[Bytes32]) -> Vec<u32> {
        let mut out = Vec::new();
        for h in hashes {
            if let Ok(mut st) = self
                .conn
                .prepare_cached("SELECT list FROM banned WHERE hk = ?1 AND hash = ?2")
            {
                if let Ok(rows) = st.query_map(params![hk(h), &h[..]], |r| r.get::<_, i64>(0)) {
                    out.extend(rows.flatten().map(|l| l as u32));
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Sostituisce gli hash di una lista firmata.
    pub fn set_list(&mut self, list: u32, hashes: &[Bytes32]) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM banned WHERE list = ?1", [list as i64])?;
        {
            let mut st =
                tx.prepare("INSERT OR IGNORE INTO banned(hk, hash, list) VALUES (?1, ?2, ?3)")?;
            for h in hashes {
                st.execute(params![hk(h), &h[..], list as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Toglie le liste che non sono più tra quelle note.
    pub fn retain_lists(&self, keep: &[u32]) -> Result<()> {
        let keep: Vec<String> = keep.iter().map(|l| l.to_string()).collect();
        self.conn.execute(
            &format!(
                "DELETE FROM banned WHERE list NOT IN ({})",
                if keep.is_empty() {
                    "-1".to_string()
                } else {
                    keep.join(",")
                }
            ),
            [],
        )?;
        Ok(())
    }

    /// Release del catalogo non ancora campionate, con fonti vive: (hash, dimensione, tipo).
    /// Prima le più diffuse (quelle che più persone troveranno).
    pub fn to_sample(&self, now: u64, limit: usize) -> Result<Vec<(Bytes32, u64, u8)>> {
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        let mut st = self.conn.prepare(
            "SELECT r.hash, r.size, r.kind FROM releases r
             JOIN sources s ON s.release = r.id JOIN publishers p ON p.id = s.publisher
             WHERE r.lflags & 5 = 0 AND p.blocked = 0 AND p.online = 1 AND p.last_seen >= ?1
             GROUP BY r.id ORDER BY COUNT(*) DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![alive_since, limit as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (h, size, kind) = r?;
            if let Ok(h) = Bytes32::try_from(h) {
                out.push((h, size as u64, kind as u8));
            }
        }
        Ok(out)
    }

    /// SHA-256 dichiarato per una release.
    pub fn release_sha(&self, hash: &Bytes32) -> Option<Bytes32> {
        self.conn
            .query_row(
                "SELECT sha FROM releases WHERE hk = ?1 AND hash = ?2",
                params![hk(hash), &hash[..]],
                |r| r.get::<_, Option<Vec<u8>>>(0),
            )
            .ok()
            .flatten()
            .and_then(|v| v.try_into().ok())
    }

    /// Qualche fonte dichiara lo SHA-256 di questa release.
    pub fn sha_declared(&self, hash: &Bytes32) -> bool {
        self.release_sha(hash).is_some()
            || self
                .conn
                .query_row(
                    "SELECT 1 FROM claims WHERE sha IS NOT NULL AND release =
                         (SELECT id FROM releases WHERE hk = ?1 AND hash = ?2)",
                    params![hk(hash), &hash[..]],
                    |_| Ok(()),
                )
                .is_ok()
    }

    /// Le fonti non sono d'accordo sul tipo (file o cartella).
    pub fn kind_disputed(&self, hash: &Bytes32) -> bool {
        self.conn
            .query_row(
                "SELECT COUNT(DISTINCT kind) > 1 FROM claims WHERE release =
                     (SELECT id FROM releases WHERE hk = ?1 AND hash = ?2)",
                params![hk(hash), &hash[..]],
                |r| r.get(0),
            )
            .unwrap_or(false)
    }

    /// Dati veri di una release che abbiamo scaricato (`size` solo per i file, `sha` se è stato
    /// calcolato). Chi ha dichiarato altro sparisce dalle sue fonti: restituisce i suoi
    /// pseudonimi, gli unici a cui dare la colpa.
    pub fn set_truth(
        &mut self,
        hash: &Bytes32,
        kind: u8,
        size: Option<u64>,
        sha: Option<Bytes32>,
    ) -> Result<Vec<Bytes32>> {
        let tx = self.conn.transaction()?;
        let Some(rid) = release_id(&tx, hash, None)? else {
            return Ok(Vec::new());
        };
        let size = size.map(|s| s as i64);
        let liars: Vec<(i64, Vec<u8>)> = tx
            .prepare(
                "SELECT s.publisher, p.pubkey FROM sources s
                 JOIN publishers p ON p.id = s.publisher
                 JOIN releases r ON r.id = s.release LEFT JOIN claims c ON c.id = s.claim
                 WHERE s.release = ?1 AND (
                     CASE WHEN s.claim = 0 THEN r.kind ELSE c.kind END <> ?2
                     OR CASE WHEN s.claim = 0 THEN r.size ELSE c.size END <> ?3
                     OR CASE WHEN s.claim = 0 THEN r.sha ELSE c.sha END <> ?4)",
            )?
            .query_map(
                params![rid, kind as i64, size, sha.as_ref().map(|s| &s[..])],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?
            .collect::<rusqlite::Result<_>>()?;
        for (pid, _) in &liars {
            tx.execute(
                "DELETE FROM sources WHERE release = ?1 AND publisher = ?2",
                [rid, *pid],
            )?;
            tx.execute(
                "UPDATE publishers SET active = MAX(active - 1, 0) WHERE id = ?1",
                [pid],
            )?;
        }
        settle(&tx, rid, local_now())?;
        let mut set = local_flags::VERIFIED;
        tx.execute(
            "UPDATE releases SET kind = ?2, size = COALESCE(?3, size) WHERE id = ?1",
            params![rid, kind as i64, size],
        )?;
        if let Some(sha) = &sha {
            set |= local_flags::SHA_VERIFIED;
            tx.execute(
                "UPDATE releases SET sha = ?2, sk = ?3 WHERE id = ?1",
                params![rid, &sha[..], hk(sha)],
            )?;
            // Chi resta concorda, o non dichiara lo SHA-256: niente più versioni diverse.
            tx.execute("UPDATE sources SET claim = 0 WHERE release = ?1", [rid])?;
            tx.execute("DELETE FROM claims WHERE release = ?1", [rid])?;
        }
        tx.execute(
            "UPDATE releases SET lflags = lflags | ?2 WHERE id = ?1",
            params![rid, set as i64],
        )?;
        tx.commit()?;
        Ok(liars
            .into_iter()
            .filter_map(|(_, k)| k.try_into().ok())
            .collect())
    }

    pub fn search(&self, query: &str, now: u64, limit: usize) -> Result<Vec<Hit>> {
        if let Some(h) = parse_hash_query(query) {
            return self.search_hash(&h, now);
        }
        let Some(fts) = fts_query(query) else {
            return Ok(Vec::new());
        };
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        let mut stmt = self.conn.prepare(
            // Solo i nomi migliori secondo FTS5 (bm25): con parole comunissime le
            // corrispondenze sono centinaia di migliaia, e la confidenza si calcola su tutte.
            "WITH m AS (SELECT rowid AS nid FROM names_fts WHERE names_fts MATCH ?1
                        ORDER BY rank LIMIT 5000),
                  live AS (SELECT id FROM publishers WHERE blocked = 0 AND online = 1 AND last_seen >= ?2),
                  cand AS (SELECT DISTINCT s.release FROM sources s
                           JOIN m ON s.name = m.nid JOIN live ON live.id = s.publisher)
             SELECT r.id, r.hash, r.size, r.kind,
                    SUM(CASE WHEN s.name IN (SELECT nid FROM m) THEN 1 ELSE 0 END) AS matched,
                    COUNT(*) AS total,
                    SUM(s.flags & 1) AS prot
             FROM cand c
             JOIN releases r ON r.id = c.release
             JOIN sources s ON s.release = r.id
             JOIN live ON live.id = s.publisher
             GROUP BY r.id
             ORDER BY matched * 1.0 / total DESC, total DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![fts, alive_since, limit as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (rid, hash, size, kind, matched, total, prot) = row?;
            let name = self.top_name(rid, alive_since)?.unwrap_or_default();
            let hash: Bytes32 = hash.try_into().unwrap_or([0; 32]);
            out.push(Hit {
                hash,
                size: size as u64,
                kind: kind as u8,
                name,
                sources: total as u64,
                confidence: ((matched * 100) / total.max(1)) as u8,
                sha256: self.release_sha(&hash),
                declared_protected: prot as u64,
                local_flags: self.local_flags(&hash),
                lists: self.lists_of(&hash),
            });
        }
        Ok(out)
    }

    /// Pubblicatori vivi (non bloccati) di un contenuto: per la reputazione locale.
    pub fn publishers_of(&self, hash: &Bytes32, now: u64) -> Result<Vec<Bytes32>> {
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT p.pubkey FROM sources s
             JOIN releases r ON r.id = s.release JOIN publishers p ON p.id = s.publisher
             WHERE r.hk = ?2 AND r.hash = ?1 AND p.blocked = 0 AND p.online = 1
                   AND p.last_seen >= ?3",
        )?;
        let rows = stmt.query_map(params![&hash[..], hk(hash), alive_since], |r| {
            r.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for r in rows {
            if let Ok(k) = Bytes32::try_from(r?) {
                out.push(k);
            }
        }
        Ok(out)
    }

    fn top_name(&self, rid: i64, alive_since: i64) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row(
                "SELECT n.name FROM sources s JOIN names n ON n.id = s.name
                 JOIN publishers p ON p.id = s.publisher
                 WHERE s.release = ?1 AND p.blocked = 0 AND p.online = 1 AND p.last_seen >= ?2
                 GROUP BY n.id ORDER BY COUNT(*) DESC, n.name LIMIT 1",
                params![rid, alive_since],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Tutti i nomi con cui le fonti (anche spente) chiamano un contenuto, con quante fonti
    /// usano ciascuno: per la scheda Download.
    pub fn names_of(&self, hash: &Bytes32) -> Result<Vec<(String, u64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT n.name, COUNT(*) FROM sources s
             JOIN releases r ON r.id = s.release JOIN names n ON n.id = s.name
             JOIN publishers p ON p.id = s.publisher
             WHERE r.hk = ?2 AND r.hash = ?1 AND p.blocked = 0
             GROUP BY n.id ORDER BY COUNT(*) DESC, n.name",
        )?;
        let rows = stmt.query_map(params![&hash[..], hk(hash)], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? as u64))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Conteggi per la scheda Stato: (release, fonti, pubblicatori).
    /// Quello che si può scaricare adesso: release con almeno una fonte accesa, la loro
    /// dimensione totale, pubblicatori accesi.
    pub fn available(&self, now: u64) -> Result<(u64, u64, u64)> {
        let alive_since = now.saturating_sub(LIVENESS_SECS) as i64;
        Ok(self.conn.query_row(
            "WITH live AS (SELECT id FROM publishers
                           WHERE online = 1 AND blocked = 0 AND last_seen >= ?1)
             SELECT (SELECT COUNT(*) FROM releases WHERE id IN
                        (SELECT release FROM sources WHERE publisher IN live)),
                    (SELECT COALESCE(SUM(size), 0) FROM releases WHERE id IN
                        (SELECT release FROM sources WHERE publisher IN live)),
                    (SELECT COUNT(*) FROM live)",
            params![alive_since],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ))
            },
        )?)
    }

    pub fn counts(&self) -> Result<(u64, u64, u64)> {
        Ok(self.conn.query_row(
            "SELECT (SELECT COUNT(*) FROM releases), (SELECT COUNT(*) FROM sources),
                    (SELECT COUNT(*) FROM publishers)",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, i64>(2)? as u64,
                ))
            },
        )?)
    }
}

/// Primi 8 byte di un hash come intero (chiave dell'indice corto).
fn hk(hash: &Bytes32) -> i64 {
    i64::from_le_bytes(hash[..8].try_into().expect("8 byte"))
}

/// Id della release con quell'hash; se `create` porta dimensione e tipo, la crea se manca.
fn release_id(c: &Connection, hash: &Bytes32, create: Option<(u64, u8)>) -> Result<Option<i64>> {
    let found: Option<i64> = c
        .query_row(
            "SELECT id FROM releases WHERE hk = ?1 AND hash = ?2",
            params![hk(hash), &hash[..]],
            |r| r.get(0),
        )
        .optional()?;
    match (found, create) {
        (Some(id), _) => Ok(Some(id)),
        (None, Some((size, kind))) => {
            c.execute(
                "INSERT INTO releases(hash, hk, size, kind) VALUES (?1, ?2, ?3, ?4)",
                params![&hash[..], hk(hash), size as i64, kind as i64],
            )?;
            Ok(Some(c.last_insert_rowid()))
        }
        (None, None) => Ok(None),
    }
}

/// Quello che una fonte dichiara di una release, oltre al nome.
#[derive(Clone, PartialEq)]
struct Declared {
    size: i64,
    kind: i64,
    sha: Option<Bytes32>,
}

fn sha_of(v: Option<Vec<u8>>) -> Option<Bytes32> {
    v.and_then(|v| v.try_into().ok())
}

/// Dove annotare la dichiarazione di una fonte. Di norma tutte dicono la stessa cosa, che sta
/// nella riga della release: 0, senza spazio in più. Alla prima discordanza ogni versione
/// prende una riga in `claims`. `None`: smentita da quello che abbiamo scaricato davvero.
fn claim_id(c: &Connection, rid: i64, pid: i64, said: &Declared) -> Result<Option<i64>> {
    let (row, flags) = c.query_row(
        "SELECT size, kind, sha, lflags FROM releases WHERE id = ?1",
        [rid],
        |r| {
            Ok((
                Declared {
                    size: r.get(0)?,
                    kind: r.get(1)?,
                    sha: sha_of(r.get(2)?),
                },
                r.get::<_, i64>(3)? as u32,
            ))
        },
    )?;
    let sha_known = flags & local_flags::SHA_VERIFIED != 0;
    if flags & local_flags::VERIFIED != 0
        && (said.kind != row.kind
            || (said.kind == 0 && said.size != row.size)
            || (sha_known && said.sha.is_some() && said.sha != row.sha))
    {
        return Ok(None);
    }
    if sha_known && said.sha.is_none() {
        return Ok(Some(0));
    }
    let insert = |d: &Declared| -> Result<i64> {
        c.execute(
            "INSERT INTO claims(release, size, kind, sha, sk) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rid,
                d.size,
                d.kind,
                d.sha.as_ref().map(|s| &s[..]),
                d.sha.as_ref().map(hk)
            ],
        )?;
        Ok(c.last_insert_rowid())
    };
    let disputed = c
        .prepare_cached("SELECT 1 FROM claims WHERE release = ?1 LIMIT 1")?
        .exists([rid])?;
    if !disputed {
        if *said == row {
            return Ok(Some(0));
        }
        let others = c
            .prepare_cached("SELECT 1 FROM sources WHERE release = ?1 AND publisher <> ?2 LIMIT 1")?
            .exists([rid, pid])?;
        if !others {
            // È l'unica fonte: vale quello che dice.
            c.execute(
                "UPDATE releases SET size = ?2, kind = ?3, sha = ?4, sk = ?5 WHERE id = ?1",
                params![
                    rid,
                    said.size,
                    said.kind,
                    said.sha.as_ref().map(|s| &s[..]),
                    said.sha.as_ref().map(hk)
                ],
            )?;
            return Ok(Some(0));
        }
        let first = insert(&row)?;
        c.execute(
            "UPDATE sources SET claim = ?2 WHERE release = ?1",
            [rid, first],
        )?;
    }
    let found: Option<i64> = c
        .prepare_cached(
            "SELECT id FROM claims WHERE release = ?1 AND size = ?2 AND kind = ?3 AND sha IS ?4",
        )?
        .query_row(
            params![rid, said.size, said.kind, said.sha.as_ref().map(|s| &s[..])],
            |r| r.get(0),
        )
        .optional()?;
    Ok(Some(match found {
        Some(id) => id,
        None => insert(said)?,
    }))
}

/// Con dichiarazioni discordi, sceglie quella da mostrare: pesano di più le fonti conosciute
/// da almeno un giorno, poi il numero, poi l'anzianità. Serve solo a mostrare la release: il
/// download usa la dimensione verificata sul contenuto. Se resta una sola versione, la
/// discordanza finisce.
fn settle(c: &Connection, rid: i64, now: u64) -> Result<()> {
    // Dal meno al più credibile.
    type Weight = (i64, i64, i64);
    let mut rows: Vec<(Weight, Declared)> = c
        .prepare_cached(
            "SELECT SUM(p.first_seen <= ?2), COUNT(*), -MIN(p.first_seen), c.size, c.kind, c.sha
             FROM claims c JOIN sources s ON s.release = c.release AND s.claim = c.id
             JOIN publishers p ON p.id = s.publisher
             WHERE c.release = ?1 AND p.blocked = 0 GROUP BY c.id",
        )?
        .query_map(
            params![rid, now.saturating_sub(NEW_PUBLISHER_SECS) as i64],
            |r| {
                Ok((
                    (r.get(0)?, r.get(1)?, r.get(2)?),
                    Declared {
                        size: r.get(3)?,
                        kind: r.get(4)?,
                        sha: sha_of(r.get(5)?),
                    },
                ))
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    if rows.is_empty() {
        return Ok(());
    }
    rows.sort_by_key(|(w, _)| *w);
    // Prima dimensione e tipo (sommando chi li condivide), poi lo SHA-256 tra chi concorda.
    let mut shapes: Vec<(Weight, (i64, i64))> = Vec::new();
    for (w, d) in &rows {
        match shapes.iter_mut().find(|(_, s)| *s == (d.size, d.kind)) {
            Some((t, _)) => *t = (t.0 + w.0, t.1 + w.1, t.2.max(w.2)),
            None => shapes.push((*w, (d.size, d.kind))),
        }
    }
    shapes.sort_by_key(|(w, _)| *w);
    let (size, kind) = shapes.last().expect("almeno una").1;
    let sha = rows
        .iter()
        .rev()
        .filter(|(_, d)| (d.size, d.kind) == (size, kind))
        .find_map(|(_, d)| d.sha);
    c.execute(
        "UPDATE releases SET
             size = CASE WHEN lflags & ?6 AND kind = 0 THEN size ELSE ?2 END,
             kind = CASE WHEN lflags & ?6 THEN kind ELSE ?3 END,
             sha = CASE WHEN lflags & ?7 THEN sha ELSE ?4 END,
             sk = CASE WHEN lflags & ?7 THEN sk ELSE ?5 END
         WHERE id = ?1",
        params![
            rid,
            size,
            kind,
            sha.as_ref().map(|s| &s[..]),
            sha.as_ref().map(hk),
            local_flags::VERIFIED as i64,
            local_flags::SHA_VERIFIED as i64
        ],
    )?;
    if rows.len() == 1 {
        c.execute("UPDATE sources SET claim = 0 WHERE release = ?1", [rid])?;
        c.execute("DELETE FROM claims WHERE release = ?1", [rid])?;
    }
    Ok(())
}

/// Aggiunte allo schema dopo la prima versione.
fn migrate(c: &Connection) -> Result<()> {
    let has_evicted: bool = c
        .prepare("SELECT 1 FROM pragma_table_info('publishers') WHERE name = 'evicted'")?
        .exists([])?;
    if !has_evicted {
        // 1 = registro lasciato andare per spazio: non si ricopia finché c'è poco posto.
        c.execute_batch("ALTER TABLE publishers ADD COLUMN evicted INTEGER NOT NULL DEFAULT 0;")?;
    }
    let has_sha: bool = c
        .prepare("SELECT 1 FROM pragma_table_info('releases') WHERE name = 'sha'")?
        .exists([])?;
    if !has_sha {
        // SHA-256 dichiarato (il primo arrivato) e i suoi primi 8 byte come indice corto.
        c.execute_batch(
            "ALTER TABLE releases ADD COLUMN sha BLOB;
             ALTER TABLE releases ADD COLUMN sk INTEGER;",
        )?;
    }
    let has_flags: bool = c
        .prepare("SELECT 1 FROM pragma_table_info('sources') WHERE name = 'flags'")?
        .exists([])?;
    if !has_flags {
        // Segni dichiarati da ciascuna fonte, segni decisi da questo nodo per la release.
        c.execute_batch(
            "ALTER TABLE sources ADD COLUMN flags INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE releases ADD COLUMN lflags INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    let has_claim: bool = c
        .prepare("SELECT 1 FROM pragma_table_info('sources') WHERE name = 'claim'")?
        .exists([])?;
    if !has_claim {
        // Dichiarazione di ciascuna fonte (0: quella nella riga della release) e ora dell'ultima
        // testa vista.
        c.execute_batch(
            "ALTER TABLE sources ADD COLUMN claim INTEGER NOT NULL DEFAULT 0;
             ALTER TABLE publishers ADD COLUMN head_time INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS claims (   -- solo dove le fonti dichiarano dati diversi
             id      INTEGER PRIMARY KEY,
             release INTEGER NOT NULL,
             size    INTEGER NOT NULL,
             kind    INTEGER NOT NULL,
             sha     BLOB,
             sk      INTEGER
         );
         CREATE INDEX IF NOT EXISTS claims_by_release ON claims(release);
         CREATE INDEX IF NOT EXISTS claims_by_sk ON claims(sk) WHERE sk IS NOT NULL;",
    )?;
    c.execute_batch(
        "CREATE INDEX IF NOT EXISTS releases_by_sk ON releases(sk) WHERE sk IS NOT NULL;",
    )?;
    Ok(())
}

/// Id del nome, creato se manca.
fn name_id(c: &Connection, name: &str) -> Result<i64> {
    let nh = i64::from_le_bytes(
        blake3::hash(name.as_bytes()).as_bytes()[..8]
            .try_into()
            .expect("8 byte"),
    );
    let found: Option<i64> = c
        .query_row(
            "SELECT id FROM names WHERE nh = ?1 AND name = ?2",
            params![nh, name],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(id) = found {
        return Ok(id);
    }
    c.execute(
        "INSERT INTO names(name, nh) VALUES (?1, ?2)",
        params![name, nh],
    )?;
    Ok(c.last_insert_rowid())
}

/// Trasforma ciò che scrive l'utente in una query FTS5 sicura: ogni parola tra virgolette e
/// cercata anche come inizio di parola, tutte obbligatorie.
fn fts_query(query: &str) -> Option<String> {
    let words: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(|w| format!("\"{}\"*", w.replace('"', "")))
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::feed::build_blocks;

    fn ident() -> Identity {
        let dir = tempfile::tempdir().unwrap();
        Identity::load_or_create(dir.path()).unwrap()
    }

    fn add(n: u8, name: &str) -> Op {
        Op::Add {
            hash: [n; 32],
            kind: 0,
            size: 1000 * n as u64,
            name: name.into(),
            sha256: None,
            flags: 0,
            ext: Vec::new(),
        }
    }

    const NOW: u64 = 1_000_000;

    fn publish(db: &mut CatalogDb, id: &Identity, ops: Vec<Op>) {
        let head = db.head(&id.public()).unwrap();
        let (seq, prev) = head.map(|(s, p)| (s + 1, p)).unwrap_or((1, None));
        for b in build_blocks(id, seq, prev, NOW, false, ops).unwrap() {
            let b = Block::decode_checked(&b.encode()).unwrap();
            db.apply_block(&b, NOW).unwrap();
        }
        db.heartbeat(&id.public(), NOW, true).unwrap();
    }

    #[test]
    fn ricerca_con_confidenza_e_nomi_delle_fonti() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let ids: Vec<Identity> = (0..4).map(|_| ident()).collect();
        // Tre fonti chiamano il file [1] "Debian 13", una lo chiama in un altro modo.
        publish(
            &mut db,
            &ids[0],
            vec![add(1, "debian-13-amd64-netinst.iso")],
        );
        publish(
            &mut db,
            &ids[1],
            vec![add(1, "debian-13-amd64-netinst.iso")],
        );
        publish(
            &mut db,
            &ids[2],
            vec![
                add(1, "Debian 13 netinst.iso"),
                add(2, "Città incantata.mkv"),
            ],
        );
        publish(&mut db, &ids[3], vec![add(1, "installer.iso")]);
        let hits = db.search("debian 13", NOW, 50).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].hash, [1; 32]);
        assert_eq!(hits[0].sources, 4);
        assert_eq!(hits[0].confidence, 75);
        assert_eq!(hits[0].name, "debian-13-amd64-netinst.iso");
        // Senza accenti e per inizio di parola.
        assert_eq!(db.search("citta incant", NOW, 50).unwrap().len(), 1);
        // Nomi per la scheda Download.
        let names = db.names_of(&[1; 32]).unwrap();
        assert_eq!(names[0], ("debian-13-amd64-netinst.iso".to_string(), 2));
        assert_eq!(names.len(), 3);
        // Una query con caratteri strani non rompe FTS5.
        assert!(db.search("\"deb* OR (", NOW, 50).is_ok());
    }

    #[test]
    fn fonti_tolte_spente_e_bloccate() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let (a, b) = (ident(), ident());
        publish(
            &mut db,
            &a,
            vec![add(1, "film uno.mkv"), add(2, "film due.mkv")],
        );
        publish(&mut db, &b, vec![add(1, "film uno.mkv")]);
        assert_eq!(db.search("film", NOW, 50).unwrap().len(), 2);
        // a toglie [2]: non c'è più nessuna fonte.
        publish(&mut db, &a, vec![Op::Remove { hash: [2; 32] }]);
        assert_eq!(db.search("film", NOW, 50).unwrap().len(), 1);
        // a si spegne: [1] ha una sola fonte viva.
        db.heartbeat(&a.public(), NOW, false).unwrap();
        assert_eq!(db.search("film", NOW, 50).unwrap()[0].sources, 1);
        // b è troppo vecchio: niente risultati.
        assert!(db
            .search("film", NOW + LIVENESS_SECS + 1, 50)
            .unwrap()
            .is_empty());
        // b bloccato: sparisce anche dai nomi.
        db.block_publisher(&b.public()).unwrap();
        db.cleanup().unwrap();
        let (releases, _, _) = db.counts().unwrap();
        assert_eq!(releases, 1); // [1] resta per la fonte di a (spenta)
    }

    #[test]
    fn catena_controllata_e_fotografia() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let a = ident();
        let b1 = Block::new(&a, 1, None, NOW, false, vec![add(1, "uno.bin")]).unwrap();
        let b2 = Block::new(&a, 2, Some(b1.hash()), NOW, false, vec![add(2, "due.bin")]).unwrap();
        let wrong = Block::new(&a, 2, Some([9; 32]), NOW, false, vec![add(3, "tre.bin")]).unwrap();
        db.heartbeat(&a.public(), NOW, true).unwrap();
        // Il secondo prima del primo: rifiutato.
        assert!(db.apply_block(&b2, NOW).is_err());
        db.apply_block(&b1, NOW).unwrap();
        assert!(db.apply_block(&wrong, NOW).is_err());
        db.apply_block(&b2, NOW).unwrap();
        assert_eq!(db.apply_block(&b1, NOW).unwrap(), Applied::Old);
        // Fotografia: resta solo ciò che elenca.
        let snap = Block::new(&a, 10, None, NOW, true, vec![add(3, "tre.bin")]).unwrap();
        assert_eq!(
            db.apply_block(&snap, NOW).unwrap(),
            Applied::Ok { active: 1 }
        );
        db.cleanup().unwrap();
        assert_eq!(db.counts().unwrap().0, 1);
        assert_eq!(db.head(&a.public()).unwrap().unwrap().0, 10);
    }

    #[test]
    fn tetto_per_pubblicatore_nuovo() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let a = ident();
        let ops: Vec<Op> = (0..1500u32)
            .map(|i| Op::Add {
                hash: *blake3::hash(&i.to_le_bytes()).as_bytes(),
                kind: 0,
                size: 1,
                name: format!("voce {i}.bin"),
                sha256: None,
                flags: 0,
                ext: Vec::new(),
            })
            .collect();
        publish(&mut db, &a, ops);
        // Pubblicatore appena visto: copiate solo le prime 1000 voci.
        assert_eq!(db.counts().unwrap().1, MAX_SOURCES_NEW_PUBLISHER);
    }
}

#[cfg(test)]
mod misura {
    use super::*;

    /// Misura dello spazio: `cargo test --release -p latens-node --lib misura -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn spazio_occupato() {
        let pubs: u32 = std::env::var("PUBS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1000);
        let files: u32 = 1000;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cat.db");
        let mut db = CatalogDb::open(&path).unwrap();
        // 30% delle fonti sono release diverse: le altre ripescano tra quelle già esistenti.
        let distinct = (pubs as u64 * files as u64 * 3 / 10).max(1);
        let words = [
            "the",
            "film",
            "serie",
            "s01e02",
            "1080p",
            "ita",
            "eng",
            "web-dl",
            "h264",
            "x265",
            "documentario",
            "concerto",
            "live",
            "remastered",
            "edizione",
            "estesa",
            "2019",
            "2024",
        ];
        let mut seed: u64 = 7;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let t = std::time::Instant::now();
        for p in 0..pubs {
            let mut publisher = [0u8; 32];
            publisher[..4].copy_from_slice(&p.to_le_bytes());
            let mut ops = Vec::with_capacity(files as usize);
            for _ in 0..files {
                let r = rnd() % distinct;
                let mut hash = [0u8; 32];
                hash[..8].copy_from_slice(&r.to_le_bytes());
                // Nome lungo ~54 byte; il 70% delle fonti usa il nome "canonico" della release.
                let variant = if rnd() % 10 < 7 { 0 } else { rnd() % 5 + 1 };
                let mut name = format!("Titolo {r} v{variant}");
                let mut s = r ^ variant;
                while name.len() < 50 {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                    name.push(' ');
                    name.push_str(words[(s >> 33) as usize % words.len()]);
                }
                name.push_str(".mkv");
                ops.push(Op::Add {
                    hash,
                    kind: 0,
                    size: 700 << 20,
                    name,
                    sha256: None,
                    flags: 0,
                    ext: Vec::new(),
                });
            }
            let b = Block {
                version: crate::feed::FEED_VERSION,
                publisher,
                id_pow: 0,
                seq: 1,
                prev: None,
                time: 1,
                snapshot: false,
                ops,
                ext: vec![],
                signature: vec![],
            };
            // Niente tetto per pubblicatore nuovo nella misura.
            db.conn.execute("INSERT OR IGNORE INTO publishers(pubkey, first_seen, last_seen) VALUES (?1, 0, 0)",
                            [&publisher[..]]).unwrap();
            db.apply_block(&b, NEW_PUBLISHER_SECS + 1).unwrap();
        }
        db.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .unwrap();
        let (r, s, p) = db.counts().unwrap();
        let names: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM names", [], |x| x.get(0))
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let q = std::time::Instant::now();
        let hits = db.search("film 1080p", 1, 50).unwrap_or_default();
        if let Ok(mut st) = db
            .conn
            .prepare("SELECT name, SUM(pgsize) FROM dbstat GROUP BY name ORDER BY 2 DESC")
        {
            let rows: Vec<(String, i64)> = st
                .query_map([], |x| Ok((x.get(0)?, x.get(1)?)))
                .unwrap()
                .filter_map(|x| x.ok())
                .collect();
            for (n, b) in rows {
                println!("  {n:<32} {:>8.1} MB", b as f64 / 1e6);
            }
        }
        println!("pubblicatori {p}, release {r}, fonti {s}, nomi {names}: {:.1} MB, caricamento {:.0} s, ricerca {} ms ({} risultati)",
                 size as f64 / 1e6, t.elapsed().as_secs_f64(), q.elapsed().as_millis(), hits.len());
    }
}

fn local_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod sha_tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::feed::{Block, Op};

    #[test]
    fn ricerca_per_sha256_e_blake3() {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::load_or_create(dir.path()).unwrap();
        let mut db = CatalogDb::open_in_memory().unwrap();
        let now = local_now();
        let sha = [9u8; 32];
        let b = Block::new(
            &id,
            1,
            None,
            now,
            true,
            vec![Op::Add {
                hash: [5; 32],
                kind: 0,
                size: 42,
                name: "debian-13.iso".into(),
                sha256: Some(sha),
                flags: 0,
                ext: Vec::new(),
            }],
        )
        .unwrap();
        db.heartbeat(&id.public(), now, true).unwrap();
        db.apply_block(&b, now).unwrap();
        let q: String = sha.iter().map(|b| format!("{b:02x}")).collect();
        let hits = db.search(&q, now, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].hash, [5; 32]);
        assert_eq!(hits[0].sha256, Some(sha));
        let q2: String = [5u8; 32].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(db.search(&q2, now, 10).unwrap().len(), 1);
        // Scaricato: lo SHA-256 vero è un altro, e solo chi ha mentito esce dalle fonti.
        let liars = db.set_truth(&[5; 32], 0, Some(42), Some([8; 32])).unwrap();
        assert_eq!(liars, vec![id.public()]);
        assert!(db.search(&q, now, 10).unwrap().is_empty());
    }
}

#[cfg(test)]
mod marks_tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::feed::{flags, Block, Op};

    fn publish(db: &mut CatalogDb, now: u64, name: &str, f: u32) {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::load_or_create(dir.path()).unwrap();
        let b = Block::new(
            &id,
            1,
            None,
            now,
            true,
            vec![Op::Add {
                hash: [5; 32],
                kind: 0,
                size: 42,
                name: name.into(),
                sha256: Some([6; 32]),
                flags: f,
                ext: Vec::new(),
            }],
        )
        .unwrap();
        db.heartbeat(&id.public(), now, true).unwrap();
        db.apply_block(&b, now).unwrap();
    }

    #[test]
    fn protetta_per_maggioranza_o_per_campione() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let now = local_now();
        // Un pubblicatore dichiara "protetta", due no: non lo è.
        publish(&mut db, now, "archivio.7z", flags::PROTECTED);
        publish(&mut db, now, "archivio.7z", 0);
        publish(&mut db, now, "archivio.7z", 0);
        let h = &db.search("archivio", now, 10).unwrap()[0];
        assert_eq!((h.sources, h.declared_protected), (3, 1));
        assert!(!h.is_protected());
        // Il nostro campione decide su tutto.
        db.set_local_flags(
            &[5; 32],
            local_flags::SAMPLED | local_flags::SAMPLED_PROTECTED,
            0,
        )
        .unwrap();
        assert!(db.search("archivio", now, 10).unwrap()[0].is_protected());
        // Già campionata: non torna tra quelle da campionare.
        assert!(db.to_sample(now, 10).unwrap().is_empty());
        db.set_local_flags(
            &[5; 32],
            local_flags::SAMPLED,
            local_flags::SAMPLED_PROTECTED,
        )
        .unwrap();
        assert!(!db.search("archivio", now, 10).unwrap()[0].is_protected());
    }

    #[test]
    fn liste_per_blake3_e_sha256() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let now = local_now();
        publish(&mut db, now, "file.bin", 0);
        assert!(db.search("file", now, 10).unwrap()[0].lists.is_empty());
        // Lista 7 con il BLAKE3, lista 9 con lo SHA-256.
        db.set_list(7, &[[5; 32]]).unwrap();
        db.set_list(9, &[[6; 32], [1; 32]]).unwrap();
        assert_eq!(db.search("file", now, 10).unwrap()[0].lists, vec![7, 9]);
        assert_eq!(db.banned_for(&[[1; 32]]), vec![9]);
        // Nuova versione della lista 9 senza quell'hash; lista 7 tolta.
        db.set_list(9, &[[2; 32]]).unwrap();
        db.retain_lists(&[9]).unwrap();
        assert!(db.search("file", now, 10).unwrap()[0].lists.is_empty());
    }
}

#[cfg(test)]
mod space_tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::feed::{Block, Op};

    fn publish(db: &mut CatalogDb, id: &Identity, now: u64, hashes: &[u8]) {
        let ops = hashes
            .iter()
            .map(|n| Op::Add {
                hash: [*n; 32],
                kind: 0,
                size: 1,
                name: format!("file {n}.bin"),
                sha256: None,
                flags: 0,
                ext: Vec::new(),
            })
            .collect();
        let b = Block::new(id, 1, None, now, true, ops).unwrap();
        db.heartbeat(&id.public(), now, true).unwrap();
        db.apply_block(&b, now).unwrap();
    }

    #[test]
    fn scadenza_e_ordine_di_scarto() {
        let dir = tempfile::tempdir().unwrap();
        let ids: Vec<Identity> = (0..3)
            .map(|i| Identity::load_or_create(&dir.path().join(i.to_string())).unwrap())
            .collect();
        let mut db = CatalogDb::open_in_memory().unwrap();
        let now = local_now();
        // 0: release uniche; 1: tutte anche in 2 (ridondante); 2: le stesse più una unica.
        publish(&mut db, &ids[0], now, &[1, 2, 3]);
        publish(&mut db, &ids[1], now, &[10, 11]);
        publish(&mut db, &ids[2], now, &[10, 11, 12]);
        // Scarto con tetto zero: il primo a sparire è il registro ridondante (1).
        let used = db.used_bytes();
        assert!(used > 0);
        let r = db.evict_to(used - 1, now).unwrap();
        let _ = r;
        assert!(db.is_evicted(&ids[1].public()));
        assert!(!db.is_evicted(&ids[0].public()));
        // Un pubblicatore mai più visto da 31 giorni esce del tutto.
        db.conn
            .execute(
                "UPDATE publishers SET last_seen = ?1 WHERE pubkey = ?2",
                params![(now - 31 * 86400) as i64, &ids[0].public()[..]],
            )
            .unwrap();
        db.expire_publishers(now, 30 * 86400).unwrap();
        db.cleanup().unwrap();
        assert!(db.known_since(&ids[0].public()).is_none());
        assert!(db
            .search("file", now, 10)
            .unwrap()
            .iter()
            .all(|h| h.hash[0] >= 10));
    }
}

#[cfg(test)]
mod claim_tests {
    use super::*;
    use crate::catalog::Identity;
    use crate::feed::{Block, Op};

    const NOW: u64 = 1_800_000_000;

    /// Un pubblicatore nuovo annuncia la release [5; 32] con questi dati.
    fn publish(
        db: &mut CatalogDb,
        first_seen: u64,
        size: u64,
        kind: u8,
        sha: Option<Bytes32>,
    ) -> Bytes32 {
        let dir = tempfile::tempdir().unwrap();
        let id = Identity::load_or_create(dir.path()).unwrap();
        db.publisher_id(&id.public(), first_seen).unwrap();
        db.heartbeat(&id.public(), NOW, true).unwrap();
        let op = Op::Add {
            hash: [5; 32],
            kind,
            size,
            name: "debian.iso".into(),
            sha256: sha,
            flags: 0,
            ext: Vec::new(),
        };
        let b = Block::new(&id, 1, None, NOW, true, vec![op]).unwrap();
        db.apply_block(&b, NOW).unwrap();
        id.public()
    }

    fn hit(db: &CatalogDb) -> Hit {
        db.search("debian", NOW, 10).unwrap().remove(0)
    }

    fn claims(db: &CatalogDb) -> i64 {
        db.conn
            .query_row("SELECT COUNT(*) FROM claims", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn chi_arriva_primo_non_decide_per_tutti() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let old = NOW - 10 * NEW_PUBLISHER_SECS;
        // Tre pseudonimi appena nati arrivano prima, con dimensione, tipo e SHA-256 falsi.
        for _ in 0..3 {
            publish(&mut db, NOW, 999, 1, None);
        }
        assert_eq!((hit(&db).size, claims(&db)), (999, 0));
        publish(&mut db, old, 42, 0, Some([6; 32]));
        let h = hit(&db);
        assert_eq!((h.size, h.kind, h.sha256), (42, 0, Some([6; 32])));
        assert_eq!(h.sources, 4);
        assert!(db.kind_disputed(&[5; 32]));
    }

    #[test]
    fn sha_falso_non_copre_quello_vero() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let old = NOW - 10 * NEW_PUBLISHER_SECS;
        let liar = publish(&mut db, old, 42, 0, Some([1; 32]));
        let honest = publish(&mut db, old, 42, 0, Some([6; 32]));
        publish(&mut db, old, 42, 0, None);
        // Entrambi si trovano, ciascuno con la quota di chi lo dichiara.
        for sha in [[1u8; 32], [6; 32]] {
            let h = &db.search_hash(&sha, NOW).unwrap()[0];
            assert_eq!((h.sha256, h.confidence, h.sources), (Some(sha), 50, 3));
        }
        let liars = db.set_truth(&[5; 32], 0, Some(42), Some([6; 32])).unwrap();
        assert_eq!(liars, vec![liar]);
        assert!(db.search_hash(&[1; 32], NOW).unwrap().is_empty());
        assert_eq!(hit(&db).sources, 2);
        assert!(db.publishers_of(&[5; 32], NOW).unwrap().contains(&honest));
        // La verità non si sposta più: una nuova dichiarazione falsa non entra.
        publish(&mut db, old, 42, 0, Some([1; 32]));
        publish(&mut db, old, 7, 0, None);
        publish(&mut db, old, 42, 0, None);
        let h = hit(&db);
        assert_eq!((h.sources, h.size, h.sha256), (3, 42, Some([6; 32])));
        db.cleanup().unwrap();
        assert_eq!(claims(&db), 0);
    }

    #[test]
    fn la_discordanza_finisce_con_chi_l_ha_portata() {
        let mut db = CatalogDb::open_in_memory().unwrap();
        let bad = publish(&mut db, NOW - 5, 999, 0, None);
        publish(&mut db, NOW, 42, 0, None);
        assert_eq!((hit(&db).size, claims(&db)), (999, 2));
        db.block_publisher(&bad).unwrap();
        db.cleanup().unwrap();
        assert_eq!((hit(&db).size, claims(&db)), (42, 0));
    }

    /// M3: una testa vera ma superata non spegne il pubblicatore.
    #[test]
    fn testa_vecchia_ignorata() {
        let db = CatalogDb::open_in_memory().unwrap();
        let p = [3u8; 32];
        let now = local_now();
        assert!(db.heartbeat(&p, now - 100, true).unwrap());
        assert!(!db.heartbeat(&p, now - 200, false).unwrap());
        assert!(db.is_online(&p, now));
        assert!(db.heartbeat(&p, now - 50, false).unwrap());
        assert!(!db.is_online(&p, now));
    }
}
