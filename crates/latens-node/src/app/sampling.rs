//! Campionamento dalla rete (fase 12): ogni tanto il nodo scarica solo l'inizio e la fine di
//! qualche release del catalogo (64 KiB ciascuno) e ne controlla le intestazioni, per
//! riconoscere quelle cifrate anche se chi pubblica non lo dichiara (client modificato).
//!
//! I pezzi stanno in uno store in memoria creato per ogni controllo e buttato subito dopo:
//! nulla finisce su disco. L'esito resta solo in questo nodo (segni locali della release).
//! Si spegne nelle impostazioni ("Controlla a campione le release della rete").

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use iroh_blobs::{store::mem::MemStore, Hash};
use latens::{catalog::ContentKind, proto::Bytes32};

use super::{now_secs, App};
use crate::catalog_db::local_flags;
use crate::protect::{self, SampleSource, Verdict, SAMPLE_BYTES};
use crate::session::{fetch, FetchOptions};

/// Ogni quanto un giro di campionamento.
const SAMPLE_EVERY: Duration = Duration::from_secs(20 * 60);
/// Release controllate per giro: al massimo 3 × 128 KiB ogni 20 minuti.
const SAMPLES_PER_ROUND: usize = 3;
/// Tempo massimo per un controllo.
const SAMPLE_TIMEOUT: Duration = Duration::from_secs(180);

impl App {
    pub(super) async fn sampling_loop(self: Arc<Self>) {
        // Si comincia dopo che il catalogo ha avuto tempo di riempirsi.
        tokio::time::sleep(Duration::from_secs(15 * 60)).await;
        loop {
            if self.config.lock().unwrap().sample_network && self.control.get().is_some() {
                let todo = self
                    .catalog_db
                    .lock()
                    .unwrap()
                    .to_sample(now_secs(), SAMPLES_PER_ROUND)
                    .unwrap_or_default();
                for (hash, size, kind) in todo {
                    // Le cartelle si fidano della dichiarazione (servirebbe l'indice di ogni file).
                    if kind != 0 || size == 0 {
                        let _ = self.catalog_db.lock().unwrap().set_local_flags(
                            &hash,
                            local_flags::SAMPLE_TRIED,
                            0,
                        );
                        continue;
                    }
                    let verdict = tokio::time::timeout(SAMPLE_TIMEOUT, self.sample(hash, size))
                        .await
                        .map_err(|_| anyhow::anyhow!("tempo scaduto"))
                        .and_then(|r| r);
                    let set = match verdict {
                        Ok(Verdict::Protected(_)) => {
                            local_flags::SAMPLED | local_flags::SAMPLED_PROTECTED
                        }
                        Ok(Verdict::Plain) => local_flags::SAMPLED,
                        // Intestazione fuori dai pezzi o fornitore assente: non si riprova.
                        Ok(Verdict::Unknown) | Err(_) => local_flags::SAMPLE_TRIED,
                    };
                    let _ = self.catalog_db.lock().unwrap().set_local_flags(
                        &hash,
                        set,
                        local_flags::SAMPLED_PROTECTED,
                    );
                }
            }
            tokio::time::sleep(SAMPLE_EVERY).await;
        }
    }

    /// Scarica inizio e fine di un file in memoria e ne controlla le intestazioni.
    pub async fn sample(&self, hash: Bytes32, size: u64) -> Result<Verdict> {
        let control = self.control.get().cloned().context("rete non pronta")?;
        let n = SAMPLE_BYTES.min(size);
        let tail_start = size - n;
        let mem = MemStore::new();
        let h = Hash::from_bytes(hash);
        let opts = FetchOptions {
                direct: Vec::new(),
                direct_only: false,
            max_sources: 1,
            max_rounds: 1,
            max_size: Some(size),
            expected_size: Some(size),
            admit: None,
            wallet: None,
            min_relays_to_spend: usize::MAX,
            hide_sizes: false,
            ranges: Some(vec![(0, n), (tail_start, size)]),
        };
        fetch(
            &control,
            &mem,
            &self.relays,
            h,
            ContentKind::File,
            &opts,
            None,
        )
        .await?;
        let head = mem.blobs().export_ranges(h, 0..n).concatenate().await?;
        let tail = mem
            .blobs()
            .export_ranges(h, tail_start..size)
            .concatenate()
            .await?;
        drop(mem);
        anyhow::ensure!(
            head.len() as u64 == n && tail.len() as u64 == n,
            "pezzi incompleti"
        );
        let mut src = SampleSource { size, head, tail };
        Ok(protect::check(&mut src, false))
    }
}
