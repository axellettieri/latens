//! Banda che il relay integrato sta usando davvero, confrontata con il suo tetto.
//!
//! Conta solo i byte che passano dal relay. Fino alla 0.3.0 di prova contava tutto il traffico
//! della scheda di rete: su una macchina che fa anche altro bastavano pochi Mbit/s estranei per
//! superare il tetto del relay, che risultava sempre pieno pur essendo fermo. Il resto della
//! linea lo protegge già il tetto stesso.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Ogni quanto si aggiorna la misura.
const SAMPLE: Duration = Duration::from_secs(2);

/// Traffico attuale del relay in byte al secondo: il massimo tra le due direzioni, perché il
/// tetto vale per ciascuna.
#[derive(Default)]
pub struct RelayLoad {
    bps: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
}

impl RelayLoad {
    pub fn bytes_per_sec(&self) -> u64 {
        self.bps.load(Ordering::Relaxed)
    }

    pub fn set(&self, bps: u64) {
        self.bps.store(bps, Ordering::Relaxed);
    }

    /// Byte passati dai client al relay.
    pub fn count_up(&self, n: usize) {
        self.up.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Byte passati dal relay ai client.
    pub fn count_down(&self, n: usize) {
        self.down.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Avvia la misura: un campione ogni 2 s, media mobile sugli ultimi ~6 s. Finisce da sé
    /// quando il relay non c'è più.
    pub fn spawn_monitor() -> Arc<Self> {
        let me = Arc::new(Self::default());
        let weak = Arc::downgrade(&me);
        tokio::spawn(async move {
            let mut last = Instant::now();
            let mut avg = 0f64;
            loop {
                tokio::time::sleep(SAMPLE).await;
                let Some(me) = weak.upgrade() else { return };
                let secs = last.elapsed().as_secs_f64().max(0.1);
                last = Instant::now();
                let up = me.up.swap(0, Ordering::Relaxed);
                let down = me.down.swap(0, Ordering::Relaxed);
                avg = avg * 0.66 + up.max(down) as f64 / secs * 0.34;
                me.set(avg as u64);
            }
        });
        me
    }
}

/// Un relay con tetto `cap` (byte/s) è pieno quando ne usa almeno il 90%.
pub fn saturated(load: u64, cap: u64) -> bool {
    cap > 0 && load as u128 * 10 >= cap as u128 * 9
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soglia_al_novanta_per_cento() {
        assert!(!saturated(89, 100));
        assert!(saturated(90, 100));
        assert!(!saturated(1_000, 0));
        assert!(saturated(u64::MAX, 1_000));
    }
}
