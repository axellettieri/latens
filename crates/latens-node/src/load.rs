//! Traffico di rete reale della macchina, letto dai contatori del sistema operativo.
//!
//! Conta tutto, non solo Latens: se sullo stesso server un altro servizio (Plex, un
//! backup…) sta usando la linea, il relay se ne accorge e smette di accettare trasferimenti
//! nuovi prima di saturarla.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Traffico attuale in byte al secondo: il massimo tra entrata e uscita dell'interfaccia
/// più carica (così non si conta due volte il traffico che passa da bridge o tunnel).
#[derive(Default)]
pub struct NetLoad {
    bps: AtomicU64,
}

impl NetLoad {
    pub fn bytes_per_sec(&self) -> u64 {
        self.bps.load(Ordering::Relaxed)
    }

    pub fn set(&self, bps: u64) {
        self.bps.store(bps, Ordering::Relaxed);
    }

    /// Avvia la misura: un campione ogni 2 s, media mobile sugli ultimi ~6 s.
    pub fn spawn_monitor() -> Arc<Self> {
        let me = Arc::new(Self::default());
        let out = me.clone();
        tokio::spawn(async move {
            let mut nets = match sysinfo::Networks::new_with_refreshed_list() {
                Ok(n) => n,
                Err(e) => {
                    println!(
                        "{}",
                        crate::tr!("cli.load.contatori_di_rete_non_disponibili", e)
                    );
                    return;
                }
            };
            let mut last = Instant::now();
            let mut avg = 0f64;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                nets.refresh(true);
                let secs = last.elapsed().as_secs_f64().max(0.1);
                last = Instant::now();
                let peak = nets
                    .iter()
                    .filter(|(name, _)| !is_loopback(&name.to_string_lossy()))
                    .map(|(_, d)| d.received().max(d.transmitted()))
                    .max()
                    .unwrap_or(0) as f64
                    / secs;
                avg = if avg == 0.0 {
                    peak
                } else {
                    avg * 0.66 + peak * 0.34
                };
                out.set(avg as u64);
            }
        });
        me
    }
}

fn is_loopback(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "lo" || n.starts_with("loopback") || n.contains("pseudo-interface")
}

/// Un relay con tetto `cap` (byte/s) è pieno quando la linea è oltre il 90%.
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
