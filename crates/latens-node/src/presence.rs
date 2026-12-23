//! Quando lo pseudonimo compare e scompare dal catalogo (A3 della revisione di sicurezza).
//!
//! Il relay di un nodo ha un IP pubblico e si vede subito quando si accende o si spegne. Se lo
//! pseudonimo facesse lo stesso negli stessi momenti, bastano pochi giorni di osservazione per
//! abbinarli. Per questo il tempo è diviso in slot uguali per tutti: le teste portano solo
//! l'inizio dello slot, e chi fa da relay compare solo all'inizio di uno slot.
//!
//! La chiusura invece si annuncia subito. Nasconderla fino a fine slot serviva a poco, perché
//! chi interroga la casella postale vede comunque quando smette di rispondere, e costava molto:
//! nel banco di prova un download su quattro partiva verso un nodo già spento. Chi si spegne
//! senza chiudere il programma sparisce alla fine dello slot successivo all'ultima testa.

use std::time::Duration;

/// Durata di uno slot.
pub const SLOT_SECS: u64 = 2 * 3600;
/// Relay comparsi dopo l'accensione che servono per mostrarsi al primo slot.
pub const MIN_NEW_RELAYS: usize = 5;
/// Con meno relay di così in tutto il conteggio non si usa: non arriverebbe mai.
pub const COUNT_FROM_RELAYS: usize = 50;
/// All'inizio dello slot le teste si scrivono sparse su questo tempo.
pub const APPEAR_SPREAD: Duration = Duration::from_secs(15 * 60);
/// Dopo un riavvio breve la casella postale torna dopo un ritardo casuale fino a questo.
pub const RESTART_SPREAD: Duration = Duration::from_secs(20 * 60);

/// Inizio dello slot che contiene `t`.
pub fn slot_start(t: u64) -> u64 {
    t - t % SLOT_SECS
}

/// Ora da scrivere in una testa: l'inizio dello slot, più un secondo per ogni riscrittura nello
/// stesso slot. Così l'ultima vince sempre, e chi rimette in rete la nostra chiusura dopo che ci
/// siamo riaccesi non ci fa sembrare spenti.
pub fn head_time(now: u64, last: Option<u64>) -> u64 {
    let slot = slot_start(now);
    match last {
        Some(t) if t >= slot && t <= now => t + 1,
        _ => slot,
    }
}

/// Una testa vale nel suo slot e nel successivo (chi è acceso la riscrive una volta per slot,
/// anche verso la fine): è viva se è almeno di quest'ora.
pub fn alive_since(now: u64) -> u64 {
    slot_start(now).saturating_sub(SLOT_SECS)
}

/// Momento in cui un nodo riscrive la testa nello slot che comincia a `slot`: casuale, nei
/// primi due terzi (resta margine per riprovare).
pub fn write_at(key: &[u8; 32], slot: u64) -> u64 {
    let h = blake3::keyed_hash(key, &slot.to_le_bytes());
    let r = u64::from_le_bytes(h.as_bytes()[..8].try_into().expect("8 byte"));
    slot + r % (SLOT_SECS * 2 / 3)
}

/// All'inizio dello slot ci si mostra, o si aspetta il prossimo? `fresh`: relay comparsi da
/// quando siamo accesi; `total`: relay conosciuti.
pub fn enough_company(fresh: usize, total: usize) -> bool {
    total < COUNT_FROM_RELAYS || fresh >= MIN_NEW_RELAYS
}

/// Durata casuale tra zero e `max`.
pub fn random_up_to(max: Duration) -> Duration {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("generatore casuale del sistema");
    Duration::from_millis(u64::from_le_bytes(b) % (max.as_millis() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spariscono_tutti_insieme() {
        let slot = slot_start(1_800_000_000);
        // Ultima testa nello slot: viva fino alla fine del successivo, per chiunque.
        for t in [slot, slot + 1, slot + SLOT_SECS - 1] {
            let head = slot_start(t);
            assert!(head >= alive_since(slot + 2 * SLOT_SECS - 1));
            assert!(head < alive_since(slot + 2 * SLOT_SECS));
        }
    }

    #[test]
    fn l_ultima_testa_vince_nello_stesso_slot() {
        let slot = slot_start(1_800_000_000);
        let first = head_time(slot + 100, None);
        let closed = head_time(slot + 200, Some(first));
        let again = head_time(slot + 300, Some(closed));
        assert_eq!((first, closed, again), (slot, slot + 1, slot + 2));
        // Slot nuovo, o orologio tornato indietro: si riparte dall'inizio dello slot.
        assert_eq!(head_time(slot + SLOT_SECS, Some(again)), slot + SLOT_SECS);
        assert_eq!(head_time(slot + 5, Some(slot + 9000)), slot);
    }

    #[test]
    fn una_scrittura_per_slot_sempre_dentro() {
        let slot = slot_start(1_800_000_000);
        let mut seen = std::collections::HashSet::new();
        for i in 0..100 {
            let s = slot + i * SLOT_SECS;
            let w = write_at(&[7; 32], s);
            assert_eq!(slot_start(w), s);
            assert!(w - s < SLOT_SECS * 2 / 3);
            seen.insert(w - s);
        }
        assert!(seen.len() > 90, "momenti sempre uguali");
    }

    #[test]
    fn compagnia() {
        assert!(enough_company(0, 5));
        assert!(!enough_company(4, 200));
        assert!(enough_company(5, 200));
    }
}
