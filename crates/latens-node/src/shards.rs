//! Tabelle condivise oltre le 64 caselle: una catena di record (shard 0, 1, 2…).
//!
//! Lo shard 0 ha la chiave di sempre; gli altri derivano da quella. Chi scrive prende la
//! propria casella precedente, altrimenti la prima libera della catena. Chi legge si ferma
//! al primo shard pieno per meno di 3/4: le parole poco usate costano una lettura, come
//! prima, e solo quelle affollate ne costano di più. Le voci finite in uno shard alto
//! "scendono" da sole: al riannuncio successivo il proprietario trova posto più in basso.

use anyhow::Result;
use latens::proto::Bytes32;

use crate::control::Control;

/// Seme del proprietario dello shard `i` (lo 0 è il seme di base, invariato).
pub fn shard_seed(base: &Bytes32, i: u16) -> Bytes32 {
    if i == 0 {
        return *base;
    }
    let mut input = base.to_vec();
    input.extend(i.to_le_bytes());
    blake3::derive_key("latens v1 shard owner", &input)
}

/// Uno shard letto: le voci valide per casella (None = libera o illeggibile).
pub struct Shard<T> {
    pub index: u16,
    pub slots: Vec<Option<T>>,
}

impl<T> Shard<T> {
    fn used(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }
}

/// Uno shard pieno per almeno 3/4 fa leggere anche il successivo.
fn crowded(used: usize, slots: u16) -> bool {
    used * 4 >= slots as usize * 3
}

/// Legge la catena fino al primo shard non affollato (al massimo `max` shard).
pub async fn read_chain<T>(
    control: &Control,
    base: &Bytes32,
    slots: u16,
    max: u16,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> Result<Vec<Shard<T>>> {
    let mut out = Vec::new();
    for i in 0..max {
        let raw = match control.read_slots(&shard_seed(base, i), slots).await {
            Ok(r) => r,
            // Il primo shard deve rispondere; uno successivo illeggibile chiude la catena.
            Err(e) if i == 0 => return Err(e),
            Err(_) => break,
        };
        let shard = Shard {
            index: i,
            slots: raw.iter().map(|d| d.as_deref().and_then(&parse)).collect(),
        };
        let more = crowded(shard.used(), slots);
        out.push(shard);
        if !more {
            break;
        }
    }
    Ok(out)
}

/// Dove scrivere: (shard, casella). La nostra voce precedente, poi la prima casella libera
/// della catena, poi lo shard successivo se c'è spazio per allungarla, infine la voce più
/// vecchia di tutte.
pub fn pick_slot<T>(
    chain: &[Shard<T>],
    slots: u16,
    max: u16,
    is_mine: impl Fn(&T) -> bool,
    created: impl Fn(&T) -> u64,
) -> (u16, u16) {
    let mut free = None;
    let mut oldest: Option<(u64, u16, u16)> = None;
    for shard in chain {
        for (i, slot) in shard.slots.iter().enumerate() {
            match slot {
                Some(v) if is_mine(v) => return (shard.index, i as u16),
                Some(v) => {
                    let c = created(v);
                    if oldest.is_none_or(|(o, _, _)| c < o) {
                        oldest = Some((c, shard.index, i as u16));
                    }
                }
                None => {
                    free.get_or_insert((shard.index, i as u16));
                }
            }
        }
    }
    if let Some(f) = free {
        return f;
    }
    let next = chain.len() as u16;
    if next < max {
        return (next, 0);
    }
    let _ = slots;
    oldest.map(|(_, s, i)| (s, i)).unwrap_or((0, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn la_catena_cresce_e_si_legge_tutta() {
        let control = Control::Mem(crate::control::MemControl::default());
        let base = [7u8; 32];
        let (slots, max) = (8u16, 4u16);
        // 20 voci: shard 0 e 1 pieni, 4 nel terzo.
        for n in 0..20u64 {
            let chain = read_chain(&control, &base, slots, max, |d| Some(d.to_vec()))
                .await
                .unwrap();
            let (s, i) = pick_slot(&chain, slots, max, |_| false, |_| 0);
            control
                .write_slot(&shard_seed(&base, s), slots, i, n.to_le_bytes().to_vec())
                .await
                .unwrap();
        }
        let chain = read_chain(&control, &base, slots, max, |d| Some(d.to_vec()))
            .await
            .unwrap();
        let all: usize = chain.iter().map(|s| s.used()).sum();
        assert_eq!(chain.len(), 3);
        assert_eq!(all, 20);
        // Catena al massimo e piena: si sostituisce la voce più vecchia.
        let full: Vec<Shard<u64>> = (0..max)
            .map(|index| Shard {
                index,
                slots: (0..slots)
                    .map(|i| Some((index * slots + i) as u64 + 5))
                    .collect(),
            })
            .collect();
        assert_eq!(pick_slot(&full, slots, max, |_| false, |v| *v), (0, 0));
        assert_eq!(pick_slot(&full, slots, max, |v| *v == 30, |v| *v), (3, 1));
    }
}
