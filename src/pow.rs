//! Proof-of-work sulle identità.
//!
//! Una chiave pubblica vale come pseudonimo (nel catalogo) o come identità di un relay
//! (nella directory) solo se accompagnata da un nonce tale che
//! `BLAKE3("latens v1 id pow" ‖ chiave ‖ nonce)` inizi con [`ID_POW_BITS`] bit a zero.
//! Calcolarlo costa qualche secondo una volta sola; per uno spammer che vuole riempire
//! le tabelle con migliaia di identità diverse il costo si moltiplica.

use crate::proto::Bytes32;

/// Difficoltà delle identità: ~4 milioni di hash in media (meno di un secondo su un PC).
pub const ID_POW_BITS: u32 = 22;

fn digest(key: &Bytes32, nonce: u64) -> Bytes32 {
    let mut h = blake3::Hasher::new_derive_key("latens v1 id pow");
    h.update(key);
    h.update(&nonce.to_le_bytes());
    *h.finalize().as_bytes()
}

pub fn leading_zero_bits(h: &Bytes32) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            n += b.leading_zeros();
            break;
        }
    }
    n
}

pub fn id_pow_ok(key: &Bytes32, nonce: u64, bits: u32) -> bool {
    leading_zero_bits(&digest(key, nonce)) >= bits
}

/// Cerca il nonce più piccolo che soddisfa la difficoltà.
pub fn find_id_pow(key: &Bytes32, bits: u32) -> u64 {
    (0u64..)
        .find(|n| id_pow_ok(key, *n, bits))
        .expect("lo spazio dei nonce non si esaurisce")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_trovato_e_verificato() {
        let key = [5u8; 32];
        let n = find_id_pow(&key, 12);
        assert!(id_pow_ok(&key, n, 12));
        assert!(!id_pow_ok(&[6u8; 32], n, 30));
    }

    #[test]
    fn conta_i_bit_a_zero() {
        let mut h = [0u8; 32];
        h[1] = 0b0001_0000;
        assert_eq!(leading_zero_bits(&h), 11);
    }
}
