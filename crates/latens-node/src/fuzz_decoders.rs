//! Prova a caso dei decoder di tutto ciò che arriva dalla rete: byte casuali e versioni
//! alterate di messaggi validi non devono mai far andare in panico il nodo né allocare
//! memoria senza limite.

use crate::catalog::Identity;
use crate::feed::{Block, Op};
use latens::directory::{ProbeCall, ProbeReply, RelayAnnounce};
use latens::proto::{decode, Call, Reply};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    for _ in 0..1 + rng.below(8) {
        match rng.below(5) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.next() as u8;
            }
            1 if !v.is_empty() => {
                // Lunghezze enormi in varint al posto di un byte.
                let i = rng.below(v.len());
                v.splice(
                    i..i + 1,
                    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
                );
            }
            2 if !v.is_empty() => v.truncate(rng.below(v.len())),
            3 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, rng.next() as u8);
            }
            _ => v.extend((0..rng.below(16)).map(|_| rng.next() as u8)),
        }
    }
    v
}

fn all_decoders(bytes: &[u8]) {
    let _ = Block::decode_checked(bytes);
    let _ = decode::<crate::heads::Head>(bytes);
    let _ = decode::<Call>(bytes);
    let _ = decode::<Reply>(bytes);
    let _ = decode::<RelayAnnounce>(bytes);
    let _ = decode::<ProbeCall>(bytes);
    let _ = decode::<ProbeReply>(bytes);
}

#[test]
fn decoder_robusti_a_input_casuali_e_alterati() {
    let dir = tempfile::tempdir().unwrap();
    let id = Identity::load_or_create(dir.path()).unwrap();
    let block = Block::new(
        &id,
        1,
        None,
        100,
        false,
        vec![Op::Add {
            hash: [7; 32],
            kind: 0,
            size: 1234,
            name: "prova.iso".into(),
            sha256: None,
            flags: 0,
            ext: Vec::new(),
        }],
    )
    .unwrap()
    .encode();
    let head = latens::proto::encode(&crate::heads::Head::new(&id, 1, None, None, 100, true));
    let seeds = [block, head, vec![], vec![0; 64]];
    let mut rng = Rng(0x9e3779b97f4a7c15);
    for i in 0..200_000 {
        let bytes = if i % 4 == 0 {
            (0..rng.below(512)).map(|_| rng.next() as u8).collect()
        } else {
            let s = &seeds[rng.below(seeds.len())];
            mutate(&mut rng, s)
        };
        all_decoders(&bytes);
    }
}
