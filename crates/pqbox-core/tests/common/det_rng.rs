//! The deterministic RNG behind the frozen pqbox known-answer vectors (`tests/vectors/pqbox/`):
//! SHA3-256 in counter mode, block `i` = `SHA3-256("pqbox-kat-rng" || u64_le(len(label)) || label
//! || u64_le(i))`. `examples/gen-kat.rs` generates the vectors with it and `tests/pqbox_kat.rs`
//! replays it, so both must keep using this exact construction.
#![allow(dead_code)]

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng, utils};
use sha3::{Digest, Sha3_256};

/// A deterministic byte stream labelled by `label`. For test vectors only.
pub struct DetRng {
    label: Vec<u8>,
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl DetRng {
    pub fn new(label: &str) -> Self {
        Self {
            label: label.as_bytes().to_vec(),
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }
}

impl TryRng for DetRng {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for byte in dest {
            if self.used == self.block.len() {
                self.block = Sha3_256::new()
                    .chain_update(b"pqbox-kat-rng")
                    .chain_update((self.label.len() as u64).to_le_bytes())
                    .chain_update(&self.label)
                    .chain_update(self.counter.to_le_bytes())
                    .finalize()
                    .into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for DetRng {}
