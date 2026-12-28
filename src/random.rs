//! Input for tests that looks random, but is the same in each run.

use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// SplitMix64. It is here, and not from a crate, so that a seed always means the same.
pub(crate) struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let number = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let number = (number ^ (number >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        number ^ (number >> 31)
    }

    /// From 0 to `last`, with both of them.
    pub(crate) fn up_to(&mut self, last: usize) -> usize {
        (self.next() % (last as u64 + 1)) as usize
    }

    pub(crate) fn one_in(&mut self, count: usize) -> bool {
        self.up_to(count - 1) == 0
    }

    pub(crate) fn pick<T: Clone>(&mut self, choices: &[T]) -> T {
        choices[self.up_to(choices.len() - 1)].clone()
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// Changes, removes, repeats or adds some of the bytes.
    pub(crate) fn damage(&mut self, data: &mut Vec<u8>) {
        for _ in 0..=self.up_to(3) {
            let start = self.up_to(data.len());
            let end = start + self.up_to((data.len() - start).min(8));
            match self.up_to(4) {
                0 => data.truncate(start),
                1 => drop(data.drain(start..end)),
                2 => data.extend_from_within(start..end),
                3 => drop(data.splice(start..end, self.bytes(end - start))),
                _ => {
                    let extreme = self.pick(&[0, 1, 0x7f, 0x80, 0xff]);
                    data[start..end].iter_mut().take(2).for_each(|byte| *byte = extreme);
                }
            }
        }
    }

    /// Cuts the data into pieces of any size, as a TCP connection may do it.
    pub(crate) fn pieces<'a>(&mut self, mut data: &'a [u8]) -> Vec<&'a [u8]> {
        let largest = self.pick(&[1, 3, 20, data.len().max(1)]);
        let mut pieces = Vec::new();
        while !data.is_empty() {
            let (piece, rest) = data.split_at((1 + self.up_to(largest - 1)).min(data.len()));
            pieces.push(piece);
            data = rest;
        }
        pieces
    }
}

/// Runs a test with many kinds of input. `RANDOM_INPUTS` sets how many there are. If one of them fails, its number is shown.
pub(crate) fn for_many_inputs(mut test: impl FnMut(&mut Numbers)) {
    let count = std::env::var("RANDOM_INPUTS").map_or(1000, |count| count.parse().unwrap());
    for seed in 0..count {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(|| test(&mut Numbers(seed)))) {
            eprintln!("this was input {seed}");
            resume_unwind(panic);
        }
    }
}

/// The same for a test that has to wait.
pub(crate) fn for_many_inputs_async(test: impl AsyncFn(&mut Numbers)) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for_many_inputs(|numbers| runtime.block_on(test(numbers)));
}
