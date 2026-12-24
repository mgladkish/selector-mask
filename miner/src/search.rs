//! Searches names of the form `<prefix>_<8 characters>` for one with a given selector.
//!
//! The 8 characters use a-z and 0-9. The last five select a chunk of 36^3 candidates and the
//! first three run inside it. Workers claim chunks in order and the lowest hit wins, so the
//! result does not depend on the thread count or on the engine.

use crate::keccak::{pad, permute, Lanes, RATE_WORDS};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const SUFFIX_LEN: usize = 8;
pub const CHUNK: u64 = 36 * 36 * 36;
const CHUNKS_PER_PREFIX: u64 = 36 * 36 * 36 * 36 * 36;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Engine {
    Scalar,
    Avx2,
}

impl Engine {
    pub fn detect() -> Engine {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            return Engine::Avx2;
        }
        Engine::Scalar
    }
}

/// Characters `from..to` of the suffix for `number`, packed into a little-endian word.
fn encode(mut number: u64, from: usize, to: usize) -> u64 {
    let mut word = 0;
    for position in from..to {
        word |= (ALPHABET[(number % 36) as usize] as u64) << (8 * position);
        number /= 36;
    }
    word
}

/// The padded message for one prefix, with the suffix bytes left as zero.
struct Template {
    prefix: String,
    types: String,
    words: Vec<u64>,
    /// Word that holds the first suffix byte, and the bit offset inside it.
    first: usize,
    shift: u32,
}

impl Template {
    fn new(prefix: &str, types: &str) -> Template {
        let start = prefix.len() + 1;
        let mut message = format!("{prefix}_").into_bytes();
        message.extend([0; SUFFIX_LEN]);
        message.extend(types.as_bytes());
        Template {
            prefix: prefix.into(),
            types: types.into(),
            words: pad(&message),
            first: start / 8,
            shift: (start % 8) as u32 * 8,
        }
    }

    fn signature(&self, suffix: u64) -> String {
        let suffix = suffix.to_le_bytes();
        format!(
            "{}_{}{}",
            self.prefix,
            std::str::from_utf8(&suffix).unwrap(),
            self.types
        )
    }
}

/// Hashes one chunk and returns the first suffix that matches.
#[inline(always)]
fn scan<V: Lanes>(template: &Template, fast: &[u64], slow: u64, want: u32) -> Option<u64> {
    let Template {
        words,
        first,
        shift,
        ..
    } = template;
    let straddles = *shift != 0;
    for group in fast.chunks_exact(V::COUNT) {
        let mut low = [0u64; 4];
        let mut high = [0u64; 4];
        for (i, chars) in group.iter().enumerate() {
            let suffix = chars | slow;
            low[i] = suffix << shift;
            high[i] = if straddles { suffix >> (64 - shift) } else { 0 };
        }
        let mut state = [V::splat(0); 25];
        for (index, block) in words.as_chunks::<RATE_WORDS>().0.iter().enumerate() {
            for (lane, word) in state.iter_mut().zip(block) {
                *lane = lane.xor(V::splat(*word));
            }
            for (position, value) in [(*first, &low), (*first + 1, &high)] {
                if position / RATE_WORDS == index {
                    let lane = &mut state[position % RATE_WORDS];
                    *lane = lane.xor(V::load(value));
                }
            }
            permute(&mut state);
        }
        // The selector is the first four digest bytes, the low half of lane 0.
        if let Some(hit) = state[0].find_low32(want.swap_bytes()) {
            return Some(group[hit] | slow);
        }
    }
    None
}

/// Safety: the CPU must support AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(template: &Template, fast: &[u64], slow: u64, want: u32) -> Option<u64> {
    scan::<std::arch::x86_64::__m256i>(template, fast, slow, want)
}

pub struct Outcome {
    pub signature: Option<String>,
    pub hashes: u64,
    pub elapsed: Duration,
}

/// Tries every prefix in turn, one chunk each, until a match, the time limit or exhaustion.
pub fn search(
    prefixes: &[String],
    types: &str,
    want: u32,
    engine: Engine,
    threads: usize,
    limit: Option<Duration>,
) -> Outcome {
    assert!(
        engine == Engine::Scalar || Engine::detect() == Engine::Avx2,
        "this CPU has no AVX2"
    );
    let start = Instant::now();
    let templates: Vec<_> = prefixes
        .iter()
        .map(|prefix| Template::new(prefix, types))
        .collect();
    let fast: Vec<u64> = (0..CHUNK).map(|number| encode(number, 0, 3)).collect();
    let total = CHUNKS_PER_PREFIX * templates.len() as u64;
    let next = AtomicU64::new(0);
    let best = AtomicU64::new(u64::MAX);
    let done = AtomicU64::new(0);

    let worker = || {
        let mut found = None;
        loop {
            let chunk = next.fetch_add(1, Ordering::Relaxed);
            let expired = limit.is_some_and(|limit| start.elapsed() >= limit);
            if chunk >= total || expired || chunk > best.load(Ordering::Relaxed) {
                return found;
            }
            let template = &templates[chunk as usize % templates.len()];
            let slow = encode(chunk / templates.len() as u64, 3, SUFFIX_LEN);
            let hit = match engine {
                Engine::Scalar => scan::<u64>(template, &fast, slow, want),
                #[cfg(target_arch = "x86_64")]
                // Safety: checked at the top of `search`.
                Engine::Avx2 => unsafe { scan_avx2(template, &fast, slow, want) },
                #[cfg(not(target_arch = "x86_64"))]
                Engine::Avx2 => unreachable!(),
            };
            done.fetch_add(CHUNK, Ordering::Relaxed);
            if let Some(suffix) = hit {
                best.fetch_min(chunk, Ordering::Relaxed);
                found = Some((chunk, template.signature(suffix)));
                return found;
            }
        }
    };
    let hits: Vec<(u64, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads.max(1)).map(|_| scope.spawn(worker)).collect();
        handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap())
            .collect()
    });
    Outcome {
        signature: hits.into_iter().min().map(|(_, signature)| signature),
        hashes: done.into_inner(),
        elapsed: start.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak::selector;

    /// Plants a target near the start of the first chunk and expects the search to return it.
    /// Prefix lengths 1 to 150 cover every byte alignment and suffixes that cross a block.
    fn finds_planted_target(engine: Engine) {
        for length in 1..=150usize {
            let prefix = "p".repeat(length);
            let suffix = encode(length as u64 * 7, 0, 3) | encode(0, 3, SUFFIX_LEN);
            let planted = Template::new(&prefix, "(uint256,bytes)").signature(suffix);
            let outcome = search(
                &[prefix],
                "(uint256,bytes)",
                selector(&planted),
                engine,
                1,
                None,
            );
            assert_eq!(outcome.signature, Some(planted), "prefix length {length}");
        }
    }

    #[test]
    fn scalar_finds_planted_target() {
        finds_planted_target(Engine::Scalar);
    }

    #[test]
    fn avx2_finds_planted_target() {
        if Engine::detect() == Engine::Avx2 {
            finds_planted_target(Engine::Avx2);
        }
    }

    #[test]
    fn result_does_not_depend_on_threads() {
        let prefixes = ["first".to_string(), "second".to_string()];
        let suffix = encode(123, 0, 3) | encode(5, 3, SUFFIX_LEN);
        let planted = Template::new("second", "()").signature(suffix);
        for threads in [1, 3] {
            let outcome = search(
                &prefixes,
                "()",
                selector(&planted),
                Engine::detect(),
                threads,
                None,
            );
            assert_eq!(outcome.signature.as_deref(), Some(planted.as_str()));
        }
    }

    #[test]
    fn stops_at_the_time_limit() {
        let limit = Some(Duration::ZERO);
        let outcome = search(&["x".into()], "()", 0, Engine::Scalar, 1, limit);
        assert_eq!(outcome.signature, None);
    }
}
