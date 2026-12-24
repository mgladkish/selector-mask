//! Keccak-f[1600] written once over a `Lanes` trait. `u64` gives the scalar version,
//! `__m256i` runs four independent states side by side.

pub const RATE: usize = 136;
pub const RATE_WORDS: usize = RATE / 8;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// A group of 64-bit words, one per independent hash.
///
/// Every method is `inline(always)` so that the AVX2 implementation is compiled inside a
/// caller that has the feature enabled.
pub trait Lanes: Copy {
    const COUNT: usize;
    fn splat(word: u64) -> Self;
    /// Builds a group from `COUNT` words.
    fn load(words: &[u64]) -> Self;
    fn xor(self, other: Self) -> Self;
    /// `!self & other`
    fn and_not(self, other: Self) -> Self;
    /// Rotates left by `L`. `R` must be `64 - L`; stable Rust cannot derive it.
    fn rotl<const L: i32, const R: i32>(self) -> Self;
    /// Index of the first word whose low 32 bits equal `want`.
    fn find_low32(self, want: u32) -> Option<usize>;
}

impl Lanes for u64 {
    const COUNT: usize = 1;

    #[inline(always)]
    fn splat(word: u64) -> Self {
        word
    }
    #[inline(always)]
    fn load(words: &[u64]) -> Self {
        words[0]
    }
    #[inline(always)]
    fn xor(self, other: Self) -> Self {
        self ^ other
    }
    #[inline(always)]
    fn and_not(self, other: Self) -> Self {
        !self & other
    }
    #[inline(always)]
    fn rotl<const L: i32, const R: i32>(self) -> Self {
        const { assert!(L + R == 64) };
        self.rotate_left(L as u32)
    }
    #[inline(always)]
    fn find_low32(self, want: u32) -> Option<usize> {
        (self as u32 == want).then_some(0)
    }
}

/// Safety: the methods below use AVX2 instructions. They are reached only through
/// `search::scan_avx2`, which is called after a runtime CPU check.
#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::Lanes;
    use std::arch::x86_64::*;

    impl Lanes for __m256i {
        const COUNT: usize = 4;

        #[inline(always)]
        fn splat(word: u64) -> Self {
            unsafe { _mm256_set1_epi64x(word as i64) }
        }
        #[inline(always)]
        fn load(words: &[u64]) -> Self {
            assert!(words.len() >= 4);
            unsafe { _mm256_loadu_si256(words.as_ptr().cast()) }
        }
        #[inline(always)]
        fn xor(self, other: Self) -> Self {
            unsafe { _mm256_xor_si256(self, other) }
        }
        #[inline(always)]
        fn and_not(self, other: Self) -> Self {
            unsafe { _mm256_andnot_si256(self, other) }
        }
        #[inline(always)]
        fn rotl<const L: i32, const R: i32>(self) -> Self {
            const { assert!(L + R == 64) };
            unsafe { _mm256_or_si256(_mm256_slli_epi64::<L>(self), _mm256_srli_epi64::<R>(self)) }
        }
        #[inline(always)]
        fn find_low32(self, want: u32) -> Option<usize> {
            unsafe {
                let low = _mm256_and_si256(self, _mm256_set1_epi64x(0xffff_ffff));
                let equal = _mm256_cmpeq_epi64(low, _mm256_set1_epi64x(want as i64));
                let bits = _mm256_movemask_pd(_mm256_castsi256_pd(equal));
                (bits != 0).then(|| bits.trailing_zeros() as usize)
            }
        }
    }
}

#[inline(always)]
pub fn permute<V: Lanes>(a: &mut [V; 25]) {
    for constant in ROUND_CONSTANTS {
        // theta
        let mut c = [a[0]; 5];
        for x in 0..5 {
            c[x] = a[x]
                .xor(a[x + 5])
                .xor(a[x + 10])
                .xor(a[x + 15])
                .xor(a[x + 20]);
        }
        let d = [
            c[4].xor(c[1].rotl::<1, 63>()),
            c[0].xor(c[2].rotl::<1, 63>()),
            c[1].xor(c[3].rotl::<1, 63>()),
            c[2].xor(c[4].rotl::<1, 63>()),
            c[3].xor(c[0].rotl::<1, 63>()),
        ];
        // rho and pi
        let b = [
            a[0].xor(d[0]),
            a[6].xor(d[1]).rotl::<44, 20>(),
            a[12].xor(d[2]).rotl::<43, 21>(),
            a[18].xor(d[3]).rotl::<21, 43>(),
            a[24].xor(d[4]).rotl::<14, 50>(),
            a[3].xor(d[3]).rotl::<28, 36>(),
            a[9].xor(d[4]).rotl::<20, 44>(),
            a[10].xor(d[0]).rotl::<3, 61>(),
            a[16].xor(d[1]).rotl::<45, 19>(),
            a[22].xor(d[2]).rotl::<61, 3>(),
            a[1].xor(d[1]).rotl::<1, 63>(),
            a[7].xor(d[2]).rotl::<6, 58>(),
            a[13].xor(d[3]).rotl::<25, 39>(),
            a[19].xor(d[4]).rotl::<8, 56>(),
            a[20].xor(d[0]).rotl::<18, 46>(),
            a[4].xor(d[4]).rotl::<27, 37>(),
            a[5].xor(d[0]).rotl::<36, 28>(),
            a[11].xor(d[1]).rotl::<10, 54>(),
            a[17].xor(d[2]).rotl::<15, 49>(),
            a[23].xor(d[3]).rotl::<56, 8>(),
            a[2].xor(d[2]).rotl::<62, 2>(),
            a[8].xor(d[3]).rotl::<55, 9>(),
            a[14].xor(d[4]).rotl::<39, 25>(),
            a[15].xor(d[0]).rotl::<41, 23>(),
            a[21].xor(d[1]).rotl::<2, 62>(),
        ];
        // chi
        for y in [0, 5, 10, 15, 20] {
            a[y] = b[y].xor(b[y + 1].and_not(b[y + 2]));
            a[y + 1] = b[y + 1].xor(b[y + 2].and_not(b[y + 3]));
            a[y + 2] = b[y + 2].xor(b[y + 3].and_not(b[y + 4]));
            a[y + 3] = b[y + 3].xor(b[y + 4].and_not(b[y]));
            a[y + 4] = b[y + 4].xor(b[y].and_not(b[y + 1]));
        }
        // iota
        a[0] = a[0].xor(V::splat(constant));
    }
}

/// Applies Keccak (not SHA-3) padding and splits the message into little-endian words.
pub fn pad(message: &[u8]) -> Vec<u64> {
    let mut bytes = message.to_vec();
    bytes.resize((message.len() / RATE + 1) * RATE, 0);
    bytes[message.len()] ^= 0x01;
    *bytes.last_mut().unwrap() ^= 0x80;
    bytes
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect()
}

pub fn keccak256(message: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    for block in pad(message).as_chunks::<RATE_WORDS>().0 {
        for (lane, word) in state.iter_mut().zip(block) {
            *lane ^= word;
        }
        permute(&mut state);
    }
    let mut digest = [0u8; 32];
    for (out, lane) in digest.as_chunks_mut().0.iter_mut().zip(state) {
        *out = lane.to_le_bytes();
    }
    digest
}

pub fn selector(signature: &str) -> u32 {
    let digest = keccak256(signature.as_bytes());
    u32::from_be_bytes(digest[..4].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(digest: [u8; 32]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn known_selectors() {
        for (signature, expected) in [
            ("transfer(address,uint256)", 0xa9059cbb),
            ("transferFrom(address,address,uint256)", 0x23b872dd),
            ("approve(address,uint256)", 0x095ea7b3),
            ("balanceOf(address)", 0x70a08231),
            ("totalSupply()", 0x18160ddd),
            ("Error(string)", 0x08c379a0),
            ("Panic(uint256)", 0x4e487b71),
        ] {
            assert_eq!(selector(signature), expected, "{signature}");
        }
    }

    #[test]
    fn digests_around_the_block_boundary() {
        // Expected values computed with pycryptodome.
        for (length, expected) in [
            (
                0,
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            ),
            (
                135,
                "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
            ),
            (
                136,
                "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
            ),
            (
                137,
                "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39",
            ),
        ] {
            assert_eq!(
                hex(keccak256(&vec![b'a'; length])),
                expected,
                "length {length}"
            );
        }
    }
}
