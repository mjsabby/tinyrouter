//! RFC 8439 AEAD. Only complete, zero-padded Poly1305 blocks are used by AEAD.

fn state(key: &[u8; 32], [counter, a, b, c]: [u32; 4]) -> [u32; 16] {
    let [k, l, m, n, o, p, q, r] = key.as_chunks::<4>().0.map_words();
    [
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, k, l, m, n, o, p, q, r, counter, a, b, c,
    ]
}

fn rounds(mut x: [u32; 16]) -> [u32; 16] {
    macro_rules! quarter {
        ($a:literal,$b:literal,$c:literal,$d:literal) => {{
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
        }};
    }
    for _ in 0..10 {
        quarter!(0, 4, 8, 12);
        quarter!(1, 5, 9, 13);
        quarter!(2, 6, 10, 14);
        quarter!(3, 7, 11, 15);
        quarter!(0, 5, 10, 15);
        quarter!(1, 6, 11, 12);
        quarter!(2, 7, 8, 13);
        quarter!(3, 4, 9, 14);
    }
    x
}

/// HChaCha20 (draft-irtf-cfrg-xchacha, section 2.2), without feed-forward.
pub fn subkey(key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
    let x = rounds(state(key, salt.as_chunks::<4>().0.map_words()));
    let words = [x[0], x[1], x[2], x[3], x[12], x[13], x[14], x[15]];
    let mut out = [0; 32];
    for (dest, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *dest = w.to_le_bytes();
    }
    out
}

fn block(key: &[u8; 32], iv: &[u8; 12], counter: u32) -> [u8; 64] {
    let [a, b, c] = iv.as_chunks::<4>().0.map_words();
    let input = state(key, [counter, a, b, c]);
    let x = rounds(input);
    let mut out = [0; 64];
    for ((dst, word), init) in out.as_chunks_mut::<4>().0.iter_mut().zip(x).zip(input) {
        *dst = word.wrapping_add(init).to_le_bytes();
    }
    out
}

trait Words {
    fn map_words<const N: usize>(&self) -> [u32; N];
}

impl Words for [[u8; 4]] {
    fn map_words<const N: usize>(&self) -> [u32; N] {
        let mut out = [0; N];
        for (word, bytes) in out.iter_mut().zip(self) {
            *word = u32::from_le_bytes(*bytes);
        }
        out
    }
}

pub fn crypt(key: &[u8; 32], iv: &[u8; 12], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(64).enumerate() {
        for (byte, mask) in chunk
            .iter_mut()
            .zip(block(key, iv, (i as u32).wrapping_add(1)))
        {
            *byte ^= mask;
        }
    }
}

const MASK: u64 = 0x3ff_ffff;

fn limbs(n: u128) -> [u64; 5] {
    [0, 26, 52, 78, 104].map(|shift| ((n >> shift) as u64) & MASK)
}

struct Poly {
    h: [u64; 5],
    r: [u64; 5],
}

impl Poly {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "26-bit radix; even 5 scaled 27x26-bit products fit in 58 bits"
    )]
    fn absorb(&mut self, bytes: [u8; 16]) {
        for (h, m) in self.h.iter_mut().zip(limbs(u128::from_le_bytes(bytes))) {
            *h += m;
        }
        self.h[4] += 1 << 24;
        let [a, b, c, d, e] = self.h;
        let [p, q, r, s, t] = self.r;
        // 2^130 = 5 (mod 2^130 - 5).
        let mut product = [
            a * p + 5 * (b * t + c * s + d * r + e * q),
            a * q + b * p + 5 * (c * t + d * s + e * r),
            a * r + b * q + c * p + 5 * (d * t + e * s),
            a * s + b * r + c * q + d * p + 5 * e * t,
            a * t + b * s + c * r + d * q + e * p,
        ];
        let mut carry = 0;
        for x in &mut product {
            *x += carry;
            carry = *x >> 26;
            *x &= MASK;
        }
        product[0] += carry * 5;
        product[1] += product[0] >> 26;
        product[0] &= MASK;
        self.h = product;
    }

    fn padded(&mut self, data: &[u8]) {
        for part in data.chunks(16) {
            let mut buf = [0; 16];
            for (a, b) in buf.iter_mut().zip(part) {
                *a = *b;
            }
            self.absorb(buf);
        }
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "carry propagation on reduced 26-bit limbs"
    )]
    fn finish(mut self, pad: u128) -> [u8; 16] {
        let mut carry = 0;
        for h in &mut self.h {
            *h += carry;
            carry = *h >> 26;
            *h &= MASK;
        }
        self.h[0] += carry * 5;
        let mut reduced = self.h;
        carry = 5;
        for g in &mut reduced {
            *g += carry;
            carry = *g >> 26;
            *g &= MASK;
        }
        // If h+5 overflowed bit 129, select h-p without branching on the key.
        let mask = 0_u64.wrapping_sub(carry);
        let mut acc = 0u128;
        for (h, g) in self.h.into_iter().zip(reduced).rev() {
            acc = (acc << 26).wrapping_add(u128::from((h & !mask) | (g & mask)));
        }
        acc.wrapping_add(pad).to_le_bytes()
    }
}

pub fn tag(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let first = block(key, iv, 0);
    let mut blocks = first
        .as_chunks::<16>()
        .0
        .iter()
        .copied()
        .map(u128::from_le_bytes);
    let r = blocks.next().unwrap_or(0) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
    let mut poly = Poly {
        h: [0; 5],
        r: limbs(r),
    };
    poly.padded(aad);
    poly.padded(ciphertext);
    poly.absorb((aad.len() as u128 | (ciphertext.len() as u128) << 64).to_le_bytes());
    poly.finish(blocks.next().unwrap_or(0))
}

/// Per-boot random numbers: one ChaCha20 block per draw under a secret seed
/// that is independent of the management key.
pub struct Rng {
    key: [u8; 32],
    counter: u64,
}

impl Rng {
    pub const fn new() -> Self {
        Self {
            key: [0; 32],
            counter: 0,
        }
    }

    pub fn seed(&mut self, seed: &[u8; 32]) {
        self.key = *seed;
        self.counter = 0;
    }

    pub fn u64(&mut self) -> u64 {
        let [a, b, c, d, e, f, g, h] = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);
        let out = block(&self.key, &[0xff, 0, 0, 0, a, b, c, d, e, f, g, h], 0);
        out.first_chunk().copied().map_or(0, u64::from_le_bytes)
    }

    pub fn u32(&mut self) -> u32 {
        self.u64() as u32
    }
}

/// SipHash-2-4 over whole 64-bit words. Table positions derived from it
/// cannot be predicted, or aimed at, without the per-boot key.
pub fn siphash<const N: usize>(key: [u64; 2], words: [u64; N]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    // The final block of an input that is a multiple of eight bytes long
    // carries only its length, modulo 256, in the top byte.
    let length = (N as u64).wrapping_mul(8) << 56;
    for m in words.into_iter().chain([length]) {
        v[3] ^= m;
        round(&mut v);
        round(&mut v);
        v[0] ^= m;
    }
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}
