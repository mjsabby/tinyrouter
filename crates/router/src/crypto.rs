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
