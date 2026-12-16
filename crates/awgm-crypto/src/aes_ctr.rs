//! AES-256-CTR (128-bit big-endian counter) stream cipher optimized for 32-bit MIPS routers.
//!
//! On targets with hardware AES (`aarch64` with ARMv8-CE, `x86_64` with AES-NI) or when
//! `--features aws-lc` is enabled, delegates directly to `ctr::Ctr128BE<aes::Aes256>`.
//!
//! On 32-bit MIPS (`mipsel` / `mips`, e.g. Keenetic MT7621 without hardware AES), RustCrypto
//! `aes` falls back to constant-time bitsliced `fixslice32` (~250–350 cycles/byte), which
//! saturates both MT7621 cores under Telegram MTProto `obfuscated2` double-CTR relay.
//! This module provides a pure-Rust 4×1 KiB T-table AES-256-CTR implementation (the same
//! standard algorithm used by OpenSSL, Go `crypto/aes`, and Linux `aes_generic`) plus a
//! fused `apply_dual_keystream` helper that XORs two keystreams into the relay buffer in a
//! single word-wide pass. Note that T-table lookups are not constant-time against co-located
//! local cache-timing attackers; this backend is intentionally scoped to single-tenant MIPS32
//! routers for ephemeral per-connection MTProto `obfuscated2` transport keys.
//!
//! Under `#[cfg(test)]`, `TTableAes256Ctr` is always compiled and verified byte-for-byte
//! against `ctr::Ctr128BE<aes::Aes256>` on the host architecture.

use anyhow::{Result, bail};
#[cfg(not(all(target_arch = "mips", not(feature = "aws-lc"))))]
use ctr::cipher::{KeyIvInit as _, StreamCipher as _};

/// AES-256-CTR with 128-bit big-endian counter (`Ctr128BE<Aes256>`).
pub struct Aes256Ctr {
    #[cfg(all(target_arch = "mips", not(feature = "aws-lc")))]
    inner: TTableAes256Ctr,
    #[cfg(not(all(target_arch = "mips", not(feature = "aws-lc"))))]
    inner: ctr::Ctr128BE<aes::Aes256>,
}

impl std::fmt::Debug for Aes256Ctr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Aes256Ctr([REDACTED])")
    }
}

impl Aes256Ctr {
    /// Create a new AES-256-CTR instance from fixed-size key and 16-byte initial counter (IV).
    #[inline]
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        #[cfg(all(target_arch = "mips", not(feature = "aws-lc")))]
        {
            Self {
                inner: TTableAes256Ctr::new(key, iv),
            }
        }
        #[cfg(not(all(target_arch = "mips", not(feature = "aws-lc"))))]
        {
            Self {
                inner: ctr::Ctr128BE::<aes::Aes256>::new(key.into(), iv.into()),
            }
        }
    }

    /// Create a new AES-256-CTR instance from slices (key must be 32 bytes, IV must be 16 bytes).
    #[inline]
    pub fn new_from_slices(key: &[u8], iv: &[u8]) -> Result<Self> {
        let key_arr: &[u8; 32] = match key.try_into() {
            Ok(k) => k,
            Err(_) => bail!("invalid AES-256 key length: {} (expected 32)", key.len()),
        };
        let iv_arr: &[u8; 16] = match iv.try_into() {
            Ok(v) => v,
            Err(_) => bail!("invalid AES-CTR IV length: {} (expected 16)", iv.len()),
        };
        Ok(Self::new(key_arr, iv_arr))
    }

    /// XOR `buf` in-place with the next `buf.len()` bytes of AES-256-CTR keystream.
    #[inline]
    pub fn apply_keystream(&mut self, buf: &mut [u8]) {
        self.inner.apply_keystream(buf);
    }

    /// XOR `buf` in-place with both `first` and `second` keystreams (`buf[i] ^= ks1[i] ^ ks2[i]`).
    ///
    /// Semantically identical to `first.apply_keystream(buf); second.apply_keystream(buf);`.
    /// On MIPS T-table builds, fuses both keystreams into a single word-wide memory pass when
    /// both ciphers have matching partial-block offsets (always true in MTProto `obfuscated2`
    /// relays after the 64-byte handshake).
    #[inline]
    pub fn apply_dual_keystream(first: &mut Self, second: &mut Self, buf: &mut [u8]) {
        #[cfg(all(target_arch = "mips", not(feature = "aws-lc")))]
        {
            TTableAes256Ctr::apply_dual_keystream(&mut first.inner, &mut second.inner, buf);
        }
        #[cfg(not(all(target_arch = "mips", not(feature = "aws-lc"))))]
        {
            first.inner.apply_keystream(buf);
            second.inner.apply_keystream(buf);
        }
    }
}

#[cfg(any(all(target_arch = "mips", not(feature = "aws-lc")), test))]
mod ttable {
    use zeroize::Zeroize as _;

    const fn gf_mul2(x: u8) -> u8 {
        let shifted = x << 1;
        if (x & 0x80) != 0 {
            shifted ^ 0x1b
        } else {
            shifted
        }
    }

    const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
        let mut p = 0u8;
        let mut i = 0;
        while i < 8 {
            if (b & 1) != 0 {
                p ^= a;
            }
            a = gf_mul2(a);
            b >>= 1;
            i += 1;
        }
        p
    }

    const fn gf_inv(a: u8) -> u8 {
        // In GF(2^8), a^254 == a^(-1) for all non-zero a, and 0^254 == 0.
        let a2 = gf_mul(a, a);
        let a3 = gf_mul(a2, a);
        let a6 = gf_mul(a3, a3);
        let a7 = gf_mul(a6, a);
        let a14 = gf_mul(a7, a7);
        let a15 = gf_mul(a14, a);
        let a30 = gf_mul(a15, a15);
        let a31 = gf_mul(a30, a);
        let a62 = gf_mul(a31, a31);
        let a63 = gf_mul(a62, a);
        let a126 = gf_mul(a63, a63);
        let a127 = gf_mul(a126, a);
        gf_mul(a127, a127)
    }

    const fn build_sbox() -> [u8; 256] {
        let mut sbox = [0u8; 256];
        let mut i = 0usize;
        while i < 256 {
            let y = gf_inv(i as u8);
            sbox[i] = y
                ^ y.rotate_left(1)
                ^ y.rotate_left(2)
                ^ y.rotate_left(3)
                ^ y.rotate_left(4)
                ^ 0x63;
            i += 1;
        }
        sbox
    }

    const fn build_te(rot: u32) -> [u32; 256] {
        let mut te = [0u32; 256];
        let mut i = 0usize;
        while i < 256 {
            let s = SBOX[i];
            let s2 = gf_mul2(s);
            let s3 = s2 ^ s;
            let w = u32::from_be_bytes([s2, s, s, s3]);
            te[i] = w.rotate_right(rot);
            i += 1;
        }
        te
    }

    const SBOX: [u8; 256] = build_sbox();
    const TE0: [u32; 256] = build_te(0);
    const TE1: [u32; 256] = build_te(8);
    const TE2: [u32; 256] = build_te(16);
    const TE3: [u32; 256] = build_te(24);

    const RCON: [u32; 7] = [
        0x0100_0000,
        0x0200_0000,
        0x0400_0000,
        0x0800_0000,
        0x1000_0000,
        0x2000_0000,
        0x4000_0000,
    ];

    #[inline(always)]
    fn sub_word(w: u32) -> u32 {
        ((SBOX[(w >> 24) as u8 as usize] as u32) << 24)
            | ((SBOX[(w >> 16) as u8 as usize] as u32) << 16)
            | ((SBOX[(w >> 8) as u8 as usize] as u32) << 8)
            | (SBOX[w as u8 as usize] as u32)
    }

    #[inline(always)]
    pub(super) fn xor_block_words(chunk: &mut [u8; 16], k: [u32; 4]) {
        let w0 = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ k[0].to_be();
        let w1 = u32::from_ne_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) ^ k[1].to_be();
        let w2 = u32::from_ne_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]) ^ k[2].to_be();
        let w3 = u32::from_ne_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) ^ k[3].to_be();
        chunk[0..4].copy_from_slice(&w0.to_ne_bytes());
        chunk[4..8].copy_from_slice(&w1.to_ne_bytes());
        chunk[8..12].copy_from_slice(&w2.to_ne_bytes());
        chunk[12..16].copy_from_slice(&w3.to_ne_bytes());
    }

    #[inline(always)]
    pub(super) fn write_block_be(dst: &mut [u8; 16], k: [u32; 4]) {
        dst[0..4].copy_from_slice(&k[0].to_be_bytes());
        dst[4..8].copy_from_slice(&k[1].to_be_bytes());
        dst[8..12].copy_from_slice(&k[2].to_be_bytes());
        dst[12..16].copy_from_slice(&k[3].to_be_bytes());
    }

    /// T-table AES-256-CTR (128-bit big-endian counter) implementation.
    pub(super) struct TTableAes256Ctr {
        pub(super) rk: [u32; 60],
        pub(super) ctr: [u32; 4],
        pub(super) ks_buf: [u8; 16],
        pub(super) ks_pos: usize,
    }

    impl Drop for TTableAes256Ctr {
        fn drop(&mut self) {
            self.zeroize_state();
        }
    }

    impl TTableAes256Ctr {
        #[inline]
        pub(super) fn zeroize_state(&mut self) {
            self.rk.zeroize();
            self.ctr.zeroize();
            self.ks_buf.zeroize();
            self.ks_pos = 16;
        }
        pub(super) fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
            let mut rk = [0u32; 60];
            for (dst, src) in rk[..8].iter_mut().zip(key.as_chunks::<4>().0) {
                *dst = u32::from_be_bytes(*src);
            }
            for i in 8..60 {
                let mut temp = rk[i - 1];
                if (i & 7) == 0 {
                    temp = sub_word(temp.rotate_left(8)) ^ RCON[(i >> 3) - 1];
                } else if (i & 7) == 4 {
                    temp = sub_word(temp);
                }
                rk[i] = rk[i - 8] ^ temp;
            }
            let ctr = [
                u32::from_be_bytes([iv[0], iv[1], iv[2], iv[3]]),
                u32::from_be_bytes([iv[4], iv[5], iv[6], iv[7]]),
                u32::from_be_bytes([iv[8], iv[9], iv[10], iv[11]]),
                u32::from_be_bytes([iv[12], iv[13], iv[14], iv[15]]),
            ];
            Self {
                rk,
                ctr,
                ks_buf: [0u8; 16],
                ks_pos: 16,
            }
        }

        #[inline(always)]
        fn inc_ctr(&mut self) {
            let (c3, carry) = self.ctr[3].overflowing_add(1);
            self.ctr[3] = c3;
            if carry {
                let (c2, carry) = self.ctr[2].overflowing_add(1);
                self.ctr[2] = c2;
                if carry {
                    let (c1, carry) = self.ctr[1].overflowing_add(1);
                    self.ctr[1] = c1;
                    if carry {
                        self.ctr[0] = self.ctr[0].wrapping_add(1);
                    }
                }
            }
        }

        /// Encrypt the current 128-bit counter block and increment the counter.
        ///
        /// Kept out-of-line (`#[inline(never)]`) so `apply_dual_keystream` reuses a single
        /// compact ~1.5 KiB loop body in MIPS 32 KiB L1 I-cache for both ciphers.
        #[inline(never)]
        fn next_block_words(&mut self) -> [u32; 4] {
            let mut s0 = self.ctr[0] ^ self.rk[0];
            let mut s1 = self.ctr[1] ^ self.rk[1];
            let mut s2 = self.ctr[2] ^ self.rk[2];
            let mut s3 = self.ctr[3] ^ self.rk[3];
            self.inc_ctr();
            let rk = &self.rk;

            // Rounds 1..=12 (6 ping-pong pairs: s -> t -> s)
            let mut r = 4;
            while r < 52 {
                let t0 = TE0[(s0 >> 24) as u8 as usize]
                    ^ TE1[(s1 >> 16) as u8 as usize]
                    ^ TE2[(s2 >> 8) as u8 as usize]
                    ^ TE3[s3 as u8 as usize]
                    ^ rk[r];
                let t1 = TE0[(s1 >> 24) as u8 as usize]
                    ^ TE1[(s2 >> 16) as u8 as usize]
                    ^ TE2[(s3 >> 8) as u8 as usize]
                    ^ TE3[s0 as u8 as usize]
                    ^ rk[r + 1];
                let t2 = TE0[(s2 >> 24) as u8 as usize]
                    ^ TE1[(s3 >> 16) as u8 as usize]
                    ^ TE2[(s0 >> 8) as u8 as usize]
                    ^ TE3[s1 as u8 as usize]
                    ^ rk[r + 2];
                let t3 = TE0[(s3 >> 24) as u8 as usize]
                    ^ TE1[(s0 >> 16) as u8 as usize]
                    ^ TE2[(s1 >> 8) as u8 as usize]
                    ^ TE3[s2 as u8 as usize]
                    ^ rk[r + 3];

                s0 = TE0[(t0 >> 24) as u8 as usize]
                    ^ TE1[(t1 >> 16) as u8 as usize]
                    ^ TE2[(t2 >> 8) as u8 as usize]
                    ^ TE3[t3 as u8 as usize]
                    ^ rk[r + 4];
                s1 = TE0[(t1 >> 24) as u8 as usize]
                    ^ TE1[(t2 >> 16) as u8 as usize]
                    ^ TE2[(t3 >> 8) as u8 as usize]
                    ^ TE3[t0 as u8 as usize]
                    ^ rk[r + 5];
                s2 = TE0[(t2 >> 24) as u8 as usize]
                    ^ TE1[(t3 >> 16) as u8 as usize]
                    ^ TE2[(t0 >> 8) as u8 as usize]
                    ^ TE3[t1 as u8 as usize]
                    ^ rk[r + 6];
                s3 = TE0[(t3 >> 24) as u8 as usize]
                    ^ TE1[(t0 >> 16) as u8 as usize]
                    ^ TE2[(t1 >> 8) as u8 as usize]
                    ^ TE3[t2 as u8 as usize]
                    ^ rk[r + 7];

                r += 8;
            }

            // Round 13 (s -> t)
            let t0 = TE0[(s0 >> 24) as u8 as usize]
                ^ TE1[(s1 >> 16) as u8 as usize]
                ^ TE2[(s2 >> 8) as u8 as usize]
                ^ TE3[s3 as u8 as usize]
                ^ rk[52];
            let t1 = TE0[(s1 >> 24) as u8 as usize]
                ^ TE1[(s2 >> 16) as u8 as usize]
                ^ TE2[(s3 >> 8) as u8 as usize]
                ^ TE3[s0 as u8 as usize]
                ^ rk[53];
            let t2 = TE0[(s2 >> 24) as u8 as usize]
                ^ TE1[(s3 >> 16) as u8 as usize]
                ^ TE2[(s0 >> 8) as u8 as usize]
                ^ TE3[s1 as u8 as usize]
                ^ rk[54];
            let t3 = TE0[(s3 >> 24) as u8 as usize]
                ^ TE1[(s0 >> 16) as u8 as usize]
                ^ TE2[(s1 >> 8) as u8 as usize]
                ^ TE3[s2 as u8 as usize]
                ^ rk[55];

            // Round 14 (final round: SubBytes + ShiftRows + AddRoundKey, no MixColumns)
            let o0 = (((SBOX[(t0 >> 24) as u8 as usize] as u32) << 24)
                | ((SBOX[(t1 >> 16) as u8 as usize] as u32) << 16)
                | ((SBOX[(t2 >> 8) as u8 as usize] as u32) << 8)
                | (SBOX[t3 as u8 as usize] as u32))
                ^ rk[56];
            let o1 = (((SBOX[(t1 >> 24) as u8 as usize] as u32) << 24)
                | ((SBOX[(t2 >> 16) as u8 as usize] as u32) << 16)
                | ((SBOX[(t3 >> 8) as u8 as usize] as u32) << 8)
                | (SBOX[t0 as u8 as usize] as u32))
                ^ rk[57];
            let o2 = (((SBOX[(t2 >> 24) as u8 as usize] as u32) << 24)
                | ((SBOX[(t3 >> 16) as u8 as usize] as u32) << 16)
                | ((SBOX[(t0 >> 8) as u8 as usize] as u32) << 8)
                | (SBOX[t1 as u8 as usize] as u32))
                ^ rk[58];
            let o3 = (((SBOX[(t3 >> 24) as u8 as usize] as u32) << 24)
                | ((SBOX[(t0 >> 16) as u8 as usize] as u32) << 16)
                | ((SBOX[(t1 >> 8) as u8 as usize] as u32) << 8)
                | (SBOX[t2 as u8 as usize] as u32))
                ^ rk[59];

            [o0, o1, o2, o3]
        }

        pub(super) fn apply_keystream(&mut self, mut buf: &mut [u8]) {
            if buf.is_empty() {
                return;
            }
            if self.ks_pos < 16 {
                let p = self.ks_pos;
                let take = (16 - p).min(buf.len());
                for (b, &ks) in buf[..take].iter_mut().zip(&self.ks_buf[p..p + take]) {
                    *b ^= ks;
                }
                self.ks_pos = p + take;
                buf = &mut buf[take..];
                if buf.is_empty() {
                    return;
                }
            }

            let (chunks, rem) = buf.as_chunks_mut::<16>();
            for chunk in chunks {
                let k = self.next_block_words();
                xor_block_words(chunk, k);
            }

            if !rem.is_empty() {
                let k = self.next_block_words();
                write_block_be(&mut self.ks_buf, k);
                for (b, &ks) in rem.iter_mut().zip(self.ks_buf.iter()) {
                    *b ^= ks;
                }
                self.ks_pos = rem.len();
            }
        }

        pub(super) fn apply_dual_keystream(
            first: &mut Self,
            second: &mut Self,
            mut buf: &mut [u8],
        ) {
            if buf.is_empty() {
                return;
            }
            if first.ks_pos != second.ks_pos {
                first.apply_keystream(buf);
                second.apply_keystream(buf);
                return;
            }

            if first.ks_pos < 16 {
                let p = first.ks_pos;
                let take = (16 - p).min(buf.len());
                for ((b, &k1), &k2) in buf[..take]
                    .iter_mut()
                    .zip(&first.ks_buf[p..p + take])
                    .zip(&second.ks_buf[p..p + take])
                {
                    *b ^= k1 ^ k2;
                }
                first.ks_pos = p + take;
                second.ks_pos = p + take;
                buf = &mut buf[take..];
                if buf.is_empty() {
                    return;
                }
            }

            let (chunks, rem) = buf.as_chunks_mut::<16>();
            for chunk in chunks {
                let a = first.next_block_words();
                let b = second.next_block_words();
                xor_block_words(chunk, [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]);
            }

            if !rem.is_empty() {
                let a = first.next_block_words();
                let b = second.next_block_words();
                write_block_be(&mut first.ks_buf, a);
                write_block_be(&mut second.ks_buf, b);
                for ((b, &k1), &k2) in rem
                    .iter_mut()
                    .zip(first.ks_buf.iter())
                    .zip(second.ks_buf.iter())
                {
                    *b ^= k1 ^ k2;
                }
                first.ks_pos = rem.len();
                second.ks_pos = rem.len();
            }
        }
    }
}

#[cfg(any(all(target_arch = "mips", not(feature = "aws-lc")), test))]
use ttable::TTableAes256Ctr;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_arch = "mips", not(feature = "aws-lc")))]
    use ctr::cipher::{KeyIvInit as _, StreamCipher as _};

    type RefCtr = ctr::Ctr128BE<aes::Aes256>;

    #[test]
    fn nist_sp800_38a_f55_aes256_ctr_vector() {
        // NIST SP 800-38A Section F.5.5 (CTR-AES256.Encrypt)
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let iv: [u8; 16] = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let plaintext: [u8; 64] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        let expected: [u8; 64] = [
            0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
            0xd2, 0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90,
            0xca, 0xca, 0xf5, 0xc5, 0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70,
            0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d, 0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6,
            0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
        ];

        let mut tt = TTableAes256Ctr::new(&key, &iv);
        let mut out_tt = plaintext;
        tt.apply_keystream(&mut out_tt);
        assert_eq!(out_tt, expected);

        let mut wrap = Aes256Ctr::new(&key, &iv);
        let mut out_wrap = plaintext;
        wrap.apply_keystream(&mut out_wrap);
        assert_eq!(out_wrap, expected);
    }

    #[test]
    fn ttable_matches_rustcrypto_across_lengths_and_unaligned_chunks() {
        let mut key = [0u8; 32];
        let mut iv = [0u8; 16];
        for (i, b) in key.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        for (i, b) in iv.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(53).wrapping_add(0x90);
        }

        // Single-shot across lengths 0..=260 and 8192
        for len in (0..=260).chain([1023, 1024, 1448, 4096, 8192]) {
            let mut a: Vec<u8> = (0..len).map(|i| ((i * 131 + 7) & 0xff) as u8).collect();
            let mut b = a.clone();

            let mut tt = TTableAes256Ctr::new(&key, &iv);
            let mut rc = RefCtr::new((&key).into(), (&iv).into());
            tt.apply_keystream(&mut a);
            rc.apply_keystream(&mut b);
            assert_eq!(a, b, "mismatch at length {len}");
        }

        // Streaming with adversarial arbitrary chunk boundaries (including zero-len and sub-block)
        let chunk_sizes = [
            0, 1, 1, 2, 3, 5, 7, 13, 15, 16, 17, 31, 32, 33, 64, 1, 15, 0, 1448, 2896, 531, 17, 9,
            4097,
        ];
        let total: usize = chunk_sizes.iter().sum();
        let mut a: Vec<u8> = (0..total).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let mut b = a.clone();

        let mut tt = TTableAes256Ctr::new(&key, &iv);
        let mut rc = RefCtr::new((&key).into(), (&iv).into());
        let mut off = 0;
        for &sz in &chunk_sizes {
            tt.apply_keystream(&mut a[off..off + sz]);
            rc.apply_keystream(&mut b[off..off + sz]);
            off += sz;
        }
        assert_eq!(a, b);
    }

    #[test]
    fn ttable_matches_rustcrypto_across_128bit_counter_carries_and_wrap() {
        let key = [0x42u8; 32];
        let boundary_ivs: &[[u8; 16]] = &[
            // 32-bit carry (word 3 -> word 2)
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
                0xff, 0xfe,
            ],
            // 64-bit carry (word 2 -> word 1)
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xfe,
            ],
            // 96-bit carry (word 1 -> word 0)
            [
                0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xfe,
            ],
            // 128-bit full wraparound (0xffff..ffff -> 0x0000..0000)
            [
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xfe,
            ],
        ];

        for iv in boundary_ivs {
            let mut a = vec![0xA5u8; 96]; // 6 blocks: crosses boundary and continues past it
            let mut b = a.clone();

            let mut tt = TTableAes256Ctr::new(&key, iv);
            let mut rc = RefCtr::new((&key).into(), iv.into());
            tt.apply_keystream(&mut a);
            rc.apply_keystream(&mut b);
            assert_eq!(a, b, "counter carry mismatch for iv {iv:02x?}");
        }
    }

    #[test]
    fn ttable_dual_keystream_aligned_and_misaligned_matches_rustcrypto() {
        let key1 = [0x11u8; 32];
        let iv1 = [0x22u8; 16];
        let key2 = [0x33u8; 32];
        let iv2 = [0x44u8; 16];

        // Case 1: MTProto obfuscated2 flow (64-byte handshake consumed, then arbitrary TCP chunks)
        let mut tt1 = TTableAes256Ctr::new(&key1, &iv1);
        let mut tt2 = TTableAes256Ctr::new(&key2, &iv2);
        let mut rc1 = RefCtr::new((&key1).into(), (&iv1).into());
        let mut rc2 = RefCtr::new((&key2).into(), (&iv2).into());

        let mut hs_tt = [0x5Au8; 64];
        let mut hs_rc = hs_tt;
        tt1.apply_keystream(&mut hs_tt);
        rc1.apply_keystream(&mut hs_rc);
        assert_eq!(hs_tt, hs_rc);
        let mut hs2_tt = [0xA5u8; 64];
        let mut hs2_rc = hs2_tt;
        tt2.apply_keystream(&mut hs2_tt);
        rc2.apply_keystream(&mut hs2_rc);
        assert_eq!(hs2_tt, hs2_rc);

        for sz in [0, 1, 5, 11, 16, 17, 31, 64, 531, 1448, 4096, 8192, 3, 13] {
            let mut buf_tt: Vec<u8> = (0..sz).map(|i| (i as u8).wrapping_mul(29)).collect();
            let mut buf_rc = buf_tt.clone();
            TTableAes256Ctr::apply_dual_keystream(&mut tt1, &mut tt2, &mut buf_tt);
            rc1.apply_keystream(&mut buf_rc);
            rc2.apply_keystream(&mut buf_rc);
            assert_eq!(buf_tt, buf_rc, "aligned dual mismatch at sz={sz}");
        }

        // Case 2: Misaligned partial-block positions (first.ks_pos != second.ks_pos)
        let mut tt1 = TTableAes256Ctr::new(&key1, &iv1);
        let mut tt2 = TTableAes256Ctr::new(&key2, &iv2);
        let mut rc1 = RefCtr::new((&key1).into(), (&iv1).into());
        let mut rc2 = RefCtr::new((&key2).into(), (&iv2).into());

        let mut p1_tt = [0u8; 5];
        let mut p1_rc = [0u8; 5];
        tt1.apply_keystream(&mut p1_tt);
        rc1.apply_keystream(&mut p1_rc);
        let mut p2_tt = [0u8; 11];
        let mut p2_rc = [0u8; 11];
        tt2.apply_keystream(&mut p2_tt);
        rc2.apply_keystream(&mut p2_rc);

        for sz in [0, 1, 4, 12, 16, 33, 513] {
            let mut buf_tt: Vec<u8> = (0..sz).map(|i| (i as u8).wrapping_mul(41)).collect();
            let mut buf_rc = buf_tt.clone();
            TTableAes256Ctr::apply_dual_keystream(&mut tt1, &mut tt2, &mut buf_tt);
            rc1.apply_keystream(&mut buf_rc);
            rc2.apply_keystream(&mut buf_rc);
            assert_eq!(buf_tt, buf_rc, "misaligned dual mismatch at sz={sz}");
        }
    }

    #[test]
    fn wrapper_slice_validation_and_debug_redaction() {
        assert!(Aes256Ctr::new_from_slices(&[0u8; 16], &[0u8; 16]).is_err());
        assert!(Aes256Ctr::new_from_slices(&[0u8; 32], &[0u8; 12]).is_err());
        let mut c1 = Aes256Ctr::new_from_slices(&[0x12u8; 32], &[0x34u8; 16]).unwrap();
        let mut c2 = Aes256Ctr::new_from_slices(&[0x56u8; 32], &[0x78u8; 16]).unwrap();
        assert_eq!(format!("{c1:?}"), "Aes256Ctr([REDACTED])");

        let mut buf = [0x99u8; 100];
        let mut expected = buf;
        Aes256Ctr::apply_dual_keystream(&mut c1, &mut c2, &mut buf);
        let mut r1 = RefCtr::new((&[0x12u8; 32]).into(), (&[0x34u8; 16]).into());
        let mut r2 = RefCtr::new((&[0x56u8; 32]).into(), (&[0x78u8; 16]).into());
        r1.apply_keystream(&mut expected);
        r2.apply_keystream(&mut expected);
        assert_eq!(buf, expected);
    }

    #[test]
    fn fips197_appendix_c3_aes256_single_block_kat() {
        // FIPS-197 Appendix C.3 (AES-256 ECB encrypt on a single 16-byte block).
        // With plaintext == [0; 16], CTR mode outputs AES_K(iv) directly.
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let iv: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let mut tt = TTableAes256Ctr::new(&key, &iv);
        let mut out = [0u8; 16];
        tt.apply_keystream(&mut out);
        assert_eq!(out, expected_ct);
    }

    #[test]
    fn xor_block_words_matches_bytewise_write_block_be() {
        let keys: &[[u32; 4]] = &[
            [0x0123_4567, 0x89ab_cdef, 0xfedc_ba98, 0x7654_3210],
            [0xffff_0000, 0x00ff_00ff, 0xa55a_3cc3, 0x1357_9bdf],
        ];
        for &k in keys {
            let mut ks_bytes = [0u8; 16];
            ttable::write_block_be(&mut ks_bytes, k);

            let input: [u8; 16] =
                core::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3));
            let mut got = input;
            ttable::xor_block_words(&mut got, k);

            let mut expected = input;
            for (b, &ks) in expected.iter_mut().zip(ks_bytes.iter()) {
                *b ^= ks;
            }
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn ttable_unaligned_slice_offsets_and_dual_boundary_transitions() {
        let key1 = [0x61u8; 32];
        let iv1 = [0x72u8; 16];
        let key2 = [0x83u8; 32];
        let iv2 = [0x94u8; 16];

        // Exercise every pointer alignment offset 1..16 (covering ptr % 4 == 1, 2, 3) on both
        // single-cipher and dual-cipher paths, verifying guard bytes remain untouched.
        for offset in 1..16usize {
            let len = 85usize; // > 5 blocks + partial tail
            let guard = 0xCCu8;
            let mut buf_s = vec![guard; offset + len + 7];
            for (i, b) in buf_s[offset..offset + len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(23).wrapping_add(offset as u8);
            }
            let mut ref_s = buf_s.clone();

            let mut tt = TTableAes256Ctr::new(&key1, &iv1);
            let mut rc = RefCtr::new((&key1).into(), (&iv1).into());
            tt.apply_keystream(&mut buf_s[offset..offset + len]);
            rc.apply_keystream(&mut ref_s[offset..offset + len]);
            assert_eq!(buf_s, ref_s, "single unaligned offset={offset}");
            assert!(buf_s[..offset].iter().all(|&b| b == guard));
            assert!(buf_s[offset + len..].iter().all(|&b| b == guard));

            let mut buf_d = vec![guard; offset + len + 7];
            for (i, b) in buf_d[offset..offset + len].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(offset as u8);
            }
            let mut ref_d = buf_d.clone();

            let mut tt1 = TTableAes256Ctr::new(&key1, &iv1);
            let mut tt2 = TTableAes256Ctr::new(&key2, &iv2);
            let mut rc1 = RefCtr::new((&key1).into(), (&iv1).into());
            let mut rc2 = RefCtr::new((&key2).into(), (&iv2).into());
            TTableAes256Ctr::apply_dual_keystream(
                &mut tt1,
                &mut tt2,
                &mut buf_d[offset..offset + len],
            );
            rc1.apply_keystream(&mut ref_d[offset..offset + len]);
            rc2.apply_keystream(&mut ref_d[offset..offset + len]);
            assert_eq!(buf_d, ref_d, "dual unaligned offset={offset}");
            assert!(buf_d[..offset].iter().all(|&b| b == guard));
            assert!(buf_d[offset + len..].iter().all(|&b| b == guard));
        }

        // Exact ks_buf exhaustion (5 -> 11 -> 32), partial-drain with zero remainder (5 -> 43 -> 16),
        // and independent single-cipher reads immediately after leaving ks_pos < 16 via dual.
        let mut tt1 = TTableAes256Ctr::new(&key1, &iv1);
        let mut tt2 = TTableAes256Ctr::new(&key2, &iv2);
        let mut rc1 = RefCtr::new((&key1).into(), (&iv1).into());
        let mut rc2 = RefCtr::new((&key2).into(), (&iv2).into());

        for sz in [5usize, 11, 32, 5, 43, 16, 7] {
            let mut a: Vec<u8> = (0..sz).map(|i| (i as u8).wrapping_mul(19)).collect();
            let mut b = a.clone();
            TTableAes256Ctr::apply_dual_keystream(&mut tt1, &mut tt2, &mut a);
            rc1.apply_keystream(&mut b);
            rc2.apply_keystream(&mut b);
            assert_eq!(a, b, "dual boundary transition sz={sz}");
        }
        assert_eq!(tt1.ks_pos, 7);
        assert_eq!(tt2.ks_pos, 7);

        // Now diverge: use tt1 and tt2 independently while both hold buffered partial-block bytes.
        let mut solo1 = vec![0x55u8; 25];
        let mut solo1_ref = solo1.clone();
        tt1.apply_keystream(&mut solo1);
        rc1.apply_keystream(&mut solo1_ref);
        assert_eq!(solo1, solo1_ref);

        let mut solo2 = vec![0xAAu8; 30];
        let mut solo2_ref = solo2.clone();
        tt2.apply_keystream(&mut solo2);
        rc2.apply_keystream(&mut solo2_ref);
        assert_eq!(solo2, solo2_ref);
    }

    #[test]
    fn ttable_zeroize_state_scrubs_key_schedule_counter_and_buffer() {
        let key = [0xABu8; 32];
        let iv = [0xCDu8; 16];
        let mut tt = TTableAes256Ctr::new(&key, &iv);
        let mut partial = [0x11u8; 7];
        tt.apply_keystream(&mut partial);
        assert_eq!(tt.ks_pos, 7);
        assert!(tt.rk.iter().any(|&w| w != 0));
        assert!(tt.ctr.iter().any(|&w| w != 0));
        assert!(tt.ks_buf.iter().any(|&b| b != 0));

        tt.zeroize_state();
        assert_eq!(tt.rk, [0u32; 60]);
        assert_eq!(tt.ctr, [0u32; 4]);
        assert_eq!(tt.ks_buf, [0u8; 16]);
        assert_eq!(tt.ks_pos, 16);
    }
}
