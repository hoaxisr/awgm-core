//! Pure-Rust Proton SRP-6a (versions 3 & 4) authentication math.
//!
//! Matches `ProtonMail/go-srp` wire representation:
//! - 2048-bit little-endian integer encoding (`Modulus`, `ClientEphemeral`, `ServerEphemeral`, `S`)
//! - `expand_hash(data) = SHA512(data||0) || SHA512(data||1) || SHA512(data||2) || SHA512(data||3)`
//! - Password stretching via OpenBSD `$2y$10$` bcrypt with `salt || "proton"`
//! - Constant-time verification of `ServerProof`

use std::cmp::Ordering;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::bcrypt::{bcrypt_2y_hash, bcrypt_base64_decode_salt, bcrypt_base64_encode};

const SRP_BYTE_LEN: usize = 256; // 2048 bits

/// Computed SRP-6a client exchange payloads ready to submit to `POST /auth/v4`.
#[derive(Clone)]
pub struct SrpProofs {
    /// Base64-encoded 256-byte little-endian `ClientEphemeral` (`A`).
    pub client_ephemeral_b64: String,
    /// Base64-encoded 256-byte `ClientProof` (`M1 = expand_hash(A || B || S)`).
    pub client_proof_b64: String,
    /// Raw 256-byte `ExpectedServerProof` (`M2 = expand_hash(A || M1 || S)`), zeroized on drop.
    expected_server_proof: Zeroizing<Vec<u8>>,
}

impl SrpProofs {
    /// Verifies the base64 `ServerProof` returned by `POST /auth/v4` in constant time.
    pub fn verify_server_proof(&self, server_proof_b64: &str) -> Result<()> {
        let actual = base64::engine::general_purpose::STANDARD
            .decode(server_proof_b64.trim().as_bytes())
            .context("invalid base64 in Proton SRP ServerProof")?;
        if actual.len() != self.expected_server_proof.len()
            || !bool::from(actual.ct_eq(&self.expected_server_proof))
        {
            bail!("Proton SRP ServerProof mismatch (possible MITM or corrupted auth response)");
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn expected_server_proof_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(&*self.expected_server_proof)
    }
}

/// Extracts the base64 modulus body from Proton's OpenPGP clearsigned `Modulus` message.
pub fn extract_clearsigned_modulus(signed: &str) -> Result<Vec<u8>> {
    let normalized = signed.replace("\r\n", "\n");
    let begin = "-----BEGIN PGP SIGNED MESSAGE-----";
    let sig_begin = "-----BEGIN PGP SIGNATURE-----";
    let sig_end = "-----END PGP SIGNATURE-----";

    let start_hdr = normalized
        .find(begin)
        .ok_or_else(|| anyhow::anyhow!("Proton SRP modulus missing PGP SIGNED MESSAGE header"))?;
    let after_hdr = &normalized[start_hdr + begin.len()..];
    let blank_line = after_hdr
        .find("\n\n")
        .ok_or_else(|| anyhow::anyhow!("Proton SRP modulus missing header separator blank line"))?;
    let body_start = &after_hdr[blank_line + 2..];
    let sig_idx = body_start
        .find(sig_begin)
        .ok_or_else(|| anyhow::anyhow!("Proton SRP modulus missing PGP SIGNATURE block"))?;
    let end_idx = body_start[sig_idx..]
        .find(sig_end)
        .ok_or_else(|| anyhow::anyhow!("Proton SRP modulus missing END PGP SIGNATURE footer"))?;
    let trailing = body_start[sig_idx + end_idx + sig_end.len()..].trim();
    if !trailing.is_empty() {
        bail!("Proton SRP modulus contains unexpected trailing data after PGP signature");
    }

    let b64_body: String = body_start[..sig_idx]
        .lines()
        .map(|l| l.strip_prefix("- ").unwrap_or(l).trim())
        .collect();
    if b64_body.is_empty() {
        bail!("Proton SRP modulus payload is empty");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64_body.as_bytes())
        .context("invalid base64 in Proton SRP modulus")?;
    if decoded.len() != SRP_BYTE_LEN {
        bail!(
            "unexpected Proton SRP modulus length {} bytes (expected {SRP_BYTE_LEN})",
            decoded.len()
        );
    }
    Ok(decoded)
}

/// Proton's 2048-bit `expandHash`: `SHA512(data||0) || SHA512(data||1) || SHA512(data||2) || SHA512(data||3)`.
pub(crate) fn expand_hash(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SRP_BYTE_LEN);
    for idx in 0u8..4u8 {
        let mut h = Sha512::new();
        h.update(data);
        h.update([idx]);
        out.extend_from_slice(&h.finalize());
    }
    out
}

/// Proton SRP version 3 / 4 password hashing (`bcrypt($2y$10$, salt||"proton")` + `expandHash(crypted||modulus)`).
pub(crate) fn hash_password_v4(
    password: &[u8],
    salt_b64: &str,
    modulus_le: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw_salt = base64::engine::general_purpose::STANDARD
        .decode(salt_b64.trim().as_bytes())
        .context("invalid base64 in Proton SRP Salt")?;
    raw_salt.extend_from_slice(b"proton");
    if raw_salt.len() < 16 {
        bail!(
            "Proton SRP salt + 'proton' shorter than 16 bytes (got {})",
            raw_salt.len()
        );
    }
    // Mirror `go-srp`: encode `(salt || "proton")` with bcrypt-base64 and take the 22-char salt.
    let encoded_salt = bcrypt_base64_encode(&raw_salt[..16]);
    let salt_16 = bcrypt_base64_decode_salt(&encoded_salt[..22])?;
    let crypted = Zeroizing::new(bcrypt_2y_hash(password, 10, &salt_16)?);

    let mut expand_in = Zeroizing::new(Vec::with_capacity(crypted.len() + modulus_le.len()));
    expand_in.extend_from_slice(crypted.as_bytes());
    expand_in.extend_from_slice(modulus_le);
    Ok(Zeroizing::new(expand_hash(&expand_in)))
}

/// Computes Proton SRP-6a proofs using fresh OS CSPRNG client secret `a`.
pub fn compute_srp_proofs(
    srp_version: u8,
    password: &[u8],
    salt_b64: &str,
    modulus_pgp: &str,
    server_ephemeral_b64: &str,
) -> Result<SrpProofs> {
    if !matches!(srp_version, 3 | 4) {
        bail!("unsupported Proton SRP version {srp_version} (expected 3 or 4)");
    }
    let modulus_le = extract_clearsigned_modulus(modulus_pgp)?;
    let n = BigUint::from_le_bytes(&modulus_le);
    let one = BigUint::from_u64(1);
    let n_minus_1 = n.sub(&one);

    // Draw uniformly random 2048-bit client secret `a` in `2..N-1` (looping on negligible bias).
    let mut secret_bytes = Zeroizing::new([0u8; SRP_BYTE_LEN]);
    for _ in 0..32 {
        OsRng.fill_bytes(&mut *secret_bytes);
        let candidate = BigUint::from_be_bytes(&*secret_bytes);
        if candidate > one && candidate < n_minus_1 {
            return compute_srp_proofs_with_secret(
                srp_version,
                password,
                salt_b64,
                modulus_pgp,
                server_ephemeral_b64,
                &*secret_bytes,
            );
        }
    }
    bail!("failed to generate valid SRP client secret")
}

/// Deterministic SRP-6a proof computation given an explicit big-endian client secret `a` (for test vectors).
pub(crate) fn compute_srp_proofs_with_secret(
    srp_version: u8,
    password: &[u8],
    salt_b64: &str,
    modulus_pgp: &str,
    server_ephemeral_b64: &str,
    client_secret_be: &[u8],
) -> Result<SrpProofs> {
    if !matches!(srp_version, 3 | 4) {
        bail!("unsupported Proton SRP version {srp_version} (expected 3 or 4)");
    }
    let modulus_le = extract_clearsigned_modulus(modulus_pgp)?;
    let server_ephemeral_le = base64::engine::general_purpose::STANDARD
        .decode(server_ephemeral_b64.trim().as_bytes())
        .context("invalid base64 in Proton SRP ServerEphemeral")?;
    if server_ephemeral_le.len() != SRP_BYTE_LEN {
        bail!(
            "unexpected Proton SRP ServerEphemeral length {} (expected {SRP_BYTE_LEN})",
            server_ephemeral_le.len()
        );
    }

    let n = BigUint::from_le_bytes(&modulus_le);
    if n.bit_len() != SRP_BYTE_LEN * 8 || !n.is_odd() {
        bail!("invalid Proton SRP 2048-bit modulus");
    }
    let zero = BigUint::zero();
    let one = BigUint::from_u64(1);
    let g = BigUint::from_u64(2);
    let n_minus_1 = n.sub(&one);

    let b_int = BigUint::from_le_bytes(&server_ephemeral_le);
    if b_int == zero || b_int.rem_simple(&n) == zero || b_int >= n {
        bail!("invalid Proton SRP ServerEphemeral (zero or >= N)");
    }

    let a_int = BigUint::from_be_bytes(client_secret_be);
    if a_int <= one || a_int >= n_minus_1 {
        bail!("invalid Proton SRP client secret out of bounds");
    }

    let reducer_n = BarrettReducer::new(&n);
    let reducer_nm1 = BarrettReducer::new(&n_minus_1);

    // k = expandHash(fromInt(g) || fromInt(N)) mod N
    let mut k_in = Vec::with_capacity(SRP_BYTE_LEN * 2);
    k_in.extend_from_slice(&g.to_le_bytes_fixed(SRP_BYTE_LEN));
    k_in.extend_from_slice(&modulus_le);
    let k = reducer_n.reduce(&BigUint::from_le_bytes(&expand_hash(&k_in)));
    if k <= one || k >= n_minus_1 {
        bail!("Proton SRP multiplier k out of bounds");
    }

    // A = g^a mod N
    let a_pub = reducer_n.mod_pow(&g, &a_int);
    if a_pub == zero {
        bail!("Proton SRP ClientEphemeral A is zero");
    }
    let client_ephemeral_le = a_pub.to_le_bytes_fixed(SRP_BYTE_LEN);

    // u = expandHash(A || B)
    let mut u_in = Vec::with_capacity(SRP_BYTE_LEN * 2);
    u_in.extend_from_slice(&client_ephemeral_le);
    u_in.extend_from_slice(&server_ephemeral_le);
    let u = BigUint::from_le_bytes(&expand_hash(&u_in));
    if u == zero {
        bail!("Proton SRP scrambling parameter u is zero");
    }

    // x = toInt(hashPasswordVersion3(password, salt, modulus))
    let hashed_pw_le = hash_password_v4(password, salt_b64, &modulus_le)?;
    let x = BigUint::from_le_bytes(&hashed_pw_le);

    // base = (B - (k * g^x mod N)) mod N
    let gx = reducer_n.mod_pow(&g, &x);
    let kgx = reducer_n.mod_mul(&k, &gx);
    let base = if b_int >= kgx {
        b_int.sub(&kgx)
    } else {
        b_int.add(&n).sub(&kgx)
    };

    // exp = (u * x + a) mod (N - 1)
    let u_mod = u.rem_simple(&n_minus_1);
    let x_mod = x.rem_simple(&n_minus_1);
    let ux = reducer_nm1.mod_mul(&u_mod, &x_mod);
    let mut exp = ux.add(&a_int);
    if exp >= n_minus_1 {
        exp = exp.sub(&n_minus_1);
    }

    // S = base^exp mod N
    let shared_int = reducer_n.mod_pow(&base, &exp);
    let shared_le = Zeroizing::new(shared_int.to_le_bytes_fixed(SRP_BYTE_LEN));

    // ClientProof M1 = expandHash(A || B || S)
    let mut m1_in = Zeroizing::new(Vec::with_capacity(SRP_BYTE_LEN * 3));
    m1_in.extend_from_slice(&client_ephemeral_le);
    m1_in.extend_from_slice(&server_ephemeral_le);
    m1_in.extend_from_slice(&shared_le);
    let client_proof = expand_hash(&m1_in);

    // ExpectedServerProof M2 = expandHash(A || M1 || S)
    let mut m2_in = Zeroizing::new(Vec::with_capacity(SRP_BYTE_LEN * 3));
    m2_in.extend_from_slice(&client_ephemeral_le);
    m2_in.extend_from_slice(&client_proof);
    m2_in.extend_from_slice(&shared_le);
    let expected_server_proof = Zeroizing::new(expand_hash(&m2_in));

    Ok(SrpProofs {
        client_ephemeral_b64: base64::engine::general_purpose::STANDARD
            .encode(&client_ephemeral_le),
        client_proof_b64: base64::engine::general_purpose::STANDARD.encode(&client_proof),
        expected_server_proof,
    })
}

// ---- Pure-Rust Multi-Precision Unsigned Integer + Barrett Modular Reduction ----

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    /// Little-endian base-2^32 limbs with no trailing zeros.
    limbs: Vec<u32>,
}

impl Drop for BigUint {
    fn drop(&mut self) {
        self.limbs.zeroize();
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                match a.cmp(b) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            Ordering::Equal
        })
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(v: u64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi == 0 {
            Self { limbs: vec![lo] }
        } else {
            Self {
                limbs: vec![lo, hi],
            }
        }
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        for chunk in bytes.chunks(4) {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            limbs.push(u32::from_le_bytes(b));
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut le = bytes.to_vec();
        le.reverse();
        let out = Self::from_le_bytes(&le);
        le.zeroize();
        out
    }

    fn to_le_bytes_fixed(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (idx, &limb) in self.limbs.iter().enumerate() {
            let off = idx * 4;
            if off >= len {
                break;
            }
            let bytes = limb.to_le_bytes();
            let take = (len - off).min(4);
            out[off..off + take].copy_from_slice(&bytes[..take]);
        }
        out
    }

    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&w| (w & 1) == 1)
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn get_bit(&self, bit: usize) -> bool {
        let limb_idx = bit / 32;
        let bit_idx = bit % 32;
        self.limbs
            .get(limb_idx)
            .is_some_and(|&w| ((w >> bit_idx) & 1) == 1)
    }

    fn set_bit(&mut self, bit: usize) {
        let limb_idx = bit / 32;
        let bit_idx = bit % 32;
        if self.limbs.len() <= limb_idx {
            self.limbs.resize(limb_idx + 1, 0);
        }
        self.limbs[limb_idx] |= 1u32 << bit_idx;
    }

    fn add(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry = 0u64;
        for i in 0..max_len {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    /// Computes `self - other` assuming `self >= other`.
    fn sub(&self, other: &Self) -> Self {
        debug_assert!(self >= other);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul(&self, other: &Self) -> Self {
        if self.limbs.is_empty() || other.limbs.is_empty() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            let a64 = u64::from(a);
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = a64 * u64::from(b) + u64::from(out[i + j]) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn shr_limbs(&self, shift: usize) -> Self {
        if shift >= self.limbs.len() {
            return Self::zero();
        }
        Self {
            limbs: self.limbs[shift..].to_vec(),
        }
    }

    fn low_limbs(&self, count: usize) -> Self {
        let take = self.limbs.len().min(count);
        let mut res = Self {
            limbs: self.limbs[..take].to_vec(),
        };
        res.trim();
        res
    }

    fn shl1_in_place(&mut self) {
        let mut carry = 0u32;
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    /// Exact binary long division returning `(quotient, remainder)`.
    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        debug_assert!(!divisor.limbs.is_empty());
        if self < divisor {
            return (Self::zero(), self.clone());
        }
        let mut q = Self::zero();
        let mut r = Self::zero();
        for bit in (0..self.bit_len()).rev() {
            r.shl1_in_place();
            if self.get_bit(bit) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if r >= *divisor {
                r = r.sub(divisor);
                q.set_bit(bit);
            }
        }
        q.trim();
        r.trim();
        (q, r)
    }

    fn rem_simple(&self, divisor: &Self) -> Self {
        self.div_rem(divisor).1
    }
}

/// Precomputed Barrett reducer (`mu = floor(2^(64*k) / m)`) for fast 2048-bit modular exponentiation.
struct BarrettReducer {
    m: BigUint,
    k: usize,
    mu: BigUint,
    b_k_plus_1: BigUint,
}

impl BarrettReducer {
    fn new(modulus: &BigUint) -> Self {
        let k = modulus.limbs.len();
        let mut b2k = vec![0u32; 2 * k + 1];
        b2k[2 * k] = 1;
        let b2k_int = BigUint { limbs: b2k };
        let (mu, _) = b2k_int.div_rem(modulus);

        let mut bkp1 = vec![0u32; k + 2];
        bkp1[k + 1] = 1;
        Self {
            m: modulus.clone(),
            k,
            mu,
            b_k_plus_1: BigUint { limbs: bkp1 },
        }
    }

    fn reduce(&self, x: &BigUint) -> BigUint {
        if x < &self.m {
            return x.clone();
        }
        if x.limbs.len() > 2 * self.k {
            return x.rem_simple(&self.m);
        }
        let q1 = x.shr_limbs(self.k - 1);
        let q2 = q1.mul(&self.mu);
        let q3 = q2.shr_limbs(self.k + 1);
        let r1 = x.low_limbs(self.k + 1);
        let r2 = q3.mul(&self.m).low_limbs(self.k + 1);
        let mut r = if r1 >= r2 {
            r1.sub(&r2)
        } else {
            r1.add(&self.b_k_plus_1).sub(&r2)
        };
        while r >= self.m {
            r = r.sub(&self.m);
        }
        r
    }

    fn mod_mul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        let prod = a.mul(b);
        self.reduce(&prod)
    }

    fn mod_pow(&self, base: &BigUint, exp: &BigUint) -> BigUint {
        let mut result = BigUint::from_u64(1);
        let mut cur = self.reduce(base);
        for bit in 0..exp.bit_len() {
            if exp.get_bit(bit) {
                result = self.mod_mul(&result, &cur);
            }
            cur = self.mod_mul(&cur, &cur);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFICIAL_SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";
    const OFFICIAL_SERVER_EPHEMERAL: &str = "l13IQSVFBEV0ZZREuRQ4ZgP6OpGiIfIjbSDYQG3Yp39FkT2B/k3n1ZhwqrAdy+qvPPFq/le0b7UDtayoX4aOTJihoRvifas8Hr3icd9nAHqd0TUBbkZkT6Iy6UpzmirCXQtEhvGQIdOLuwvy+vZWh24G2ahBM75dAqwkP961EJMh67/I5PA5hJdQZjdPT5luCyVa7BS1d9ZdmuR0/VCjUOdJbYjgtIH7BQoZs+KacjhUN8gybu+fsycvTK3eC+9mCN2Y6GdsuCMuR3pFB0RF9eKae7cA6RbJfF1bjm0nNfWLXzgKguKBOeF3GEAsnCgK68q82/pq9etiUDizUlUBcA==";
    const OFFICIAL_CLIENT_PROOF: &str = "Qb+1+jEqHRqpJ3nEJX2FEj0kXgCIWHngO0eT4R2Idkwke/ceCIUmQa0RfTYU53ybO1AVergtb7N0W/3bathdHT9FAHhy0vDGQDg/yPnuUneqV76NuU+pQHnO83gcjmZjDq/zvRRSD7dtIORRK97xhdR9W9bG5XRGr2c9Zev40YVcXgUiNUG/0zHSKQfEhUpMKxdauKtGC+dZnZzU6xaU0qvulYEsraawurRf0b1VXwohM6KE52Fj5xlS2FWZ3Mg0WIOC5KW5ziI6QirEUDK2pH/Rxvu4HcW9aMuppUmHk9Bm6kdg99o3vl0G7OgmEI7y6iyEYmXqH44XGORJ2sDMxQ==";
    const OFFICIAL_SERVER_PROOF: &str = "SLCSIClioSAtozauZZzcJuVPyY+MjnxfJSgEe9y6RafgjlPqnhQTZclRKPGsEhxVyWan7PIzhL+frPyZNaE1QaV5zbqz1yf9RXpGyTjZwU3FuVCJpkhp6iiCK3Wd2SemxawFXC06dgAdJ7I3HKvfkXeMANOUUh5ofjnJtXg42OGp4x1lKoFcH+IbB/CvRNQCmRTyhOiBJmZyUFwxHXLT/h+PlD0XSehcyybIIBIsscQ7ZPVPxQw4BqlqoYzTjjXPJxLxeQUQm2g9bPzT+izuR0VOPDtjt+dXrWny90k2nzS0Bs2YvNIqbJn1aQwFZr42p/O1I9n5S3mYtMgGk/7b1g==";
    const OFFICIAL_CLIENT_SECRET_HEX: &str = "538c7f96b164bf1b97bb9f4bb472e89f5b1484f25209c9d9343e92ba09dd9d52dfd79b4d76429b617a0c9f9f0d3ba55b0cc0d6144c888535841acbe0709b0758083f61d375bc02b41df4f91929e18fda9e6f82e54e748e81e79e4bbd6fe34cdcba843ee8d63e8c4ffe1cebea546d8fac13dd1aac04ce2ea2877c5579cfa2c78e1b0bafae881b82a751108a42ed3c903caa43465a78620616978aed0ce3c6c4f3ae7bc3e0495b5712fefdbe0c102887e100dacd2d885f692cb607da00a11c1c7071e796a2dc2dc25a5b74b2e129705e273f05c92326828e2b056e3817658e1061498947fdf344410ed4c116023fa8e3576b6fed27ff8974bac0cafd9ad05692b1";

    #[test]
    fn matches_official_proton_go_srp_v4_test_vector_bit_for_bit() {
        let secret = hex::decode(OFFICIAL_CLIENT_SECRET_HEX).unwrap();
        let proofs = compute_srp_proofs_with_secret(
            4,
            b"abc123",
            "yKlc5/CvObfoiw==",
            OFFICIAL_SIGNED_MODULUS,
            OFFICIAL_SERVER_EPHEMERAL,
            &secret,
        )
        .unwrap();

        assert_eq!(proofs.client_proof_b64, OFFICIAL_CLIENT_PROOF);
        assert_eq!(proofs.expected_server_proof_b64(), OFFICIAL_SERVER_PROOF);
        assert!(proofs.verify_server_proof(OFFICIAL_SERVER_PROOF).is_ok());

        // Tampered server proof must fail verification
        let mut bad = OFFICIAL_SERVER_PROOF.to_string();
        bad.replace_range(0..1, "A");
        assert!(proofs.verify_server_proof(&bad).is_err());
    }

    #[test]
    fn rejects_trailing_data_after_clearsigned_modulus() {
        let bad = format!("{OFFICIAL_SIGNED_MODULUS}trailing");
        assert!(extract_clearsigned_modulus(&bad).is_err());
    }
}
