use std::io::Write;
use std::net::Ipv4Addr;

use crate::crypto::{
    Tai64nClock, aead_open_nonce, aead_seal_nonce, blake2s128_mac, blake2s256, blake2s256_keyed,
    decode_hex_lenient, hmac_blake2s, wg_kdf3, wg_nonce, x25519_dh, x25519_public,
};
use crate::netpkt::{TCPF_SYN, build_icmp_echo, build_tcp, parse_ipv4_packet};

// Exact RFC 7693 / RFC 8439 / RFC 7748 KAT vectors matching `c-core/warpscout/src/selftest_vectors.h`.
const VEC_B2S_ABC: &str = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
const VEC_B2S_KEYED_0: &str = "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49";
const VEC_B2S_KEYED_64: &str = "8975b0577fd35566d750b362b0897a26c399136df07bababbde6203ff2954ed4";
const VEC_B2S_1000: &str = "864cc6649876b99e9f3f8519efaeb794ad1808c9af52b996583fb5a54c74a46d";
const VEC_B2S128_KEYED: &str = "52ce332b6f66b57c834579db50e08ba1";
const VEC_HMAC: &str = "856f1b248b4d5a741767b3242d3d7a3474e4c3ff1681af8bdd10d7fb6b428d1f";
const VEC_KDF_T1: &str = "1fcf29000a27f12dc0691acf0f15bf4c55199f925d65441a3c08b566fce08d13";
const VEC_KDF_T2: &str = "704818f0cdc896cc3d7fe77c61f24e33db30aa69ef63758d5cfce8d6335c1b46";
const VEC_KDF_T3: &str = "7c46c5eddb1418694b9a599d7d5842039b4fbbf946e376bf59d19847342fee80";
const VEC_AEAD_KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const VEC_AEAD_NONCE: &str = "070000004041424344454647";
const VEC_AEAD_AD: &str = "50515253c0c1c2c3c4c5c6c7";
const VEC_AEAD_PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const VEC_AEAD_CT: &str = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
const VEC_AEAD_TAG: &str = "1ae10b594f09e26a7e902ecbd0600691";
const VEC_AEAD_WG_EMPTY: &str = "0415261ecdc58836e06f6326aa343fb6";
const VEC_X_A_PRIV: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const VEC_X_B_PRIV: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const VEC_X_A_PUB: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const VEC_X_B_PUB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const VEC_X_SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

fn check_vec(out: &mut dyn Write, name: &str, got: &[u8], want_hex: &str, verbose: bool) -> usize {
    let want = decode_hex_lenient(want_hex, 512).unwrap_or_default();
    let ok = !want.is_empty() && got == want.as_slice();
    if verbose || !ok {
        let _ = writeln!(
            out,
            "selftest {name:<34} {}",
            if ok { "ok" } else { "FAIL" }
        );
    }
    usize::from(!ok)
}

/// Run the full `awgm-warpscout --selftest` suite, printing results to `out` (stderr in CLI).
/// Returns `0` if all checks pass, or the number of failures.
pub fn run_selftest(out: &mut dyn Write, verbose: bool) -> usize {
    let mut fails = 0usize;

    // BLAKE2s-256("abc"), RFC 7693 Appendix B
    let h_abc = blake2s256(b"abc");
    fails += check_vec(
        out,
        "blake2s-256(abc) rfc7693",
        &h_abc,
        VEC_B2S_ABC,
        verbose,
    );

    // Keyed BLAKE2s-256 KATs
    let mut key32 = [0u8; 32];
    let mut buf64 = [0u8; 64];
    for (i, b) in key32.iter_mut().enumerate() {
        *b = i as u8;
    }
    for (i, b) in buf64.iter_mut().enumerate() {
        *b = i as u8;
    }
    let hk0 = blake2s256_keyed(&key32, &[]);
    fails += check_vec(out, "blake2s keyed kat[0]", &hk0, VEC_B2S_KEYED_0, verbose);
    let hk64 = blake2s256_keyed(&key32, &buf64);
    fails += check_vec(
        out,
        "blake2s keyed kat[64]",
        &hk64,
        VEC_B2S_KEYED_64,
        verbose,
    );

    // Multi-block BLAKE2s-256 + BLAKE2s-128 keyed mac1 shape
    let mut big = [0u8; 1000];
    for (i, b) in big.iter_mut().enumerate() {
        *b = (i.wrapping_mul(7) & 0xff) as u8;
    }
    let h1000 = blake2s256(&big);
    fails += check_vec(
        out,
        "blake2s-256(1000 bytes)",
        &h1000,
        VEC_B2S_1000,
        verbose,
    );
    let mac128 = blake2s128_mac(&key32, &big[..116]);
    fails += check_vec(
        out,
        "blake2s-128 keyed (mac1 shape)",
        &mac128,
        VEC_B2S128_KEYED,
        verbose,
    );

    // HMAC-BLAKE2s and WireGuard KDF
    let hm = hmac_blake2s(&key32, &[b"wireguard"]);
    fails += check_vec(out, "hmac-blake2s", &hm, VEC_HMAC, verbose);
    let (t1, t2, t3) = wg_kdf3(&key32, &buf64[..32]);
    fails += check_vec(out, "wg kdf t1", &t1, VEC_KDF_T1, verbose);
    fails += check_vec(out, "wg kdf t2", &t2, VEC_KDF_T2, verbose);
    fails += check_vec(out, "wg kdf t3", &t3, VEC_KDF_T3, verbose);

    // ChaCha20-Poly1305, RFC 8439 section 2.8.2
    let aead_key: [u8; 32] = decode_hex_lenient(VEC_AEAD_KEY, 32)
        .unwrap()
        .try_into()
        .unwrap();
    let aead_nonce: [u8; 12] = decode_hex_lenient(VEC_AEAD_NONCE, 12)
        .unwrap()
        .try_into()
        .unwrap();
    let aead_ad = decode_hex_lenient(VEC_AEAD_AD, 64).unwrap();
    let mut ct_tag = vec![0u8; VEC_AEAD_PT.len() + 16];
    let seal_ok =
        aead_seal_nonce(&aead_key, &aead_nonce, VEC_AEAD_PT, &aead_ad, &mut ct_tag).is_ok();
    if !seal_ok {
        let _ = writeln!(out, "selftest chacha20poly1305 seal FAIL");
        fails += 1;
    } else {
        fails += check_vec(
            out,
            "chacha20poly1305 seal rfc8439",
            &ct_tag[..VEC_AEAD_PT.len()],
            VEC_AEAD_CT,
            verbose,
        );
        fails += check_vec(
            out,
            "chacha20poly1305 tag rfc8439",
            &ct_tag[VEC_AEAD_PT.len()..],
            VEC_AEAD_TAG,
            verbose,
        );
        let mut pt = vec![0u8; VEC_AEAD_PT.len()];
        let open_ok = aead_open_nonce(&aead_key, &aead_nonce, &ct_tag, &aead_ad, &mut pt)
            .is_ok_and(|n| n == VEC_AEAD_PT.len() && pt.as_slice() == VEC_AEAD_PT);
        if !open_ok {
            let _ = writeln!(out, "selftest chacha20poly1305 open FAIL");
            fails += 1;
        }
        ct_tag[3] ^= 1;
        if aead_open_nonce(&aead_key, &aead_nonce, &ct_tag, &aead_ad, &mut pt).is_ok() {
            let _ = writeln!(out, "selftest chacha20poly1305 forgery accepted FAIL");
            fails += 1;
        }
    }

    // WireGuard nonce layout check: counter = 0x0102030405060708, empty plaintext
    let mut wg_empty_tag = [0u8; 16];
    let _ = aead_seal_nonce(
        &aead_key,
        &wg_nonce(0x0102_0304_0506_0708),
        &[],
        &aead_ad,
        &mut wg_empty_tag,
    );
    fails += check_vec(
        out,
        "aead wg-nonce empty",
        &wg_empty_tag,
        VEC_AEAD_WG_EMPTY,
        verbose,
    );

    // X25519 RFC 7748 section 6.1
    let a_priv: [u8; 32] = decode_hex_lenient(VEC_X_A_PRIV, 32)
        .unwrap()
        .try_into()
        .unwrap();
    let b_priv: [u8; 32] = decode_hex_lenient(VEC_X_B_PRIV, 32)
        .unwrap()
        .try_into()
        .unwrap();
    let a_pub = x25519_public(&a_priv);
    let b_pub = x25519_public(&b_priv);
    fails += check_vec(
        out,
        "x25519 alice pub rfc7748",
        &a_pub,
        VEC_X_A_PUB,
        verbose,
    );
    fails += check_vec(out, "x25519 bob pub rfc7748", &b_pub, VEC_X_B_PUB, verbose);
    let s1 = x25519_dh(&a_priv, &b_pub).unwrap_or([0u8; 32]);
    let s2 = x25519_dh(&b_priv, &a_pub).unwrap_or([0u8; 32]);
    fails += check_vec(out, "x25519 shared (a) rfc7748", &s1, VEC_X_SHARED, verbose);
    fails += check_vec(out, "x25519 shared (b) rfc7748", &s2, VEC_X_SHARED, verbose);

    // TAI64N monotonicity
    let clock = Tai64nClock::new();
    let t1_tai = clock.now();
    let t2_tai = clock.now();
    let tai_ok = t2_tai > t1_tai && t1_tai[0] == 0x40;
    if verbose || !tai_ok {
        let _ = writeln!(
            out,
            "selftest {:<34} {}",
            "tai64n monotonic",
            if tai_ok { "ok" } else { "FAIL" }
        );
    }
    fails += usize::from(!tai_ok);

    // JSON parser sanity
    let sample_json = r#"{"a":[1,2,{"b":"x\u00e9\n"}],"c":true,"d":null,"e":-1.5e2}"#;
    let json_ok = serde_json::from_str::<serde_json::Value>(sample_json).is_ok_and(|v| {
        v["a"].as_array().is_some_and(|arr| arr.len() == 3)
            && v["a"][2]["b"].as_str() == Some("x\u{00e9}\n")
            && v["e"].as_f64() == Some(-150.0)
            && v["c"].as_bool() == Some(true)
    });
    if verbose || !json_ok {
        let _ = writeln!(
            out,
            "selftest {:<34} {}",
            "json parser",
            if json_ok { "ok" } else { "FAIL" }
        );
    }
    fails += usize::from(!json_ok);

    // IPv4 / ICMP / TCP checksums & corruption rejection
    let mut pkt = [0u8; 128];
    let n_tcp = build_tcp(
        &mut pkt,
        Ipv4Addr::new(172, 16, 0, 2),
        Ipv4Addr::new(104, 16, 132, 5),
        1,
        40_000,
        80,
        1000,
        0,
        TCPF_SYN,
        1200,
        &[],
    );
    let mut net_ok = parse_ipv4_packet(&pkt[..n_tcp])
        .is_some_and(|pi| pi.sport == 40_000 && pi.flags == TCPF_SYN);
    let n_icmp = build_icmp_echo(
        &mut pkt,
        Ipv4Addr::new(172, 16, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        2,
        7,
        9,
        b"hi",
    );
    net_ok = net_ok
        && parse_ipv4_packet(&pkt[..n_icmp]).is_some_and(|pi| pi.icmp_id == 7 && pi.icmp_seq == 9);
    pkt[25] ^= 1;
    net_ok = net_ok && parse_ipv4_packet(&pkt[..n_icmp]).is_none();
    if verbose || !net_ok {
        let _ = writeln!(
            out,
            "selftest {:<34} {}",
            "ipv4/icmp/tcp checksums",
            if net_ok { "ok" } else { "FAIL" }
        );
    }
    fails += usize::from(!net_ok);

    let _ = writeln!(
        out,
        "selftest: {}",
        if fails == 0 { "all passed" } else { "FAILED" }
    );
    fails
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_rfc_selftest_vectors_pass() {
        let mut out = Vec::new();
        let fails = run_selftest(&mut out, true);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(fails, 0, "selftest failed:\n{text}");
        assert!(text.contains("selftest: all passed"));
    }
}
