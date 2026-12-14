//! Curated Ed25519 cryptographic test vector suites for differential testing.
//!
//! Sources (checked into `vectors/`):
//! - `wycheproof_ed25519_test.json`: C2SP/Wycheproof v1 (Apache-2.0),
//!   `https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/ed25519_test.json`
//! - `taming_many_eddsas.json`: Chalkias, Garillot, Nikolaenko (2020),
//!   "Taming the Many EdDSAs", `novifinancial/ed25519-speccheck` (Apache-2.0),
//!   `https://github.com/novifinancial/ed25519-speccheck/blob/master/cases.json`
//! - `cctv_ed25519vectors.json`: C2SP CCTV Ed25519 edge-case matrix,
//!   `https://github.com/C2SP/CCTV/blob/main/ed25519/ed25519vectors.json`
//!   (vector #5 is the malleable-signature vector used in Agave's own
//!   `agave-precompiles/src/ed25519.rs` test suite).
//!   Copyright 2019 Google LLC, Copyright 2022 Filippo Valsorda. BSD-3-Clause;
//!   redistributed under the terms in
//!   `https://github.com/C2SP/CCTV/blob/main/ed25519/LICENSE`.

use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::Value;

/// One labeled Ed25519 test input.
#[derive(Debug, Clone)]
pub struct TestVector {
    pub suite: &'static str,
    pub id: String,
    pub note: String,
    pub pk: [u8; 32],
    pub msg: Vec<u8>,
    pub sig: [u8; 64],
}

/// Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
/// (little-endian).
pub const ED25519_ORDER_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Canonical encodings of the 8-torsion subgroup E[8] (from curve25519-dalek).
pub const EIGHT_TORSION: [[u8; 32]; 8] = [
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ], // (0, 1), order 1 (identity)
    [
        199, 23, 106, 112, 61, 77, 216, 79, 186, 60, 11, 118, 13, 16, 103, 15, 42, 32, 83, 250, 44,
        57, 204, 198, 78, 199, 253, 119, 146, 172, 3, 122,
    ], // order 8
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 128,
    ], // order 4
    [
        38, 232, 149, 143, 194, 178, 39, 176, 69, 195, 244, 137, 242, 239, 152, 240, 213, 223, 172,
        5, 211, 198, 51, 57, 177, 56, 2, 136, 109, 83, 252, 5,
    ], // order 8
    [
        236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ], // order 2
    [
        38, 232, 149, 143, 194, 178, 39, 176, 69, 195, 244, 137, 242, 239, 152, 240, 213, 223, 172,
        5, 211, 198, 51, 57, 177, 56, 2, 136, 109, 83, 252, 133,
    ], // order 8
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ], // order 4
    [
        199, 23, 106, 112, 61, 77, 216, 79, 186, 60, 11, 118, 13, 16, 103, 15, 42, 32, 83, 250, 44,
        57, 204, 198, 78, 199, 253, 119, 146, 172, 3, 250,
    ], // order 8
];

/// Non-canonical encodings of small-order points (incorrect x-sign or y >= p).
pub const EIGHT_TORSION_NON_CANONICAL: [[u8; 32]; 6] = [
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 128,
    ], // (-0, 1)
    [
        238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    ], // (-0, p + 1)
    [
        236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    ], // (-0, -1)
    [
        238, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ], // (0, p + 1)
    [
        237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    ], // (-sqrt(-1), p)
    [
        237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ], // (sqrt(-1), p)
];

const TAMING_DESCRIPTIONS: [&str; 12] = [
    "#0 S=0, small A, small R",
    "#1 S<L, small A, mixed R",
    "#2 S<L, mixed A, small R",
    "#3 S<L, mixed A, mixed R (passes cofactored & cofactorless)",
    "#4 S<L, mixed A, mixed R (passes cofactored, fails cofactorless)",
    "#5 S<L, mixed A, prime-order R (pre-reduced 8h, fails cofactorless)",
    "#6 S>L, prime-order A, prime-order R (malleable S)",
    "#7 S>>L, prime-order A, prime-order R (high-bit non-canonical S)",
    "#8 S<L, mixed A, non-canonical small R (reduced for hash)",
    "#9 S<L, mixed A, non-canonical small R (not reduced for hash)",
    "#10 S<L, non-canonical small A, mixed R (reduced for hash)",
    "#11 S<L, non-canonical small A, mixed R (not reduced for hash)",
];

pub fn decode_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length: {}", s.len());
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        out.push((hex_nibble(hi) << 4) | hex_nibble(lo));
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex byte: {b:#x}"),
    }
}

fn decode_hex_array<const N: usize>(s: &str) -> [u8; N] {
    decode_hex(s)
        .try_into()
        .unwrap_or_else(|v: Vec<u8>| panic!("expected {N} bytes from hex, got {}", v.len()))
}

/// Adds two 256-bit little-endian integers, returning `None` on overflow.
pub fn add_le_256(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    (carry == 0).then_some(out)
}

/// Official Wycheproof Ed25519 vectors with 64-byte signatures (198 of 210;
/// the remaining 12 test truncated/oversized signature byte lengths, which are
/// rejected by Solana's fixed 64-byte wire format before verification).
pub fn wycheproof_vectors() -> Vec<TestVector> {
    let raw = include_str!("vectors/wycheproof_ed25519_test.json");
    let root: Value = serde_json::from_str(raw).expect("parse wycheproof json");
    let mut vectors = Vec::new();
    for group in root["testGroups"].as_array().expect("testGroups array") {
        let pk_hex = group["publicKey"]["pk"].as_str().expect("pk string");
        let pk_bytes = decode_hex(pk_hex);
        if pk_bytes.len() != 32 {
            continue;
        }
        let pk: [u8; 32] = pk_bytes.try_into().unwrap();
        for test in group["tests"].as_array().expect("tests array") {
            let sig_bytes = decode_hex(test["sig"].as_str().expect("sig string"));
            if sig_bytes.len() != 64 {
                continue;
            }
            let sig: [u8; 64] = sig_bytes.try_into().unwrap();
            let msg = decode_hex(test["msg"].as_str().expect("msg string"));
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let result = test["result"].as_str().expect("result");
            let comment = test["comment"].as_str().unwrap_or("");
            let flags: Vec<&str> = test["flags"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            vectors.push(TestVector {
                suite: "wycheproof",
                id: format!("tc{tc_id}"),
                note: format!("expected={result}; flags={flags:?}; {comment}"),
                pk,
                msg,
                sig,
            });
        }
    }
    vectors
}

/// All 12 canonical vectors from "Taming the Many EdDSAs" (Chalkias et al. 2020).
pub fn taming_many_eddsas_vectors() -> Vec<TestVector> {
    let raw = include_str!("vectors/taming_many_eddsas.json");
    let cases: Value = serde_json::from_str(raw).expect("parse taming json");
    cases
        .as_array()
        .expect("taming cases array")
        .iter()
        .enumerate()
        .map(|(i, c)| TestVector {
            suite: "taming-eddsas",
            id: format!("case{i}"),
            note: TAMING_DESCRIPTIONS[i].to_string(),
            pk: decode_hex_array::<32>(c["pub_key"].as_str().expect("pub_key")),
            msg: decode_hex(c["message"].as_str().expect("message")),
            sig: decode_hex_array::<64>(c["signature"].as_str().expect("signature")),
        })
        .collect()
}

/// All 914 edge-case vectors from C2SP/CCTV `ed25519vectors.json`.
/// Includes Agave's own malleable-signature vector (`#5`).
pub fn cctv_vectors() -> Vec<TestVector> {
    let raw = include_str!("vectors/cctv_ed25519vectors.json");
    let cases: Value = serde_json::from_str(raw).expect("parse cctv json");
    cases
        .as_array()
        .expect("cctv array")
        .iter()
        .map(|c| {
            let number = c["number"].as_u64().expect("number");
            let flags: Vec<&str> = c["flags"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            TestVector {
                suite: "c2sp-cctv",
                id: format!("v{number}"),
                note: format!("flags={flags:?}"),
                pk: decode_hex_array::<32>(c["key"].as_str().expect("key")),
                msg: c["msg"].as_str().expect("msg").as_bytes().to_vec(),
                sig: decode_hex_array::<64>(c["sig"].as_str().expect("sig")),
            }
        })
        .collect()
}

/// Agave's explicit `test_ed25519_malleability` vector plus payment-channel
/// voucher-shaped (50-byte) and metered-cap (82-byte) edge cases.
pub fn agave_and_voucher_vectors() -> Vec<TestVector> {
    let mut out = Vec::new();

    // 1. Explicit vector from agave-precompiles/src/ed25519.rs:479-488 (CCTV #5).
    out.push(TestVector {
        suite: "agave-voucher",
        id: "agave-malleable-r0".into(),
        note: "agave-precompiles ed25519.rs:479 (R == 0, low-order)".into(),
        pk: decode_hex_array::<32>(
            "10eb7c3acfb2bed3e0d6ab89bf5a3d6afddd1176ce4812e38d9fd485058fdb1f",
        ),
        msg: b"ed25519vectors 3".to_vec(),
        sig: decode_hex_array::<64>(
            "0000000000000000000000000000000000000000000000000000000000000000\
             9472a69cd9a701a50d130ed52189e2455b23767db52cacb8716fb896ffeeac09",
        ),
    });

    // 2. Deterministic 50-byte voucher payload:
    //    magic(2) || channel_id(32) || cumulative_amount(8) || expires_at(8).
    let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk = signing_key.verifying_key().to_bytes();

    let mut voucher_50 = vec![0x56, 0x01];
    voucher_50.extend_from_slice(&[0xAA; 32]);
    voucher_50.extend_from_slice(&1_000_000u64.to_le_bytes());
    voucher_50.extend_from_slice(&1_800_000_000i64.to_le_bytes());
    assert_eq!(voucher_50.len(), 50);

    let sig_50: [u8; 64] = signing_key.sign(&voucher_50).to_bytes();
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-valid".into(),
        note: "valid 50-byte voucher signature".into(),
        pk,
        msg: voucher_50.clone(),
        sig: sig_50,
    });

    // 3. Deterministic 82-byte metered cap voucher payload:
    //    magic(2) || channel_id(32) || cap(8) || expires_at(8) || operator(32).
    let mut cap_82 = vec![0x56, 0x03];
    cap_82.extend_from_slice(&[0xBB; 32]);
    cap_82.extend_from_slice(&5_000_000u64.to_le_bytes());
    cap_82.extend_from_slice(&1_800_000_000i64.to_le_bytes());
    cap_82.extend_from_slice(&[0xCC; 32]);
    assert_eq!(cap_82.len(), 82);

    let sig_82: [u8; 64] = signing_key.sign(&cap_82).to_bytes();
    out.push(TestVector {
        suite: "agave-voucher",
        id: "cap-voucher-82b-valid".into(),
        note: "valid 82-byte metered cap voucher signature".into(),
        pk,
        msg: cap_82,
        sig: sig_82,
    });

    // 4. Single-bit tamperings on 50-byte voucher (pk, R, S, msg).
    let mut bad_pk = pk;
    bad_pk[0] ^= 0x01;
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-flip-pk".into(),
        note: "1-bit flip in pubkey".into(),
        pk: bad_pk,
        msg: voucher_50.clone(),
        sig: sig_50,
    });

    let mut bad_r = sig_50;
    bad_r[0] ^= 0x01;
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-flip-r".into(),
        note: "1-bit flip in R".into(),
        pk,
        msg: voucher_50.clone(),
        sig: bad_r,
    });

    let mut bad_s = sig_50;
    bad_s[32] ^= 0x01;
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-flip-s".into(),
        note: "1-bit flip in S".into(),
        pk,
        msg: voucher_50.clone(),
        sig: bad_s,
    });

    let mut bad_msg = voucher_50.clone();
    bad_msg[34] ^= 0x01; // flip 1 bit in cumulative_amount
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-flip-amount".into(),
        note: "1-bit flip in voucher cumulative_amount".into(),
        pk,
        msg: bad_msg,
        sig: sig_50,
    });

    // 5. Malleable S = S + L (strict must reject).
    let s_orig: [u8; 32] = sig_50[32..64].try_into().unwrap();
    if let Some(s_plus_l) = add_le_256(&s_orig, &ED25519_ORDER_L) {
        let mut malleable_sig = sig_50;
        malleable_sig[32..64].copy_from_slice(&s_plus_l);
        out.push(TestVector {
            suite: "agave-voucher",
            id: "voucher-50b-s-plus-l".into(),
            note: "valid voucher signature with S replaced by S + L".into(),
            pk,
            msg: voucher_50.clone(),
            sig: malleable_sig,
        });
    }

    // 6. S == L with valid R.
    let mut sig_s_eq_l = sig_50;
    sig_s_eq_l[32..64].copy_from_slice(&ED25519_ORDER_L);
    out.push(TestVector {
        suite: "agave-voucher",
        id: "voucher-50b-s-eq-l".into(),
        note: "S == L boundary".into(),
        pk,
        msg: voucher_50.clone(),
        sig: sig_s_eq_l,
    });

    // 7. All 8 canonical torsion points + 6 non-canonical torsion points as
    //    both A and R on a 50-byte voucher payload with S = 0.
    for (i, pt) in EIGHT_TORSION.iter().enumerate() {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(pt);
        out.push(TestVector {
            suite: "agave-voucher",
            id: format!("voucher-50b-torsion-a-r-{i}"),
            note: format!("small-order E[8][{i}] as both A and R with S=0"),
            pk: *pt,
            msg: voucher_50.clone(),
            sig,
        });
    }
    for (i, pt) in EIGHT_TORSION_NON_CANONICAL.iter().enumerate() {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(pt);
        out.push(TestVector {
            suite: "agave-voucher",
            id: format!("voucher-50b-noncanon-torsion-{i}"),
            note: format!("non-canonical torsion[{i}] as both A and R with S=0"),
            pk: *pt,
            msg: voucher_50.clone(),
            sig,
        });
    }

    out
}

/// All static curated suites concatenated.
pub fn all_curated_vectors() -> Vec<TestVector> {
    let mut all = Vec::new();
    all.extend(wycheproof_vectors());
    all.extend(taming_many_eddsas_vectors());
    all.extend(cctv_vectors());
    all.extend(agave_and_voucher_vectors());
    all
}
