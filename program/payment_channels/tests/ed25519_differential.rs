//! Issue #85: host-side differential Ed25519 harness. Checks the vector suites
//! and random mutations against the real Ed25519 precompile in LiteSVM, using
//! `ed25519-dalek` as the host candidate. The SBF candidates (`brine-ed25519`)
//! are compared in `ed25519_bench/runner/tests/bench_and_diff.rs`.
//!
//! Run without building SBF artifacts:
//! ```sh
//! cd program/payment_channels && cargo test --test ed25519_differential -- --nocapture
//! ```

#[path = "ed25519_differential/candidates.rs"]
mod candidates;
#[path = "ed25519_differential/harness.rs"]
mod harness;
#[path = "ed25519_differential/mutations.rs"]
mod mutations;
#[path = "ed25519_differential/vectors.rs"]
mod vectors;

use ed25519_dalek::{Signer as _, SigningKey};
use proptest::prelude::*;

use candidates::{DalekV2NonStrictVerifier, DalekV2StrictVerifier};
use harness::{LiteSvmPrecompileVerifier, Verifier, run_differential};
use vectors::{
    agave_and_voucher_vectors, all_curated_vectors, cctv_vectors, taming_many_eddsas_vectors,
    wycheproof_vectors,
};

#[test]
fn precompile_reference_profile_on_curated_suites() {
    let precompile = LiteSvmPrecompileVerifier::new();

    // 1. Wycheproof: all "valid" pass, all "invalid" fail.
    let wycheproof = wycheproof_vectors();
    assert_eq!(wycheproof.len(), 198);
    let mut w_accept = 0usize;
    for v in &wycheproof {
        let ok = precompile.verify(&v.pk, &v.msg, &v.sig);
        if ok {
            w_accept += 1;
        }
        if v.note.starts_with("expected=valid;") {
            assert!(ok, "precompile rejected Wycheproof valid {}", v.id);
        } else if v.note.starts_with("expected=invalid;") {
            assert!(!ok, "precompile accepted Wycheproof invalid {}", v.id);
        }
    }

    // 2. Taming the Many EdDSAs (12 canonical vectors).
    let taming = taming_many_eddsas_vectors();
    assert_eq!(taming.len(), 12);
    let taming_results: Vec<bool> = taming
        .iter()
        .map(|v| precompile.verify(&v.pk, &v.msg, &v.sig))
        .collect();
    // Under verify_strict (cofactorless, small-order A & R rejected, S < L,
    // canonical encodings), ONLY case #3 (mixed A, mixed R, S < L, cofactorless
    // equation holds) is accepted; all other 11 must be rejected.
    let taming_accepted: Vec<usize> = taming_results
        .iter()
        .enumerate()
        .filter_map(|(i, &ok)| ok.then_some(i))
        .collect();
    assert_eq!(
        taming_accepted,
        vec![3],
        "unexpected Taming-the-Many-EdDSAs accept set: {taming_accepted:?}"
    );

    // 3. C2SP CCTV (914 vectors): pin the strict precompile's accept count and
    //    verify Agave's vector #5 is rejected.
    let cctv = cctv_vectors();
    assert_eq!(cctv.len(), 914);
    let cctv_accept = cctv
        .iter()
        .filter(|v| precompile.verify(&v.pk, &v.msg, &v.sig))
        .count();
    assert_eq!(cctv_accept, 43, "unexpected CCTV accept count");
    let v5 = cctv.iter().find(|v| v.id == "v5").expect("cctv v5");
    assert!(
        !precompile.verify(&v5.pk, &v5.msg, &v5.sig),
        "precompile must reject CCTV #5 (Agave malleable-signature vector)"
    );

    // 4. Agave + voucher-shaped vectors: only the two valid vouchers pass.
    let voucher = agave_and_voucher_vectors();
    let voucher_accepted: Vec<&str> = voucher
        .iter()
        .filter(|v| precompile.verify(&v.pk, &v.msg, &v.sig))
        .map(|v| v.id.as_str())
        .collect();
    assert_eq!(
        voucher_accepted,
        vec!["voucher-50b-valid", "cap-voucher-82b-valid"]
    );

    eprintln!(
        "LiteSVM precompile profile: wycheproof={w_accept}/{}, taming=1/12 (only #3), \
         cctv={cctv_accept}/{}, agave-voucher={}/{}",
        wycheproof.len(),
        cctv.len(),
        voucher_accepted.len(),
        voucher.len()
    );
}

#[test]
fn dalek_v2_verify_strict_matches_precompile_on_all_curated_vectors() {
    let precompile = LiteSvmPrecompileVerifier::new();
    let candidate = DalekV2StrictVerifier;
    let vectors = all_curated_vectors();

    let summary = run_differential(&precompile, &candidate, &vectors);
    eprintln!(
        "Differential ({} vs {}): total={}, both_accept={}, both_reject={}, mismatches={}",
        precompile.name(),
        candidate.name(),
        summary.total,
        summary.both_accepted,
        summary.both_rejected,
        summary.mismatches.len(),
    );
    summary.assert_exact_match(precompile.name(), candidate.name());
}

#[test]
fn harness_catches_non_strict_verifier() {
    let precompile = LiteSvmPrecompileVerifier::new();
    let lax = DalekV2NonStrictVerifier;
    let vectors = all_curated_vectors();

    let summary = run_differential(&precompile, &lax, &vectors);
    eprintln!(
        "Lax canary ({} vs {}): caught {} mismatches out of {} vectors",
        precompile.name(),
        lax.name(),
        summary.mismatches.len(),
        summary.total
    );
    assert!(
        !summary.mismatches.is_empty(),
        "differential harness failed to catch non-strict Ed25519 verifier"
    );
    // Every mismatch from non-strict verify should be a false accept (ref=false, cand=true).
    assert!(
        summary
            .mismatches
            .iter()
            .all(|m| !m.reference_accepted && m.candidate_accepted),
        "expected non-strict mismatches to be false accepts only"
    );
}

#[test]
fn proptest_random_and_mutated_vectors_match_precompile() {
    let precompile = LiteSvmPrecompileVerifier::new();
    let candidate = DalekV2StrictVerifier;

    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 256,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    });
    let strategy = (
        any::<[u8; 32]>(),
        prop::collection::vec(any::<u8>(), 0..=128),
        mutations::mutation_strategy(),
    );

    runner
        .run(&strategy, |(seed, mut msg, mutation)| {
            let signing_key = SigningKey::from_bytes(&seed);
            let mut pk = signing_key.verifying_key().to_bytes();
            let mut sig = signing_key.sign(&msg).to_bytes();

            mutations::apply(&mutation, &mut pk, &mut msg, &mut sig);

            let ref_ok = precompile.verify(&pk, &msg, &sig);
            let cand_ok = candidate.verify(&pk, &msg, &sig);
            prop_assert_eq!(ref_ok, cand_ok, "mismatch on mutation={:?}", mutation);
            Ok(())
        })
        .expect("proptest differential run failed");
}
