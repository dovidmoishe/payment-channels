//! Issue #85: on-chain SBF candidate verifier benchmarks and
//! differential strictness verification inside LiteSVM 0.18.4 (with real
//! `sol_sha512` + `curve25519` syscalls and strict Ed25519 precompile).
//!
//! Candidates tested as real compiled SBPF v3 `.so` programs:
//! - Baseline: `bench_noop.so` (parses `pk || sig || msg`, returns `Ok(())`)
//! - Candidate A: `bench_dalek_strict.so` (`ed25519-dalek` 2.2 `verify_strict`, pure SBF software).
//!   Does not run correctly: its entrypoint frame overflows the 4 KiB SBF
//!   stack-frame limit (see `programs/dalek_strict`), so it is reported but
//!   excluded from the differential.
//! - Candidate B: `bench_brine_syscall.so` (`brine-ed25519` 1.0 `verify_strict`, `sol_sha512` + curve syscalls)
//! - Candidate C: `bench_brine_soft_sha512.so` (`sha2::Sha512` software + `brine-ed25519` `verify_prehashed_strict`)
//!
//! Build the SBF programs and run from the repo root with `just bench-ed25519`.

#[path = "../../../ed25519_differential/mutations.rs"]
mod mutations;
#[allow(dead_code)]
#[path = "../../../ed25519_differential/vectors.rs"]
mod vectors;

use std::path::PathBuf;

use ed25519_dalek::{Signer as _, SigningKey};
use litesvm::LiteSVM;
use proptest::prelude::*;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use vectors::{TestVector, all_curated_vectors};

const ED25519_PROGRAM_ID: Address =
    Address::from_str_const("Ed25519SigVerify111111111111111111111111111");
const COMPUTE_BUDGET_PROGRAM_ID: Address =
    Address::from_str_const("ComputeBudget111111111111111111111111111111");

#[derive(Debug, Clone)]
struct DiffMismatch {
    suite: &'static str,
    id: String,
    note: String,
    reference_accepted: bool,
    candidate_accepted: bool,
}

#[derive(Debug, Default)]
struct DiffSummary {
    total: usize,
    both_accepted: usize,
    both_rejected: usize,
    mismatches: Vec<DiffMismatch>,
}

impl DiffSummary {
    fn false_accepts(&self) -> usize {
        self.mismatches
            .iter()
            .filter(|m| !m.reference_accepted && m.candidate_accepted)
            .count()
    }

    fn false_rejects(&self) -> usize {
        self.mismatches
            .iter()
            .filter(|m| m.reference_accepted && !m.candidate_accepted)
            .count()
    }
}

#[derive(Debug, Clone)]
struct ExecOutcome {
    ok: bool,
    cu: u64,
    err: Option<TransactionError>,
    logs: Vec<String>,
}

impl ExecOutcome {
    /// Whether the candidate accepted the signature. A reject only counts when
    /// the verifier itself said no (`InvalidArgument`); running out of CU, a
    /// load failure or a panic would otherwise pass as agreement with the
    /// precompile on invalid vectors.
    fn verdict(&self) -> bool {
        if let Some(err) = &self.err {
            assert!(
                matches!(
                    err,
                    TransactionError::InstructionError(_, InstructionError::InvalidArgument)
                ),
                "candidate failed for a reason other than verification: {err:?}"
            );
        }
        self.ok
    }
}

fn deploy_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../../target/deploy-ed25519-bench")
}

fn set_compute_unit_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8); // ComputeBudgetInstruction::SetComputeUnitLimit
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID,
        accounts: Vec::new(),
        data,
    }
}

fn build_precompile_ix(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Instruction {
    let message_size = u16::try_from(msg.len()).expect("msg fits u16");
    let mut data = Vec::with_capacity(112 + msg.len());
    data.push(1u8);
    data.push(0u8);
    data.extend_from_slice(&48u16.to_le_bytes()); // signature_offset
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&16u16.to_le_bytes()); // public_key_offset
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&112u16.to_le_bytes()); // message_data_offset
    data.extend_from_slice(&message_size.to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(pk);
    data.extend_from_slice(sig);
    data.extend_from_slice(msg);
    Instruction {
        program_id: ED25519_PROGRAM_ID,
        accounts: Vec::new(),
        data,
    }
}

fn build_sbf_verify_ix(
    program_id: Address,
    pk: &[u8; 32],
    msg: &[u8],
    sig: &[u8; 64],
) -> Instruction {
    let mut data = Vec::with_capacity(96 + msg.len());
    data.extend_from_slice(pk);
    data.extend_from_slice(sig);
    data.extend_from_slice(msg);
    Instruction {
        program_id,
        accounts: Vec::new(),
        data,
    }
}

struct BenchEnv {
    svm: LiteSVM,
    payer: Keypair,
    noop_id: Address,
    dalek_id: Address,
    brine_syscall_id: Address,
    brine_soft_id: Address,
    sizes: [(&'static str, usize); 4],
}

impl BenchEnv {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000)
            .expect("airdrop fee payer");

        let dir = deploy_dir();
        let specs = [
            ("noop", "bench_noop.so"),
            ("dalek_strict", "bench_dalek_strict.so"),
            ("brine_syscall", "bench_brine_syscall.so"),
            ("brine_soft_sha512", "bench_brine_soft_sha512.so"),
        ];

        let mut ids = Vec::new();
        let mut sizes = Vec::new();
        for (label, file) in specs {
            let path = dir.join(file);
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let id = Keypair::new().pubkey();
            svm.add_program(id, &bytes)
                .unwrap_or_else(|e| panic!("failed to load {file} into LiteSVM 0.18: {e:?}"));
            ids.push(id);
            sizes.push((label, bytes.len()));
        }

        Self {
            svm,
            payer,
            noop_id: ids[0],
            dalek_id: ids[1],
            brine_syscall_id: ids[2],
            brine_soft_id: ids[3],
            sizes: sizes.try_into().unwrap(),
        }
    }

    fn verify_precompile(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let ix = build_precompile_ix(pk, msg, sig);
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.payer.pubkey()),
            &[&self.payer],
            self.svm.latest_blockhash(),
        );
        match self.svm.simulate_transaction(tx) {
            Ok(_) => true,
            Err(failed) => {
                assert!(
                    matches!(failed.err, TransactionError::InstructionError(0, _)),
                    "unexpected non-precompile error: {:?}",
                    failed.err
                );
                false
            }
        }
    }

    fn exec_program(
        &self,
        program_id: Address,
        pk: &[u8; 32],
        msg: &[u8],
        sig: &[u8; 64],
        cu_limit: Option<u32>,
    ) -> ExecOutcome {
        let verify_ix = build_sbf_verify_ix(program_id, pk, msg, sig);
        let ixs = match cu_limit {
            Some(limit) => vec![set_compute_unit_limit_ix(limit), verify_ix],
            None => vec![verify_ix],
        };
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&self.payer.pubkey()),
            &[&self.payer],
            self.svm.latest_blockhash(),
        );
        match self.svm.simulate_transaction(tx) {
            Ok(info) => ExecOutcome {
                ok: true,
                cu: info.meta.compute_units_consumed,
                err: None,
                logs: info.meta.logs,
            },
            Err(failed) => ExecOutcome {
                ok: false,
                cu: failed.meta.compute_units_consumed,
                err: Some(failed.err),
                logs: failed.meta.logs,
            },
        }
    }
}

fn run_sbf_differential(
    env: &BenchEnv,
    program_id: Address,
    vectors: &[TestVector],
    cu_limit: Option<u32>,
) -> DiffSummary {
    let mut summary = DiffSummary::default();
    for v in vectors {
        let ref_ok = env.verify_precompile(&v.pk, &v.msg, &v.sig);
        let cand = env.exec_program(program_id, &v.pk, &v.msg, &v.sig, cu_limit);
        let cand_ok = cand.verdict();
        summary.total += 1;
        match (ref_ok, cand_ok) {
            (true, true) => summary.both_accepted += 1,
            (false, false) => summary.both_rejected += 1,
            _ => summary.mismatches.push(DiffMismatch {
                suite: v.suite,
                id: v.id.clone(),
                note: format!("{} [err={:?}]", v.note, cand.err),
                reference_accepted: ref_ok,
                candidate_accepted: cand_ok,
            }),
        }
    }
    summary
}

#[test]
fn benchmark_cu_and_binary_size_all_candidates() {
    let env = BenchEnv::new();

    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk = sk.verifying_key().to_bytes();

    let mut voucher_50 = vec![0x56, 0x01];
    voucher_50.extend_from_slice(&[0xAA; 32]);
    voucher_50.extend_from_slice(&1_000_000u64.to_le_bytes());
    voucher_50.extend_from_slice(&1_800_000_000i64.to_le_bytes());
    let sig_50 = sk.sign(&voucher_50).to_bytes();

    let mut bad_sig_50 = sig_50;
    bad_sig_50[32] ^= 1;

    let mut cap_82 = vec![0x56, 0x03];
    cap_82.extend_from_slice(&[0xBB; 32]);
    cap_82.extend_from_slice(&5_000_000u64.to_le_bytes());
    cap_82.extend_from_slice(&1_800_000_000i64.to_le_bytes());
    cap_82.extend_from_slice(&[0xCC; 32]);
    let sig_82 = sk.sign(&cap_82).to_bytes();

    let noop_size = env.sizes[0].1;
    let noop_50 = env.exec_program(env.noop_id, &pk, &voucher_50, &sig_50, None);
    let noop_82 = env.exec_program(env.noop_id, &pk, &cap_82, &sig_82, None);
    let noop_50_cb = env.exec_program(env.noop_id, &pk, &voucher_50, &sig_50, Some(1_400_000));
    assert!(noop_50.ok && noop_82.ok && noop_50_cb.ok);

    eprintln!("\n=== SBF Candidate Verifier Benchmark (SBPF v3, LiteSVM 0.18.4) ===");
    eprintln!(
        "Baseline noop: .so={} B, 50B CU={} (with 1.4M CB ix={}), 82B CU={}",
        noop_size, noop_50.cu, noop_50_cb.cu, noop_82.cu
    );

    let candidates: [(&str, Address, usize, Option<u32>, u64, u64); 3] = [
        (
            "A. ed25519-dalek 2.2 (soft)",
            env.dalek_id,
            env.sizes[1].1,
            Some(1_400_000),
            noop_50_cb.cu,
            noop_50_cb.cu,
        ),
        (
            "B. brine-ed25519 1.0 (sol_sha512)",
            env.brine_syscall_id,
            env.sizes[2].1,
            None,
            noop_50.cu,
            noop_82.cu,
        ),
        (
            "C. brine + sha2::Sha512 (soft)",
            env.brine_soft_id,
            env.sizes[3].1,
            None,
            noop_50.cu,
            noop_82.cu,
        ),
    ];

    for (name, id, size, cb, base_50, base_82) in candidates {
        let r50 = env.exec_program(id, &pk, &voucher_50, &sig_50, cb);
        let r50_bad = env.exec_program(id, &pk, &voucher_50, &bad_sig_50, cb);
        let r82 = env.exec_program(id, &pk, &cap_82, &sig_82, cb);
        eprintln!(
            "\n{name}:\n  .so size:  {size} B (delta vs noop: {:+} B)\n  50B valid: ok={} CU={} (marginal={} CU) err={:?}\n  50B bad:   ok={} CU={} err={:?}\n  82B valid: ok={} CU={} (marginal={} CU) err={:?}",
            size as isize - noop_size as isize,
            r50.ok,
            r50.cu,
            r50.cu.saturating_sub(base_50),
            r50.err,
            r50_bad.ok,
            r50_bad.cu,
            r50_bad.err,
            r82.ok,
            r82.cu,
            r82.cu.saturating_sub(base_82),
            r82.err,
        );
        if !r50.ok {
            eprintln!("  50B valid logs: {:?}", r50.logs);
        }
    }

    assert!(
        env.exec_program(env.brine_syscall_id, &pk, &voucher_50, &sig_50, None)
            .ok
    );
    assert!(
        !env.exec_program(env.brine_syscall_id, &pk, &voucher_50, &bad_sig_50, None)
            .ok
    );
    assert!(
        env.exec_program(env.brine_soft_id, &pk, &voucher_50, &sig_50, None)
            .ok
    );
    assert!(
        !env.exec_program(env.brine_soft_id, &pk, &voucher_50, &bad_sig_50, None)
            .ok
    );
}

#[test]
fn differential_sbf_candidates_against_litesvm_precompile() {
    let env = BenchEnv::new();
    let vectors = all_curated_vectors();
    assert_eq!(vectors.len(), 1147);

    for (label, id) in [
        ("B. brine-ed25519 (sol_sha512)", env.brine_syscall_id),
        ("C. brine + sha2::Sha512 (soft)", env.brine_soft_id),
    ] {
        let summary = run_sbf_differential(&env, id, &vectors, None);
        eprintln!(
            "\nDifferential [{label}] vs LiteSVM precompile: total={}, both_accept={}, \
             both_reject={}, mismatches={} (false_accept={}, false_reject={})",
            summary.total,
            summary.both_accepted,
            summary.both_rejected,
            summary.mismatches.len(),
            summary.false_accepts(),
            summary.false_rejects(),
        );
        for m in summary.mismatches.iter().take(20) {
            eprintln!(
                "  MISMATCH [{} #{}] ref={} cand={} ({})",
                m.suite, m.id, m.reference_accepted, m.candidate_accepted, m.note
            );
        }
        assert_eq!(
            summary.false_accepts(),
            0,
            "{label} had {} FALSE ACCEPTS vs precompile!",
            summary.false_accepts()
        );
        assert_eq!(
            summary.false_rejects(),
            0,
            "{label} had {} FALSE REJECTS vs precompile!",
            summary.false_rejects()
        );
    }
}

#[test]
fn proptest_sbf_brine_matches_precompile() {
    let env = BenchEnv::new();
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
            let sk = SigningKey::from_bytes(&seed);
            let mut pk = sk.verifying_key().to_bytes();
            let mut sig = sk.sign(&msg).to_bytes();

            mutations::apply(&mutation, &mut pk, &mut msg, &mut sig);

            let ref_ok = env.verify_precompile(&pk, &msg, &sig);
            let b_ok = env
                .exec_program(env.brine_syscall_id, &pk, &msg, &sig, None)
                .verdict();
            let c_ok = env
                .exec_program(env.brine_soft_id, &pk, &msg, &sig, None)
                .verdict();
            prop_assert_eq!(ref_ok, b_ok, "brine_syscall mismatch on {:?}", mutation);
            prop_assert_eq!(ref_ok, c_ok, "brine_soft_sha512 mismatch on {:?}", mutation);
            Ok(())
        })
        .expect("proptest SBF brine differential failed");
}
