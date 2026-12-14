//! Differential verification harness for Issue #85 (inline Ed25519 voucher
//! verification).
//!
//! Any candidate verifier (host-side, or an SBF program on LiteSVM) implements
//! [`Verifier`] and is compared input-by-input against
//! [`LiteSvmPrecompileVerifier`], which executes Solana's real
//! `Ed25519SigVerify111111111111111111111111111` precompile inside LiteSVM.
//!
//! A candidate passes only if it agrees with the precompile on every single
//! vector — valid, invalid, malformed, malleable, small-order, and fuzzed.

use litesvm::LiteSVM;
use payment_channels::ed25519;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

pub use super::vectors::TestVector;

/// Uniform interface for any Ed25519 verifier under differential test.
pub trait Verifier {
    fn name(&self) -> &'static str;
    fn verify(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool;
}

/// A single disagreement between the reference precompile and a candidate.
#[derive(Debug, Clone)]
pub struct DiffMismatch {
    pub suite: &'static str,
    pub id: String,
    pub note: String,
    pub reference_accepted: bool,
    pub candidate_accepted: bool,
}

/// Aggregate result of running a differential suite.
#[derive(Debug, Default)]
pub struct DiffSummary {
    pub total: usize,
    pub both_accepted: usize,
    pub both_rejected: usize,
    pub mismatches: Vec<DiffMismatch>,
}

impl DiffSummary {
    pub fn assert_exact_match(&self, reference_name: &str, candidate_name: &str) {
        if self.mismatches.is_empty() {
            return;
        }
        let mut msg = format!(
            "{candidate_name} disagreed with {reference_name} on {}/{} vectors:\n",
            self.mismatches.len(),
            self.total
        );
        for m in self.mismatches.iter().take(25) {
            msg.push_str(&format!(
                "  [{} #{}] ref={} cand={} ({})\n",
                m.suite, m.id, m.reference_accepted, m.candidate_accepted, m.note
            ));
        }
        if self.mismatches.len() > 25 {
            msg.push_str(&format!(
                "  ... and {} more mismatches\n",
                self.mismatches.len() - 25
            ));
        }
        panic!("{msg}");
    }
}

/// Compares `candidate` against `reference` across every vector in `vectors`.
pub fn run_differential(
    reference: &impl Verifier,
    candidate: &impl Verifier,
    vectors: &[TestVector],
) -> DiffSummary {
    let mut summary = DiffSummary::default();
    for v in vectors {
        let ref_ok = reference.verify(&v.pk, &v.msg, &v.sig);
        let cand_ok = candidate.verify(&v.pk, &v.msg, &v.sig);
        summary.total += 1;
        match (ref_ok, cand_ok) {
            (true, true) => summary.both_accepted += 1,
            (false, false) => summary.both_rejected += 1,
            _ => summary.mismatches.push(DiffMismatch {
                suite: v.suite,
                id: v.id.clone(),
                note: v.note.clone(),
                reference_accepted: ref_ok,
                candidate_accepted: cand_ok,
            }),
        }
    }
    summary
}

/// Reference oracle: executes the real Agave Ed25519 precompile inside LiteSVM
/// (`ed25519_precompile_verify_strict` active via `MAINNET_ACTIVE_FEATURES`).
///
/// Uses `simulate_transaction` so state is never mutated, duplicate inputs
/// never collide on transaction signatures, and thousands of vectors run in
/// milliseconds.
pub struct LiteSvmPrecompileVerifier {
    svm: LiteSVM,
    payer: Keypair,
}

impl Default for LiteSvmPrecompileVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl LiteSvmPrecompileVerifier {
    pub fn new() -> Self {
        let mut svm = LiteSVM::new();
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000)
            .expect("airdrop fee payer");
        Self { svm, payer }
    }

    fn build_precompile_ix(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Instruction {
        let message_size = u16::try_from(msg.len()).expect("ed25519 message length fits u16");
        let mut data = Vec::with_capacity(ed25519::MESSAGE_OFFSET + msg.len());
        data.push(1u8); // num_signatures
        data.push(0u8); // padding
        data.extend_from_slice(&(ed25519::SIGNATURE_OFFSET as u16).to_le_bytes());
        data.extend_from_slice(&u16::MAX.to_le_bytes()); // signature_instruction_index
        data.extend_from_slice(&(ed25519::PUBKEY_OFFSET as u16).to_le_bytes());
        data.extend_from_slice(&u16::MAX.to_le_bytes()); // public_key_instruction_index
        data.extend_from_slice(&(ed25519::MESSAGE_OFFSET as u16).to_le_bytes());
        data.extend_from_slice(&message_size.to_le_bytes());
        data.extend_from_slice(&u16::MAX.to_le_bytes()); // message_instruction_index
        data.extend_from_slice(pk);
        data.extend_from_slice(sig);
        data.extend_from_slice(msg);
        Instruction {
            program_id: Pubkey::new_from_array(*ed25519::PROGRAM_ID.as_array()),
            accounts: Vec::new(),
            data,
        }
    }
}

impl Verifier for LiteSvmPrecompileVerifier {
    fn name(&self) -> &'static str {
        "litesvm-ed25519-precompile"
    }

    fn verify(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let ix = Self::build_precompile_ix(pk, msg, sig);
        let blockhash = self.svm.latest_blockhash();
        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&self.payer.pubkey()),
            &[&self.payer],
            blockhash,
        );
        match self.svm.simulate_transaction(tx) {
            Ok(_) => true,
            Err(failed) => {
                // Guard against mistaking harness errors (e.g. bad blockhash,
                // insufficient funds) for a precompile rejection.
                assert!(
                    matches!(failed.err, TransactionError::InstructionError(0, _)),
                    "unexpected non-precompile transaction error: {:?}",
                    failed.err
                );
                false
            }
        }
    }
}
