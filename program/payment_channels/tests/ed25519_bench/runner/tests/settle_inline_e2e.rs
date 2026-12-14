//! Issue #85: end-to-end tests and before/after benchmarks for the
//! `settle_inline` prototype inside the real compiled `payment_channels.so`
//! running on LiteSVM 0.18.4 (with live `sol_sha512` + `curve25519` syscalls).
//!
//! Build the 3 `payment_channels.so` variants and run from the repo root with
//! `just bench-ed25519`.

#[allow(dead_code)]
#[path = "../../../ed25519_differential/vectors.rs"]
mod vectors;

use std::path::PathBuf;

use ed25519_dalek::{Signer as _, SigningKey};
use litesvm::LiteSVM;
use payment_channels::instructions::{
    CAP_VOUCHER_MAGIC, CLAIM_VOUCHER_MAGIC, CapVoucherArgs, ClaimVoucherArgs, VoucherArgs, settle,
    settle_inline,
};
use payment_channels::state::{
    AccountDiscriminator, CURRENT_CHANNEL_VERSION, Channel, ChannelStatus, Transmutable,
};
use payment_channels::{PaymentChannelsError, ed25519};
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

use vectors::{ED25519_ORDER_L, add_le_256};

const PROGRAM_ID: Address = Address::new_from_array(*payment_channels::ID.as_array());
const INSTRUCTIONS_SYSVAR: Address =
    Address::from_str_const("Sysvar1nstructions1111111111111111111111111");
const ED25519_PROGRAM_ID: Address =
    Address::from_str_const("Ed25519SigVerify111111111111111111111111111");
const COMPUTE_BUDGET_PROGRAM_ID: Address =
    Address::from_str_const("ComputeBudget111111111111111111111111111111");

/// Base fee per billed signature (lamports).
const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

/// Canonical identity point (0, 1) — small-order point in E[8].
const SMALL_ORDER_IDENTITY: [u8; 32] = [
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Both shipped inline builds: `sol_sha512` syscall and software SHA-512.
/// Every functional and negative test runs against each.
const INLINE_VARIANTS: [&str; 2] = [
    "payment_channels_inline.so",
    "payment_channels_inline_soft.so",
];

fn inline_deploy_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../../../target/deploy-inline-bench")
}

fn load_svm(so_name: &str) -> (LiteSVM, Keypair, usize) {
    let mut svm = LiteSVM::new();
    let path = inline_deploy_dir().join(so_name);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let size = bytes.len();
    svm.add_program(PROGRAM_ID, &bytes)
        .unwrap_or_else(|e| panic!("failed to load {so_name}: {e:?}"));

    let fee_payer = Keypair::new();
    svm.airdrop(&fee_payer.pubkey(), 100_000_000_000).unwrap();
    (svm, fee_payer, size)
}

fn seed_channel(
    svm: &mut LiteSVM,
    channel: &Address,
    status: ChannelStatus,
    deposit: u64,
    settled: u64,
    authorized_signer: [u8; 32],
) {
    let mut data = vec![0u8; Channel::LEN];
    // SAFETY: `Channel` is `#[repr(C)]` with `align_of == 1`.
    let ch = unsafe { &mut *(data.as_mut_ptr() as *mut Channel) };
    ch.discriminator = AccountDiscriminator::Channel as u8;
    ch.version = CURRENT_CHANNEL_VERSION;
    ch.status = status as u8;
    ch.set_deposit(deposit);
    ch.set_settled(settled);
    ch.authorized_signer = Address::new_from_array(authorized_signer);

    svm.set_account(
        *channel,
        Account {
            lamports: 10_000_000,
            data,
            owner: PROGRAM_ID,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account");
}

fn read_settled(svm: &LiteSVM, channel: &Address) -> u64 {
    let acct = svm.get_account(channel).expect("channel exists");
    assert_eq!(acct.data.len(), Channel::LEN);
    let ch = unsafe { &*(acct.data.as_ptr() as *const Channel) };
    ch.settled()
}

fn make_voucher_bytes(channel: &Address, cumulative_amount: u64, expires_at: i64) -> [u8; 50] {
    let v = VoucherArgs::new(*channel, cumulative_amount, expires_at);
    v.as_bytes().try_into().unwrap()
}

fn build_ed25519_ix(pubkey: &[u8; 32], sig: &[u8; 64], msg: &[u8]) -> Instruction {
    let message_size = u16::try_from(msg.len()).unwrap();
    let mut data = Vec::with_capacity(ed25519::MESSAGE_OFFSET + msg.len());
    data.push(1u8);
    data.push(0u8);
    data.extend_from_slice(&(ed25519::SIGNATURE_OFFSET as u16).to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&(ed25519::PUBKEY_OFFSET as u16).to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&(ed25519::MESSAGE_OFFSET as u16).to_le_bytes());
    data.extend_from_slice(&message_size.to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(pubkey);
    data.extend_from_slice(sig);
    data.extend_from_slice(msg);
    Instruction {
        program_id: ED25519_PROGRAM_ID,
        accounts: Vec::new(),
        data,
    }
}

fn build_settle_precompile_ix(channel: &Address) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*channel, false),
            AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false),
        ],
        data: vec![settle::DISCRIMINATOR],
    }
}

fn build_settle_inline_ix(channel: &Address, voucher: &[u8; 50], sig: &[u8; 64]) -> Instruction {
    let mut data = Vec::with_capacity(1 + 50 + 64);
    data.push(settle_inline::DISCRIMINATOR);
    data.extend_from_slice(voucher);
    data.extend_from_slice(sig);
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![AccountMeta::new(*channel, false)],
        data,
    }
}

fn set_compute_unit_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET_PROGRAM_ID,
        accounts: Vec::new(),
        data,
    }
}

fn expect_custom_err(res: litesvm::types::TransactionResult, expected: PaymentChannelsError) {
    let err = res.expect_err("expected transaction failure").err;
    match err {
        TransactionError::InstructionError(_, InstructionError::Custom(code)) => {
            assert_eq!(
                code, expected as u32,
                "expected {:?} ({}), got Custom({code})",
                expected, expected as u32
            );
        }
        other => panic!("expected Custom({:?}), got {other:?}", expected),
    }
}

/// Counts billed signatures (tx signatures + Ed25519 precompile signatures),
/// matching Agave's fee calculation and `tests/benchmark`.
fn billed_signatures(tx: &Transaction) -> u64 {
    let tx_sigs = tx.signatures.len() as u64;
    let precompile_sigs: u64 = tx
        .message
        .instructions
        .iter()
        .filter(|ix| {
            tx.message.account_keys.get(ix.program_id_index as usize) == Some(&ED25519_PROGRAM_ID)
        })
        .map(|ix| ix.data.first().copied().unwrap_or(0) as u64)
        .sum();
    tx_sigs + precompile_sigs
}

fn total_fee_lamports(billed_sigs: u64, cu: u64, micro_lamports_per_cu: u64) -> u64 {
    let base = billed_sigs * LAMPORTS_PER_SIGNATURE;
    let priority = (cu as u128 * micro_lamports_per_cu as u128 / 1_000_000) as u64;
    base + priority
}

// ─── Ported settle policy & security tests for settle_inline ────────────────

#[test]
fn settle_inline_advances_watermark_on_valid_voucher() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x11; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let sig = sk.sign(&voucher).to_bytes();
        let ix = build_settle_inline_ix(&channel, &voucher, &sig);

        let tx = Transaction::new_signed_with_payer(
            &[ix],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        svm.send_transaction(tx).expect("settle_inline ok");
        assert_eq!(read_settled(&svm, &channel), 500_000);
    }
}

#[test]
fn settle_inline_batches_two_ix_without_precompiles() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x12; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let v1 = make_voucher_bytes(&channel, 300_000, 0);
        let v2 = make_voucher_bytes(&channel, 500_000, 0);
        let ix1 = build_settle_inline_ix(&channel, &v1, &sk.sign(&v1).to_bytes());
        let ix2 = build_settle_inline_ix(&channel, &v2, &sk.sign(&v2).to_bytes());

        let tx = Transaction::new_signed_with_payer(
            &[ix1, ix2],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        svm.send_transaction(tx).expect("batch settle_inline ok");
        assert_eq!(read_settled(&svm, &channel), 500_000);
    }
}

#[test]
fn settle_inline_after_expiry_rejects() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x13; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let expires_at: i64 = 1_700_000_000;
        let mut clock = svm.get_sysvar::<Clock>();
        clock.unix_timestamp = expires_at;
        svm.set_sysvar::<Clock>(&clock);

        let voucher = make_voucher_bytes(&channel, 500_000, expires_at);
        let sig = sk.sign(&voucher).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &voucher, &sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherExpired,
        );
        assert_eq!(read_settled(&svm, &channel), 0);
    }
}

#[test]
fn settle_inline_voucher_channel_mismatch_rejects() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x14; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel_a = Keypair::new().pubkey();
        let channel_b = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel_a, ChannelStatus::Open, 1_000_000, 0, pk);

        let voucher = make_voucher_bytes(&channel_b, 500_000, 0);
        let sig = sk.sign(&voucher).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel_a, &voucher, &sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherChannelMismatch,
        );
    }
}

#[test]
fn settle_inline_voucher_over_deposit_rejects() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x15; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 500_000, 0, pk);

        let voucher = make_voucher_bytes(&channel, 500_001, 0);
        let sig = sk.sign(&voucher).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &voucher, &sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherOverDeposit,
        );
    }
}

#[test]
fn settle_inline_voucher_not_monotonic_rejects() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x16; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(
            &mut svm,
            &channel,
            ChannelStatus::Open,
            1_000_000,
            500_000,
            pk,
        );

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let sig = sk.sign(&voucher).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &voucher, &sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherWatermarkNotMonotonic,
        );
    }
}

#[test]
fn settle_inline_wrong_signer_and_tampered_sigs_reject() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let authorized = SigningKey::from_bytes(&[0x17; 32]);
        let impostor = SigningKey::from_bytes(&[0x18; 32]);
        let channel = Keypair::new().pubkey();
        seed_channel(
            &mut svm,
            &channel,
            ChannelStatus::Open,
            1_000_000,
            0,
            authorized.verifying_key().to_bytes(),
        );

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let valid_sig = authorized.sign(&voucher).to_bytes();

        // 1. Impostor signs the voucher: verified against `channel.authorized_signer` -> fails.
        let impostor_sig = impostor.sign(&voucher).to_bytes();
        // 2. Zeroed signature.
        let zero_sig = [0u8; 64];
        // 3. Single-bit flip in R.
        let mut flip_r = valid_sig;
        flip_r[0] ^= 1;
        // 4. Single-bit flip in S.
        let mut flip_s = valid_sig;
        flip_s[32] ^= 1;

        for bad_sig in [impostor_sig, zero_sig, flip_r, flip_s] {
            let tx = Transaction::new_signed_with_payer(
                &[build_settle_inline_ix(&channel, &voucher, &bad_sig)],
                Some(&fee_payer.pubkey()),
                &[&fee_payer],
                svm.latest_blockhash(),
            );
            expect_custom_err(
                svm.send_transaction(tx),
                PaymentChannelsError::InvalidVoucherSignature,
            );
        }

        // 5. Single-bit flip in voucher amount (still valid policy: 500_001 <= 1_000_000).
        let mut tampered_voucher = voucher;
        tampered_voucher[34] ^= 1;
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(
                &channel,
                &tampered_voucher,
                &valid_sig,
            )],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::InvalidVoucherSignature,
        );
        assert_eq!(read_settled(&svm, &channel), 0);
    }
}

#[test]
fn settle_inline_strict_rejects_malleable_s_and_small_order_key() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x19; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let valid_sig = sk.sign(&voucher).to_bytes();

        // 1. Malleable S + L (strict must reject).
        let s_orig: [u8; 32] = valid_sig[32..64].try_into().unwrap();
        let s_plus_l = add_le_256(&s_orig, &ED25519_ORDER_L).expect("s + L fits");
        let mut malleable = valid_sig;
        malleable[32..64].copy_from_slice(&s_plus_l);
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &voucher, &malleable)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::InvalidVoucherSignature,
        );

        // 2. Small-order identity point as `authorized_signer` + forged (R=G, S=1):
        //    passes non-strict cofactorless Ed25519, MUST fail under verify_strict!
        let bad_channel = Keypair::new().pubkey();
        seed_channel(
            &mut svm,
            &bad_channel,
            ChannelStatus::Open,
            1_000_000,
            0,
            SMALL_ORDER_IDENTITY,
        );
        let v_bad = make_voucher_bytes(&bad_channel, 500_000, 0);
        // Basepoint G + S = 1 satisfies S*B == R + k*0 == G!
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&[
            88, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
            102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
        ]);
        forged[32] = 1;
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&bad_channel, &v_bad, &forged)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::InvalidVoucherSignature,
        );
    }
}

#[test]
fn settle_inline_bad_magic_and_metered_claim_reject() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x1A; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        // 1. Flipped magic byte.
        let mut bad_magic = make_voucher_bytes(&channel, 500_000, 0);
        bad_magic[0] ^= 0xFF;
        let sig = sk.sign(&bad_magic).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &bad_magic, &sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherBadMagic,
        );

        // 2. Metered claim payload (50 bytes, magic 0x56 0x04).
        let claim = ClaimVoucherArgs::new(channel, 500_000, 0);
        let claim_bytes: [u8; 50] = claim.as_bytes().try_into().unwrap();
        assert_eq!(&claim_bytes[..2], &CLAIM_VOUCHER_MAGIC);
        let claim_sig = sk.sign(&claim_bytes).to_bytes();
        let tx = Transaction::new_signed_with_payer(
            &[build_settle_inline_ix(&channel, &claim_bytes, &claim_sig)],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        expect_custom_err(
            svm.send_transaction(tx),
            PaymentChannelsError::VoucherBadMagic,
        );
    }
}

#[test]
fn settle_inline_bad_data_length_and_non_open_status_reject() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x1B; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let sig = sk.sign(&voucher).to_bytes();

        // Short (114B) and trailing byte (116B) and metered cap (1 + 82 + 64 = 147B).
        let mut short_ix = build_settle_inline_ix(&channel, &voucher, &sig);
        short_ix.data.pop();
        let mut long_ix = build_settle_inline_ix(&channel, &voucher, &sig);
        long_ix.data.push(0);

        let cap = CapVoucherArgs::new(channel, 500_000, 0, Address::new_from_array(pk));
        assert_eq!(&cap.as_bytes()[..2], &CAP_VOUCHER_MAGIC);
        let mut cap_data = vec![settle_inline::DISCRIMINATOR];
        cap_data.extend_from_slice(cap.as_bytes());
        cap_data.extend_from_slice(&sk.sign(cap.as_bytes()).to_bytes());
        let cap_ix = Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(channel, false)],
            data: cap_data,
        };

        for bad_ix in [short_ix, long_ix, cap_ix] {
            let tx = Transaction::new_signed_with_payer(
                &[bad_ix],
                Some(&fee_payer.pubkey()),
                &[&fee_payer],
                svm.latest_blockhash(),
            );
            let err = svm.send_transaction(tx).expect_err("must reject").err;
            assert_eq!(
                err,
                TransactionError::InstructionError(0, InstructionError::InvalidInstructionData)
            );
        }

        // Non-Open statuses must reject with InvalidChannelStatus.
        for status in [
            ChannelStatus::Sealed,
            ChannelStatus::Closing,
            ChannelStatus::Distributed,
        ] {
            let ch = Keypair::new().pubkey();
            seed_channel(&mut svm, &ch, status, 1_000_000, 0, pk);
            let v = make_voucher_bytes(&ch, 500_000, 0);
            let s = sk.sign(&v).to_bytes();
            let tx = Transaction::new_signed_with_payer(
                &[build_settle_inline_ix(&ch, &v, &s)],
                Some(&fee_payer.pubkey()),
                &[&fee_payer],
                svm.latest_blockhash(),
            );
            expect_custom_err(
                svm.send_transaction(tx),
                PaymentChannelsError::InvalidChannelStatus,
            );
        }
    }
}

#[test]
fn precompile_settle_still_works_unchanged_in_inline_build() {
    for so in INLINE_VARIANTS {
        let (mut svm, fee_payer, _) = load_svm(so);
        let sk = SigningKey::from_bytes(&[0x1C; 32]);
        let pk = sk.verifying_key().to_bytes();
        let channel = Keypair::new().pubkey();
        seed_channel(&mut svm, &channel, ChannelStatus::Open, 1_000_000, 0, pk);

        let voucher = make_voucher_bytes(&channel, 500_000, 0);
        let sig = sk.sign(&voucher).to_bytes();
        let ed_ix = build_ed25519_ix(&pk, &sig, &voucher);
        let settle_ix = build_settle_precompile_ix(&channel);

        let tx = Transaction::new_signed_with_payer(
            &[ed_ix, settle_ix],
            Some(&fee_payer.pubkey()),
            &[&fee_payer],
            svm.latest_blockhash(),
        );
        svm.send_transaction(tx).expect("precompile settle ok");
        assert_eq!(read_settled(&svm, &channel), 500_000);
    }
}

// ─── End-to-end before/after benchmark on real payment_channels.so ──────────

struct Row {
    label: &'static str,
    so_bytes: usize,
    cu_raw: u64,
    cu_with_cb: u64,
    tx_bytes: usize,
    keys: usize,
    billed_sigs: u64,
    base_fee: u64,
    fee_low: u64,
    fee_med: u64,
    fee_high: u64,
}

fn measure(
    svm: &mut LiteSVM,
    fee_payer: &Keypair,
    so_bytes: usize,
    label: &'static str,
    ixs: &[Instruction],
) -> Row {
    let tx_raw = Transaction::new_signed_with_payer(
        ixs,
        Some(&fee_payer.pubkey()),
        &[fee_payer],
        svm.latest_blockhash(),
    );
    let tx_bytes = bincode::serialize(&tx_raw).unwrap().len();
    let keys = tx_raw.message.account_keys.len();
    let billed = billed_signatures(&tx_raw);
    let cu_raw = svm
        .simulate_transaction(tx_raw)
        .expect("raw tx ok")
        .meta
        .compute_units_consumed;

    let mut with_cb = vec![set_compute_unit_limit_ix(200_000)];
    with_cb.extend_from_slice(ixs);
    let tx_cb = Transaction::new_signed_with_payer(
        &with_cb,
        Some(&fee_payer.pubkey()),
        &[fee_payer],
        svm.latest_blockhash(),
    );
    let cu_with_cb = svm
        .simulate_transaction(tx_cb)
        .expect("cb tx ok")
        .meta
        .compute_units_consumed;

    Row {
        label,
        so_bytes,
        cu_raw,
        cu_with_cb,
        tx_bytes,
        keys,
        billed_sigs: billed,
        base_fee: billed * LAMPORTS_PER_SIGNATURE,
        fee_low: total_fee_lamports(billed, cu_raw, 300),
        fee_med: total_fee_lamports(billed, cu_raw, 40_000),
        fee_high: total_fee_lamports(billed, cu_raw, 500_000),
    }
}

#[test]
fn benchmark_settle_vs_settle_inline_end_to_end() {
    let sk = SigningKey::from_bytes(&[0x42; 32]);
    let pk = sk.verifying_key().to_bytes();

    // 1. Baseline .so (precompile settle[fresh] and batch=2)
    let (mut svm_base, fp_base, sz_base) = load_svm("payment_channels_baseline.so");
    let ch_base = Keypair::new().pubkey();
    seed_channel(
        &mut svm_base,
        &ch_base,
        ChannelStatus::Open,
        1_000_000,
        0,
        pk,
    );
    let v1 = make_voucher_bytes(&ch_base, 300_000, 0);
    let v2 = make_voucher_bytes(&ch_base, 500_000, 0);
    let s1 = sk.sign(&v1).to_bytes();
    let s2 = sk.sign(&v2).to_bytes();

    let r_base_settle = measure(
        &mut svm_base,
        &fp_base,
        sz_base,
        "baseline: settle[fresh] (precompile)",
        &[
            build_ed25519_ix(&pk, &s1, &v1),
            build_settle_precompile_ix(&ch_base),
        ],
    );
    let r_base_batch2 = measure(
        &mut svm_base,
        &fp_base,
        sz_base,
        "baseline: settle[batch=2] (precompile)",
        &[
            build_ed25519_ix(&pk, &s1, &v1),
            build_settle_precompile_ix(&ch_base),
            build_ed25519_ix(&pk, &s2, &v2),
            build_settle_precompile_ix(&ch_base),
        ],
    );

    // 2. Inline .so (sol_sha512): both precompile settle AND settle_inline
    let (mut svm_inl, fp_inl, sz_inl) = load_svm("payment_channels_inline.so");
    let ch_inl = Keypair::new().pubkey();
    seed_channel(&mut svm_inl, &ch_inl, ChannelStatus::Open, 1_000_000, 0, pk);
    let v1i = make_voucher_bytes(&ch_inl, 300_000, 0);
    let v2i = make_voucher_bytes(&ch_inl, 500_000, 0);
    let s1i = sk.sign(&v1i).to_bytes();
    let s2i = sk.sign(&v2i).to_bytes();

    let r_inl_precompile = measure(
        &mut svm_inl,
        &fp_inl,
        sz_inl,
        "inline .so: settle[fresh] (precompile)",
        &[
            build_ed25519_ix(&pk, &s1i, &v1i),
            build_settle_precompile_ix(&ch_inl),
        ],
    );
    let r_inl_fresh = measure(
        &mut svm_inl,
        &fp_inl,
        sz_inl,
        "inline .so: settle_inline[fresh] (sol_sha512)",
        &[build_settle_inline_ix(&ch_inl, &v1i, &s1i)],
    );
    let r_inl_batch2 = measure(
        &mut svm_inl,
        &fp_inl,
        sz_inl,
        "inline .so: settle_inline[batch=2] (sol_sha512)",
        &[
            build_settle_inline_ix(&ch_inl, &v1i, &s1i),
            build_settle_inline_ix(&ch_inl, &v2i, &s2i),
        ],
    );

    // 3. Inline soft-SHA512 .so
    let (mut svm_soft, fp_soft, sz_soft) = load_svm("payment_channels_inline_soft.so");
    let ch_soft = Keypair::new().pubkey();
    seed_channel(
        &mut svm_soft,
        &ch_soft,
        ChannelStatus::Open,
        1_000_000,
        0,
        pk,
    );
    let v1s = make_voucher_bytes(&ch_soft, 300_000, 0);
    let s1s = sk.sign(&v1s).to_bytes();

    let r_soft_fresh = measure(
        &mut svm_soft,
        &fp_soft,
        sz_soft,
        "inline-soft .so: settle_inline[fresh] (sha2)",
        &[build_settle_inline_ix(&ch_soft, &v1s, &s1s)],
    );

    eprintln!("\n=== End-to-End payment_channels.so Comparison (SBPF v3, LiteSVM 0.18.4) ===");
    eprintln!(
        "{:<48} | {:>8} | {:>6} | {:>7} | {:>5} | {:>4} | {:>4} | {:>8} | {:>8} | {:>8} | {:>8}",
        "Scenario",
        ".so (B)",
        "CU",
        "CU+CB",
        "Tx B",
        "Keys",
        "Sigs",
        "Base",
        "Low(300)",
        "Med(40k)",
        "Hi(500k)"
    );
    eprintln!("{}", "-".repeat(142));
    for r in [
        &r_base_settle,
        &r_inl_precompile,
        &r_inl_fresh,
        &r_soft_fresh,
        &r_base_batch2,
        &r_inl_batch2,
    ] {
        eprintln!(
            "{:<48} | {:>8} | {:>6} | {:>7} | {:>5} | {:>4} | {:>4} | {:>8} | {:>8} | {:>8} | {:>8}",
            r.label,
            r.so_bytes,
            r.cu_raw,
            r.cu_with_cb,
            r.tx_bytes,
            r.keys,
            r.billed_sigs,
            r.base_fee,
            r.fee_low,
            r.fee_med,
            r.fee_high,
        );
    }

    // Sanity assertions on key deltas:
    // - Precompile settle path has identical tx layout & ~same CU in inline build.
    assert_eq!(r_base_settle.tx_bytes, r_inl_precompile.tx_bytes);
    assert_eq!(r_base_settle.keys, r_inl_precompile.keys);
    assert_eq!(r_base_settle.billed_sigs, r_inl_precompile.billed_sigs);
    // - Inline saves tx bytes, keys, and 1 billed signature (2 for batch=2).
    assert!(r_inl_fresh.tx_bytes < r_base_settle.tx_bytes);
    assert_eq!(r_inl_fresh.keys, r_base_settle.keys - 2);
    assert_eq!(r_inl_fresh.billed_sigs, 1);
    assert_eq!(r_inl_batch2.billed_sigs, 1);
    assert!(r_inl_fresh.fee_med < r_base_settle.fee_med);
    assert!(r_inl_fresh.fee_high < r_base_settle.fee_high);
}
