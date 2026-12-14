//! Parameterized CU benchmark harness for `payment_channels`.
//!
//! Gated on `BENCH=1`. Each scenario in [`scenarios`] is a `#[test]` that
//! drives one focal instruction along its canonical happy path and calls
//! [`record`] with a display label like `distribute[n=16,tok=t22,open]`.
//! On process exit, a `#[ctor::dtor]` writes `bench_report.md` next to
//! `Cargo.toml` with one row per scenario (CUs, serialized tx size, account
//! keys, billed signatures, base fee, and estimated SOL cost at three
//! priority-fee rates), sorted lexicographically by label, under the
//! program's `.so` size.
//!
//! CU in LiteSVM is deterministic for the same accounts + ix-data, so a
//! single run per scenario is enough.

pub mod fixtures;
mod scenarios;

use std::fs::File;
use std::io::Write;
use std::sync::{Mutex, OnceLock};

use litesvm::LiteSVM;
use litesvm::types::TransactionResult;
use solana_pubkey::Pubkey;
use solana_transaction::versioned::VersionedTransaction;
use tabled::{Table, Tabled, settings::Style};

/// One recorded scenario: the focal tx's execution cost and wire footprint.
struct Sample {
    label: String,
    cu: u64,
    tx_bytes: usize,
    account_keys: usize,
    tx_signatures: u64,
    precompile_signatures: u64,
}

impl Sample {
    fn signatures(&self) -> u64 {
        self.tx_signatures + self.precompile_signatures
    }

    /// Base fee: every transaction signature and every signature verified by a
    /// signature precompile is billed at [`LAMPORTS_PER_SIGNATURE`].
    fn base_fee(&self) -> u64 {
        self.signatures() * LAMPORTS_PER_SIGNATURE
    }
}

static SAMPLES: OnceLock<Mutex<Vec<Sample>>> = OnceLock::new();

fn is_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("BENCH").is_ok())
}

fn samples() -> &'static Mutex<Vec<Sample>> {
    SAMPLES.get_or_init(|| Mutex::new(Vec::new()))
}

const SIGNATURE_PRECOMPILES: [Pubkey; 3] = [
    solana_pubkey::pubkey!("Ed25519SigVerify111111111111111111111111111"),
    solana_pubkey::pubkey!("KeccakSecp256k11111111111111111111111111111"),
    solana_pubkey::pubkey!("Secp256r1SigVerify1111111111111111111111111"),
];

/// Signatures verified by precompile ixs: the first data byte of each
/// precompile ix is its `num_signatures`.
fn precompile_signatures(tx: &VersionedTransaction) -> u64 {
    let keys = tx.message.static_account_keys();
    tx.message
        .instructions()
        .iter()
        .filter(|ix| {
            keys.get(ix.program_id_index as usize)
                .is_some_and(|k| SIGNATURE_PRECOMPILES.contains(k))
        })
        .map(|ix| u64::from(ix.data.first().copied().unwrap_or(0)))
        .sum()
}

fn measure(tx: &VersionedTransaction, label: String, cu: u64) -> Sample {
    Sample {
        label,
        cu,
        tx_bytes: bincode::serialize(tx).expect("serialize tx").len(),
        account_keys: tx.message.static_account_keys().len(),
        tx_signatures: u64::from(tx.message.header().num_required_signatures),
        precompile_signatures: precompile_signatures(tx),
    }
}

/// Send `tx` and, when `BENCH=1`, record the focal scenario's CU, serialized
/// size, account-key count, and signature count. Failures drop the sample —
/// `compute_units_consumed` on an aborted tx is not a useful number. Accepts
/// both legacy [`solana_transaction::Transaction`] and v0
/// [`solana_transaction::versioned::VersionedTransaction`] via
/// `Into<VersionedTransaction>` — the same surface LiteSVM exposes.
#[allow(clippy::result_large_err)]
pub fn record(
    svm: &mut LiteSVM,
    tx: impl Into<VersionedTransaction>,
    label: impl Into<String>,
) -> TransactionResult {
    let tx: VersionedTransaction = tx.into();
    if !is_enabled() {
        return svm.send_transaction(tx);
    }
    let res = svm.send_transaction(tx.clone());
    if let Ok(meta) = res.as_ref()
        && let Ok(mut v) = samples().lock()
    {
        v.push(measure(&tx, label.into(), meta.compute_units_consumed));
    }
    res
}

const LAMPORTS_PER_SIGNATURE: u64 = 5_000;
const MICRO_LAMPORTS_PER_LAMPORT: u64 = 1_000_000;
const LAMPORTS_PER_SOL: f64 = 1_000_000_000.0;
const RATE_LOW: u64 = 300;
const RATE_MED: u64 = 40_000;
const RATE_HIGH: u64 = 500_000;

/// Base fee plus a priority fee of `rate` micro-lamports per consumed CU.
/// The runtime bills priority on the requested CU limit, so this assumes the
/// caller sets the limit to what the tx actually consumes.
fn sol_cost(base_fee: u64, cu: u64, rate: u64) -> f64 {
    let priority_micro = cu.saturating_mul(rate);
    let priority_lamports = priority_micro / MICRO_LAMPORTS_PER_LAMPORT;
    let total_lamports = base_fee + priority_lamports;
    total_lamports as f64 / LAMPORTS_PER_SOL
}

/// Column order is load-bearing: `scripts/bench_diff.mjs` reads Scenario, CUs
/// and Est Cost (Med) by position, so new columns go after the cost columns.
#[derive(Tabled)]
struct Row {
    #[tabled(rename = "Scenario")]
    scenario: String,
    #[tabled(rename = "CUs")]
    cus: u64,
    #[tabled(rename = "Est Cost (Low) [SOL]")]
    cost_low: String,
    #[tabled(rename = "Est Cost (Med) [SOL]")]
    cost_med: String,
    #[tabled(rename = "Est Cost (High) [SOL]")]
    cost_high: String,
    #[tabled(rename = "Tx bytes")]
    tx_bytes: usize,
    #[tabled(rename = "Keys")]
    account_keys: usize,
    #[tabled(rename = "Sigs (tx+pre)")]
    signatures: String,
    #[tabled(rename = "Base fee [lamports]")]
    base_fee: u64,
}

fn program_size() -> Option<u64> {
    let path = std::env::var("PAYMENT_CHANNELS_SO")
        .unwrap_or_else(|_| "../../target/deploy/payment_channels.so".into());
    std::fs::metadata(path).ok().map(|m| m.len())
}

fn write_report() -> std::io::Result<()> {
    let v = samples()
        .lock()
        .map_err(|_| std::io::Error::other("bench samples mutex poisoned"))?;
    if v.is_empty() {
        return Ok(());
    }
    let report_date = std::env::var("BENCH_DATE").unwrap_or_default();

    let mut rows: Vec<Row> = v
        .iter()
        .map(|s| Row {
            scenario: s.label.clone(),
            cus: s.cu,
            tx_bytes: s.tx_bytes,
            account_keys: s.account_keys,
            signatures: format!(
                "{} ({}+{})",
                s.signatures(),
                s.tx_signatures,
                s.precompile_signatures
            ),
            base_fee: s.base_fee(),
            cost_low: format!("{:.9}", sol_cost(s.base_fee(), s.cu, RATE_LOW)),
            cost_med: format!("{:.9}", sol_cost(s.base_fee(), s.cu, RATE_MED)),
            cost_high: format!("{:.9}", sol_cost(s.base_fee(), s.cu, RATE_HIGH)),
        })
        .collect();
    // Labels are crafted (zero-padded numerics) so lexicographic order
    // groups by instruction and ascends by parameter — see `scenarios.rs`.
    rows.sort_by(|a, b| a.scenario.cmp(&b.scenario));

    let table = Table::new(&rows).with(Style::markdown()).to_string();
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let path = format!("{manifest_dir}/bench_report.md");
    let mut f = File::create(&path)?;
    writeln!(f, "# CU Benchmark Report")?;
    writeln!(f)?;
    if let Some(bytes) = program_size() {
        writeln!(f, "Program size: {bytes} bytes")?;
        writeln!(f)?;
    }
    writeln!(
        f,
        "Every focal tx carries a compute-budget ix (included in CUs and tx bytes). Tx bytes is the serialized size (1232 B limit for legacy and v0 transactions). Sigs counts tx signatures plus signatures verified by precompile ixs; each is billed {LAMPORTS_PER_SIGNATURE} lamports. Priority cost is estimated on consumed CUs, i.e. assuming the CU limit is set to what the tx uses; the runtime bills the requested limit."
    )?;
    writeln!(f)?;
    writeln!(f, "{table}")?;
    if !report_date.is_empty() {
        writeln!(f)?;
        writeln!(f, "*Generated: {report_date}*")?;
    }
    eprintln!("benchmark: wrote {path}");
    Ok(())
}

#[ctor::dtor]
fn flush() {
    if !is_enabled() {
        return;
    }
    if let Err(e) = write_report() {
        eprintln!("benchmark: failed to write report: {e}");
    }
}
