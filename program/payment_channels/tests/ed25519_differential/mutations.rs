//! Signature mutations for the property-based differential tests, shared by the
//! host harness (`ed25519_differential.rs`) and the SBF runner
//! (`ed25519_bench/runner/tests/bench_and_diff.rs`).
//!
//! Each case starts from a valid signature over a random message and applies
//! one mutation. Besides bit flips and random inputs, the strategy swaps in
//! small-order and non-canonical points for A and R, and sets S to 0, L or
//! S + L, which are the inputs where strict and lax verifiers disagree.

use proptest::prelude::*;

use super::vectors::{ED25519_ORDER_L, EIGHT_TORSION, EIGHT_TORSION_NON_CANONICAL, add_le_256};

#[derive(Debug, Clone)]
pub enum Mutation {
    None,
    FlipPkBit(usize, u8),
    FlipSigBit(usize, u8),
    FlipMsgBit(usize, u8),
    AddOrderLToS,
    SZero,
    SEqualsL,
    SmallOrderA(usize),
    SmallOrderR(usize),
    NonCanonicalA(usize),
    NonCanonicalR(usize),
    RandomAll([u8; 32], [u8; 64]),
}

pub fn mutation_strategy() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        3 => Just(Mutation::None),
        2 => (0usize..32, 0u8..8).prop_map(|(i, b)| Mutation::FlipPkBit(i, b)),
        2 => (0usize..64, 0u8..8).prop_map(|(i, b)| Mutation::FlipSigBit(i, b)),
        2 => (0usize..128, 0u8..8).prop_map(|(i, b)| Mutation::FlipMsgBit(i, b)),
        2 => Just(Mutation::AddOrderLToS),
        1 => Just(Mutation::SZero),
        1 => Just(Mutation::SEqualsL),
        2 => (0..EIGHT_TORSION.len()).prop_map(Mutation::SmallOrderA),
        2 => (0..EIGHT_TORSION.len()).prop_map(Mutation::SmallOrderR),
        1 => (0..EIGHT_TORSION_NON_CANONICAL.len()).prop_map(Mutation::NonCanonicalA),
        1 => (0..EIGHT_TORSION_NON_CANONICAL.len()).prop_map(Mutation::NonCanonicalR),
        2 => (any::<[u8; 32]>(), prop::array::uniform32(any::<u8>()), prop::array::uniform32(any::<u8>()))
            .prop_map(|(pk, r, s)| {
                let mut sig = [0u8; 64];
                sig[..32].copy_from_slice(&r);
                sig[32..].copy_from_slice(&s);
                Mutation::RandomAll(pk, sig)
            }),
    ]
}

/// Apply `mutation` to a valid `(pk, msg, sig)` triple in place.
pub fn apply(mutation: &Mutation, pk: &mut [u8; 32], msg: &mut [u8], sig: &mut [u8; 64]) {
    match *mutation {
        Mutation::None => {}
        Mutation::FlipPkBit(idx, bit) => pk[idx] ^= 1u8 << bit,
        Mutation::FlipSigBit(idx, bit) => sig[idx] ^= 1u8 << bit,
        Mutation::FlipMsgBit(idx, bit) => {
            if !msg.is_empty() {
                let i = idx % msg.len();
                msg[i] ^= 1u8 << bit;
            }
        }
        Mutation::AddOrderLToS => {
            let s: [u8; 32] = sig[32..64].try_into().unwrap();
            if let Some(s_plus_l) = add_le_256(&s, &ED25519_ORDER_L) {
                sig[32..64].copy_from_slice(&s_plus_l);
            }
        }
        Mutation::SZero => sig[32..64].fill(0),
        Mutation::SEqualsL => sig[32..64].copy_from_slice(&ED25519_ORDER_L),
        Mutation::SmallOrderA(i) => *pk = EIGHT_TORSION[i],
        Mutation::SmallOrderR(i) => sig[..32].copy_from_slice(&EIGHT_TORSION[i]),
        Mutation::NonCanonicalA(i) => *pk = EIGHT_TORSION_NON_CANONICAL[i],
        Mutation::NonCanonicalR(i) => sig[..32].copy_from_slice(&EIGHT_TORSION_NON_CANONICAL[i]),
        Mutation::RandomAll(rand_pk, rand_sig) => {
            *pk = rand_pk;
            *sig = rand_sig;
        }
    }
}
