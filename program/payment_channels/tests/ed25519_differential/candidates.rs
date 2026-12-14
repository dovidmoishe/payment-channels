//! Host-side verifier implementations used to validate the harness:
//! - [`DalekV2StrictVerifier`]: `ed25519-dalek` 2.x `verify_strict` (expected to
//!   match Agave's precompile — which uses `ed25519-dalek` 1.0.1 `verify_strict`
//!   — or expose any 1.x vs 2.x discrepancy!).
//! - [`DalekV2NonStrictVerifier`]: `ed25519-dalek` 2.x non-strict `verify`
//!   (intentionally lax canary; MUST be caught by the differential suite).

use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use super::harness::Verifier;

/// `ed25519-dalek` 2.x `VerifyingKey::verify_strict`.
pub struct DalekV2StrictVerifier;

impl Verifier for DalekV2StrictVerifier {
    fn name(&self) -> &'static str {
        "ed25519-dalek-2-verify_strict"
    }

    fn verify(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pk) else {
            return false;
        };
        let sig = Signature::from_bytes(sig);
        vk.verify_strict(msg, &sig).is_ok()
    }
}

/// `ed25519-dalek` 2.x non-strict `VerifyingKey::verify`.
/// Does not reject small-order A/R, so it must disagree with the precompile on
/// strictness edge cases.
pub struct DalekV2NonStrictVerifier;

impl Verifier for DalekV2NonStrictVerifier {
    fn name(&self) -> &'static str {
        "ed25519-dalek-2-verify-nonstrict"
    }

    fn verify(&self, pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(pk) else {
            return false;
        };
        let sig = Signature::from_bytes(sig);
        vk.verify(msg, &sig).is_ok()
    }
}
