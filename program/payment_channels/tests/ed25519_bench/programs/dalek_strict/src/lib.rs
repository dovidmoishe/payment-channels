//! Candidate A: pure-software `ed25519-dalek` 2.2 `verify_strict` compiled to
//! SBF (`no_std`, `fast` precomputed tables, software SHA-512, no curve syscalls).
//! Does not run correctly on SBF: `cargo build-sbf` reports the entrypoint
//! frame 3,392 bytes over the 4 KiB stack-frame limit. At runtime it aborts on
//! a field-limb subtraction overflow after ~796k CU (with overflow checks off it
//! hits the 1.4M CU cap instead); the frame overflow is the likely cause. Kept
//! to document that a pure-software verifier is not an option as-is.

#![no_std]

use ed25519_dalek::{Signature, VerifyingKey};
use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};

pinocchio::program_entrypoint!(process_instruction);
pinocchio::no_allocator!();
pinocchio::nostd_panic_handler!();

fn process_instruction(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.len() < 96 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let pk: &[u8; 32] = instruction_data[0..32].try_into().unwrap();
    let sig: &[u8; 64] = instruction_data[32..96].try_into().unwrap();
    let msg: &[u8] = &instruction_data[96..];

    let vk = VerifyingKey::from_bytes(pk).map_err(|_| ProgramError::InvalidArgument)?;
    let sig = Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig)
        .map_err(|_| ProgramError::InvalidArgument)
}
