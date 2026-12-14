//! Candidate C: software `sha2::Sha512` (`no_std`) + `brine-ed25519` 1.0
//! `verify_prehashed_strict` (`sol_curve_multiscalar_mul` syscall, NO
//! `sol_sha512` syscall). Isolates the exact CU & binary-size cost of
//! software SHA-512 vs the `sol_sha512` syscall.

#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use sha2::{Digest, Sha512};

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

    let mut hasher = Sha512::new();
    hasher.update(&sig[..32]);
    hasher.update(pk);
    hasher.update(msg);
    let challenge: [u8; 64] = hasher.finalize().into();

    let addr = brine_ed25519::Address::new_from_array(*pk);
    brine_ed25519::verify_prehashed_strict(&addr, sig, &challenge)
        .map_err(|_| ProgramError::InvalidArgument)
}
