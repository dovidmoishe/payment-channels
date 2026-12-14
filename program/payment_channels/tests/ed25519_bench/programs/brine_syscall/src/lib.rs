//! Candidate B: `brine-ed25519` 1.0 `verify_strict` compiled to SBF
//! (`sol_sha512` syscall + `sol_curve_multiscalar_mul` curve25519 syscall).

#![no_std]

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

    let addr = brine_ed25519::Address::new_from_array(*pk);
    brine_ed25519::verify_strict(&addr, sig, &[msg]).map_err(|_| ProgramError::InvalidArgument)
}
