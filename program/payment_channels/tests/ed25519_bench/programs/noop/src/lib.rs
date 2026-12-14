//! Minimal baseline SBF program: parses the same `(pk, sig, msg)` instruction
//! layout as the Ed25519 candidate programs and returns `Ok(())` immediately.
//! Used to measure baseline entrypoint CU and `.so` overhead.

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
    core::hint::black_box((pk, sig, msg));
    Ok(())
}
