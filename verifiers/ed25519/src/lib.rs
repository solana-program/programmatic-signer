//! Ed25519 verifier for the SPL Programmatic Signer program.
//!
//! Implements `Verify` from [`spl_programmatic_signer_verifier_interface`] with strict canonical
//! checks via `brine-ed25519`. The signature is the raw 64-byte Ed25519 signature, and the
//! authority's address is its public key. The program is stateless: it reads no account data and
//! writes nothing.
#![no_std]

use {
    pinocchio::{
        AccountView, Address, ProgramResult, error::ProgramError, no_allocator,
        nostd_panic_handler, program_entrypoint_with_r2,
    },
    spl_programmatic_signer_verifier_interface::VerifierInstruction,
};

/// Byte length of an Ed25519 signature.
pub const SIGNATURE_LEN: usize = 64;

program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: verification reads borrowed instruction data
no_allocator!();
nostd_panic_handler!();

fn process_instruction(
    _program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let Some(VerifierInstruction::Verify { signature, message }) =
        VerifierInstruction::parse(instruction_data)
    else {
        return Err(ProgramError::InvalidInstructionData);
    };
    let [authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let signature: &[u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;

    // The Ed25519 public key is the authority's address, so the account itself is not read
    brine_ed25519::verify_strict(authority.address(), signature, &[message])
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
