use {
    crate::{
        identity::{process_grow_identity, process_register_identity},
        verify::process_verify,
    },
    pinocchio::{
        AccountView, Address, ProgramResult, error::ProgramError, no_allocator,
        nostd_panic_handler, program_entrypoint_with_r2,
    },
    spl_programmatic_signer_mldsa44_verifier_interface::instruction::IdentityInstruction,
    spl_programmatic_signer_verifier_interface::{VerifierInstruction, Verify},
};

program_entrypoint_with_r2!(process_instruction);
// Nothing allocates: instructions read borrowed instruction and account data
no_allocator!();
nostd_panic_handler!();

fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    // `Verify` starts with an 8-byte discriminator, so it never parses as an identity instruction
    if let Some(VerifierInstruction::Verify(Verify { signature, message })) =
        VerifierInstruction::parse(instruction_data)
    {
        return process_verify(program_id, accounts, signature, message);
    }

    match IdentityInstruction::parse(instruction_data) {
        Some(IdentityInstruction::RegisterIdentity { public_key }) => {
            process_register_identity(program_id, accounts, public_key)
        }
        Some(IdentityInstruction::GrowIdentity) => process_grow_identity(program_id, accounts),
        None => Err(ProgramError::InvalidInstructionData),
    }
}
