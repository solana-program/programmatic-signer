use {
    pinocchio::{AccountView, Address, ProgramResult, error::ProgramError},
    spl_programmatic_signer_mldsa44_verifier_interface::{SIGNATURE_LEN, signing, state::Identity},
};

/// Verifies `signature` by the identity account in `accounts[0]` over `message`.
///
/// This program only creates identity accounts at the PDA of the key they store, and only it can
/// write accounts it owns, so a complete identity that it owns is bound to the authority's
/// address.
pub fn process_verify(
    program_id: &Address,
    accounts: &[AccountView],
    signature: &[u8],
    message: &[u8],
) -> ProgramResult {
    let [authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if signature.len() != SIGNATURE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    if !authority.owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    let data = authority.try_borrow()?;
    let identity = Identity::view(&data).map_err(|_| ProgramError::InvalidAccountData)?;

    signing::verify(identity.prepared_key, message, signature)
        .map_err(|_| ProgramError::MissingRequiredSignature)
}
