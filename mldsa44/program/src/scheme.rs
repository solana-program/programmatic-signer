use {
    pinocchio::{AccountView, ProgramResult, error::ProgramError},
    spl_mldsa44_programmatic_signer_interface::{
        ID, instruction::MlDsa44Signature, signing, state::Identity,
    },
    spl_programmatic_signer_core::{error::Error, scheme::SignatureScheme},
};

pub struct MlDsa44;

impl SignatureScheme for MlDsa44 {
    type Signature = MlDsa44Signature;

    /// Verifies `signature` against the identity account in the authority's signer slot.
    ///
    /// Only this program can write accounts it owns, and it only writes identity accounts at the
    /// PDA of the key they store, so an owned, complete identity is the key's registered identity.
    fn verify(
        authority: &AccountView,
        signature: &Self::Signature,
        message_bytes: &[u8],
    ) -> ProgramResult {
        if !authority.owned_by(&ID) {
            return Err(ProgramError::IllegalOwner);
        }
        let data = authority.try_borrow()?;
        let identity = Identity::view(&data).ok_or(ProgramError::InvalidAccountData)?;

        signing::verify(identity.prepared_key, message_bytes, &signature.0)
            .map_err(|_| Error::InvalidSignature.into())
    }
}
