#[cfg(feature = "codama")]
use codama_macros::CodamaPda;
use solana_address::Address;

/// Programmatic signer PDA for an authority whose signatures `verifier` checks.
///
/// Program-derived runtime signer. `Execute` authorizes it as a signer via
/// `invoke_signed` wherever payload instructions reference it, after `verifier` has accepted the
/// corresponding authority's signature over the execution message.
///
/// Binding the verifier program into the address means a verifier can only ever authorize PDAs
/// derived under its own program ID.
///
/// Seeds: `["programmatic-signer", verifier, authority, bump]`
#[cfg_attr(
    feature = "codama",
    derive(CodamaPda),
    codama(seed(type = string(utf8), value = "programmatic-signer")),
    codama(seed(name = "verifier", type = public_key)),
    codama(seed(name = "authority", type = public_key))
)]
pub struct ProgrammaticSigner;

impl ProgrammaticSigner {
    pub const SEED_PREFIX: &[u8] = b"programmatic-signer";

    #[inline(always)]
    pub fn derive_address_and_bump(
        program_id: &Address,
        verifier: &Address,
        authority: &Address,
    ) -> (Address, u8) {
        Address::derive_program_address(
            &[Self::SEED_PREFIX, verifier.as_ref(), authority.as_ref()],
            program_id,
        )
        .expect("failed to derive ProgrammaticSigner from verifier and authority")
    }

    #[inline(always)]
    pub fn derive_address(
        program_id: &Address,
        verifier: &Address,
        authority: &Address,
    ) -> Address {
        let (address, _bump) = Self::derive_address_and_bump(program_id, verifier, authority);
        address
    }

    /// Builds the CPI signer seeds for `invoke_signed`.
    #[inline]
    pub fn signer_seeds<'a>(
        verifier: &'a Address,
        authority: &'a Address,
        bump: &'a u8,
    ) -> [&'a [u8]; 4] {
        [
            Self::SEED_PREFIX,
            verifier.as_ref(),
            authority.as_ref(),
            core::slice::from_ref(bump),
        ]
    }
}

#[cfg(test)]
mod tests {
    use {
        super::ProgrammaticSigner,
        crate::{id, schemes::ed25519},
        solana_address::Address,
    };

    #[test]
    fn derives_deterministic_off_curve_pda() {
        let program_id = Address::from([1; 32]);
        let authority = Address::from([2; 32]);

        let (pda, bump) = ProgrammaticSigner::derive_address_and_bump(
            &program_id,
            &ed25519::VERIFIER_ID,
            &authority,
        );
        assert_eq!(
            pda,
            ProgrammaticSigner::derive_address(&program_id, &ed25519::VERIFIER_ID, &authority)
        );
        let seeds = ProgrammaticSigner::signer_seeds(&ed25519::VERIFIER_ID, &authority, &bump);
        assert_eq!(
            Address::create_program_address(&seeds, &program_id).unwrap(),
            pda,
        );
        assert!(!pda.is_on_curve());
    }

    #[test]
    fn verifier_namespaces_pda() {
        let program_id = Address::from([1; 32]);
        let authority = Address::from([2; 32]);
        assert_ne!(
            ProgrammaticSigner::derive_address(&program_id, &ed25519::VERIFIER_ID, &authority),
            ProgrammaticSigner::derive_address(&program_id, &Address::from([3; 32]), &authority),
        );
    }

    #[test]
    fn derives_frozen_ed25519_golden_vector() {
        let authority: Address = "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9"
            .parse()
            .unwrap();
        let expected: Address = "6FTqcgPmFRy4s2ZffMTksZ4FG3beWg9MCG2YTZ84kZk8"
            .parse()
            .unwrap();
        assert_eq!(
            ProgrammaticSigner::derive_address(&id(), &ed25519::VERIFIER_ID, &authority),
            expected
        );
    }
}
