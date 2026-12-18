#[cfg(feature = "codama")]
use codama_macros::CodamaAccount;
use {
    crate::error::DecodeError,
    solana_address::{ADDRESS_BYTES, Address},
    solana_hash::{HASH_BYTES, Hash},
    solana_sha256_hasher::hashv,
    solana_zero_copy::unaligned::U64,
    wincode::{SchemaRead, SchemaWrite, ZeroCopy},
};

pub const NONCE_INIT_TAG: &[u8] = b"spl-programmatic-signer::nonce::init::v1";
pub const NONCE_EXECUTE_TAG: &[u8] = b"spl-programmatic-signer::nonce::execute::v1";

/// Leading discriminator byte identifying program-owned account layouts.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountDiscriminator {
    /// Zeroed, uninitialized account.
    Uninitialized = 0,
    /// Initialized [`Nonce`] account.
    Nonce = 1,
}

impl AccountDiscriminator {
    /// Returns whether account data is uninitialized (empty or leading `Uninitialized` byte).
    #[inline]
    pub fn is_uninitialized(data: &[u8]) -> bool {
        data.first()
            .is_none_or(|&tag| tag == Self::Uninitialized as u8)
    }
}

/// On-chain data for a caller-created nonce account.
///
/// One authority can control any number of independent nonce accounts. This is useful for
/// when that authority wants to prepare or submit more than one transaction concurrently.
#[derive(Clone, Debug, Default, PartialEq, Eq, SchemaRead, SchemaWrite)]
#[wincode(assert_zero_copy)]
#[repr(C)]
#[cfg_attr(
    feature = "codama",
    derive(CodamaAccount),
    codama(discriminator(field = "discriminator", offset = 0)),
    codama(discriminator(size = 73))
)]
pub struct Nonce {
    /// Account discriminator (`1` for an initialized [`Nonce`], `0` when uninitialized).
    #[cfg_attr(feature = "codama", codama(value = 1))]
    discriminator: u8,
    /// Single-use value that prevents a signed execution message from being replayed.
    #[cfg_attr(feature = "codama", codama(type = public_key))]
    pub nonce: Hash,
    /// Address allowed to consume this nonce and advance its value.
    #[cfg_attr(feature = "codama", codama(type = public_key))]
    pub authority: Address,
    /// Slot the Nonce was initialized at
    #[cfg_attr(feature = "codama", codama(type = number(u64)))]
    pub initialize_slot: U64,
}

impl Nonce {
    pub const DISCRIMINATOR: u8 = AccountDiscriminator::Nonce as u8;

    pub const LEN: usize = 1 + HASH_BYTES + ADDRESS_BYTES + core::mem::size_of::<U64>();

    /// Constructs an initialized Nonce.
    #[inline]
    pub fn new(nonce: Hash, authority: Address, initialize_slot: u64) -> Self {
        Self {
            discriminator: Self::DISCRIMINATOR,
            nonce,
            authority,
            initialize_slot: initialize_slot.into(),
        }
    }

    /// Derives the value for a newly initialized nonce account.
    pub fn derive_initial_nonce(
        program_id: &Address,
        nonce_account: &Address,
        recent_slot_hash: &Hash,
    ) -> Hash {
        hashv(&[
            NONCE_INIT_TAG,              // domain-separates initialization from advancement
            program_id.as_array(),       // binds the derivation to the program address
            nonce_account.as_array(),    // binds the initial value to the nonce-account address
            recent_slot_hash.as_bytes(), // makes reinitialization differ when the latest slot hash changes
        ])
    }

    /// Derives the value that follows `current_nonce` after `Execute`.
    pub fn derive_execute_nonce(
        program_id: &Address,
        nonce_account: &Address,
        current_nonce: &Hash,
        message_hash: &Hash,
    ) -> Hash {
        hashv(&[
            NONCE_EXECUTE_TAG,        // domain-separates execution from initialization
            program_id.as_array(),    // binds the derivation to the program address
            nonce_account.as_array(), // binds each successor to the nonce-account address
            current_nonce.as_bytes(), // makes the successor depend on the current nonce
            message_hash.as_bytes(),  // binds the successor to the authorized execution message
        ])
    }

    /// Borrows nonce state from account data.
    ///
    /// Requires exactly [`Self::LEN`] bytes and accepts the all-zero, uninitialized state.
    /// Use [`Self::view`] when initialized state is required.
    #[inline]
    pub fn view_maybe_uninitialized(account_data: &[u8]) -> Result<&Self, DecodeError> {
        if account_data.len() != Self::LEN {
            return Err(DecodeError::InvalidData);
        }
        Ok(Self::from_bytes(account_data).expect("all values valid after length check"))
    }

    /// Mutably borrows nonce state from account data.
    ///
    /// Performs the same checks as [`Self::view_maybe_uninitialized`], accepting uninitialized state.
    /// Changes to the returned state update the account data in place.
    #[inline]
    pub fn view_maybe_uninitialized_mut(account_data: &mut [u8]) -> Result<&mut Self, DecodeError> {
        if account_data.len() != Self::LEN {
            return Err(DecodeError::InvalidData);
        }
        Ok(Self::from_bytes_mut(account_data).expect("all values valid after length check"))
    }

    /// Borrows initialized nonce state from account data.
    ///
    /// Requires exactly [`Self::LEN`] bytes and [`Self::DISCRIMINATOR`].
    #[inline]
    pub fn view(account_data: &[u8]) -> Result<&Self, DecodeError> {
        let state = Self::view_maybe_uninitialized(account_data)?;
        state.validate_initialized()?;
        Ok(state)
    }

    /// Mutably borrows initialized nonce state from account data.
    ///
    /// Performs the same checks as [`Self::view`]. Changes to the returned state
    /// update the account data in place.
    #[inline]
    pub fn view_mut(account_data: &mut [u8]) -> Result<&mut Self, DecodeError> {
        let state = Self::view_maybe_uninitialized_mut(account_data)?;
        state.validate_initialized()?;
        Ok(state)
    }

    #[inline]
    fn validate_initialized(&self) -> Result<(), DecodeError> {
        if !self.is_initialized() {
            return Err(DecodeError::Uninitialized);
        }
        if self.discriminator != Self::DISCRIMINATOR {
            return Err(DecodeError::InvalidData);
        }
        Ok(())
    }

    /// Returns whether the account has a nonzero discriminator.
    #[inline]
    pub fn is_initialized(&self) -> bool {
        self.discriminator != AccountDiscriminator::Uninitialized as u8
    }
}

#[cfg(test)]
mod tests {
    use {
        super::{AccountDiscriminator, Address, Hash, Nonce},
        crate::error::DecodeError,
        alloc::vec,
        core::mem::{align_of, size_of},
        test_case::test_case,
    };

    #[test]
    fn layout_matches_wincode_serialized_size() {
        assert_eq!(size_of::<Nonce>(), Nonce::LEN);
        assert_eq!(align_of::<Nonce>(), 1);
        assert_eq!(Nonce::LEN, 73);

        let account = Nonce::new(
            Hash::new_from_array([1; 32]),
            Address::new_from_array([2; 32]),
            42,
        );

        assert_eq!(
            wincode::serialized_size(&account).unwrap() as usize,
            Nonce::LEN
        );
        let bytes = wincode::serialize(&account).unwrap();
        assert_eq!(bytes[0], Nonce::DISCRIMINATOR);
        assert_eq!(bytes.len(), Nonce::LEN);
    }

    #[test]
    fn derivations_match_frozen_vectors() {
        let program_id = Address::from([1; 32]);
        let nonce_account = Address::from([2; 32]);
        let recent_slot_hash = Hash::from([3; 32]);
        let message_hash = Hash::from([4; 32]);

        assert_eq!(
            Nonce::derive_initial_nonce(&program_id, &nonce_account, &recent_slot_hash),
            "AeYMqup6fhQgEVWnzv8YhWq93CfS3CbbaiQJPAfWmqze"
                .parse::<Hash>()
                .unwrap()
        );

        let current_nonce: Hash = "GgBaCs3NCBuZN12kCJgAW63ydqohFkHEdfdEXBPzLHq"
            .parse()
            .unwrap();
        assert_eq!(
            Nonce::derive_execute_nonce(&program_id, &nonce_account, &current_nonce, &message_hash),
            "rgbZ9Fp4bPiLtLk1n3PtY6TExCek2irAuPo8p4m5uoN"
                .parse::<Hash>()
                .unwrap()
        );
    }

    #[test_case(0, 0, 0; "zero fields with discriminator")]
    #[test_case(1, 0, 0; "nonzero nonce only")]
    #[test_case(0, 2, 0; "nonzero authority only")]
    #[test_case(0, 0, 42; "nonzero initialize slot only")]
    #[test_case(1, 2, 42; "all fields nonzero")]
    fn views_decode_initialized_state(nonce: u8, authority: u8, initialize_slot: u64) {
        let mut data = [0; Nonce::LEN];
        data[0] = Nonce::DISCRIMINATOR;
        data[1..33].fill(nonce);
        data[33..65].fill(authority);
        data[65..].copy_from_slice(&initialize_slot.to_le_bytes());
        let expected = Nonce::new(
            Hash::new_from_array([nonce; 32]),
            Address::new_from_array([authority; 32]),
            initialize_slot,
        );

        assert!(expected.is_initialized());
        assert_eq!(Nonce::view_maybe_uninitialized(&data).unwrap(), &expected);
        assert_eq!(
            Nonce::view_maybe_uninitialized_mut(&mut data).unwrap(),
            &expected
        );
        assert_eq!(Nonce::view(&data).unwrap(), &expected);
        assert_eq!(Nonce::view_mut(&mut data).unwrap(), &expected);
    }

    #[test]
    fn views_handle_uninitialized_state() {
        let mut data = [0; Nonce::LEN];
        let expected = Nonce::default();

        assert!(!expected.is_initialized());
        assert_eq!(Nonce::view_maybe_uninitialized(&data).unwrap(), &expected);
        assert_eq!(
            Nonce::view_maybe_uninitialized_mut(&mut data).unwrap(),
            &expected
        );
        assert_eq!(Nonce::view(&data), Err(DecodeError::Uninitialized));
        assert_eq!(Nonce::view_mut(&mut data), Err(DecodeError::Uninitialized));
    }

    #[test_case(0, false, DecodeError::Uninitialized; "zero tag with nonzero payload")]
    #[test_case(2, true, DecodeError::InvalidData; "next tag")]
    #[test_case(u8::MAX, true, DecodeError::InvalidData; "max tag")]
    fn views_reject_invalid_discriminators(tag: u8, initialized: bool, expected: DecodeError) {
        let mut data = [1; Nonce::LEN];
        data[0] = tag;

        assert_eq!(
            Nonce::view_maybe_uninitialized(&data)
                .unwrap()
                .is_initialized(),
            initialized
        );
        assert_eq!(AccountDiscriminator::is_uninitialized(&data), !initialized);
        assert_eq!(Nonce::view(&data), Err(expected));
        assert_eq!(Nonce::view_mut(&mut data), Err(expected));
    }

    #[test]
    fn account_discriminator_detects_uninitialized_slices() {
        assert!(AccountDiscriminator::is_uninitialized(&[]));
        assert!(AccountDiscriminator::is_uninitialized(&[0]));
        assert!(AccountDiscriminator::is_uninitialized(&[0, 1, 2]));
        assert!(!AccountDiscriminator::is_uninitialized(&[
            Nonce::DISCRIMINATOR
        ]));
        assert!(!AccountDiscriminator::is_uninitialized(&[2]));
    }

    #[test]
    fn views_accept_unaligned_data() {
        #[repr(align(8))]
        struct AlignedData([u8; Nonce::LEN + 1]);

        let mut storage = AlignedData([1; Nonce::LEN + 1]);
        let data = &mut storage.0[1..];
        let expected = Nonce::new(
            Hash::new_from_array([1; 32]),
            Address::new_from_array([1; 32]),
            u64::from_le_bytes([1; 8]),
        );
        assert_eq!(Nonce::view_maybe_uninitialized(data).unwrap(), &expected);
        assert_eq!(
            Nonce::view_maybe_uninitialized_mut(data).unwrap(),
            &expected
        );
        assert_eq!(Nonce::view(data).unwrap(), &expected);
        assert_eq!(Nonce::view_mut(data).unwrap(), &expected);
    }

    #[test_case(0, 0; "empty")]
    #[test_case(Nonce::LEN - 1, 0; "truncated zeroed")]
    #[test_case(Nonce::LEN - 1, 1; "truncated nonzero")]
    #[test_case(Nonce::LEN + 1, 0; "trailing zeroed")]
    #[test_case(Nonce::LEN + 1, 1; "trailing nonzero")]
    fn views_reject_wrong_lengths(len: usize, value: u8) {
        let mut data = vec![value; len];
        assert_eq!(Nonce::view(&data), Err(DecodeError::InvalidData));
        assert_eq!(Nonce::view_mut(&mut data), Err(DecodeError::InvalidData));
        assert_eq!(
            Nonce::view_maybe_uninitialized(&data),
            Err(DecodeError::InvalidData)
        );
        assert_eq!(
            Nonce::view_maybe_uninitialized_mut(&mut data),
            Err(DecodeError::InvalidData)
        );
    }

    #[test_case(Nonce::view_maybe_uninitialized_mut, 0; "initialize")]
    #[test_case(Nonce::view_mut, 1; "update")]
    fn mutable_views_update_the_original_bytes(
        view: fn(&mut [u8]) -> Result<&mut Nonce, DecodeError>,
        initial: u8,
    ) {
        let mut data = [initial; Nonce::LEN];
        let state = view(&mut data).unwrap();
        *state = Nonce::new(
            Hash::new_from_array([2; 32]),
            Address::new_from_array([3; 32]),
            42,
        );

        assert_eq!(data[0], Nonce::DISCRIMINATOR);
        assert_eq!(&data[1..33], &[2; 32]);
        assert_eq!(&data[33..65], &[3; 32]);
        assert_eq!(&data[65..], &42u64.to_le_bytes());
    }
}
