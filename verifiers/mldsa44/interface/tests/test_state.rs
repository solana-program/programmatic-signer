use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes},
    },
    solana_ml_dsa::ml_dsa_44::VerifyingKey,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        PUBLIC_KEY_LEN,
        state::{
            IDENTITY_LEN, Identity, IdentityError, IdentityHeader, PREPARED_KEY_LEN, identity_data,
        },
    },
    test_case::test_case,
};

fn public_key() -> [u8; PUBLIC_KEY_LEN] {
    let (pk, _) = ml_dsa_44::KG::keygen_from_seed(&[3; 32]);
    pk.into_bytes()
}

#[test]
fn layout_matches_documented_offsets() {
    assert_eq!(IdentityHeader::LEN, 1316);
    assert_eq!(PREPARED_KEY_LEN, 20_544);
    assert_eq!(IDENTITY_LEN, 21_860);
}

#[test]
fn views_complete_identity() {
    let public_key = public_key();
    let data = identity_data(&public_key);
    assert_eq!(data.len(), IDENTITY_LEN);
    // No extra accounts, then the version and padding
    assert_eq!(data[..4], [0, IdentityHeader::PREPARED_VERSION, 0, 0]);

    let identity = Identity::view(&data).unwrap();
    assert_eq!(identity.header, &IdentityHeader::new(&public_key));
    assert_eq!(identity.header.version(), IdentityHeader::PREPARED_VERSION);
    assert_eq!(identity.header.public_key, public_key);
    assert_eq!(
        identity.prepared_key.as_bytes(),
        VerifyingKey::<false>::from_bytes(&public_key)
            .prepare()
            .as_bytes()
    );
}

#[test_case(0)]
#[test_case(1)]
#[test_case(IdentityHeader::LEN)]
#[test_case(10_240; "after registration")]
#[test_case(20_480; "after first growth")]
#[test_case(IDENTITY_LEN - 1)]
fn rejects_incomplete_identity(len: usize) {
    let data = identity_data(&public_key());
    assert_eq!(
        Identity::view(&data[..len]).err(),
        Some(IdentityError::InvalidLength)
    );
}

#[test]
fn rejects_trailing_bytes() {
    let mut data = identity_data(&public_key());
    data.push(0);
    assert_eq!(
        Identity::view(&data).err(),
        Some(IdentityError::InvalidLength)
    );
}

#[test]
fn rejects_misaligned_data() {
    let data = identity_data(&public_key());
    let mut buffer = vec![0; IDENTITY_LEN + 4];
    // One of the first two offsets is not a multiple of four
    let offset = usize::from(buffer.as_ptr().addr().is_multiple_of(4));
    buffer[offset..][..IDENTITY_LEN].copy_from_slice(&data);
    assert_eq!(
        Identity::view(&buffer[offset..][..IDENTITY_LEN]).err(),
        Some(IdentityError::Misaligned)
    );
}

#[test_case(0; "uninitialized")]
#[test_case(IdentityHeader::PREPARED_VERSION + 1; "next version")]
#[test_case(u8::MAX; "max version")]
fn rejects_other_versions(version: u8) {
    let mut data = identity_data(&public_key());
    data[1] = version;
    assert_eq!(
        Identity::view(&data).err(),
        Some(IdentityError::UnknownVersion)
    );
    assert_eq!(
        IdentityHeader::view(&data),
        Err(IdentityError::UnknownVersion)
    );
}

#[test_case(IdentityHeader::LEN)]
#[test_case(10_240; "after registration")]
#[test_case(IDENTITY_LEN)]
fn views_header_of_partial_or_complete_identity(len: usize) {
    let public_key = public_key();
    let data = identity_data(&public_key);
    assert_eq!(
        IdentityHeader::view(&data[..len]).unwrap().public_key,
        public_key
    );
}

#[test]
fn rejects_truncated_header() {
    let data = identity_data(&public_key());
    assert_eq!(
        IdentityHeader::view(&data[..IdentityHeader::LEN - 1]),
        Err(IdentityError::InvalidLength)
    );
}

#[test]
fn init_writes_header_in_place() {
    let public_key = public_key();
    let mut data = vec![0xff; 10_240];
    let header = IdentityHeader::init(&mut data, &public_key).unwrap();
    assert_eq!(header, &IdentityHeader::new(&public_key));
    assert_eq!(
        data[..IdentityHeader::LEN],
        identity_data(&public_key)[..IdentityHeader::LEN]
    );
    // Only the header is written
    assert!(data[IdentityHeader::LEN..].iter().all(|&byte| byte == 0xff));
}

#[test]
fn init_rejects_data_shorter_than_header() {
    let mut data = vec![0; IdentityHeader::LEN - 1];
    assert_eq!(
        IdentityHeader::init(&mut data, &public_key()),
        Err(IdentityError::InvalidLength)
    );
}
