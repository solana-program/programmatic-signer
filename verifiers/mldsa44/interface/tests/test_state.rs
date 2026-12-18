use {
    fips204::{
        ml_dsa_44,
        traits::{KeyGen, SerDes},
    },
    solana_ml_dsa::ml_dsa_44::VerifyingKey,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        PUBLIC_KEY_LEN,
        state::{IDENTITY_LEN, Identity, IdentityHeader, PREPARED_KEY_LEN, identity_data},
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
    assert_eq!(data[..4], [IdentityHeader::PREPARED_VERSION, 0, 0, 0]);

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
    assert!(Identity::view(&data[..len]).is_none());
}

#[test]
fn rejects_trailing_bytes() {
    let mut data = identity_data(&public_key());
    data.push(0);
    assert!(Identity::view(&data).is_none());
}

#[test_case(0; "uninitialized")]
#[test_case(IdentityHeader::PREPARED_VERSION + 1; "next version")]
#[test_case(u8::MAX; "max version")]
fn rejects_other_versions(version: u8) {
    let mut data = identity_data(&public_key());
    data[0] = version;
    assert!(Identity::view(&data).is_none());
    assert!(IdentityHeader::view(&data).is_none());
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
    assert!(IdentityHeader::view(&data[..IdentityHeader::LEN - 1]).is_none());
}
