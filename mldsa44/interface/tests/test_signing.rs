//! Checks verification against signatures from the independent `fips204` implementation.

use {
    fips204::{
        ml_dsa_44, pre_hash,
        traits::{KeyGen, SerDes, Signer},
    },
    solana_ml_dsa::ml_dsa_44::VerifyingKey,
    solana_sha256_hasher::hashv,
    spl_mldsa44_programmatic_signer_interface::{
        signing::{CONTEXT, verify},
        state::{IDENTITY_LEN, Identity, PREPARED_KEY_OFFSET, PREPARED_VERSION, PUBLIC_KEY_OFFSET},
    },
};

fn keypair(seed: u8) -> (ml_dsa_44::PrivateKey, [u8; 1312]) {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
    (sk, pk.into_bytes())
}

fn check(public_key: &[u8; 1312], message: &[u8], signature: &[u8; 2420]) -> bool {
    let prepared_key = VerifyingKey::<false>::from_bytes(public_key).prepare();
    verify(&prepared_key, message, signature).is_ok()
}

/// Identity account data for `public_key`, as registration writes it.
fn identity_data(public_key: &[u8; 1312]) -> Vec<u8> {
    let mut data = vec![0u8; PREPARED_KEY_OFFSET];
    data[0] = PREPARED_VERSION;
    data[PUBLIC_KEY_OFFSET..].copy_from_slice(public_key);
    data.extend_from_slice(
        VerifyingKey::<false>::from_bytes(public_key)
            .prepare()
            .as_bytes(),
    );
    data
}

#[test]
fn verifies_fips204_signatures() {
    for seed in 0..8u8 {
        let (sk, pk) = keypair(seed);
        for len in [0usize, 1, 135, 136, 137, 1500, 5500] {
            let message: Vec<u8> = (0..len)
                .map(|i| (i * 7 + usize::from(seed)) as u8)
                .collect();
            let signature = sk.try_sign_with_seed(&[9; 32], &message, CONTEXT).unwrap();
            assert!(check(&pk, &message, &signature), "len {len}");
        }
    }
}

#[test]
fn rejects_tampering_wrong_key_context_and_hash_ml_dsa() {
    let (sk, pk) = keypair(2);
    let (_, other_pk) = keypair(200);
    let message = b"execution message".to_vec();
    let signature = sk.try_sign_with_seed(&[9; 32], &message, CONTEXT).unwrap();
    assert!(check(&pk, &message, &signature));
    assert!(!check(&other_pk, &message, &signature));

    let mut tampered_message = message.clone();
    tampered_message[0] ^= 1;
    assert!(!check(&pk, &tampered_message, &signature));

    for byte in [0, 31, 32, 1000, 2335, 2419] {
        let mut tampered = signature;
        tampered[byte] ^= 1;
        assert!(!check(&pk, &message, &tampered), "byte {byte}");
    }

    let wrong_context = sk.try_sign_with_seed(&[9; 32], &message, b"other").unwrap();
    assert!(!check(&pk, &message, &wrong_context));
    let no_context = sk.try_sign_with_seed(&[9; 32], &message, &[]).unwrap();
    assert!(!check(&pk, &message, &no_context));
    let hash_ml_dsa = sk
        .try_hash_sign_with_seed(
            &[9; 32],
            hashv(&[&message]).as_bytes(),
            CONTEXT,
            &pre_hash::SHA2_256,
        )
        .unwrap();
    assert!(!check(&pk, &message, &hash_ml_dsa));
}

#[test]
fn view_accepts_only_complete_current_version_identities() {
    let (_, pk) = keypair(3);
    let mut data = identity_data(&pk);
    assert_eq!(data.len(), IDENTITY_LEN);
    let view = Identity::view(&data).unwrap();
    assert_eq!(view.public_key, &pk);

    for len in [0, 1, 10_240, 20_480, IDENTITY_LEN - 1] {
        assert!(Identity::view(&data[..len]).is_none(), "len {len}");
    }
    let mut trailing = data.clone();
    trailing.push(0);
    assert!(Identity::view(&trailing).is_none());
    for version in [0, PREPARED_VERSION + 1, 255] {
        data[0] = version;
        assert!(Identity::view(&data).is_none(), "version {version}");
    }
}
