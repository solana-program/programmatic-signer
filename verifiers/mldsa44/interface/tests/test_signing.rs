//! Checks verification against signatures from the independent `fips204` implementation.

use {
    fips204::{
        ml_dsa_44, pre_hash,
        traits::{KeyGen, SerDes, Signer},
    },
    solana_ml_dsa::ml_dsa_44::VerifyingKey,
    spl_programmatic_signer_mldsa44_verifier_interface::{
        PUBLIC_KEY_LEN, SIGNATURE_LEN,
        signing::{CONTEXT, verify},
    },
    test_case::test_case,
};

fn keypair(seed: u8) -> (ml_dsa_44::PrivateKey, [u8; PUBLIC_KEY_LEN]) {
    let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(&[seed; 32]);
    (sk, pk.into_bytes())
}

fn check(public_key: &[u8; PUBLIC_KEY_LEN], message: &[u8], signature: &[u8]) -> bool {
    let prepared_key = VerifyingKey::<false>::from_bytes(public_key).prepare();
    verify(&prepared_key, message, signature).is_ok()
}

// SHAKE256 absorbs 136-byte blocks. Before the message it absorbs `tr` (64 bytes), two framing
// bytes and the context (23 bytes), so blocks end after 47 and 183 bytes of message.
#[test_case(0)]
#[test_case(1)]
#[test_case(46)]
#[test_case(47)]
#[test_case(48)]
#[test_case(182)]
#[test_case(183)]
#[test_case(184)]
#[test_case(1500)]
#[test_case(5500)]
fn verifies_fips204_signatures(len: usize) {
    for seed in 0..4u8 {
        let (sk, pk) = keypair(seed);
        let message: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
            .collect();
        let signature = sk.try_sign_with_seed(&[9; 32], &message, CONTEXT).unwrap();
        assert!(check(&pk, &message, &signature), "seed {seed}");
    }
}

#[test]
fn rejects_tampered_message_or_signature_and_wrong_key() {
    let (sk, pk) = keypair(2);
    let (_, other_pk) = keypair(200);
    let message = b"execution message".to_vec();
    let signature = sk.try_sign_with_seed(&[9; 32], &message, CONTEXT).unwrap();
    assert!(check(&pk, &message, &signature));
    assert!(!check(&other_pk, &message, &signature));

    let mut tampered_message = message.clone();
    tampered_message[0] ^= 1;
    assert!(!check(&pk, &tampered_message, &signature));

    for byte in [0, 31, 32, 1000, 2335, SIGNATURE_LEN - 1] {
        let mut tampered = signature;
        tampered[byte] ^= 1;
        assert!(!check(&pk, &message, &tampered), "byte {byte}");
    }
}

#[test]
fn rejects_wrong_context_and_hash_ml_dsa() {
    let (sk, pk) = keypair(3);
    let message = b"execution message".to_vec();

    let wrong_context = sk.try_sign_with_seed(&[9; 32], &message, b"other").unwrap();
    assert!(!check(&pk, &message, &wrong_context));
    let no_context = sk.try_sign_with_seed(&[9; 32], &message, &[]).unwrap();
    assert!(!check(&pk, &message, &no_context));
    let hash_ml_dsa = sk
        .try_hash_sign_with_seed(
            &[9; 32],
            &solana_sha256_hasher::hash(&message).to_bytes(),
            CONTEXT,
            &pre_hash::SHA2_256,
        )
        .unwrap();
    assert!(!check(&pk, &message, &hash_ml_dsa));
}

#[test]
fn rejects_signature_of_wrong_length() {
    let (sk, pk) = keypair(4);
    let message = b"execution message".to_vec();
    let signature = sk.try_sign_with_seed(&[9; 32], &message, CONTEXT).unwrap();
    assert!(!check(&pk, &message, &signature[..SIGNATURE_LEN - 1]));
    assert!(!check(
        &pk,
        &message,
        &[signature.as_slice(), &[0]].concat()
    ));
    assert!(!check(&pk, &message, &[]));
}
