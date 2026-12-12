#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
use keygraft::crypto::aws_lc::AwsLcBackend;
#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
use keygraft::crypto::rustcrypto::RustCryptoBackend;
#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
use keygraft::keys::PublicKey;
#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
use keygraft::registry::Algorithm;

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
const SEED: [u8; 32] = [7u8; 32];
#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
const BODY: &[u8] = br#"{"created":1,"did":"did:key:zexample","keys":[],"next":"uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","prev":null,"seq":0,"type":"binding","v":0}"#;

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
fn algorithms() -> [Algorithm; 6] {
    [
        Algorithm::Ed25519,
        Algorithm::P256,
        Algorithm::Secp256k1,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
    ]
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
fn scalar_gt(left: &[u8], right: &[u8]) -> bool {
    left.iter().cmp(right.iter()).is_gt()
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
fn half_order(order: &[u8; 32]) -> [u8; 32] {
    let mut half = [0u8; 32];
    let mut carry = 0u8;
    for (index, byte) in order.iter().enumerate() {
        half[index] = (carry << 7) | (byte >> 1);
        carry = byte & 1;
    }
    half
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
fn complement_s(signature: &[u8], order: &[u8; 32]) -> Vec<u8> {
    let mut complemented = signature.to_vec();
    let mut borrow = 0u8;
    for index in (0..32).rev() {
        let minuend = order[index];
        let subtrahend = signature[32 + index].wrapping_add(borrow);
        complemented[32 + index] = minuend.wrapping_sub(subtrahend);
        borrow =
            u8::from(minuend < subtrahend || (borrow == 1 && signature[32 + index] == u8::MAX));
    }
    assert_eq!(borrow, 0);
    complemented
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
fn high_s_signature(signature: &[u8], order: &[u8; 32]) -> Vec<u8> {
    let half = half_order(order);
    if scalar_gt(&signature[32..64], &half) {
        signature.to_vec()
    } else {
        complement_s(signature, order)
    }
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
#[test]
fn backends_derive_same_public_keys_and_cross_verify() {
    let aws = AwsLcBackend;
    let rust = RustCryptoBackend;
    for algorithm in algorithms() {
        let aws_public = aws.public_from_secret(algorithm, &SEED).unwrap();
        let rust_public = rust.public_from_secret(algorithm, &SEED).unwrap();
        assert_eq!(
            aws_public, rust_public,
            "public key mismatch for {algorithm:?}"
        );
        let public = PublicKey::from_bytes(algorithm, rust_public).unwrap();
        let message = signing_bytes(SignatureType::Binding, BODY);

        let aws_sig = aws.sign(algorithm, &SEED, &message).unwrap();
        assert!(rust.verify(&public, &message, &aws_sig).unwrap());

        let rust_sig = rust.sign(algorithm, &SEED, &message).unwrap();
        assert!(aws.verify(&public, &message, &rust_sig).unwrap());
    }
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
#[test]
fn generated_keypairs_sign_and_verify() {
    for backend in [AwsLcBackend.backend(), RustCryptoBackend.backend()] {
        for algorithm in algorithms() {
            let generated = backend.generate_keypair(algorithm).unwrap();
            let public = PublicKey::from_bytes(algorithm, generated.public_key).unwrap();
            let message = signing_bytes(SignatureType::Rotation, BODY);
            let signature = backend
                .sign(algorithm, &generated.secret_key, &message)
                .unwrap();
            assert_eq!(signature.len(), algorithm.signature_len());
            assert!(backend.verify(&public, &message, &signature).unwrap());
        }
    }
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
#[test]
fn record_type_domain_separation_is_enforced() {
    let aws = AwsLcBackend;
    let public_bytes = aws.public_from_secret(Algorithm::MlDsa65, &SEED).unwrap();
    let public = PublicKey::from_bytes(Algorithm::MlDsa65, public_bytes).unwrap();
    let binding_message = signing_bytes(SignatureType::Binding, BODY);
    let rotation_message = signing_bytes(SignatureType::Rotation, BODY);
    assert_ne!(binding_message, rotation_message);

    let signature = aws
        .sign(Algorithm::MlDsa65, &SEED, &binding_message)
        .unwrap();
    assert!(aws.verify(&public, &binding_message, &signature).unwrap());
    assert!(!aws.verify(&public, &rotation_message, &signature).unwrap());
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
#[test]
fn wrong_secret_is_rejected() {
    let aws = AwsLcBackend;
    assert!(aws
        .public_from_secret(Algorithm::Ed25519, &[0u8; 31])
        .is_err());
    assert!(aws.sign(Algorithm::MlDsa65, &[0u8; 31], b"msg").is_err());
}

#[cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]
#[test]
fn high_s_ecdsa_signatures_verify_in_both_backends() {
    const P256_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    const SECP256K1_ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36,
        0x41, 0x41,
    ];
    let aws = AwsLcBackend;
    let rust = RustCryptoBackend;
    let message = signing_bytes(SignatureType::Rotation, BODY);
    for (algorithm, order) in [
        (Algorithm::P256, P256_ORDER),
        (Algorithm::Secp256k1, SECP256K1_ORDER),
    ] {
        let public_bytes = rust.public_from_secret(algorithm, &SEED).unwrap();
        let public = PublicKey::from_bytes(algorithm, public_bytes).unwrap();
        let signature = rust.sign(algorithm, &SEED, &message).unwrap();
        let high = high_s_signature(&signature, &order);
        assert!(scalar_gt(&high[32..64], &half_order(&order)));
        assert!(
            rust.verify(&public, &message, &high).unwrap(),
            "rust backend rejected high-S {algorithm:?}"
        );
        assert!(
            aws.verify(&public, &message, &high).unwrap(),
            "aws-lc backend rejected high-S {algorithm:?}"
        );
    }
}
