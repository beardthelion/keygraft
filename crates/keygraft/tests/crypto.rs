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
fn algorithms() -> [Algorithm; 4] {
    [
        Algorithm::Ed25519,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
    ]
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
