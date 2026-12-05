use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::CryptoBackend;
use keygraft::keys::{PublicKey, SignatureBytes};
use keygraft::policy::evaluate_message_signatures;
use keygraft::registry::Algorithm;
use pqpolicy::Policy;

#[test]
fn registry_signatures_feed_pqpolicy_after_cryptographic_verification() {
    let backend = AwsLcBackend;
    let policy = Policy {
        k: 2,
        min_q: 1,
        allow: vec!["ed25519".into(), "ml-dsa-65".into()],
        classical_cutoff: None,
    };
    let message = b"artifact bytes";
    let mut signatures = Vec::new();
    for (algorithm, fill) in [(Algorithm::Ed25519, 41u8), (Algorithm::MlDsa65, 42u8)] {
        let secret = vec![fill; 32];
        let public_bytes = backend.public_from_secret(algorithm, &secret).unwrap();
        let public = PublicKey::from_bytes(algorithm, public_bytes).unwrap();
        let signature = backend.sign(algorithm, &secret, message).unwrap();
        let encoded = URL_SAFE_NO_PAD.encode(signature);
        let signature = SignatureBytes::parse(algorithm, &encoded).unwrap();
        signatures.push((public, signature));
    }
    let result = evaluate_message_signatures(&policy, message, &signatures, &backend, 500).unwrap();
    assert_eq!(result.counted, 2);
    assert_eq!(result.counted_qr, 1);
}


struct DisabledAlgorithmBackend {
    inner: AwsLcBackend,
    disabled: Algorithm,
}

impl CryptoBackend for DisabledAlgorithmBackend {
    fn supports(&self, algorithm: Algorithm) -> bool {
        algorithm != self.disabled
    }

    fn generate_keypair(
        &self,
        algorithm: Algorithm,
    ) -> Result<keygraft::crypto::GeneratedKeypair, keygraft::Error> {
        self.inner.generate_keypair(algorithm)
    }

    fn public_from_secret(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
    ) -> Result<Vec<u8>, keygraft::Error> {
        self.inner.public_from_secret(algorithm, secret_key)
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, keygraft::Error> {
        self.inner.sign(algorithm, secret_key, message)
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, keygraft::Error> {
        self.inner.verify(public_key, message, signature)
    }
}

#[test]
fn disabled_policy_signature_algorithm_is_unsupported() {
    let backend = AwsLcBackend;
    let policy = Policy {
        k: 1,
        min_q: 1,
        allow: vec!["ml-dsa-65".into()],
        classical_cutoff: None,
    };
    let message = b"artifact bytes";
    let secret = vec![42; 32];
    let public_bytes = backend
        .public_from_secret(Algorithm::MlDsa65, &secret)
        .unwrap();
    let public = PublicKey::from_bytes(Algorithm::MlDsa65, public_bytes).unwrap();
    let signature = backend
        .sign(Algorithm::MlDsa65, &secret, message)
        .unwrap();
    let encoded = URL_SAFE_NO_PAD.encode(signature);
    let signature = SignatureBytes::parse(Algorithm::MlDsa65, &encoded).unwrap();
    let filtering = DisabledAlgorithmBackend {
        inner: backend,
        disabled: Algorithm::MlDsa65,
    };
    let err = evaluate_message_signatures(
        &policy,
        message,
        &[(public, signature)],
        &filtering,
        500,
    )
    .unwrap_err();
    assert_eq!(err.code(), keygraft::ErrorCode::UnsupportedAlgorithm);
}
