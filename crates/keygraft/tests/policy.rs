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
