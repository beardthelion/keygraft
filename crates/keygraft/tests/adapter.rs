use std::collections::HashMap;
use std::path::Path;

use keygraft::adapter::{resolve_identity, AdapterError, IdentityLogStore};
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::CryptoBackend;
use keygraft::keys::{PublicKey, RootDid};
use keygraft::registry::Algorithm;
use keygraft::state::InMemoryState;
use keygraft::verify::VerifierConfig;
use keygraft::ErrorCode;

struct MemoryStore {
    logs: HashMap<String, Vec<Vec<u8>>>,
}

impl IdentityLogStore for MemoryStore {
    fn load_log(&mut self, did: &str) -> Result<Option<Vec<Vec<u8>>>, String> {
        Ok(self.logs.get(did).cloned())
    }
}

fn valid_binding_log() -> (String, Vec<Vec<u8>>) {
    let vector: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors/v0/positive/valid-binding.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let log = vector["log"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().as_bytes().to_vec())
        .collect::<Vec<_>>();
    let envelope: serde_json::Value = serde_json::from_slice(&log[0]).unwrap();
    (envelope["body"]["did"].as_str().unwrap().to_owned(), log)
}

#[test]
fn adapter_resolves_current_keys_for_a_stored_identity() {
    let (did, log) = valid_binding_log();
    let mut store = MemoryStore {
        logs: HashMap::from([(did.clone(), log)]),
    };
    let mut state = InMemoryState::new();
    let output = resolve_identity(
        &did,
        &mut store,
        &[],
        Some(&mut state),
        1000,
        &VerifierConfig::default(),
        &AwsLcBackend,
    )
    .unwrap();
    assert_eq!(output.current_keys().len(), 2);
    assert!(!output.anchored());
    assert!(!output.forked());
}

#[test]
fn adapter_rejects_a_log_for_a_different_identity() {
    let (_did, log) = valid_binding_log();
    let secret = vec![7; 32];
    let public = AwsLcBackend
        .public_from_secret(Algorithm::Ed25519, &secret)
        .unwrap();
    let public = PublicKey::from_bytes(Algorithm::Ed25519, public).unwrap();
    let wrong_did = RootDid::from_key(&public).unwrap();
    let mut store = MemoryStore {
        logs: HashMap::from([(wrong_did.as_str().to_owned(), log)]),
    };
    let err = resolve_identity(
        wrong_did.as_str(),
        &mut store,
        &[],
        None,
        1000,
        &VerifierConfig::default(),
        &AwsLcBackend,
    )
    .unwrap_err();
    match err {
        AdapterError::Verification(error) => assert_eq!(error.code(), ErrorCode::BadDid),
        other => panic!("expected verification error, got {other:?}"),
    }
}

#[test]
fn adapter_reports_unknown_identity_without_verifying() {
    let (did, _log) = valid_binding_log();
    let mut store = MemoryStore {
        logs: HashMap::new(),
    };
    let err = resolve_identity(
        &did,
        &mut store,
        &[],
        None,
        1000,
        &VerifierConfig::default(),
        &AwsLcBackend,
    )
    .unwrap_err();
    assert!(matches!(err, AdapterError::UnknownIdentity(_)));
}
