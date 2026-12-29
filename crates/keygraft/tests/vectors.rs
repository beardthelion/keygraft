#![cfg(all(feature = "backend-aws-lc", feature = "backend-rustcrypto"))]

use std::path::Path;

use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::rustcrypto::RustCryptoBackend;
use keygraft::crypto::{CryptoBackend, GeneratedKeypair};
use keygraft::keys::PublicKey;
use keygraft::registry::Algorithm;
use keygraft::state::InMemoryState;
use keygraft::verify::{verify_log, VerifierConfig};
use keygraft::Error;

struct FilteringBackend<'a> {
    inner: &'a dyn CryptoBackend,
    disabled: Vec<Algorithm>,
}

impl CryptoBackend for FilteringBackend<'_> {
    fn supports(&self, algorithm: Algorithm) -> bool {
        !self.disabled.contains(&algorithm)
    }

    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error> {
        self.inner.generate_keypair(algorithm)
    }

    fn public_from_secret(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.inner.public_from_secret(algorithm, secret_key)
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.inner.sign(algorithm, secret_key, message)
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        self.inner.verify(public_key, message, signature)
    }
}

fn strings(value: &serde_json::Value, field: &str) -> Vec<Vec<u8>> {
    value
        .get(field)
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::as_bytes)
                .map(<[u8]>::to_vec)
                .collect()
        })
        .unwrap_or_default()
}

fn config(value: &serde_json::Value, spec_version: u64) -> (VerifierConfig, Vec<Algorithm>) {
    let empty = serde_json::Value::Null;
    let config = value.get("config").unwrap_or(&empty);
    let verifier = VerifierConfig {
        classical_cutoff: config.get("cutoff").and_then(serde_json::Value::as_u64),
        trusted_witnesses: config
            .get("witnesses")
            .and_then(serde_json::Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        anchor_threshold: config
            .get("anchor_threshold")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default() as usize,
        max_record_version: spec_version,
    };
    let disabled = config
        .get("disabled_algorithms")
        .and_then(serde_json::Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(|tag| Algorithm::from_tag(tag).unwrap())
                .collect()
        })
        .unwrap_or_default();
    (verifier, disabled)
}

fn verify_outcome(
    vector: &serde_json::Value,
    log_field: &str,
    inner: &dyn CryptoBackend,
    spec_version: u64,
) -> String {
    let log = strings(vector, log_field);
    let receipts = strings(vector, "receipts");
    let (config, disabled) = config(vector, spec_version);
    let backend = FilteringBackend { inner, disabled };
    let log_refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let receipt_refs = receipts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    match verify_log(&log_refs, &receipt_refs, None, 1000, &config, &backend) {
        Ok(output) => {
            let actual = serde_json::json!({
                "revoked": output.revoked(),
                "current_keys": output
                    .current_keys()
                    .iter()
                    .map(|key| key.multibase())
                    .collect::<Vec<_>>(),
                "next": output.next().map(|next| next.encoded()),
            });
            match vector.get("output") {
                Some(expected) if *expected != actual => format!("valid with output {actual}"),
                _ => "valid".to_owned(),
            }
        }
        Err(error) => error.code().as_str().to_owned(),
    }
}

fn fork_outcome(
    vector: &serde_json::Value,
    inner: &dyn CryptoBackend,
    spec_version: u64,
) -> String {
    let first = strings(vector, "first_log");
    let rival = strings(vector, "rival_log");
    let (config, disabled) = config(vector, spec_version);
    let backend = FilteringBackend { inner, disabled };
    let first_refs = first.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let receipts = strings(vector, "receipts");
    let receipt_refs = receipts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let rival_refs = rival.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let mut state = InMemoryState::new();
    let first_config = VerifierConfig {
        max_record_version: spec_version,
        ..VerifierConfig::default()
    };
    if verify_log(
        &first_refs,
        &[],
        Some(&mut state),
        1000,
        &first_config,
        &backend,
    )
    .is_err()
    {
        return "first branch invalid".to_owned();
    }
    match verify_log(
        &rival_refs,
        &receipt_refs,
        Some(&mut state),
        1000,
        &config,
        &backend,
    ) {
        Ok(_) => "valid".to_owned(),
        Err(error) => error.code().as_str().to_owned(),
    }
}

fn forked_branch_outcome(
    vector: &serde_json::Value,
    inner: &dyn CryptoBackend,
    spec_version: u64,
) -> String {
    let first = strings(vector, "first_log");
    let rival = strings(vector, "rival_log");
    let revisit = strings(vector, "revisit_log");
    let rival_expect = vector
        .get("rival_expect")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("KG_FORK");
    let (config, disabled) = config(vector, spec_version);
    let backend = FilteringBackend { inner, disabled };
    let first_refs = first.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let receipts = strings(vector, "receipts");
    let receipt_refs = receipts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let rival_refs = rival.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let revisit_refs = revisit.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let mut state = InMemoryState::new();
    let first_config = VerifierConfig {
        max_record_version: spec_version,
        ..VerifierConfig::default()
    };
    if verify_log(
        &first_refs,
        &[],
        Some(&mut state),
        1000,
        &first_config,
        &backend,
    )
    .is_err()
    {
        return "first branch invalid".to_owned();
    }
    match verify_log(
        &rival_refs,
        &receipt_refs,
        Some(&mut state),
        1000,
        &config,
        &backend,
    ) {
        Err(error) if error.code().as_str() == rival_expect => {}
        Err(error) => return format!("rival failed with {}", error.code().as_str()),
        Ok(_) => return "rival branch accepted".to_owned(),
    }
    match verify_log(
        &revisit_refs,
        &receipt_refs,
        Some(&mut state),
        1000,
        &config,
        &backend,
    ) {
        Ok(_) => "valid".to_owned(),
        Err(error) => error.code().as_str().to_owned(),
    }
}

fn validate_manifest(root: &Path) {
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.join("manifest.json")).expect("read vector manifest"),
    )
    .expect("parse vector manifest");
    let manifest_version = manifest["version"].as_u64().unwrap();
    assert!(manifest_version <= 1);
    let clauses = manifest["clauses"].as_object().unwrap();
    let mut vectors = std::collections::BTreeMap::new();
    for directory in ["positive", "negative"] {
        for entry in std::fs::read_dir(root.join(directory)).unwrap() {
            let vector: serde_json::Value =
                serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
            let name = vector["name"].as_str().unwrap().to_owned();
            assert!(
                vectors.insert(name.clone(), vector).is_none(),
                "duplicate vector {name}"
            );
        }
    }
    let clause_range = if manifest_version == 0 {
        1..=36
    } else {
        37..=45
    };
    for index in clause_range {
        let clause = format!("KG-{index}");
        assert!(clauses.contains_key(&clause), "manifest lacks {clause}");
    }
    for (clause, entry) in clauses {
        match entry["coverage"].as_str().unwrap() {
            "vector" => {
                let names = entry["vectors"].as_array().unwrap();
                assert!(!names.is_empty(), "{clause} has no exercising vector");
                for name in names {
                    let name = name.as_str().unwrap();
                    let vector = vectors
                        .get(name)
                        .unwrap_or_else(|| panic!("{clause} names missing vector {name}"));
                    assert!(
                        vector["clauses"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|value| value.as_str() == Some(clause)),
                        "{clause} names vector {name}, but that vector does not claim it"
                    );
                }
            }
            "non-vector" => assert!(entry["vectors"].as_array().is_none_or(Vec::is_empty)),
            coverage => panic!("{clause} has unknown coverage {coverage}"),
        }
    }
}

fn verify_vectors_agree_across_backends(version: u64, minimum_count: usize) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../vectors/v{version}"));
    validate_manifest(&root);
    let aws = AwsLcBackend.backend();
    let rust = RustCryptoBackend.backend();
    let mut count = 0usize;
    for directory in ["positive", "negative"] {
        for entry in std::fs::read_dir(root.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            let vector: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let kind = vector
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap();
            if kind == "policy" {
                continue;
            }
            let expected = vector
                .get("expect")
                .and_then(serde_json::Value::as_str)
                .unwrap();
            for (backend_name, backend) in [("aws-lc-rs", &aws), ("rustcrypto", &rust)] {
                let actual = match kind {
                    "fork" => fork_outcome(&vector, backend.as_ref(), version),
                    "forked-branch" => forked_branch_outcome(&vector, backend.as_ref(), version),
                    _ => verify_outcome(&vector, "log", backend.as_ref(), version),
                };
                assert_eq!(
                    actual,
                    expected,
                    "{backend_name} backend disagreed on vector {}",
                    vector
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap()
                );
            }
            count += 1;
        }
    }
    assert!(
        count >= minimum_count,
        "expected the v{version} vector suite to be loaded, got {count}"
    );
}

#[test]
fn v0_verify_vectors_agree_across_backends() {
    verify_vectors_agree_across_backends(0, 37);
}

#[test]
fn v1_verify_vectors_agree_across_backends() {
    verify_vectors_agree_across_backends(1, 22);
}
