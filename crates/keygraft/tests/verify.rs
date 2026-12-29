use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
use keygraft::error::ErrorCode;
use keygraft::keys::{Commitment, PublicKey};
use keygraft::record::{Envelope, RecordId};
use keygraft::registry::{encode_varint, Algorithm};
use keygraft::state::{InMemoryState, VerifierState};
use keygraft::verify::{verify_log, VerifierConfig};

#[derive(Clone)]
struct TestKey {
    algorithm: Algorithm,
    secret: Vec<u8>,
    public: PublicKey,
}

#[derive(Clone)]
struct TestKeySet {
    ed: TestKey,
    pq: TestKey,
}

fn backend() -> AwsLcBackend {
    AwsLcBackend
}

fn test_key(algorithm: Algorithm, fill: u8) -> TestKey {
    let secret = vec![fill; 32];
    let public_bytes = backend().public_from_secret(algorithm, &secret).unwrap();
    let public = PublicKey::from_bytes(algorithm, public_bytes).unwrap();
    TestKey {
        algorithm,
        secret,
        public,
    }
}

fn keyset(fill: u8) -> TestKeySet {
    TestKeySet {
        ed: test_key(Algorithm::Ed25519, fill),
        pq: test_key(Algorithm::MlDsa65, fill + 40),
    }
}

fn keyset_with_ed(ed: &TestKey, fill: u8) -> TestKeySet {
    TestKeySet {
        ed: ed.clone(),
        pq: test_key(Algorithm::MlDsa65, fill + 40),
    }
}

impl TestKeySet {
    fn strings(&self) -> Vec<String> {
        vec![
            self.ed.public.multibase().to_owned(),
            self.pq.public.multibase().to_owned(),
        ]
    }

    fn keys(&self) -> Vec<TestKey> {
        vec![self.ed.clone(), self.pq.clone()]
    }
}

fn did_for_ed(key: &TestKey) -> String {
    let mut bytes = encode_varint(Algorithm::Ed25519.multicodec_code());
    bytes.extend_from_slice(key.public.bytes());
    format!("did:key:z{}", bs58::encode(bytes).into_string())
}

fn keys_json(keys: &[String]) -> String {
    format!(
        "[{}]",
        keys.iter()
            .map(|key| format!("\"{key}\""))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn commitment_for(keys: &[String]) -> String {
    Commitment::from_data(keys_json(keys).as_bytes())
        .encoded()
        .to_owned()
}

fn canonical_record_body(
    record_type: &str,
    did: &str,
    seq: u64,
    prev: Option<&str>,
    created: u64,
    keys: &[String],
    next: Option<&str>,
) -> String {
    let prev_json = prev.map_or_else(|| "null".to_owned(), |id| format!("\"{id}\""));
    let keys_json = keys_json(keys);
    if let Some(next) = next {
        format!(
            "{{\"created\":{created},\"did\":\"{did}\",\"keys\":{keys_json},\"next\":\"{next}\",\"prev\":{prev_json},\"seq\":{seq},\"type\":\"{record_type}\",\"v\":0}}"
        )
    } else {
        format!(
            "{{\"created\":{created},\"did\":\"{did}\",\"keys\":{keys_json},\"prev\":{prev_json},\"seq\":{seq},\"type\":\"{record_type}\",\"v\":0}}"
        )
    }
}

fn sign_envelope(record_type: SignatureType, body: &str, keys: &[TestKey]) -> Vec<u8> {
    let message = signing_bytes(record_type, body.as_bytes());
    let sigs = keys
        .iter()
        .map(|key| {
            let signature = backend()
                .sign(key.algorithm, &key.secret, &message)
                .unwrap();
            format!(
                "{{\"key\":\"{}\",\"sig\":\"{}\"}}",
                key.public.multibase(),
                URL_SAFE_NO_PAD.encode(signature)
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{{\"body\":{body},\"sigs\":[{sigs}]}}").into_bytes()
}

fn binding(keyset: &TestKeySet, next_keys: &[String], created: u64) -> (String, Vec<u8>) {
    let did = did_for_ed(&keyset.ed);
    let keys = keyset.strings();
    let next = commitment_for(next_keys);
    let body = canonical_record_body("binding", &did, 0, None, created, &keys, Some(&next));
    let envelope = sign_envelope(SignatureType::Binding, &body, &keyset.keys());
    (body, envelope)
}

fn rotation(
    keyset: &TestKeySet,
    did: &str,
    seq: u64,
    prev: &str,
    next_keys: &[String],
    created: u64,
) -> (String, Vec<u8>) {
    let keys = keyset.strings();
    let next = commitment_for(next_keys);
    let body = canonical_record_body(
        "rotation",
        did,
        seq,
        Some(prev),
        created,
        &keys,
        Some(&next),
    );
    let envelope = sign_envelope(SignatureType::Rotation, &body, &keyset.keys());
    (body, envelope)
}

fn revocation(
    keyset: &TestKeySet,
    did: &str,
    seq: u64,
    prev: &str,
    created: u64,
) -> (String, Vec<u8>) {
    let keys = keyset.strings();
    let body = canonical_record_body("revocation", did, seq, Some(prev), created, &keys, None);
    let envelope = sign_envelope(SignatureType::Revocation, &body, &keyset.keys());
    (body, envelope)
}

fn id_for_body(body: &str) -> String {
    RecordId::from_body_bytes(body.as_bytes())
        .as_str()
        .to_owned()
}

fn verify_bytes(
    log: &[Vec<u8>],
    receipts: &[Vec<u8>],
    config: &VerifierConfig,
) -> Result<keygraft::verify::VerifyOutput, keygraft::Error> {
    let envelope_refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let receipt_refs = receipts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    verify_log(&envelope_refs, &receipt_refs, None, 300, config, &backend())
}

fn lifecycle_log() -> (String, Vec<Vec<u8>>, TestKeySet) {
    let k0 = keyset(1);
    let k1 = keyset(2);
    let k2 = keyset(3);
    let k3 = keyset(4);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (rotation1_body, rotation1_env) = rotation(&k1, &did, 1, &binding_id, &k2.strings(), 11);
    let rotation1_id = id_for_body(&rotation1_body);
    let (rotation2_body, rotation2_env) = rotation(&k2, &did, 2, &rotation1_id, &k3.strings(), 12);
    let rotation2_id = id_for_body(&rotation2_body);
    let (_revocation_body, revocation_env) = revocation(&k2, &did, 3, &rotation2_id, 13);
    (
        did,
        vec![binding_env, rotation1_env, rotation2_env, revocation_env],
        k2,
    )
}

fn receipt_envelope(witness: &TestKey, did: &str, seq: u64, id: &str, time: u64) -> Vec<u8> {
    let body = format!(
        "{{\"did\":\"{did}\",\"id\":\"{id}\",\"seq\":{seq},\"time\":{time},\"type\":\"receipt\",\"v\":0,\"witness\":\"{}\"}}",
        witness.public.multibase()
    );
    sign_envelope(SignatureType::Receipt, &body, std::slice::from_ref(witness))
}

#[test]
fn full_lifecycle_verifies_and_revokes() {
    let (_did, log, current) = lifecycle_log();
    let before = verify_bytes(&log[..3], &[], &VerifierConfig::default()).unwrap();
    assert!(!before.revoked());
    assert_eq!(
        before.current_keys()[0].multibase(),
        current.ed.public.multibase()
    );
    assert_eq!(
        before.current_keys()[1].multibase(),
        current.pq.public.multibase()
    );
    assert!(before.next().is_some());

    let output = verify_bytes(&log, &[], &VerifierConfig::default()).unwrap();
    assert!(output.revoked());
    assert!(!output.forked());
    assert!(!output.anchored());
    assert!(output.current_keys().is_empty());
    assert!(output.next().is_none());
}

#[test]
fn rotation_valid_without_old_key_signature() {
    let k0 = keyset(5);
    let k1 = keyset(6);
    let k2 = keyset(7);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (_rotation_body, rotation_env) = rotation(&k1, &did, 1, &binding_id, &k2.strings(), 11);
    let output = verify_bytes(
        &[binding_env, rotation_env],
        &[],
        &VerifierConfig::default(),
    )
    .unwrap();
    assert!(!output.revoked());
}

#[test]
fn wrong_commitment_preimage_is_rejected() {
    let k0 = keyset(8);
    let k1 = keyset(9);
    let wrong = keyset(10);
    let k2 = keyset(11);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (_rotation_body, rotation_env) = rotation(&wrong, &did, 1, &binding_id, &k2.strings(), 11);
    let err = verify_bytes(
        &[binding_env, rotation_env],
        &[],
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadCommitment);
}

#[test]
fn binding_without_quantum_resistant_key_is_rejected() {
    let ed = test_key(Algorithm::Ed25519, 12);
    let did = did_for_ed(&ed);
    let keys = vec![ed.public.multibase().to_owned()];
    let next = commitment_for(&keys);
    let body = canonical_record_body("binding", &did, 0, None, 10, &keys, Some(&next));
    let envelope = sign_envelope(SignatureType::Binding, &body, &[ed]);
    let err = verify_bytes(&[envelope], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NoQrKey);
}

#[test]
fn binding_key_zero_must_match_root_did() {
    let did_key = test_key(Algorithm::Ed25519, 13);
    let other_ed = test_key(Algorithm::Ed25519, 14);
    let pq = test_key(Algorithm::MlDsa65, 15);
    let keyset = TestKeySet { ed: other_ed, pq };
    let did = did_for_ed(&did_key);
    let keys = keyset.strings();
    let next = commitment_for(&keys);
    let body = canonical_record_body("binding", &did, 0, None, 10, &keys, Some(&next));
    let envelope = sign_envelope(SignatureType::Binding, &body, &keyset.keys());
    let err = verify_bytes(&[envelope], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadDid);
}

#[test]
fn corrupted_signature_is_rejected() {
    let k0 = keyset(16);
    let k1 = keyset(17);
    let (_body, envelope) = binding(&k0, &k1.strings(), 10);
    let mut text = String::from_utf8(envelope).unwrap();
    let sig_start = text.find("\"sig\":\"").expect("sig field") + "\"sig\":\"".len();
    let replacement = if text.as_bytes()[sig_start] == b'A' {
        'B'
    } else {
        'A'
    };
    text.replace_range(sig_start..sig_start + 1, &replacement.to_string());
    let err = verify_bytes(&[text.into_bytes()], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadSignature);
}

#[test]
fn seq_gap_is_rejected_as_bad_chain() {
    let k0 = keyset(18);
    let k1 = keyset(19);
    let k2 = keyset(20);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (_rotation_body, rotation_env) = rotation(&k1, &did, 2, &binding_id, &k2.strings(), 11);
    let err = verify_bytes(
        &[binding_env, rotation_env],
        &[],
        &VerifierConfig::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadChain);
}

#[test]
fn noncanonical_body_is_rejected_before_verification() {
    let k0 = keyset(21);
    let k1 = keyset(22);
    let (body, _envelope) = binding(&k0, &k1.strings(), 10);
    let noncanonical = format!("{{\"created\":10,\"did\":\"{}\",\"keys\":{},\"next\":\"{}\",\"prev\":null,\"seq\":0,\"type\":\"binding\",\"v\":0 }}",
        did_for_ed(&k0.ed), keys_json(&k0.strings()), commitment_for(&k1.strings()));
    assert_ne!(body, noncanonical);
    let envelope = sign_envelope(SignatureType::Binding, &noncanonical, &k0.keys());
    let err = verify_bytes(&[envelope], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadEncoding);
}

#[test]
fn record_after_revocation_is_rejected() {
    let (did, log, _current) = lifecycle_log();
    let k3 = keyset(23);
    let k4 = keyset(24);
    let revocation_envelope = Envelope::parse(&log[3]).unwrap();
    let revocation_id = revocation_envelope.record_id().as_str().to_owned();
    let (_body, extra) = rotation(&k3, &did, 4, &revocation_id, &k4.strings(), 14);
    let mut extended = log;
    extended.push(extra);
    let err = verify_bytes(&extended, &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::AfterRevocation);
}

#[test]
fn forked_valid_binding_is_detected_from_state() {
    let shared_ed = test_key(Algorithm::Ed25519, 25);
    let first = keyset_with_ed(&shared_ed, 26);
    let rival = keyset_with_ed(&shared_ed, 27);
    let first_next = keyset(28).strings();
    let rival_next = keyset(29).strings();
    let (_first_body, first_env) = binding(&first, &first_next, 10);
    let (_rival_body, rival_env) = binding(&rival, &rival_next, 10);

    let mut state = InMemoryState::new();
    let first_refs = [first_env.as_slice()];
    verify_log(
        &first_refs,
        &[],
        Some(&mut state),
        300,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap();
    let rival_refs = [rival_env.as_slice()];
    let err = verify_log(
        &rival_refs,
        &[],
        Some(&mut state),
        300,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Fork);
    assert!(state.is_forked(&did_for_ed(&shared_ed)));
}

#[test]
fn rival_binding_needs_an_early_anchor_to_fork_after_the_cutoff() {
    let root = test_key(Algorithm::Ed25519, 80);
    let did = did_for_ed(&root);
    let honest_keys = keyset_with_ed(&root, 81);
    let next = keyset(82);
    let (body, honest) = binding(&honest_keys, &next.strings(), 10);
    let honest_id = id_for_body(&body);
    let (body, rival) = binding(&keyset_with_ed(&root, 83), &next.strings(), 10);
    let rival_id = id_for_body(&body);
    let witness = test_key(Algorithm::MlDsa65, 84);
    let stranger = test_key(Algorithm::MlDsa65, 85);
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: vec![witness.public.multibase().to_owned()],
        ..VerifierConfig::default()
    };
    let check = |log: &[&[u8]], receipts: &[Vec<u8>], state: &mut InMemoryState, now| {
        let receipts: Vec<_> = receipts.iter().map(Vec::as_slice).collect();
        verify_log(log, &receipts, Some(state), now, &config, &backend())
            .map(|output| output.forked())
            .map_err(|error| error.code())
    };
    let seen = |log: &[&[u8]]| {
        let mut state = InMemoryState::new();
        assert_eq!(check(log, &[], &mut state, 100), Ok(false));
        state
    };
    let honest_receipt = receipt_envelope(&witness, &did, 0, &honest_id, 100);

    for receipts in [
        vec![],
        vec![receipt_envelope(&witness, &did, 0, &rival_id, 200)],
        vec![receipt_envelope(&stranger, &did, 0, &rival_id, 100)],
        vec![honest_receipt.clone()],
    ] {
        let mut state = seen(&[&honest]);
        let result = check(&[&rival], &receipts, &mut state, 200);
        assert_eq!(result, Err(ErrorCode::NotAnchored));
        assert!(!state.is_forked(&did));
        let result = check(
            &[&honest],
            std::slice::from_ref(&honest_receipt),
            &mut state,
            300,
        );
        assert_eq!(result, Ok(false));
    }

    let anchored_rival = [receipt_envelope(&witness, &did, 0, &rival_id, 100)];
    for (receipts, now) in [(&anchored_rival[..], 300), (&[][..], 199)] {
        let mut state = seen(&[&honest]);
        let result = check(&[&rival], receipts, &mut state, now);
        assert_eq!(result, Err(ErrorCode::Fork));
        assert!(state.is_forked(&did));
    }

    // Forking a later record takes a quantum-resistant key, so it needs no anchor to count.
    let (_, rotation1) = rotation(&next, &did, 1, &honest_id, &keyset(86).strings(), 11);
    let (_, rotation2) = rotation(&next, &did, 1, &honest_id, &keyset(87).strings(), 11);
    let mut state = seen(&[&honest, &rotation1]);
    let result = check(&[&honest, &rotation2], &[], &mut state, 300);
    assert_eq!(result, Err(ErrorCode::Fork));
    assert!(state.is_forked(&did));
}

#[test]
fn forked_identity_rejects_branch_logs_after_fork() {
    let shared_ed = test_key(Algorithm::Ed25519, 90);
    let first = keyset_with_ed(&shared_ed, 91);
    let rival = keyset_with_ed(&shared_ed, 92);
    let first_next = keyset(93).strings();
    let rival_next = keyset(94).strings();
    let (_first_body, first_env) = binding(&first, &first_next, 10);
    let (_rival_body, rival_env) = binding(&rival, &rival_next, 10);

    let mut state = InMemoryState::new();
    let first_refs = [first_env.as_slice()];
    verify_log(
        &first_refs,
        &[],
        Some(&mut state),
        300,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap();
    let rival_refs = [rival_env.as_slice()];
    let err = verify_log(
        &rival_refs,
        &[],
        Some(&mut state),
        300,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Fork);

    let err = verify_log(
        &first_refs,
        &[],
        Some(&mut state),
        300,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Fork);
}

#[test]
fn log_that_leaves_out_seen_records_is_stale() {
    let (did, log, _) = lifecycle_log();
    let refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let mut state = InMemoryState::new();
    let mut check = |len: usize| {
        verify_log(
            &refs[..len],
            &[],
            Some(&mut state),
            300,
            &VerifierConfig::default(),
            &backend(),
        )
        .map(|output| output.revoked())
        .map_err(|error| error.code())
    };
    assert_eq!(check(1), Ok(false));
    assert_eq!(check(log.len()), Ok(true));
    for len in 1..log.len() {
        assert_eq!(check(len), Err(ErrorCode::Stale));
    }
    assert_eq!(check(log.len()), Ok(true));
    assert!(!state.is_forked(&did));
}

#[test]
fn anchor_is_required_from_the_moment_of_the_cutoff() {
    let (_, log, _) = lifecycle_log();
    let config = VerifierConfig {
        classical_cutoff: Some(300),
        ..VerifierConfig::default()
    };
    let check = |now| verify_log(&[log[0].as_slice()], &[], None, now, &config, &backend());
    assert!(!check(299).unwrap().anchored());
    assert_eq!(check(300).unwrap_err().code(), ErrorCode::NotAnchored);
}

#[test]
fn first_seen_state_is_not_anchor_evidence() {
    let k0 = keyset(60);
    let k1 = keyset(61);
    let (_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let mut state = InMemoryState::new();
    let refs = [binding_env.as_slice()];
    verify_log(
        &refs,
        &[],
        Some(&mut state),
        100,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap();

    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: Vec::new(),
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let err = verify_log(&refs, &[], Some(&mut state), 300, &config, &backend()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotAnchored);
}

#[test]
fn witness_receipt_anchors_stateless_log_before_cutoff() {
    let k0 = keyset(30);
    let k1 = keyset(31);
    let did = did_for_ed(&k0.ed);
    let (body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&body);
    let witness = test_key(Algorithm::MlDsa65, 32);
    let receipt = receipt_envelope(&witness, &did, 0, &binding_id, 100);
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: vec![witness.public.multibase().to_owned()],
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let output = verify_bytes(&[binding_env], &[receipt], &config).unwrap();
    assert!(output.anchored());
}

#[test]
fn later_records_can_be_witnessed_after_the_cutoff() {
    let k0 = keyset(36);
    let k1 = keyset(37);
    let k2 = keyset(38);
    let did = did_for_ed(&k0.ed);
    let (body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&body);
    let (body, rotation_env) = rotation(&k1, &did, 1, &binding_id, &k2.strings(), 11);
    let rotation_id = id_for_body(&body);
    let witness = test_key(Algorithm::MlDsa65, 39);
    let classical = test_key(Algorithm::Ed25519, 40);
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: vec![
            witness.public.multibase().to_owned(),
            classical.public.multibase().to_owned(),
        ],
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let log = [binding_env, rotation_env];
    let check = |receipts: &[Vec<u8>]| {
        let log: Vec<_> = log.iter().map(Vec::as_slice).collect();
        let receipts: Vec<_> = receipts.iter().map(Vec::as_slice).collect();
        verify_log(&log, &receipts, None, 300, &config, &backend())
            .map(|output| output.anchored())
            .map_err(|error| error.code())
    };
    let binding_at = |time| receipt_envelope(&witness, &did, 0, &binding_id, time);
    let late_rotation = receipt_envelope(&witness, &did, 1, &rotation_id, 250);
    let classical_rotation = receipt_envelope(&classical, &did, 1, &rotation_id, 199);

    assert_eq!(check(&[binding_at(199), late_rotation.clone()]), Ok(true));
    let not_anchored = Err(ErrorCode::NotAnchored);
    assert_eq!(check(&[binding_at(199)]), not_anchored);
    assert_eq!(check(&[binding_at(200), late_rotation]), not_anchored);
    assert_eq!(check(&[binding_at(199), classical_rotation]), not_anchored);
}

#[test]
fn missing_or_late_anchor_fails_closed() {
    let k0 = keyset(33);
    let k1 = keyset(34);
    let did = did_for_ed(&k0.ed);
    let (body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&body);
    let witness = test_key(Algorithm::MlDsa65, 35);
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: vec![witness.public.multibase().to_owned()],
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let err = verify_bytes(std::slice::from_ref(&binding_env), &[], &config).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotAnchored);

    let late_receipt = receipt_envelope(&witness, &did, 0, &binding_id, 200);
    let err = verify_bytes(&[binding_env], &[late_receipt], &config).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotAnchored);
}

#[test]
fn envelope_parser_rejects_unknown_fields() {
    let k0 = keyset(36);
    let k1 = keyset(37);
    let (_body, envelope) = binding(&k0, &k1.strings(), 10);
    let mut text = String::from_utf8(envelope).unwrap();
    text = text.replacen("\"v\":0", "\"v\":0,\"zzz\":1", 1);
    let err = verify_bytes(&[text.into_bytes()], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadEncoding);
}

#[test]
fn missing_pq_signature_is_rejected() {
    let k0 = keyset(38);
    let k1 = keyset(39);
    let did = did_for_ed(&k0.ed);
    let keys = k0.strings();
    let next = commitment_for(&k1.strings());
    let body = canonical_record_body("binding", &did, 0, None, 10, &keys, Some(&next));
    let envelope = sign_envelope(SignatureType::Binding, &body, std::slice::from_ref(&k0.ed));
    let err = verify_bytes(&[envelope], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadSignature);
}

#[test]
fn oversize_envelope_is_rejected_before_parsing() {
    let k0 = keyset(40);
    let k1 = keyset(41);
    let (_body, envelope) = binding(&k0, &k1.strings(), 10);
    let mut text = String::from_utf8(envelope).unwrap();
    let padding = " ".repeat(96 * 1024);
    let close = text.pop().expect("closing brace");
    text.push_str(&padding);
    text.push(close);
    let err = verify_bytes(&[text.into_bytes()], &[], &VerifierConfig::default()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadEncoding);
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
fn disabled_witness_algorithm_fails_unsupported_before_verification() {
    let keys = TestKeySet {
        ed: test_key(Algorithm::Ed25519, 70),
        pq: test_key(Algorithm::MlDsa44, 71),
    };
    let next = keyset(72);
    let did = did_for_ed(&keys.ed);
    let (body, binding_env) = binding(&keys, &next.strings(), 10);
    let binding_id = id_for_body(&body);
    let witness = test_key(Algorithm::MlDsa65, 73);
    let receipt = receipt_envelope(&witness, &did, 0, &binding_id, 100);
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: vec![witness.public.multibase().to_owned()],
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let backend = DisabledAlgorithmBackend {
        inner: backend(),
        disabled: Algorithm::MlDsa65,
    };
    let refs = [binding_env.as_slice()];
    let receipt_refs = [receipt.as_slice()];
    let err = verify_log(&refs, &receipt_refs, None, 150, &config, &backend).unwrap_err();
    assert_eq!(err.code(), ErrorCode::UnsupportedAlgorithm);
}

struct CountingBackend {
    inner: AwsLcBackend,
    verifies: std::sync::atomic::AtomicUsize,
}

impl CryptoBackend for CountingBackend {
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
        self.verifies
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.verify(public_key, message, signature)
    }
}

#[test]
fn all_signature_lengths_are_checked_before_verification() {
    let k0 = keyset(62);
    let k1 = keyset(63);
    let (_body, envelope) = binding(&k0, &k1.strings(), 10);
    let text = String::from_utf8(envelope).unwrap();
    let key_pos = text
        .find(&format!("\"key\":\"{}\"", k0.pq.public.multibase()))
        .unwrap();
    let sig_marker = "\"sig\":\"";
    let sig_start = text[key_pos..].find(sig_marker).unwrap() + key_pos + sig_marker.len();
    let mut truncated = text.into_bytes();
    truncated.remove(sig_start);

    let backend = CountingBackend {
        inner: backend(),
        verifies: std::sync::atomic::AtomicUsize::new(0),
    };
    let refs = [truncated.as_slice()];
    let err = verify_log(&refs, &[], None, 100, &VerifierConfig::default(), &backend).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadLength);
    assert_eq!(
        backend.verifies.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "verification ran before every signature length was checked"
    );
}

#[test]
fn later_record_signature_lengths_are_checked_before_any_verification() {
    let k0 = keyset(80);
    let k1 = keyset(81);
    let k2 = keyset(82);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (_rotation_body, rotation_env) = rotation(&k1, &did, 1, &binding_id, &k2.strings(), 11);
    let text = String::from_utf8(rotation_env).unwrap();
    let key_pos = text
        .find(&format!(r#""key":"{}""#, k1.pq.public.multibase()))
        .unwrap();
    let sig_marker = r#""sig":""#;
    let sig_start = text[key_pos..].find(sig_marker).unwrap() + key_pos + sig_marker.len();
    let mut truncated = text.into_bytes();
    truncated.remove(sig_start);

    let backend = CountingBackend {
        inner: backend(),
        verifies: std::sync::atomic::AtomicUsize::new(0),
    };
    let refs = [binding_env.as_slice(), truncated.as_slice()];
    let err = verify_log(&refs, &[], None, 100, &VerifierConfig::default(), &backend).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadLength);
    assert_eq!(
        backend.verifies.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "verification ran before every record signature length was checked"
    );
}

#[test]
fn failed_unanchored_verification_does_not_remember_first_seen_state() {
    let k0 = keyset(83);
    let k1 = keyset(84);
    let (_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let did = did_for_ed(&k0.ed);
    let mut state = InMemoryState::new();
    let refs = [binding_env.as_slice()];
    let config = VerifierConfig {
        classical_cutoff: Some(200),
        trusted_witnesses: Vec::new(),
        anchor_threshold: 1,
        max_record_version: 1,
    };
    let err = verify_log(&refs, &[], Some(&mut state), 300, &config, &backend()).unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotAnchored);
    assert_eq!(state.first_seen(&did, 0), None);
}

#[test]
fn failed_suffix_verification_does_not_remember_valid_prefix() {
    let k0 = keyset(85);
    let k1 = keyset(86);
    let k2 = keyset(87);
    let did = did_for_ed(&k0.ed);
    let (binding_body, binding_env) = binding(&k0, &k1.strings(), 10);
    let binding_id = id_for_body(&binding_body);
    let (_rotation_body, rotation_env) = rotation(&k1, &did, 1, &binding_id, &k2.strings(), 11);
    let text = String::from_utf8(rotation_env).unwrap();
    let key_pos = text
        .find(&format!(r#""key":"{}""#, k1.pq.public.multibase()))
        .unwrap();
    let sig_marker = r#""sig":""#;
    let sig_start = text[key_pos..].find(sig_marker).unwrap() + key_pos + sig_marker.len();
    let mut truncated = text.into_bytes();
    truncated.remove(sig_start);

    let mut state = InMemoryState::new();
    let refs = [binding_env.as_slice(), truncated.as_slice()];
    let err = verify_log(
        &refs,
        &[],
        Some(&mut state),
        100,
        &VerifierConfig::default(),
        &backend(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::BadLength);
    assert_eq!(state.first_seen(&did, 0), None);
}
