use std::collections::{HashMap, HashSet};

use crate::crypto::{ensure_supported, signing_bytes, CryptoBackend, SignatureType};
use crate::keys::{Commitment, PublicKey, RootDid, SignatureBytes};
use crate::record::{Envelope, WitnessReceipt};
use crate::state::VerifierState;
use crate::{Error, ErrorCode};

pub const MAX_LOG_RECORDS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    pub classical_cutoff: Option<u64>,
    pub trusted_witnesses: Vec<String>,
    pub anchor_threshold: usize,
    pub max_record_version: u64,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            classical_cutoff: None,
            trusted_witnesses: Vec::new(),
            anchor_threshold: 0,
            max_record_version: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutput {
    current_keys: Vec<PublicKey>,
    next: Option<Commitment>,
    anchored: bool,
    forked: bool,
    revoked: bool,
}

impl VerifyOutput {
    /// The identity's current keys. Empty if it is revoked.
    pub fn current_keys(&self) -> &[PublicKey] {
        &self.current_keys
    }

    /// The commitment to the next key set, or `None` if the identity is revoked.
    pub fn next(&self) -> Option<&Commitment> {
        self.next.as_ref()
    }

    pub const fn anchored(&self) -> bool {
        self.anchored
    }

    pub const fn forked(&self) -> bool {
        self.forked
    }

    pub const fn revoked(&self) -> bool {
        self.revoked
    }
}

struct ValidatedRecord {
    envelope: Envelope,
    keys: Vec<PublicKey>,
    next: Option<Commitment>,
}

#[derive(Default)]
struct PendingState {
    first_seen: HashMap<(String, u64), String>,
}

pub fn verify_log(
    envelope_bytes: &[&[u8]],
    receipt_bytes: &[&[u8]],
    mut state: Option<&mut dyn VerifierState>,
    now: u64,
    config: &VerifierConfig,
    backend: &dyn CryptoBackend,
) -> Result<VerifyOutput, Error> {
    if envelope_bytes.is_empty() || envelope_bytes.len() > MAX_LOG_RECORDS {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "log is empty or exceeds 1024 records",
        ));
    }

    let mut records = Vec::with_capacity(envelope_bytes.len());
    for bytes in envelope_bytes {
        records.push(validate_envelope(bytes, backend, config)?);
    }

    let root_did = RootDid::parse(&records[0].envelope.body.did)?;
    if state
        .as_deref()
        .is_some_and(|state| state.is_forked(root_did.as_str()))
    {
        return Err(Error::new(
            ErrorCode::Fork,
            "identity is already marked forked",
        ));
    }
    let mut pending_state = PendingState::default();
    let mut revoked = false;
    let mut forked = false;

    for (index, record) in records.iter().enumerate() {
        let body = &record.envelope.body;
        if body.did != root_did.as_str() {
            return Err(Error::new(ErrorCode::BadChain, "record is for another DID"));
        }
        if index == 0 {
            if body.record_type != SignatureType::Binding || body.seq != 0 || body.prev.is_some() {
                return Err(Error::new(
                    ErrorCode::BadChain,
                    "first record is not a binding",
                ));
            }
            check_key_set(record, true)?;
            let first_key = record
                .keys
                .first()
                .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "binding key set is empty"))?;
            if first_key.bytes() != root_did.key().bytes()
                || first_key.algorithm() != root_did.key().algorithm()
            {
                return Err(Error::new(
                    ErrorCode::BadDid,
                    "keys[0] does not match the root DID",
                ));
            }
        } else {
            let previous = &records[index - 1].envelope;
            if revoked {
                return Err(Error::new(
                    ErrorCode::AfterRevocation,
                    "record follows a revocation",
                ));
            }
            if body.record_type == SignatureType::Binding {
                return Err(Error::new(
                    ErrorCode::BadChain,
                    "binding appears after record 0",
                ));
            }
            if body.seq != previous.body.seq + 1 {
                return Err(Error::new(
                    ErrorCode::BadChain,
                    "seq does not increase by exactly one",
                ));
            }
            if body.prev.as_deref() != Some(previous.record_id().as_str()) {
                return Err(Error::new(
                    ErrorCode::BadChain,
                    "prev does not match the previous record id",
                ));
            }
            check_key_set(record, false)?;
            match body.record_type {
                SignatureType::Rotation => {
                    check_rotation_commitment(record, previous)?;
                }
                SignatureType::Recovery => {
                    check_recovery_commitment(record, previous)?;
                }
                SignatureType::Revocation => {
                    check_revocation_keys(record, previous)?;
                }
                SignatureType::Binding | SignatureType::Receipt => unreachable!(),
            }
        }

        verify_record_signatures(record, backend)?;

        let record_id = record.envelope.record_id().as_str();
        if let Some(state) = state.as_deref_mut() {
            // Whoever breaks Ed25519 can sign a rival binding. Past the cutoff it must be
            // anchored to count as a fork, or anyone could lock out the real identity.
            if index == 0
                && config.classical_cutoff.is_some_and(|cutoff| now >= cutoff)
                && state
                    .first_seen(&body.did, 0)
                    .is_some_and(|seen| seen != record_id)
            {
                let binding = &record.envelope;
                check_anchors(receipt_bytes, binding, binding, now, config, backend)?;
            }
            forked |=
                check_state_record(state, &mut pending_state, &body.did, body.seq, record_id)?;
        }

        if body.record_type == SignatureType::Revocation {
            revoked = true;
        }
    }

    let last = records.last().expect("nonempty log checked above");
    // Accepted logs are whole, so knowing any later record means knowing the next one.
    if state.as_deref().is_some_and(|state| {
        state
            .first_seen(root_did.as_str(), last.envelope.body.seq + 1)
            .is_some()
    }) {
        return Err(Error::new(
            ErrorCode::Stale,
            "log ends before a record that was already accepted",
        ));
    }

    let anchored = check_anchors(
        receipt_bytes,
        &records[0].envelope,
        &last.envelope,
        now,
        config,
        backend,
    )?;

    if let Some(state) = state {
        for ((did, seq), record_id) in pending_state.first_seen {
            state.remember(&did, seq, &record_id);
        }
    }

    let (current_keys, next) = if revoked {
        (Vec::new(), None)
    } else {
        (last.keys.clone(), last.next.clone())
    };
    Ok(VerifyOutput {
        current_keys,
        next,
        anchored,
        forked,
        revoked,
    })
}

fn validate_envelope(
    bytes: &[u8],
    backend: &dyn CryptoBackend,
    config: &VerifierConfig,
) -> Result<ValidatedRecord, Error> {
    let envelope = Envelope::parse(bytes)?;
    if envelope.body.version > config.max_record_version {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "record version exceeds the configured specification version",
        ));
    }
    let mut keys = Vec::with_capacity(envelope.body.keys.len());
    let mut unique_keys = HashSet::new();
    for key_string in &envelope.body.keys {
        if !unique_keys.insert(key_string) {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                "duplicate key in key set",
            ));
        }
        let key = PublicKey::parse(key_string)?;
        if !backend.supports(key.algorithm()) {
            return Err(Error::new(
                ErrorCode::UnsupportedAlgorithm,
                format!(
                    "{} is registered but not implemented by this verifier",
                    key.algorithm().tag()
                ),
            ));
        }
        keys.push(key);
    }
    let next = envelope
        .body
        .next
        .as_deref()
        .map(Commitment::parse)
        .transpose()?;
    if let Some(recovery) = envelope.body.recovery.as_deref() {
        Commitment::parse(recovery)?;
    }
    preflight_signature_lengths(&envelope, &keys)?;
    Ok(ValidatedRecord {
        envelope,
        keys,
        next,
    })
}

fn preflight_signature_lengths(envelope: &Envelope, keys: &[PublicKey]) -> Result<(), Error> {
    for sig_entry in &envelope.sigs {
        if let Some(key) = keys.iter().find(|key| key.multibase() == sig_entry.key) {
            SignatureBytes::parse(key.algorithm(), &sig_entry.sig)?;
        }
    }
    Ok(())
}

fn check_state_record(
    state: &mut dyn VerifierState,
    pending: &mut PendingState,
    did: &str,
    seq: u64,
    record_id: &str,
) -> Result<bool, Error> {
    let existing = state
        .first_seen(did, seq)
        .or_else(|| pending.first_seen.get(&(did.to_owned(), seq)).cloned());
    match existing {
        None => {
            pending
                .first_seen
                .insert((did.to_owned(), seq), record_id.to_owned());
        }
        Some(existing) if existing == record_id => {}
        Some(_) => {
            state.mark_forked(did);
            return Err(Error::new(
                ErrorCode::Fork,
                "conflicting valid record for DID and seq",
            ));
        }
    }
    Ok(state.is_forked(did))
}

fn check_key_set(record: &ValidatedRecord, _binding: bool) -> Result<(), Error> {
    if matches!(
        record.envelope.body.record_type,
        SignatureType::Binding | SignatureType::Rotation | SignatureType::Recovery
    ) && !record
        .keys
        .iter()
        .any(|key| key.algorithm().is_quantum_resistant())
    {
        return Err(Error::new(
            ErrorCode::NoQrKey,
            "key set has no quantum-resistant key",
        ));
    }
    Ok(())
}

fn check_rotation_commitment(record: &ValidatedRecord, previous: &Envelope) -> Result<(), Error> {
    let previous_next = previous.body.next.as_deref().ok_or_else(|| {
        Error::new(
            ErrorCode::BadCommitment,
            "previous record has no next commitment",
        )
    })?;
    let previous_next = Commitment::parse(previous_next)?;
    let actual = Commitment::from_data(&record.envelope.body.keys_json_bytes());
    if !actual.ct_eq(&previous_next) {
        return Err(Error::new(
            ErrorCode::BadCommitment,
            "rotation keys do not match the previous next commitment",
        ));
    }
    Ok(())
}

fn check_recovery_commitment(record: &ValidatedRecord, previous: &Envelope) -> Result<(), Error> {
    let previous_recovery = previous.body.recovery.as_deref().ok_or_else(|| {
        Error::new(
            ErrorCode::BadCommitment,
            "previous record has no recovery commitment",
        )
    })?;
    let previous_recovery = Commitment::parse(previous_recovery)?;
    let actual = Commitment::from_data(&record.envelope.body.keys_json_bytes());
    if !actual.ct_eq(&previous_recovery) {
        return Err(Error::new(
            ErrorCode::BadCommitment,
            "recovery keys do not match the previous recovery commitment",
        ));
    }
    Ok(())
}

fn check_revocation_keys(record: &ValidatedRecord, previous: &Envelope) -> Result<(), Error> {
    if record.envelope.body.keys == previous.body.keys {
        return Ok(());
    }
    check_rotation_commitment(record, previous)
}

fn verify_record_signatures(
    record: &ValidatedRecord,
    backend: &dyn CryptoBackend,
) -> Result<(), Error> {
    if record.envelope.sigs.len() != record.envelope.body.keys.len() {
        return Err(Error::new(
            ErrorCode::BadSignature,
            "signature count does not exactly match the key set",
        ));
    }
    let mut seen = HashSet::new();
    for sig in &record.envelope.sigs {
        if !record.envelope.body.keys.contains(&sig.key) {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "signature key is outside the key set",
            ));
        }
        if !seen.insert(&sig.key) {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "duplicate signature for key",
            ));
        }
    }
    for key in &record.keys {
        if !record
            .envelope
            .sigs
            .iter()
            .any(|entry| entry.key == key.multibase())
        {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "required signature is missing",
            ));
        }
    }

    let mut signatures = HashMap::with_capacity(record.envelope.sigs.len());
    for sig_entry in &record.envelope.sigs {
        let key = record
            .keys
            .iter()
            .find(|key| key.multibase() == sig_entry.key)
            .expect("signature key membership checked above");
        signatures.insert(
            sig_entry.key.as_str(),
            SignatureBytes::parse(key.algorithm(), &sig_entry.sig)?,
        );
    }

    let message = signing_bytes(
        record.envelope.body.record_type,
        &record.envelope.body.canonical_bytes,
    );
    for key in &record.keys {
        let signature = signatures
            .get(key.multibase())
            .expect("required signature presence checked above");
        let valid = backend.verify(key, &message, signature.bytes())?;
        if !valid {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "signature verification failed",
            ));
        }
    }
    Ok(())
}

/// Returns whether trusted witnesses signed both the binding and the latest record.
fn check_anchors(
    receipt_bytes: &[&[u8]],
    binding: &Envelope,
    latest: &Envelope,
    now: u64,
    config: &VerifierConfig,
    backend: &dyn CryptoBackend,
) -> Result<bool, Error> {
    let passed_cutoff = config.classical_cutoff.filter(|cutoff| now >= *cutoff);
    // Past the cutoff the binding's Ed25519 signature proves nothing by itself.
    let binding_threshold = match passed_cutoff {
        Some(_) => config.anchor_threshold.max(1),
        None => config.anchor_threshold,
    };
    if binding_threshold == 0 {
        return Ok(false);
    }
    let mut trusted = HashSet::new();
    for witness in &config.trusted_witnesses {
        let key = PublicKey::parse(witness)?;
        trusted.insert(key.multibase().to_owned());
    }

    let mut binding_witnesses = HashSet::new();
    let mut latest_witnesses = HashSet::new();
    for bytes in receipt_bytes {
        let receipt = WitnessReceipt::parse(bytes)?;
        let is_for = |record: &Envelope| {
            receipt.did == record.body.did
                && receipt.seq == record.body.seq
                && receipt.id == record.record_id().as_str()
        };
        if !is_for(binding) && !is_for(latest) {
            continue;
        }
        if receipt.witness != receipt.sig.key || !trusted.contains(&receipt.witness) {
            continue;
        }
        let witness_key = PublicKey::parse(&receipt.witness)?;
        // A receipt from a classical key could have been forged and backdated. Only the binding
        // needs an early one: later records are protected by the commitment and QR signatures.
        if passed_cutoff.is_some_and(|cutoff| {
            !witness_key.algorithm().is_quantum_resistant()
                || (is_for(binding) && receipt.time >= cutoff)
        }) {
            continue;
        }
        ensure_supported(backend, &witness_key)?;
        let signature = SignatureBytes::parse(witness_key.algorithm(), &receipt.sig.sig)?;
        let message = signing_bytes(SignatureType::Receipt, &receipt.canonical_body);
        if !backend.verify(&witness_key, &message, signature.bytes())? {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "witness receipt signature is invalid",
            ));
        }
        if is_for(binding) {
            binding_witnesses.insert(receipt.witness.clone());
        }
        if is_for(latest) {
            latest_witnesses.insert(receipt.witness.clone());
        }
    }

    if binding_witnesses.len() < binding_threshold
        || latest_witnesses.len() < config.anchor_threshold
    {
        return Err(Error::new(
            ErrorCode::NotAnchored,
            "required witness anchor evidence is missing or too late",
        ));
    }
    Ok(!latest_witnesses.is_empty())
}
