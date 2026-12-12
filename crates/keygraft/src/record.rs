use crate::crypto::SignatureType;
use crate::jcs::{self, JsonValue};
use crate::keys::Commitment;
use crate::{Error, ErrorCode};

pub const MAX_ENVELOPE_BYTES: usize = 96 * 1024;
pub const MAX_KEYS_PER_SET: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordId(String);

impl RecordId {
    pub fn from_body_bytes(body: &[u8]) -> Self {
        Self(Commitment::from_data(body).encoded().to_owned())
    }

    pub fn parse(input: &str) -> Result<Self, Error> {
        Commitment::parse(input).map_err(|mut err| {
            if err.code() == ErrorCode::BadCommitment {
                err = Error::new(ErrorCode::BadChain, "record id is not a SHA-256 multihash");
            }
            err
        })?;
        Ok(Self(input.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigEntry {
    pub key: String,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordBody {
    pub record_type: SignatureType,
    pub version: u64,
    pub did: String,
    pub seq: u64,
    pub prev: Option<String>,
    pub created: u64,
    pub keys: Vec<String>,
    pub next: Option<String>,
    pub recovery: Option<String>,
    pub canonical_bytes: Vec<u8>,
}

impl RecordBody {
    pub fn keys_json_bytes(&self) -> Vec<u8> {
        key_list_json(&self.keys)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub body: RecordBody,
    pub sigs: Vec<SigEntry>,
    record_id: RecordId,
}

impl Envelope {
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        let (body_value, canonical_body, sigs) = parse_outer(input)?;
        let body = parse_record_body(&body_value, canonical_body)?;
        let record_id = RecordId::from_body_bytes(&body.canonical_bytes);
        Ok(Self {
            body,
            sigs,
            record_id,
        })
    }

    pub fn record_id(&self) -> &RecordId {
        &self.record_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessReceipt {
    pub did: String,
    pub seq: u64,
    pub id: String,
    pub witness: String,
    pub time: u64,
    pub canonical_body: Vec<u8>,
    pub sig: SigEntry,
}

impl WitnessReceipt {
    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        let (body_value, canonical_body, sigs) = parse_outer(input)?;
        if sigs.len() != 1 {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "a witness receipt carries exactly one signature",
            ));
        }
        let entries = object_entries(&body_value)?;
        require_exact_fields(
            entries,
            &["v", "type", "did", "seq", "id", "witness", "time"],
        )?;
        expect_u64_field(&body_value, "v", 0)?;
        if expect_string_field(&body_value, "type")? != "receipt" {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                "receipt body type is wrong",
            ));
        }
        let did = expect_string_field(&body_value, "did")?;
        let seq = expect_integer_field(&body_value, "seq")?;
        let id = expect_string_field(&body_value, "id")?;
        let witness = expect_string_field(&body_value, "witness")?;
        let time = expect_integer_field(&body_value, "time")?;
        Ok(Self {
            did,
            seq,
            id,
            witness,
            time,
            canonical_body,
            sig: sigs[0].clone(),
        })
    }
}

pub fn key_list_json(keys: &[String]) -> Vec<u8> {
    let values = keys
        .iter()
        .map(|key| JsonValue::String {
            value: key.clone(),
            span: 0..0,
        })
        .collect();
    jcs::serialize(&JsonValue::Array { values, span: 0..0 })
}

pub fn commitment_for_keys(keys: &[String]) -> Commitment {
    Commitment::from_data(&key_list_json(keys))
}

pub fn build_record_body(
    record_type: SignatureType,
    did: &str,
    seq: u64,
    prev: Option<&str>,
    created: u64,
    keys: &[String],
    next: Option<&str>,
) -> Vec<u8> {
    build_record_body_with_version(record_type, did, seq, prev, created, keys, next, None, 0)
}

#[allow(clippy::too_many_arguments)]
pub fn build_record_body_with_version(
    record_type: SignatureType,
    did: &str,
    seq: u64,
    prev: Option<&str>,
    created: u64,
    keys: &[String],
    next: Option<&str>,
    recovery: Option<&str>,
    version: u64,
) -> Vec<u8> {
    let type_tag = match record_type {
        SignatureType::Binding => "binding",
        SignatureType::Rotation => "rotation",
        SignatureType::Revocation => "revocation",
        SignatureType::Recovery => "recovery",
        SignatureType::Receipt => "receipt",
    };
    let mut entries = vec![
        integer_entry("created", created),
        string_entry("did", did),
        (
            "keys".to_owned(),
            JsonValue::Array {
                values: keys
                    .iter()
                    .map(|key| JsonValue::String {
                        value: key.clone(),
                        span: 0..0,
                    })
                    .collect(),
                span: 0..0,
            },
        ),
    ];
    if let Some(next) = next {
        entries.push(string_entry("next", next));
    }
    entries.push((
        "prev".to_owned(),
        prev.map_or(JsonValue::Null { span: 0..0 }, |prev| JsonValue::String {
            value: prev.to_owned(),
            span: 0..0,
        }),
    ));
    if let Some(recovery) = recovery {
        entries.push(string_entry("recovery", recovery));
    }
    entries.push(integer_entry("seq", seq));
    entries.push(string_entry("type", type_tag));
    entries.push(integer_entry("v", version));
    jcs::serialize(&JsonValue::Object {
        entries,
        span: 0..0,
    })
}

pub fn build_receipt_body(did: &str, seq: u64, id: &str, witness: &str, time: u64) -> Vec<u8> {
    jcs::serialize(&JsonValue::Object {
        entries: vec![
            string_entry("did", did),
            string_entry("id", id),
            integer_entry("seq", seq),
            integer_entry("time", time),
            string_entry("type", "receipt"),
            integer_entry("v", 0),
            string_entry("witness", witness),
        ],
        span: 0..0,
    })
}

pub fn build_envelope(body_bytes: &[u8], sigs: &[SigEntry]) -> Result<Vec<u8>, Error> {
    let body = jcs::parse_strict(body_bytes)?;
    let sig_values = sigs
        .iter()
        .map(|sig| JsonValue::Object {
            entries: vec![string_entry("key", &sig.key), string_entry("sig", &sig.sig)],
            span: 0..0,
        })
        .collect();
    Ok(jcs::serialize(&JsonValue::Object {
        entries: vec![
            ("body".to_owned(), body),
            (
                "sigs".to_owned(),
                JsonValue::Array {
                    values: sig_values,
                    span: 0..0,
                },
            ),
        ],
        span: 0..0,
    }))
}

fn string_entry(name: &str, value: &str) -> (String, JsonValue) {
    (
        name.to_owned(),
        JsonValue::String {
            value: value.to_owned(),
            span: 0..0,
        },
    )
}

fn integer_entry(name: &str, value: u64) -> (String, JsonValue) {
    (name.to_owned(), JsonValue::Integer { value, span: 0..0 })
}

fn parse_outer(input: &[u8]) -> Result<(JsonValue, Vec<u8>, Vec<SigEntry>), Error> {
    if input.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "envelope exceeds 96 KiB",
        ));
    }
    let root = jcs::parse_strict(input)?;
    let entries = object_entries(&root)?;
    require_exact_fields(entries, &["body", "sigs"])?;
    let body_value = root
        .get("body")
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "envelope lacks body"))?
        .clone();
    if body_value.as_object().is_none() {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "envelope body is not an object",
        ));
    }
    if !jcs::is_canonical(input, &body_value) {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "record body is not canonical JCS",
        ));
    }
    let canonical_body = jcs::serialize(&body_value);
    let sigs_value = root
        .get("sigs")
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "envelope lacks sigs"))?;
    let sig_values = sigs_value
        .as_array()
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "sigs is not an array"))?;
    let mut sigs = Vec::with_capacity(sig_values.len());
    for sig_value in sig_values {
        require_exact_fields(object_entries(sig_value)?, &["key", "sig"])?;
        sigs.push(SigEntry {
            key: expect_string_field(sig_value, "key")?,
            sig: expect_string_field(sig_value, "sig")?,
        });
    }
    Ok((body_value, canonical_body, sigs))
}

fn parse_record_body(body_value: &JsonValue, canonical_body: Vec<u8>) -> Result<RecordBody, Error> {
    let type_tag = expect_string_field(body_value, "type")?;
    let record_type = match type_tag.as_str() {
        "binding" => SignatureType::Binding,
        "rotation" => SignatureType::Rotation,
        "revocation" => SignatureType::Revocation,
        "recovery" => SignatureType::Recovery,
        _ => return Err(Error::new(ErrorCode::BadEncoding, "unknown record type")),
    };
    let mut required = vec!["v", "type", "did", "seq", "prev", "created", "keys"];
    if matches!(
        record_type,
        SignatureType::Binding | SignatureType::Rotation | SignatureType::Recovery
    ) {
        required.push("next");
    }
    let optional = if matches!(
        record_type,
        SignatureType::Binding | SignatureType::Rotation | SignatureType::Recovery
    ) {
        &["recovery"][..]
    } else {
        &[][..]
    };
    require_object_fields(object_entries(body_value)?, &required, optional)?;
    let version = expect_integer_field(body_value, "v")?;
    if version > 1 {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "unsupported value for field v",
        ));
    }
    let recovery = body_value
        .get("recovery")
        .map(|_| expect_string_field(body_value, "recovery"))
        .transpose()?;
    if version == 0 && (record_type == SignatureType::Recovery || recovery.is_some()) {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "recovery requires record version 1",
        ));
    }
    let did = expect_string_field(body_value, "did")?;
    let seq = expect_integer_field(body_value, "seq")?;
    let created = expect_integer_field(body_value, "created")?;
    let prev_value = body_value
        .get("prev")
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "record lacks prev"))?;
    let prev = if prev_value.is_null() {
        None
    } else {
        Some(
            prev_value
                .as_str()
                .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "prev is not a string or null"))?
                .to_owned(),
        )
    };
    let keys_value = body_value
        .get("keys")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "keys is not an array"))?;
    if keys_value.len() > MAX_KEYS_PER_SET {
        return Err(Error::new(ErrorCode::BadEncoding, "key set exceeds 8 keys"));
    }
    let mut keys = Vec::with_capacity(keys_value.len());
    for key in keys_value {
        keys.push(
            key.as_str()
                .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "key entry is not a string"))?
                .to_owned(),
        );
    }
    let next = match record_type {
        SignatureType::Binding | SignatureType::Rotation | SignatureType::Recovery => {
            Some(expect_string_field(body_value, "next")?)
        }
        SignatureType::Revocation => None,
        SignatureType::Receipt => unreachable!(),
    };
    Ok(RecordBody {
        record_type,
        version,
        did,
        seq,
        prev,
        created,
        keys,
        next,
        recovery,
        canonical_bytes: canonical_body,
    })
}

fn object_entries(value: &JsonValue) -> Result<&[(String, JsonValue)], Error> {
    value
        .as_object()
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "expected a JSON object"))
}

fn require_object_fields(
    entries: &[(String, JsonValue)],
    required: &[&str],
    optional: &[&str],
) -> Result<(), Error> {
    let present_optional = optional
        .iter()
        .filter(|name| entries.iter().any(|(present, _)| present == *name))
        .count();
    if entries.len() != required.len() + present_optional {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "wrong object field count",
        ));
    }
    for (name, _) in entries {
        if !required.contains(&name.as_str()) && !optional.contains(&name.as_str()) {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                format!("unknown object field {name}"),
            ));
        }
    }
    for name in required {
        if !entries.iter().any(|(present, _)| present == name) {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                format!("missing object field {name}"),
            ));
        }
    }
    Ok(())
}

fn require_exact_fields(entries: &[(String, JsonValue)], allowed: &[&str]) -> Result<(), Error> {
    if entries.len() != allowed.len() {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "wrong object field count",
        ));
    }
    for (name, _) in entries {
        if !allowed.contains(&name.as_str()) {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                format!("unknown object field {name}"),
            ));
        }
    }
    for name in allowed {
        if !entries.iter().any(|(present, _)| present == name) {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                format!("missing object field {name}"),
            ));
        }
    }
    Ok(())
}

fn expect_string_field(value: &JsonValue, name: &str) -> Result<String, Error> {
    value
        .get(name)
        .and_then(JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::BadEncoding,
                format!("field {name} is not a string"),
            )
        })
}

fn expect_integer_field(value: &JsonValue, name: &str) -> Result<u64, Error> {
    value.get(name).and_then(JsonValue::as_u64).ok_or_else(|| {
        Error::new(
            ErrorCode::BadEncoding,
            format!("field {name} is not an integer"),
        )
    })
}

fn expect_u64_field(value: &JsonValue, name: &str, expected: u64) -> Result<(), Error> {
    if expect_integer_field(value, name)? == expected {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::BadEncoding,
            format!("unsupported value for field {name}"),
        ))
    }
}
