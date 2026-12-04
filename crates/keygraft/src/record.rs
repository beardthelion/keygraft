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
    pub did: String,
    pub seq: u64,
    pub prev: Option<String>,
    pub created: u64,
    pub keys: Vec<String>,
    pub next: Option<String>,
    pub canonical_bytes: Vec<u8>,
}

impl RecordBody {
    pub fn keys_json_bytes(&self) -> Vec<u8> {
        let values = self
            .keys
            .iter()
            .map(|key| JsonValue::String {
                value: key.clone(),
                span: 0..0,
            })
            .collect();
        jcs::serialize(&JsonValue::Array { values, span: 0..0 })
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
        _ => return Err(Error::new(ErrorCode::BadEncoding, "unknown record type")),
    };
    let mut allowed = vec!["v", "type", "did", "seq", "prev", "created", "keys"];
    if matches!(
        record_type,
        SignatureType::Binding | SignatureType::Rotation
    ) {
        allowed.push("next");
    }
    require_exact_fields(object_entries(body_value)?, &allowed)?;
    expect_u64_field(body_value, "v", 0)?;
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
        SignatureType::Binding | SignatureType::Rotation => {
            Some(expect_string_field(body_value, "next")?)
        }
        SignatureType::Revocation => None,
        SignatureType::Receipt => unreachable!(),
    };
    Ok(RecordBody {
        record_type,
        did,
        seq,
        prev,
        created,
        keys,
        next,
        canonical_bytes: canonical_body,
    })
}

fn object_entries(value: &JsonValue) -> Result<&[(String, JsonValue)], Error> {
    value
        .as_object()
        .ok_or_else(|| Error::new(ErrorCode::BadEncoding, "expected a JSON object"))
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
