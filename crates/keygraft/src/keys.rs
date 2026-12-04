use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

use crate::registry::{decode_varint, encode_varint, Algorithm, MAX_KEY_STRING_CAP};
use crate::{Error, ErrorCode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: Algorithm,
    bytes: Vec<u8>,
    multibase: String,
}

impl PublicKey {
    pub fn parse(input: &str) -> Result<Self, Error> {
        if input.len() > MAX_KEY_STRING_CAP {
            return Err(Error::new(
                ErrorCode::BadLength,
                "key string exceeds registry caps",
            ));
        }
        let encoded = input.strip_prefix('u').ok_or_else(|| {
            Error::new(
                ErrorCode::BadEncoding,
                "key does not use multibase base64url prefix u",
            )
        })?;
        let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| {
            Error::new(
                ErrorCode::BadEncoding,
                "key is not valid unpadded base64url",
            )
        })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                "key base64url is non-canonical",
            ));
        }
        let (code, consumed) = decode_varint(&decoded)?;
        let algorithm = Algorithm::from_multicodec(code)?;
        let key_bytes = &decoded[consumed..];
        if key_bytes.len() != algorithm.public_key_len() {
            return Err(Error::new(
                ErrorCode::BadLength,
                format!(
                    "{} public key length is {}, expected {}",
                    algorithm.tag(),
                    key_bytes.len(),
                    algorithm.public_key_len()
                ),
            ));
        }
        if input.len() > algorithm.key_string_cap() {
            return Err(Error::new(
                ErrorCode::BadLength,
                "key string exceeds algorithm cap",
            ));
        }
        Ok(Self {
            algorithm,
            bytes: key_bytes.to_vec(),
            multibase: input.to_owned(),
        })
    }

    pub fn from_bytes(algorithm: Algorithm, bytes: Vec<u8>) -> Result<Self, Error> {
        if bytes.len() != algorithm.public_key_len() {
            return Err(Error::new(ErrorCode::BadLength, "wrong public key length"));
        }
        let mut encoded = encode_varint(algorithm.multicodec_code());
        encoded.extend_from_slice(&bytes);
        let multibase = format!("u{}", URL_SAFE_NO_PAD.encode(encoded));
        Ok(Self {
            algorithm,
            bytes,
            multibase,
        })
    }

    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn multibase(&self) -> &str {
        &self.multibase
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootDid {
    did: String,
    key: PublicKey,
}

impl RootDid {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let method_id = input.strip_prefix("did:key:z").ok_or_else(|| {
            Error::new(
                ErrorCode::BadDid,
                "root identifier is not a did:key base58btc string",
            )
        })?;
        if method_id.len() > 48 {
            return Err(Error::new(
                ErrorCode::BadDid,
                "did:key method id exceeds Ed25519 cap",
            ));
        }
        let decoded = bs58::decode(method_id).into_vec().map_err(|_| {
            Error::new(
                ErrorCode::BadDid,
                "did:key method id is not valid base58btc",
            )
        })?;
        if decoded.len() != 34 || decoded[..2] != [0xed, 0x01] {
            return Err(Error::new(
                ErrorCode::BadDid,
                "did:key does not encode an Ed25519 public key",
            ));
        }
        let key = PublicKey::from_bytes(Algorithm::Ed25519, decoded[2..].to_vec())?;
        Ok(Self {
            did: input.to_owned(),
            key,
        })
    }

    pub fn from_key(key: &PublicKey) -> Result<Self, Error> {
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(Error::new(
                ErrorCode::BadDid,
                "root did:key requires an Ed25519 key",
            ));
        }
        let mut bytes = encode_varint(Algorithm::Ed25519.multicodec_code());
        bytes.extend_from_slice(key.bytes());
        let did = format!("did:key:z{}", bs58::encode(bytes).into_string());
        Ok(Self {
            did,
            key: key.clone(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.did
    }

    pub fn key(&self) -> &PublicKey {
        &self.key
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureBytes {
    bytes: Vec<u8>,
}

impl SignatureBytes {
    pub fn parse(algorithm: Algorithm, input: &str) -> Result<Self, Error> {
        if input.len() != algorithm.signature_string_cap() {
            return Err(Error::new(
                ErrorCode::BadLength,
                format!(
                    "{} signature string length is {}, expected {}",
                    algorithm.tag(),
                    input.len(),
                    algorithm.signature_string_cap()
                ),
            ));
        }
        let decoded = URL_SAFE_NO_PAD.decode(input).map_err(|_| {
            Error::new(
                ErrorCode::BadEncoding,
                "signature is not valid unpadded base64url",
            )
        })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != input {
            return Err(Error::new(
                ErrorCode::BadEncoding,
                "signature base64url is non-canonical",
            ));
        }
        if decoded.len() != algorithm.signature_len() {
            return Err(Error::new(
                ErrorCode::BadLength,
                "decoded signature length is wrong",
            ));
        }
        Ok(Self { bytes: decoded })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    multihash: Vec<u8>,
    encoded: String,
}

impl Commitment {
    pub fn parse(input: &str) -> Result<Self, Error> {
        let encoded = input.strip_prefix('u').ok_or_else(|| {
            Error::new(
                ErrorCode::BadCommitment,
                "commitment lacks multibase base64url prefix",
            )
        })?;
        let decoded = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| {
            Error::new(
                ErrorCode::BadCommitment,
                "commitment is not valid base64url",
            )
        })?;
        if URL_SAFE_NO_PAD.encode(&decoded) != encoded {
            return Err(Error::new(
                ErrorCode::BadCommitment,
                "commitment base64url is non-canonical",
            ));
        }
        if decoded.len() != 34 || decoded[0] != 0x12 || decoded[1] != 0x20 {
            return Err(Error::new(
                ErrorCode::BadCommitment,
                "commitment is not a SHA-256 multihash",
            ));
        }
        Ok(Self {
            multihash: decoded,
            encoded: input.to_owned(),
        })
    }

    pub fn from_data(data: &[u8]) -> Self {
        let digest = Sha256::digest(data);
        let mut multihash = Vec::with_capacity(34);
        multihash.extend_from_slice(&[0x12, 0x20]);
        multihash.extend_from_slice(&digest);
        let encoded = format!("u{}", URL_SAFE_NO_PAD.encode(&multihash));
        Self { multihash, encoded }
    }

    pub fn multihash(&self) -> &[u8] {
        &self.multihash
    }

    pub fn encoded(&self) -> &str {
        &self.encoded
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.multihash, &other.multihash)
    }
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}
