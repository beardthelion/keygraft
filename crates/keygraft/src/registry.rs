use crate::{Error, ErrorCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Algorithm {
    Ed25519,
    P256,
    Secp256k1,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl Algorithm {
    pub const fn multicodec_code(self) -> u64 {
        match self {
            Self::Ed25519 => 0xed,
            Self::P256 => 0x1200,
            Self::Secp256k1 => 0xe7,
            Self::MlDsa44 => 0x1210,
            Self::MlDsa65 => 0x1211,
            Self::MlDsa87 => 0x1212,
        }
    }

    pub const fn tag(self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::P256 => "p256",
            Self::Secp256k1 => "secp256k1",
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::P256 | Self::Secp256k1 => 33,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::P256 | Self::Secp256k1 => 64,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    pub const fn is_quantum_resistant(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    pub fn key_string_cap(self) -> usize {
        1 + base64url_len(encode_varint(self.multicodec_code()).len() + self.public_key_len())
    }

    pub fn signature_string_cap(self) -> usize {
        base64url_len(self.signature_len())
    }

    pub fn from_tag(tag: &str) -> Result<Self, Error> {
        match tag {
            "ed25519" => Ok(Self::Ed25519),
            "p256" => Ok(Self::P256),
            "secp256k1" => Ok(Self::Secp256k1),
            "ml-dsa-44" => Ok(Self::MlDsa44),
            "ml-dsa-65" => Ok(Self::MlDsa65),
            "ml-dsa-87" => Ok(Self::MlDsa87),
            _ => Err(Error::new(
                ErrorCode::UnknownAlgorithm,
                format!("algorithm tag {tag} is not in the registry"),
            )),
        }
    }

    pub fn from_multicodec(code: u64) -> Result<Self, Error> {
        match code {
            0xed => Ok(Self::Ed25519),
            0x1200 => Ok(Self::P256),
            0xe7 => Ok(Self::Secp256k1),
            0x1210 => Ok(Self::MlDsa44),
            0x1211 => Ok(Self::MlDsa65),
            0x1212 => Ok(Self::MlDsa87),
            _ => Err(Error::new(
                ErrorCode::UnknownAlgorithm,
                format!("multicodec 0x{code:x} is not in the registry"),
            )),
        }
    }
}

pub const MAX_KEY_STRING_CAP: usize = 3460;

pub const fn base64url_len(bytes: usize) -> usize {
    (bytes / 3) * 4
        + match bytes % 3 {
            0 => 0,
            1 => 2,
            2 => 3,
            _ => unreachable!(),
        }
}

pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

pub fn decode_varint(bytes: &[u8]) -> Result<(u64, usize), Error> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (index, byte) in bytes.iter().copied().enumerate() {
        if index == 10 {
            return Err(Error::new(ErrorCode::BadEncoding, "varint is too long"));
        }
        let low = u64::from(byte & 0x7f);
        if shift == 63 && low > 1 {
            return Err(Error::new(ErrorCode::BadEncoding, "varint overflows u64"));
        }
        value |= low << shift;
        if byte & 0x80 == 0 {
            let consumed = index + 1;
            if encode_varint(value) != bytes[..consumed] {
                return Err(Error::new(
                    ErrorCode::BadEncoding,
                    "varint is not minimally encoded",
                ));
            }
            return Ok((value, consumed));
        }
        shift += 7;
    }
    Err(Error::new(ErrorCode::BadEncoding, "truncated varint"))
}
