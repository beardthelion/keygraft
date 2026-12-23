use core::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    BadEncoding,
    UnknownAlgorithm,
    UnsupportedAlgorithm,
    BadLength,
    BadDid,
    BadSignature,
    NoQrKey,
    BadChain,
    BadCommitment,
    AfterRevocation,
    Fork,
    Stale,
    NotAnchored,
    PolicyInvalid,
    PolicyUnmet,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadEncoding => "KG_BAD_ENCODING",
            Self::UnknownAlgorithm => "KG_UNKNOWN_ALG",
            Self::UnsupportedAlgorithm => "KG_UNSUPPORTED_ALG",
            Self::BadLength => "KG_BAD_LENGTH",
            Self::BadDid => "KG_BAD_DID",
            Self::BadSignature => "KG_BAD_SIG",
            Self::NoQrKey => "KG_NO_QR_KEY",
            Self::BadChain => "KG_BAD_CHAIN",
            Self::BadCommitment => "KG_BAD_COMMITMENT",
            Self::AfterRevocation => "KG_AFTER_REVOCATION",
            Self::Fork => "KG_FORK",
            Self::Stale => "KG_STALE",
            Self::NotAnchored => "KG_NOT_ANCHORED",
            Self::PolicyInvalid => "KG_POLICY_INVALID",
            Self::PolicyUnmet => "KG_POLICY_UNMET",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    code: ErrorCode,
    message: String,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Error {}
