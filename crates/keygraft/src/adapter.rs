//! Application adapter boundary for identities whose logs are stored outside this crate.
//!
//! The v0 boundary is identity resolution: an application provides access to its
//! stored logs and receives the verified keygraft output. Artifact signature
//! formats remain application protocol decisions. In particular, resolving the
//! current key set does not retrofit Twigpine's single-Ed25519 HTTP signature
//! format; that integration first needs an algorithm-aware artifact signature
//! design.

use std::fmt::{Display, Formatter};

use crate::crypto::CryptoBackend;
use crate::keys::RootDid;
use crate::record::Envelope;
use crate::state::VerifierState;
use crate::verify::{verify_log, VerifierConfig, VerifyOutput};
use crate::{Error, ErrorCode};

pub trait IdentityLogStore {
    fn load_log(&mut self, did: &str) -> Result<Option<Vec<Vec<u8>>>, String>;
}

#[derive(Debug)]
pub enum AdapterError {
    Store(String),
    UnknownIdentity(String),
    Verification(Error),
}

impl Display for AdapterError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(message) => write!(formatter, "identity log store failed: {message}"),
            Self::UnknownIdentity(did) => write!(formatter, "no keygraft log for {did}"),
            Self::Verification(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for AdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Verification(error) => Some(error),
            Self::Store(_) | Self::UnknownIdentity(_) => None,
        }
    }
}

pub fn resolve_identity(
    did: &str,
    store: &mut dyn IdentityLogStore,
    receipt_bytes: &[&[u8]],
    state: Option<&mut dyn VerifierState>,
    now: u64,
    config: &VerifierConfig,
    backend: &dyn CryptoBackend,
) -> Result<VerifyOutput, AdapterError> {
    let requested = RootDid::parse(did).map_err(AdapterError::Verification)?;
    let log = store
        .load_log(did)
        .map_err(AdapterError::Store)?
        .ok_or_else(|| AdapterError::UnknownIdentity(did.to_owned()))?;
    let first = log.first().ok_or_else(|| {
        AdapterError::Verification(Error::new(ErrorCode::BadEncoding, "stored log is empty"))
    })?;
    let first = Envelope::parse(first).map_err(AdapterError::Verification)?;
    if first.body.did != requested.as_str() {
        return Err(AdapterError::Verification(Error::new(
            ErrorCode::BadDid,
            "stored log is for a different root DID",
        )));
    }
    let log_refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    verify_log(&log_refs, receipt_bytes, state, now, config, backend)
        .map_err(AdapterError::Verification)
}
