use crate::keys::PublicKey;
use crate::registry::Algorithm;
use crate::{Error, ErrorCode};

#[cfg(feature = "backend-aws-lc")]
pub mod aws_lc;
#[cfg(feature = "backend-rustcrypto")]
pub mod rustcrypto;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureType {
    Binding,
    Rotation,
    Revocation,
    Recovery,
    Receipt,
}

impl SignatureType {
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::Binding => b"keygraft/v0/binding\n",
            Self::Rotation => b"keygraft/v0/rotation\n",
            Self::Revocation => b"keygraft/v0/revocation\n",
            Self::Recovery => b"keygraft/v0/recovery\n",
            Self::Receipt => b"keygraft/v0/receipt\n",
        }
    }
}

pub fn signing_bytes(signature_type: SignatureType, body: &[u8]) -> Vec<u8> {
    let domain = signature_type.domain();
    let mut out = Vec::with_capacity(domain.len() + body.len());
    out.extend_from_slice(domain);
    out.extend_from_slice(body);
    out
}

#[derive(Clone)]
pub struct GeneratedKeypair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

pub(crate) fn ensure_supported(backend: &dyn CryptoBackend, key: &PublicKey) -> Result<(), Error> {
    if backend.supports(key.algorithm()) {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::UnsupportedAlgorithm,
        format!(
            "{} is registered but not implemented by this verifier",
            key.algorithm().tag()
        ),
    ))
}

pub trait CryptoBackend: Send + Sync {
    fn supports(&self, _algorithm: Algorithm) -> bool {
        true
    }

    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error>;
    fn public_from_secret(&self, algorithm: Algorithm, secret_key: &[u8])
        -> Result<Vec<u8>, Error>;
    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error>;
    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error>;

    fn backend(self) -> Box<dyn CryptoBackend>
    where
        Self: Sized + 'static,
    {
        Box::new(self)
    }
}

impl<T> CryptoBackend for Box<T>
where
    T: CryptoBackend + ?Sized,
{
    fn supports(&self, algorithm: Algorithm) -> bool {
        (**self).supports(algorithm)
    }

    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error> {
        (**self).generate_keypair(algorithm)
    }

    fn public_from_secret(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        (**self).public_from_secret(algorithm, secret_key)
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        (**self).sign(algorithm, secret_key, message)
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        (**self).verify(public_key, message, signature)
    }
}

pub(crate) fn seed32(secret_key: &[u8]) -> Result<[u8; 32], Error> {
    secret_key.try_into().map_err(|_| {
        Error::new(
            ErrorCode::BadLength,
            "secret key material must be a 32-byte seed",
        )
    })
}
