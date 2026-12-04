use ed25519_dalek::{Signer as DalekSigner, SigningKey, VerifyingKey};
use ml_dsa::{Keypair, SignatureEncoding, Verifier};

use super::{seed32, CryptoBackend, GeneratedKeypair};
use crate::keys::PublicKey;
use crate::registry::Algorithm;
use crate::{Error, ErrorCode};

pub struct RustCryptoBackend;

impl RustCryptoBackend {
    fn ed_signing_key(secret_key: &[u8]) -> Result<SigningKey, Error> {
        Ok(SigningKey::from_bytes(&seed32(secret_key)?))
    }

    fn ml_public<P: ml_dsa::MlDsaParams>(secret_key: &[u8]) -> Result<Vec<u8>, Error> {
        let seed = ml_dsa::Seed::from(seed32(secret_key)?);
        let signing_key = ml_dsa::SigningKey::<P>::from_seed(&seed);
        Ok(signing_key.verifying_key().encode().as_slice().to_vec())
    }

    fn ml_sign<P: ml_dsa::MlDsaParams>(
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let seed = ml_dsa::Seed::from(seed32(secret_key)?);
        let signing_key = ml_dsa::SigningKey::<P>::from_seed(&seed);
        Ok(signing_key.sign(message).to_bytes().as_slice().to_vec())
    }

    fn ml_verify<P: ml_dsa::MlDsaParams>(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        let Ok(encoded_key) = ml_dsa::EncodedVerifyingKey::<P>::try_from(public_key) else {
            return false;
        };
        let verifying_key = ml_dsa::VerifyingKey::<P>::decode(&encoded_key);
        let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
            return false;
        };
        verifying_key.verify(message, &signature).is_ok()
    }
}

impl CryptoBackend for RustCryptoBackend {
    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error> {
        let mut secret_key = [0u8; 32];
        getrandom::getrandom(&mut secret_key)
            .map_err(|_| Error::new(ErrorCode::BadEncoding, "system randomness failed"))?;
        let public_key = self.public_from_secret(algorithm, &secret_key)?;
        Ok(GeneratedKeypair {
            public_key,
            secret_key: secret_key.to_vec(),
        })
    }

    fn public_from_secret(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match algorithm {
            Algorithm::Ed25519 => Ok(Self::ed_signing_key(secret_key)?
                .verifying_key()
                .to_bytes()
                .to_vec()),
            Algorithm::MlDsa44 => Self::ml_public::<ml_dsa::MlDsa44>(secret_key),
            Algorithm::MlDsa65 => Self::ml_public::<ml_dsa::MlDsa65>(secret_key),
            Algorithm::MlDsa87 => Self::ml_public::<ml_dsa::MlDsa87>(secret_key),
        }
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match algorithm {
            Algorithm::Ed25519 => Ok(Self::ed_signing_key(secret_key)?
                .sign(message)
                .to_bytes()
                .to_vec()),
            Algorithm::MlDsa44 => Self::ml_sign::<ml_dsa::MlDsa44>(secret_key, message),
            Algorithm::MlDsa65 => Self::ml_sign::<ml_dsa::MlDsa65>(secret_key, message),
            Algorithm::MlDsa87 => Self::ml_sign::<ml_dsa::MlDsa87>(secret_key, message),
        }
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        if signature.len() != public_key.algorithm().signature_len() {
            return Err(Error::new(ErrorCode::BadLength, "wrong signature length"));
        }
        let valid = match public_key.algorithm() {
            Algorithm::Ed25519 => {
                let Ok(key_bytes) = <&[u8; 32]>::try_from(public_key.bytes()) else {
                    return Ok(false);
                };
                let Ok(verifying_key) = VerifyingKey::from_bytes(key_bytes) else {
                    return Ok(false);
                };
                let Ok(signature_bytes) = <&[u8; 64]>::try_from(signature) else {
                    return Ok(false);
                };
                let signature = ed25519_dalek::Signature::from_bytes(signature_bytes);
                verifying_key.verify_strict(message, &signature).is_ok()
            }
            Algorithm::MlDsa44 => {
                Self::ml_verify::<ml_dsa::MlDsa44>(public_key.bytes(), message, signature)
            }
            Algorithm::MlDsa65 => {
                Self::ml_verify::<ml_dsa::MlDsa65>(public_key.bytes(), message, signature)
            }
            Algorithm::MlDsa87 => {
                Self::ml_verify::<ml_dsa::MlDsa87>(public_key.bytes(), message, signature)
            }
        };
        Ok(valid)
    }
}
