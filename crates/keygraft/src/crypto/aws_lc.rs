use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey, ED25519,
    ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING,
};

use super::{seed32, CryptoBackend, GeneratedKeypair};
use crate::keys::PublicKey;
use crate::registry::Algorithm;
use crate::{Error, ErrorCode};

pub struct AwsLcBackend;

impl AwsLcBackend {
    fn pq_signing_algorithm(algorithm: Algorithm) -> Result<&'static PqdsaSigningAlgorithm, Error> {
        match algorithm {
            Algorithm::MlDsa44 => Ok(&ML_DSA_44_SIGNING),
            Algorithm::MlDsa65 => Ok(&ML_DSA_65_SIGNING),
            Algorithm::MlDsa87 => Ok(&ML_DSA_87_SIGNING),
            Algorithm::Ed25519 => Err(Error::new(
                ErrorCode::UnsupportedAlgorithm,
                "Ed25519 is not an ML-DSA algorithm",
            )),
        }
    }
}

impl CryptoBackend for AwsLcBackend {
    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error> {
        let mut secret_key = [0u8; 32];
        aws_lc_rs::rand::fill(&mut secret_key)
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
        let seed = seed32(secret_key)?;
        match algorithm {
            Algorithm::Ed25519 => {
                let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
                    .map_err(|_| Error::new(ErrorCode::BadEncoding, "invalid Ed25519 seed"))?;
                Ok(keypair.public_key().as_ref().to_vec())
            }
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                let keypair =
                    PqdsaKeyPair::from_seed(Self::pq_signing_algorithm(algorithm)?, &seed)
                        .map_err(|_| Error::new(ErrorCode::BadEncoding, "invalid ML-DSA seed"))?;
                Ok(keypair.public_key().as_ref().to_vec())
            }
        }
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let seed = seed32(secret_key)?;
        match algorithm {
            Algorithm::Ed25519 => {
                let keypair = Ed25519KeyPair::from_seed_unchecked(&seed)
                    .map_err(|_| Error::new(ErrorCode::BadEncoding, "invalid Ed25519 seed"))?;
                Ok(keypair.sign(message).as_ref().to_vec())
            }
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                let keypair =
                    PqdsaKeyPair::from_seed(Self::pq_signing_algorithm(algorithm)?, &seed)
                        .map_err(|_| Error::new(ErrorCode::BadEncoding, "invalid ML-DSA seed"))?;
                let mut signature = vec![0u8; algorithm.signature_len()];
                let len = keypair
                    .sign(message, &mut signature)
                    .map_err(|_| Error::new(ErrorCode::BadSignature, "ML-DSA signing failed"))?;
                signature.truncate(len);
                Ok(signature)
            }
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
            Algorithm::Ed25519 => UnparsedPublicKey::new(&ED25519, public_key.bytes())
                .verify(message, signature)
                .is_ok(),
            Algorithm::MlDsa44 => UnparsedPublicKey::new(&ML_DSA_44, public_key.bytes())
                .verify(message, signature)
                .is_ok(),
            Algorithm::MlDsa65 => UnparsedPublicKey::new(&ML_DSA_65, public_key.bytes())
                .verify(message, signature)
                .is_ok(),
            Algorithm::MlDsa87 => UnparsedPublicKey::new(&ML_DSA_87, public_key.bytes())
                .verify(message, signature)
                .is_ok(),
        };
        Ok(valid)
    }
}
