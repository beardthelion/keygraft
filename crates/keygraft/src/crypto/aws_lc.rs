use aws_lc_rs::signature::{
    EcdsaKeyPair, EcdsaSigningAlgorithm, EcdsaVerificationAlgorithm, Ed25519KeyPair, KeyPair,
    PqdsaKeyPair, PqdsaSigningAlgorithm, UnparsedPublicKey, ECDSA_P256K1_SHA256_FIXED,
    ECDSA_P256K1_SHA256_FIXED_SIGNING, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    ED25519, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87,
    ML_DSA_87_SIGNING,
};

use super::{seed32, CryptoBackend, GeneratedKeypair};
use crate::keys::PublicKey;
use crate::registry::Algorithm;
use crate::{Error, ErrorCode};

pub struct AwsLcBackend;

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        out.push(0x81);
        out.push(len as u8);
    }
}

fn der_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    der_len(out, value.len());
    out.extend_from_slice(value);
}

fn ec_private_key_der(secret_key: &[u8; 32], curve_oid: &[u8]) -> Vec<u8> {
    let mut inner = vec![0x02, 0x01, 0x01, 0x04, 0x20];
    inner.extend_from_slice(secret_key);
    let mut oid_value = Vec::new();
    der_tlv(&mut oid_value, 0x06, curve_oid);
    let mut parameters = Vec::new();
    der_tlv(&mut parameters, 0xa0, &oid_value);
    inner.extend_from_slice(&parameters);
    let mut out = Vec::new();
    der_tlv(&mut out, 0x30, &inner);
    out
}

fn compressed_public_key(uncompressed: &[u8]) -> Result<Vec<u8>, Error> {
    if uncompressed.len() != 65 || uncompressed[0] != 0x04 {
        return Err(Error::new(
            ErrorCode::BadEncoding,
            "ECDSA public key is not uncompressed SEC1",
        ));
    }
    let mut compressed = Vec::with_capacity(33);
    compressed.push(if uncompressed[64] & 1 == 1 {
        0x03
    } else {
        0x02
    });
    compressed.extend_from_slice(&uncompressed[1..33]);
    Ok(compressed)
}

impl AwsLcBackend {
    fn pq_signing_algorithm(algorithm: Algorithm) -> Result<&'static PqdsaSigningAlgorithm, Error> {
        match algorithm {
            Algorithm::MlDsa44 => Ok(&ML_DSA_44_SIGNING),
            Algorithm::MlDsa65 => Ok(&ML_DSA_65_SIGNING),
            Algorithm::MlDsa87 => Ok(&ML_DSA_87_SIGNING),
            Algorithm::Ed25519 | Algorithm::P256 | Algorithm::Secp256k1 => Err(Error::new(
                ErrorCode::UnsupportedAlgorithm,
                "algorithm is not an ML-DSA algorithm",
            )),
        }
    }

    fn ec_signing_algorithm(algorithm: Algorithm) -> Result<&'static EcdsaSigningAlgorithm, Error> {
        match algorithm {
            Algorithm::P256 => Ok(&ECDSA_P256_SHA256_FIXED_SIGNING),
            Algorithm::Secp256k1 => Ok(&ECDSA_P256K1_SHA256_FIXED_SIGNING),
            Algorithm::Ed25519 | Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                Err(Error::new(
                    ErrorCode::UnsupportedAlgorithm,
                    "algorithm is not an ECDSA algorithm",
                ))
            }
        }
    }

    fn ec_verification_algorithm(
        algorithm: Algorithm,
    ) -> Result<&'static EcdsaVerificationAlgorithm, Error> {
        match algorithm {
            Algorithm::P256 => Ok(&ECDSA_P256_SHA256_FIXED),
            Algorithm::Secp256k1 => Ok(&ECDSA_P256K1_SHA256_FIXED),
            Algorithm::Ed25519 | Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                Err(Error::new(
                    ErrorCode::UnsupportedAlgorithm,
                    "algorithm is not an ECDSA algorithm",
                ))
            }
        }
    }

    fn ec_keypair(algorithm: Algorithm, secret_key: &[u8]) -> Result<EcdsaKeyPair, Error> {
        let seed = seed32(secret_key)?;
        let oid = match algorithm {
            Algorithm::P256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07][..],
            Algorithm::Secp256k1 => &[0x2b, 0x81, 0x04, 0x00, 0x0a][..],
            _ => {
                return Err(Error::new(
                    ErrorCode::UnsupportedAlgorithm,
                    "not an ECDSA algorithm",
                ))
            }
        };
        let der = ec_private_key_der(&seed, oid);
        EcdsaKeyPair::from_private_key_der(Self::ec_signing_algorithm(algorithm)?, &der)
            .map_err(|_| Error::new(ErrorCode::BadEncoding, "invalid ECDSA secret scalar"))
    }
}

impl CryptoBackend for AwsLcBackend {
    fn generate_keypair(&self, algorithm: Algorithm) -> Result<GeneratedKeypair, Error> {
        for _ in 0..128 {
            let mut secret_key = [0u8; 32];
            aws_lc_rs::rand::fill(&mut secret_key)
                .map_err(|_| Error::new(ErrorCode::BadEncoding, "system randomness failed"))?;
            if let Ok(public_key) = self.public_from_secret(algorithm, &secret_key) {
                return Ok(GeneratedKeypair {
                    public_key,
                    secret_key: secret_key.to_vec(),
                });
            }
        }
        Err(Error::new(
            ErrorCode::BadEncoding,
            "could not generate a valid secret key",
        ))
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
            Algorithm::P256 | Algorithm::Secp256k1 => {
                let keypair = Self::ec_keypair(algorithm, &seed)?;
                compressed_public_key(keypair.public_key().as_ref())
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
            Algorithm::P256 | Algorithm::Secp256k1 => {
                let keypair = Self::ec_keypair(algorithm, &seed)?;
                keypair
                    .sign(&aws_lc_rs::rand::SystemRandom::new(), message)
                    .map(|signature| signature.as_ref().to_vec())
                    .map_err(|_| Error::new(ErrorCode::BadSignature, "ECDSA signing failed"))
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
            Algorithm::P256 | Algorithm::Secp256k1 => UnparsedPublicKey::new(
                Self::ec_verification_algorithm(public_key.algorithm())?,
                public_key.bytes(),
            )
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
