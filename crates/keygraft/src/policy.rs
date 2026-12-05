use pqpolicy::{EvalResult, Policy, PolicyError, VerifiedSigner};

use crate::crypto::{ensure_supported, CryptoBackend};
use crate::keys::{PublicKey, SignatureBytes};
use crate::{Error, ErrorCode};

/// Evaluates caller-verified signers.
///
/// This entry point cannot check the caller's claim that a signer produced a valid signature.
/// Use `evaluate_message_signatures` when the signatures and message are available to keygraft.
pub fn evaluate_verified_signers(
    policy: &Policy,
    signers: &[VerifiedSigner],
    now: u64,
) -> Result<EvalResult, Error> {
    policy
        .evaluate_verified(signers, now)
        .map_err(map_policy_error)
}

pub fn evaluate_message_signatures(
    policy: &Policy,
    message: &[u8],
    signatures: &[(PublicKey, SignatureBytes)],
    backend: &dyn CryptoBackend,
    now: u64,
) -> Result<EvalResult, Error> {
    let mut signers = Vec::with_capacity(signatures.len());
    for (key, signature) in signatures {
        ensure_supported(backend, key)?;
        if !backend.verify(key, message, signature.bytes())? {
            return Err(Error::new(
                ErrorCode::BadSignature,
                "policy signature verification failed",
            ));
        }
        signers.push(VerifiedSigner {
            id: key.multibase().to_owned(),
            alg: key.algorithm().tag().to_owned(),
            is_qr: key.algorithm().is_quantum_resistant(),
        });
    }
    evaluate_verified_signers(policy, &signers, now)
}

fn map_policy_error(error: PolicyError) -> Error {
    match error {
        PolicyError::PolicyInvalid(message) => Error::new(ErrorCode::PolicyInvalid, message),
        PolicyError::PolicyUnmet {
            counted,
            counted_qr,
            required_k,
            required_q,
        } => Error::new(
            ErrorCode::PolicyUnmet,
            format!(
                "policy unmet: counted {counted}/{required_k}, quantum-resistant {counted_qr}/{required_q}"
            ),
        ),
    }
}
