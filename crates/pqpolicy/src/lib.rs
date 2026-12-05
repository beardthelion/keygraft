#![forbid(unsafe_code)]

mod error;
pub mod ssh;

use std::collections::HashMap;

pub use error::PolicyError;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Policy {
    pub k: usize,
    pub min_q: usize,
    pub allow: Vec<String>,
    pub classical_cutoff: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VerifiedSigner {
    pub id: String,
    pub alg: String,
    pub is_qr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EvalResult {
    pub counted: usize,
    pub counted_qr: usize,
}

impl Policy {
    /// Validate policy parameters before evaluation.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::PolicyInvalid` when `k` is zero, `min_q` exceeds `k`, or `allow` is empty.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.k == 0 {
            return Err(PolicyError::PolicyInvalid("k must be nonzero".into()));
        }
        if self.min_q > self.k {
            return Err(PolicyError::PolicyInvalid("min_q must not exceed k".into()));
        }
        if self.allow.is_empty() {
            return Err(PolicyError::PolicyInvalid("allow must not be empty".into()));
        }
        Ok(())
    }

    /// Evaluate a policy against caller-verified signer metadata.
    ///
    /// # Errors
    ///
    /// Returns `PolicyError::PolicyInvalid` for invalid or contradictory inputs and
    /// `PolicyError::PolicyUnmet` when the threshold is not satisfied.
    pub fn evaluate_verified(
        &self,
        signers: &[VerifiedSigner],
        now: u64,
    ) -> Result<EvalResult, PolicyError> {
        self.validate()?;

        let mut unique = HashMap::new();
        for signer in signers {
            match unique.insert(signer.id.as_str(), (signer.alg.as_str(), signer.is_qr)) {
                None => {}
                Some((alg, is_qr)) if alg == signer.alg && is_qr == signer.is_qr => {}
                Some(_) => {
                    return Err(PolicyError::PolicyInvalid(
                        "conflicting metadata for duplicate signer id".into(),
                    ));
                }
            }
        }

        let cutoff_passed = self.classical_cutoff.is_some_and(|cutoff| now >= cutoff);
        let mut counted = 0usize;
        let mut counted_qr = 0usize;
        for (alg, is_qr) in unique.values() {
            if !self.allow.iter().any(|allowed| allowed == alg) {
                continue;
            }
            if cutoff_passed && !is_qr {
                continue;
            }
            counted += 1;
            if *is_qr {
                counted_qr += 1;
            }
        }

        let result = EvalResult {
            counted,
            counted_qr,
        };
        if counted >= self.k && counted_qr >= self.min_q {
            Ok(result)
        } else {
            Err(PolicyError::PolicyUnmet {
                counted,
                counted_qr,
                required_k: self.k,
                required_q: self.min_q,
            })
        }
    }
}
