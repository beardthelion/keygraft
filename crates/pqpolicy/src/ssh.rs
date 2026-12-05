use crate::{PolicyError, VerifiedSigner};

/// Known OpenSSH key/signature algorithm types mapped to `pqpolicy` quantum-resistance semantics.
///
/// OpenSSH 10.6 introduced the hybrid `ssh-mldsa44-ed25519` signature algorithm.
/// When a caller has cryptographically verified an OpenSSH signature (e.g. via
/// `ssh-keygen -Y verify` or an SSH library), [`verified_signer_from_openssh_pubkey`]
/// converts the verified public key line into a [`VerifiedSigner`] for [`crate::Policy::evaluate_verified`].
///
/// Security note: this helper does **not** perform cryptographic verification.
/// The caller MUST verify the SSH signature first before constructing a [`VerifiedSigner`].
pub fn is_quantum_resistant_ssh_alg(alg: &str) -> Option<bool> {
    match alg {
        "ssh-mldsa44-ed25519" | "ssh-mldsa44-ed25519@openssh.com" => Some(true),
        "ssh-ed25519"
        | "sk-ssh-ed25519@openssh.com"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521"
        | "sk-ecdsa-sha2-nistp256@openssh.com"
        | "ssh-rsa"
        | "rsa-sha2-256"
        | "rsa-sha2-512" => Some(false),
        _ => None,
    }
}

/// Convert a caller-verified OpenSSH public key line (`<alg> <base64-blob> [comment]`)
/// into a [`VerifiedSigner`].
///
/// The canonical `id` is `"<alg> <base64-blob>"` (ignoring any trailing comment so
/// the same key with different comments deduplicates to one signer).
///
/// # Errors
///
/// Returns [`PolicyError::PolicyInvalid`] if the line is malformed, contains an empty
/// key blob, or uses an unrecognized SSH algorithm.
pub fn verified_signer_from_openssh_pubkey(
    pubkey_line: &str,
) -> Result<VerifiedSigner, PolicyError> {
    let mut parts = pubkey_line.split_whitespace();
    let alg = parts
        .next()
        .ok_or_else(|| PolicyError::PolicyInvalid("empty OpenSSH public key".into()))?;
    let blob = parts
        .next()
        .ok_or_else(|| PolicyError::PolicyInvalid("missing OpenSSH public key blob".into()))?;
    if blob.is_empty()
        || !blob
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
    {
        return Err(PolicyError::PolicyInvalid(
            "invalid base64 characters in OpenSSH public key blob".into(),
        ));
    }
    let is_qr = is_quantum_resistant_ssh_alg(alg).ok_or_else(|| {
        PolicyError::PolicyInvalid(format!("unrecognized OpenSSH algorithm: {alg}"))
    })?;
    Ok(VerifiedSigner {
        id: format!("{alg} {blob}"),
        alg: alg.to_owned(),
        is_qr,
    })
}
