use pqpolicy::ssh::verified_signer_from_openssh_pubkey;
use pqpolicy::{Policy, PolicyError};

#[test]
fn openssh_hybrid_key_counts_as_quantum_resistant() {
    let hybrid = verified_signer_from_openssh_pubkey(
        "ssh-mldsa44-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAhybridblob alice@host",
    )
    .unwrap();
    let ed1 =
        verified_signer_from_openssh_pubkey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAedblob1 bob@host")
            .unwrap();
    let ed2 = verified_signer_from_openssh_pubkey(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAedblob2 carol@host",
    )
    .unwrap();

    assert!(hybrid.is_qr);
    assert!(!ed1.is_qr);

    let policy = Policy {
        k: 2,
        min_q: 1,
        allow: vec!["ssh-ed25519".into(), "ssh-mldsa44-ed25519".into()],
        classical_cutoff: Some(2_000_000_000),
    };

    // Classical-only pair fails min_q=1
    assert!(matches!(
        policy.evaluate_verified(&[ed1.clone(), ed2], 1_700_000_000),
        Err(PolicyError::PolicyUnmet { .. })
    ));

    // Hybrid + classical satisfies k=2, min_q=1 before cutoff
    let res = policy
        .evaluate_verified(&[hybrid.clone(), ed1.clone()], 1_700_000_000)
        .unwrap();
    assert_eq!(res.counted, 2);
    assert_eq!(res.counted_qr, 1);

    // After cutoff, classical signer stops counting -> unmet
    assert!(matches!(
        policy.evaluate_verified(&[hybrid, ed1], 2_000_000_000),
        Err(PolicyError::PolicyUnmet { .. })
    ));
}

#[test]
fn openssh_same_key_with_different_comments_deduplicates() {
    let a = verified_signer_from_openssh_pubkey("ssh-mldsa44-ed25519 AAAAblob alice@a").unwrap();
    let b = verified_signer_from_openssh_pubkey("ssh-mldsa44-ed25519 AAAAblob alice@b").unwrap();
    assert_eq!(a.id, b.id);
}

#[test]
fn openssh_unknown_alg_fails_closed() {
    assert!(matches!(
        verified_signer_from_openssh_pubkey("ssh-unknown AAAAblob"),
        Err(PolicyError::PolicyInvalid(_))
    ));
}
