use pqpolicy::{Policy, PolicyError, VerifiedSigner};

fn signer(id: &str, alg: &str, is_qr: bool) -> VerifiedSigner {
    VerifiedSigner {
        id: id.to_owned(),
        alg: alg.to_owned(),
        is_qr,
    }
}

fn policy(k: usize, min_q: usize, cutoff: Option<u64>) -> Policy {
    Policy {
        k,
        min_q,
        allow: vec!["ed25519".into(), "ml-dsa-65".into(), "hybrid".into()],
        classical_cutoff: cutoff,
    }
}

fn five_key_signers() -> Vec<VerifiedSigner> {
    vec![
        signer("ed1", "ed25519", false),
        signer("ed2", "ed25519", false),
        signer("ed3", "ed25519", false),
        signer("pq1", "ml-dsa-65", true),
        signer("pq2", "ml-dsa-65", true),
    ]
}

#[test]
fn gittuf_case_allows_classical_threshold_when_min_q_zero() {
    let result = policy(3, 0, None)
        .evaluate_verified(&five_key_signers()[..3], 100)
        .unwrap();
    assert_eq!(result.counted, 3);
    assert_eq!(result.counted_qr, 0);
}

#[test]
fn gittuf_case_can_require_quantum_resistant_signers() {
    let signers = five_key_signers();
    let input = [signers[0].clone(), signers[3].clone(), signers[4].clone()];
    let result = policy(3, 2, None).evaluate_verified(&input, 100).unwrap();
    assert_eq!(result.counted_qr, 2);
}

#[test]
fn quantum_requirement_makes_three_classical_signers_insufficient() {
    let err = policy(3, 2, None)
        .evaluate_verified(&five_key_signers()[..3], 100)
        .unwrap_err();
    assert_eq!(
        err,
        PolicyError::PolicyUnmet {
            counted: 3,
            counted_qr: 0,
            required_k: 3,
            required_q: 2
        }
    );
}

#[test]
fn min_q_three_is_unsatisfiable_with_two_quantum_signers() {
    let err = policy(3, 3, None)
        .evaluate_verified(&five_key_signers(), 100)
        .unwrap_err();
    assert_eq!(
        err,
        PolicyError::PolicyUnmet {
            counted: 5,
            counted_qr: 2,
            required_k: 3,
            required_q: 3
        }
    );
}

#[test]
fn hybrid_signer_counts_as_quantum_resistant() {
    let input = vec![
        signer("ed1", "ed25519", false),
        signer("hyb", "hybrid", true),
    ];
    let result = policy(2, 1, None).evaluate_verified(&input, 100).unwrap();
    assert_eq!(result.counted_qr, 1);
}

#[test]
fn classical_signers_stop_counting_at_cutoff() {
    let input = vec![
        signer("ed1", "ed25519", false),
        signer("hyb", "hybrid", true),
    ];
    assert!(policy(2, 1, Some(100))
        .evaluate_verified(&input, 99)
        .is_ok());
    let err = policy(2, 1, Some(100))
        .evaluate_verified(&input, 100)
        .unwrap_err();
    assert_eq!(
        err,
        PolicyError::PolicyUnmet {
            counted: 1,
            counted_qr: 1,
            required_k: 2,
            required_q: 1
        }
    );
}

#[test]
fn duplicate_signer_counts_once() {
    let input = vec![
        signer("ed1", "ed25519", false),
        signer("ed1", "ed25519", false),
        signer("pq", "ml-dsa-65", true),
    ];
    let result = policy(2, 1, None).evaluate_verified(&input, 100).unwrap();
    assert_eq!(result.counted, 2);
}

#[test]
fn conflicting_duplicate_signer_fails_closed() {
    let input = vec![
        signer("one", "ed25519", false),
        signer("one", "ml-dsa-65", true),
    ];
    assert!(matches!(
        policy(1, 0, None).evaluate_verified(&input, 100),
        Err(PolicyError::PolicyInvalid(_))
    ));
}

#[test]
fn signer_with_disallowed_algorithm_is_excluded() {
    let mut p = policy(1, 0, None);
    p.allow.retain(|alg| alg != "ed25519");
    let err = p
        .evaluate_verified(&[signer("ed1", "ed25519", false)], 100)
        .unwrap_err();
    assert_eq!(
        err,
        PolicyError::PolicyUnmet {
            counted: 0,
            counted_qr: 0,
            required_k: 1,
            required_q: 0
        }
    );
}

#[test]
fn invalid_policies_are_rejected() {
    for mut p in [policy(0, 0, None), policy(2, 3, None), policy(1, 0, None)] {
        if p.k == 1 {
            p.allow.clear();
        }
        assert!(matches!(
            p.evaluate_verified(&[], 100),
            Err(PolicyError::PolicyInvalid(_))
        ));
        assert!(matches!(p.validate(), Err(PolicyError::PolicyInvalid(_))));
    }
}
