use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    PolicyInvalid(String),
    PolicyUnmet {
        counted: usize,
        counted_qr: usize,
        required_k: usize,
        required_q: usize,
    },
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyInvalid(reason) => write!(f, "invalid policy: {reason}"),
            Self::PolicyUnmet {
                counted,
                counted_qr,
                required_k,
                required_q,
            } => write!(
                f,
                "policy unmet: counted {counted} of required {required_k}, quantum-resistant {counted_qr} of required {required_q}"
            ),
        }
    }
}

impl std::error::Error for PolicyError {}
