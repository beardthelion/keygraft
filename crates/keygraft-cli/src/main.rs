use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand};
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
use keygraft::keys::{PublicKey, RootDid};
use keygraft::record::{
    build_envelope, build_record_body, build_record_body_with_version, commitment_for_keys,
    Envelope, SigEntry,
};
use keygraft::registry::Algorithm;
use keygraft::state::{InMemoryState, VerifierState};
use keygraft::verify::{verify_log, VerifierConfig};
use keygraft::{Error, ErrorCode};
use pqpolicy::{Policy, PolicyError, VerifiedSigner};
use serde::{Deserialize, Serialize};
use serde_json::json;

const MAX_INPUT_BYTES: u64 = 100 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "keygraft",
    version,
    about = "Post-quantum did:key pre-rotation tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Init {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        next_keys: PathBuf,
        #[arg(long)]
        recovery_keys: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    Bind {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        next_keys: PathBuf,
        #[arg(long)]
        recovery_keys: Option<PathBuf>,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Rotate {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        next_keys: PathBuf,
        #[arg(long)]
        replacement_next_keys: PathBuf,
        #[arg(long)]
        recovery_keys: Option<PathBuf>,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Recover {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        recovery_keys: PathBuf,
        #[arg(long)]
        replacement_next_keys: PathBuf,
        #[arg(long)]
        replacement_recovery_keys: Option<PathBuf>,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Revoke {
        #[arg(long)]
        keys: PathBuf,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Verify {
        log: PathBuf,
        #[arg(long)]
        receipts: Option<PathBuf>,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        cutoff: Option<u64>,
        #[arg(long)]
        witness: Vec<String>,
        #[arg(long, default_value_t = 0)]
        anchor_threshold: usize,
        #[arg(long, help = "Disable a registered algorithm while verifying")]
        disable_alg: Vec<String>,
        #[arg(long, default_value_t = 1, hide = true)]
        max_record_version: u64,
        #[arg(long)]
        json: bool,
    },
    PolicyEval {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        signers: PathBuf,
        #[arg(long)]
        now: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug)]
enum CliFailure {
    Usage(String),
    Coded { code: ErrorCode, message: String },
}

impl CliFailure {
    fn keygraft(error: Error) -> Self {
        Self::Coded {
            code: error.code(),
            message: error.message().to_owned(),
        }
    }

    fn policy(error: PolicyError) -> Self {
        match error {
            PolicyError::PolicyInvalid(message) => Self::Coded {
                code: ErrorCode::PolicyInvalid,
                message,
            },
            PolicyError::PolicyUnmet {
                counted,
                counted_qr,
                required_k,
                required_q,
            } => Self::Coded {
                code: ErrorCode::PolicyUnmet,
                message: format!(
                    "policy unmet: counted {counted}/{required_k}, quantum-resistant {counted_qr}/{required_q}"
                ),
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyStore {
    v: u8,
    did: String,
    current: SeedPair,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NextKeyStore {
    v: u8,
    did: String,
    next: SeedPair,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SeedPair {
    ed25519: String,
    #[serde(rename = "ml-dsa-65")]
    ml_dsa_65: String,
}

struct MaterialKey {
    secret: Vec<u8>,
    public: PublicKey,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    #[serde(default)]
    first_seen: Vec<StateEntry>,
    #[serde(default)]
    forked: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StateEntry {
    did: String,
    seq: u64,
    id: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = match &cli.command {
        Commands::Init { json, .. }
        | Commands::Bind { json, .. }
        | Commands::Rotate { json, .. }
        | Commands::Recover { json, .. }
        | Commands::Revoke { json, .. }
        | Commands::Verify { json, .. }
        | Commands::PolicyEval { json, .. } => *json,
    };
    match run(cli) {
        Ok(output) => {
            println!("{output}");
            ExitCode::from(0)
        }
        Err(CliFailure::Usage(message)) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "valid": false,
                        "error": message,
                    })
                );
            } else {
                eprintln!("error: {message}");
            }
            ExitCode::from(2)
        }
        Err(CliFailure::Coded { code, message }) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "valid": false,
                        "error_code": code.as_str(),
                        "error": message,
                    })
                );
            } else {
                eprintln!("{}: {message}", code.as_str());
            }
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> Result<String, CliFailure> {
    match cli.command {
        Commands::Init {
            keys,
            next_keys,
            recovery_keys,
            json,
        } => init(&keys, &next_keys, recovery_keys.as_deref(), json),
        Commands::Bind {
            keys,
            next_keys,
            recovery_keys,
            log,
            json,
        } => bind(&keys, &next_keys, recovery_keys.as_deref(), &log, json),
        Commands::Rotate {
            keys,
            next_keys,
            replacement_next_keys,
            recovery_keys,
            log,
            json,
        } => rotate(
            &keys,
            &next_keys,
            &replacement_next_keys,
            recovery_keys.as_deref(),
            &log,
            json,
        ),
        Commands::Recover {
            keys,
            recovery_keys,
            replacement_next_keys,
            replacement_recovery_keys,
            log,
            json,
        } => recover(
            &keys,
            &recovery_keys,
            &replacement_next_keys,
            replacement_recovery_keys.as_deref(),
            &log,
            json,
        ),
        Commands::Revoke { keys, log, json } => revoke(&keys, &log, json),
        Commands::Verify {
            log,
            receipts,
            state,
            cutoff,
            witness,
            anchor_threshold,
            disable_alg,
            max_record_version,
            json,
        } => verify_command(
            &log,
            receipts.as_deref(),
            state.as_deref(),
            CliVerifierConfig {
                cutoff,
                witnesses: witness,
                anchor_threshold,
                disabled_algorithm_tags: disable_alg,
                max_record_version,
            },
            json,
        ),
        Commands::PolicyEval {
            policy,
            signers,
            now,
            json,
        } => policy_eval(&policy, &signers, now, json),
    }
}

struct FilteringBackend {
    inner: AwsLcBackend,
    disabled: Vec<Algorithm>,
}

impl FilteringBackend {
    fn ensure_enabled(&self, algorithm: Algorithm) -> Result<(), Error> {
        if self.supports(algorithm) {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::UnsupportedAlgorithm,
            format!(
                "{} is registered but not implemented by this verifier",
                algorithm.tag()
            ),
        ))
    }
}

impl CryptoBackend for FilteringBackend {
    fn supports(&self, algorithm: Algorithm) -> bool {
        !self.disabled.contains(&algorithm)
    }

    fn generate_keypair(
        &self,
        algorithm: Algorithm,
    ) -> Result<keygraft::crypto::GeneratedKeypair, Error> {
        self.ensure_enabled(algorithm)?;
        self.inner.generate_keypair(algorithm)
    }

    fn public_from_secret(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.ensure_enabled(algorithm)?;
        self.inner.public_from_secret(algorithm, secret_key)
    }

    fn sign(
        &self,
        algorithm: Algorithm,
        secret_key: &[u8],
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.ensure_enabled(algorithm)?;
        self.inner.sign(algorithm, secret_key, message)
    }

    fn verify(
        &self,
        public_key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        self.ensure_enabled(public_key.algorithm())?;
        self.inner.verify(public_key, message, signature)
    }
}

fn backend() -> AwsLcBackend {
    AwsLcBackend
}

fn init(
    keys_path: &Path,
    next_keys_path: &Path,
    recovery_keys_path: Option<&Path>,
    json_output: bool,
) -> Result<String, CliFailure> {
    if keys_path.exists() {
        return Err(CliFailure::Usage(format!(
            "key file {} already exists",
            keys_path.display()
        )));
    }
    if next_keys_path.exists() {
        return Err(CliFailure::Usage(format!(
            "next-key file {} already exists",
            next_keys_path.display()
        )));
    }
    let backend = backend();
    let current = generate_pair(&backend)?;
    let next = generate_pair(&backend)?;
    let (ed, _pq) = material_pair(&current)?;
    let did = RootDid::from_key(&ed.public).map_err(CliFailure::keygraft)?;
    let store = KeyStore {
        v: 0,
        did: did.as_str().to_owned(),
        current,
    };
    let next_store = NextKeyStore {
        v: 0,
        did: did.as_str().to_owned(),
        next,
    };
    write_private_keys(keys_path, &store)?;
    write_private_keys(next_keys_path, &next_store)?;
    if let Some(recovery_keys_path) = recovery_keys_path {
        let recovery_store = NextKeyStore {
            v: 0,
            did: did.as_str().to_owned(),
            next: generate_pair(&backend)?,
        };
        write_private_keys(recovery_keys_path, &recovery_store)?;
    }
    if json_output {
        Ok(json!({
            "valid": true,
            "did": did.as_str(),
            "keys": keys_path.display().to_string(),
            "next_keys": next_keys_path.display().to_string(),
        })
        .to_string())
    } else {
        Ok(format!("initialized {}", did.as_str()))
    }
}

fn optional_recovery_commitment(
    recovery_keys_path: Option<&Path>,
    did: &str,
) -> Result<Option<String>, CliFailure> {
    let Some(path) = recovery_keys_path else {
        return Ok(None);
    };
    let recovery_store = read_next_keys(path)?;
    if recovery_store.did != did {
        return Err(CliFailure::Usage(format!(
            "recovery-key file {} is for a different DID",
            path.display()
        )));
    }
    let recovery_keys = public_pair_strings(&recovery_store.next)?;
    Ok(Some(
        commitment_for_keys(&recovery_keys).encoded().to_owned(),
    ))
}

fn bind(
    keys_path: &Path,
    next_keys_path: &Path,
    recovery_keys_path: Option<&Path>,
    log_path: &Path,
    json_output: bool,
) -> Result<String, CliFailure> {
    if log_path.exists() && fs::metadata(log_path).map_err(io_usage)?.len() != 0 {
        return Err(CliFailure::Usage(format!(
            "log file {} is not empty",
            log_path.display()
        )));
    }
    let store = read_keys(keys_path)?;
    let next_store = read_next_keys(next_keys_path)?;
    require_same_did(&store, &next_store, next_keys_path)?;
    let current = material_pair(&store.current)?;
    let next = public_pair_strings(&next_store.next)?;
    let keys = pair_strings(&current);
    let next_commitment = commitment_for_keys(&next).encoded().to_owned();
    let recovery_commitment = optional_recovery_commitment(recovery_keys_path, &store.did)?;
    let body = build_record_body_with_version(
        SignatureType::Binding,
        &store.did,
        0,
        None,
        unix_now(),
        &keys,
        Some(&next_commitment),
        recovery_commitment.as_deref(),
        u64::from(recovery_commitment.is_some()),
    );
    let envelope = sign_envelope(SignatureType::Binding, &body, &current)?;
    write_log(log_path, &[envelope])?;
    mutation_success(
        json_output,
        format!("wrote binding log to {}", log_path.display()),
        &store.did,
        log_path,
    )
}

fn rotate(
    keys_path: &Path,
    next_keys_path: &Path,
    replacement_next_keys_path: &Path,
    recovery_keys_path: Option<&Path>,
    log_path: &Path,
    json_output: bool,
) -> Result<String, CliFailure> {
    let mut store = read_keys(keys_path)?;
    let next_store = read_next_keys(next_keys_path)?;
    require_same_did(&store, &next_store, next_keys_path)?;
    let existing = read_log(log_path)?;
    verify_existing(&existing)?;
    let last_bytes = existing
        .last()
        .ok_or_else(|| CliFailure::Usage("cannot rotate an empty log".into()))?;
    let last = Envelope::parse(last_bytes).map_err(CliFailure::keygraft)?;

    let rotation_keys = material_pair(&next_store.next)?;
    let rotation_key_strings = pair_strings(&rotation_keys);

    if last.body.record_type == SignatureType::Rotation
        && last.body.keys == rotation_key_strings
        && store.current != next_store.next
    {
        let replacement = read_next_keys(replacement_next_keys_path)?;
        require_same_did(&store, &replacement, replacement_next_keys_path)?;
        validate_replacement_commitment(&last, &replacement, replacement_next_keys_path)?;
        store.current = next_store.next.clone();
        write_keys_update(keys_path, &store)?;
        return mutation_success(
            json_output,
            format!("completed interrupted rotation in {}", log_path.display()),
            &store.did,
            log_path,
        );
    }

    let replacement = if replacement_next_keys_path.exists() {
        let replacement = read_next_keys(replacement_next_keys_path)?;
        require_same_did(&store, &replacement, replacement_next_keys_path)?;
        replacement
    } else {
        let replacement = NextKeyStore {
            v: 0,
            did: store.did.clone(),
            next: generate_pair(&backend())?,
        };
        write_private_keys(replacement_next_keys_path, &replacement)?;
        replacement
    };

    let fresh_next_keys = public_pair_strings(&replacement.next)?;
    let next_commitment = commitment_for_keys(&fresh_next_keys).encoded().to_owned();
    let recovery_commitment = optional_recovery_commitment(recovery_keys_path, &store.did)?;
    let version = u64::from(recovery_commitment.is_some() || last.body.version == 1);
    let body = build_record_body_with_version(
        SignatureType::Rotation,
        &store.did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        unix_now(),
        &rotation_key_strings,
        Some(&next_commitment),
        recovery_commitment.as_deref(),
        version,
    );
    let envelope = sign_envelope(SignatureType::Rotation, &body, &rotation_keys)?;
    let mut log = existing;
    log.push(envelope);
    verify_existing(&log)?;
    write_log(log_path, &log)?;
    store.current = next_store.next.clone();
    write_keys_update(keys_path, &store)?;
    mutation_success(
        json_output,
        format!("appended rotation to {}", log_path.display()),
        &store.did,
        log_path,
    )
}

fn recover(
    keys_path: &Path,
    recovery_keys_path: &Path,
    replacement_next_keys_path: &Path,
    replacement_recovery_keys_path: Option<&Path>,
    log_path: &Path,
    json_output: bool,
) -> Result<String, CliFailure> {
    let mut store = read_keys(keys_path)?;
    let recovery_store = read_next_keys(recovery_keys_path)?;
    if store.did != recovery_store.did {
        return Err(CliFailure::Usage(format!(
            "recovery-key file {} is for a different DID",
            recovery_keys_path.display()
        )));
    }
    let existing = read_log(log_path)?;
    verify_existing(&existing)?;
    let last_bytes = existing
        .last()
        .ok_or_else(|| CliFailure::Usage("cannot recover an empty log".into()))?;
    let last = Envelope::parse(last_bytes).map_err(CliFailure::keygraft)?;

    let recovery_keys = material_pair(&recovery_store.next)?;
    let recovery_key_strings = pair_strings(&recovery_keys);

    let replacement = if replacement_next_keys_path.exists() {
        let replacement = read_next_keys(replacement_next_keys_path)?;
        require_same_did(&store, &replacement, replacement_next_keys_path)?;
        replacement
    } else {
        let replacement = NextKeyStore {
            v: 0,
            did: store.did.clone(),
            next: generate_pair(&backend())?,
        };
        write_private_keys(replacement_next_keys_path, &replacement)?;
        replacement
    };
    let fresh_next_keys = public_pair_strings(&replacement.next)?;
    let next_commitment = commitment_for_keys(&fresh_next_keys).encoded().to_owned();

    let replacement_recovery_commitment = if let Some(path) = replacement_recovery_keys_path {
        if path == recovery_keys_path {
            return Err(CliFailure::Usage(
                "replacement recovery keys must not reuse the revealed recovery key file".into(),
            ));
        }
        let replacement_recovery = if path.exists() {
            let replacement_recovery = read_next_keys(path)?;
            require_same_did(&store, &replacement_recovery, path)?;
            replacement_recovery
        } else {
            let replacement_recovery = NextKeyStore {
                v: 0,
                did: store.did.clone(),
                next: generate_pair(&backend())?,
            };
            write_private_keys(path, &replacement_recovery)?;
            replacement_recovery
        };
        if replacement_recovery.next == recovery_store.next {
            return Err(CliFailure::Usage(
                "replacement recovery keys must not reuse the revealed recovery keys".into(),
            ));
        }
        let replacement_recovery_keys = public_pair_strings(&replacement_recovery.next)?;
        Some(
            commitment_for_keys(&replacement_recovery_keys)
                .encoded()
                .to_owned(),
        )
    } else {
        None
    };

    let body = build_record_body_with_version(
        SignatureType::Recovery,
        &store.did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        unix_now(),
        &recovery_key_strings,
        Some(&next_commitment),
        replacement_recovery_commitment.as_deref(),
        1,
    );
    let envelope = sign_envelope(SignatureType::Recovery, &body, &recovery_keys)?;
    let mut log = existing;
    log.push(envelope);
    verify_existing(&log)?;
    write_log(log_path, &log)?;
    store.current = recovery_store.next.clone();
    write_keys_update(keys_path, &store)?;
    mutation_success(
        json_output,
        format!("appended recovery to {}", log_path.display()),
        &store.did,
        log_path,
    )
}

fn mutation_success(
    json_output: bool,
    human: String,
    did: &str,
    log_path: &Path,
) -> Result<String, CliFailure> {
    if json_output {
        Ok(json!({
            "valid": true,
            "did": did,
            "log": log_path.display().to_string(),
        })
        .to_string())
    } else {
        Ok(human)
    }
}

fn require_same_did(
    store: &KeyStore,
    next_store: &NextKeyStore,
    next_path: &Path,
) -> Result<(), CliFailure> {
    if store.did == next_store.did {
        return Ok(());
    }
    Err(CliFailure::Usage(format!(
        "next-key file {} is for a different DID",
        next_path.display()
    )))
}

fn validate_replacement_commitment(
    last: &Envelope,
    replacement: &NextKeyStore,
    replacement_path: &Path,
) -> Result<(), CliFailure> {
    let replacement_keys = public_pair_strings(&replacement.next)?;
    let actual = commitment_for_keys(&replacement_keys).encoded().to_owned();
    if last.body.next.as_deref() == Some(actual.as_str()) {
        return Ok(());
    }
    Err(CliFailure::Usage(format!(
        "replacement next-key file {} does not match the rotated log commitment",
        replacement_path.display()
    )))
}

fn revoke(keys_path: &Path, log_path: &Path, json_output: bool) -> Result<String, CliFailure> {
    let store = read_keys(keys_path)?;
    let existing = read_log(log_path)?;
    verify_existing(&existing)?;
    let last_bytes = existing
        .last()
        .ok_or_else(|| CliFailure::Usage("cannot revoke an empty log".into()))?;
    let last = Envelope::parse(last_bytes).map_err(CliFailure::keygraft)?;
    let current = material_pair(&store.current)?;
    let keys = pair_strings(&current);
    let body = build_record_body(
        SignatureType::Revocation,
        &store.did,
        last.body.seq + 1,
        Some(last.record_id().as_str()),
        unix_now(),
        &keys,
        None,
    );
    let envelope = sign_envelope(SignatureType::Revocation, &body, &current)?;
    let mut log = existing;
    log.push(envelope);
    verify_existing(&log)?;
    write_log(log_path, &log)?;
    mutation_success(
        json_output,
        format!("appended revocation to {}", log_path.display()),
        &store.did,
        log_path,
    )
}

struct CliVerifierConfig {
    cutoff: Option<u64>,
    witnesses: Vec<String>,
    anchor_threshold: usize,
    disabled_algorithm_tags: Vec<String>,
    max_record_version: u64,
}

fn verify_command(
    log_path: &Path,
    receipts_path: Option<&Path>,
    state_path: Option<&Path>,
    cli_config: CliVerifierConfig,
    json_output: bool,
) -> Result<String, CliFailure> {
    let CliVerifierConfig {
        cutoff,
        witnesses,
        anchor_threshold,
        disabled_algorithm_tags,
        max_record_version,
    } = cli_config;
    let disabled_algorithms = disabled_algorithm_tags
        .iter()
        .map(|tag| Algorithm::from_tag(tag).map_err(CliFailure::keygraft))
        .collect::<Result<Vec<_>, _>>()?;
    let backend = FilteringBackend {
        inner: backend(),
        disabled: disabled_algorithms,
    };
    let log = read_log(log_path)?;
    let receipts = receipts_path
        .map(read_json_array_bytes)
        .transpose()?
        .unwrap_or_default();
    let mut state = state_path.map(load_state).transpose()?;
    let config = VerifierConfig {
        classical_cutoff: cutoff,
        trusted_witnesses: witnesses,
        anchor_threshold,
        max_record_version,
    };
    let log_refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let receipt_refs = receipts.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let state_ref = state.as_mut().map(|state| state as &mut dyn VerifierState);
    let result = verify_log(
        &log_refs,
        &receipt_refs,
        state_ref,
        unix_now(),
        &config,
        &backend,
    );
    let should_save = match &result {
        Ok(_) => true,
        Err(error) => error.code() == ErrorCode::Fork,
    };
    if should_save {
        if let (Some(path), Some(state)) = (state_path, state.as_ref()) {
            save_state(path, state)?;
        }
    }
    let output = result.map_err(CliFailure::keygraft)?;
    if json_output {
        Ok(json!({
            "valid": true,
            "anchored": output.anchored(),
            "forked": output.forked(),
            "revoked": output.revoked(),
            "current_keys": output.current_keys().iter().map(|key| key.multibase()).collect::<Vec<_>>(),
            "next": output.next().map(|next| next.encoded()),
        })
        .to_string())
    } else {
        Ok(format!(
            "valid: anchored={}, forked={}, revoked={}, keys={}",
            output.anchored(),
            output.forked(),
            output.revoked(),
            output.current_keys().len()
        ))
    }
}

fn policy_eval(
    policy_path: &Path,
    signers_path: &Path,
    now: u64,
    json_output: bool,
) -> Result<String, CliFailure> {
    let policy: Policy = serde_json::from_slice(&read_bounded_input(policy_path)?)
        .map_err(|err| CliFailure::Usage(format!("invalid policy JSON: {err}")))?;
    let signers: Vec<VerifiedSigner> =
        serde_json::from_slice(&read_bounded_input(signers_path)?)
            .map_err(|err| CliFailure::Usage(format!("invalid signers JSON: {err}")))?;
    let result = policy
        .evaluate_verified(&signers, now)
        .map_err(CliFailure::policy)?;
    if json_output {
        Ok(json!({
            "valid": true,
            "counted": result.counted,
            "counted_qr": result.counted_qr,
        })
        .to_string())
    } else {
        Ok(format!(
            "satisfied: counted={}, quantum-resistant={}",
            result.counted, result.counted_qr
        ))
    }
}

fn verify_existing(log: &[Vec<u8>]) -> Result<(), CliFailure> {
    let refs = log.iter().map(Vec::as_slice).collect::<Vec<_>>();
    verify_log(
        &refs,
        &[],
        None,
        unix_now(),
        &VerifierConfig::default(),
        &backend(),
    )
    .map(|_| ())
    .map_err(CliFailure::keygraft)
}

fn generate_pair(backend: &dyn CryptoBackend) -> Result<SeedPair, CliFailure> {
    let ed = backend
        .generate_keypair(Algorithm::Ed25519)
        .map_err(CliFailure::keygraft)?;
    let pq = backend
        .generate_keypair(Algorithm::MlDsa65)
        .map_err(CliFailure::keygraft)?;
    Ok(SeedPair {
        ed25519: URL_SAFE_NO_PAD.encode(ed.secret_key),
        ml_dsa_65: URL_SAFE_NO_PAD.encode(pq.secret_key),
    })
}

fn material_pair(pair: &SeedPair) -> Result<(MaterialKey, MaterialKey), CliFailure> {
    Ok((
        material_key(Algorithm::Ed25519, &pair.ed25519)?,
        material_key(Algorithm::MlDsa65, &pair.ml_dsa_65)?,
    ))
}

fn material_key(algorithm: Algorithm, encoded_seed: &str) -> Result<MaterialKey, CliFailure> {
    let secret = URL_SAFE_NO_PAD.decode(encoded_seed).map_err(|_| {
        CliFailure::Usage(format!("invalid base64url seed for {}", algorithm.tag()))
    })?;
    let public = backend()
        .public_from_secret(algorithm, &secret)
        .map_err(CliFailure::keygraft)?;
    let public = PublicKey::from_bytes(algorithm, public).map_err(CliFailure::keygraft)?;
    Ok(MaterialKey { secret, public })
}

fn public_pair_strings(pair: &SeedPair) -> Result<Vec<String>, CliFailure> {
    let (ed, pq) = material_pair(pair)?;
    Ok(vec![
        ed.public.multibase().to_owned(),
        pq.public.multibase().to_owned(),
    ])
}

fn pair_strings(pair: &(MaterialKey, MaterialKey)) -> Vec<String> {
    vec![
        pair.0.public.multibase().to_owned(),
        pair.1.public.multibase().to_owned(),
    ]
}

fn sign_envelope(
    signature_type: SignatureType,
    body: &[u8],
    keys: &(MaterialKey, MaterialKey),
) -> Result<Vec<u8>, CliFailure> {
    let message = signing_bytes(signature_type, body);
    let mut sigs = Vec::new();
    for key in [&keys.0, &keys.1] {
        let signature = backend()
            .sign(key.public.algorithm(), &key.secret, &message)
            .map_err(CliFailure::keygraft)?;
        sigs.push(SigEntry {
            key: key.public.multibase().to_owned(),
            sig: URL_SAFE_NO_PAD.encode(signature),
        });
    }
    build_envelope(body, &sigs).map_err(CliFailure::keygraft)
}

fn read_bounded_input(path: &Path) -> Result<Vec<u8>, CliFailure> {
    use std::io::Read;

    let file = fs::File::open(path).map_err(io_usage)?;
    let len = file.metadata().map_err(io_usage)?.len();
    if len > MAX_INPUT_BYTES {
        return Err(CliFailure::keygraft(Error::new(
            ErrorCode::BadEncoding,
            format!("input exceeds the {} byte CLI limit", MAX_INPUT_BYTES),
        )));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    let mut limited = file.take(MAX_INPUT_BYTES + 1);
    limited.read_to_end(&mut bytes).map_err(io_usage)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(CliFailure::keygraft(Error::new(
            ErrorCode::BadEncoding,
            format!("input exceeds the {} byte CLI limit", MAX_INPUT_BYTES),
        )));
    }
    Ok(bytes)
}

fn read_keys(path: &Path) -> Result<KeyStore, CliFailure> {
    let bytes = read_bounded_input(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|err| CliFailure::Usage(format!("invalid key file {}: {err}", path.display())))
}

fn read_next_keys(path: &Path) -> Result<NextKeyStore, CliFailure> {
    let bytes = read_bounded_input(path)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        CliFailure::Usage(format!("invalid next-key file {}: {err}", path.display()))
    })
}

fn write_private_keys<T: Serialize>(path: &Path, value: &T) -> Result<(), CliFailure> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| CliFailure::Usage(format!("could not serialize key file: {err}")))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(io_usage)?;
    file.write_all(&bytes).map_err(io_usage)?;
    file.sync_all().map_err(io_usage)
}

fn write_keys_update(path: &Path, store: &KeyStore) -> Result<(), CliFailure> {
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|err| CliFailure::Usage(format!("could not serialize key file: {err}")))?;
    atomic_write(path, &bytes, true)
}

fn atomic_write(path: &Path, bytes: &[u8], private: bool) -> Result<(), CliFailure> {
    use std::io::Write;
    let file_name = path
        .file_name()
        .ok_or_else(|| CliFailure::Usage(format!("path {} has no file name", path.display())))?
        .to_string_lossy();
    let temp_name = format!("{file_name}.tmp-{}", std::process::id());
    let temp_path = path.with_file_name(temp_name);
    let write_result = (|| -> Result<(), CliFailure> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(if private { 0o600 } else { 0o644 });
        }
        let mut file = options.open(&temp_path).map_err(io_usage)?;
        file.write_all(bytes).map_err(io_usage)?;
        file.sync_all().map_err(io_usage)?;
        drop(file);
        fs::rename(&temp_path, path).map_err(io_usage)?;
        sync_parent(path);
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

fn sync_parent(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            if let Ok(directory) = fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
    }
}

fn read_log(path: &Path) -> Result<Vec<Vec<u8>>, CliFailure> {
    let raw = read_bounded_input(path)?;
    if raw.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'[') {
        read_json_array_bytes_from(&raw)
    } else {
        Ok(vec![raw])
    }
}

fn read_json_array_bytes(path: &Path) -> Result<Vec<Vec<u8>>, CliFailure> {
    read_json_array_bytes_from(&read_bounded_input(path)?)
}

fn read_json_array_bytes_from(raw: &[u8]) -> Result<Vec<Vec<u8>>, CliFailure> {
    let values: Vec<serde_json::Value> = serde_json::from_slice(raw).map_err(|_| {
        CliFailure::keygraft(Error::new(
            ErrorCode::BadEncoding,
            "JSON log is not an array of envelopes",
        ))
    })?;
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::as_bytes)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| {
                    CliFailure::keygraft(Error::new(
                        ErrorCode::BadEncoding,
                        "portable log entries must be envelope JSON strings",
                    ))
                })
        })
        .collect()
}

fn write_log(path: &Path, envelopes: &[Vec<u8>]) -> Result<(), CliFailure> {
    let mut values = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        values.push(serde_json::Value::String(
            String::from_utf8(envelope.clone())
                .map_err(|_| CliFailure::Usage("internal envelope is not UTF-8".into()))?,
        ));
    }
    atomic_write(
        path,
        &serde_json::to_vec_pretty(&values).expect("JSON values serialize"),
        false,
    )
}

fn load_state(path: &Path) -> Result<InMemoryState, CliFailure> {
    let mut state = InMemoryState::new();
    if !path.exists() {
        return Ok(state);
    }
    let file: StateFile = serde_json::from_slice(&read_bounded_input(path)?)
        .map_err(|err| CliFailure::Usage(format!("invalid verifier state: {err}")))?;
    for entry in file.first_seen {
        state.remember(&entry.did, entry.seq, &entry.id);
    }
    for did in file.forked {
        state.mark_forked(&did);
    }
    Ok(state)
}

fn save_state(path: &Path, state: &InMemoryState) -> Result<(), CliFailure> {
    let mut first_seen = state
        .iter_first_seen()
        .map(|((did, seq), id)| StateEntry {
            did: did.clone(),
            seq: *seq,
            id: id.clone(),
        })
        .collect::<Vec<_>>();
    first_seen.sort_by(|left, right| (&left.did, left.seq).cmp(&(&right.did, right.seq)));
    let mut forked = state.forked_identities().cloned().collect::<Vec<_>>();
    forked.sort();
    let file = StateFile { first_seen, forked };
    fs::write(
        path,
        serde_json::to_vec_pretty(&file).expect("state serializes"),
    )
    .map_err(io_usage)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn io_usage(error: std::io::Error) -> CliFailure {
    CliFailure::Usage(format!("I/O error: {error}"))
}
