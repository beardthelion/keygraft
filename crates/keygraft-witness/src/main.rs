#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use clap::{Parser, Subcommand};
use keygraft::crypto::aws_lc::AwsLcBackend;
use keygraft::crypto::{signing_bytes, CryptoBackend, SignatureType};
use keygraft::keys::PublicKey;
use keygraft::record::Envelope;
use keygraft::registry::Algorithm;
use keygraft::state::{InMemoryState, VerifierState};
use keygraft::verify::{verify_log, VerifierConfig};
use serde::{Deserialize, Serialize};

const MAX_HTTP_BODY: usize = 10 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "keygraft-witness",
    about = "Reference post-quantum witness for keygraft"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new ML-DSA-65 witness keypair.
    Init {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Verify a log with first-seen fork protection and emit signed witness receipts.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        log: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        now: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Run a minimal HTTP/1.1 witness server (`GET /key`, `POST /receipt`).
    Serve {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
    },
}

struct WitnessKey {
    public: String,
    secret: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct StoredWitnessKey {
    public: String,
    secret_b64: String,
}

#[derive(Default, Serialize, Deserialize)]
struct StoredState {
    first_seen: BTreeMap<String, BTreeMap<u64, String>>,
    forked: BTreeSet<String>,
}

impl StoredState {
    fn load(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let data = fs::read_to_string(path).map_err(|e| format!("read state: {e}"))?;
        serde_json::from_str(&data).map_err(|e| format!("parse state: {e}"))
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let data =
            serde_json::to_string_pretty(self).map_err(|e| format!("serialize state: {e}"))?;
        fs::write(path, data).map_err(|e| format!("write state: {e}"))
    }

    fn to_memory(&self) -> InMemoryState {
        let mut state = InMemoryState::new();
        for (did, seqs) in &self.first_seen {
            for (seq, id) in seqs {
                state.remember(did, *seq, id);
            }
        }
        for did in &self.forked {
            state.mark_forked(did);
        }
        state
    }
}

fn load_witness_key(path: &Path) -> Result<WitnessKey, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("read witness key: {e}"))?;
    let stored: StoredWitnessKey =
        serde_json::from_str(&data).map_err(|e| format!("parse witness key: {e}"))?;
    let public =
        PublicKey::parse(&stored.public).map_err(|e| format!("invalid public key: {e}"))?;
    if public.algorithm() != Algorithm::MlDsa65 {
        return Err("witness key must be ML-DSA-65".into());
    }
    let secret = URL_SAFE_NO_PAD
        .decode(&stored.secret_b64)
        .map_err(|e| format!("decode witness secret: {e}"))?;
    Ok(WitnessKey {
        public: stored.public,
        secret,
    })
}

fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("write key file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600: {e}"))?;
    }
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_log_envelopes(raw: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("parse log JSON: {e}"))?;
    let arr = value
        .as_array()
        .ok_or_else(|| "log must be a JSON array of envelope strings".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "log entries must be canonical JSON strings".to_string())?;
        out.push(s.as_bytes().to_vec());
    }
    Ok(out)
}

fn build_receipt(
    witness: &WitnessKey,
    did: &str,
    seq: u64,
    record_id: &str,
    time: u64,
) -> Result<String, String> {
    let body_str = serde_json::json!({
        "did": did,
        "id": record_id,
        "seq": seq,
        "time": time,
        "type": "receipt",
        "v": 0,
        "witness": witness.public.as_str(),
    })
    .to_string();
    let msg = signing_bytes(SignatureType::Receipt, body_str.as_bytes());
    let sig = AwsLcBackend
        .sign(Algorithm::MlDsa65, &witness.secret, &msg)
        .map_err(|e| format!("sign receipt: {e}"))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!(
        r#"{{"body":{body_str},"sigs":[{{"key":"{}","sig":"{sig_b64}"}}]}}"#,
        witness.public.as_str()
    ))
}

fn sign_log_receipts(
    witness: &WitnessKey,
    log_raw: &[u8],
    state_path: Option<&Path>,
    now: u64,
) -> Result<Vec<String>, (String, String)> {
    let envelopes = parse_log_envelopes(log_raw).map_err(|m| ("KG_BAD_ENCODING".to_string(), m))?;
    let refs: Vec<&[u8]> = envelopes.iter().map(Vec::as_slice).collect();

    let mut stored_state = match state_path {
        Some(p) => StoredState::load(p).map_err(|m| ("IO_ERROR".to_string(), m))?,
        None => StoredState::default(),
    };
    let mut mem_state = stored_state.to_memory();

    let res = verify_log(
        &refs,
        &[],
        Some(&mut mem_state),
        now,
        &VerifierConfig::default(),
        &AwsLcBackend,
    );

    if let Err(err) = res {
        if err.code().as_str() == "KG_FORK" {
            if let Ok(first) = Envelope::parse(&envelopes[0]) {
                stored_state.forked.insert(first.body.did);
                if let Some(p) = state_path {
                    let _ = stored_state.save(p);
                }
            }
        }
        return Err((err.code().as_str().to_string(), err.to_string()));
    }

    let first = Envelope::parse(&envelopes[0])
        .map_err(|e| (e.code().as_str().to_string(), e.to_string()))?;
    let last = Envelope::parse(envelopes.last().expect("non-empty"))
        .map_err(|e| (e.code().as_str().to_string(), e.to_string()))?;

    for env_bytes in &envelopes {
        let env = Envelope::parse(env_bytes)
            .map_err(|e| (e.code().as_str().to_string(), e.to_string()))?;
        let record_id = env.record_id().as_str().to_owned();
        stored_state
            .first_seen
            .entry(env.body.did)
            .or_default()
            .entry(env.body.seq)
            .or_insert(record_id);
    }
    if let Some(p) = state_path {
        stored_state
            .save(p)
            .map_err(|m| ("IO_ERROR".to_string(), m))?;
    }

    let mut receipts = Vec::new();
    receipts.push(
        build_receipt(
            witness,
            &first.body.did,
            first.body.seq,
            first.record_id().as_str(),
            now,
        )
        .map_err(|m| ("SIGN_ERROR".to_string(), m))?,
    );
    if last.body.seq != first.body.seq {
        receipts.push(
            build_receipt(
                witness,
                &last.body.did,
                last.body.seq,
                last.record_id().as_str(),
                now,
            )
            .map_err(|m| ("SIGN_ERROR".to_string(), m))?,
        );
    }
    Ok(receipts)
}

fn handle_http_connection(mut stream: TcpStream, witness: &WitnessKey, state_path: Option<&Path>) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = write_http(&mut stream, 400, r#"{"error":"bad request"}"#);
        return;
    }
    let (method, path) = (parts[0], parts[1]);

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line == "\r\n" || line == "\n" || line.is_empty()
        {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().unwrap_or(0);
            }
        }
    }

    match (method, path) {
        ("GET", "/key") => {
            let body = serde_json::json!({ "witness": witness.public.as_str() }).to_string();
            let _ = write_http(&mut stream, 200, &body);
        }
        ("POST", "/receipt") => {
            if content_length == 0 || content_length > MAX_HTTP_BODY {
                let _ = write_http(
                    &mut stream,
                    413,
                    r#"{"error_code":"KG_BAD_ENCODING","message":"empty or oversize body"}"#,
                );
                return;
            }
            let mut body = vec![0u8; content_length];
            if reader.read_exact(&mut body).is_err() {
                let _ = write_http(&mut stream, 400, r#"{"error":"truncated body"}"#);
                return;
            }
            match sign_log_receipts(witness, &body, state_path, now_unix()) {
                Ok(receipts) => {
                    let resp = serde_json::to_string(&receipts).unwrap_or_else(|_| "[]".into());
                    let _ = write_http(&mut stream, 200, &resp);
                }
                Err((code, message)) => {
                    let status = if code == "KG_FORK" { 409 } else { 400 };
                    let resp =
                        serde_json::json!({ "error_code": code, "message": message }).to_string();
                    let _ = write_http(&mut stream, status, &resp);
                }
            }
        }
        _ => {
            let _ = write_http(&mut stream, 404, r#"{"error":"not found"}"#);
        }
    }
}

fn write_http(stream: &mut TcpStream, status: u16, body: &str) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Init { key, json } => {
            let kp = match AwsLcBackend.generate_keypair(Algorithm::MlDsa65) {
                Ok(kp) => kp,
                Err(e) => {
                    eprintln!("keygen failed: {e}");
                    return ExitCode::from(2);
                }
            };
            let public = match PublicKey::from_bytes(Algorithm::MlDsa65, kp.public_key) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("encode public key failed: {e}");
                    return ExitCode::from(2);
                }
            };
            let public_str = public.multibase().to_owned();
            let stored = StoredWitnessKey {
                public: public_str.clone(),
                secret_b64: URL_SAFE_NO_PAD.encode(&kp.secret_key),
            };
            let serialized = serde_json::to_string_pretty(&stored).unwrap();
            if let Err(e) = write_secret_file(&key, &serialized) {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "witness": public_str, "key_file": key })
                );
            } else {
                println!("initialized witness {public_str}");
            }
            ExitCode::SUCCESS
        }
        Command::Sign {
            key,
            log,
            out,
            state,
            now,
            json,
        } => {
            let witness = match load_witness_key(&key) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let log_raw = match fs::read(&log) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("read log: {e}");
                    return ExitCode::from(2);
                }
            };
            match sign_log_receipts(
                &witness,
                &log_raw,
                state.as_deref(),
                now.unwrap_or_else(now_unix),
            ) {
                Ok(receipts) => {
                    let serialized = serde_json::to_string_pretty(&receipts).unwrap();
                    if let Err(e) = fs::write(&out, serialized) {
                        eprintln!("write receipts: {e}");
                        return ExitCode::from(2);
                    }
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "witness": witness.public.as_str(),
                                "receipt_count": receipts.len(),
                                "out": out
                            })
                        );
                    } else {
                        println!("wrote {} receipt(s) to {}", receipts.len(), out.display());
                    }
                    ExitCode::SUCCESS
                }
                Err((code, message)) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({ "error_code": code, "message": message })
                        );
                    } else {
                        eprintln!("{code}: {message}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Command::Serve { key, state, bind } => {
            let witness = match load_witness_key(&key) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            let listener = match TcpListener::bind(&bind) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("bind {bind}: {e}");
                    return ExitCode::from(2);
                }
            };
            eprintln!(
                "keygraft-witness listening on http://{bind} (witness: {})",
                witness.public.as_str()
            );
            for stream in listener.incoming().flatten() {
                handle_http_connection(stream, &witness, state.as_deref());
            }
            ExitCode::SUCCESS
        }
    }
}
