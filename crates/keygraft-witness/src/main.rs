#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
const MAX_HTTP_HEAD: u64 = 16 * 1024;
/// Time a client has to send its whole request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Connections served at once.
const WORKERS: usize = 64;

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
        /// First-seen records. Without it, a fork of an earlier log is not detected.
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
        /// First-seen records, created if missing. Locked while the server runs.
        #[arg(long)]
        state: PathBuf,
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
        replace_file(path, data.as_bytes()).map_err(|e| format!("write state: {e}"))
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

/// Create `path` readable only by its owner. An existing file is never replaced:
/// it may be the only copy of a witness key.
fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            format!("{} already exists; not overwriting it", path.display())
        }
        _ => format!("write key file: {e}"),
    })?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(path);
            format!("write key file: {e}")
        })
}

/// The file `path` names once symlinks are followed, whether or not it exists yet.
fn resolve_file(path: &Path) -> std::io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let name = path.file_name().ok_or(e)?;
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            Ok(fs::canonicalize(parent)?.join(name))
        }
        resolved => resolved,
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Claim a state file until the returned handle is dropped or the process ends.
/// Two processes working from the same history could sign different branches.
/// The lock is on a separate file because replacing the state would drop it.
fn lock_state(path: &Path) -> Result<fs::File, String> {
    let lock_path = resolve_file(path)
        .map(|target| with_suffix(&target, ".lock"))
        .map_err(|e| format!("open state {}: {e}", path.display()))?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("open state lock {}: {e}", lock_path.display()))?;
    // Named in full: newer Rust versions have a `File::try_lock` of their own.
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(file),
        Err(fs4::TryLockError::WouldBlock) => Err(format!(
            "state {} is in use by another keygraft-witness process",
            path.display()
        )),
        Err(fs4::TryLockError::Error(e)) => Err(format!("lock state {}: {e}", lock_path.display())),
    }
}

/// Replace `path` in one step, so a crash leaves the old content or the new,
/// never part of either.
fn replace_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let target = resolve_file(path)?;
    let temp = with_suffix(&target, &format!(".tmp-{}", std::process::id()));
    let written = (|| {
        // A crash can leave this name behind, and a restarted container often gets
        // the same process id. Remove it, then create: never open what is there,
        // which could be a link to another file.
        match fs::remove_file(&temp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        if let Ok(existing) = fs::metadata(&target) {
            file.set_permissions(existing.permissions())?;
        }
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&temp, &target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temp);
        return written;
    }
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        fs::File::open(parent)?.sync_all()?;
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

/// Reads from a client until `deadline`, however slowly the bytes arrive.
struct DeadlineReader {
    stream: TcpStream,
    deadline: Instant,
}

impl Read for DeadlineReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// The method, path and `Content-Length` of a request, or `None` if its head is
/// malformed, incomplete or over [`MAX_HTTP_HEAD`].
fn read_head(reader: &mut impl BufRead) -> Option<(String, String, usize)> {
    let mut head = reader.take(MAX_HTTP_HEAD);
    let mut request_line = String::new();
    head.read_line(&mut request_line).ok()?;
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next()?.to_owned(), parts.next()?.to_owned());
    let mut content_length = 0;
    loop {
        let mut line = String::new();
        head.read_line(&mut line).ok()?;
        if line == "\r\n" || line == "\n" {
            return Some((method, path, content_length));
        }
        if !line.ends_with('\n') {
            return None;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().unwrap_or(0);
            }
        }
    }
}

/// `state` is locked while a log is checked, recorded and signed, so two requests
/// cannot both be first to show a branch.
fn handle_http_connection(mut stream: TcpStream, witness: &WitnessKey, state: &Mutex<PathBuf>) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    if stream.set_write_timeout(Some(REQUEST_TIMEOUT)).is_err() {
        return;
    }
    let mut reader = BufReader::new(DeadlineReader {
        stream: read_half,
        deadline: Instant::now() + REQUEST_TIMEOUT,
    });
    let Some((method, path, content_length)) = read_head(&mut reader) else {
        let _ = write_http(&mut stream, 400, r#"{"error":"bad request"}"#);
        return;
    };

    match (method.as_str(), path.as_str()) {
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
            // Grown as bytes arrive, so a claimed length alone reserves no memory.
            let mut body = Vec::new();
            let read = reader.take(content_length as u64).read_to_end(&mut body);
            if read.is_err() || body.len() != content_length {
                let _ = write_http(&mut stream, 400, r#"{"error":"truncated body"}"#);
                return;
            }
            let signed = {
                let state_path = state.lock().unwrap_or_else(|e| e.into_inner());
                sign_log_receipts(witness, &body, Some(&state_path), now_unix())
            };
            match signed {
                Ok(receipts) => {
                    let resp = serde_json::to_string(&receipts).unwrap_or_else(|_| "[]".into());
                    let _ = write_http(&mut stream, 200, &resp);
                }
                Err((code, message)) => {
                    let status = match code.as_str() {
                        "KG_FORK" | "KG_STALE" => 409,
                        _ => 400,
                    };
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
            let _lock = match state.as_deref().map(lock_state).transpose() {
                Ok(lock) => lock,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            if state.is_none() {
                eprintln!(
                    "warning: no --state, so a fork of a log this witness signed before \
                     is not detected"
                );
            }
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
            let _lock = match lock_state(&state) {
                Ok(lock) => lock,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            // A mistyped path would otherwise look like a witness with no history.
            if !state.exists() {
                eprintln!("creating new, empty state at {}", state.display());
            }
            // Find unusable state now, not on the first request.
            if let Err(e) = StoredState::load(&state).and_then(|s| s.save(&state)) {
                eprintln!("{}: {e}", state.display());
                return ExitCode::from(2);
            }
            let listener = match TcpListener::bind(&bind) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("bind {bind}: {e}");
                    return ExitCode::from(2);
                }
            };
            // The bound address, not the requested one: `--bind 127.0.0.1:0` picks a port.
            let addr = listener.local_addr().map_or(bind, |a| a.to_string());
            eprintln!(
                "keygraft-witness listening on http://{addr} (witness: {})",
                witness.public.as_str()
            );
            let state = Mutex::new(state);
            std::thread::scope(|scope| {
                for _ in 0..WORKERS {
                    scope.spawn(|| loop {
                        match listener.accept() {
                            Ok((stream, _)) => handle_http_connection(stream, &witness, &state),
                            // Out of file descriptors, for example: do not spin.
                            Err(_) => std::thread::sleep(Duration::from_millis(100)),
                        }
                    });
                }
            });
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that keeps sending a little must not extend its time.
    #[test]
    fn a_slow_client_is_cut_off_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        let sender = std::thread::spawn(move || {
            for _ in 0..40 {
                if client.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let start = Instant::now();
        let mut reader = DeadlineReader {
            stream,
            deadline: start + Duration::from_millis(300),
        };
        let mut received = Vec::new();
        assert!(reader.read_to_end(&mut received).is_err());
        assert!(!received.is_empty());
        assert!(start.elapsed() < Duration::from_millis(1500));
        drop(reader);
        sender.join().unwrap();
    }

    /// The temporary name is predictable, so a file or link already there must be
    /// removed, not written through.
    #[cfg(unix)]
    #[test]
    fn a_planted_temp_link_is_not_followed() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("keygraft-witness-temp-link-{pid}"));
        fs::create_dir_all(&dir).unwrap();
        let (state, victim) = (dir.join("state"), dir.join("victim"));
        let temp = dir.join(format!("state.tmp-{pid}"));
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, &temp).unwrap();
        replace_file(&state, b"new").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(!fs::symlink_metadata(&state).unwrap().is_symlink());

        fs::write(&temp, "left by a crash").unwrap();
        replace_file(&state, b"newer").unwrap();
        assert_eq!(fs::read(&state).unwrap(), b"newer");
        fs::remove_dir_all(&dir).unwrap();
    }
}
