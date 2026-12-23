use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "keygraft-witness-hardening-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn witness(args: &[&str], paths: &[(&str, &Path)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_keygraft-witness"));
    cmd.args(args);
    for (flag, path) in paths {
        cmd.arg(flag).arg(path);
    }
    cmd.output().unwrap()
}

fn keygraft(command: &str, paths: &[(&str, &Path)]) {
    let bin = Path::new(env!("CARGO_BIN_EXE_keygraft-witness")).with_file_name("keygraft");
    let mut cmd = Command::new(bin);
    cmd.arg(command);
    for (flag, path) in paths {
        cmd.arg(flag).arg(path);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A witness key and two valid, conflicting bindings for one identity.
fn witness_key_and_fork(dir: &TempDir) -> (PathBuf, PathBuf, PathBuf) {
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    let (keys, next) = (dir.path("keys.json"), dir.path("next.json"));
    keygraft("init", &[("--keys", &keys), ("--next-keys", &next)]);
    let original = dir.path("original-keys.json");
    fs::copy(&keys, &original).unwrap();
    let (a, b) = (dir.path("a.json"), dir.path("b.json"));
    let bind = |keys: &Path, next: &Path, log: &Path| {
        keygraft(
            "bind",
            &[("--keys", keys), ("--next-keys", next), ("--log", log)],
        );
    };
    bind(&keys, &next, &a);
    // Rotating a copy yields a second next-key set for the same identity.
    let (rotated, other_next) = (dir.path("rotated.json"), dir.path("other-next.json"));
    fs::copy(&a, &rotated).unwrap();
    keygraft(
        "rotate",
        &[
            ("--keys", &keys),
            ("--next-keys", &next),
            ("--replacement-next-keys", &other_next),
            ("--log", &rotated),
        ],
    );
    bind(&original, &other_next, &b);
    (key, a, b)
}

struct Server {
    child: Child,
    addr: String,
}

impl Server {
    fn start(key: &Path, state: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_keygraft-witness"))
            .args(["serve", "--bind", "127.0.0.1:0", "--key"])
            .arg(key)
            .arg("--state")
            .arg(state)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let addr = loop {
            let line = lines.next().expect("server exited early").unwrap();
            if let Some((_, rest)) = line.split_once("http://") {
                break rest.split(' ').next().unwrap().to_owned();
            }
        };
        Self { child, addr }
    }

    fn request(&self, head: &str, body: &[u8]) -> std::io::Result<u16> {
        let mut stream = TcpStream::connect(&self.addr)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(
            stream,
            "{head} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )?;
        stream.write_all(body)?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        Ok(reply.split(' ').nth(1).unwrap().parse().unwrap())
    }

    fn receipt(&self, log: &Path) -> u16 {
        self.request("POST /receipt", &fs::read(log).unwrap())
            .unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn init_keeps_an_existing_key() {
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    let before = fs::read(&key).unwrap();

    let out = witness(&["init"], &[("--key", &key)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(fs::read(&key).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn init_creates_the_key_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    assert_eq!(
        fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn serve_requires_state() {
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    // An address that cannot be bound, so a server that ignores the missing
    // flag exits as well instead of hanging the test.
    let out = witness(&["serve", "--bind", "256.0.0.1:1"], &[("--key", &key)]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--state"), "{stderr}");
}

#[test]
fn serve_refuses_unusable_state_at_startup() {
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    let state = dir.path("state.json");
    fs::write(&state, "{\"first_seen\":").unwrap();
    let missing_dir = dir.path("absent").join("state.json");
    for path in [&state, &missing_dir] {
        let out = witness(
            &["serve", "--bind", "256.0.0.1:1"],
            &[("--key", &key), ("--state", path)],
        );
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("state"), "{stderr}");
    }
    assert_eq!(fs::read(&state).unwrap(), b"{\"first_seen\":");
}

#[test]
fn sign_without_state_warns() {
    let dir = TempDir::new();
    let (key, log, _) = witness_key_and_fork(&dir);
    let out_path = dir.path("receipts.json");
    let base = [
        ("--key", key.as_path()),
        ("--log", &log),
        ("--out", &out_path),
    ];
    let out = witness(&["sign", "--json"], &base);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("warning"));
    serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap();

    let state = dir.path("state.json");
    let mut with_state = base.to_vec();
    with_state.push(("--state", &state));
    let out = witness(&["sign", "--json"], &with_state);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn serve_refuses_a_fork_even_after_a_restart() {
    let dir = TempDir::new();
    let (key, a, b) = witness_key_and_fork(&dir);
    let state = dir.path("state.json");
    let server = Server::start(&key, &state);
    assert_eq!(server.receipt(&a), 200);
    drop(server);
    let server = Server::start(&key, &state);
    assert_eq!(server.receipt(&b), 409);
}

#[test]
fn serve_refuses_a_log_that_leaves_out_a_signed_record() {
    let dir = TempDir::new();
    let (key, a, _) = witness_key_and_fork(&dir);
    let server = Server::start(&key, &dir.path("state.json"));
    assert_eq!(server.receipt(&a), 200);
    assert_eq!(server.receipt(&dir.path("rotated.json")), 200);
    assert_eq!(server.receipt(&a), 409);
    assert_eq!(server.receipt(&dir.path("rotated.json")), 200);
}

#[test]
fn concurrent_requests_never_sign_both_branches() {
    let dir = TempDir::new();
    let (key, a, b) = witness_key_and_fork(&dir);
    for round in 0..5 {
        let server = Server::start(&key, &dir.path(&format!("state-{round}.json")));
        let signed: Vec<&Path> = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..12)
                .map(|i| {
                    let (log, server) = (if i % 2 == 0 { &a } else { &b }, &server);
                    scope.spawn(move || (log.as_path(), server.receipt(log)))
                })
                .collect();
            calls
                .into_iter()
                .map(|call| call.join().unwrap())
                .filter(|(_, status)| *status == 200)
                .map(|(log, _)| log)
                .collect()
        });
        assert!(!signed.is_empty());
        assert!(
            signed.iter().all(|log| *log == signed[0]),
            "round {round} signed both branches"
        );
    }
}

#[test]
fn an_idle_connection_does_not_block_others() {
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    let server = Server::start(&key, &dir.path("state.json"));
    let _idle = TcpStream::connect(&server.addr).unwrap();
    let mut partial = TcpStream::connect(&server.addr).unwrap();
    partial
        .write_all(b"POST /receipt HTTP/1.1\r\nContent-Length: 9\r\n\r\n[")
        .unwrap();
    let status = server.request("GET /key", b"");
    assert_eq!(status.expect("blocked by an idle connection"), 200);
}

#[test]
fn oversize_headers_are_refused() {
    let dir = TempDir::new();
    let key = dir.path("witness.json");
    assert!(witness(&["init"], &[("--key", &key)]).status.success());
    let server = Server::start(&key, &dir.path("state.json"));
    let mut stream = TcpStream::connect(&server.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // Exactly the header limit and no line end, so nothing is left unread.
    let mut head = b"GET /key HTTP/1.1\r\nX: ".to_vec();
    head.resize(16 * 1024, b'x');
    stream.write_all(&head).unwrap();
    let mut reply = String::new();
    stream
        .read_to_string(&mut reply)
        .expect("server kept waiting for more headers");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
}

/// The old file must stay whole until the new one replaces it. A hard link to
/// the old file shows whether it was rewritten in place.
#[test]
fn state_is_replaced_not_rewritten_in_place() {
    let dir = TempDir::new();
    let (key, log, _) = witness_key_and_fork(&dir);
    let (state, old, out) = (dir.path("state.json"), dir.path("old"), dir.path("out"));
    let empty = br#"{"first_seen":{},"forked":[]}"#;
    fs::write(&state, empty).unwrap();
    fs::hard_link(&state, &old).unwrap();
    let signed = witness(
        &["sign"],
        &[
            ("--key", &key),
            ("--log", &log),
            ("--out", &out),
            ("--state", &state),
        ],
    );
    assert!(signed.status.success());
    assert_eq!(fs::read(&old).unwrap(), empty);
    assert_ne!(fs::read(&state).unwrap(), empty);
}

#[cfg(unix)]
#[test]
fn replacing_state_follows_a_symlink_and_keeps_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let (key, log, _) = witness_key_and_fork(&dir);
    let (link, target, out) = (dir.path("state.json"), dir.path("real"), dir.path("out"));
    fs::write(&target, r#"{"first_seen":{},"forked":[]}"#).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let signed = witness(
        &["sign"],
        &[
            ("--key", &key),
            ("--log", &log),
            ("--out", &out),
            ("--state", &link),
        ],
    );
    assert!(signed.status.success());
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(fs::read_to_string(&target).unwrap().contains("did:key:"));
    let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

/// Two processes that each load the state, check it and write it back can both
/// sign first, on different branches.
#[test]
fn a_state_file_has_one_user_at_a_time() {
    let dir = TempDir::new();
    let (key, a, b) = witness_key_and_fork(&dir);
    let (state, out_path) = (dir.path("state.json"), dir.path("out.json"));
    let server = Server::start(&key, &state);
    assert_eq!(server.receipt(&a), 200);

    let mut same_file = vec![state.clone()];
    #[cfg(unix)]
    {
        let link = dir.path("link.json");
        std::os::unix::fs::symlink(&state, &link).unwrap();
        same_file.push(link);
    }
    for path in &same_file {
        let sign = witness(
            &["sign"],
            &[
                ("--key", &key),
                ("--log", &a),
                ("--out", &out_path),
                ("--state", path),
            ],
        );
        let serve = witness(
            &["serve", "--bind", "256.0.0.1:1"],
            &[("--key", &key), ("--state", path)],
        );
        for out in [sign, serve] {
            assert_eq!(out.status.code(), Some(2));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("in use"), "{stderr}");
        }
    }
    assert!(!out_path.exists());

    // The lock ends with its process, even a killed one.
    drop(server);
    let out = witness(
        &["sign"],
        &[
            ("--key", &key),
            ("--log", &b),
            ("--out", &out_path),
            ("--state", &state),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("KG_FORK"));
}
