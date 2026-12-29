use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_keygraft"))
}

fn tempdir(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("keygraft-cli-test-{name}-{}", std::process::id()));
    if path.exists() {
        fs::remove_dir_all(&path).unwrap();
    }
    fs::create_dir(&path).unwrap();
    path
}

fn run_ok(dir: &Path, args: &[&str]) -> String {
    let output = bin().current_dir(dir).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "args {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn init_bind_rotate_revoke_verify_lifecycle() {
    let dir = tempdir("lifecycle");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next1.json"],
    );
    let keys_mode = fs::metadata(dir.join("keys.json")).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(keys_mode.mode() & 0o777, 0o600);
    }

    let keys: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("keys.json")).unwrap()).unwrap();
    assert!(keys.get("next").is_none());
    assert!(dir.join("next1.json").exists());

    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    run_ok(
        &dir,
        &[
            "rotate",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--replacement-next-keys",
            "next2.json",
            "--log",
            "log.json",
        ],
    );
    let stdout = run_ok(&dir, &["verify", "log.json", "--json"]);
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    assert_eq!(output["revoked"], false);
    assert_eq!(output["current_keys"].as_array().unwrap().len(), 2);

    run_ok(
        &dir,
        &["revoke", "--keys", "keys.json", "--log", "log.json"],
    );
    let stdout = run_ok(&dir, &["verify", "log.json", "--json"]);
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    assert_eq!(output["revoked"], true);
    assert_eq!(output["current_keys"], serde_json::json!([]));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn recovery_lifecycle_and_missing_commitment_failure() {
    let dir = tempdir("recovery-lifecycle");
    run_ok(
        &dir,
        &[
            "init",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--recovery-keys",
            "recovery1.json",
        ],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--recovery-keys",
            "recovery1.json",
            "--log",
            "log.json",
        ],
    );
    let before: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("keys.json")).unwrap()).unwrap();
    run_ok(
        &dir,
        &[
            "recover",
            "--keys",
            "keys.json",
            "--recovery-keys",
            "recovery1.json",
            "--replacement-next-keys",
            "next2.json",
            "--replacement-recovery-keys",
            "recovery2.json",
            "--log",
            "log.json",
        ],
    );
    let stdout = run_ok(&dir, &["verify", "log.json", "--json"]);
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    let after: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("keys.json")).unwrap()).unwrap();
    assert_ne!(before["current"], after["current"]);
    fs::remove_dir_all(&dir).unwrap();

    let dir = tempdir("recovery-without-commitment");
    run_ok(
        &dir,
        &[
            "init",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--recovery-keys",
            "recovery1.json",
        ],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    let output = bin()
        .current_dir(&dir)
        .args([
            "recover",
            "--keys",
            "keys.json",
            "--recovery-keys",
            "recovery1.json",
            "--replacement-next-keys",
            "next2.json",
            "--log",
            "log.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["error_code"], "KG_BAD_COMMITMENT");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_failure_exits_one_with_stable_error_code() {
    let dir = tempdir("failure");
    fs::write(dir.join("bad.json"), "not json").unwrap();
    let output = bin()
        .current_dir(&dir)
        .args(["verify", "bad.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["valid"], false);
    assert_eq!(stdout["error_code"], "KG_BAD_ENCODING");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn object_array_logs_cannot_hide_duplicate_json_keys() {
    let dir = tempdir("duplicate-log-encoding");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next1.json"],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    let log = fs::read_to_string(dir.join("log.json")).unwrap();
    let encoded = serde_json::from_str::<Vec<String>>(&log).unwrap();
    let envelope: serde_json::Value = serde_json::from_str(&encoded[0]).unwrap();
    let object_log = serde_json::to_string(&vec![envelope]).unwrap();
    let duplicated = object_log.replacen("\"v\":0", "\"v\":0,\"v\":0", 1);
    assert_ne!(object_log, duplicated);
    fs::write(dir.join("log.json"), duplicated).unwrap();
    let output = bin()
        .current_dir(&dir)
        .args(["verify", "log.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["error_code"], "KG_BAD_ENCODING");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotate_with_mismatched_next_keys_fails_without_rewriting_log() {
    let dir = tempdir("rotate-mismatch");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next1.json"],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    let original_log = fs::read(dir.join("log.json")).unwrap();
    let original_next = fs::read(dir.join("next1.json")).unwrap();

    let mut next: serde_json::Value = serde_json::from_slice(&original_next).unwrap();
    next["next"]["ed25519"] = serde_json::Value::String("A".repeat(43));
    fs::write(dir.join("next1.json"), serde_json::to_vec(&next).unwrap()).unwrap();

    let output = bin()
        .current_dir(&dir)
        .args([
            "rotate",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--replacement-next-keys",
            "next2.json",
            "--log",
            "log.json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(dir.join("log.json")).unwrap(), original_log);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn revoke_with_mismatched_current_keys_fails_without_rewriting_log() {
    let dir = tempdir("revoke-mismatch");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next1.json"],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    let original_log = fs::read(dir.join("log.json")).unwrap();

    let mut keys: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("keys.json")).unwrap()).unwrap();
    keys["current"]["ed25519"] = serde_json::Value::String("A".repeat(43));
    fs::write(dir.join("keys.json"), serde_json::to_vec(&keys).unwrap()).unwrap();

    let output = bin()
        .current_dir(&dir)
        .args(["revoke", "--keys", "keys.json", "--log", "log.json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(dir.join("log.json")).unwrap(), original_log);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotate_resumes_when_log_advanced_before_key_store_update() {
    let dir = tempdir("rotate-resume");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next1.json"],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
        ],
    );
    let original_keys = fs::read(dir.join("keys.json")).unwrap();
    let args = [
        "rotate",
        "--keys",
        "keys.json",
        "--next-keys",
        "next1.json",
        "--replacement-next-keys",
        "next2.json",
        "--log",
        "log.json",
    ];
    run_ok(&dir, &args);
    let rotated_log = fs::read(dir.join("log.json")).unwrap();
    let updated_keys = fs::read(dir.join("keys.json")).unwrap();

    fs::write(dir.join("keys.json"), original_keys).unwrap();
    run_ok(&dir, &args);

    assert_eq!(fs::read(dir.join("log.json")).unwrap(), rotated_log);
    assert_eq!(fs::read(dir.join("keys.json")).unwrap(), updated_keys);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_verification_does_not_create_or_update_state_file() {
    let dir = tempdir("failed-state");
    fs::write(dir.join("bad.json"), "not json").unwrap();
    let output = bin()
        .current_dir(&dir)
        .args(["verify", "bad.json", "--state", "state.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(!dir.join("state.json").exists());
    fs::remove_dir_all(dir).unwrap();
}

/// A hard link to the old state file shows whether it was rewritten in place,
/// which a crash could leave half done.
#[test]
fn verify_replaces_the_state_file_instead_of_rewriting_it() {
    let dir = tempdir("replace-state");
    run_ok(
        &dir,
        &["init", "--keys", "keys.json", "--next-keys", "next.json"],
    );
    run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next.json",
            "--log",
            "log.json",
        ],
    );
    let empty = r#"{"first_seen":[],"forked":[]}"#;
    fs::write(dir.join("state.json"), empty).unwrap();
    fs::hard_link(dir.join("state.json"), dir.join("old.json")).unwrap();
    run_ok(&dir, &["verify", "log.json", "--state", "state.json"]);
    assert_eq!(fs::read_to_string(dir.join("old.json")).unwrap(), empty);
    assert_ne!(fs::read_to_string(dir.join("state.json")).unwrap(), empty);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn mutation_commands_support_json_output() {
    let dir = tempdir("mutation-json");
    let stdout = run_ok(
        &dir,
        &[
            "init",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--json",
        ],
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    let did = output["did"].as_str().unwrap().to_owned();

    let stdout = run_ok(
        &dir,
        &[
            "bind",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--log",
            "log.json",
            "--json",
        ],
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    assert_eq!(output["did"], did);

    let stdout = run_ok(
        &dir,
        &[
            "rotate",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--replacement-next-keys",
            "next2.json",
            "--log",
            "log.json",
            "--json",
        ],
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);

    let stdout = run_ok(
        &dir,
        &[
            "revoke",
            "--keys",
            "keys.json",
            "--log",
            "log.json",
            "--json",
        ],
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mutation_usage_errors_are_json_when_requested() {
    let dir = tempdir("mutation-json-error");
    run_ok(
        &dir,
        &[
            "init",
            "--keys",
            "keys.json",
            "--next-keys",
            "next1.json",
            "--json",
        ],
    );
    let output = bin()
        .current_dir(&dir)
        .args([
            "init",
            "--keys",
            "keys.json",
            "--next-keys",
            "next2.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["valid"], false);
    assert!(stdout["error"].as_str().unwrap().contains("already exists"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_rejects_oversized_input_before_parsing() {
    let dir = tempdir("oversized-input");
    let path = dir.join("oversized.json");
    let file = fs::File::create(&path).unwrap();
    file.set_len(100 * 1024 * 1024 + 1).unwrap();
    let output = bin()
        .current_dir(&dir)
        .args(["verify", "oversized.json", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["error_code"], "KG_BAD_ENCODING");
    assert!(stdout["error"].as_str().unwrap().contains("byte CLI limit"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn algorithm_disable_control_is_visible_in_help() {
    let output = bin().args(["verify", "--help"]).output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("--disable-alg"));
}

#[test]
fn policy_eval_reports_success_and_failure() {
    let dir = tempdir("policy");
    fs::write(
        dir.join("policy.json"),
        r#"{"k":1,"min_q":1,"allow":["ml-dsa-65"],"classical_cutoff":null}"#,
    )
    .unwrap();
    fs::write(
        dir.join("signers.json"),
        r#"[{"id":"one","alg":"ml-dsa-65","is_qr":true}]"#,
    )
    .unwrap();
    let stdout = run_ok(
        &dir,
        &[
            "policy-eval",
            "--policy",
            "policy.json",
            "--signers",
            "signers.json",
            "--now",
            "100",
            "--json",
        ],
    );
    let output: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["valid"], true);
    assert_eq!(output["counted_qr"], 1);

    fs::write(
        dir.join("signers.json"),
        r#"[{"id":"one","alg":"ed25519","is_qr":false}]"#,
    )
    .unwrap();
    let output = bin()
        .current_dir(&dir)
        .args([
            "policy-eval",
            "--policy",
            "policy.json",
            "--signers",
            "signers.json",
            "--now",
            "100",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(stdout["error_code"], "KG_POLICY_UNMET");
    fs::remove_dir_all(dir).unwrap();
}
