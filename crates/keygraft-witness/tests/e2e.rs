use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("keygraft-witness-{name}-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn witness_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_keygraft-witness"))
}

fn keygraft_bin() -> PathBuf {
    let mut path = witness_bin();
    path.set_file_name("keygraft");
    path
}

#[test]
fn witness_signs_and_anchors_binding_and_rotation() {
    let dir = temp_dir("anchor");
    let witness_key = dir.join("witness.json");
    let witness_state = dir.join("witness-state.json");
    let keys = dir.join("keys.json");
    let next1 = dir.join("next1.json");
    let next2 = dir.join("next2.json");
    let log = dir.join("log.json");
    let receipts = dir.join("receipts.json");

    // 1. Initialize ML-DSA-65 witness
    let out = Command::new(witness_bin())
        .args(["init", "--key"])
        .arg(&witness_key)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let witness_pub = init_json["witness"].as_str().unwrap().to_owned();

    // 2. Create a keygraft binding + rotation log (save original keys to craft a rival seq 0 binding later)
    let orig_keys = dir.join("orig-keys.json");
    assert!(Command::new(keygraft_bin())
        .args(["init", "--keys"])
        .arg(&keys)
        .arg("--next-keys")
        .arg(&next1)
        .status()
        .unwrap()
        .success());
    fs::copy(&keys, &orig_keys).unwrap();
    assert!(Command::new(keygraft_bin())
        .args(["bind", "--keys"])
        .arg(&keys)
        .arg("--next-keys")
        .arg(&next1)
        .arg("--log")
        .arg(&log)
        .status()
        .unwrap()
        .success());
    assert!(Command::new(keygraft_bin())
        .args(["rotate", "--keys"])
        .arg(&keys)
        .arg("--next-keys")
        .arg(&next1)
        .arg("--replacement-next-keys")
        .arg(&next2)
        .arg("--log")
        .arg(&log)
        .status()
        .unwrap()
        .success());

    // 3. Witness signs receipts at t=1_700_000_000 (before cutoff)
    let sign_out = Command::new(witness_bin())
        .args(["sign", "--key"])
        .arg(&witness_key)
        .arg("--log")
        .arg(&log)
        .arg("--state")
        .arg(&witness_state)
        .args(["--now", "1700000000", "--out"])
        .arg(&receipts)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "{}",
        String::from_utf8_lossy(&sign_out.stderr)
    );
    let sign_json: serde_json::Value = serde_json::from_slice(&sign_out.stdout).unwrap();
    assert_eq!(sign_json["receipt_count"], 2);

    // 4. Verify log with classical cutoff AFTER receipt time -> anchored: true
    let verify_out = Command::new(keygraft_bin())
        .arg("verify")
        .arg(&log)
        .arg("--receipts")
        .arg(&receipts)
        .args([
            "--witness",
            &witness_pub,
            "--anchor-threshold",
            "1",
            "--cutoff",
            "1800000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "{} {}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_out.stdout).unwrap();
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["anchored"], true);

    // 5. Re-signing a rival binding (same DID, different seq 0) fails with KG_FORK
    let rival_log = dir.join("rival.json");
    assert!(Command::new(keygraft_bin())
        .args(["bind", "--keys"])
        .arg(&orig_keys)
        .arg("--next-keys")
        .arg(&next2)
        .arg("--log")
        .arg(&rival_log)
        .status()
        .unwrap()
        .success());
    let fork_out = Command::new(witness_bin())
        .args(["sign", "--key"])
        .arg(&witness_key)
        .arg("--log")
        .arg(&rival_log)
        .arg("--state")
        .arg(&witness_state)
        .args(["--now", "1700000001", "--out"])
        .arg(dir.join("rival-receipts.json"))
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(fork_out.status.code(), Some(1));
    let fork_json: serde_json::Value = serde_json::from_slice(&fork_out.stdout).unwrap();
    assert_eq!(fork_json["error_code"], "KG_FORK");

    let _ = fs::remove_dir_all(dir);
}
