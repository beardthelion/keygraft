use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn checker() -> Command {
    Command::new(env!("CARGO_BIN_EXE_keygraft-check"))
}

fn tempdir(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("keygraft-check-test-{name}-{}", std::process::id()));
    if path.exists() {
        fs::remove_dir_all(&path).unwrap();
    }
    fs::create_dir(&path).unwrap();
    path
}

fn compile_mock(dir: &Path, name: &str, source: &str) -> PathBuf {
    let source_path = dir.join(format!("{name}.rs"));
    let binary_path = dir.join(name);
    fs::write(&source_path, source).unwrap();
    let output = Command::new("rustc")
        .arg(&source_path)
        .arg("-o")
        .arg(&binary_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "mock target did not compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    binary_path
}

fn write_suite(dir: &Path, manifest_vectors: &[&str]) -> PathBuf {
    let vectors = dir.join("vectors");
    fs::create_dir(&vectors).unwrap();
    fs::create_dir(vectors.join("positive")).unwrap();
    fs::create_dir(vectors.join("negative")).unwrap();
    let exercised = (1..=36)
        .filter(|index| ![20, 35, 36].contains(index))
        .map(|index| format!("KG-{index}"))
        .collect::<Vec<_>>();
    let valid = serde_json::json!({
        "name": "valid-vector",
        "clauses": exercised,
        "kind": "verify",
        "expect": "valid",
        "log": ["valid-case"]
    });
    let bad = serde_json::json!({
        "name": "bad-vector",
        "clauses": exercised,
        "kind": "verify",
        "expect": "KG_BAD_SIG",
        "log": ["bad-case"]
    });
    fs::write(
        vectors.join("positive/valid.json"),
        serde_json::to_vec_pretty(&valid).unwrap(),
    )
    .unwrap();
    fs::write(
        vectors.join("negative/bad.json"),
        serde_json::to_vec_pretty(&bad).unwrap(),
    )
    .unwrap();

    let mut clauses = serde_json::Map::new();
    for index in 1..=36 {
        let clause = format!("KG-{index}");
        if [20, 35, 36].contains(&index) {
            clauses.insert(
                clause,
                serde_json::json!({"coverage":"non-vector","reason":"test fixture"}),
            );
        } else {
            clauses.insert(
                clause,
                serde_json::json!({
                    "coverage":"vector",
                    "vectors": manifest_vectors,
                }),
            );
        }
    }
    let manifest = serde_json::json!({"version":0,"clauses":clauses});
    fs::write(
        vectors.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    vectors
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn reference_keygraft_binary() -> PathBuf {
    let root = workspace_root();
    let mut build = Command::new("cargo");
    build.arg("build").arg("-q").arg("-p").arg("keygraft-cli");
    if !cfg!(debug_assertions) {
        build.arg("--release");
    }
    let output = build.current_dir(&root).output().unwrap();
    assert!(
        output.status.success(),
        "reference keygraft build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    let target_root = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target"));
    target_root.join(profile).join("keygraft")
}

const VERIFYING_MOCK: &str = r#"
use std::fs;
fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    if args.get(1).map(String::as_str) == Some("verify") {
        let log = fs::read_to_string(&args[2]).unwrap();
        if log.contains("bad-case") {
            println!("{{\"valid\":false,\"error_code\":\"KG_BAD_SIG\",\"error\":\"bad\"}}");
            std::process::exit(1);
        }
        println!("{{\"valid\":true,\"anchored\":false,\"forked\":false,\"revoked\":false,\"current_keys\":[],\"next\":null}}");
        return;
    }
    println!("{{\"valid\":true,\"counted\":1,\"counted_qr\":1}}");
}
"#;

#[test]
fn reference_binary_passes_the_real_vector_suite() {
    let root = workspace_root();
    let target = reference_keygraft_binary();
    let output = checker()
        .arg("--bin")
        .arg(target)
        .arg("--vectors")
        .arg(root.join("vectors/v0"))
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("PASS\tpolicy-valid"));
    assert!(stdout.contains("PASS\tfork-divergent-rotation"));
    assert!(stdout.contains("PASS\tforked-branch-not-accepted"));
    assert!(stdout.contains("0 failure(s)"));
}

#[test]
fn checker_passes_a_conformant_target() {
    let dir = tempdir("passing");
    let target = compile_mock(&dir, "target", VERIFYING_MOCK);
    let vectors = write_suite(&dir, &["valid-vector", "bad-vector"]);
    let output = checker()
        .arg("--bin")
        .arg(target)
        .arg("--vectors")
        .arg(vectors)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("PASS\tvalid-vector"));
    assert!(stdout.contains("PASS\tKG-25"));
    assert!(stdout.contains("0 failure(s)"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checker_fails_a_target_with_wrong_error_codes() {
    let dir = tempdir("wrong-code");
    let target = compile_mock(
        &dir,
        "target",
        r#"fn main() {
            println!("{{\"valid\":true,\"anchored\":false,\"forked\":false,\"revoked\":false,\"current_keys\":[],\"next\":null}}");
        }"#,
    );
    let vectors = write_suite(&dir, &["valid-vector", "bad-vector"]);
    let output = checker()
        .arg("--bin")
        .arg(target)
        .arg("--vectors")
        .arg(vectors)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("FAIL\tbad-vector"));
    assert!(stdout.contains("expected KG_BAD_SIG got valid"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checker_fails_a_target_that_does_not_print_json() {
    let dir = tempdir("malformed");
    let target = compile_mock(&dir, "target", r#"fn main() { println!("not json"); }"#);
    let vectors = write_suite(&dir, &["valid-vector", "bad-vector"]);
    let output = checker()
        .arg("--bin")
        .arg(target)
        .arg("--vectors")
        .arg(vectors)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("target did not print JSON"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checker_rejects_a_manifest_that_names_a_missing_vector() {
    let dir = tempdir("bad-manifest");
    let target = compile_mock(&dir, "target", VERIFYING_MOCK);
    let vectors = write_suite(&dir, &["missing-vector"]);
    let output = checker()
        .arg("--bin")
        .arg(target)
        .arg("--vectors")
        .arg(vectors)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("missing vector missing-vector"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn checker_compares_the_expected_output() {
    let dir = tempdir("output");
    let target = compile_mock(&dir, "target", VERIFYING_MOCK);
    let vectors = write_suite(&dir, &["valid-vector", "bad-vector"]);
    let path = vectors.join("positive/valid.json");
    let vector: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let run = |expected: serde_json::Value| {
        let mut vector = vector.clone();
        vector["output"] = expected;
        fs::write(&path, serde_json::to_vec(&vector).unwrap()).unwrap();
        let output = checker()
            .arg("--bin")
            .arg(&target)
            .arg("--vectors")
            .arg(&vectors)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };

    let matching = serde_json::json!({"revoked": false, "current_keys": [], "next": null});
    let (code, stdout) = run(matching);
    assert_eq!(code, Some(0), "{stdout}");

    let (code, stdout) = run(serde_json::json!({"current_keys": ["uKey"]}));
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("FAIL\tvalid-vector"));
    assert!(stdout.contains(r#"current_keys is [], expected ["uKey"]"#));

    // A field the target leaves out is a mismatch, even if null is expected.
    let (code, stdout) = run(serde_json::json!({"absent": null}));
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains("absent is missing, expected null"));
    fs::remove_dir_all(dir).unwrap();
}
