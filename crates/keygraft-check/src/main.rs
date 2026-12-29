use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::Parser;
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    bin: PathBuf,
    #[arg(long)]
    vectors: PathBuf,
}

#[derive(Debug, Deserialize)]
struct Vector {
    name: String,
    #[serde(default)]
    clauses: Vec<String>,
    kind: String,
    expect: String,
    #[serde(default)]
    output: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    log: Vec<String>,
    #[serde(default)]
    receipts: Vec<String>,
    #[serde(default)]
    first_log: Vec<String>,
    #[serde(default)]
    rival_log: Vec<String>,
    #[serde(default)]
    rival_expect: Option<String>,
    #[serde(default)]
    revisit_log: Vec<String>,
    #[serde(default)]
    config: VectorConfig,
    #[serde(default)]
    policy: Option<serde_json::Value>,
    #[serde(default)]
    signers: Option<serde_json::Value>,
    #[serde(default)]
    now: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
struct VectorConfig {
    cutoff: Option<u64>,
    #[serde(default)]
    witnesses: Vec<String>,
    #[serde(default)]
    anchor_threshold: usize,
    #[serde(default)]
    disabled_algorithms: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Manifest {
    version: u64,
    clauses: BTreeMap<String, ManifestClause>,
}

#[derive(Debug, Deserialize)]
struct ManifestClause {
    coverage: String,
    #[serde(default)]
    vectors: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    reason: Option<String>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(0) => ExitCode::from(0),
        Ok(_) => ExitCode::from(1),
        Err(message) => {
            eprintln!("keygraft-check: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &Args) -> Result<usize, String> {
    let mut paths = Vec::new();
    for directory in ["positive", "negative"] {
        let root = args.vectors.join(directory);
        if !root.is_dir() {
            continue;
        }
        for entry in
            fs::read_dir(&root).map_err(|err| format!("cannot read {}: {err}", root.display()))?
        {
            let path = entry.map_err(|err| err.to_string())?.path();
            if path.extension().is_some_and(|ext| ext == "json") {
                paths.push(path);
            }
        }
    }
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no vectors found under {}", args.vectors.display()));
    }

    let manifest = load_manifest(&args.vectors)?;
    let mut vectors = Vec::new();
    for path in paths {
        let vector: Vector = serde_json::from_slice(
            &fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?,
        )
        .map_err(|err| format!("invalid vector {}: {err}", path.display()))?;
        vectors.push(vector);
    }
    validate_manifest(&manifest, &vectors)?;

    let mut failures = 0;
    let mut clause_results: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for vector in vectors {
        let outcome = run_vector(&args.bin, &vector, manifest.version);
        let passed = outcome
            .as_ref()
            .is_ok_and(|expected| *expected == vector.expect);
        if passed {
            println!("PASS\t{}\t{}", vector.name, vector.clauses.join(","));
        } else {
            failures += 1;
            println!(
                "FAIL\t{}\t{}\texpected {} got {}",
                vector.name,
                vector.clauses.join(","),
                vector.expect,
                outcome.unwrap_or_else(|err| format!("runner error: {err}"))
            );
        }
        for clause in &vector.clauses {
            clause_results
                .entry(clause.clone())
                .or_default()
                .insert(if passed { "PASS" } else { "FAIL" }.to_owned());
        }
    }

    println!("\nclause coverage:");
    for (clause, results) in clause_results {
        let status = if results.contains("FAIL") {
            "FAIL"
        } else {
            "PASS"
        };
        println!("{status}\t{clause}");
    }
    println!("{failures} failure(s)");
    Ok(failures)
}

fn load_manifest(root: &Path) -> Result<Manifest, String> {
    let path = root.join("manifest.json");
    let manifest: Manifest = serde_json::from_slice(
        &fs::read(&path).map_err(|err| format!("cannot read {}: {err}", path.display()))?,
    )
    .map_err(|err| format!("invalid vector manifest {}: {err}", path.display()))?;
    if manifest.version > 1 {
        return Err(format!(
            "unsupported vector manifest version {}",
            manifest.version
        ));
    }
    Ok(manifest)
}

fn validate_manifest(manifest: &Manifest, vectors: &[Vector]) -> Result<(), String> {
    let clause_range = if manifest.version == 0 {
        1..=36
    } else {
        37..=45
    };
    let mut by_name = BTreeMap::new();
    for vector in vectors {
        if by_name.insert(vector.name.clone(), vector).is_some() {
            return Err(format!("duplicate vector name {}", vector.name));
        }
    }
    for index in clause_range {
        let clause = format!("KG-{index}");
        if !manifest.clauses.contains_key(&clause) {
            return Err(format!("manifest lacks required clause {clause}"));
        }
    }
    for (clause, entry) in &manifest.clauses {
        match entry.coverage.as_str() {
            "vector" => {
                if entry.vectors.is_empty() {
                    return Err(format!("manifest clause {clause} has no exercising vector"));
                }
                for name in &entry.vectors {
                    let vector = by_name.get(name).ok_or_else(|| {
                        format!("manifest clause {clause} names missing vector {name}")
                    })?;
                    if !vector.clauses.contains(clause) {
                        return Err(format!(
                            "manifest clause {clause} names vector {name}, but that vector does not claim {clause}"
                        ));
                    }
                }
            }
            "non-vector" => {
                if !entry.vectors.is_empty() {
                    return Err(format!("non-vector manifest clause {clause} names vectors"));
                }
            }
            coverage => {
                return Err(format!(
                    "manifest clause {clause} has unknown coverage {coverage}"
                ));
            }
        }
    }
    Ok(())
}

fn run_vector(binary: &Path, vector: &Vector, spec_version: u64) -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!(
        "keygraft-check-{}-{}",
        vector
            .name
            .replace(|ch: char| !ch.is_ascii_alphanumeric(), "-"),
        std::process::id()
    ));
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|err| err.to_string())?;
    }
    fs::create_dir(&dir).map_err(|err| err.to_string())?;
    let result = match vector.kind.as_str() {
        "verify" => run_verify_vector(binary, vector, &dir, spec_version),
        "policy" => run_policy_vector(binary, vector, &dir),
        "fork" => run_fork_vector(binary, vector, &dir, spec_version),
        "forked-branch" => run_forked_branch_vector(binary, vector, &dir, spec_version),
        kind => Err(format!("unknown vector kind {kind}")),
    };
    let _ = fs::remove_dir_all(&dir);
    result
}

fn run_verify_vector(
    binary: &Path,
    vector: &Vector,
    dir: &Path,
    spec_version: u64,
) -> Result<String, String> {
    let log_path = write_json_file(dir, "log.json", &json!(vector.log))?;
    let mut command = Command::new(binary);
    command
        .arg("verify")
        .arg(&log_path)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json");
    add_config(&mut command, vector, dir)?;
    command_output(command, &vector.output)
}

/// Adds the vector's receipts and verifier settings to a `verify` command.
fn add_config(command: &mut Command, vector: &Vector, dir: &Path) -> Result<(), String> {
    if !vector.receipts.is_empty() {
        let receipts = write_json_file(dir, "receipts.json", &json!(vector.receipts))?;
        command.arg("--receipts").arg(receipts);
    }
    if let Some(cutoff) = vector.config.cutoff {
        command.arg("--cutoff").arg(cutoff.to_string());
    }
    for witness in &vector.config.witnesses {
        command.arg("--witness").arg(witness);
    }
    command
        .arg("--anchor-threshold")
        .arg(vector.config.anchor_threshold.to_string());
    for algorithm in &vector.config.disabled_algorithms {
        command.arg("--disable-alg").arg(algorithm);
    }
    Ok(())
}

fn run_policy_vector(binary: &Path, vector: &Vector, dir: &Path) -> Result<String, String> {
    let policy = write_json_file(
        dir,
        "policy.json",
        vector.policy.as_ref().ok_or("policy vector lacks policy")?,
    )?;
    let signers = write_json_file(
        dir,
        "signers.json",
        vector
            .signers
            .as_ref()
            .ok_or("policy vector lacks signers")?,
    )?;
    let mut command = Command::new(binary);
    command
        .arg("policy-eval")
        .arg("--policy")
        .arg(policy)
        .arg("--signers")
        .arg(signers)
        .arg("--now")
        .arg(vector.now.unwrap_or(0).to_string())
        .arg("--json");
    command_output(command, &vector.output)
}

fn run_fork_vector(
    binary: &Path,
    vector: &Vector,
    dir: &Path,
    spec_version: u64,
) -> Result<String, String> {
    let state = dir.join("state.json");
    let first = write_json_file(dir, "first.json", &json!(vector.first_log))?;
    let first_output = Command::new(binary)
        .arg("verify")
        .arg(&first)
        .arg("--state")
        .arg(&state)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json")
        .output()
        .map_err(|err| err.to_string())?;
    if !first_output.status.success() {
        return Err(format!(
            "fork vector first branch did not verify: {}",
            String::from_utf8_lossy(&first_output.stdout)
        ));
    }
    let rival = write_json_file(dir, "rival.json", &json!(vector.rival_log))?;
    let mut command = Command::new(binary);
    command
        .arg("verify")
        .arg(rival)
        .arg("--state")
        .arg(state)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json");
    add_config(&mut command, vector, dir)?;
    command_output(command, &vector.output)
}

fn run_forked_branch_vector(
    binary: &Path,
    vector: &Vector,
    dir: &Path,
    spec_version: u64,
) -> Result<String, String> {
    let state = dir.join("state.json");
    let first = write_json_file(dir, "first.json", &json!(vector.first_log))?;
    let first_output = Command::new(binary)
        .arg("verify")
        .arg(&first)
        .arg("--state")
        .arg(&state)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json")
        .output()
        .map_err(|err| err.to_string())?;
    if !first_output.status.success() {
        return Err(format!(
            "forked-branch vector first branch did not verify: {}",
            String::from_utf8_lossy(&first_output.stdout)
        ));
    }
    let rival = write_json_file(dir, "rival.json", &json!(vector.rival_log))?;
    let mut command = Command::new(binary);
    command
        .arg("verify")
        .arg(&rival)
        .arg("--state")
        .arg(&state)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json");
    add_config(&mut command, vector, dir)?;
    let outcome = command_output(command, &serde_json::Map::new())?;
    let expected = vector.rival_expect.as_deref().unwrap_or("KG_FORK");
    if outcome != expected {
        return Err(format!(
            "rival branch outcome was {outcome}, not {expected}"
        ));
    }
    let revisit = write_json_file(dir, "revisit.json", &json!(vector.revisit_log))?;
    let mut command = Command::new(binary);
    command
        .arg("verify")
        .arg(revisit)
        .arg("--state")
        .arg(state)
        .arg("--max-record-version")
        .arg(spec_version.to_string())
        .arg("--json");
    add_config(&mut command, vector, dir)?;
    command_output(command, &vector.output)
}

fn write_json_file(dir: &Path, name: &str, value: &serde_json::Value) -> Result<PathBuf, String> {
    let path = dir.join(name);
    fs::write(
        &path,
        serde_json::to_vec(value).map_err(|err| err.to_string())?,
    )
    .map_err(|err| err.to_string())?;
    Ok(path)
}

fn command_output(
    mut command: Command,
    expected: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, String> {
    let output = command.output().map_err(|err| err.to_string())?;
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "target did not print JSON: {err}; stderr={}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    if output.status.success() {
        if stdout.get("valid").and_then(serde_json::Value::as_bool) != Some(true) {
            return Err("exit 0 without valid=true".into());
        }
        for (field, value) in expected {
            let actual = stdout.get(field);
            if actual != Some(value) {
                let actual = actual.map_or("missing".to_owned(), ToString::to_string);
                return Err(format!("{field} is {actual}, expected {value}"));
            }
        }
        Ok("valid".to_owned())
    } else if output.status.code() == Some(1) {
        stdout
            .get("error_code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| "exit 1 without error_code".into())
    } else {
        Err(format!(
            "usage/IO failure exit {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}
