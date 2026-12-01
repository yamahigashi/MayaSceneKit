use std::{fs, path::Path, process::Command};

use serde_json::Value;
use tempfile::tempdir;

fn scene(directory: &Path, target: &str) -> std::path::PathBuf {
    let parent = directory.join("TestScene.ma");
    let header = "//Maya ASCII 2026 scene\nrequires maya \"2026\";\n";
    fs::write(
        &parent,
        format!("{header}file -r -ns \"Sample\" \"{target}\";\n"),
    )
    .unwrap();
    fs::write(directory.join("Example.ma"), header).unwrap();
    parent
}

fn audit(parent: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_maya-scene-kit"));
    command
        .arg("audit")
        .arg(parent)
        .arg("--json")
        .env_remove("SAMPLE_ROOT");
    command
}

fn json(command: &mut Command) -> Value {
    let output = command.output().unwrap();
    assert_ne!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn only_registered_variables_resolve_references() {
    let dir = tempdir().unwrap();
    let parent = scene(dir.path(), "$SAMPLE_ROOT/Example.ma");
    let baseline = json(&mut audit(&parent));
    assert_eq!(
        baseline["graph"]["traversal_issues"][0]["kind"],
        "unresolved_reference"
    );
    assert_eq!(baseline["graph"]["edges"][0]["resolved_path"], Value::Null);
    let ambient = json(audit(&parent).env("SAMPLE_ROOT", dir.path()));
    assert_eq!(ambient, baseline);
    let registered = json(
        audit(&parent)
            .arg("--path-var")
            .arg(format!("SAMPLE_ROOT={}", dir.path().display())),
    );
    let edge = &registered["graph"]["edges"][0];
    assert_eq!(edge["resolution_status"], "Exists");
    let index = edge["target_report_index"].as_u64().unwrap() as usize;
    assert_eq!(
        Path::new(registered["files"][index]["path"].as_str().unwrap()),
        dir.path().join("Example.ma")
    );
}

#[test]
fn partial_registration_preserves_unresolved_target() {
    let dir = tempdir().unwrap();
    let parent = scene(dir.path(), "$SAMPLE_ROOT/$SAMPLE_SHOT/Example.ma");
    let output = audit(&parent)
        .args(["--path-var", "SAMPLE_ROOT=TestAsset"])
        .output()
        .unwrap();
    assert_ne!(output.status.code(), Some(2));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result.pointer("/graph/edges/0/resolved_path"),
        Some(&Value::Null)
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("TestAsset"));
    }
}

#[test]
fn invalid_registration_is_a_usage_error() {
    let dir = tempdir().unwrap();
    let parent = scene(dir.path(), "$SAMPLE_ROOT/Example.ma");
    for (pairs, reason) in [
        (vec!["SAMPLE_ROOT"], "NAME=VALUE"),
        (vec!["=x"], "invalid scene path variable name"),
        (vec!["5SAMPLE=x"], "invalid scene path variable name"),
        (
            vec!["SAMPLE_ROOT=x", "SAMPLE_ROOT=x"],
            "duplicate scene path variable",
        ),
    ] {
        let mut command = audit(&parent);
        for pair in pairs {
            command.arg("--path-var").arg(pair);
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    }
}

#[test]
fn registration_preserves_equals_in_value() {
    let dir = tempdir().unwrap();
    let parent = scene(dir.path(), "${A}/Example.ma");
    let result = json(audit(&parent).args(["--path-var", "A=b=c"]));
    let path = result["graph"]["edges"][0]["resolved_path"]
        .as_str()
        .unwrap();
    assert!(Path::new(path).ends_with("b=c/Example.ma"));
}
