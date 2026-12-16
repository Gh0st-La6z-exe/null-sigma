//! Contract test verifying that `null-sigma-cli`'s emitted NDJSON schema
//! matches the `v1` specification in `cli/README.md` (exact keys and JSON types).

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cli manifest has parent")
        .to_path_buf()
}

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_null-sigma-cli"))
}

fn assert_alert_base_schema(obj: &serde_json::Map<String, Value>) {
    assert!(obj["rule_id"].as_str().is_some(), "rule_id must be string");
    assert!(
        obj["rule_title"].as_str().is_some(),
        "rule_title must be string"
    );
    let level = obj["rule_level"]
        .as_str()
        .expect("rule_level must be string");
    assert!(
        matches!(
            level,
            "informational" | "low" | "medium" | "high" | "critical"
        ),
        "unexpected rule_level: {level}"
    );
    let tags = obj["tags"].as_array().expect("tags must be array");
    for tag in tags {
        assert!(tag.is_string(), "each tag must be string");
    }
    assert!(obj["score"].as_f64().is_some(), "score must be JSON number");
}

#[test]
fn cli_default_ndjson_schema_exact_keys_and_types() {
    let root = repo_root();
    let rules = root.join("tests/fixtures/rules/minimal");
    let events = root.join("tests/fixtures/robustness/mixed_valid_invalid.jsonl");

    let output = Command::new(cli_bin())
        .args([
            "--rules",
            rules.to_str().unwrap(),
            "--on-error",
            "continue",
            "--format",
            "ndjson",
            events.to_str().unwrap(),
        ])
        .output()
        .expect("spawn null-sigma-cli");

    assert!(
        output.status.success(),
        "cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        !lines.is_empty(),
        "expected at least one emitted NDJSON alert"
    );

    let expected_keys: BTreeSet<&str> = ["rule_id", "rule_title", "rule_level", "tags", "score"]
        .into_iter()
        .collect();

    for line in lines {
        let parsed: Value = serde_json::from_str(line).expect("alert line must be valid JSON");
        let obj = parsed.as_object().expect("alert must be JSON object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys, expected_keys,
            "emitted NDJSON schema keys drifted from v1 spec: {line}"
        );
        assert_alert_base_schema(obj);
    }
}

#[test]
fn cli_include_event_ndjson_schema_exact_keys_and_types() {
    let root = repo_root();
    let rules = root.join("tests/fixtures/rules/minimal");
    let events = root.join("tests/fixtures/robustness/mixed_valid_invalid.jsonl");

    let output = Command::new(cli_bin())
        .args([
            "--rules",
            rules.to_str().unwrap(),
            "--on-error",
            "continue",
            "--format",
            "ndjson",
            "--include-event",
            events.to_str().unwrap(),
        ])
        .output()
        .expect("spawn null-sigma-cli");

    assert!(output.status.success());

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(!lines.is_empty());

    let expected_keys: BTreeSet<&str> = [
        "rule_id",
        "rule_title",
        "rule_level",
        "tags",
        "score",
        "event",
    ]
    .into_iter()
    .collect();

    for line in lines {
        let parsed: Value = serde_json::from_str(line).expect("alert line must be valid JSON");
        let obj = parsed.as_object().expect("alert must be JSON object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys, expected_keys);
        assert_alert_base_schema(obj);
        let ev = obj["event"]
            .as_object()
            .expect("event must be a flattened JSON object");
        for (_, v) in ev {
            assert!(v.is_string(), "flattened event values must be strings");
        }
    }
}
