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

#[test]
fn cli_stderr_reports_flatten_collision_and_mt_wall_metrics() {
    let root = repo_root();
    let rules = root.join("tests/fixtures/rules/minimal");
    let events = root.join("tests/fixtures/robustness/mixed_valid_invalid.jsonl");

    let output = Command::new(cli_bin())
        .args([
            "--rules",
            rules.to_str().unwrap(),
            "--threads",
            "2",
            "--on-error",
            "continue",
            "--",
            events.to_str().unwrap(),
        ])
        .output()
        .expect("spawn null-sigma-cli");

    assert!(
        output.status.success(),
        "cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    let errs_line = stderr
        .lines()
        .find(|l| l.starts_with("ingest_errors:"))
        .expect("missing ingest_errors line");
    assert!(
        errs_line.contains("flatten_collision=0"),
        "expected flatten_collision=0 in {errs_line}"
    );
    assert!(
        errs_line.contains(
            "ingest_errors: io_read=0 line_too_large=0 json_parse=1 flatten_not_object=1 flatten_depth=0 flatten_fields=0 flatten_total=1 total=2"
        ),
        "unexpected ingest_errors prefix: {errs_line}"
    );

    let tax_line = stderr
        .lines()
        .find(|l| l.starts_with("tier_b_tax:"))
        .expect("missing tier_b_tax line");
    assert!(
        tax_line.contains("wall=") && tax_line.contains("thread_sum="),
        "expected MT wall= and thread_sum= in {tax_line}"
    );
    for token in tax_line.split_whitespace() {
        if let Some(pct_str) = token.strip_prefix('(').and_then(|s| s.strip_suffix("%)")) {
            let pct: f64 = pct_str.parse().expect("valid percentage");
            assert!(
                (0.0..=100.0).contains(&pct),
                "percentage out of [0, 100]: {pct} in {tax_line}"
            );
        }
    }

    assert!(
        stderr.contains(
            "ingest_accounting: events_total=5 events_ok=3 events_failed=2 invariant_ok=true"
        ),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_double_dash_allows_events_path_starting_with_dash() {
    let root = repo_root();
    let rules = root.join("tests/fixtures/rules/minimal");
    let dir = std::env::temp_dir().join(format!("null_sigma_cli_dash_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let events = dir.join("-events.jsonl");
    std::fs::write(
        &events,
        "{\"CommandLine\":\"C:\\\\Windows\\\\System32\\\\cmd.exe /c whoami\",\"event_category\":\"process_creation\",\"event_product\":\"windows\"}\n",
    )
    .expect("write dash-prefixed events file");

    let output = Command::new(cli_bin())
        .current_dir(&dir)
        .args(["--rules", rules.to_str().unwrap(), "--", "-events.jsonl"])
        .output()
        .expect("spawn null-sigma-cli");

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("00000000-0000-0000-0000-000000000001"),
        "expected whoami alert, got stdout={stdout}"
    );
}

#[test]
fn cli_text_format_escapes_control_chars_from_rule_title_and_id() {
    let dir =
        std::env::temp_dir().join(format!("null_sigma_cli_text_escape_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let rule_dir = dir.join("rules").join("nested");
    std::fs::create_dir_all(&rule_dir).expect("create nested rule dir");
    std::fs::write(
        rule_dir.join("inject.YAML"),
        "title: \"Evil\\nlow forged-id Fake\"\n\
         id: \"id\\r\\nspoof\"\n\
         level: high\n\
         logsource:\n  product: windows\n  category: process_creation\n\
         detection:\n  sel:\n    CommandLine|contains: 'whoami'\n  condition: sel\n",
    )
    .expect("write rule");
    let events = dir.join("ev.jsonl");
    std::fs::write(
        &events,
        "{\"CommandLine\":\"whoami\",\"event_category\":\"process_creation\",\"event_product\":\"windows\"}\n",
    )
    .expect("write event");

    let output = Command::new(cli_bin())
        .args([
            "--rules",
            dir.join("rules").to_str().unwrap(),
            "--format",
            "text",
            events.to_str().unwrap(),
        ])
        .output()
        .expect("spawn null-sigma-cli");

    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "cli failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "expected 1 line, got {stdout:?}");
    assert!(stdout.contains(r"id\r\nspoof"), "stdout={stdout:?}");
    assert!(
        stdout.contains(r"Evil\nlow forged-id Fake"),
        "stdout={stdout:?}"
    );
}
