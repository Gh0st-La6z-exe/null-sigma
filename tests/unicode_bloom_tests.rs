use null_sigma::SigmaEngine;
use std::collections::HashMap;

fn assert_bloom_parity(
    engine: &SigmaEngine,
    event: &HashMap<String, String>,
    expected_match: bool,
) {
    let with_bloom = engine.evaluate_event(event);
    let without_bloom = engine.evaluate_event_without_bloom(event);

    let mut ids_with: Vec<&str> = with_bloom.iter().map(|m| m.rule_id).collect();
    let mut ids_without: Vec<&str> = without_bloom.iter().map(|m| m.rule_id).collect();
    ids_with.sort_unstable();
    ids_without.sort_unstable();

    assert_eq!(
        ids_with, ids_without,
        "Bloom prefilter diverged from un-prefiltered evaluation for event: {:?}",
        event
    );
    if expected_match {
        assert!(
            !ids_with.is_empty(),
            "Expected match for event {:?}, got 0 hits (false negative!)",
            event
        );
    } else {
        assert!(
            ids_with.is_empty(),
            "Expected non-match for event {:?}, got {:?}",
            event,
            ids_with
        );
    }
}

fn proc_event(cmd: &str, image: &str) -> HashMap<String, String> {
    let mut ev = HashMap::new();
    ev.insert("category".to_string(), "process_creation".to_string());
    ev.insert("product".to_string(), "windows".to_string());
    ev.insert("CommandLine".to_string(), cmd.to_string());
    ev.insert("Image".to_string(), image.to_string());
    ev
}

#[test]
fn unicode_bloom_differential_contains_startswith_endswith_wildcard_regex() {
    let cases: &[(&str, &str, &str, &str)] = &[
        // (id, modifier, pattern, event_cmd_match, ...) handled below
        // German umlauts
        (
            "uni-umlaut-contains",
            "|contains",
            "münchen",
            "MÜNCHEN_PAYLOAD.EXE --RUN",
        ),
        (
            "uni-umlaut-startswith",
            "|startswith",
            "münchen",
            "MÜNCHEN_PAYLOAD.EXE",
        ),
        (
            "uni-umlaut-endswith",
            "|endswith",
            "münchen",
            "CMD.EXE /C MÜNCHEN",
        ),
        ("uni-umlaut-wildcard", "", "*mü*en*", "EXEC MÜNCHEN TEST"),
        (
            "uni-umlaut-regex",
            "|re",
            "run.*münchen",
            "EXEC RUN_MÜNCHEN",
        ),
        // German capital sharp S (\u{1E9E} -> \u{00DF})
        (
            "uni-sharps-contains",
            "|contains",
            "straße",
            "C:\\TEMP\\STRAẞE\\BIN.EXE",
        ),
        // Kelvin sign (\u{212A} folds to 'k') — ASCII needle vs non-ASCII event
        (
            "uni-kelvin-ascii-needle",
            "|contains",
            "taskkill",
            "C:\\Windows\\tas\u{212A}kill.exe /f",
        ),
        (
            "uni-kelvin-regex-ascii",
            "|re",
            "tas.*kill",
            "C:\\Windows\\tas\u{212A}kill.exe /f",
        ),
        // Kelvin sign — non-ASCII needle vs ASCII event
        (
            "uni-kelvin-unicode-needle",
            "|contains",
            "tas\u{212A}kill",
            "C:\\Windows\\taskkill.exe /f",
        ),
        (
            "uni-kelvin-unicode-regex",
            "|re",
            "tas\u{212A}kill",
            "C:\\Windows\\taskkill.exe /f",
        ),
        // Long S (\u{017F} folds to 's' in regex simple case folding)
        (
            "uni-longs-regex-ascii",
            "|re",
            "testing",
            "cmd /c te\u{017F}ting.exe",
        ),
        (
            "uni-longs-regex-unicode",
            "|re",
            "te\u{017F}ting",
            "cmd /c testing.exe",
        ),
        // Turkish capital I with dot (\u{0130} folds to "i\u{0307}")
        (
            "uni-turkish-i-fold",
            "|contains",
            "i\u{0307}stanbul",
            "CMD /C \u{0130}STANBUL",
        ),
        (
            "uni-turkish-i-upper",
            "|contains",
            "\u{0130}STANBUL",
            "CMD /C i\u{0307}stanbul",
        ),
        // Cyrillic
        (
            "uni-cyrillic-contains",
            "|contains",
            "привет",
            "EXEC ПРИВЕТ МИР",
        ),
        (
            "uni-cyrillic-startswith",
            "|startswith",
            "привет",
            "ПРИВЕТ_CMD",
        ),
        ("uni-cyrillic-endswith", "|endswith", "привет", "CMD_ПРИВЕТ"),
        ("uni-cyrillic-wildcard", "", "*при*ет*", "XX ПРИВЕТ YY"),
        ("uni-cyrillic-regex", "|re", "при.*ет", "CMD ПРИВЕТ"),
        // Greek
        ("uni-greek-contains", "|contains", "ωμέγα", "TEST ΩΜΈΓΑ ARG"),
        ("uni-greek-wildcard", "", "*ωμέ*α*", "EXEC ΩΜΈΓΑ TEST"),
        // French accented
        (
            "uni-french-contains",
            "|contains",
            "café",
            "CMD /C CAFÉ.EXE",
        ),
    ];

    for &(id, modifier, pattern, matching_cmd) in cases {
        let yaml = format!(
            r#"
title: Test {id}
id: {id}
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine{modifier}: '{pattern}'
  condition: selection
"#
        );
        let mut engine = SigmaEngine::new();
        engine.load_rule(&yaml).unwrap_or_else(|e| {
            panic!("Failed to load rule {id}: {e}");
        });

        let ev_match = proc_event(matching_cmd, "C:\\Windows\\System32\\cmd.exe");
        assert_bloom_parity(&engine, &ev_match, true);

        // Also test lowercase identity
        let ev_lower = proc_event(
            &matching_cmd.to_lowercase(),
            "C:\\Windows\\System32\\cmd.exe",
        );
        assert_bloom_parity(&engine, &ev_lower, true);

        // Negative ASCII control case (must not match, and both paths must agree)
        let ev_benign = proc_event(
            "chrome.exe --type=renderer --no-sandbox",
            "C:\\Program Files\\Google\\Chrome\\chrome.exe",
        );
        assert_bloom_parity(&engine, &ev_benign, false);
    }
}

#[test]
fn unicode_bloom_multi_rule_corpus_differential() {
    let rules = [
        r#"
title: Cyrillic Multi Rule
id: uni-multi-1
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
      - 'задача'
      - 'выполнить'
  condition: selection
"#,
        r#"
title: Unicode Exact Match
id: uni-multi-2
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image: 'C:\Temp\Übung\App.exe'
  condition: selection
"#,
        r#"
title: Kelvin Exact Regex
id: uni-multi-3
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re: 'powershell.*tas.*kill'
  condition: selection
"#,
        r#"
title: Mixed Wildcard Unicode
id: uni-multi-4
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine: '*café*powershell*'
  condition: selection
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    let events = [
        (
            proc_event("ЗАДАЧА ВЫПОЛНИТЬ", "C:\\Temp\\app.exe"),
            vec!["uni-multi-1"],
        ),
        (
            proc_event("cmd.exe", "C:\\Temp\\ÜBUNG\\APP.EXE"),
            vec!["uni-multi-2"],
        ),
        (
            proc_event("powershell.exe -c tas\u{212A}kill", "powershell.exe"),
            vec!["uni-multi-3"],
        ),
        (
            proc_event("run CAFÉ with POWERSHELL", "cmd.exe"),
            vec!["uni-multi-4"],
        ),
        (proc_event("benign notepad.exe", "notepad.exe"), vec![]),
    ];

    for (ev, expected_ids) in &events {
        let with_bloom = engine.evaluate_event(ev);
        let without_bloom = engine.evaluate_event_without_bloom(ev);

        let mut got_with: Vec<&str> = with_bloom.iter().map(|m| m.rule_id).collect();
        let mut got_without: Vec<&str> = without_bloom.iter().map(|m| m.rule_id).collect();
        got_with.sort_unstable();
        got_without.sort_unstable();

        assert_eq!(got_with, got_without);
        let mut exp = expected_ids.clone();
        exp.sort_unstable();
        assert_eq!(got_with, exp);
    }
}
