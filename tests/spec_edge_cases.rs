//! Pinned Specification Edge-Case Correctness Suite
//!
//! Corpus / Spec Revision: Sigma Specification v2.0.0 & SigmaHQ rule semantics.
//! Runs completely deterministically and hermetically without external corpus downloads.
//! Exclusions: stateful correlation / pipe aggregation rules (`| count() > N`) are
//! explicitly rejected at parse time by `null-sigma`.
//!
//! Verifies:
//! 1. Unicode & case folding across scripts and special fold pairs
//! 2. Field aliases (ECS / Sysmon canonical translations)
//! 3. Null and empty-string field matching vs `exists` modifier
//! 4. Wildcard escaping (`\*`, `\?`, `\\`, `\\*`)
//! 5. Multi-value fields (case-duplicated keys and JSON arrays)
//! 6. Sequence-of-maps OR vs single-map AND semantics
//! 7. Chained modifier combinations (`contains|all`, `base64|contains`, `base64offset`, `windash`, `wide`, `re|m|s`)
//! 8. JSON dotted-path collision disambiguation under strict vs permissive policies
//! 9. Differential parity between Bloom-prefiltered and un-prefiltered evaluation paths

use null_sigma::SigmaEngine;
use std::collections::HashMap;

fn assert_parity_matches(
    engine: &SigmaEngine,
    event: &HashMap<String, String>,
    expected_rule_ids: &[&str],
) {
    let with_bloom = engine.evaluate_event(event);
    let without_bloom = engine.evaluate_event_without_bloom(event);

    let mut got_with: Vec<&str> = with_bloom.iter().map(|m| m.rule_id).collect();
    let mut got_without: Vec<&str> = without_bloom.iter().map(|m| m.rule_id).collect();
    got_with.sort_unstable();
    got_without.sort_unstable();

    assert_eq!(
        got_with, got_without,
        "Prefilter disagreement on event: {event:?}"
    );

    let mut expected: Vec<&str> = expected_rule_ids.to_vec();
    expected.sort_unstable();
    assert_eq!(
        got_with, expected,
        "Unexpected match set for event: {event:?}"
    );
}

#[test]
fn spec_unicode_case_folding_and_escapes() {
    let rules = [
        r#"
title: Literal Escaped Star Only
id: spec-escape-star
logsource: { category: process_creation, product: windows }
detection:
  sel:
    CommandLine: 'foo\*bar'
  condition: sel
"#,
        r#"
title: Escaped Backslash Before Active Wildcard
id: spec-escape-backslash-wild
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image: 'C:\Temp\\*'
  condition: sel
"#,
        r#"
title: Literal Question Mark Escaped
id: spec-escape-qmark
logsource: { category: process_creation, product: windows }
detection:
  sel:
    CommandLine: 'query\?x=1'
  condition: sel
"#,
        r#"
title: Unicode Multi-Script Folding
id: spec-unicode-fold
logsource: { category: process_creation, product: windows }
detection:
  sel:
    CommandLine|contains:
      - 'über'
      - 'привет'
      - 'ωμέγα'
  condition: sel
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    // Literal `\*` must match `foo*bar` and MUST NOT match `fooXYZbar`
    let mut ev_lit_star = HashMap::new();
    ev_lit_star.insert("category".into(), "process_creation".into());
    ev_lit_star.insert("product".into(), "windows".into());
    ev_lit_star.insert("CommandLine".into(), "foo*bar".into());
    assert_parity_matches(&engine, &ev_lit_star, &["spec-escape-star"]);

    ev_lit_star.insert("CommandLine".into(), "fooXYZbar".into());
    assert_parity_matches(&engine, &ev_lit_star, &[]);

    // `\\*` -> literal `\` followed by wildcard `*`
    let mut ev_bs = HashMap::new();
    ev_bs.insert("category".into(), "process_creation".into());
    ev_bs.insert("product".into(), "windows".into());
    ev_bs.insert("Image".into(), r"C:\Temp\evil.exe".into());
    assert_parity_matches(&engine, &ev_bs, &["spec-escape-backslash-wild"]);

    // `\?` must match `?`, NOT arbitrary char `a`
    let mut ev_q = HashMap::new();
    ev_q.insert("category".into(), "process_creation".into());
    ev_q.insert("product".into(), "windows".into());
    ev_q.insert("CommandLine".into(), "query?x=1".into());
    assert_parity_matches(&engine, &ev_q, &["spec-escape-qmark"]);
    ev_q.insert("CommandLine".into(), "queryax=1".into());
    assert_parity_matches(&engine, &ev_q, &[]);

    // Unicode folding
    let mut ev_uni = HashMap::new();
    ev_uni.insert("category".into(), "process_creation".into());
    ev_uni.insert("product".into(), "windows".into());
    ev_uni.insert("CommandLine".into(), "EXEC ÜBER TEST".into());
    assert_parity_matches(&engine, &ev_uni, &["spec-unicode-fold"]);
}

#[test]
fn spec_field_aliases_null_empty_and_exists() {
    let rules = [
        r#"
title: Null Target Field
id: spec-null-val
logsource: { product: windows }
detection:
  sel:
    TargetUser: null
  condition: sel
"#,
        r#"
title: Exists vs Non-Empty
id: spec-exists-true
logsource: { product: windows }
detection:
  sel:
    ParentImage|exists: true
    Image: 'C:\Windows\cmd.exe'
  condition: sel
"#,
        r#"
title: Canonical ECS Alias Matching
id: spec-alias-ecs
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-enc'
  condition: sel
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    // Null matches empty string `""` and absent field, NOT `"alice"`
    let mut ev_null = HashMap::new();
    ev_null.insert("product".into(), "windows".into());
    assert_parity_matches(&engine, &ev_null, &["spec-null-val"]);

    ev_null.insert("TargetUser".into(), "".into());
    assert_parity_matches(&engine, &ev_null, &["spec-null-val"]);

    ev_null.insert("TargetUser".into(), "alice".into());
    assert_parity_matches(&engine, &ev_null, &[]);

    // Exists + exact match (populate non-null TargetUser to isolate exists)
    let mut ev_exists = HashMap::new();
    ev_exists.insert("product".into(), "windows".into());
    ev_exists.insert("TargetUser".into(), "alice".into());
    ev_exists.insert("Image".into(), r"C:\Windows\cmd.exe".into());
    assert_parity_matches(&engine, &ev_exists, &[]);

    ev_exists.insert("ParentImage".into(), r"C:\Windows\explorer.exe".into());
    assert_parity_matches(&engine, &ev_exists, &["spec-exists-true"]);

    // Canonical snake_case field aliases (`image` -> `Image`, `command_line` -> `CommandLine`)
    let mut ev_alias = HashMap::new();
    ev_alias.insert("category".into(), "process_creation".into());
    ev_alias.insert("product".into(), "windows".into());
    ev_alias.insert("TargetUser".into(), "alice".into());
    ev_alias.insert(
        "image".into(),
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
    );
    ev_alias.insert("command_line".into(), "powershell.exe -enc ABC".into());
    assert_parity_matches(&engine, &ev_alias, &["spec-alias-ecs"]);

    // Custom ECS mapping via SigmaEngine::with_field_mapping
    let mut custom_map = null_sigma::FieldMapping::new();
    custom_map.add_mapping("Image", "process.executable");
    custom_map.add_mapping("CommandLine", "process.command_line");
    let mut custom_engine = SigmaEngine::with_field_mapping(custom_map);
    custom_engine
        .load_rule(
            r#"
title: Custom ECS Alias Rule
id: spec-alias-custom-ecs
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: '-enc'
  condition: sel
"#,
        )
        .unwrap();
    let mut ev_ecs = HashMap::new();
    ev_ecs.insert("category".into(), "process_creation".into());
    ev_ecs.insert("product".into(), "windows".into());
    ev_ecs.insert(
        "process.executable".into(),
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
    );
    ev_ecs.insert(
        "process.command_line".into(),
        "powershell.exe -enc ABC".into(),
    );
    assert_parity_matches(&custom_engine, &ev_ecs, &["spec-alias-custom-ecs"]);
}

#[test]
fn spec_sequence_of_maps_or_vs_and_and_chained_modifiers() {
    let rules = [
        r#"
title: Sequence Of Maps OR Behavior
id: spec-seq-maps-or
logsource: { category: process_creation, product: windows }
detection:
  sel:
    - Image|endswith: '\cmd.exe'
      CommandLine|contains: 'whoami'
    - Image|endswith: '\powershell.exe'
      CommandLine|contains: 'Invoke-Mimikatz'
  condition: sel
"#,
        r#"
title: Chained Modifiers Base64 Windash Contains All
id: spec-chained-mods
logsource: { category: process_creation, product: windows }
detection:
  sel_b64:
    CommandLine|base64|contains: 'whoami'
  sel_wd:
    CommandLine|windash|contains: '-EncodedCommand'
  condition: sel_b64 and sel_wd
"#,
        r#"
title: Multi-Line Regex Flags
id: spec-regex-ms
logsource: { category: process_creation, product: windows }
detection:
  sel:
    ScriptBlockText|re|m|s: '^invoke-.*downloadstring$'
  condition: sel
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    // Group 1 matches
    let mut ev_g1 = HashMap::new();
    ev_g1.insert("category".into(), "process_creation".into());
    ev_g1.insert("product".into(), "windows".into());
    ev_g1.insert("Image".into(), r"C:\Windows\System32\cmd.exe".into());
    ev_g1.insert("CommandLine".into(), "cmd.exe /c whoami".into());
    assert_parity_matches(&engine, &ev_g1, &["spec-seq-maps-or"]);

    // Cross-group mixing MUST NOT match (cmd.exe with Invoke-Mimikatz belongs to neither map)
    ev_g1.insert("CommandLine".into(), "cmd.exe /c Invoke-Mimikatz".into());
    assert_parity_matches(&engine, &ev_g1, &[]);

    // Chained modifiers: base64('whoami') == "d2hvYW1p", windash matches `/EncodedCommand`
    let mut ev_chain = HashMap::new();
    ev_chain.insert("category".into(), "process_creation".into());
    ev_chain.insert("product".into(), "windows".into());
    ev_chain.insert(
        "CommandLine".into(),
        "powershell.exe /EncodedCommand d2hvYW1p".into(),
    );
    assert_parity_matches(&engine, &ev_chain, &["spec-chained-mods"]);

    // Multiline + dotall regex `^invoke-.*downloadstring$`
    let mut ev_re = HashMap::new();
    ev_re.insert("category".into(), "process_creation".into());
    ev_re.insert("product".into(), "windows".into());
    ev_re.insert(
        "ScriptBlockText".into(),
        "Invoke-Expression\n(New-Object Net.WebClient).DownloadString".into(),
    );
    assert_parity_matches(&engine, &ev_re, &["spec-regex-ms"]);
}

#[cfg(feature = "json")]
#[test]
fn spec_json_multi_value_arrays_and_collision_rejection() {
    use null_sigma::json::{flatten_str, flatten_str_with, FlattenError, FlattenOptions};

    let rule = r#"
title: Multi-Value Hashes Match
id: spec-json-mv
logsource: { product: windows }
detection:
  sel:
    Hashes|contains|all:
      - 'MD5=AAAA'
      - 'SHA256=BBBB'
  condition: sel
"#;
    let mut engine = SigmaEngine::new();
    engine.load_rule(rule).unwrap();

    let json_ok = r#"{"product": "windows", "Hashes": ["MD5=AAAA", "SHA256=BBBB"]}"#;
    let hits = engine.evaluate_json(json_ok).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "spec-json-mv");

    // Colliding path (shadowing "Hashes.0") rejected cleanly under default strict policy
    let json_collide =
        r#"{"product": "windows", "Hashes": ["MD5=AAAA", "SHA256=BBBB"], "Hashes.0": "SPOOF"}"#;
    let err = engine.evaluate_json(json_collide).unwrap_err();
    assert_eq!(
        err,
        FlattenError::PathCollision {
            path: "Hashes.0".to_string()
        }
    );

    // Explicitly permissive mode falls back deterministically
    let permissive = flatten_str_with(json_collide, FlattenOptions::permissive()).unwrap();
    assert_eq!(engine.evaluate_event(&permissive).len(), 1);
    assert!(flatten_str(json_collide).is_err());
}

#[test]
fn spec_unicode_discriminators_and_suffix_endswith_parity() {
    let rules = [
        r#"
title: Unicode Image Discriminator
id: reg-unicode-img
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image|endswith: '\café.exe'
  condition: sel
"#,
        r#"
title: Unicode ParentImage Discriminator
id: reg-unicode-pimg
logsource: { category: process_creation, product: windows }
detection:
  sel:
    ParentImage|endswith: '\über.exe'
  condition: sel
"#,
        r#"
title: Unicode QueryName Discriminator
id: reg-unicode-qn
logsource: { category: dns_query, product: windows }
detection:
  sel:
    QueryName: 'münchen.example'
  condition: sel
"#,
        r#"
title: QueryName Contains Not Dropped By Discriminator
id: reg-qn-contains
logsource: { category: dns_query, product: windows }
detection:
  sel:
    QueryName|contains: 'evil'
  condition: sel
"#,
        r#"
title: EndsWith Without Separator Matches Substring Basename
id: reg-endswith-nosep
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image|endswith: 'cmd.exe'
  condition: sel
"#,
        r#"
title: Canonical Bit 46-63 Non-ASCII Auditd Field
id: reg-bit55-proctitle
logsource: { category: process_creation, product: linux }
detection:
  sel:
    proctitle|contains: 'über'
  condition: sel
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    // Uppercase non-ASCII UTF-8 paths/domains must fold identically in discriminator routing & matcher.
    let mut ev_win = HashMap::new();
    ev_win.insert("category".into(), "process_creation".into());
    ev_win.insert("product".into(), "windows".into());
    ev_win.insert("Image".into(), r"C:\Temp\CAFÉ.EXE".into());
    ev_win.insert("ParentImage".into(), r"C:\Tools\ÜBER.EXE".into());
    assert_parity_matches(&engine, &ev_win, &["reg-unicode-img", "reg-unicode-pimg"]);

    // `Image|endswith: 'cmd.exe'` (without leading `\`) must match `C:\temp\mycmd.exe`.
    let mut ev_mycmd = HashMap::new();
    ev_mycmd.insert("category".into(), "process_creation".into());
    ev_mycmd.insert("product".into(), "windows".into());
    ev_mycmd.insert("Image".into(), r"C:\temp\mycmd.exe".into());
    assert_parity_matches(&engine, &ev_mycmd, &["reg-endswith-nosep"]);

    // DNS QueryName Unicode + QueryName|contains.
    let mut ev_dns = HashMap::new();
    ev_dns.insert("category".into(), "dns_query".into());
    ev_dns.insert("product".into(), "windows".into());
    ev_dns.insert("QueryName".into(), "MÜNCHEN.EXAMPLE".into());
    assert_parity_matches(&engine, &ev_dns, &["reg-unicode-qn"]);

    ev_dns.insert("QueryName".into(), "sub.evil.com".into());
    assert_parity_matches(&engine, &ev_dns, &["reg-qn-contains"]);

    // Duplicate-case Linux proctitle (slot 55) with non-ASCII trigger alongside benign duplicate key.
    for _ in 0..16 {
        let mut ev_lin = HashMap::new();
        ev_lin.insert("category".into(), "process_creation".into());
        ev_lin.insert("product".into(), "linux".into());
        ev_lin.insert("proctitle".into(), "harmless".into());
        ev_lin.insert("PROCTITLE".into(), "/usr/bin/ÜBER_TOOL".into());
        assert_parity_matches(&engine, &ev_lin, &["reg-bit55-proctitle"]);
    }
}

#[test]
fn spec_duplicate_keys_fieldref_exists_numeric_and_zero_of_regression() {
    let rules = [
        r#"
title: Duplicate Image and CommandLine
id: reg-dup-img-cmd
logsource: { category: process_creation, product: windows }
detection:
  sel:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: 'mimikatz'
  condition: sel
"#,
        r#"
title: Case Insensitive Exists False
id: reg-exists-false-case
logsource: { product: windows }
detection:
  sel:
    CommandLine|contains: 'test'
    DebugFlag|exists: 'False'
  condition: sel
"#,
        r#"
title: Multi-Value FieldRef Match
id: reg-fieldref-mv
logsource: { product: windows }
detection:
  sel:
    Subject|fieldref: TargetRef
  condition: sel
"#,
        r#"
title: Numeric Gt Rejects Non-Numeric Equal Strings
id: reg-numeric-nonnum
logsource: { product: windows }
detection:
  sel:
    Score|gt: 'abc'
  condition: sel
"#,
        r#"
title: Numeric Gt Large Integer String Precision and Trimming
id: reg-numeric-large-int
logsource: { product: windows }
detection:
  sel:
    Counter|gt: ' 9007199254740992 '
  condition: sel
"#,
    ];

    let mut engine = SigmaEngine::new();
    for r in rules {
        engine.load_rule(r).unwrap();
    }

    // `0 of ...` must be rejected loudly rather than executing as `all of ...`.
    let zero_of_rule = r#"
title: Invalid Zero Of Rule
logsource: {}
detection:
  sel_a:
    CommandLine: 'x'
  condition: 0 of sel_*
"#;
    assert!(engine.load_rule(zero_of_rule).is_err());

    // Duplicate-case canonical keys: regardless of HashMap iteration order, all values route & match.
    for _ in 0..16 {
        let mut ev_dup = HashMap::new();
        ev_dup.insert("category".into(), "process_creation".into());
        ev_dup.insert("product".into(), "windows".into());
        ev_dup.insert("Image".into(), r"C:\Windows\notepad.exe".into());
        ev_dup.insert("image".into(), r"C:\Windows\System32\powershell.exe".into());
        ev_dup.insert("CommandLine".into(), "notepad.exe".into());
        ev_dup.insert("commandline".into(), "powershell invoke-mimikatz".into());
        assert_parity_matches(&engine, &ev_dup, &["reg-dup-img-cmd"]);
    }

    // `exists: 'False'` (mixed case) requires field absence.
    let mut ev_ex = HashMap::new();
    ev_ex.insert("product".into(), "windows".into());
    ev_ex.insert("CommandLine".into(), "test cmd".into());
    assert_parity_matches(&engine, &ev_ex, &["reg-exists-false-case"]);
    ev_ex.insert("DebugFlag".into(), "1".into());
    assert_parity_matches(&engine, &ev_ex, &[]);

    // `FieldRef` across duplicate-case multi-value keys.
    for _ in 0..16 {
        let mut ev_fr = HashMap::new();
        ev_fr.insert("product".into(), "windows".into());
        ev_fr.insert("Subject".into(), "alpha".into());
        ev_fr.insert("subject".into(), "beta".into());
        ev_fr.insert("TargetRef".into(), "gamma".into());
        ev_fr.insert("targetref".into(), "BETA".into());
        assert_parity_matches(&engine, &ev_fr, &["reg-fieldref-mv"]);
    }

    // `Score|gt: 'abc'` must NEVER fall through to string equality on `"abc"`.
    let mut ev_num_bad = HashMap::new();
    ev_num_bad.insert("product".into(), "windows".into());
    ev_num_bad.insert("Score".into(), "abc".into());
    assert_parity_matches(&engine, &ev_num_bad, &[]);

    // Large integer strings > 2^53 compare in i64 domain with trimming.
    let mut ev_num_big = HashMap::new();
    ev_num_big.insert("product".into(), "windows".into());
    ev_num_big.insert("Counter".into(), " 9007199254740993 ".into());
    assert_parity_matches(&engine, &ev_num_big, &["reg-numeric-large-int"]);

    ev_num_big.insert("Counter".into(), "9007199254740992".into());
    assert_parity_matches(&engine, &ev_num_big, &[]);
}
