//! End-to-end integration tests for Batch 2 soundness, parser validation,
//! transform semantics, case-sensitivity, `null` absent-field matching,
//! `fieldref`/`exists` alias handling, regex flags, and `FieldMapping`.

use null_sigma::{parse_rule, parse_rules, EngineError, FieldMapping, SigmaEngine};
use std::borrow::Cow;
use std::collections::HashMap;

fn event_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|&(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn assert_bloom_parity_ids(
    engine: &SigmaEngine,
    event: &HashMap<String, String>,
    expected_ids: &[&str],
) {
    let mut with_bloom: Vec<String> = engine
        .evaluate_event(event)
        .into_iter()
        .map(|m| m.rule_id.to_string())
        .collect();
    let mut without_bloom: Vec<String> = engine
        .evaluate_event_without_bloom(event)
        .into_iter()
        .map(|m| m.rule_id.to_string())
        .collect();
    with_bloom.sort();
    without_bloom.sort();

    assert_eq!(
        with_bloom, without_bloom,
        "Bloom prefilter diverged from un-prefiltered evaluation for event: {event:?}"
    );

    let mut expected: Vec<String> = expected_ids.iter().map(|s| (*s).to_string()).collect();
    expected.sort();
    assert_eq!(
        with_bloom, expected,
        "Unexpected matched rules for event: {event:?}"
    );
    assert_eq!(engine.evaluate_event_count(event), expected.len());
}

fn base64_encode_test(bytes: &[u8]) -> String {
    const AB: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(AB[((n >> 18) & 0x3F) as usize] as char);
        out.push(AB[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            AB[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            AB[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn determinism_and_u64_above_i64_max_matching() {
    let over_i64_max = (i64::MAX as u64) + 7;
    let u64_max_str = u64::MAX.to_string();
    let yaml = format!(
        r"
title: Large U64 and Determinism
id: u64-determinism
logsource: {{}}
detection:
    z_sel:
        CustomId: {over_i64_max}
    a_sel:
        MaxId: {u64_max_str}
    condition: z_sel or a_sel
"
    );

    // Repeated loads and parses must produce identical identifier ordering and match behavior.
    let (_, idents_a) = parse_rule(&yaml).expect("parse_rule must succeed");
    let (_, idents_b) = parse_rule(&yaml).expect("parse_rule must succeed");
    let names_a: Vec<&str> = idents_a.iter().map(|i| i.name.as_str()).collect();
    let names_b: Vec<&str> = idents_b.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(names_a, vec!["a_sel", "z_sel"]);
    assert_eq!(names_a, names_b);

    let mut engine = SigmaEngine::new();
    engine.load_rule(&yaml).expect("load_rule must succeed");

    // Exact u64 > i64::MAX values must match without f64 precision loss.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CustomId", &over_i64_max.to_string())]),
        &["u64-determinism"],
    );
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("MaxId", &u64_max_str)]),
        &["u64-determinism"],
    );
    // Neighboring integer that would collide under f64 rounding must NOT match.
    let rounded_neighbor = ((i64::MAX as u64) + 8).to_string();
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CustomId", &rounded_neighbor)]),
        &[],
    );
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("MaxId", &(u64::MAX - 1).to_string())]),
        &[],
    );
}

const INVALID_RULES: &[(&str, &str)] = &[
    (
        "empty map",
        r"
title: Empty Map
detection:
    selection: {}
    condition: selection
",
    ),
    (
        "empty list",
        r"
title: Empty List
detection:
    selection: []
    condition: selection
",
    ),
    (
        "empty value list",
        r"
title: Empty Value List
detection:
    selection:
        Image: []
    condition: selection
",
    ),
    (
        "detection timeframe",
        r"
title: Timeframe Unsupported
detection:
    selection:
        Image: cmd.exe
    timeframe: 5m
    condition: selection
",
    ),
    (
        "non-scalar nested leaf",
        r"
title: Nested Leaf
detection:
    selection:
        CommandLine:
            nested: value
    condition: selection
",
    ),
    (
        "whitespace title",
        r#"
title: "   \t  "
detection:
    selection:
        Image: cmd.exe
    condition: selection
"#,
    ),
    (
        "broken condition syntax",
        r"
title: Unclosed Paren
detection:
    selection:
        Image: cmd.exe
    condition: (selection
",
    ),
    (
        "unknown glob",
        r"
title: Unknown Glob
detection:
    selection:
        Image: cmd.exe
    condition: 1 of missing*
",
    ),
    (
        "conflicting contains|re",
        r"
title: Conflicting Modifiers
detection:
    selection:
        CommandLine|contains|re: foo
    condition: selection
",
    ),
    (
        "duplicate wide|wide",
        r"
title: Duplicate Wide
detection:
    selection:
        CommandLine|wide|wide: foo
    condition: selection
",
    ),
    (
        "invalid exists|contains",
        r"
title: Exists With Contains
detection:
    selection:
        CommandLine|exists|contains: true
    condition: selection
",
    ),
    (
        "invalid re|wide",
        r"
title: Regex With Wide
detection:
    selection:
        CommandLine|re|wide: foo
    condition: selection
",
    ),
];

#[test]
fn parser_and_engine_reject_invalid_rules() {
    for &(label, yaml) in INVALID_RULES {
        assert!(
            parse_rule(yaml).is_err(),
            "parse_rule should reject {label}:\n{yaml}"
        );
        let mut engine = SigmaEngine::new();
        let err = engine.load_rule(yaml).unwrap_err();
        assert!(
            matches!(err, EngineError::Parse(_) | EngineError::Compile(_)),
            "Unexpected error variant for {label}: {err}"
        );
    }
}

#[test]
fn parser_and_engine_accept_block_scalars_and_arbitrary_globs() {
    let multi_doc = r"
title: Rule With Block Separator and Suffix Glob
id: valid-block-glob-1
description: |
    Line one
    --- indented separator inside block
logsource: {}
detection:
    alpha_sel:
        Image|endswith: '\cmd.exe'
    beta_sel:
        CommandLine|contains: 'whoami'
    condition: 1 of *_sel
---
title: Rule With All Of Star Glob
id: valid-block-glob-2
description: |
    Has leading --- inside indented scalar:
    ---
    end of description
logsource: {}
detection:
    sel_a:
        Image|endswith: '\powershell.exe'
    sel_b:
        CommandLine|contains: '-nop'
    condition: all of *
";
    let parsed_docs = parse_rules(multi_doc);
    assert_eq!(parsed_docs.len(), 2, "must parse exactly 2 documents");
    for doc in &parsed_docs {
        assert!(doc.is_ok(), "unexpected parse error: {doc:?}");
    }

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(multi_doc);
    assert!(errs.is_empty(), "unexpected load_rules errors: {errs:?}");
    assert_eq!(loaded, vec!["valid-block-glob-1", "valid-block-glob-2"]);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("Image", r"C:\Windows\System32\cmd.exe")]),
        &["valid-block-glob-1"],
    );
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", r"C:\Windows\System32\powershell.exe"),
            ("CommandLine", "powershell.exe -nop"),
        ]),
        &["valid-block-glob-2"],
    );
}

#[test]
fn field_null_matches_absent_and_empty_fails_non_empty_across_canonical_and_custom() {
    let yaml = r"
title: Null Field Semantics
id: null-canonical
logsource: {}
detection:
    sel:
        Image: 'C:\app.exe'
        ParentImage: null
    condition: sel
---
title: Null Custom Field Semantics
id: null-custom
logsource: {}
detection:
    sel:
        Image: 'C:\app.exe'
        CustomAttr: null
    condition: sel
---
title: Null With All And NonNull Fails Absent
id: null-all-mixed
logsource: {}
detection:
    sel:
        ParentImage|all:
            - null
            - 'foo.exe'
    condition: sel
---
title: Null In Or List Matches Absent
id: null-or-list
logsource: {}
detection:
    sel:
        ParentImage:
            - null
            - 'C:\explorer.exe'
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded.len(), 4);

    // Absent ParentImage & absent CustomAttr -> canonical, custom, and OR-list match; |all mixed fails.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("Image", r"C:\app.exe")]),
        &["null-canonical", "null-custom", "null-or-list"],
    );

    // Empty string ParentImage & CustomAttr -> also matches null.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", r"C:\app.exe"),
            ("ParentImage", ""),
            ("CustomAttr", ""),
        ]),
        &["null-canonical", "null-custom", "null-or-list"],
    );

    // Non-empty ParentImage (via snake_case alias) & non-empty CustomAttr -> null rules fail, OR-list matches explorer.exe.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", r"C:\app.exe"),
            ("parent_image", r"C:\explorer.exe"),
            ("CustomAttr", "present"),
        ]),
        &["null-or-list"],
    );

    // Non-empty ParentImage that isn't explorer.exe -> all 4 rules fail.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("Image", r"C:\app.exe"),
            ("ParentImage", r"C:\other.exe"),
            ("CustomAttr", "present"),
        ]),
        &[],
    );
}

#[test]
fn windash_all_and_base64offset_all_require_one_variant_per_item() {
    let yaml = r"
title: Windash All Per Item Disjunction
id: windash-all
logsource: {}
detection:
    sel:
        CommandLine|windash|contains|all:
            - '-a'
            - '-b'
    condition: sel
---
title: Base64Offset All Per Item Disjunction
id: b64offset-all
logsource: {}
detection:
    sel:
        CommandLine|base64offset|contains|all:
            - 'foo'
            - 'bar'
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded, vec!["windash-all", "b64offset-all"]);

    // `/a -b` has one variant of `-a` (`/a`) and one variant of `-b` (`-b`).
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "tool.exe /a -b")]),
        &["windash-all"],
    );
    // Typographic en-dash + slash also matches.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "tool.exe \u{2013}a /b")]),
        &["windash-all"],
    );
    // Missing `-b` variant fails.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "tool.exe /a -c")]),
        &[],
    );

    // Base64Offset: `foo` at offset 0 (`Zm9v`), `bar` at offset 1 (`"xbar"` -> `"eGJhcg=="`, slice `"GJhc"` or `"YmFy"` at offset 0).
    let b64_foo_off0 = base64_encode_test(b"foo"); // "Zm9v"
    let b64_bar_off1_full = base64_encode_test(b"xbar"); // "eGJhcg==" -> offset 1 stable substring "GJhc"
    assert!(b64_bar_off1_full.contains("GJhc"));
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[(
            "CommandLine",
            &format!("exec {b64_foo_off0} -- {b64_bar_off1_full}"),
        )]),
        &["b64offset-all"],
    );
    // Missing `bar` fails.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", &format!("exec {b64_foo_off0}"))]),
        &[],
    );
}

#[test]
fn base64_and_base64offset_are_case_sensitive() {
    // base64("Bar") == "QmFy"
    let yaml = r"
title: Base64 Exact Case Sensitivity
id: b64-exact-cs
logsource: {}
detection:
    sel:
        CommandLine|base64: 'Bar'
    condition: sel
---
title: Base64 Contains Case Sensitivity
id: b64-contains-cs
logsource: {}
detection:
    sel:
        CommandLine|base64|contains: 'Bar'
    condition: sel
---
title: Base64Offset Contains Case Sensitivity
id: b64offset-contains-cs
logsource: {}
detection:
    sel:
        CommandLine|base64offset|contains: 'Bar'
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded.len(), 3);

    // Exact uppercase/lowercase match succeeds across all 3 rules.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "QmFy")]),
        &["b64-exact-cs", "b64-contains-cs", "b64offset-contains-cs"],
    );

    // Wrong casing `"qmfy"` (which decodes to completely different bytes) must NOT match any rule.
    assert_bloom_parity_ids(&engine, &event_from(&[("CommandLine", "qmfy")]), &[]);
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "prefix qmfy suffix")]),
        &[],
    );
}

#[test]
fn wide_utf16le_base64_non_ascii_and_wide_escaped_wildcards() {
    let wide_cafe_bytes: Vec<u8> = "café".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let expected_b64 = base64_encode_test(&wide_cafe_bytes);
    assert_eq!(expected_b64, "YwBhAGYA6QA=");

    let yaml = r"
title: Wide Base64 Non-ASCII UTF-16LE
id: wide-b64-utf16
logsource: {}
detection:
    sel:
        CommandLine|wide|base64|contains: 'café'
    condition: sel
---
title: Wide Escaped Wildcards
id: wide-escaped-wildcard
logsource: {}
detection:
    sel:
        CommandLine|wide|contains: 'a\*b'
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded, vec!["wide-b64-utf16", "wide-escaped-wildcard"]);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", &format!("powershell -enc {expected_b64}"))]),
        &["wide-b64-utf16"],
    );
    // Lowercased base64 must NOT match.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[(
            "CommandLine",
            &format!("powershell -enc {}", expected_b64.to_lowercase()),
        )]),
        &[],
    );

    // `a\*b` under `|wide|contains` must match literal wide `a\0*\0b\0`.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "x\x00a\x00*\x00b\x00y\x00")]),
        &["wide-escaped-wildcard"],
    );
    // Must NOT treat `\*` as an unescaped wildcard matching `a\0\\\0Z\0b\0`.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "a\x00\\\x00Z\x00b\x00")]),
        &[],
    );
}

#[test]
fn fieldref_and_exists_work_across_canonical_aliases() {
    let yaml = r"
title: FieldRef Across Aliases
id: fieldref-alias
logsource: {}
detection:
    sel:
        Image|fieldref: parent_image
    condition: sel
---
title: Exists Across Aliases
id: exists-alias
logsource: {}
detection:
    sel:
        Image|exists: true
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded, vec!["fieldref-alias", "exists-alias"]);

    // Event uses lowercase `image` and CamelCase `ParentImage` (both aliases of rule fields).
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("image", r"C:\Windows\System32\cmd.exe"),
            ("ParentImage", r"C:\Windows\System32\CMD.EXE"),
        ]),
        &["exists-alias", "fieldref-alias"],
    );

    // Different values -> exists matches, fieldref does not.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[
            ("image", r"C:\Windows\System32\cmd.exe"),
            ("parent_image", r"C:\Windows\explorer.exe"),
        ]),
        &["exists-alias"],
    );

    // Image absent -> neither matches.
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("parent_image", r"C:\Windows\explorer.exe")]),
        &[],
    );
}

#[test]
fn regex_inline_flags_opt_out_and_empty_pattern() {
    let yaml = r"
title: Regex Non-Capturing Group Case Insensitive
id: re-noncap-ci
logsource: {}
detection:
    sel:
        CommandLine|re: '(?:Foo|Bar)'
    condition: sel
---
title: Regex Explicit Opt-Out Case Sensitive
id: re-opt-out-cs
logsource: {}
detection:
    sel:
        CommandLine|re: '(?-i)Foo'
    condition: sel
---
title: Empty Regex Pattern
id: re-empty
logsource: {}
detection:
    sel:
        CommandLine|re: ''
    condition: sel
";

    let mut engine = SigmaEngine::new();
    let (loaded, errs) = engine.load_rules(yaml);
    assert!(errs.is_empty(), "load_rules errors: {errs:?}");
    assert_eq!(loaded.len(), 3);

    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "foo")]),
        &["re-empty", "re-noncap-ci"],
    );
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "Foo")]),
        &["re-empty", "re-noncap-ci", "re-opt-out-cs"],
    );
    assert_bloom_parity_ids(
        &engine,
        &event_from(&[("CommandLine", "unrelated")]),
        &["re-empty"],
    );
}

#[test]
fn field_mapping_event_id_and_case_insensitive_enrich_cow() {
    let mapping = FieldMapping::new();
    assert_eq!(mapping.translate("EventID"), "event_id");

    // Case-insensitive collision: existing `CommandLine` prevents injecting duplicate `commandline`,
    // while `event_id` enriches `eventid` for Sigma `EventID` matching.
    let event_with_camel = event_from(&[("CommandLine", "whoami"), ("event_id", "4688")]);
    let enriched = mapping.enrich_event_cow(&event_with_camel);
    assert!(matches!(enriched, Cow::Owned(_)));
    assert_eq!(
        enriched.get("CommandLine").map(String::as_str),
        Some("whoami")
    );
    assert!(!enriched.contains_key("commandline"));
    assert_eq!(enriched.get("eventid").map(String::as_str), Some("4688"));

    // End-to-end EventID <-> event_id matching through SigmaEngine (including EventID discriminator).
    let mut engine = SigmaEngine::new();
    engine
        .load_rule(
            r"
title: EventID Mapping Test
id: eid-map-test
logsource: {}
detection:
    sel:
        EventID: 4688
        CommandLine|contains: 'whoami'
    condition: sel
",
        )
        .expect("rule must load");
    assert_bloom_parity_ids(&engine, &event_with_camel, &["eid-map-test"]);

    // If EventID and CommandLine are already present under any casing, no copy is needed.
    let already_sigma = event_from(&[("EventID", "4688"), ("CommandLine", "whoami")]);
    let borrowed = mapping.enrich_event_cow(&already_sigma);
    assert!(matches!(borrowed, Cow::Borrowed(_)));
}
