use null_sigma::{
    parse_rule_with_limits, EngineError, ParseError, ParseLimits, RuleLoadLimits, SigmaEngine,
};

const VALID_BASE_RULE: &str = r#"
title: Base Rule
id: base-rule-001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'cmd.exe'
  condition: selection
"#;

#[test]
fn rejects_oversized_rule_yaml_bytes_atomically() {
    let mut limits = RuleLoadLimits::default();
    limits.parse.max_rule_bytes = 256;
    let mut engine = SigmaEngine::with_limits(limits);
    engine.load_rule(VALID_BASE_RULE).unwrap();
    assert_eq!(engine.rule_count(), 1);

    let pad = "x".repeat(300);
    let big_yaml = format!(
        r#"
title: Oversized Rule
id: over-bytes
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|contains: '{pad}'
  condition: sel
"#
    );

    let err = engine.load_rule(&big_yaml).unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::Parse(ParseError::RuleSizeLimitExceeded { max_bytes: 256, .. })
        ),
        "Unexpected error: {err:?}"
    );
    assert_eq!(engine.rule_count(), 1);
}

#[test]
fn rejects_identifier_group_condition_and_value_count_limits() {
    // 1. Identifier limit
    let limits_ident = ParseLimits {
        max_identifiers: 2,
        ..ParseLimits::default()
    };
    let two_idents = r#"
title: Two Idents
logsource: {}
detection:
  s1:
    CommandLine: 'a'
  s2:
    Image: 'b'
  condition: s1 or s2
"#;
    assert!(parse_rule_with_limits(two_idents, limits_ident).is_ok());

    let three_idents = r#"
title: Three Idents
logsource: {}
detection:
  s1:
    CommandLine: 'a'
  s2:
    Image: 'b'
  s3:
    User: 'c'
  condition: s1 or s2 or s3
"#;
    assert!(matches!(
        parse_rule_with_limits(three_idents, limits_ident).unwrap_err(),
        ParseError::IdentifierLimitExceeded {
            max_identifiers: 2,
            ..
        }
    ));

    // 2. Group limit (list-of-maps OR groups)
    let limits_group = ParseLimits {
        max_groups_per_identifier: 2,
        ..ParseLimits::default()
    };
    let three_groups = r#"
title: Three Groups
logsource: {}
detection:
  sel:
    - CommandLine: 'a'
    - CommandLine: 'b'
    - CommandLine: 'c'
  condition: sel
"#;
    assert!(matches!(
        parse_rule_with_limits(three_groups, limits_group).unwrap_err(),
        ParseError::GroupLimitExceeded {
            count: 3,
            max_groups: 2,
            ..
        }
    ));

    // 3. Condition map limit (keys within one map)
    let limits_conds = ParseLimits {
        max_conditions_per_group: 2,
        ..ParseLimits::default()
    };
    let three_conds = r#"
title: Three Map Conditions
logsource: {}
detection:
  sel:
    CommandLine: 'a'
    Image: 'b'
    User: 'c'
  condition: sel
"#;
    assert!(matches!(
        parse_rule_with_limits(three_conds, limits_conds).unwrap_err(),
        ParseError::ConditionMapLimitExceeded {
            count: 3,
            max_conditions: 2,
            ..
        }
    ));

    // 4. Value list limit (field values + keyword list)
    let limits_vals = ParseLimits {
        max_values_per_condition: 3,
        ..ParseLimits::default()
    };
    let four_field_vals = r#"
title: Four Values
logsource: {}
detection:
  sel:
    CommandLine|contains:
      - 'a'
      - 'b'
      - 'c'
      - 'd'
  condition: sel
"#;
    assert!(matches!(
        parse_rule_with_limits(four_field_vals, limits_vals).unwrap_err(),
        ParseError::ValueCountLimitExceeded {
            count: 4,
            max_values: 3,
            ..
        }
    ));

    let four_keywords = r#"
title: Four Keywords
logsource: {}
detection:
  keywords:
    - 'a'
    - 'b'
    - 'c'
    - 'd'
  condition: keywords
"#;
    assert!(matches!(
        parse_rule_with_limits(four_keywords, limits_vals).unwrap_err(),
        ParseError::ValueCountLimitExceeded {
            count: 4,
            max_values: 3,
            ..
        }
    ));
}

#[test]
fn rejects_oversized_regex_pattern_and_compiled_size_explosion() {
    let limits = RuleLoadLimits {
        max_regex_pattern_bytes: 64,
        max_regex_size_limit: 4096, // 4 KiB DFA/NFA limit
        ..RuleLoadLimits::default()
    };

    let mut engine = SigmaEngine::with_limits(limits);
    engine.load_rule(VALID_BASE_RULE).unwrap();

    // 1. Pattern string > 64 bytes
    let long_pat = "a".repeat(65);
    let long_re_rule = format!(
        r#"
title: Long Regex
id: long-re
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|re: '{long_pat}'
  condition: sel
"#
    );
    let err1 = engine.load_rule(&long_re_rule).unwrap_err();
    assert!(
        matches!(
            err1,
            EngineError::RegexTooLarge {
                pattern_bytes: 65,
                max_bytes: 64
            }
        ),
        "Expected RegexTooLarge for long pattern, got: {err1:?}"
    );
    assert_eq!(engine.rule_count(), 1);

    // 2. Short pattern string (<= 64 bytes) whose compiled NFA exceeds 4096 bytes
    let explosive_re_rule = r#"
title: Explosive Compiled Regex
id: explosive-re
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|re: '[a-z]{50}[0-9]{50}[A-Z]{50}'
  condition: sel
"#;
    let err2 = engine.load_rule(explosive_re_rule).unwrap_err();
    assert!(
        matches!(err2, EngineError::RegexTooLarge { .. }),
        "Expected RegexTooLarge on NFA/DFA expansion, got: {err2:?}"
    );
    assert_eq!(engine.rule_count(), 1);
}

#[test]
fn rejects_rules_beyond_engine_max_total_rules_atomically() {
    let limits = RuleLoadLimits {
        max_total_rules: 3,
        ..RuleLoadLimits::default()
    };
    let mut engine = SigmaEngine::with_limits(limits);

    let mut multi_yaml = String::new();
    for i in 0..5 {
        multi_yaml.push_str(&format!(
            r#"
title: Batch Rule {i}
id: batch-{i}
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|contains: 'tool_{i}.exe'
  condition: sel
---
"#
        ));
    }

    let (ok, errs) = engine.load_rules(&multi_yaml);
    assert_eq!(ok.len(), 3);
    assert_eq!(errs.len(), 2);
    assert_eq!(engine.rule_count(), 3);
    for err in errs {
        assert!(matches!(
            err,
            EngineError::RuleLimitExceeded { max_rules: 3, .. }
        ));
    }
}

#[test]
fn rejects_yaml_alias_amplification_in_custom_fields_before_materialization() {
    let anchor_items: Vec<String> = (0..50).map(|i| format!("\"item_{i:04}\"")).collect();
    let alias_refs: Vec<&str> = vec!["*a"; 100];
    let yaml_custom = format!(
        "title: alias-amplification-check\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine: test\n  condition: selection\nx_anchor: &a [{}]\nx_expand: [{}]\n",
        anchor_items.join(", "),
        alias_refs.join(", ")
    );
    let limits = ParseLimits {
        max_rule_bytes: 4096,
        max_values_per_condition: 10,
        ..ParseLimits::default()
    };
    let err = parse_rule_with_limits(&yaml_custom, limits).unwrap_err();
    assert!(
        matches!(
            err,
            ParseError::YamlNodeLimitExceeded {
                nodes,
                max_nodes,
            } if nodes == max_nodes + 1 && max_nodes == null_sigma::MAX_YAML_NODES
        ),
        "expected YamlNodeLimitExceeded at max_nodes + 1, got: {err:?}"
    );
}

#[test]
fn rejects_yaml_alias_amplification_in_detection_and_ignored_logsource_fields() {
    let anchor_items: Vec<String> = (0..50).map(|i| format!("\"item_{i:04}\"")).collect();
    let alias_refs: Vec<&str> = vec!["*a"; 100];

    let yaml_detection = format!(
        "title: detection-alias-bomb\nlogsource:\n  category: process_creation\ndetection:\n  anchor: &a [{}]\n  selection:\n    CommandLine: [{}]\n  condition: selection\n",
        anchor_items.join(", "),
        alias_refs.join(", ")
    );
    let err = parse_rule_with_limits(&yaml_detection, ParseLimits::default()).unwrap_err();
    assert!(
        matches!(err, ParseError::YamlNodeLimitExceeded { .. }),
        "expected YamlNodeLimitExceeded in detection, got: {err:?}"
    );

    let yaml_logsource_ignored = format!(
        "title: logsource-ignored-alias-bomb\nlogsource:\n  category: process_creation\n  x_anchor: &a [{}]\n  x_expand: [{}]\ndetection:\n  selection:\n    CommandLine: test\n  condition: selection\n",
        anchor_items.join(", "),
        alias_refs.join(", ")
    );
    let err_ls =
        parse_rule_with_limits(&yaml_logsource_ignored, ParseLimits::default()).unwrap_err();
    assert!(
        matches!(err_ls, ParseError::YamlNodeLimitExceeded { .. }),
        "expected YamlNodeLimitExceeded in ignored logsource field, got: {err_ls:?}"
    );
}

#[test]
fn rejects_yaml_string_byte_amplification_via_aliases() {
    let big_str = "A".repeat(512);
    let alias_refs: Vec<&str> = vec!["*s"; 20];
    let yaml = format!(
        "title: string-alias-bomb\nlogsource: {{}}\ndetection:\n  selection:\n    CommandLine: test\n  condition: selection\nx_str: &s \"{big_str}\"\nx_expand: [{}]\n",
        alias_refs.join(", ")
    );
    let limits = ParseLimits {
        max_yaml_string_bytes: 4_096,
        ..ParseLimits::default()
    };
    let err = parse_rule_with_limits(&yaml, limits).unwrap_err();
    assert!(
        matches!(
            err,
            ParseError::YamlStringBytesLimitExceeded {
                bytes,
                max_bytes: 4_096
            } if bytes > 4_096
        ),
        "expected YamlStringBytesLimitExceeded, got: {err:?}"
    );
}

#[test]
fn rejects_deeply_nested_yaml_structures_in_custom_fields_and_detection() {
    let depth = 40usize;
    let open_seq = "[".repeat(depth);
    let close_seq = "]".repeat(depth);
    let yaml_custom_deep = format!(
        "title: deep-custom\nlogsource: {{}}\ndetection:\n  sel:\n    CommandLine: test\n  condition: sel\nx_deep: {open_seq}1{close_seq}\n"
    );
    let err = parse_rule_with_limits(&yaml_custom_deep, ParseLimits::default()).unwrap_err();
    assert!(
        matches!(
            err,
            ParseError::YamlDepthLimitExceeded {
                depth: d,
                max_depth
            } if d == max_depth + 1 && max_depth == null_sigma::MAX_YAML_DEPTH
        ),
        "expected YamlDepthLimitExceeded in custom_fields, got: {err:?}"
    );

    let tight_limits = ParseLimits {
        max_yaml_depth: 8,
        ..ParseLimits::default()
    };
    let open_small = "{a: ".repeat(10);
    let close_small = "}".repeat(10);
    let yaml_detection_deep = format!(
        "title: deep-detection\nlogsource: {{}}\ndetection:\n  sel:\n    CommandLine: {open_small}1{close_small}\n  condition: sel\n"
    );
    let err_det = parse_rule_with_limits(&yaml_detection_deep, tight_limits).unwrap_err();
    assert!(
        matches!(
            err_det,
            ParseError::YamlDepthLimitExceeded {
                depth: 9,
                max_depth: 8
            }
        ),
        "expected YamlDepthLimitExceeded in detection, got: {err_det:?}"
    );
}

#[test]
fn allows_benign_small_yaml_anchors_within_budget_and_propagates_engine_limits() {
    let benign_yaml = r#"
title: Benign Anchor Rule
logsource:
  category: process_creation
detection:
  common_paths: &paths
    - '\powershell.exe'
    - '\pwsh.exe'
  sel_image:
    Image|endswith: *paths
  sel_parent:
    ParentImage|endswith: *paths
  condition: sel_image or sel_parent
"#;
    let (rule, idents) = parse_rule_with_limits(benign_yaml, ParseLimits::default())
        .expect("benign small anchor rule should parse cleanly");
    assert_eq!(rule.title, "Benign Anchor Rule");
    assert_eq!(idents.len(), 3);

    // Engine inherits ParseLimits for load_rule / load_rules atomically
    let mut engine = SigmaEngine::new();
    engine.load_rule(VALID_BASE_RULE).unwrap();

    let anchor_items: Vec<String> = (0..50).map(|i| format!("\"item_{i:04}\"")).collect();
    let alias_refs: Vec<&str> = vec!["*a"; 100];
    let hostile = format!(
        "title: hostile\nlogsource: {{}}\ndetection:\n  sel:\n    CommandLine: test\n  condition: sel\nx_a: &a [{}]\nx_b: [{}]\n",
        anchor_items.join(", "),
        alias_refs.join(", ")
    );
    let err = engine.load_rule(&hostile).unwrap_err();
    assert!(matches!(
        err,
        EngineError::Parse(ParseError::YamlNodeLimitExceeded { .. })
    ));
    assert_eq!(engine.rule_count(), 1);
}
