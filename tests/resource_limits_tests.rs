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
