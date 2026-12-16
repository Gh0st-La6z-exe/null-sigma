use null_sigma::{
    compile_condition, CompileError, EngineError, SearchIdentifier, SigmaEngine,
    MAX_CONDITION_BYTES, MAX_CONDITION_TOKENS, MAX_DECISION_OPS, MAX_RULE_IDENTIFIERS,
};

fn dummy_ident(name: &str) -> SearchIdentifier {
    SearchIdentifier {
        name: name.to_string(),
        groups: vec![],
    }
}

#[test]
fn compile_condition_rejects_oversized_bytes_and_tokens() {
    let idents = vec![dummy_ident("a")];

    // Exact byte boundary check (ConditionTooLarge above MAX_CONDITION_BYTES)
    let mut cond_over_bytes = String::from("a");
    while cond_over_bytes.len() <= MAX_CONDITION_BYTES {
        cond_over_bytes.push_str("    ");
    }
    // Trimmed trailing spaces won't exceed unless we put chars at end
    let mut exact_bytes = " ".repeat(0);
    exact_bytes.push('(');
    // Use repeated spaces between 'a' and ')'? Wait: compile_condition only trims leading/trailing whitespace.
    let inner_spaces = " ".repeat(MAX_CONDITION_BYTES - 3);
    let exact_cond = format!("(a{inner_spaces})");
    assert_eq!(exact_cond.len(), MAX_CONDITION_BYTES);
    assert!(compile_condition(&exact_cond, &idents).is_ok());

    let over_cond = format!("(a{inner_spaces} )");
    assert_eq!(over_cond.len(), MAX_CONDITION_BYTES + 1);
    assert!(matches!(
        compile_condition(&over_cond, &idents).unwrap_err(),
        CompileError::ConditionTooLarge { .. }
    ));

    // Exact token limit check:
    // Each ` or a` adds 2 tokens (`Or`, `Ident`).
    // `a` + (k * ` or a`) + Eof = 1 + 2*k + 1 = 2k + 2 tokens.
    let k_ok = (MAX_CONDITION_TOKENS - 2) / 2;
    let mut tok_cond = String::from("a");
    for _ in 0..k_ok {
        tok_cond.push_str(" or a");
    }
    assert!(compile_condition(&tok_cond, &idents).is_ok());

    tok_cond.push_str(" or a");
    assert!(matches!(
        compile_condition(&tok_cond, &idents).unwrap_err(),
        CompileError::ConditionTokensExceeded { .. }
    ));
}

#[test]
fn compile_condition_rejects_identifier_limit_and_u16_quantifier_wrap() {
    let mut idents: Vec<SearchIdentifier> = (0..MAX_RULE_IDENTIFIERS)
        .map(|i| dummy_ident(&format!("sel_{i}")))
        .collect();
    assert!(compile_condition("sel_0", &idents).is_ok());

    idents.push(dummy_ident("sel_extra"));
    assert!(matches!(
        compile_condition("sel_0", &idents).unwrap_err(),
        CompileError::IdentifierLimitExceeded { .. }
    ));

    // 65537 of them must fail cleanly rather than wrap u16 to 1 of them!
    let small_idents = vec![dummy_ident("a"), dummy_ident("b")];
    let err = compile_condition("65537 of them", &small_idents).unwrap_err();
    assert!(matches!(err, CompileError::QuantifierLimitExceeded { .. }));
}

#[test]
fn engine_load_rule_fails_atomically_on_decision_tape_overflow() {
    let mut engine = SigmaEngine::new();
    let base_rule = r#"
title: Base Valid Rule
id: base-valid
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'cmd.exe'
  condition: selection
"#;
    engine.load_rule(base_rule).unwrap();
    assert_eq!(engine.rule_count(), 1);

    // Construct a valid YAML rule whose flat `or` condition exceeds MAX_DECISION_OPS
    // (MAX_DECISION_OPS / 2 leaves -> > MAX_DECISION_OPS total ops, under MAX_CONDITION_BYTES & MAX_CONDITION_TOKENS)
    let leaves = (MAX_DECISION_OPS / 2) + 5;
    let mut cond = String::from("sel");
    for _ in 1..leaves {
        cond.push_str(" or sel");
    }
    assert!(cond.len() <= MAX_CONDITION_BYTES);

    let oversized_rule = format!(
        r#"
title: Oversized Flat Condition
id: oversized-flat
logsource:
  category: process_creation
  product: windows
detection:
  sel:
    CommandLine|contains: 'evil'
  condition: {cond}
"#
    );

    let err = engine.load_rule(&oversized_rule).unwrap_err();
    assert!(
        matches!(
            err,
            EngineError::Compile(CompileError::DecisionTapeCapacityExceeded { .. })
        ),
        "Expected DecisionTapeCapacityExceeded, got: {err:?}"
    );
    // Engine state must remain completely unchanged
    assert_eq!(engine.rule_count(), 1);
}
