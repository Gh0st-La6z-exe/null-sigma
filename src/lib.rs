//! High-performance [Sigma](https://sigmahq.io) rule evaluation engine.
//!
//! Parse Sigma rules from YAML once, compile them into an optimised internal
//! representation, then evaluate streams of security events against the full
//! rule set (see `PERFORMANCE.md` and `EMPIRICAL_PROOF.md` for `2026-12-16`
//! baselines on `rustc 1.98.1`, Windows 11, Intel Core i7 Kaby Lake 4C/8T:
//! `~100k EPS` on 1,000 synthetic rules [`10.02 µs`], `~30k–36k EPS`
//! single-core [`27.57–33.54 µs`] and `135,260 EPS` across 8 SMT threads over
//! `1,109` common `SigmaHQ` `process_creation` rules).
#![forbid(unsafe_code)]
#![deny(missing_docs)]
//!
//! # Quick Start
//!
//! ```
//! use null_sigma::SigmaEngine;
//! use std::collections::HashMap;
//!
//! let yaml = r#"
//! title: Detect Encoded PowerShell
//! logsource: {}
//! detection:
//!     sel:
//!         CommandLine|contains: '-EncodedCommand'
//!     condition: sel
//! "#;
//!
//! let mut engine = SigmaEngine::new();
//! engine.load_rule(yaml).unwrap();
//!
//! let mut event = HashMap::new();
//! event.insert("CommandLine".to_string(), "powershell -EncodedCommand abc".to_string());
//!
//! let matches = engine.evaluate_event(&event);
//! assert_eq!(matches.len(), 1);
//! assert_eq!(matches[0].rule_title, "Detect Encoded PowerShell");
//! ```
//!
//! # Architecture
//!
//! | Module | Role |
//! |--------|------|
//! | [`types`] | Core type system: `SigmaRule`, `SeverityLevel`, `ValueModifier`, … |
//! | [`parser`] | YAML → `SigmaRule` with full validation |
//! | [`condition`] | Condition expression → AST & `DecisionTape` bytecode |
//! | [`matcher`] | Event field matching — all 19 Sigma modifiers |
//! | [`fieldmap`] | Sigma field-name translation |
//! | [`json`] | Optional nested JSON flattening (`json` feature) |
//! | [`engine`] | Multi-rule evaluation, Inverted Dispatch Matrix, [`EvalScratch`] reuse |

/// Dense bitset for candidate rule filtering and register-level set operations.
pub mod bitset;
#[doc(hidden)]
pub mod bloom;
mod bounded_yaml;
/// Condition expression compiler: Sigma condition strings → AST & `DecisionTape` bytecode.
pub mod condition;
#[doc(hidden)]
pub mod discriminator;
/// Multi-rule evaluation engine with 3-Tier Inverted Dispatch Matrix (Hard Logsource Partitioning + Primary Discriminator Index + Field-Presence Bitmask),
/// [`EvalScratch`] buffer reuse, and cache-friendly hot/cold struct split.
pub mod engine;
mod event_view;
mod field_mask;
/// Sigma field-name translation and enrichment.
pub mod fieldmap;
mod fold;
/// Nested JSON telemetry ingestion — flattens ECS/Sysmon/CloudTrail-style
/// events into the engine's flat format (requires the `json` feature).
#[cfg(feature = "json")]
pub mod json;
/// Event field matching — implements all 19 Sigma value modifiers (`contains`,
/// `startswith`, `endswith`, `re` + `i`/`m`/`s` flags, `cidr`, `base64`,
/// `wide`, `windash`, `fieldref`, …).
pub mod matcher;
/// YAML → [`types::SigmaRule`] parsing with full Sigma spec validation.
pub mod parser;
/// Core type system: `SigmaRule`, `SeverityLevel`, `ValueModifier`, and all
/// supporting data types used throughout the crate.
pub mod types;

// Re-export the primary public API
pub use condition::{
    compile_condition, CompileError, ConditionNode, MAX_CONDITION_BYTES, MAX_CONDITION_DEPTH,
    MAX_CONDITION_TOKENS, MAX_DECISION_OPS, MAX_QUANTIFIER_LISTS, MAX_QUANTIFIER_LIST_LEN,
    MAX_RULE_IDENTIFIERS,
};
pub use engine::{
    EngineError, EvalScratch, RuleLoadLimits, SigmaEngine, MAX_REGEX_PATTERN_BYTES,
    MAX_REGEX_SIZE_LIMIT, MAX_TOTAL_RULES,
};
pub use event_view::{MAX_SCRATCH_ENTRY_CAP, MAX_SCRATCH_POOL_RETAIN, STACK_VALUES_CAPACITY};
pub use fieldmap::FieldMapping;
#[cfg(feature = "json")]
pub use json::{flatten_str, flatten_value, CollisionPolicy, FlattenError, FlattenOptions};
pub use matcher::{match_field_condition, match_identifier};
pub use parser::{
    parse_rule, parse_rule_with_limits, parse_rules, parse_rules_with_limits, ParseError,
    ParseLimits, MAX_CONDITIONS_PER_GROUP, MAX_GROUPS_PER_IDENTIFIER, MAX_RULE_YAML_BYTES,
    MAX_VALUES_PER_CONDITION, MAX_YAML_DEPTH, MAX_YAML_NODES, MAX_YAML_STRING_BYTES,
};
pub use types::{
    ConditionExpr, Detection, EvalResult, FieldCondition, FieldConditionGroup, LogSource,
    RuleMatch, RuleStatus, SearchIdentifier, SeverityLevel, SigmaRule, SigmaValue, ValueModifier,
};

// ── Compile-time thread-safety proof ─────────────────────────────────────────
// `evaluate_event` takes `&self`, and the README documents `Arc<SigmaEngine>`
// as the recommended concurrent usage pattern. These assertions guarantee that
// the compiler will catch any future change that accidentally makes the engine
// non-Send or non-Sync before it reaches users.
const _: () = {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    fn check() {
        assert_send::<SigmaEngine>();
        assert_sync::<SigmaEngine>();
    }
    let _ = check;
};
