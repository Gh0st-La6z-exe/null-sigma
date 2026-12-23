// =============================================================================
// Sigma Rule Engine — YAML Parser
// =============================================================================
// Parses Sigma rule YAML into typed SigmaRule structs with full validation.
//
// The parser handles:
//   1. Standard YAML deserialization via serde_norway
//   2. Detection block parsing: named identifiers → FieldConditions
//   3. Field modifier extraction (CommandLine|contains|all → field + modifiers)
//   4. Value normalization (YAML strings, ints, floats, bools, null, lists)
//   5. ID generation for rules without explicit IDs
//
// Error handling is explicit — we return descriptive ParseError variants
// rather than panicking. A malformed rule should NEVER crash the engine.
// =============================================================================

use crate::types::{
    ConditionExpr, Detection, FieldCondition, FieldConditionGroup, SearchIdentifier, SigmaRule,
    SigmaValue, ValueModifier,
};

// ─────────────────────────────────────────────────────────────────────────────
// Parse Errors
// ─────────────────────────────────────────────────────────────────────────────

/// Default maximum byte length of a single YAML rule document (1 MiB).
pub const MAX_RULE_YAML_BYTES: usize = 1_048_576;
/// Default maximum total YAML nodes (scalars, sequences, mappings) visited
/// during deserialization of a single rule.
pub const MAX_YAML_NODES: usize = 4_096;
/// Default maximum cumulative UTF-8 string bytes visited during
/// deserialization of a single rule (1 MiB).
pub const MAX_YAML_STRING_BYTES: usize = 1_048_576;
/// Default maximum YAML container nesting depth (sequences and mappings)
/// allowed during deserialization of a single rule.
pub const MAX_YAML_DEPTH: usize = 32;
/// Default maximum OR condition groups within a single identifier.
pub const MAX_GROUPS_PER_IDENTIFIER: usize = 1_024;
/// Default maximum AND field conditions within a single group.
pub const MAX_CONDITIONS_PER_GROUP: usize = 1_024;
/// Default maximum values within a single field condition or keyword list.
pub const MAX_VALUES_PER_CONDITION: usize = 4_096;

/// Configurable resource limits for parsing untrusted Sigma rule YAML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    /// Maximum raw YAML byte length for a single rule document.
    pub max_rule_bytes: usize,
    /// Maximum total YAML nodes (scalars, sequences, mappings) visited during deserialization.
    pub max_yaml_nodes: usize,
    /// Maximum cumulative UTF-8 string bytes visited during deserialization.
    pub max_yaml_string_bytes: usize,
    /// Maximum YAML container nesting depth allowed during deserialization.
    pub max_yaml_depth: usize,
    /// Maximum search identifiers allowed in the detection block.
    pub max_identifiers: usize,
    /// Maximum OR groups within a single search identifier.
    pub max_groups_per_identifier: usize,
    /// Maximum AND field conditions within a single group.
    pub max_conditions_per_group: usize,
    /// Maximum values within a single field condition list or keyword list.
    pub max_values_per_condition: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_rule_bytes: MAX_RULE_YAML_BYTES,
            max_yaml_nodes: MAX_YAML_NODES,
            max_yaml_string_bytes: MAX_YAML_STRING_BYTES,
            max_yaml_depth: MAX_YAML_DEPTH,
            max_identifiers: crate::condition::MAX_RULE_IDENTIFIERS,
            max_groups_per_identifier: MAX_GROUPS_PER_IDENTIFIER,
            max_conditions_per_group: MAX_CONDITIONS_PER_GROUP,
            max_values_per_condition: MAX_VALUES_PER_CONDITION,
        }
    }
}

/// Errors that can occur during Sigma rule parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// YAML syntax error (invalid YAML).
    YamlError(String),
    /// Missing required field in the rule.
    MissingField(String),
    /// Invalid field modifier.
    InvalidModifier {
        /// The field name that carries the invalid modifier.
        field: String,
        /// The modifier token that was not recognised (e.g. `"typo"`).
        modifier: String,
    },
    /// Empty detection block.
    EmptyDetection,
    /// Invalid condition expression.
    InvalidCondition(String),
    /// Generic validation error.
    ValidationError(String),
    /// Raw rule YAML size exceeded configured [`ParseLimits::max_rule_bytes`].
    RuleSizeLimitExceeded {
        /// Actual byte length of the YAML document.
        bytes: usize,
        /// Configured limit.
        max_bytes: usize,
    },
    /// Total deserialized YAML node count exceeded [`ParseLimits::max_yaml_nodes`].
    YamlNodeLimitExceeded {
        /// Visited YAML node count when deserialization was aborted.
        nodes: usize,
        /// Configured limit.
        max_nodes: usize,
    },
    /// Cumulative deserialized YAML string bytes exceeded [`ParseLimits::max_yaml_string_bytes`].
    YamlStringBytesLimitExceeded {
        /// Cumulative string byte count when deserialization was aborted.
        bytes: usize,
        /// Configured limit.
        max_bytes: usize,
    },
    /// YAML container nesting depth exceeded [`ParseLimits::max_yaml_depth`].
    YamlDepthLimitExceeded {
        /// Nesting depth when deserialization was aborted.
        depth: usize,
        /// Configured limit.
        max_depth: usize,
    },
    /// Detection block identifier count exceeded [`ParseLimits::max_identifiers`].
    IdentifierLimitExceeded {
        /// Actual identifier count.
        count: usize,
        /// Configured limit.
        max_identifiers: usize,
    },
    /// An identifier's OR-group count exceeded [`ParseLimits::max_groups_per_identifier`].
    GroupLimitExceeded {
        /// The offending identifier name.
        identifier: String,
        /// Actual group count.
        count: usize,
        /// Configured limit.
        max_groups: usize,
    },
    /// A group's field condition count exceeded [`ParseLimits::max_conditions_per_group`].
    ConditionMapLimitExceeded {
        /// The offending identifier name.
        identifier: String,
        /// Actual field condition count.
        count: usize,
        /// Configured limit.
        max_conditions: usize,
    },
    /// A field condition or keyword list exceeded [`ParseLimits::max_values_per_condition`].
    ValueCountLimitExceeded {
        /// The offending field or keyword identifier name.
        field: String,
        /// Actual value count.
        count: usize,
        /// Configured limit.
        max_values: usize,
    },
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::YamlError(e) => write!(f, "YAML parse error: {e}"),
            ParseError::MissingField(field) => write!(f, "Missing required field: {field}"),
            ParseError::InvalidModifier { field, modifier } => {
                write!(f, "Invalid modifier '{modifier}' on field '{field}'")
            }
            ParseError::EmptyDetection => write!(f, "Detection block is empty"),
            ParseError::InvalidCondition(c) => write!(f, "Invalid condition: {c}"),
            ParseError::ValidationError(e) => write!(f, "Validation error: {e}"),
            ParseError::RuleSizeLimitExceeded { bytes, max_bytes } => {
                write!(
                    f,
                    "Rule YAML size {bytes} bytes exceeds maximum of {max_bytes} bytes"
                )
            }
            ParseError::YamlNodeLimitExceeded { nodes, max_nodes } => {
                write!(
                    f,
                    "Rule YAML node count {nodes} exceeds maximum of {max_nodes}"
                )
            }
            ParseError::YamlStringBytesLimitExceeded { bytes, max_bytes } => {
                write!(
                    f,
                    "Rule YAML deserialized string size {bytes} bytes exceeds maximum of {max_bytes} bytes"
                )
            }
            ParseError::YamlDepthLimitExceeded { depth, max_depth } => {
                write!(
                    f,
                    "Rule YAML nesting depth {depth} exceeds maximum of {max_depth}"
                )
            }
            ParseError::IdentifierLimitExceeded {
                count,
                max_identifiers,
            } => {
                write!(
                    f,
                    "Rule identifier count {count} exceeds maximum of {max_identifiers}"
                )
            }
            ParseError::GroupLimitExceeded {
                identifier,
                count,
                max_groups,
            } => {
                write!(
                    f,
                    "Identifier '{identifier}' group count {count} exceeds maximum of {max_groups}"
                )
            }
            ParseError::ConditionMapLimitExceeded {
                identifier,
                count,
                max_conditions,
            } => {
                write!(
                    f,
                    "Identifier '{identifier}' condition count {count} exceeds maximum of {max_conditions}"
                )
            }
            ParseError::ValueCountLimitExceeded {
                field,
                count,
                max_values,
            } => {
                write!(
                    f,
                    "Condition '{field}' value count {count} exceeds maximum of {max_values}"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Parse a single Sigma rule from a YAML string using default [`ParseLimits`].
///
/// # Errors
///
/// Returns [`ParseError::YamlError`] if `yaml` is not valid YAML,
/// [`ParseError::MissingField`] if required fields are absent,
/// [`ParseError::EmptyDetection`] if detection is empty, or limit errors when
/// an untrusted rule exceeds [`ParseLimits`].
pub fn parse_rule(yaml: &str) -> Result<(SigmaRule, Vec<SearchIdentifier>), ParseError> {
    parse_rule_with_limits(yaml, ParseLimits::default())
}

/// Parse a single Sigma rule from a YAML string enforcing custom [`ParseLimits`].
///
/// # Errors
///
/// Same failure modes as [`parse_rule`], honoring caller-supplied `limits`.
pub fn parse_rule_with_limits(
    yaml: &str,
    limits: ParseLimits,
) -> Result<(SigmaRule, Vec<SearchIdentifier>), ParseError> {
    if yaml.len() > limits.max_rule_bytes {
        return Err(ParseError::RuleSizeLimitExceeded {
            bytes: yaml.len(),
            max_bytes: limits.max_rule_bytes,
        });
    }

    // Step 1: YAML → SigmaRule struct with streaming node, string-byte, and depth budgets
    let mut rule: SigmaRule = crate::bounded_yaml::deserialize_rule(yaml, limits)?;

    // Step 2: Validate required fields
    if rule.title.trim().is_empty() {
        return Err(ParseError::MissingField("title".to_string()));
    }

    // Step 3: Generate ID if not provided
    if rule.id.is_empty() {
        rule.id = generate_rule_id(&rule.title);
    }

    // Step 4: Parse detection identifiers with resource limits
    let identifiers = parse_detection(&rule.detection, limits)?;

    // Step 5: Validate that conditions reference valid identifiers
    validate_conditions(&rule.detection.condition, &identifiers)?;

    Ok((rule, identifiers))
}

/// Parse multiple Sigma rules from a YAML string containing multiple documents
/// (separated by `---`) using default [`ParseLimits`].
#[must_use]
pub fn parse_rules(yaml: &str) -> Vec<Result<(SigmaRule, Vec<SearchIdentifier>), ParseError>> {
    parse_rules_with_limits(yaml, ParseLimits::default())
}

/// Parse multiple Sigma rules from a multi-document YAML string enforcing [`ParseLimits`] per rule.
#[must_use]
pub fn parse_rules_with_limits(
    yaml: &str,
    limits: ParseLimits,
) -> Vec<Result<(SigmaRule, Vec<SearchIdentifier>), ParseError>> {
    // Normalize Windows (\r\n) and classic Mac (\r) line endings so document
    // boundary scanning is platform-independent.
    let owned_buf;
    let yaml = if yaml.contains('\r') {
        owned_buf = yaml.replace("\r\n", "\n").replace('\r', "\n");
        owned_buf.as_str()
    } else {
        yaml
    };

    split_yaml_documents(yaml)
        .into_iter()
        .filter(|doc| !is_empty_or_metadata_only(doc))
        .map(|doc| {
            let trimmed = strip_leading_doc_separator(doc).trim();
            parse_rule_with_limits(trimmed, limits)
        })
        .collect()
}

/// Split a normalized (`\n` line endings) multi-document YAML stream into
/// per-document slices without splitting on `---` inside indented YAML block
/// scalars (`|` / `>`) or single/double-quoted scalars.
fn split_yaml_documents(yaml: &str) -> Vec<&str> {
    let mut docs = Vec::new();
    let mut doc_start = 0usize;
    let mut block_parent_indent: Option<usize> = None;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut next_line_expects_scalar = true;

    let mut line_start = 0usize;
    let bytes = yaml.as_bytes();
    while line_start <= bytes.len() {
        let line_end = yaml[line_start..]
            .find('\n')
            .map_or(bytes.len(), |rel| line_start + rel);
        let line = &yaml[line_start..line_end];

        if !in_single_quote && !in_double_quote {
            if let Some(parent_indent) = block_parent_indent {
                if line.trim().is_empty() {
                    if line_end == bytes.len() {
                        break;
                    }
                    line_start = line_end + 1;
                    continue;
                }
                let indent = line.bytes().take_while(|&b| b == b' ').count();
                let is_root_marker = indent == 0
                    && (is_yaml_doc_marker(line, "---") || is_yaml_doc_marker(line, "..."));
                if !is_root_marker && indent > parent_indent {
                    if line_end == bytes.len() {
                        break;
                    }
                    line_start = line_end + 1;
                    continue;
                }
                block_parent_indent = None;
                next_line_expects_scalar = true;
            }

            if is_yaml_doc_marker(line, "---") {
                if line_start > doc_start {
                    docs.push(&yaml[doc_start..line_start]);
                }
                doc_start = line_start;
                next_line_expects_scalar = true;
                if line_end == bytes.len() {
                    break;
                }
                line_start = line_end + 1;
                continue;
            }

            if is_yaml_doc_marker(line, "...") {
                if line_start > doc_start {
                    docs.push(&yaml[doc_start..line_start]);
                }
                doc_start = if line_end < bytes.len() {
                    line_end + 1
                } else {
                    bytes.len()
                };
                next_line_expects_scalar = true;
                if line_end == bytes.len() {
                    break;
                }
                line_start = line_end + 1;
                continue;
            }
        }

        let opens_block = scan_yaml_line_state(
            line,
            &mut in_single_quote,
            &mut in_double_quote,
            &mut next_line_expects_scalar,
        );
        if !in_single_quote && !in_double_quote {
            block_parent_indent = opens_block;
        }

        if line_end == bytes.len() {
            break;
        }
        line_start = line_end + 1;
    }

    if doc_start < bytes.len() {
        docs.push(&yaml[doc_start..]);
    }
    docs
}

fn is_yaml_doc_marker(line: &str, marker: &str) -> bool {
    line.strip_prefix(marker)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
}

/// Advance one character inside a single- or double-quoted scalar if active.
/// Returns `Some((next_index, closed_quote))` when consumed inside a quote.
fn step_quoted_byte(
    bytes: &[u8],
    i: usize,
    in_single_quote: &mut bool,
    in_double_quote: &mut bool,
) -> Option<(usize, bool)> {
    let b = bytes[i];
    if *in_single_quote {
        if b == b'\'' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                return Some((i + 2, false));
            }
            *in_single_quote = false;
            return Some((i + 1, true));
        }
        return Some((i + 1, false));
    }
    if *in_double_quote {
        if b == b'\\' {
            return Some((i + 2, false));
        }
        if b == b'"' {
            *in_double_quote = false;
            return Some((i + 1, true));
        }
        return Some((i + 1, false));
    }
    None
}

/// Update quote/scalar state across `line` and return `Some(parent_indent)` when
/// an unquoted YAML block scalar (`|` or `>`) starts at the end of this line.
/// Plain-scalar apostrophes/quotes (e.g. `description: attacker's tool`) only open
/// quoted scalars when positioned at the start of a YAML scalar token slot.
fn scan_yaml_line_state(
    line: &str,
    in_single_quote: &mut bool,
    in_double_quote: &mut bool,
    expects_scalar: &mut bool,
) -> Option<usize> {
    let bytes = line.as_bytes();
    let leading_indent = bytes
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let after_indent = line[leading_indent..].trim_start();
    if after_indent.is_empty() || after_indent.starts_with('#') {
        return None;
    }

    let mut i = 0usize;
    let mut comment_start: Option<usize> = None;
    let mut flow_depth = 0usize;
    let mut seen_mapping_colon = false;
    let mut expect_here = *expects_scalar || leading_indent == 0;
    let mut line_starts_at_slot = *expects_scalar;

    while i < bytes.len() {
        if let Some((next_i, closed)) = step_quoted_byte(bytes, i, in_single_quote, in_double_quote)
        {
            if closed {
                expect_here = false;
            }
            i = next_i;
            continue;
        }
        match bytes[i] {
            b' ' | b'\t' => {}
            b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => {
                comment_start = Some(i);
                break;
            }
            b'\'' if expect_here || (line_starts_at_slot && i == leading_indent) => {
                *in_single_quote = true;
                expect_here = false;
                line_starts_at_slot = false;
            }
            b'"' if expect_here || (line_starts_at_slot && i == leading_indent) => {
                *in_double_quote = true;
                expect_here = false;
                line_starts_at_slot = false;
            }
            b'[' | b'{' if expect_here || flow_depth > 0 || !seen_mapping_colon => {
                flow_depth += 1;
                expect_here = true;
                line_starts_at_slot = false;
            }
            b']' | b'}' if flow_depth > 0 => {
                flow_depth -= 1;
                expect_here = false;
            }
            b',' if flow_depth > 0 => expect_here = true,
            b'-' if (i == leading_indent || expect_here)
                && (i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t')) =>
            {
                expect_here = true;
                line_starts_at_slot = false;
            }
            b':' if (!seen_mapping_colon || flow_depth > 0)
                && (i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t')) =>
            {
                seen_mapping_colon = true;
                expect_here = true;
                line_starts_at_slot = false;
            }
            _ => {
                expect_here = false;
                line_starts_at_slot = false;
            }
        }
        i += 1;
    }

    *expects_scalar = expect_here;
    if *in_single_quote || *in_double_quote {
        return None;
    }

    let code = comment_start.map_or(line, |idx| &line[..idx]);
    extract_block_scalar_indent(code, expects_scalar)
}

fn extract_block_scalar_indent(code: &str, expects_scalar: &mut bool) -> Option<usize> {
    let indent = code.bytes().take_while(|&b| b == b' ').count();
    let trimmed = code.trim();
    if trimmed.is_empty() {
        return None;
    }
    let indicator = if let Some(after_colon) = find_last_unquoted_colon_value(trimmed) {
        after_colon.trim()
    } else if let Some(after_dash) = trimmed.strip_prefix('-') {
        if after_dash.is_empty() || after_dash.starts_with([' ', '\t']) {
            after_dash.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    if is_block_scalar_indicator(indicator) {
        *expects_scalar = true;
        Some(indent)
    } else {
        None
    }
}

fn find_last_unquoted_colon_value(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut expect_scalar = true;
    let mut seen_colon = false;
    let mut last_colon: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some((next_i, _)) = step_quoted_byte(bytes, i, &mut in_single, &mut in_double) {
            i = next_i;
            continue;
        }
        match bytes[i] {
            b' ' | b'\t' => {}
            b'\'' if expect_scalar => {
                in_single = true;
                expect_scalar = false;
            }
            b'"' if expect_scalar => {
                in_double = true;
                expect_scalar = false;
            }
            b'-' if i == 0 && (i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t')) => {
                expect_scalar = true;
            }
            b':' if !seen_colon
                && (i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t')) =>
            {
                seen_colon = true;
                last_colon = Some(i);
                expect_scalar = true;
            }
            _ => expect_scalar = false,
        }
        i += 1;
    }
    last_colon.map(|idx| &s[idx + 1..])
}

fn is_block_scalar_indicator(token: &str) -> bool {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    let mut seen_chomp = false;
    let mut seen_digit = false;
    for ch in chars {
        match ch {
            '+' | '-' if !seen_chomp => seen_chomp = true,
            '1'..='9' if !seen_digit => seen_digit = true,
            _ => return false,
        }
    }
    true
}

fn is_empty_or_metadata_only(doc: &str) -> bool {
    doc.lines().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("%YAML")
            || trimmed.starts_with("%TAG")
            || is_yaml_doc_marker(trimmed, "---")
            || is_yaml_doc_marker(trimmed, "...")
    })
}

fn strip_leading_doc_separator(doc: &str) -> &str {
    let trimmed_start = doc.trim_start_matches([' ', '\t', '\n']);
    if let Some(rest) = trimmed_start.strip_prefix("---") {
        if let Some(nl) = rest.find('\n') {
            if rest[..nl].trim().is_empty() {
                return &rest[nl + 1..];
            }
        }
    }
    trimmed_start
}

// ─────────────────────────────────────────────────────────────────────────────
// Detection Block Parsing
// ─────────────────────────────────────────────────────────────────────────────

/// Parse the detection block into a list of `SearchIdentifiers`.
///
/// The detection block contains:
///   - `condition`: The boolean expression (handled separately by condition.rs)
///   - Named identifiers (e.g., "selection", "filter"): field conditions
///
/// Each named identifier can be:
///   - A mapping: `{field: value, field2: value2}` → all conditions `ANDed`
///   - A list of mappings: `[{field: val}, {field2: val2}]` → groups `ORed`, within each AND
///   - A list of values: `["val1", "val2"]` → keyword search (match against any field)
fn parse_detection(
    detection: &Detection,
    limits: ParseLimits,
) -> Result<Vec<SearchIdentifier>, ParseError> {
    let mut identifiers = Vec::new();

    for (name, value) in &detection.identifiers {
        // Skip the "condition" key — it's handled separately
        if name == "condition" {
            continue;
        }
        if name == "timeframe" {
            return Err(ParseError::ValidationError(
                "Detection 'timeframe' is not supported for stateless single-event matching".into(),
            ));
        }

        if identifiers.len() >= limits.max_identifiers {
            return Err(ParseError::IdentifierLimitExceeded {
                count: identifiers.len() + 1,
                max_identifiers: limits.max_identifiers,
            });
        }

        let search_id = parse_search_identifier(name, value, limits)?;
        identifiers.push(search_id);
    }

    if identifiers.is_empty() {
        return Err(ParseError::EmptyDetection);
    }

    Ok(identifiers)
}

/// Parse a single search identifier from its YAML value.
///
/// Sigma search identifiers can have three forms:
///   1. Map form: `{CommandLine|contains: '-enc'}` → single group with AND
///   2. List-of-maps form: `[{Image: 'cmd.exe'}, {Image: 'powershell.exe'}]` → `ORed` groups
///   3. List-of-values form: `['keyword1', 'keyword2']` → keyword match (fieldless)
fn parse_search_identifier(
    name: &str,
    value: &serde_norway::Value,
    limits: ParseLimits,
) -> Result<SearchIdentifier, ParseError> {
    let groups = match value {
        // Form 1: Single map — one AND-group
        serde_norway::Value::Mapping(map) => {
            if limits.max_groups_per_identifier == 0 {
                return Err(ParseError::GroupLimitExceeded {
                    identifier: name.to_string(),
                    count: 1,
                    max_groups: 0,
                });
            }
            vec![parse_field_map(name, map, limits)?]
        }

        // Form 2 or 3: List
        serde_norway::Value::Sequence(seq) => {
            if seq.is_empty() {
                return Err(ParseError::EmptyDetection);
            }

            // Check if it's a list of maps (Form 2) or list of values (Form 3)
            if seq.iter().all(serde_norway::Value::is_mapping) {
                if seq.len() > limits.max_groups_per_identifier {
                    return Err(ParseError::GroupLimitExceeded {
                        identifier: name.to_string(),
                        count: seq.len(),
                        max_groups: limits.max_groups_per_identifier,
                    });
                }
                // Form 2: List of maps — each map is an OR-group
                seq.iter()
                    .map(|item| {
                        let map = item.as_mapping().ok_or_else(|| {
                            ParseError::ValidationError(format!(
                                "Expected mapping in list for identifier '{name}'"
                            ))
                        })?;
                        parse_field_map(name, map, limits)
                    })
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                // Form 3: List of values — keyword search (no specific field)
                if seq.len() > limits.max_values_per_condition {
                    return Err(ParseError::ValueCountLimitExceeded {
                        field: name.to_string(),
                        count: seq.len(),
                        max_values: limits.max_values_per_condition,
                    });
                }
                let values = seq
                    .iter()
                    .map(SigmaValue::try_from_yaml)
                    .collect::<Result<Vec<_>, _>>()?;
                vec![keyword_condition_group(values)]
            }
        }

        // Single scalar value — treated as a single keyword
        _ => {
            if limits.max_values_per_condition == 0 {
                return Err(ParseError::ValueCountLimitExceeded {
                    field: name.to_string(),
                    count: 1,
                    max_values: 0,
                });
            }
            vec![keyword_condition_group(vec![SigmaValue::try_from_yaml(
                value,
            )?])]
        }
    };

    Ok(SearchIdentifier {
        name: name.to_string(),
        groups,
    })
}

fn keyword_condition_group(values: Vec<SigmaValue>) -> FieldConditionGroup {
    FieldConditionGroup {
        conditions: vec![FieldCondition {
            field: String::new(), // Empty field = keyword match (match any field)
            field_folded: String::new(),
            values,
            values_folded: Vec::new(),
            values_match_cache: Vec::new(),
            modifiers: vec![ValueModifier::Contains],
            field_bit: None,
            needs_chars: false,
            require_all: false,
            has_transforms: false,
        }],
    }
}

/// Parse a YAML mapping into a `FieldConditionGroup`.
///
/// Each key in the map is a field name (possibly with modifiers), and the value
/// is the pattern to match. Multiple keys in the same map are `ANDed` together.
///
/// Examples:
///   `{CommandLine|contains: '-enc'}` → field="CommandLine", modifier=Contains, value="-enc"
///   `{Image|endswith: ['\cmd.exe', '\powershell.exe']}` → 2 values `ORed`
///   `{User: 'SYSTEM'}` → exact match (no modifier)
fn parse_field_map(
    identifier_name: &str,
    map: &serde_norway::Mapping,
    limits: ParseLimits,
) -> Result<FieldConditionGroup, ParseError> {
    if map.is_empty() {
        return Err(ParseError::EmptyDetection);
    }
    if map.len() > limits.max_conditions_per_group {
        return Err(ParseError::ConditionMapLimitExceeded {
            identifier: identifier_name.to_string(),
            count: map.len(),
            max_conditions: limits.max_conditions_per_group,
        });
    }
    let mut conditions = Vec::with_capacity(map.len());

    for (key, value) in map {
        let key_str = key.as_str().ok_or_else(|| {
            ParseError::ValidationError(format!("Non-string key in identifier '{identifier_name}'"))
        })?;

        // Parse field name and modifiers: "CommandLine|contains|all" → ("CommandLine", [Contains, All])
        let (field, modifiers) = parse_field_modifiers(key_str, identifier_name)?;

        // Parse value(s)
        let values = parse_field_values(value, identifier_name, &field)?;
        if values.len() > limits.max_values_per_condition {
            return Err(ParseError::ValueCountLimitExceeded {
                field: format!("{identifier_name}.{field}"),
                count: values.len(),
                max_values: limits.max_values_per_condition,
            });
        }
        let field_folded = field.to_lowercase();
        let field_bit = crate::field_mask::field_bit(&field_folded);
        let require_all = modifiers.contains(&ValueModifier::All);
        let has_transforms = modifiers.iter().any(ValueModifier::is_transform);

        conditions.push(FieldCondition {
            field: field.clone(),
            field_folded,
            values,
            values_folded: Vec::new(),
            values_match_cache: Vec::new(),
            modifiers,
            field_bit,
            needs_chars: false,
            require_all,
            has_transforms,
        });
    }

    Ok(FieldConditionGroup { conditions })
}

/// Parse a field key string into the field name and modifiers.
///
/// Input: "CommandLine|contains|all"
/// Output: ("`CommandLine`", [Contains, All])
fn parse_field_modifiers(
    key: &str,
    identifier_name: &str,
) -> Result<(String, Vec<ValueModifier>), ParseError> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or("").to_string();
    let modifier_parts: Vec<&str> = parts.collect();

    if modifier_parts.is_empty() && field.is_empty() {
        return Err(ParseError::ValidationError(format!(
            "Empty field name in identifier '{identifier_name}'"
        )));
    }

    let field_label = format!("{identifier_name}.{field}");
    let mut modifiers = Vec::with_capacity(modifier_parts.len());
    let mut seen_regex = false;

    for part in modifier_parts {
        if part.is_empty() {
            return Err(ParseError::InvalidModifier {
                field: field_label,
                modifier: String::new(),
            });
        }

        let modifier =
            ValueModifier::from_str(part).ok_or_else(|| ParseError::InvalidModifier {
                field: field_label.clone(),
                modifier: part.to_string(),
            })?;

        if modifiers.contains(&modifier) {
            return Err(ParseError::InvalidModifier {
                field: field_label,
                modifier: format!("{part} (duplicate modifier)"),
            });
        }

        // Regex flag sub-modifiers (i/m/s) are only meaningful as flags on a
        // preceding `re` — reject `field|i` etc. so a bare flag can't load as
        // a silently different match mode.
        if matches!(
            modifier,
            ValueModifier::RegexI | ValueModifier::RegexM | ValueModifier::RegexS
        ) && !seen_regex
        {
            return Err(ParseError::InvalidModifier {
                field: field_label,
                modifier: format!("{part} (regex flag without preceding |re)"),
            });
        }
        if modifier == ValueModifier::Regex {
            seen_regex = true;
        }
        modifiers.push(modifier);
    }

    validate_modifier_combination(&modifiers, &field_label)?;

    Ok((field, modifiers))
}

fn validate_modifier_combination(
    modifiers: &[ValueModifier],
    field_label: &str,
) -> Result<(), ParseError> {
    if modifiers.contains(&ValueModifier::Exists) && modifiers.len() > 1 {
        return Err(ParseError::InvalidModifier {
            field: field_label.to_string(),
            modifier: "exists (cannot combine with other modifiers)".to_string(),
        });
    }

    let mut string_modes = 0usize;
    let mut non_string_modes = 0usize;
    let mut has_fieldref = false;
    let mut has_transform = false;

    for modifier in modifiers {
        match modifier {
            ValueModifier::Contains | ValueModifier::StartsWith | ValueModifier::EndsWith => {
                string_modes += 1;
            }
            ValueModifier::Regex
            | ValueModifier::Cidr
            | ValueModifier::Gt
            | ValueModifier::Gte
            | ValueModifier::Lt
            | ValueModifier::Lte
            | ValueModifier::Exists => {
                non_string_modes += 1;
            }
            ValueModifier::FieldRef => has_fieldref = true,
            m if m.is_transform() => has_transform = true,
            _ => {}
        }
    }

    if string_modes > 1
        || non_string_modes > 1
        || (non_string_modes > 0 && (string_modes > 0 || has_fieldref))
    {
        return Err(ParseError::InvalidModifier {
            field: field_label.to_string(),
            modifier: "conflicting match/comparison modifiers".to_string(),
        });
    }

    if has_transform && (non_string_modes > 0 || has_fieldref) {
        return Err(ParseError::InvalidModifier {
            field: field_label.to_string(),
            modifier: "transform modifiers cannot combine with non-string match modes".to_string(),
        });
    }

    Ok(())
}

/// Parse a YAML value into a list of `SigmaValues`.
///
/// Handles:
///   - Single scalar: `"value"` → vec![`SigmaValue::String("value`")]
///   - List: `["val1", "val2"]` → vec![`SigmaValue::String("val1`"), `SigmaValue::String("val2`")]
///   - Null: `~` → vec![`SigmaValue::Null`]
fn parse_field_values(
    value: &serde_norway::Value,
    identifier_name: &str,
    field: &str,
) -> Result<Vec<SigmaValue>, ParseError> {
    match value {
        serde_norway::Value::Sequence(seq) => {
            if seq.is_empty() {
                return Err(ParseError::ValidationError(format!(
                    "Empty value list for '{identifier_name}.{field}'"
                )));
            }
            seq.iter()
                .map(SigmaValue::try_from_yaml)
                .collect::<Result<Vec<_>, _>>()
        }
        _ => Ok(vec![SigmaValue::try_from_yaml(value)?]),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Condition Validation
// ─────────────────────────────────────────────────────────────────────────────

/// Validate all condition expressions using [`crate::condition::compile_and_resolve`].
///
/// Rejects empty condition lists, pipe aggregation (`|`), syntax errors,
/// invalid quantifier patterns, and undefined identifier references.
fn validate_conditions(
    condition: &ConditionExpr,
    identifiers: &[SearchIdentifier],
) -> Result<(), ParseError> {
    let conds = condition.conditions();
    if conds.is_empty() {
        return Err(ParseError::InvalidCondition(
            "Condition list cannot be empty".to_string(),
        ));
    }

    for cond in conds {
        // Pipe aggregation (e.g., `selection | count() > 5`) is not supported.
        // Fail fast with a clear error rather than allowing compile_condition to
        // silently strip the aggregate clause — a stripped rule would fire on ANY
        // single match, ignoring the count threshold and producing false positives
        // for security rules that rely on event-count thresholds.
        if cond.contains('|') {
            return Err(ParseError::ValidationError(format!(
                "Pipe aggregation conditions are not yet supported: \"{cond}\". \
                 Use a non-aggregate condition expression."
            )));
        }

        crate::condition::compile_and_resolve(cond, identifiers)
            .map_err(|err| ParseError::InvalidCondition(err.to_string()))?;
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Generate a deterministic rule ID from the title in RFC 4122 UUID format.
///
/// Uses two independent FNV-1a passes (forward + reverse) to produce 128 bits
/// of deterministic data, then formats them as UUID v4 with the standard
/// version (4) and variant (10xx) bits set. The result is lowercase hyphenated:
/// `xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`
///
/// This satisfies the Sigma spec recommendation for UUID IDs and ensures
/// compatibility with SIEM import tooling and sigmahq.io converters.
fn generate_rule_id(title: &str) -> String {
    // Forward pass — FNV-1a 64-bit
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    for b in title.bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Reverse pass — different byte order for independent 64-bit block
    let mut h2: u64 = 0x1465_0fb0_739d_0383;
    for b in title.bytes().rev() {
        h2 ^= u64::from(b);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
    }

    // UUID v4 layout: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
    // Set version bits: top nibble of field 3 = 0x4
    // Set variant bits: top 2 bits of field 4 = 0b10
    let hi32 = (h1 >> 32) as u32;
    let mid16 = ((h1 >> 16) & 0xffff) as u16;
    let ver_nibble = ((h1 & 0x0fff) as u16) | 0x4000; // version 4
    let var_bits = ((h2 >> 48) & 0x3fff) as u16 | 0x8000; // variant 10xx
    let tail_bits = h2 & 0x0000_ffff_ffff_ffff;

    format!("{hi32:08x}-{mid16:04x}-{ver_nibble:04x}-{var_bits:04x}-{tail_bits:012x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_whitespace_only_title() {
        let yaml = "title: \"   \\t\\n\"\nlogsource: {}\ndetection:\n  sel:\n    Image: cmd.exe\n  condition: sel\n";
        assert!(matches!(
            parse_rule(yaml),
            Err(ParseError::MissingField(ref f)) if f == "title"
        ));
    }

    #[test]
    fn rejects_empty_detection_structures_and_non_scalar_leaves() {
        let empty_map = "title: T\nlogsource: {}\ndetection:\n  sel: {}\n  condition: sel\n";
        assert!(matches!(
            parse_rule(empty_map),
            Err(ParseError::EmptyDetection)
        ));

        let list_with_empty_map =
            "title: T\nlogsource: {}\ndetection:\n  sel:\n    - Image: cmd.exe\n    - {}\n  condition: sel\n";
        assert!(matches!(
            parse_rule(list_with_empty_map),
            Err(ParseError::EmptyDetection)
        ));

        let empty_values =
            "title: T\nlogsource: {}\ndetection:\n  sel:\n    Image: []\n  condition: sel\n";
        assert!(matches!(
            parse_rule(empty_values),
            Err(ParseError::ValidationError(_))
        ));

        let nested_map_leaf =
            "title: T\nlogsource: {}\ndetection:\n  sel:\n    Image:\n      nested: val\n  condition: sel\n";
        assert!(matches!(
            parse_rule(nested_map_leaf),
            Err(ParseError::ValidationError(_))
        ));

        let nested_seq_leaf =
            "title: T\nlogsource: {}\ndetection:\n  sel:\n    Image:\n      - a\n      - [b, c]\n  condition: sel\n";
        assert!(matches!(
            parse_rule(nested_seq_leaf),
            Err(ParseError::ValidationError(_))
        ));

        let mixed_keyword_list =
            "title: T\nlogsource: {}\ndetection:\n  kw:\n    - good\n    - { bad: 1 }\n  condition: kw\n";
        assert!(matches!(
            parse_rule(mixed_keyword_list),
            Err(ParseError::ValidationError(_))
        ));
    }

    #[test]
    fn rejects_timeframe_in_detection() {
        let yaml = r#"
title: Timeframe Rule
logsource: {}
detection:
  sel:
    CommandLine|contains: whoami
  timeframe: 5m
  condition: sel
"#;
        let err = parse_rule(yaml).unwrap_err();
        assert!(
            matches!(err, ParseError::ValidationError(ref msg) if msg.contains("timeframe")),
            "expected timeframe ValidationError, got {err:?}"
        );
    }

    #[test]
    fn strict_modifier_validation_and_valid_combinations() {
        let invalid_keys = [
            "Image|",
            "Image||contains",
            "|",
            "",
            "Image|wide|wide",
            "Image|base64|base64",
            "Image|base64offset|base64offset",
            "Image|windash|windash",
            "Image|contains|contains",
            "Image|re|re",
            "Image|all|all",
            "Image|re|i|i",
            "Image|contains|startswith",
            "Image|contains|re",
            "Count|gt|lt",
            "Ip|cidr|endswith",
            "Image|fieldref|re",
            "Image|fieldref|cidr",
            "Image|fieldref|gt",
            "Image|exists|all",
            "Image|exists|contains",
            "Image|wide|exists",
            "Image|wide|re",
            "Ip|base64|cidr",
            "Count|windash|gt",
            "Image|wide|fieldref",
        ];

        for key in invalid_keys {
            let yaml = format!(
                "title: Mod Test\nlogsource: {{}}\ndetection:\n  sel:\n    \"{key}\": val\n  condition: sel\n"
            );
            assert!(
                parse_rule(&yaml).is_err(),
                "expected modifier key `{key}` to be rejected"
            );
        }

        // Valid combinations including keyword modifier forms (`|re`, `|contains`)
        let valid_yaml = r#"
title: Valid Modifiers
logsource: {}
detection:
  sel_re:
    CommandLine|re|all|i|m|s:
      - '^foo'
      - 'bar$'
  sel_kw_re:
    '|re': 'evil.*cmd'
  sel_kw_contains:
    '|contains': 'needle'
  sel_ref:
    Image|fieldref|endswith: ParentImage
  sel_xform:
    CommandLine|windash|wide|contains|all:
      - '-enc'
      - '-nop'
  condition: sel_re or sel_kw_re or sel_kw_contains or sel_ref or sel_xform
"#;
        assert!(parse_rule(valid_yaml).is_ok());
    }

    #[test]
    fn parse_rule_unifies_condition_validation_with_compiler() {
        for bad_cond in [
            "condition: []",
            "condition: ''",
            "condition: '   '",
            "condition: 'sel and'",
            "condition: '((sel'",
            "condition: 'sel*'",
            "condition: '1 of *_missing'",
            "condition: 'sel and count'",
            "condition: '0 of sel*'",
        ] {
            let yaml = format!(
                "title: Cond Test\nlogsource: {{}}\ndetection:\n  sel:\n    Image: cmd.exe\n  {bad_cond}\n"
            );
            assert!(
                parse_rule(&yaml).is_err(),
                "expected `{bad_cond}` to fail parse_rule"
            );
        }

        // Arbitrary glob `*_win` succeeds end-to-end
        let good_glob = r#"
title: Wildcard Glob Rule
logsource: {}
detection:
  sel_proc_win:
    Image: cmd.exe
  sel_cmd_win:
    CommandLine|contains: whoami
  condition: all of *_win
"#;
        assert!(parse_rule(good_glob).is_ok());
    }

    #[test]
    fn parse_rules_skips_separators_inside_block_and_quoted_scalars() {
        let multi = "%YAML 1.2\r\n# leading comment\r\n---\r\ntitle: Rule One\r\ndescription: |\r\n  First line\r\n  ---\r\n  Still description with 'unclosed quote\r\n  and # comment\r\nlogsource: {}\r\ndetection:\r\n  sel:\r\n    CommandLine: \"quoted\r\n  ---\r\n  value\"\r\n  condition: sel\r\n...\r\n# between docs\r\n---\r\ntitle: Rule Two\r\ndescription: 'single\r\n  ---\r\n  quoted'\r\nlogsource: {}\r\ndetection:\r\n  sel:\r\n    EventRecordID: 18446744073709551615\r\n  condition: sel\r\n---\r\n";
        let results = parse_rules(multi);
        assert_eq!(results.len(), 2, "expected 2 rules, got {results:?}");
        let (r1, _) = results[0].as_ref().unwrap();
        let (r2, idents2) = results[1].as_ref().unwrap();
        assert_eq!(r1.title, "Rule One");
        assert!(r1.description.contains("---"));
        assert_eq!(r2.title, "Rule Two");
        assert_eq!(
            idents2[0].groups[0].conditions[0].values[0],
            SigmaValue::String(u64::MAX.to_string())
        );

        // Unindented `---` inside a quoted scalar is NOT split into two fake docs
        let col0_quoted =
            "title: Quoted\nlogsource: {}\ndetection:\n  sel:\n    CommandLine: \"a\n---\nb\"\n  condition: sel\n";
        let col0_results = parse_rules(col0_quoted);
        assert_eq!(col0_results.len(), 1);
        assert!(matches!(col0_results[0], Err(ParseError::YamlError(_))));

        // Per-document max_rule_bytes check preserved
        let tight = ParseLimits {
            max_rule_bytes: 80,
            ..ParseLimits::default()
        };
        let limited = parse_rules_with_limits(multi, tight);
        assert_eq!(limited.len(), 2);
        assert!(matches!(
            limited[0],
            Err(ParseError::RuleSizeLimitExceeded { .. })
        ));

        // Unquoted apostrophes & quotes inside plain scalars must NOT swallow `---`
        let plain_apostrophe = "\
title: Attacker's Rule One
description: Detects attacker's \"special\" tool at http://example.test 'tag'
logsource: {}
detection:
  sel:
    CommandLine: a
  condition: sel
---
title: Rule Two After Apostrophe
description: Also handles user's session (test)
logsource: {}
detection:
  sel:
    CommandLine: b
  condition: sel
";
        let ap_results = parse_rules(plain_apostrophe);
        assert_eq!(ap_results.len(), 2, "expected 2 rules, got {ap_results:?}");
        assert_eq!(
            ap_results[0].as_ref().unwrap().0.title,
            "Attacker's Rule One"
        );
        assert_eq!(
            ap_results[1].as_ref().unwrap().0.title,
            "Rule Two After Apostrophe"
        );
    }
}
