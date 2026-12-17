// =============================================================================
// Sigma Rule Engine — Event Matcher
// =============================================================================
// Matches event data against parsed Sigma search identifiers. This is where
// every ValueModifier becomes real: contains, endswith, startswith, regex,
// cidr, base64, wide, windash, numeric comparisons, and existence checks.
//
// SIGMA MATCHING SEMANTICS:
//   - Within a FieldConditionGroup, conditions are ANDed (all must match)
//   - Across FieldConditionGroups, groups are ORed (any group match = identifier match)
//   - Within a FieldCondition's values, values are ORed (any value match = condition match)
//     UNLESS the `all` modifier is present, then values are ANDed
//   - Matching is CASE-INSENSITIVE by default (Sigma spec requirement)
//   - Empty field name = keyword search (match value against any event field)
//   - Wildcards in values: `*` → match any, `?` → match single char
//
// PERFORMANCE NOTES:
//   - Regex patterns are compiled once per rule load, not per event
//   - Wildcards containing literal spans pre-tokenize at rule load time (`ValueMatchCache`)
//   - CIDR matching parses IPv4/IPv6 prefixes directly via `std::net::IpAddr`
// =============================================================================

use crate::event_view::{EventView, FieldInputs};
use crate::fold::fold_key;
use crate::types::{
    FieldCondition, FieldConditionGroup, PatToken, SearchIdentifier, SigmaValue, ValueMatchCache,
    ValueModifier,
};
use regex::Regex;
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::IpAddr;

// ─────────────────────────────────────────────────────────────────────────────
// Public API
// ─────────────────────────────────────────────────────────────────────────────

/// Check if a search identifier matches against an event.
///
/// An identifier matches if ANY of its field condition groups match.
/// Within each group, ALL field conditions must match (AND logic).
///
/// This is the core matching logic that the engine calls for each identifier
/// referenced in the condition expression.
#[must_use]
pub fn match_identifier<S: BuildHasher>(
    identifier: &SearchIdentifier,
    event: &HashMap<String, String, S>,
) -> bool {
    let mut view = EventView::from_map(event);
    match_identifier_on_view(identifier, &mut view)
}

/// Check if a field condition group matches against an event.
/// ALL conditions in the group must match (AND logic within a group).
fn match_group_on_view(group: &FieldConditionGroup, view: &mut EventView<'_, '_>) -> bool {
    group
        .conditions
        .iter()
        .all(|cond| match_field_condition_on_view(cond, view))
}

/// Check if a single field condition matches against an event.
///
/// This is where the modifier pipeline executes:
/// 1. Resolve target fields (specific field or all fields for keywords)
/// 2. Apply transform modifiers to values (base64, wide, windash)
/// 3. Apply match modifiers against field values
#[must_use]
pub fn match_field_condition<S: BuildHasher>(
    condition: &FieldCondition,
    event: &HashMap<String, String, S>,
) -> bool {
    let mut view = EventView::from_map(event);
    match_field_condition_on_view(condition, &mut view)
}

/// Internal fast path that evaluates an identifier against a pre-built
/// case-insensitive event view.
#[must_use]
pub(crate) fn match_identifier_on_view(
    identifier: &SearchIdentifier,
    view: &mut EventView<'_, '_>,
) -> bool {
    identifier
        .groups
        .iter()
        .any(|group| match_group_on_view(group, view))
}

#[inline]
fn resolve_condition_indices<'b>(
    condition: &FieldCondition,
    view: &EventView<'_, '_>,
    stack_indices: &'b mut [usize; 8],
    heap_indices: &'b mut Vec<usize>,
) -> &'b [usize] {
    if condition.field.is_empty() {
        let total = view.total_values();
        if total <= 8 {
            for (i, slot) in stack_indices.iter_mut().enumerate().take(total) {
                *slot = i;
            }
            return &stack_indices[..total];
        }
        *heap_indices = (0..total).collect();
        return heap_indices.as_slice();
    }
    let field_folded = condition_field_folded(condition);
    let field_bit = condition
        .field_bit
        .or_else(|| crate::field_mask::field_bit(&field_folded));
    view.collect_slot_indices(field_bit, &field_folded, stack_indices, heap_indices)
}

/// True when `condition` can match an absent event field (e.g. `Field: null`
/// or `Field: [null, "foo"]` without `|all`).
#[must_use]
pub(crate) fn allows_null_on_absent(condition: &FieldCondition) -> bool {
    let has_excluded_modifier = condition.modifiers.iter().any(|m| {
        matches!(
            m,
            ValueModifier::Exists
                | ValueModifier::Regex
                | ValueModifier::Cidr
                | ValueModifier::Gt
                | ValueModifier::Gte
                | ValueModifier::Lt
                | ValueModifier::Lte
                | ValueModifier::FieldRef
        )
    });
    if has_excluded_modifier {
        return false;
    }
    let require_all = condition.require_all || condition.modifiers.contains(&ValueModifier::All);
    if require_all {
        !condition.values.is_empty() && condition.values.iter().all(|v| *v == SigmaValue::Null)
    } else {
        condition.values.contains(&SigmaValue::Null)
    }
}

/// Internal fast path that evaluates one field condition against a pre-built
/// case-insensitive event view.
#[must_use]
pub(crate) fn match_field_condition_on_view(
    condition: &FieldCondition,
    view: &mut EventView<'_, '_>,
) -> bool {
    match_field_condition_impl(condition, view, None::<&HashMap<String, Regex>>)
}

#[allow(clippy::too_many_lines)]
fn match_field_condition_impl<S2: BuildHasher>(
    condition: &FieldCondition,
    view: &mut EventView<'_, '_>,
    regex_cache: Option<&HashMap<String, Regex, S2>>,
) -> bool {
    // Special case: `exists` modifier checks field presence
    if condition.modifiers.contains(&ValueModifier::Exists) {
        return handle_exists_on_view(condition, view);
    }

    // Single-cycle bitwise rejection for absent canonical fields (unless `null` allows absent)
    if let Some(bit) = condition.field_bit {
        if usize::from(bit) < 64 && (view.present_fields_mask() & (1u64 << bit)) == 0 {
            return allows_null_on_absent(condition);
        }
    }

    // Special case: `fieldref` compares against another event field's value
    if condition.modifiers.contains(&ValueModifier::FieldRef) {
        return handle_fieldref_on_view(condition, view);
    }

    let has_regex = condition.modifiers.contains(&ValueModifier::Regex);
    let require_all = condition.require_all || condition.modifiers.contains(&ValueModifier::All);
    let has_expanding_transform = condition
        .modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::Windash | ValueModifier::Base64Offset));
    let per_item_transform_all = condition.has_transforms && require_all && has_expanding_transform;

    // Zero-allocation path: borrow directly when no runtime transform expansion is needed.
    let (values_slice, use_precomputed_folds): (Cow<'_, [SigmaValue]>, bool) =
        if per_item_transform_all || !condition.has_transforms {
            (Cow::Borrowed(&condition.values), !per_item_transform_all)
        } else {
            let transformed = apply_transforms(&condition.values, &condition.modifiers);
            (transformed, false)
        };

    let is_case_sensitive = condition
        .modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::Base64 | ValueModifier::Base64Offset));
    let has_populated_cache = condition
        .values_match_cache
        .iter()
        .any(ValueMatchCache::is_populated);
    let needs_chars = if has_regex || is_case_sensitive {
        false
    } else if has_populated_cache && !condition.has_transforms {
        condition.needs_chars
    } else {
        condition_needs_char_cache(condition, &values_slice)
    };

    let mut stack_indices = [0usize; 8];
    let mut heap_indices = Vec::new();
    let indices = resolve_condition_indices(condition, view, &mut stack_indices, &mut heap_indices);
    if indices.is_empty() {
        return allows_null_on_absent(condition);
    }

    let match_mode = compute_match_mode(&condition.modifiers);

    for &idx in indices {
        let matched = if has_regex {
            let field_value = view.raw_at(idx);
            let check = |(v_idx, val): (usize, &SigmaValue)| -> bool {
                if use_precomputed_folds {
                    if let Some(re) = condition
                        .values_match_cache
                        .get(v_idx)
                        .and_then(|c| c.regex.as_ref())
                    {
                        return re.is_match(field_value);
                    }
                }
                let pattern = val.as_str_lossy();
                if let Some(cache) = regex_cache {
                    let cached = if has_regex_flag_modifiers(&condition.modifiers) {
                        cache.get(&regex_pattern_with_flags(&pattern, &condition.modifiers))
                    } else {
                        cache.get(&pattern)
                    };
                    if let Some(re) = cached {
                        return re.is_match(field_value);
                    }
                }
                regex_matches(&pattern, field_value, &condition.modifiers)
            };
            if require_all {
                !values_slice.is_empty() && values_slice.iter().enumerate().all(check)
            } else {
                values_slice.iter().enumerate().any(check)
            }
        } else {
            if !is_case_sensitive {
                prepare_view_value(view, idx, needs_chars);
            }
            let field = if is_case_sensitive {
                FieldInputs {
                    raw: view.raw_at(idx),
                    folded: "",
                    chars: None,
                    bloom: crate::bloom::Bloom256::ALL_ONES,
                }
            } else {
                view.match_inputs(idx, needs_chars)
            };

            if per_item_transform_all {
                !condition.values.is_empty()
                    && condition.values.iter().all(|orig_val| {
                        let variants =
                            apply_transforms(std::slice::from_ref(orig_val), &condition.modifiers);
                        variants.iter().any(|variant| {
                            value_matches(
                                variant,
                                None,
                                None,
                                field,
                                match_mode,
                                &condition.modifiers,
                            )
                        })
                    })
            } else {
                let check = |(v_idx, val): (usize, &SigmaValue)| -> bool {
                    let (sigma_folded, match_cache) = if use_precomputed_folds {
                        (
                            condition
                                .values_folded
                                .get(v_idx)
                                .and_then(|v| v.as_deref()),
                            condition
                                .values_match_cache
                                .get(v_idx)
                                .filter(|c| c.is_populated()),
                        )
                    } else {
                        (None, None)
                    };
                    value_matches(
                        val,
                        sigma_folded,
                        match_cache,
                        field,
                        match_mode,
                        &condition.modifiers,
                    )
                };
                if require_all {
                    !values_slice.is_empty() && values_slice.iter().enumerate().all(check)
                } else {
                    values_slice.iter().enumerate().any(check)
                }
            }
        };
        if matched {
            return true;
        }
    }

    false
}

/// True when matching may need a char vector of the folded field value.
///
/// Only active-wildcard (`*`/`?`) paths need chars. Escaped backslashes and
/// pure literals use string ops via `ValueMatchCache::literal` — forcing a
/// char cache for every Windows path (contains `\`) was a measured regression.
pub(crate) fn condition_needs_char_cache(
    condition: &FieldCondition,
    transformed: &[SigmaValue],
) -> bool {
    if condition.modifiers.iter().any(|m| {
        matches!(
            m,
            ValueModifier::Regex
                | ValueModifier::Cidr
                | ValueModifier::Gt
                | ValueModifier::Gte
                | ValueModifier::Lt
                | ValueModifier::Lte
                | ValueModifier::Exists
                | ValueModifier::FieldRef
        )
    }) {
        return false;
    }

    // Engine path: cache populated at load — only tokenized wildcards need chars.
    if condition
        .values_match_cache
        .iter()
        .any(ValueMatchCache::is_populated)
    {
        return condition
            .values_match_cache
            .iter()
            .any(|c| c.tokens.is_some());
    }

    // Hand-built / uncached conditions (tests): active wildcards only.
    transformed.iter().any(|v| match v {
        SigmaValue::String(s) => {
            // Active `*`/`?`, or escape sequences that don't reduce to a literal.
            (s.contains('*') || s.contains('?') || s.contains('\\')) && pattern_literal(s).is_none()
        }
        _ => false,
    })
}

fn prepare_view_value(view: &mut EventView<'_, '_>, idx: usize, needs_chars: bool) {
    if needs_chars {
        view.ensure_chars(idx);
    } else {
        view.ensure_folded(idx);
    }
    view.ensure_bloom(idx);
}

// ─────────────────────────────────────────────────────────────────────────────
// Exists modifier
// ─────────────────────────────────────────────────────────────────────────────

fn handle_exists_on_view(condition: &FieldCondition, view: &EventView<'_, '_>) -> bool {
    let field_present = if let Some(bit) = condition.field_bit {
        usize::from(bit) < 64 && (view.present_fields_mask() & (1u64 << bit)) != 0
    } else {
        let field_folded = condition_field_folded(condition);
        view.has_field_folded(&field_folded)
    };

    // The `exists` modifier checks: does the field exist?
    // The value in the condition determines the expected state:
    //   exists: true → field must be present
    //   exists: false → field must NOT be present (NOTE: this is outside normal
    //                    Sigma spec but some community rules use it)
    // Default behavior (no explicit true/false): field must exist
    let expect_exists = condition.values.first().is_none_or(|v| match v {
        SigmaValue::Boolean(b) => *b,
        SigmaValue::String(s) => {
            let trimmed = s.trim();
            !trimmed.eq_ignore_ascii_case("false") && trimmed != "0"
        }
        SigmaValue::Integer(i) => *i != 0,
        _ => true,
    });

    field_present == expect_exists
}

// ─────────────────────────────────────────────────────────────────────────────
// FieldRef modifier
// ─────────────────────────────────────────────────────────────────────────────

fn compare_fieldref_pair(
    view: &EventView<'_, '_>,
    s_idx: usize,
    r_idx: usize,
    has_contains: bool,
    has_startswith: bool,
    has_endswith: bool,
) -> bool {
    // The referenced value is DATA, not a pattern — wildcards in event
    // values must compare literally, so plain string ops are correct.
    let subject_lower = view.folded_at(s_idx);
    let referenced_lower = view.folded_at(r_idx);
    if has_contains {
        subject_lower.contains(referenced_lower)
    } else if has_startswith {
        subject_lower.starts_with(referenced_lower)
    } else if has_endswith {
        subject_lower.ends_with(referenced_lower)
    } else {
        subject_lower == referenced_lower
    }
}

/// Handle the `fieldref` modifier: the condition value names ANOTHER event
/// field, and the comparison runs between the two event fields' values
/// (Sigma v2 spec). Match-type modifiers apply to the comparison:
///
/// ```yaml
/// Image|fieldref: ParentImage              # Image == ParentImage
/// CommandLine|fieldref|contains: Image     # CommandLine contains Image's value
/// ```
///
/// Missing fields never match: if either the subject field or the referenced
/// field is absent from the event, the condition is false.
fn handle_fieldref_on_view(condition: &FieldCondition, view: &mut EventView<'_, '_>) -> bool {
    if condition.values.is_empty() {
        return false;
    }

    let mut subject_stack = [0usize; 8];
    let mut subject_heap = Vec::new();
    let subject_folded = condition_field_folded(condition);
    let subject_bit = condition
        .field_bit
        .or_else(|| crate::field_mask::field_bit(&subject_folded));
    let subject_indices = view.collect_slot_indices(
        subject_bit,
        &subject_folded,
        &mut subject_stack,
        &mut subject_heap,
    );
    if subject_indices.is_empty() {
        return false;
    }
    for &s_idx in subject_indices {
        view.ensure_folded(s_idx);
    }

    let has_contains = condition.modifiers.contains(&ValueModifier::Contains);
    let has_startswith = condition.modifiers.contains(&ValueModifier::StartsWith);
    let has_endswith = condition.modifiers.contains(&ValueModifier::EndsWith);
    let require_all = condition.require_all || condition.modifiers.contains(&ValueModifier::All);

    // Single referenced field fast path: strictly stack-allocated up to 8 indices.
    if condition.values.len() == 1 {
        let mut ref_stack = [0usize; 8];
        let mut ref_heap = Vec::new();
        let name_lower = fold_key(&condition.values[0].as_str_lossy());
        let ref_bit = crate::field_mask::field_bit(&name_lower);
        let r_indices =
            view.collect_slot_indices(ref_bit, &name_lower, &mut ref_stack, &mut ref_heap);
        if r_indices.is_empty() {
            return false;
        }
        for &r_idx in r_indices {
            view.ensure_folded(r_idx);
        }
        return subject_indices.iter().any(|&s_idx| {
            r_indices.iter().any(|&r_idx| {
                compare_fieldref_pair(
                    view,
                    s_idx,
                    r_idx,
                    has_contains,
                    has_startswith,
                    has_endswith,
                )
            })
        });
    }

    // Multi-value referenced fields: collect into one flat index buffer (reusing
    // one stack buffer for lookups) instead of per-group Vec<Vec<usize>>.
    let mut ref_stack = [0usize; 8];
    let mut ref_heap = Vec::new();
    let mut flat_refs: Vec<usize> = Vec::new();
    let mut group_ranges: Vec<(usize, usize)> = Vec::with_capacity(condition.values.len());
    for value in &condition.values {
        let name_lower = fold_key(&value.as_str_lossy());
        let ref_bit = crate::field_mask::field_bit(&name_lower);
        let r_indices =
            view.collect_slot_indices(ref_bit, &name_lower, &mut ref_stack, &mut ref_heap);
        let start = flat_refs.len();
        flat_refs.extend_from_slice(r_indices);
        let end = flat_refs.len();
        for &r_idx in r_indices {
            view.ensure_folded(r_idx);
        }
        group_ranges.push((start, end));
    }

    subject_indices.iter().any(|&s_idx| {
        if require_all {
            group_ranges.iter().all(|&(start, end)| {
                flat_refs[start..end].iter().any(|&r_idx| {
                    compare_fieldref_pair(
                        view,
                        s_idx,
                        r_idx,
                        has_contains,
                        has_startswith,
                        has_endswith,
                    )
                })
            })
        } else {
            group_ranges.iter().any(|&(start, end)| {
                flat_refs[start..end].iter().any(|&r_idx| {
                    compare_fieldref_pair(
                        view,
                        s_idx,
                        r_idx,
                        has_contains,
                        has_startswith,
                        has_endswith,
                    )
                })
            })
        }
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Value Transformation Pipeline
// ─────────────────────────────────────────────────────────────────────────────

enum TransformItem {
    Null,
    Text(String),
    Bytes(Vec<u8>),
}

/// Encode `s` as UTF-16LE bytes (for `|wide|base64` / `|wide|base64offset`).
fn encode_utf16_le_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len().saturating_mul(2));
    let mut buf = [0u16; 2];
    for ch in s.chars() {
        for &mut unit in ch.encode_utf16(&mut buf) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

/// Widen a Sigma pattern string for standalone `|wide`, interleaving `\x00`
/// while preserving `\*`, `\?`, `\\` escape sequences and `*`/`?` wildcards.
fn wide_string_preserving_escapes(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_mul(2));
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next @ ('*' | '?' | '\\')) = chars.peek().copied() {
                    chars.next();
                    out.push('\\');
                    out.push(next);
                    out.push('\x00');
                } else {
                    out.push('\\');
                    out.push('\x00');
                }
            }
            '*' => {
                // `*` matches any sequence (including empty) across wide chars.
                out.push('*');
            }
            '?' => {
                // `?` matches a single wide char (`<char>\x00`).
                out.push('?');
                out.push('\x00');
            }
            _ => {
                out.push(c);
                out.push('\x00');
            }
        }
    }
    out
}

fn base64_offset_variants(bytes: &[u8]) -> Vec<TransformItem> {
    if bytes.is_empty() {
        return vec![TransformItem::Text(String::new())];
    }
    (0..3usize)
        .filter_map(|offset| {
            let mut padded = Vec::with_capacity(offset + bytes.len());
            padded.resize(offset, b' ');
            padded.extend_from_slice(bytes);
            let encoded = base64_encode_bytes(&padded);

            // Leading trim: chars containing padding bits.
            let skip = (offset * 4).div_ceil(3);
            // Trailing trim: chars whose bits depend on the bytes that follow.
            let tail = match padded.len() % 3 {
                1 => 3,
                2 => 2,
                _ => 0,
            };

            let end = encoded.len().saturating_sub(tail);
            let trimmed = encoded.get(skip..end).unwrap_or("");
            if trimmed.is_empty() {
                None
            } else {
                Some(TransformItem::Text(trimmed.to_string()))
            }
        })
        .collect()
}

fn windash_text_variants(s: &str) -> Vec<TransformItem> {
    const DASH_VARIANTS: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];
    let has_dash = s.contains(DASH_VARIANTS);
    let mut variants = vec![s.to_string()];
    if has_dash {
        for replacement in DASH_VARIANTS {
            let variant = s.replace(DASH_VARIANTS, &replacement.to_string());
            if !variants.contains(&variant) {
                variants.push(variant);
            }
        }
    }
    variants.into_iter().map(TransformItem::Text).collect()
}

fn windash_utf16le_variants(bytes: &[u8]) -> Vec<TransformItem> {
    const DASH_UTF16LE: [[u8; 2]; 5] = [
        [b'-', 0],
        [b'/', 0],
        [0x13, 0x20], // U+2013 en dash
        [0x14, 0x20], // U+2014 em dash
        [0x15, 0x20], // U+2015 horizontal bar
    ];
    let has_dash = bytes
        .chunks_exact(2)
        .any(|c| DASH_UTF16LE.iter().any(|d| d == c));
    let mut variants = vec![bytes.to_owned()];
    if has_dash {
        for replacement in DASH_UTF16LE {
            let mut replaced = bytes.to_owned();
            for chunk in replaced.chunks_exact_mut(2) {
                if DASH_UTF16LE.iter().any(|d| d == chunk) {
                    chunk.copy_from_slice(&replacement);
                }
            }
            if !variants.contains(&replaced) {
                variants.push(replaced);
            }
        }
    }
    variants.into_iter().map(TransformItem::Bytes).collect()
}

fn apply_base64_item(item: TransformItem) -> TransformItem {
    match item {
        TransformItem::Null => TransformItem::Null,
        TransformItem::Text(s) => {
            if s.is_empty() {
                TransformItem::Text(s)
            } else {
                TransformItem::Text(base64_encode_bytes(s.as_bytes()))
            }
        }
        TransformItem::Bytes(b) => {
            if b.is_empty() {
                TransformItem::Text(String::new())
            } else {
                TransformItem::Text(base64_encode_bytes(&b))
            }
        }
    }
}

fn apply_wide_item(item: TransformItem, followed_by_base64: bool) -> TransformItem {
    match item {
        TransformItem::Null => TransformItem::Null,
        TransformItem::Text(s) => {
            if s.is_empty() {
                TransformItem::Text(s)
            } else if followed_by_base64 {
                TransformItem::Bytes(encode_utf16_le_bytes(&s))
            } else {
                TransformItem::Text(wide_string_preserving_escapes(&s))
            }
        }
        TransformItem::Bytes(b) => {
            if b.is_empty() {
                TransformItem::Bytes(b)
            } else {
                TransformItem::Bytes(b.into_iter().flat_map(|byte| [byte, 0]).collect())
            }
        }
    }
}

/// Apply transform modifiers to values BEFORE matching. These modify the values
/// we're searching for, not the event data itself.
///
/// Transform order matters (Sigma spec): `base64offset` → `base64` → `wide` → `windash`.
pub(crate) fn apply_transforms<'a>(
    values: &'a [SigmaValue],
    modifiers: &[ValueModifier],
) -> Cow<'a, [SigmaValue]> {
    if modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::Regex | ValueModifier::FieldRef))
        || !modifiers.iter().any(ValueModifier::is_transform)
    {
        return Cow::Borrowed(values);
    }

    let mut items: Vec<TransformItem> = values
        .iter()
        .map(|v| match v {
            SigmaValue::Null => TransformItem::Null,
            _ => TransformItem::Text(v.as_str_lossy()),
        })
        .collect();

    for (mod_idx, modifier) in modifiers.iter().enumerate() {
        match modifier {
            ValueModifier::Base64 => {
                items = items.into_iter().map(apply_base64_item).collect();
            }
            ValueModifier::Base64Offset => {
                items = items
                    .into_iter()
                    .flat_map(|item| match item {
                        TransformItem::Null => vec![TransformItem::Null],
                        TransformItem::Text(s) => {
                            if s.is_empty() {
                                vec![TransformItem::Text(s)]
                            } else {
                                base64_offset_variants(s.as_bytes())
                            }
                        }
                        TransformItem::Bytes(b) => base64_offset_variants(&b),
                    })
                    .collect();
            }
            ValueModifier::Wide => {
                let followed_by_base64 = modifiers[mod_idx + 1..]
                    .iter()
                    .any(|m| matches!(m, ValueModifier::Base64 | ValueModifier::Base64Offset));
                items = items
                    .into_iter()
                    .map(|item| apply_wide_item(item, followed_by_base64))
                    .collect();
            }
            ValueModifier::Windash => {
                items = items
                    .into_iter()
                    .flat_map(|item| match item {
                        TransformItem::Null => vec![TransformItem::Null],
                        TransformItem::Text(s) => windash_text_variants(&s),
                        TransformItem::Bytes(b) => windash_utf16le_variants(&b),
                    })
                    .collect();
            }
            _ => {}
        }
    }

    let result = items
        .into_iter()
        .map(|item| match item {
            TransformItem::Null => SigmaValue::Null,
            TransformItem::Text(s) => SigmaValue::String(s),
            TransformItem::Bytes(b) => SigmaValue::String(String::from_utf8_lossy(&b).into_owned()),
        })
        .collect();

    Cow::Owned(result)
}

/// Inline base64 encoding over raw bytes (avoids external dependency).
fn base64_encode_bytes(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::with_capacity(bytes.len().div_ceil(3) * 4);

    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        result.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
        result.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);

        if chunk.len() > 1 {
            result.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(ALPHABET[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }

    result
}

// ─────────────────────────────────────────────────────────────────────────────
// Value Matching — Per-modifier logic
// ─────────────────────────────────────────────────────────────────────────────

/// Build a load-time match cache from a case-folded pattern string.
///
/// The input must already be lowercased (`fold_value`) so cached tokens and
/// literals align with the runtime `field_lower` comparison path.
#[must_use]
pub(crate) fn build_value_match_cache(folded: &str) -> ValueMatchCache {
    if let Some(literal) = pattern_literal(folded) {
        let bloom_mask = crate::bloom::compute_needle_bloom256(&literal);
        ValueMatchCache {
            literal: Some(literal),
            tokens: None,
            bloom_mask,
            regex: None,
        }
    } else {
        let tokens = tokenize_pattern(folded);
        let bloom_mask = crate::bloom::compute_tokens_bloom256(&tokens);
        ValueMatchCache {
            literal: None,
            tokens: Some(tokens),
            bloom_mask,
            regex: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchMode {
    WildcardOrExact,
    Contains,
    StartsWith,
    EndsWith,
    Regex,
    Cidr,
    Numeric,
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn compute_match_mode(modifiers: &[ValueModifier]) -> MatchMode {
    for m in modifiers {
        match m {
            ValueModifier::Contains => return MatchMode::Contains,
            ValueModifier::StartsWith => return MatchMode::StartsWith,
            ValueModifier::EndsWith => return MatchMode::EndsWith,
            ValueModifier::Regex => return MatchMode::Regex,
            ValueModifier::Cidr => return MatchMode::Cidr,
            ValueModifier::Gt | ValueModifier::Gte | ValueModifier::Lt | ValueModifier::Lte => {
                return MatchMode::Numeric;
            }
            _ => {}
        }
    }
    MatchMode::WildcardOrExact
}

/// Does a single Sigma value match an event field value, given the modifiers?
///
/// Modifiers change HOW the comparison works:
/// - No modifiers → exact match (with wildcard support)
/// - `contains` → substring match
/// - `startswith` → prefix match
/// - `endswith` → suffix match
/// - `regex` → regex pattern match
/// - `cidr` → CIDR network range match for IP addresses
/// - `gt`/`gte`/`lt`/`lte` → numeric comparison
fn value_matches(
    sigma_value: &SigmaValue,
    sigma_folded: Option<&str>,
    match_cache: Option<&ValueMatchCache>,
    field: FieldInputs<'_>,
    match_mode: MatchMode,
    modifiers: &[ValueModifier],
) -> bool {
    // Null matches empty/missing fields only
    if *sigma_value == SigmaValue::Null {
        return field.raw.is_empty();
    }

    match match_mode {
        MatchMode::Numeric => {
            return try_numeric_comparison(sigma_value, field.raw, modifiers).unwrap_or(false);
        }
        MatchMode::Cidr => {
            let sigma_str = sigma_value.as_str_lossy();
            return cidr_matches(&sigma_str, field.raw);
        }
        MatchMode::Regex => {
            let sigma_str = sigma_value.as_str_lossy();
            return regex_matches(&sigma_str, field.raw, modifiers);
        }
        MatchMode::Contains
        | MatchMode::StartsWith
        | MatchMode::EndsWith
        | MatchMode::WildcardOrExact => {}
    }

    // Base64 / Base64Offset are strictly case-sensitive: compare against `field.raw`
    // and bypass lowercased Bloom masks / folded caches.
    if modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::Base64 | ValueModifier::Base64Offset))
    {
        let sigma_raw: Cow<'_, str> = match sigma_value.as_str() {
            Some(s) => Cow::Borrowed(s),
            None => Cow::Owned(sigma_value.as_str_lossy()),
        };
        return match match_mode {
            MatchMode::Contains => wildcard_contains(&sigma_raw, field.raw, None),
            MatchMode::StartsWith => wildcard_startswith(&sigma_raw, field.raw, None),
            MatchMode::EndsWith => wildcard_endswith(&sigma_raw, field.raw, None),
            _ => {
                if sigma_value.has_wildcards() || sigma_raw.contains('\\') {
                    wildcard_match(&sigma_raw, field.raw, None)
                } else {
                    sigma_raw == field.raw
                }
            }
        };
    }

    // Case-insensitive fields for string matching (Sigma default behavior)
    let sigma_lower_owned;
    let sigma_lower = if let Some(folded) = sigma_folded {
        folded
    } else if let Some(s) = sigma_value.as_str() {
        sigma_lower_owned = s.to_lowercase();
        sigma_lower_owned.as_str()
    } else {
        sigma_lower_owned = sigma_value.as_str_lossy().to_lowercase();
        sigma_lower_owned.as_str()
    };

    // String matching with modifier-determined mode
    match match_mode {
        MatchMode::Contains => value_matches_contains(sigma_lower, match_cache, field),
        MatchMode::StartsWith => value_matches_startswith(sigma_lower, match_cache, field),
        MatchMode::EndsWith => value_matches_endswith(sigma_lower, match_cache, field),
        _ => {
            // Default: full match with wildcard support.
            // Route through the tokenizer whenever the value contains wildcard or
            // escape characters so `\*` / `\\` sequences compare by their unescaped
            // literal form, per the Sigma escaping rules.
            if sigma_value.has_wildcards() || sigma_lower.contains('\\') {
                value_matches_wildcard(sigma_lower, match_cache, field)
            } else {
                if let Some(cache) = match_cache {
                    if !cache.bloom_mask.is_empty() && !cache.bloom_mask.is_subset_of(&field.bloom)
                    {
                        return false;
                    }
                }
                sigma_lower == field.folded
            }
        }
    }
}

fn value_matches_contains(
    sigma_lower: &str,
    match_cache: Option<&ValueMatchCache>,
    field: FieldInputs<'_>,
) -> bool {
    if let Some(cache) = match_cache {
        // Sub-256 bigram bloom filter pre-rejection: 1-cycle bitwise test.
        if !cache.bloom_mask.is_empty() && !cache.bloom_mask.is_subset_of(&field.bloom) {
            return false;
        }
        if let Some(literal) = &cache.literal {
            return field.folded.contains(literal.as_str());
        }
        if let Some(tokens) = &cache.tokens {
            return wildcard_match_wrapped_tokens(tokens, field.folded, field.chars, true, true);
        }
    }
    wildcard_contains(sigma_lower, field.folded, field.chars)
}

fn value_matches_startswith(
    sigma_lower: &str,
    match_cache: Option<&ValueMatchCache>,
    field: FieldInputs<'_>,
) -> bool {
    if let Some(cache) = match_cache {
        if !cache.bloom_mask.is_empty() && !cache.bloom_mask.is_subset_of(&field.bloom) {
            return false;
        }
        if let Some(literal) = &cache.literal {
            return field.folded.starts_with(literal.as_str());
        }
        if let Some(tokens) = &cache.tokens {
            return wildcard_match_wrapped_tokens(tokens, field.folded, field.chars, false, true);
        }
    }
    wildcard_startswith(sigma_lower, field.folded, field.chars)
}

fn value_matches_endswith(
    sigma_lower: &str,
    match_cache: Option<&ValueMatchCache>,
    field: FieldInputs<'_>,
) -> bool {
    if let Some(cache) = match_cache {
        if !cache.bloom_mask.is_empty() && !cache.bloom_mask.is_subset_of(&field.bloom) {
            return false;
        }
        if let Some(literal) = &cache.literal {
            return field.folded.ends_with(literal.as_str());
        }
        if let Some(tokens) = &cache.tokens {
            return wildcard_match_wrapped_tokens(tokens, field.folded, field.chars, true, false);
        }
    }
    wildcard_endswith(sigma_lower, field.folded, field.chars)
}

fn value_matches_wildcard(
    sigma_lower: &str,
    match_cache: Option<&ValueMatchCache>,
    field: FieldInputs<'_>,
) -> bool {
    if let Some(cache) = match_cache {
        if !cache.bloom_mask.is_empty() && !cache.bloom_mask.is_subset_of(&field.bloom) {
            return false;
        }
        if let Some(literal) = &cache.literal {
            return literal == field.folded;
        }
        if let Some(tokens) = &cache.tokens {
            return wildcard_match_tokens(tokens, field.folded, field.chars);
        }
    }
    wildcard_match(sigma_lower, field.folded, field.chars)
}

// ─────────────────────────────────────────────────────────────────────────────
// Wildcard Matching
// ─────────────────────────────────────────────────────────────────────────────
//
// Sigma escaping rules (specification §"Escaping"):
//   `*`  → wildcard: any sequence (including empty)
//   `?`  → wildcard: exactly one character
//   `\*` → literal asterisk
//   `\?` → literal question mark
//   `\\` → literal backslash
//   `\x` (any other char) → plain backslash followed by `x` — single
//         backslashes before non-wildcards need no escaping, so Windows
//         paths like `\cmd.exe` keep their backslash.

/// Tokenize a Sigma pattern, resolving escape sequences per the spec above.
fn tokenize_pattern(pattern: &str) -> Vec<PatToken> {
    let mut tokens = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some('*') => {
                    tokens.push(PatToken::Lit('*'));
                    chars.next();
                }
                Some('?') => {
                    tokens.push(PatToken::Lit('?'));
                    chars.next();
                }
                Some('\\') => {
                    tokens.push(PatToken::Lit('\\'));
                    chars.next();
                }
                // Lone backslash (before a normal char or at end of pattern)
                // is a plain backslash — no escaping required by the spec.
                _ => tokens.push(PatToken::Lit('\\')),
            },
            '*' => tokens.push(PatToken::Star),
            '?' => tokens.push(PatToken::Question),
            _ => tokens.push(PatToken::Lit(c)),
        }
    }
    tokens
}

/// If the pattern contains no active wildcards, return its unescaped literal
/// form (`\*` → `*`, `\\` → `\`). Returns `None` when the pattern has a real
/// `*` or `?` wildcard. Used by the engine for literal fast paths and
/// discriminator / Bloom eligibility.
#[doc(hidden)]
#[must_use]
pub fn pattern_literal(pattern: &str) -> Option<String> {
    let tokens = tokenize_pattern(pattern);
    let mut literal = String::with_capacity(pattern.len());
    for token in tokens {
        match token {
            PatToken::Star | PatToken::Question => return None,
            PatToken::Lit(c) => literal.push(c),
        }
    }
    Some(literal)
}

/// Full wildcard match: `*` matches any sequence, `?` matches single char.
fn wildcard_match(pattern: &str, text: &str, text_chars: Option<&[char]>) -> bool {
    wildcard_match_tokens(&tokenize_pattern(pattern), text, text_chars)
}

fn wildcard_match_tokens(tokens: &[PatToken], text: &str, text_chars: Option<&[char]>) -> bool {
    if let Some(chars) = text_chars {
        return wildcard_match_impl(tokens, chars);
    }
    let owned: Vec<char> = text.chars().collect();
    wildcard_match_impl(tokens, &owned)
}

/// Two-pointer wildcard matching over tokenized patterns.
fn wildcard_match_impl(pattern: &[PatToken], text: &[char]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pat_idx = usize::MAX; // Position of last '*' in pattern
    let mut star_txt_idx = 0usize; // Position in text when we last matched '*'

    let plen = pattern.len();
    let tlen = text.len();

    while ti < tlen {
        if pi < plen
            && (matches!(pattern[pi], PatToken::Question)
                || matches!(pattern[pi], PatToken::Lit(c) if c == text[ti]))
        {
            pi += 1;
            ti += 1;
        } else if pi < plen && pattern[pi] == PatToken::Star {
            star_pat_idx = pi;
            star_txt_idx = ti;
            pi += 1;
            // Don't advance ti — '*' can match zero chars
        } else if star_pat_idx != usize::MAX {
            // Backtrack: the last '*' matches one more char
            pi = star_pat_idx + 1;
            star_txt_idx += 1;
            ti = star_txt_idx;
        } else {
            return false;
        }
    }

    // Consume trailing wildcards
    while pi < plen && pattern[pi] == PatToken::Star {
        pi += 1;
    }

    pi == plen
}

/// Match tokenized pattern against text with implicit `*` anchors.
/// `star_before`/`star_after` add unanchored ends for contains/startswith/endswith.
fn wildcard_match_wrapped(
    pattern: &str,
    text: &str,
    text_chars: Option<&[char]>,
    star_before: bool,
    star_after: bool,
) -> bool {
    // Fast path: pure literal after unescaping → plain substring operations.
    if let Some(literal) = pattern_literal(pattern) {
        return match (star_before, star_after) {
            (true, true) => text.contains(&literal),
            (false, true) => text.starts_with(&literal),
            (true, false) => text.ends_with(&literal),
            (false, false) => text == literal,
        };
    }

    let parsed = tokenize_pattern(pattern);
    wildcard_match_wrapped_tokens(&parsed, text, text_chars, star_before, star_after)
}

fn wildcard_match_wrapped_tokens(
    tokens: &[PatToken],
    text: &str,
    text_chars: Option<&[char]>,
    star_before: bool,
    star_after: bool,
) -> bool {
    let mut stack_tokens = [PatToken::Star; 64];
    let total_len = tokens.len() + usize::from(star_before) + usize::from(star_after);
    if total_len <= 64 {
        let mut idx = 0;
        if star_before {
            stack_tokens[idx] = PatToken::Star;
            idx += 1;
        }
        stack_tokens[idx..idx + tokens.len()].copy_from_slice(tokens);
        idx += tokens.len();
        if star_after {
            stack_tokens[idx] = PatToken::Star;
            idx += 1;
        }
        wildcard_match_tokens(&stack_tokens[..idx], text, text_chars)
    } else {
        let mut wrapped = Vec::with_capacity(total_len);
        if star_before {
            wrapped.push(PatToken::Star);
        }
        wrapped.extend_from_slice(tokens);
        if star_after {
            wrapped.push(PatToken::Star);
        }
        wildcard_match_tokens(&wrapped, text, text_chars)
    }
}

/// Contains with wildcard support in the pattern.
fn wildcard_contains(pattern: &str, text: &str, text_chars: Option<&[char]>) -> bool {
    wildcard_match_wrapped(pattern, text, text_chars, true, true)
}

/// Starts-with with wildcard support.
fn wildcard_startswith(pattern: &str, text: &str, text_chars: Option<&[char]>) -> bool {
    wildcard_match_wrapped(pattern, text, text_chars, false, true)
}

/// Ends-with with wildcard support.
fn wildcard_endswith(pattern: &str, text: &str, text_chars: Option<&[char]>) -> bool {
    wildcard_match_wrapped(pattern, text, text_chars, true, false)
}

// ─────────────────────────────────────────────────────────────────────────────
// CIDR Matching
// ─────────────────────────────────────────────────────────────────────────────

/// Check if an IP address falls within a CIDR range.
/// E.g., does "192.168.1.50" match "192.168.1.0/24"?
fn cidr_matches(cidr: &str, ip_str: &str) -> bool {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return false;
    }

    let network: IpAddr = match parts[0].parse() {
        Ok(ip) => ip,
        Err(_) => return false,
    };
    let prefix_len: u8 = match parts[1].parse() {
        Ok(p) => p,
        Err(_) => return false,
    };

    let target: IpAddr = match ip_str.trim().parse() {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    match (network, target) {
        (IpAddr::V4(net), IpAddr::V4(tgt)) => {
            if prefix_len > 32 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix_len);
            (u32::from(net) & mask) == (u32::from(tgt) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(tgt)) => {
            if prefix_len > 128 {
                return false;
            }
            if prefix_len == 0 {
                return true;
            }
            let net_bits = u128::from(net);
            let tgt_bits = u128::from(tgt);
            let mask = u128::MAX << (128 - prefix_len);
            (net_bits & mask) == (tgt_bits & mask)
        }
        _ => false, // Mismatched IP versions
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Regex Matching
// ─────────────────────────────────────────────────────────────────────────────

/// True when the condition carries `|m` or `|s` regex flag sub-modifiers that
/// change the compiled pattern relative to the plain `|re` default. (`|i` is
/// a no-op: the engine is already case-insensitive by default for `|re`.)
pub(crate) fn has_regex_flag_modifiers(modifiers: &[ValueModifier]) -> bool {
    modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::RegexM | ValueModifier::RegexS))
}

fn has_leading_i_flag(pattern: &str) -> bool {
    let Some(rest) = pattern.strip_prefix("(?") else {
        return false;
    };
    let Some(close) = rest.find(')') else {
        return false;
    };
    let flags_part = &rest[..close];
    !flags_part.is_empty()
        && flags_part
            .bytes()
            .all(|b| matches!(b, b'i' | b'm' | b's' | b'U' | b'x' | b'R' | b'-'))
        && flags_part.contains('i')
}

/// Build the final regex pattern string for a `|re` condition, applying the
/// engine's case-insensitive default plus any `|m`/`|s` flag sub-modifiers.
/// Used by BOTH load-time compilation and match-time cache lookup so the
/// cache key is always the same string.
pub(crate) fn regex_pattern_with_flags(pattern: &str, modifiers: &[ValueModifier]) -> String {
    let mut flags = String::from("i");
    if modifiers.contains(&ValueModifier::RegexM) {
        flags.push('m');
    }
    if modifiers.contains(&ValueModifier::RegexS) {
        flags.push('s');
    }
    // Preserve explicit leading inline flag directives that set/clear `i`
    // (e.g. `(?i)...`, `(?-i)...`, `(?ims)...`) when no extra `|m`/`|s` flags
    // are added, without skipping non-capturing/named groups like `(?:...)` or `(?P<x>...)`.
    if flags == "i" && has_leading_i_flag(pattern) {
        return pattern.to_string();
    }
    format!("(?{flags}){pattern}")
}

/// Match using the `re` modifier — the sigma value is a regex pattern.
/// Case-insensitive by default per Sigma spec; `|m`/`|s` flag sub-modifiers
/// enable multi-line and dot-all modes.
fn regex_matches(pattern: &str, text: &str, modifiers: &[ValueModifier]) -> bool {
    if pattern.len() > crate::engine::MAX_REGEX_PATTERN_BYTES {
        return false;
    }
    let full = regex_pattern_with_flags(pattern, modifiers);
    match regex::RegexBuilder::new(&full)
        .size_limit(crate::engine::MAX_REGEX_SIZE_LIMIT)
        .build()
    {
        Ok(re) => re.is_match(text),
        Err(_) => false, // Invalid or oversized regex → no match (don't crash)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Numeric Comparison
// ─────────────────────────────────────────────────────────────────────────────

/// Try numeric comparison modifiers (gt, gte, lt, lte).
/// Returns None if no numeric modifier is present.
// `*n as f64` in the fallback branch is only reached when `field_value` has
// a decimal component (couldn't parse as i64). Real-world integer fields
// that compare against Sigma Integer values are always < 2^53, so precision
// loss cannot occur on this code path.
// `has_gt`/`has_gte` and `has_lt`/`has_lte` are the natural names for boolean
// modifier flags — renaming them would reduce clarity, not improve it.
#[allow(clippy::cast_precision_loss, clippy::similar_names)]
fn try_numeric_comparison(
    sigma_value: &SigmaValue,
    field_value: &str,
    modifiers: &[ValueModifier],
) -> Option<bool> {
    let has_gt = modifiers.contains(&ValueModifier::Gt);
    let has_gte = modifiers.contains(&ValueModifier::Gte);
    let has_lt = modifiers.contains(&ValueModifier::Lt);
    let has_lte = modifiers.contains(&ValueModifier::Lte);

    if !has_gt && !has_gte && !has_lt && !has_lte {
        return None;
    }

    // Integer precision guard: i64 → f64 loses precision above 2^53
    // (f64 mantissa is 52 bits). When both the Sigma value and field parse
    // as whole integers, compare in the i64 domain to avoid silent rounding.
    let sigma_int_opt = match sigma_value {
        SigmaValue::Integer(n) => Some(*n),
        SigmaValue::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    if let Some(n) = sigma_int_opt {
        if let Ok(field_int) = field_value.trim().parse::<i64>() {
            let result = if has_gt {
                field_int > n
            } else if has_gte {
                field_int >= n
            } else if has_lt {
                field_int < n
            } else {
                field_int <= n
            };
            return Some(result);
        }
    }

    let sigma_num = match sigma_value {
        SigmaValue::Integer(n) => *n as f64,
        SigmaValue::Float(f) => *f,
        SigmaValue::String(s) => s.trim().parse::<f64>().ok()?,
        _ => return Some(false),
    };

    let Ok(field_num) = field_value.trim().parse::<f64>() else {
        return Some(false);
    };

    if !sigma_num.is_finite() || !field_num.is_finite() {
        return Some(false);
    }

    let result = if has_gt {
        field_num > sigma_num
    } else if has_gte {
        field_num >= sigma_num
    } else if has_lt {
        field_num < sigma_num
    } else {
        // has_lte
        field_num <= sigma_num
    };

    Some(result)
}

// ─────────────────────────────────────────────────────────────────────────────
// Cache-aware matching (used by engine.rs for |re rules)
// ─────────────────────────────────────────────────────────────────────────────

/// Evaluate a search identifier against an event using pre-compiled regexes.
///
/// Identical semantics to [`match_identifier`], but `|re` conditions use
/// the compiled [`Regex`] objects from `regex_cache` (keyed by raw pattern
/// string) instead of compiling the pattern fresh on every call.  This is the
/// primary hot path for rules that contain `|re` modifiers.
#[must_use]
pub fn match_identifier_with_cache<S1: BuildHasher, S2: BuildHasher>(
    identifier: &SearchIdentifier,
    event: &HashMap<String, String, S1>,
    regex_cache: &HashMap<String, Regex, S2>,
) -> bool {
    let mut view = EventView::from_map(event);
    match_identifier_with_cache_on_view(identifier, &mut view, regex_cache)
}

#[must_use]
pub(crate) fn match_identifier_with_cache_on_view<S2: BuildHasher>(
    identifier: &SearchIdentifier,
    view: &mut EventView<'_, '_>,
    regex_cache: &HashMap<String, Regex, S2>,
) -> bool {
    identifier.groups.iter().any(|group| {
        group
            .conditions
            .iter()
            .all(|cond| match_field_condition_impl(cond, view, Some(regex_cache)))
    })
}

fn condition_field_folded(condition: &FieldCondition) -> Cow<'_, str> {
    if condition.field_folded.is_empty() {
        Cow::Owned(fold_key(&condition.field))
    } else {
        Cow::Borrowed(condition.field_folded.as_str())
    }
}
