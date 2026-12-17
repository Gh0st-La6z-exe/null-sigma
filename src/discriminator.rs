// =============================================================================
// Sigma Rule Engine — Primary Discriminator Index (Binary Basename)
// =============================================================================
// In process event telemetry (Sysmon EID 1, Windows Security 4688, Linux auditd),
// detection rules overwhelmingly filter on the process image or binary name
// (Image, OriginalFileName).
//
// This module extracts the target binary basename from rules that strictly
// require it, enabling O(1) inverted dispatch: when an event for "chrome.exe"
// arrives, rules requiring "powershell.exe" or "cmd.exe" are never evaluated.
// =============================================================================

use crate::bloom::Bloom256;
use crate::condition::ConditionNode;
use crate::matcher::pattern_literal;
use crate::types::{SearchIdentifier, ValueModifier};
use std::collections::HashMap;

/// Extract a literal binary basename from a Sigma field pattern and its modifiers, if valid.
///
/// Rules:
/// - Only exact match (no modifier) or `|endswith` can constrain the basename.
/// - `|contains` and `|startswith` match arbitrary substrings/prefixes (e.g. directory names)
///   and cannot soundly constrain the file basename.
/// - The extracted basename must not contain active wildcards (`*` or `?`).
#[doc(hidden)]
#[must_use]
pub fn extract_image_basename(val: &str, modifiers: &[ValueModifier]) -> Option<String> {
    // Only exact or endswith matching can anchor the final path component.
    let is_endswith = modifiers.contains(&ValueModifier::EndsWith);
    let has_unsupported_modifier = modifiers.iter().any(|m| {
        m.is_transform()
            || matches!(
                m,
                ValueModifier::Contains
                    | ValueModifier::StartsWith
                    | ValueModifier::Regex
                    | ValueModifier::Cidr
                    | ValueModifier::FieldRef
                    | ValueModifier::Exists
                    | ValueModifier::Gt
                    | ValueModifier::Gte
                    | ValueModifier::Lt
                    | ValueModifier::Lte
            )
    });

    if has_unsupported_modifier {
        return None;
    }

    let s = val.trim();
    if s.is_empty() {
        return None;
    }

    // Find the last path separator (`\` or `/`).
    let component = if let Some(pos) = s.rfind(['\\', '/']) {
        let rest = &s[pos + 1..];
        if rest.is_empty() {
            return None; // Trailing slash, e.g. "C:\dir\"
        }
        rest
    } else {
        // No separator: valid ONLY for exact match (`is_endswith == false`).
        // `Image|endswith: 'cmd.exe'` (without a leading `\` or `/`) matches
        // `mycmd.exe`, whose basename is `mycmd.exe`, not `cmd.exe`.
        if is_endswith {
            return None;
        }
        s
    };

    // Ensure the final component has NO active wildcards and unescape any `\*` or `\?`.
    let literal = pattern_literal(component)?;
    let folded = literal.to_lowercase();
    if folded.is_empty() {
        None
    } else {
        Some(folded)
    }
}

/// Parse a Sigma `EventID` string as an unsigned `u32` from ASCII digits.
///
/// Trims surrounding whitespace and handles arbitrary leading zeros while
/// rejecting signs (`+`/`-`) and non-digit characters so rule indexing and
/// event evaluation normalize identically.
#[must_use]
pub(crate) fn parse_event_id(s: &str) -> Option<u32> {
    let bytes = s.trim().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

/// Extract a literal `EventID` integer from a Sigma field pattern and its modifiers.
#[doc(hidden)]
#[must_use]
pub fn extract_event_id(val: &str, modifiers: &[ValueModifier]) -> Option<u32> {
    if !modifiers.is_empty() {
        return None;
    }
    parse_event_id(val)
}

/// Extract a literal pipe name from a Sigma field pattern and its modifiers.
#[doc(hidden)]
#[must_use]
pub fn extract_pipe_name(val: &str, modifiers: &[ValueModifier]) -> Option<String> {
    extract_image_basename(val, modifiers)
}

/// Extract an unescaped, trimmed, Unicode-lowercased literal from a Sigma value.
fn extract_folded_literal(val: &str) -> Option<String> {
    let literal = pattern_literal(val.trim())?;
    let folded = literal.trim().to_lowercase();
    if folded.is_empty() {
        None
    } else {
        Some(folded)
    }
}

/// Extract a literal DNS query name from a Sigma field pattern and its modifiers.
#[doc(hidden)]
#[must_use]
pub fn extract_query_name(val: &str, modifiers: &[ValueModifier]) -> Option<String> {
    // Only exact literal match can soundly constrain the full QueryName key:
    // substring/prefix/suffix/regex/cidr/numeric/transform/fieldref/exists rules
    // match values whose full lowercased QueryName is not equal to `val`.
    if !modifiers.is_empty() {
        return None;
    }
    extract_folded_literal(val)
}

/// Map `f` across every value in `cond`, returning `None` if `cond.values` is empty
/// or any value fails extraction.
fn extract_all_values<T, F>(cond: &crate::types::FieldCondition, mut f: F) -> Option<Vec<T>>
where
    F: FnMut(&str) -> Option<T>,
{
    if cond.values.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(cond.values.len());
    for val in &cond.values {
        let s = val.as_str_lossy();
        out.push(f(&s)?);
    }
    Some(out)
}

/// For each identifier, extract the union of discriminator sets required across all its OR-groups.
///
/// An identifier is constrained (`Some(vals)`) iff EVERY non-empty group contains at least one
/// condition whose extracted values are all valid.
fn collect_ident_discriminators<T: Ord + Clone, F>(
    identifiers: &[SearchIdentifier],
    extract_cond: F,
) -> Vec<Option<Vec<T>>>
where
    F: Fn(&crate::types::FieldCondition) -> Option<Vec<T>>,
{
    let mut ident_values: Vec<Option<Vec<T>>> = Vec::with_capacity(identifiers.len());

    for ident in identifiers {
        if ident.groups.is_empty() {
            ident_values.push(None);
            continue;
        }

        let mut group_allowed_sets: Vec<Vec<T>> = Vec::with_capacity(ident.groups.len());
        let mut all_groups_have_cond = true;

        for group in &ident.groups {
            let mut group_values: Vec<T> = Vec::new();
            let mut group_has_cond = false;

            for cond in &group.conditions {
                if let Some(lits) = extract_cond(cond) {
                    if !lits.is_empty() {
                        group_has_cond = true;
                        group_values.extend(lits);
                    }
                }
            }

            if group_has_cond {
                group_values.sort_unstable();
                group_values.dedup();
                group_allowed_sets.push(group_values);
            } else {
                all_groups_have_cond = false;
                break;
            }
        }

        if all_groups_have_cond && !group_allowed_sets.is_empty() {
            let mut union_values = Vec::new();
            for g_set in group_allowed_sets {
                union_values.extend(g_set);
            }
            union_values.sort_unstable();
            union_values.dedup();
            ident_values.push(Some(union_values));
        } else {
            ident_values.push(None);
        }
    }

    ident_values
}

/// Choose a sound hitting set of discriminators from `ident_values`.
///
/// A subset `S` of constrained identifiers is sound iff every satisfying truth
/// assignment of `conditions` sets at least one identifier in `S` to `true`,
/// without assuming single-value mutual exclusion across distinct identifiers or
/// multi-field / multi-value events.
fn select_sound_discriminators<T: Ord + Clone, F>(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
    ident_values: &[Option<Vec<T>>],
    ident_rank: F,
) -> Option<Vec<T>>
where
    F: Fn(&[T]) -> u8,
{
    const MAX_UNCONSTRAINED: usize = 12;
    if identifiers.is_empty() || identifiers.len() > MAX_UNCONSTRAINED {
        return None;
    }

    let mut constrained_indices = Vec::new();
    let mut unconstrained_indices = Vec::new();
    for (idx, vals) in ident_values.iter().enumerate() {
        if vals.as_ref().is_some_and(|v| !v.is_empty()) {
            constrained_indices.push(idx);
        } else {
            unconstrained_indices.push(idx);
        }
    }
    if constrained_indices.is_empty() {
        return None;
    }

    let mut results: HashMap<String, bool> = identifiers
        .iter()
        .map(|ident| (ident.name.clone(), false))
        .collect();

    let num_unconstrained = 1u32 << unconstrained_indices.len();
    let eval_with_unconstrained = |results: &mut HashMap<String, bool>| -> bool {
        for u_mask in 0..num_unconstrained {
            for (bit, &idx) in unconstrained_indices.iter().enumerate() {
                *results
                    .get_mut(&identifiers[idx].name)
                    .expect("name present") = (u_mask >> bit) & 1 == 1;
            }
            if conditions.iter().any(|cond| cond.evaluate(results)) {
                return true;
            }
        }
        false
    };

    // Verify that the rule CANNOT fire when ALL constrained identifiers are false.
    if eval_with_unconstrained(&mut results) {
        return None;
    }

    // Collect minimal constrained subsets that allow the rule to fire.
    // Iterating in increasing integer order guarantees every strict subset is tested first.
    let num_constrained = 1u32 << constrained_indices.len();
    let mut minimal_clauses: Vec<u32> = Vec::new();
    for c_mask in 1..num_constrained {
        if minimal_clauses.iter().copied().any(|k| (k & c_mask) == k) {
            continue;
        }
        for (bit, &idx) in constrained_indices.iter().enumerate() {
            *results
                .get_mut(&identifiers[idx].name)
                .expect("name present") = (c_mask >> bit) & 1 == 1;
        }
        if eval_with_unconstrained(&mut results) {
            minimal_clauses.push(c_mask);
        }
    }

    if minimal_clauses.is_empty() {
        return None;
    }

    let selected_mask = hit_minimal_clauses(
        &minimal_clauses,
        &constrained_indices,
        ident_values,
        ident_rank,
    );

    let mut valid_values = Vec::new();
    for (bit, &idx) in constrained_indices.iter().enumerate() {
        if (selected_mask & (1u32 << bit)) != 0 {
            if let Some(vals) = &ident_values[idx] {
                valid_values.extend(vals.iter().cloned());
            }
        }
    }
    valid_values.sort_unstable();
    valid_values.dedup();

    if valid_values.is_empty() || valid_values.len() > 64 {
        None
    } else {
        Some(valid_values)
    }
}

/// Force mandatory unit-clause identifiers first, then greedily hit remaining clauses.
fn hit_minimal_clauses<T, F>(
    minimal_clauses: &[u32],
    constrained_indices: &[usize],
    ident_values: &[Option<Vec<T>>],
    ident_rank: F,
) -> u32
where
    F: Fn(&[T]) -> u8,
{
    let mut selected_mask = 0u32;
    for &clause in minimal_clauses {
        if clause.is_power_of_two() {
            selected_mask |= clause;
        }
    }

    loop {
        let mut best_bit: Option<usize> = None;
        let mut best_key: Option<(u8, std::cmp::Reverse<usize>, usize)> = None;

        for (bit, &idx) in constrained_indices.iter().enumerate() {
            if (selected_mask & (1u32 << bit)) != 0 {
                continue;
            }
            let hits = minimal_clauses
                .iter()
                .filter(|&&clause| (selected_mask & clause) == 0 && (clause & (1u32 << bit)) != 0)
                .count();
            if hits == 0 {
                continue;
            }
            let vals = ident_values[idx].as_ref().expect("constrained");
            let key = (ident_rank(vals), std::cmp::Reverse(hits), vals.len());
            if best_key.is_none_or(|cur| key < cur) {
                best_key = Some(key);
                best_bit = Some(bit);
            }
        }

        match best_bit {
            Some(bit) => selected_mask |= 1u32 << bit,
            None => break,
        }
    }

    selected_mask
}

/// Helper to compute required discriminators for a specific set of field names.
fn compute_rule_discriminators_custom<T: Ord + Clone>(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
    field_names: &[&str],
    extract_fn: &dyn Fn(&str, &[ValueModifier]) -> Option<T>,
) -> Option<Vec<T>> {
    let ident_values = collect_ident_discriminators(identifiers, |cond| {
        if !field_names.contains(&cond.field_folded.as_str())
            || cond.modifiers.contains(&ValueModifier::Exists)
        {
            return None;
        }
        extract_all_values(cond, |s| extract_fn(s, &cond.modifiers))
    });

    select_sound_discriminators(conditions, identifiers, &ident_values, |_| 0)
}

/// Compute the set of binary basenames strictly required for this rule to fire.
pub(crate) fn compute_rule_image_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["image", "originalfilename", "original_file_name"],
        &extract_image_basename,
    )
}

/// Compute the set of parent process binary basenames strictly required for this rule to fire.
pub(crate) fn compute_rule_parent_image_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["parentimage", "parent_image"],
        &extract_image_basename,
    )
}

/// Compute the set of loaded image basenames strictly required for this rule to fire.
pub(crate) fn compute_rule_image_loaded_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["imageloaded", "image_loaded"],
        &extract_image_basename,
    )
}

/// Compute the set of `EventID` values strictly required for this rule to fire.
pub(crate) fn compute_rule_event_id_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<u32>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["eventid", "event_id"],
        &extract_event_id,
    )
}

/// Compute the set of `PipeName` basenames strictly required for this rule to fire.
pub(crate) fn compute_rule_pipe_name_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["pipename", "pipe_name"],
        &extract_pipe_name,
    )
}

/// Compute the set of `QueryName` values strictly required for this rule to fire.
pub(crate) fn compute_rule_query_name_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["queryname", "query_name"],
        &extract_query_name,
    )
}

/// Compute the set of target filename basenames strictly required for this rule to fire.
pub(crate) fn compute_rule_target_filename_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &["targetfilename", "target_filename"],
        &extract_image_basename,
    )
}

/// Compute the set of binary basenames required across ANY process field (`Image`, `OriginalFileName`, or `ParentImage`).
pub(crate) fn compute_rule_process_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<String>> {
    compute_rule_discriminators_custom(
        conditions,
        identifiers,
        &[
            "image",
            "originalfilename",
            "original_file_name",
            "parentimage",
            "parent_image",
        ],
        &extract_image_basename,
    )
}

/// A target field key extracted from a multi-field process or metadata disjunction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum MultiFieldDiscriminator {
    Image(String),
    ParentImage(String),
    Description(String),
    Product(String),
    Company(String),
}

fn extract_multi_field_cond(
    cond: &crate::types::FieldCondition,
) -> Option<Vec<MultiFieldDiscriminator>> {
    if cond.modifiers.contains(&ValueModifier::Exists) {
        return None;
    }
    match cond.field_folded.as_str() {
        "image" | "originalfilename" | "original_file_name" => extract_all_values(cond, |s| {
            extract_image_basename(s, &cond.modifiers).map(MultiFieldDiscriminator::Image)
        }),
        "parentimage" | "parent_image" => extract_all_values(cond, |s| {
            extract_image_basename(s, &cond.modifiers).map(MultiFieldDiscriminator::ParentImage)
        }),
        "description" if cond.modifiers.is_empty() => extract_all_values(cond, |s| {
            extract_folded_literal(s).map(MultiFieldDiscriminator::Description)
        }),
        "product" if cond.modifiers.is_empty() => extract_all_values(cond, |s| {
            extract_folded_literal(s).map(MultiFieldDiscriminator::Product)
        }),
        "company" if cond.modifiers.is_empty() => extract_all_values(cond, |s| {
            extract_folded_literal(s).map(MultiFieldDiscriminator::Company)
        }),
        _ => None,
    }
}

fn multi_field_selectivity_rank(discs: &[MultiFieldDiscriminator]) -> u8 {
    discs
        .iter()
        .map(|d| match d {
            MultiFieldDiscriminator::Image(_) => 0,
            MultiFieldDiscriminator::ParentImage(_) => 1,
            MultiFieldDiscriminator::Description(_) => 2,
            MultiFieldDiscriminator::Product(_) => 3,
            MultiFieldDiscriminator::Company(_) => 4,
        })
        .max()
        .unwrap_or(4)
}

/// Compute required discriminators across process and PE metadata fields.
///
/// Handles rules specifying OR-groups across multiple fields (e.g. `selection_img: [- Image: '...', - Description: '...', - OriginalFileName: '...']`).
pub(crate) fn compute_rule_multi_field_discriminators(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Option<Vec<MultiFieldDiscriminator>> {
    let ident_discriminators = collect_ident_discriminators(identifiers, extract_multi_field_cond);
    select_sound_discriminators(
        conditions,
        identifiers,
        &ident_discriminators,
        multi_field_selectivity_rank,
    )
}

/// Find indices of search identifiers that are strictly necessary for the rule to fire.
///
/// An identifier is mandatory if pinning it to `false` prevents the rule's conditions
/// from evaluating to `true` under ANY boolean assignment of the other identifiers.
pub(crate) fn find_mandatory_identifiers(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Vec<usize> {
    const MAX_IDENTS: usize = 12;
    if identifiers.is_empty() || identifiers.len() > MAX_IDENTS {
        return Vec::new();
    }

    if identifiers.len() == 1 {
        let mut results = HashMap::new();
        results.insert(identifiers[0].name.clone(), false);
        if !conditions.iter().any(|cond| cond.evaluate(&results)) {
            return vec![0];
        }
        return Vec::new();
    }

    let mut mandatory = Vec::new();
    let n = identifiers.len();
    let num_assignments = 1usize << (n - 1);

    for (target_idx, target_id) in identifiers.iter().enumerate() {
        let other_idents: Vec<&str> = identifiers
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != target_idx)
            .map(|(_, id)| id.name.as_str())
            .collect();

        let mut results: HashMap<String, bool> = identifiers
            .iter()
            .map(|id| (id.name.clone(), false))
            .collect();

        let mut can_fire_when_false = false;
        for assignment in 0..num_assignments {
            *results.get_mut(&target_id.name).expect("present") = false;
            for (bit, name) in other_idents.iter().enumerate() {
                *results.get_mut(*name).expect("present") = (assignment >> bit) & 1 == 1;
            }
            if conditions.iter().any(|cond| cond.evaluate(&results)) {
                can_fire_when_false = true;
                break;
            }
        }

        if !can_fire_when_false {
            mandatory.push(target_idx);
        }
    }

    mandatory
}

fn get_cond_value_bloom(cond: &crate::types::FieldCondition, idx: usize) -> Bloom256 {
    if idx < cond.values_match_cache.len() {
        cond.values_match_cache[idx].bloom_mask
    } else {
        let s = cond.values[idx].as_str_lossy().to_lowercase();
        crate::matcher::build_value_match_cache(&s).bloom_mask
    }
}

fn compute_cond_value_bloom(
    cond: &crate::types::FieldCondition,
    idx: usize,
    val: &crate::types::SigmaValue,
) -> Bloom256 {
    if cond.has_transforms
        || !cond
            .values_match_cache
            .get(idx)
            .is_some_and(crate::types::ValueMatchCache::is_populated)
    {
        let s = val.as_str_lossy().to_lowercase();
        crate::matcher::build_value_match_cache(&s).bloom_mask
    } else {
        get_cond_value_bloom(cond, idx)
    }
}

struct ConditionBloomSummary {
    mandatory: Bloom256,
    any_blooms: Option<Vec<Bloom256>>,
    is_all: bool,
    single_value: bool,
}

fn compute_condition_bloom_summary(cond: &crate::types::FieldCondition) -> ConditionBloomSummary {
    let is_all = cond.require_all || cond.modifiers.contains(&ValueModifier::All);
    let has_expanding_transform = cond
        .modifiers
        .iter()
        .any(|m| matches!(m, ValueModifier::Windash | ValueModifier::Base64Offset));

    if is_all && cond.has_transforms && has_expanding_transform {
        // Expanding transforms under `|all` OR variants within each original item
        // and AND across original items: intersect per-item variants, then union.
        let mut mandatory = Bloom256::ZERO;
        for orig_val in &cond.values {
            let variants =
                crate::matcher::apply_transforms(std::slice::from_ref(orig_val), &cond.modifiers);
            let mut item_intersect: Option<Bloom256> = None;
            for (v_idx, val) in variants.iter().enumerate() {
                let b = compute_cond_value_bloom(cond, v_idx, val);
                if b.is_empty() {
                    item_intersect = Some(Bloom256::ZERO);
                    break;
                }
                item_intersect = Some(match item_intersect {
                    None => b,
                    Some(prev) => prev.intersect(&b),
                });
            }
            if let Some(ib) = item_intersect {
                if !ib.is_empty() {
                    mandatory = mandatory.union(&ib);
                }
            }
        }
        return ConditionBloomSummary {
            mandatory,
            any_blooms: None,
            is_all: true,
            single_value: false,
        };
    }

    let transformed_values = if cond.has_transforms {
        crate::matcher::apply_transforms(&cond.values, &cond.modifiers)
    } else {
        std::borrow::Cow::Borrowed(&cond.values[..])
    };

    if is_all {
        let mut mandatory = Bloom256::ZERO;
        for (v_idx, val) in transformed_values.iter().enumerate() {
            let b = compute_cond_value_bloom(cond, v_idx, val);
            if !b.is_empty() {
                mandatory = mandatory.union(&b);
            }
        }
        ConditionBloomSummary {
            mandatory,
            any_blooms: None,
            is_all: true,
            single_value: false,
        }
    } else {
        let single_value = transformed_values.len() == 1;
        let mut intersect: Option<Bloom256> = None;
        let mut all_have_blooms = !transformed_values.is_empty();
        let mut blooms = Vec::with_capacity(transformed_values.len());
        for (v_idx, val) in transformed_values.iter().enumerate() {
            let b = compute_cond_value_bloom(cond, v_idx, val);
            if b.is_empty() {
                all_have_blooms = false;
            } else {
                blooms.push(b);
            }
            intersect = Some(match intersect {
                None => b,
                Some(prev) => prev.intersect(&b),
            });
        }
        let any_blooms = if !single_value && all_have_blooms && blooms.len() <= 256 {
            Some(blooms)
        } else {
            None
        };
        ConditionBloomSummary {
            mandatory: intersect.unwrap_or(Bloom256::ZERO),
            any_blooms,
            is_all: false,
            single_value,
        }
    }
}

/// Syntactic polarity of a search identifier across a rule's condition ASTs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentPolarity {
    Unused,
    PositiveOnly,
    NegativeOnly,
    Mixed,
}

impl IdentPolarity {
    fn observe(self, negated: bool) -> Self {
        match (self, negated) {
            (Self::Unused | Self::PositiveOnly, false) => Self::PositiveOnly,
            (Self::Unused | Self::NegativeOnly, true) => Self::NegativeOnly,
            _ => Self::Mixed,
        }
    }

    /// True if the identifier can positively enable the rule (positive or mixed polarity).
    /// Strictly negative identifiers are anti-monotonic: pinning them to `false` is
    /// maximally permissive when checking rule feasibility.
    fn may_enable_rule(self) -> bool {
        matches!(self, Self::PositiveOnly | Self::Mixed)
    }
}

fn compute_ident_polarities(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> Vec<IdentPolarity> {
    fn walk(node: &ConditionNode, negated: bool, map: &mut HashMap<&str, IdentPolarity>) {
        match node {
            ConditionNode::Identifier(name) => {
                if let Some(pol) = map.get_mut(name.as_str()) {
                    *pol = pol.observe(negated);
                }
            }
            ConditionNode::And(l, r) | ConditionNode::Or(l, r) => {
                walk(l, negated, map);
                walk(r, negated, map);
            }
            ConditionNode::Not(inner) => {
                walk(inner, !negated, map);
            }
            ConditionNode::OneOf { identifiers, .. } => {
                for name in identifiers {
                    if let Some(pol) = map.get_mut(name.as_str()) {
                        *pol = pol.observe(negated);
                    }
                }
            }
        }
    }

    let mut map: HashMap<&str, IdentPolarity> = identifiers
        .iter()
        .map(|id| (id.name.as_str(), IdentPolarity::Unused))
        .collect();
    for cond in conditions {
        walk(cond, false, &mut map);
    }
    identifiers.iter().map(|id| map[id.name.as_str()]).collect()
}

/// Compute the mandatory 256-bit rolling bigram bloom filter (`Bloom256`) for an identifier on a field.
///
/// Returns `Bloom256::ZERO` if the identifier does not soundly require bigrams on this field.
#[allow(clippy::too_many_lines)]
pub(crate) fn compute_ident_bloom(ident: &SearchIdentifier, field_folded: &str) -> Bloom256 {
    if ident.groups.is_empty() {
        return Bloom256::ZERO;
    }

    let target_bit = crate::field_mask::field_bit(field_folded);
    let mut group_blooms: Vec<Bloom256> = Vec::with_capacity(ident.groups.len());

    for group in &ident.groups {
        let mut g_bloom = Bloom256::ZERO;
        let mut group_has_field = false;

        for cond in &group.conditions {
            let field_matches = cond.field_folded == field_folded
                || target_bit
                    .is_some_and(|tb| crate::field_mask::field_bit(&cond.field_folded) == Some(tb));
            if !field_matches {
                continue;
            }

            // Exists, FieldRef, Wide, CIDR, numeric, and absent-null modifiers do not constrain ASCII literal substrings
            if cond.modifiers.contains(&ValueModifier::Exists)
                || cond.modifiers.contains(&ValueModifier::FieldRef)
                || cond.modifiers.contains(&ValueModifier::Wide)
                || cond.modifiers.contains(&ValueModifier::Cidr)
                || cond.modifiers.contains(&ValueModifier::Gt)
                || cond.modifiers.contains(&ValueModifier::Gte)
                || cond.modifiers.contains(&ValueModifier::Lt)
                || cond.modifiers.contains(&ValueModifier::Lte)
                || crate::matcher::allows_null_on_absent(cond)
            {
                continue;
            }

            if cond.modifiers.contains(&ValueModifier::Regex)
                && !cond.modifiers.iter().any(ValueModifier::is_transform)
            {
                if cond.values.len() == 1 {
                    let pat = cond.values[0].as_str_lossy();
                    if let Some(b) = extract_regex_mandatory_bloom(&pat) {
                        g_bloom = g_bloom.union(&b);
                        group_has_field = true;
                    }
                } else if !cond.values.is_empty() {
                    let mut intersect: Option<Bloom256> = None;
                    for val in &cond.values {
                        let pat = val.as_str_lossy();
                        if let Some(b) = extract_regex_mandatory_bloom(&pat) {
                            intersect = Some(match intersect {
                                None => b,
                                Some(prev) => prev.intersect(&b),
                            });
                        } else {
                            intersect = None;
                            break;
                        }
                    }
                    if let Some(ib) = intersect {
                        if !ib.is_empty() {
                            g_bloom = g_bloom.union(&ib);
                            group_has_field = true;
                        }
                    }
                }
                continue;
            }

            let summary = compute_condition_bloom_summary(cond);
            if !summary.mandatory.is_empty() {
                group_has_field = true;
                g_bloom = g_bloom.union(&summary.mandatory);
            }
        }

        if group_has_field && !g_bloom.is_empty() {
            group_blooms.push(g_bloom);
        } else {
            return Bloom256::ZERO;
        }
    }

    let mut total_bloom: Option<Bloom256> = None;
    for gb in group_blooms {
        total_bloom = Some(match total_bloom {
            None => gb,
            Some(prev) => prev.intersect(&gb),
        });
    }

    total_bloom.unwrap_or(Bloom256::ZERO)
}

/// Compute a mandatory needle bloom filter for a rule.
///
/// Checks canonical fields in order of selectivity (`CommandLine`, `ParentCommandLine`, `Description`, `Image`).
/// Returns `(bloom_field_bit, bloom)` where `bloom_field_bit` is the canonical slot index (0..64)
/// or `255` if no mandatory bloom filter could be soundly computed.
pub(crate) fn compute_rule_mandatory_bloom(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> (u8, Bloom256) {
    const TARGET_FIELDS: [(&str, u8); 11] = [
        ("commandline", 0),
        ("parentcommandline", 3),
        ("targetobject", 19),
        ("scriptblocktext", 29),
        ("targetfilename", 18),
        ("imageloaded", 39),
        ("description", 16),
        ("queryname", 27),
        ("pipename", 28),
        ("details", 20),
        ("image", 1),
    ];

    let mandatory_idents = find_mandatory_identifiers(conditions, identifiers);
    if !mandatory_idents.is_empty() {
        for &(field_name, bit) in &TARGET_FIELDS {
            let mut field_bloom = Bloom256::ZERO;
            for &idx in &mandatory_idents {
                let b = compute_ident_bloom(&identifiers[idx], field_name);
                if !b.is_empty() {
                    field_bloom = field_bloom.union(&b);
                }
            }
            if !field_bloom.is_empty() {
                return (bit, field_bloom);
            }
        }
    }

    // Disjunctive branch intersection:
    // If no single identifier is mandatory (e.g. `1 of selection*` or `selection_1 or selection_2`),
    // check all identifiers that can positively enable the rule (regardless of identifier name
    // prefix such as `filter*`), pinning strictly negative identifiers to `false` (sound by anti-monotonicity).
    let polarities = compute_ident_polarities(conditions, identifiers);
    let positive_indices: Vec<usize> = polarities
        .iter()
        .enumerate()
        .filter_map(|(idx, pol)| pol.may_enable_rule().then_some(idx))
        .collect();

    if !positive_indices.is_empty() {
        let results: HashMap<String, bool> = identifiers
            .iter()
            .map(|id| (id.name.clone(), false))
            .collect();

        // Soundness check: with all positive/mixed identifiers set to false and strictly
        // negative identifiers at their maximally permissive value (false), the rule cannot fire.
        if !conditions.iter().any(|cond| cond.evaluate(&results)) {
            for &(field_name, bit) in &TARGET_FIELDS {
                let mut disj_bloom: Option<Bloom256> = None;
                let mut all_branches_have_field = true;

                for &idx in &positive_indices {
                    let b = compute_ident_bloom(&identifiers[idx], field_name);
                    if b.is_empty() {
                        all_branches_have_field = false;
                        break;
                    }
                    disj_bloom = Some(match disj_bloom {
                        None => b,
                        Some(prev) => prev.intersect(&b),
                    });
                }

                if all_branches_have_field {
                    if let Some(b) = disj_bloom {
                        if !b.is_empty() {
                            return (bit, b);
                        }
                    }
                }
            }
        }
    }

    (255, Bloom256::ZERO)
}

/// Extract a sound mandatory 256-bit `Bloom256` filter for unquantified literals in a regex pattern.
#[doc(hidden)]
#[must_use]
pub fn extract_regex_mandatory_bloom(pat: &str) -> Option<Bloom256> {
    use regex_syntax::ast::parse::Parser;
    use regex_syntax::ast::Ast;

    fn walk_concat(asts: &[Ast]) -> Bloom256 {
        let mut cur_run = String::new();
        let mut union_bloom = Bloom256::ZERO;

        for ast in asts {
            match ast {
                Ast::Literal(lit) if lit.c.is_ascii() => {
                    cur_run.push(lit.c);
                }
                _ => {
                    if cur_run.len() >= 2 {
                        let b = crate::bloom::compute_bloom256(&cur_run);
                        union_bloom = union_bloom.union(&b);
                    }
                    cur_run.clear();

                    if let Ast::Group(group) = ast {
                        let gb = walk_ast(&group.ast);
                        if !gb.is_empty() {
                            union_bloom = union_bloom.union(&gb);
                        }
                    }
                }
            }
        }

        if cur_run.len() >= 2 {
            let b = crate::bloom::compute_bloom256(&cur_run);
            union_bloom = union_bloom.union(&b);
        }

        union_bloom
    }

    fn walk_ast(ast: &Ast) -> Bloom256 {
        match ast {
            Ast::Concat(concat) => walk_concat(&concat.asts),
            Ast::Group(group) => walk_ast(&group.ast),
            Ast::Alternation(alt) => {
                let mut intersect: Option<Bloom256> = None;
                for branch in &alt.asts {
                    let b = walk_ast(branch);
                    if b.is_empty() {
                        return Bloom256::ZERO;
                    }
                    intersect = Some(match intersect {
                        None => b,
                        Some(prev) => prev.intersect(&b),
                    });
                }
                intersect.unwrap_or(Bloom256::ZERO)
            }
            // Single characters (0 bigrams regardless of UTF-8 byte width) and unsupported nodes.
            _ => Bloom256::ZERO,
        }
    }

    let ast = Parser::new().parse(pat).ok()?;
    let b = walk_ast(&ast);
    if b.is_empty() {
        None
    } else {
        Some(b)
    }
}

/// Check if a field condition strictly requires non-ASCII characters after case folding.
fn cond_requires_non_ascii(cond: &crate::types::FieldCondition) -> bool {
    if cond.values.is_empty()
        || cond.modifiers.iter().any(|m| {
            m.is_transform()
                || matches!(
                    m,
                    ValueModifier::Exists
                        | ValueModifier::FieldRef
                        | ValueModifier::Regex
                        | ValueModifier::Cidr
                        | ValueModifier::Gt
                        | ValueModifier::Gte
                        | ValueModifier::Lt
                        | ValueModifier::Lte
                )
        })
    {
        return false;
    }
    cond.values.iter().all(|v| {
        let s = v.as_str_lossy().to_lowercase();
        !s.is_empty() && !s.is_ascii()
    })
}

/// A sound single check on a field or basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SingleCheck {
    /// Canonical field (0..63) must contain this needle bloom.
    FieldBloom { slot: u8, bloom: Bloom256 },
    /// Canonical field (0..63) must contain at least one of these needle blooms.
    FieldBloomAny { slot: u8, blooms: Vec<Bloom256> },
    /// Canonical field (0..63) must be present in the event.
    FieldPresent(u8),
    /// Canonical field (0..63) must contain at least one non-ASCII byte.
    FieldNonAscii(u8),
    /// Event binary basename (lowercased) must match this exact name.
    ImageBasename(String),
    /// Event binary basename (lowercased) must match one of these names.
    ImageBasenameSet(Vec<String>),
    /// Event parent binary basename (lowercased) must match this exact name.
    ParentImageBasename(String),
    /// Event parent binary basename (lowercased) must match one of these names.
    ParentImageBasenameSet(Vec<String>),
    /// Event `OriginalFileName` basename (lowercased) must match this exact name.
    OriginalFileBasename(String),
    /// Event `OriginalFileName` basename (lowercased) must match one of these names.
    OriginalFileBasenameSet(Vec<String>),
    /// All of these single checks must pass (conjunction).
    All(Vec<SingleCheck>),
}

/// A sound prefilter check for a single positive branch/identifier in a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BranchCheck {
    /// Single sound check.
    Single(SingleCheck),
    /// Disjunction of checks (one per group in the identifier).
    /// All groups must have a sound check; the identifier is possible if ANY group's check passes.
    Disjunction(Vec<SingleCheck>),
    /// Branch has no sound simple prefilter (always passes).
    Any,
}

fn extract_basename_check<F1, F2>(
    cond: &crate::types::FieldCondition,
    single: F1,
    multi: F2,
) -> Option<SingleCheck>
where
    F1: FnOnce(String) -> SingleCheck,
    F2: FnOnce(Vec<String>) -> SingleCheck,
{
    let mut bases = extract_all_values(cond, |s| extract_image_basename(s, &cond.modifiers))?;
    bases.sort_unstable();
    bases.dedup();
    if bases.len() == 1 {
        Some(single(bases.swap_remove(0)))
    } else {
        Some(multi(bases))
    }
}

#[allow(clippy::too_many_lines)]
fn compute_condition_check(cond: &crate::types::FieldCondition) -> Option<SingleCheck> {
    if cond.modifiers.contains(&ValueModifier::Exists)
        || crate::matcher::allows_null_on_absent(cond)
    {
        return None;
    }

    // 1. Basename discriminators (Image, OriginalFileName, ParentImage)
    let basename_check = match cond.field_folded.as_str() {
        "image" => extract_basename_check(
            cond,
            SingleCheck::ImageBasename,
            SingleCheck::ImageBasenameSet,
        ),
        "originalfilename" | "original_file_name" => extract_basename_check(
            cond,
            SingleCheck::OriginalFileBasename,
            SingleCheck::OriginalFileBasenameSet,
        ),
        "parentimage" | "parent_image" => extract_basename_check(
            cond,
            SingleCheck::ParentImageBasename,
            SingleCheck::ParentImageBasenameSet,
        ),
        _ => None,
    };
    if let Some(check) = basename_check {
        return Some(check);
    }

    let slot = crate::field_mask::field_bit(&cond.field_folded)?;

    // 2. Non-ASCII check
    if cond_requires_non_ascii(cond) {
        return Some(SingleCheck::FieldNonAscii(slot));
    }

    // 3. Regex mandatory bloom extraction
    if cond.modifiers.contains(&ValueModifier::Regex)
        && !cond.modifiers.iter().any(ValueModifier::is_transform)
        && !cond.modifiers.contains(&ValueModifier::FieldRef)
    {
        if cond.values.len() == 1 {
            let pat = cond.values[0].as_str_lossy();
            if let Some(b) = extract_regex_mandatory_bloom(&pat) {
                return Some(SingleCheck::FieldBloom { slot, bloom: b });
            }
        } else if !cond.values.is_empty() {
            let mut blooms = Vec::with_capacity(cond.values.len());
            let mut all_have = true;
            let mut intersect: Option<Bloom256> = None;
            for val in &cond.values {
                let pat = val.as_str_lossy();
                if let Some(b) = extract_regex_mandatory_bloom(&pat) {
                    blooms.push(b);
                    intersect = Some(match intersect {
                        None => b,
                        Some(prev) => prev.intersect(&b),
                    });
                } else {
                    intersect = None;
                    all_have = false;
                    break;
                }
            }
            if let Some(ib) = intersect {
                if !ib.is_empty() {
                    return Some(SingleCheck::FieldBloom { slot, bloom: ib });
                }
            }
            if all_have && blooms.len() <= 256 {
                return Some(SingleCheck::FieldBloomAny { slot, blooms });
            }
        }
    }

    // 4. FieldBloom on canonical fields (non-regex)
    if !cond.modifiers.contains(&ValueModifier::Regex)
        && !cond.modifiers.contains(&ValueModifier::FieldRef)
        && !cond.modifiers.contains(&ValueModifier::Wide)
        && !cond.modifiers.contains(&ValueModifier::Cidr)
        && !cond.modifiers.contains(&ValueModifier::Gt)
        && !cond.modifiers.contains(&ValueModifier::Gte)
        && !cond.modifiers.contains(&ValueModifier::Lt)
        && !cond.modifiers.contains(&ValueModifier::Lte)
    {
        let summary = compute_condition_bloom_summary(cond);
        if summary.is_all || summary.single_value {
            if !summary.mandatory.is_empty() {
                return Some(SingleCheck::FieldBloom {
                    slot,
                    bloom: summary.mandatory,
                });
            }
        } else {
            if summary.mandatory.count_ones() >= 3 {
                return Some(SingleCheck::FieldBloom {
                    slot,
                    bloom: summary.mandatory,
                });
            }
            if let Some(blooms) = summary.any_blooms {
                if !blooms.is_empty() {
                    return Some(SingleCheck::FieldBloomAny { slot, blooms });
                }
            }
        }
    }

    // 5. Field presence check on any canonical field that does not have Exists modifier
    if !cond
        .values
        .iter()
        .any(|v| matches!(v, crate::types::SigmaValue::Null))
    {
        return Some(SingleCheck::FieldPresent(slot));
    }

    None
}

fn compute_group_check(group: &crate::types::FieldConditionGroup) -> Option<SingleCheck> {
    let mut checks: Vec<SingleCheck> = Vec::with_capacity(group.conditions.len());
    for cond in &group.conditions {
        if let Some(c) = compute_condition_check(cond) {
            if !checks.contains(&c) {
                checks.push(c);
            }
        }
    }

    // Remove redundant FieldPresent checks if a stronger check on the same slot exists
    let mut covered_slots = 0u64;
    for c in &checks {
        match c {
            SingleCheck::FieldBloom { slot, .. }
            | SingleCheck::FieldBloomAny { slot, .. }
            | SingleCheck::FieldNonAscii(slot) => {
                covered_slots |= 1u64 << *slot;
            }
            SingleCheck::ImageBasename(_) | SingleCheck::ImageBasenameSet(_) => {
                covered_slots |= 1u64 << 1;
            }
            SingleCheck::ParentImageBasename(_) | SingleCheck::ParentImageBasenameSet(_) => {
                covered_slots |= 1u64 << 2;
            }
            SingleCheck::OriginalFileBasename(_) | SingleCheck::OriginalFileBasenameSet(_) => {
                covered_slots |= 1u64 << 4;
            }
            _ => {}
        }
    }
    checks.retain(|c| {
        if let SingleCheck::FieldPresent(slot) = c {
            (covered_slots & (1u64 << *slot)) == 0
        } else {
            true
        }
    });

    if checks.is_empty() {
        None
    } else if checks.len() == 1 {
        Some(checks.swap_remove(0))
    } else {
        checks.sort_by_key(|c| match c {
            SingleCheck::ImageBasename(_) => 0,
            SingleCheck::ParentImageBasename(_) => 1,
            SingleCheck::OriginalFileBasename(_) => 2,
            SingleCheck::ImageBasenameSet(_) => 3,
            SingleCheck::ParentImageBasenameSet(_) => 4,
            SingleCheck::OriginalFileBasenameSet(_) => 5,
            SingleCheck::FieldNonAscii(_) => 6,
            SingleCheck::FieldPresent(_) => 7,
            SingleCheck::FieldBloom { .. } => 8,
            SingleCheck::FieldBloomAny { .. } => 9,
            SingleCheck::All(_) => 10,
        });
        Some(SingleCheck::All(checks))
    }
}

fn try_merge_basename_checks(checks: &mut Vec<SingleCheck>) -> Option<SingleCheck> {
    #[derive(Clone, Copy)]
    enum Kind {
        Image,
        ParentImage,
        OriginalFile,
    }

    let kind = match checks.first()? {
        SingleCheck::ImageBasename(_) | SingleCheck::ImageBasenameSet(_) => Kind::Image,
        SingleCheck::ParentImageBasename(_) | SingleCheck::ParentImageBasenameSet(_) => {
            Kind::ParentImage
        }
        SingleCheck::OriginalFileBasename(_) | SingleCheck::OriginalFileBasenameSet(_) => {
            Kind::OriginalFile
        }
        _ => return None,
    };

    let all_match = checks.iter().all(|c| {
        matches!(
            (kind, c),
            (
                Kind::Image,
                SingleCheck::ImageBasename(_) | SingleCheck::ImageBasenameSet(_)
            ) | (
                Kind::ParentImage,
                SingleCheck::ParentImageBasename(_) | SingleCheck::ParentImageBasenameSet(_)
            ) | (
                Kind::OriginalFile,
                SingleCheck::OriginalFileBasename(_) | SingleCheck::OriginalFileBasenameSet(_)
            )
        )
    });
    if !all_match {
        return None;
    }

    let mut union_bases = Vec::new();
    for c in checks.drain(..) {
        match c {
            SingleCheck::ImageBasename(b)
            | SingleCheck::ParentImageBasename(b)
            | SingleCheck::OriginalFileBasename(b) => union_bases.push(b),
            SingleCheck::ImageBasenameSet(bs)
            | SingleCheck::ParentImageBasenameSet(bs)
            | SingleCheck::OriginalFileBasenameSet(bs) => union_bases.extend(bs),
            _ => {}
        }
    }
    union_bases.sort_unstable();
    union_bases.dedup();
    Some(match kind {
        Kind::Image => SingleCheck::ImageBasenameSet(union_bases),
        Kind::ParentImage => SingleCheck::ParentImageBasenameSet(union_bases),
        Kind::OriginalFile => SingleCheck::OriginalFileBasenameSet(union_bases),
    })
}

fn compute_ident_branch_check(ident: &SearchIdentifier) -> BranchCheck {
    if ident.groups.is_empty() {
        return BranchCheck::Any;
    }

    if ident.groups.len() == 1 {
        match compute_group_check(&ident.groups[0]) {
            Some(check) => BranchCheck::Single(check),
            None => BranchCheck::Any,
        }
    } else {
        let mut checks = Vec::with_capacity(ident.groups.len());
        for group in &ident.groups {
            match compute_group_check(group) {
                Some(check) => checks.push(check),
                None => return BranchCheck::Any,
            }
        }

        if let Some(merged) = try_merge_basename_checks(&mut checks) {
            return BranchCheck::Single(merged);
        }

        BranchCheck::Disjunction(checks)
    }
}

/// A sound prefilter check across all positive branches of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleFeasibility {
    pub(crate) checks: Vec<BranchCheck>,
    pub(crate) feasibility_bitmask: u64,
}

impl Default for RuleFeasibility {
    fn default() -> Self {
        Self {
            checks: Vec::new(),
            feasibility_bitmask: u64::MAX,
        }
    }
}

/// Compute branch feasibility checks across all positive or mixed-polarity identifiers of a rule.
///
/// Uses AST truth-table evaluation to map each subset of possible branches to whether
/// the rule condition could be satisfied. Strictly negative identifiers are anti-monotonic
/// and pinned to their maximally permissive value (`false`).
pub(crate) fn compute_rule_feasibility(
    conditions: &[ConditionNode],
    identifiers: &[SearchIdentifier],
) -> RuleFeasibility {
    let polarities = compute_ident_polarities(conditions, identifiers);
    let checked_idents: Vec<&SearchIdentifier> = identifiers
        .iter()
        .zip(&polarities)
        .filter_map(|(id, pol)| pol.may_enable_rule().then_some(id))
        .collect();

    if checked_idents.is_empty() || checked_idents.len() > 32 {
        return RuleFeasibility::default();
    }

    let mut checks = Vec::with_capacity(checked_idents.len());
    let mut any_count = 0usize;
    for id in &checked_idents {
        let check = compute_ident_branch_check(id);
        if check == BranchCheck::Any {
            any_count += 1;
        }
        checks.push(check);
    }

    if any_count == checked_idents.len() {
        return RuleFeasibility::default();
    }

    let mut results: HashMap<String, bool> = identifiers
        .iter()
        .map(|id| (id.name.clone(), false))
        .collect();

    let n = checked_idents.len();
    if n <= 6 {
        let num_masks = 1usize << n;
        let mut feasibility_bitmask = 0u64;

        for possible_mask in 0..num_masks {
            let mut can_fire = false;
            for sub_assignment in 0..num_masks {
                if (sub_assignment & !possible_mask) != 0 {
                    continue;
                }
                for (bit, id) in checked_idents.iter().enumerate() {
                    *results.get_mut(&id.name).expect("id present") =
                        (sub_assignment >> bit) & 1 == 1;
                }
                if conditions.iter().any(|cond| cond.evaluate(&results)) {
                    can_fire = true;
                    break;
                }
            }
            if can_fire {
                feasibility_bitmask |= 1u64 << possible_mask;
            }
        }

        RuleFeasibility {
            checks,
            feasibility_bitmask,
        }
    } else {
        // For 6 < n <= 32:
        // Test if the rule can fire when all checked branches are false.
        for id in &checked_idents {
            *results.get_mut(&id.name).expect("id present") = false;
        }
        let can_fire_all_false = conditions.iter().any(|cond| cond.evaluate(&results));
        let feasibility_bitmask = if can_fire_all_false { u64::MAX } else { !1u64 };

        RuleFeasibility {
            checks,
            feasibility_bitmask,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::compile_condition;
    use crate::parser::parse_rule;

    #[test]
    fn test_extract_image_basename_various_patterns() {
        // Windows backslash suffix
        assert_eq!(
            extract_image_basename(r"\powershell.exe", &[ValueModifier::EndsWith]),
            Some("powershell.exe".to_string())
        );
        // Wildcard prefix with backslash
        assert_eq!(
            extract_image_basename(r"*\cmd.exe", &[]),
            Some("cmd.exe".to_string())
        );
        // Full path
        assert_eq!(
            extract_image_basename(r"C:\Windows\System32\whoami.exe", &[]),
            Some("whoami.exe".to_string())
        );
        // Unix path
        assert_eq!(
            extract_image_basename("/bin/sh", &[ValueModifier::EndsWith]),
            Some("sh".to_string())
        );
        // Bare binary name
        assert_eq!(
            extract_image_basename("certutil.exe", &[]),
            Some("certutil.exe".to_string())
        );
        // Wildcard inside filename component must return None
        assert_eq!(
            extract_image_basename(r"\python*.exe", &[ValueModifier::EndsWith]),
            None
        );
        assert_eq!(extract_image_basename("*.exe", &[]), None);
        // Contains modifier must return None (could match directory path)
        assert_eq!(
            extract_image_basename("powershell", &[ValueModifier::Contains]),
            None
        );
        // Startswith modifier must return None
        assert_eq!(
            extract_image_basename(r"C:\Windows\", &[ValueModifier::StartsWith]),
            None
        );
        // EndsWith without path separator can match suffix of another basename (e.g. `mycmd.exe`)
        assert_eq!(
            extract_image_basename("cmd.exe", &[ValueModifier::EndsWith]),
            None
        );
        // Transform modifiers must return None so unencoded names never act as discriminators
        assert_eq!(
            extract_image_basename("cmd.exe", &[ValueModifier::Base64]),
            None
        );
        assert_eq!(
            extract_image_basename(
                r"\foo-bar.exe",
                &[ValueModifier::EndsWith, ValueModifier::Windash]
            ),
            None
        );
    }

    #[test]
    fn test_extract_query_name_soundness() {
        assert_eq!(
            extract_query_name("Evil.COM", &[]),
            Some("evil.com".to_string())
        );
        assert_eq!(
            extract_query_name(r"foo\\bar.com", &[]),
            Some(r"foo\bar.com".to_string())
        );
        assert_eq!(extract_query_name("evil", &[ValueModifier::Contains]), None);
        assert_eq!(
            extract_query_name(".evil.com", &[ValueModifier::EndsWith]),
            None
        );
        assert_eq!(
            extract_query_name("evil.", &[ValueModifier::StartsWith]),
            None
        );
        assert_eq!(extract_query_name("sub", &[ValueModifier::Windash]), None);
    }

    #[test]
    fn test_compute_rule_image_discriminators_simple_rule() {
        let yaml = r#"
title: Test Powershell Rule
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains: '-enc'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("selection", &identifiers).unwrap()];
        let discriminators = compute_rule_image_discriminators(&conditions, &identifiers);
        assert_eq!(discriminators, Some(vec!["powershell.exe".to_string()]));
    }

    #[test]
    fn test_compute_rule_image_discriminators_multiple_values() {
        let yaml = r#"
title: Test Multi-Binary Rule
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith:
            - '\cmd.exe'
            - '\powershell.exe'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("selection", &identifiers).unwrap()];
        let discriminators = compute_rule_image_discriminators(&conditions, &identifiers);
        assert_eq!(
            discriminators,
            Some(vec!["cmd.exe".to_string(), "powershell.exe".to_string()])
        );
    }

    #[test]
    fn test_compute_rule_image_discriminators_negation_is_unconstrained() {
        let yaml = r#"
title: Test Negated Rule
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
    condition: not selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("not selection", &identifiers).unwrap()];
        let discriminators = compute_rule_image_discriminators(&conditions, &identifiers);
        assert_eq!(discriminators, None);
    }

    #[test]
    fn test_compute_rule_image_discriminators_or_condition_is_unconstrained() {
        let yaml = r#"
title: Test Disjunction Rule
logsource:
    category: process_creation
    product: windows
detection:
    sel1:
        Image|endswith: '\powershell.exe'
    sel2:
        CommandLine|contains: 'powershell'
    condition: sel1 or sel2
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("sel1 or sel2", &identifiers).unwrap()];
        let discriminators = compute_rule_image_discriminators(&conditions, &identifiers);
        assert_eq!(discriminators, None);
    }

    #[test]
    fn test_compute_rule_parent_image_discriminators() {
        let yaml = r#"
title: Test Parent Rule
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|endswith: '\cmd.exe'
        CommandLine|contains: 'whoami'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("selection", &identifiers).unwrap()];
        let image_disc = compute_rule_image_discriminators(&conditions, &identifiers);
        assert_eq!(image_disc, None);
        let parent_disc = compute_rule_parent_image_discriminators(&conditions, &identifiers);
        assert_eq!(parent_disc, Some(vec!["cmd.exe".to_string()]));
    }

    #[test]
    fn test_compute_rule_mandatory_bloom_single_condition() {
        let yaml = r#"
title: Test Mandatory Bloom Single
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'mimikatz'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("selection", &identifiers).unwrap()];
        let (field_bit, bloom) = compute_rule_mandatory_bloom(&conditions, &identifiers);
        assert_eq!(field_bit, 0); // CommandLine is slot 0
        assert!(!bloom.is_empty());
        let test_bloom = crate::bloom::compute_bloom256("powershell.exe -c mimikatz");
        assert!(bloom.is_subset_of(&test_bloom));
        let benign_bloom = crate::bloom::compute_bloom256("chrome.exe --type=gpu-process");
        assert!(!bloom.is_subset_of(&benign_bloom));
    }

    #[test]
    fn test_compute_rule_mandatory_bloom_disjunction_shared_bigrams() {
        let yaml = r#"
title: Test Mandatory Bloom Disjunction
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - 'vssadmin delete shadows'
            - 'vssadmin resize shadowstorage'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("selection", &identifiers).unwrap()];
        let (field_bit, bloom) = compute_rule_mandatory_bloom(&conditions, &identifiers);
        assert_eq!(field_bit, 0);
        assert!(!bloom.is_empty());
        let test_match = crate::bloom::compute_bloom256("cmd.exe /c vssadmin delete shadows /all");
        assert!(bloom.is_subset_of(&test_match));
        let benign = crate::bloom::compute_bloom256("chrome.exe --type=gpu-process");
        assert!(!bloom.is_subset_of(&benign));
    }

    #[test]
    fn test_compute_rule_mandatory_bloom_or_condition_not_mandatory() {
        let yaml = r#"
title: Test Non-Mandatory
logsource:
    category: process_creation
    product: windows
detection:
    sel1:
        CommandLine|contains: 'mimikatz'
    sel2:
        CommandLine|contains: 'sekurlsa'
    condition: sel1 or sel2
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("sel1 or sel2", &identifiers).unwrap()];
        let (field_bit, bloom) = compute_rule_mandatory_bloom(&conditions, &identifiers);
        assert_eq!(field_bit, 255);
        assert!(bloom.is_empty());
    }

    #[test]
    fn test_extract_regex_mandatory_bloom() {
        // Pattern with prefix and middle unquantified literals
        let pat = r#"(?i)\.exe["']?\s+[^\"]{0,64}werfaultsecure\.exe["']?\s+\d{2,10}"#;
        let bloom = extract_regex_mandatory_bloom(pat).expect("must extract mandatory bloom");
        assert!(!bloom.is_empty());

        let matching_haystack = crate::bloom::compute_bloom256(
            r#"c:\path\to\something.exe "c:\temp\werfaultsecure.exe" 1234"#,
        );
        assert!(bloom.is_subset_of(&matching_haystack));

        let benign_haystack = crate::bloom::compute_bloom256(
            r#""c:\program files\google\chrome\application\chrome.exe" --type=gpu-process"#,
        );
        assert!(!bloom.is_subset_of(&benign_haystack));

        // Purely wildcard/repetition regex has no mandatory bloom
        let dynamic_pat = r#".*[\d]+"#;
        assert_eq!(extract_regex_mandatory_bloom(dynamic_pat), None);

        // Alternation where both branches share a mandatory token
        let alt_pat = r#"Invoke-Mimikatz|Invoke-AllChecks"#;
        let alt_bloom =
            extract_regex_mandatory_bloom(alt_pat).expect("must extract shared token bloom");
        let token_bloom = crate::bloom::compute_bloom256("invoke-");
        assert!(token_bloom.is_subset_of(&alt_bloom));
    }

    #[test]
    fn test_compute_group_check_conjunction() {
        let yaml = r#"
title: Test Conjunction Group Check
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        ParentImage|contains|all:
            - 'C:\Users\'
            - '\AppData\Local\Temp\'
            - '\DismHost.exe'
        IntegrityLevel:
            - 'High'
            - 'System'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let check = compute_group_check(&identifiers[0].groups[0]).expect("must compute check");
        match check {
            SingleCheck::All(checks) => {
                assert_eq!(checks.len(), 2);
                // Checks should include ParentImage bloom (slot 2) and IntegrityLevel bloom (slot 8)
                let slots: Vec<u8> = checks
                    .iter()
                    .map(|c| match c {
                        SingleCheck::FieldBloom { slot, .. } => *slot,
                        SingleCheck::FieldBloomAny { slot, .. } => *slot,
                        _ => 255,
                    })
                    .collect();
                assert!(slots.contains(&2));
                assert!(slots.contains(&8));
            }
            other => panic!("expected SingleCheck::All, got {:?}", other),
        }
    }

    // ─── P0/P1/P2 Regression Tests ──────────────────────────────────────────

    #[test]
    fn test_p0_multi_value_regex_with_wildcard_falls_back_to_field_present() {
        let yaml = r#"
title: Multi-value regex with match-all fallback
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|re:
            - 'mimikatz'
            - '.*'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let check = compute_condition_check(&identifiers[0].groups[0].conditions[0])
            .expect("must return FieldPresent fallback");
        assert_eq!(check, SingleCheck::FieldPresent(0));
        assert!(compute_ident_bloom(&identifiers[0], "commandline").is_empty());

        // End-to-end engine must match an event without "mimikatz" via `.*`.
        let mut engine = crate::SigmaEngine::new();
        engine.load_rule(yaml).unwrap();
        let mut event = HashMap::new();
        event.insert("category".to_string(), "process_creation".to_string());
        event.insert("product".to_string(), "windows".to_string());
        event.insert("CommandLine".to_string(), "whoami.exe".to_string());
        assert_eq!(engine.evaluate_event(&event).len(), 1);
    }

    #[test]
    fn test_p0_multi_value_regex_all_constrained_uses_bloom_any_or_shared() {
        let yaml = r#"
title: Multi-value regex disjoint bigrams
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|re:
            - 'aaaa.*bbbb'
            - 'cccc.*dddd'
    condition: selection
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let check = compute_condition_check(&identifiers[0].groups[0].conditions[0]).unwrap();
        assert!(matches!(check, SingleCheck::FieldBloomAny { slot: 0, .. }));

        let shared_yaml = r#"
title: Multi-value regex shared bigrams
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|re:
            - 'Invoke-Mimikatz'
            - 'Invoke-AllChecks'
    condition: selection
"#;
        let (_rule, shared_ids) = parse_rule(shared_yaml).unwrap();
        let shared_check = compute_condition_check(&shared_ids[0].groups[0].conditions[0]).unwrap();
        assert!(matches!(
            shared_check,
            SingleCheck::FieldBloom { slot: 0, .. }
        ));
    }

    #[test]
    fn test_p0_step4_and_coupled_branches_in_or_soundness_image() {
        let yaml = r#"
title: Coupled Image and OriginalFileName OR Image
logsource:
    category: process_creation
    product: windows
detection:
    sel1:
        Image|endswith: '\cmd.exe'
    sel2:
        OriginalFileName: 'evil.exe'
    sel3:
        Image|endswith: '\wmic.exe'
    condition: (sel1 and sel2) or sel3
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("(sel1 and sel2) or sel3", &identifiers).unwrap()];
        let discs = compute_rule_image_discriminators(&conditions, &identifiers)
            .expect("must compute sound discriminators");
        assert!(discs.contains(&"wmic.exe".to_string()));
        assert!(discs.contains(&"cmd.exe".to_string()) || discs.contains(&"evil.exe".to_string()));

        let mut engine = crate::SigmaEngine::new();
        engine.load_rule(yaml).unwrap();

        let mut event = HashMap::new();
        event.insert("category".to_string(), "process_creation".to_string());
        event.insert("product".to_string(), "windows".to_string());
        event.insert(
            "Image".to_string(),
            r"C:\Windows\System32\cmd.exe".to_string(),
        );
        event.insert("OriginalFileName".to_string(), "evil.exe".to_string());
        assert_eq!(engine.evaluate_event(&event).len(), 1);
    }

    #[test]
    fn test_p0_step4_and_coupled_branches_in_or_soundness_multi_field() {
        let yaml = r#"
title: Coupled Image and Description OR ParentImage
logsource:
    category: process_creation
    product: windows
detection:
    sel1:
        Image|endswith: '\cmd.exe'
    sel2:
        Description: 'Windows Command Processor'
    sel3:
        ParentImage|endswith: '\explorer.exe'
    condition: (sel1 and sel2) or sel3
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("(sel1 and sel2) or sel3", &identifiers).unwrap()];
        let discs = compute_rule_multi_field_discriminators(&conditions, &identifiers)
            .expect("must compute sound multi-field discriminators");
        assert!(discs.contains(&MultiFieldDiscriminator::ParentImage(
            "explorer.exe".to_string()
        )));
        assert!(
            discs.contains(&MultiFieldDiscriminator::Image("cmd.exe".to_string()))
                || discs.contains(&MultiFieldDiscriminator::Description(
                    "windows command processor".to_string()
                ))
        );

        let mut engine = crate::SigmaEngine::new();
        engine.load_rule(yaml).unwrap();

        let mut event = HashMap::new();
        event.insert("category".to_string(), "process_creation".to_string());
        event.insert("product".to_string(), "windows".to_string());
        event.insert(
            "Image".to_string(),
            r"C:\Windows\System32\cmd.exe".to_string(),
        );
        event.insert(
            "Description".to_string(),
            "Windows Command Processor".to_string(),
        );
        assert_eq!(engine.evaluate_event(&event).len(), 1);
    }

    #[test]
    fn test_p0_step4_and_coupled_branches_in_or_soundness_process_and_pruning() {
        // Process discriminator across Image + ParentImage
        let yaml = r#"
title: Coupled Image and ParentImage OR Image
logsource:
    category: process_creation
detection:
    sel1:
        Image|endswith: '\cmd.exe'
    sel2:
        ParentImage|endswith: '\powershell.exe'
    sel3:
        Image|endswith: '\wmic.exe'
    condition: (sel1 and sel2) or sel3
"#;
        let (_rule, identifiers) = parse_rule(yaml).unwrap();
        let conditions = vec![compile_condition("(sel1 and sel2) or sel3", &identifiers).unwrap()];
        let proc_discs = compute_rule_process_discriminators(&conditions, &identifiers)
            .expect("must compute process discriminators");
        assert!(proc_discs.contains(&"wmic.exe".to_string()));
        assert!(
            proc_discs.contains(&"cmd.exe".to_string())
                || proc_discs.contains(&"powershell.exe".to_string())
        );

        // Normal `selection and not filter` pruning still eliminates `filter` values
        let yaml_filter = r#"
title: Normal negated filter pruning
logsource:
    category: process_creation
detection:
    selection:
        Image|endswith: '\powershell.exe'
    filter:
        Image|endswith: '\svchost.exe'
    condition: selection and not filter
"#;
        let (_rule, idents_f) = parse_rule(yaml_filter).unwrap();
        let conds_f = vec![compile_condition("selection and not filter", &idents_f).unwrap()];
        assert_eq!(
            compute_rule_image_discriminators(&conds_f, &idents_f),
            Some(vec!["powershell.exe".to_string()])
        );
    }

    #[test]
    fn test_p0_filter_non_monotonicity_or_and_quantifier_and_double_neg() {
        // 1. `selection or filter_special`
        let yaml_or = r#"
title: Positive filter in OR
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'mimikatz'
    filter_special:
        Image|endswith: '\evil.exe'
    condition: selection or filter_special
"#;
        let (_r, ids) = parse_rule(yaml_or).unwrap();
        let conds = vec![compile_condition("selection or filter_special", &ids).unwrap()];
        let (bit, bloom) = compute_rule_mandatory_bloom(&conds, &ids);
        assert_eq!(bit, 255);
        assert!(bloom.is_empty());
        let feas = compute_rule_feasibility(&conds, &ids);
        assert_eq!(feas.checks.len(), 2);

        let mut engine = crate::SigmaEngine::new();
        engine.load_rule(yaml_or).unwrap();
        let mut ev = HashMap::new();
        ev.insert("category".to_string(), "process_creation".to_string());
        ev.insert("product".to_string(), "windows".to_string());
        ev.insert("Image".to_string(), r"C:\Temp\evil.exe".to_string());
        ev.insert("CommandLine".to_string(), "evil.exe --quiet".to_string());
        assert_eq!(engine.evaluate_event(&ev).len(), 1);

        // 2. `1 of them` with `filter_special`
        let yaml_one_of = r#"
title: Positive filter in 1 of them
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'sekurlsa'
    filter_special:
        User: 'NT AUTHORITY\SYSTEM'
    condition: 1 of them
"#;
        let (_r, ids_one) = parse_rule(yaml_one_of).unwrap();
        let conds_one = vec![compile_condition("1 of them", &ids_one).unwrap()];
        assert_eq!(
            compute_rule_mandatory_bloom(&conds_one, &ids_one),
            (255, Bloom256::ZERO)
        );
        let feas_one = compute_rule_feasibility(&conds_one, &ids_one);
        assert_eq!(feas_one.checks.len(), 2);

        let mut engine_one = crate::SigmaEngine::new();
        engine_one.load_rule(yaml_one_of).unwrap();
        let mut ev_one = HashMap::new();
        ev_one.insert("category".to_string(), "process_creation".to_string());
        ev_one.insert("product".to_string(), "windows".to_string());
        ev_one.insert("User".to_string(), r"NT AUTHORITY\SYSTEM".to_string());
        ev_one.insert("CommandLine".to_string(), "whoami".to_string());
        assert_eq!(engine_one.evaluate_event(&ev_one).len(), 1);

        // 3. `not (selection and not filter_special)`
        let yaml_double_neg = r#"
title: Double negation on filter_special
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: 'mimikatz'
    filter_special:
        Image|endswith: '\cmd.exe'
    condition: not (selection and not filter_special)
"#;
        let (_r, ids_dn) = parse_rule(yaml_double_neg).unwrap();
        let conds_dn =
            vec![compile_condition("not (selection and not filter_special)", &ids_dn).unwrap()];
        assert_eq!(
            compute_rule_mandatory_bloom(&conds_dn, &ids_dn),
            (255, Bloom256::ZERO)
        );
        let feas_dn = compute_rule_feasibility(&conds_dn, &ids_dn);
        // Possible mask 0 (all checked false) must still pass because selection=false makes it true.
        assert_ne!(feas_dn.feasibility_bitmask & 1, 0);

        let mut engine_dn = crate::SigmaEngine::new();
        engine_dn.load_rule(yaml_double_neg).unwrap();
        let mut ev_dn = HashMap::new();
        ev_dn.insert("category".to_string(), "process_creation".to_string());
        ev_dn.insert("product".to_string(), "windows".to_string());
        ev_dn.insert(
            "Image".to_string(),
            r"C:\Windows\System32\notepad.exe".to_string(),
        );
        ev_dn.insert("CommandLine".to_string(), "notepad.exe".to_string());
        assert_eq!(engine_dn.evaluate_event(&ev_dn).len(), 1);

        // 4. Normal `selection and not filter` still excludes strictly negative `filter`
        let yaml_norm = r#"
title: Normal selection and not filter
logsource:
    category: process_creation
detection:
    selection:
        CommandLine|contains: 'mimikatz'
    filter:
        Image|endswith: '\trusted.exe'
    condition: selection and not filter
"#;
        let (_r, ids_norm) = parse_rule(yaml_norm).unwrap();
        let conds_norm = vec![compile_condition("selection and not filter", &ids_norm).unwrap()];
        let feas_norm = compute_rule_feasibility(&conds_norm, &ids_norm);
        assert_eq!(feas_norm.checks.len(), 1);
    }

    #[test]
    fn test_p0_cond_requires_non_ascii_rejects_fieldref_and_special_modifiers() {
        let yaml = r#"
title: Non-ASCII FieldRef Target
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|fieldref: 'İmage2'
    condition: selection
"#;
        let (_r, ids) = parse_rule(yaml).unwrap();
        let cond = &ids[0].groups[0].conditions[0];
        assert!(!cond_requires_non_ascii(cond));
        assert_eq!(
            compute_condition_check(cond),
            Some(SingleCheck::FieldPresent(1))
        );

        let mut engine = crate::SigmaEngine::new();
        engine.load_rule(yaml).unwrap();
        let mut ev = HashMap::new();
        ev.insert("category".to_string(), "process_creation".to_string());
        ev.insert("product".to_string(), "windows".to_string());
        ev.insert(
            "Image".to_string(),
            r"C:\Windows\System32\cmd.exe".to_string(),
        );
        ev.insert(
            "İmage2".to_string(),
            r"C:\Windows\System32\cmd.exe".to_string(),
        );
        assert_eq!(engine.evaluate_event(&ev).len(), 1);

        // Also reject Cidr, Gt, Gte, Lt, Lte, Exists, Regex, Wide/Base64
        for (field, val) in [
            ("CommandLine|cidr", "10.0.0.0/8"),
            ("ProcessId|gt", "ü"),
            ("ProcessId|gte", "ü"),
            ("ProcessId|lt", "ü"),
            ("ProcessId|lte", "ü"),
            ("CommandLine|exists", "ü"),
            ("CommandLine|re", "ü"),
            ("CommandLine|wide", "ü"),
            ("CommandLine|base64", "ü"),
        ] {
            let rule_yaml = format!(
                "title: Mod\nlogsource: {{}}\ndetection:\n  sel:\n    {field}: '{val}'\n  condition: sel\n"
            );
            let (_r, mod_ids) = parse_rule(&rule_yaml).unwrap();
            assert!(
                !cond_requires_non_ascii(&mod_ids[0].groups[0].conditions[0]),
                "must reject {field}"
            );
        }

        // Plain non-ASCII string literal still emits FieldNonAscii
        let plain_yaml = r#"
title: Plain Non-ASCII
logsource: {}
detection:
    sel:
        CommandLine|contains: 'straße'
    condition: sel
"#;
        let (_r, plain_ids) = parse_rule(plain_yaml).unwrap();
        assert!(cond_requires_non_ascii(
            &plain_ids[0].groups[0].conditions[0]
        ));
        assert_eq!(
            compute_condition_check(&plain_ids[0].groups[0].conditions[0]),
            Some(SingleCheck::FieldNonAscii(0))
        );
    }

    #[test]
    fn test_p1_parse_event_id_and_extract_event_id() {
        assert_eq!(parse_event_id("4688"), Some(4688));
        assert_eq!(parse_event_id("  4688  "), Some(4688));
        assert_eq!(parse_event_id("00000004688"), Some(4688));
        assert_eq!(parse_event_id("00000000000000"), Some(0));
        assert_eq!(parse_event_id("4294967295"), Some(u32::MAX));

        assert_eq!(parse_event_id(""), None);
        assert_eq!(parse_event_id("   "), None);
        assert_eq!(parse_event_id("+4688"), None);
        assert_eq!(parse_event_id("-4688"), None);
        assert_eq!(parse_event_id("4294967296"), None);
        assert_eq!(parse_event_id("99999999999"), None);
        assert_eq!(parse_event_id("468*"), None);
        assert_eq!(parse_event_id("abc"), None);
        assert_eq!(parse_event_id("٤٦٨٨"), None);

        assert_eq!(extract_event_id("00000004688", &[]), Some(4688));
        assert_eq!(extract_event_id("+4688", &[]), None);
        assert_eq!(extract_event_id("4688", &[ValueModifier::Contains]), None);
    }

    #[test]
    fn test_p2_snake_case_canonical_fields_and_wide_guards() {
        let yaml = r#"
title: Snake case fields
logsource: {}
detection:
    sel_img:
        original_file_name: 'Cmd.Exe'
    sel_parent:
        parent_image|endswith: '\explorer.exe'
    sel_loaded:
        image_loaded|endswith: '\amsi.dll'
    sel_eid:
        event_id: '00000004688'
    sel_pipe:
        pipe_name|endswith: '\mojo'
    sel_query:
        query_name: 'Evil.COM'
    sel_target:
        target_filename|endswith: '\payload.exe'
    sel_cmd:
        command_line|contains: 'mimikatz'
    condition: sel_img
"#;
        let (_r, ids) = parse_rule(yaml).unwrap();
        let c_img = vec![compile_condition("sel_img", &ids).unwrap()];
        assert_eq!(
            compute_rule_image_discriminators(&c_img, &ids),
            Some(vec!["cmd.exe".to_string()])
        );
        let c_parent = vec![compile_condition("sel_parent", &ids).unwrap()];
        assert_eq!(
            compute_rule_parent_image_discriminators(&c_parent, &ids),
            Some(vec!["explorer.exe".to_string()])
        );
        let c_loaded = vec![compile_condition("sel_loaded", &ids).unwrap()];
        assert_eq!(
            compute_rule_image_loaded_discriminators(&c_loaded, &ids),
            Some(vec!["amsi.dll".to_string()])
        );
        let c_eid = vec![compile_condition("sel_eid", &ids).unwrap()];
        assert_eq!(
            compute_rule_event_id_discriminators(&c_eid, &ids),
            Some(vec![4688])
        );
        let c_pipe = vec![compile_condition("sel_pipe", &ids).unwrap()];
        assert_eq!(
            compute_rule_pipe_name_discriminators(&c_pipe, &ids),
            Some(vec!["mojo".to_string()])
        );
        let c_query = vec![compile_condition("sel_query", &ids).unwrap()];
        assert_eq!(
            compute_rule_query_name_discriminators(&c_query, &ids),
            Some(vec!["evil.com".to_string()])
        );
        let c_target = vec![compile_condition("sel_target", &ids).unwrap()];
        assert_eq!(
            compute_rule_target_filename_discriminators(&c_target, &ids),
            Some(vec!["payload.exe".to_string()])
        );
        let c_cmd = vec![compile_condition("sel_cmd", &ids).unwrap()];
        let (bit, bloom) = compute_rule_mandatory_bloom(&c_cmd, &ids);
        assert_eq!(bit, 0);
        assert!(!bloom.is_empty());

        // Check compute_condition_check for snake_case basename fields
        let sel_img = ids.iter().find(|i| i.name == "sel_img").unwrap();
        let sel_parent = ids.iter().find(|i| i.name == "sel_parent").unwrap();
        assert_eq!(
            compute_condition_check(&sel_img.groups[0].conditions[0]),
            Some(SingleCheck::OriginalFileBasename("cmd.exe".to_string()))
        );
        assert_eq!(
            compute_condition_check(&sel_parent.groups[0].conditions[0]),
            Some(SingleCheck::ParentImageBasename("explorer.exe".to_string()))
        );

        // Wide guard preserved for unfinalized callers
        let wide_yaml = r#"
title: Wide guard
logsource: {}
detection:
    sel:
        CommandLine|wide|contains: 'mimikatz'
    condition: sel
"#;
        let (_r, wide_ids) = parse_rule(wide_yaml).unwrap();
        assert!(compute_ident_bloom(&wide_ids[0], "commandline").is_empty());
        assert_eq!(
            compute_condition_check(&wide_ids[0].groups[0].conditions[0]),
            Some(SingleCheck::FieldPresent(0))
        );
    }
}
