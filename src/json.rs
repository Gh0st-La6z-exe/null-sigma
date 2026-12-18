// =============================================================================
// JSON Telemetry Ingestion — feature-gated flattening layer
// =============================================================================
//
// Real security telemetry is nested JSON (ECS, Sysmon JSON exports,
// CloudTrail records). The core engine deliberately consumes a flat
// `HashMap<String, String>` — this module bridges the two by flattening
// nested JSON into dotted field paths WITHOUT touching matcher or engine
// internals. The core crate compiles identically with this feature off.
//
// Flattening specification (mirrors the module docs below):
//   objects  → dot paths        {"process":{"name":"x"}} → process.name = "x"
//   scalars  → strings          numbers via canonical display, bools true/false
//   null     → ""               preserves Sigma `field: null` (matches empty)
//   arrays   → indexed keys     Hashes.0, Hashes.1, …
//              + joined base    Hashes = elements joined with '\n' so that
//                               `Field|contains` emulates "any element matches"
//              (single-element arrays collapse to the base key only)
//   collisions → StrictReject (default) fails loudly with PathCollision;
//                FirstWriteWins deterministically preserves the first write
//                without tripping field-cap limits on duplicate keys
//   guards   → max_depth / max_fields return typed errors, never panic
// =============================================================================

use crate::engine::SigmaEngine;
use crate::types::RuleMatch;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fmt::Write as _;

/// Default maximum nesting depth accepted by [`flatten_value`].
///
/// 64 comfortably covers every real telemetry schema (ECS nests 3–5 deep)
/// while rejecting adversarial deep-nesting payloads long before recursion
/// becomes a stack risk.
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// Default maximum number of flattened fields produced from one event.
///
/// Caps amplification bombs (huge arrays / wide objects). Real events are
/// tens of fields; 10 000 is far above any legitimate schema.
pub const DEFAULT_MAX_FIELDS: usize = 10_000;

/// Maximum hash map bucket capacity retained in thread-local [`JsonScratch`] across calls.
///
/// Oversized events shrink back to zero capacity on [`JsonScratch::reset`] so
/// worker threads do not retain multi-megabyte buffers indefinitely.
pub const MAX_RETAINED_SCRATCH_FIELDS: usize = 1024;

/// Maximum path buffer byte capacity retained in thread-local [`JsonScratch`] across calls.
pub const MAX_RETAINED_PATH_BYTES: usize = 4096;

/// Hard ceiling for streaming JSON nesting depth without `serde_json/unbounded_depth`.
///
/// `serde_json::Deserializer` enforces a fixed recursion limit of `128` when
/// `unbounded_depth` is disabled. Capping at `125` guarantees
/// [`FlattenError::DepthExceeded`] fires before `serde_json` can report a
/// generic recursion-limit parse error — even when a container sits as the
/// first element of an array at exact `HARD_MAX_DEPTH` (where the parser peeks
/// one container deeper before `visit_map`/`visit_seq` checks `depth + 1`).
pub const HARD_MAX_DEPTH: usize = 125;

/// Policy governing dotted-path collisions during JSON flattening.
///
/// Flattening can produce the same dotted key from two distinct JSON paths
/// (for example, a literal `"a.b"` key alongside a nested `{"a": {"b": ...}}`,
/// or a literal `"a.0"` key alongside an array `"a": [...]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CollisionPolicy {
    /// Reject ambiguous path collisions with [`FlattenError::PathCollision`].
    /// Default security policy: prevents an attacker from smuggled duplicate
    /// fields shadowing a detection-critical field.
    #[default]
    StrictReject,
    /// Deterministically keep the first-written value (in document stream order
    /// for [`flatten_str_with`] / [`with_flattened_str`] / `SigmaEngine::evaluate_json*_with`,
    /// or `serde_json::Map` iteration order for [`flatten_value_with`]).
    FirstWriteWins,
}

/// Error produced by the JSON flattening layer.
///
/// Fail-loud policy: an event we cannot represent faithfully is rejected
/// with a typed error rather than silently truncated or overwritten — a
/// partially flattened or shadowed event could silently miss detections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlattenError {
    /// The input string is not valid JSON.
    Parse(String),
    /// The document is not a JSON object at the top level.
    /// Events must be objects — a bare array/scalar has no field names.
    NotAnObject,
    /// Nesting exceeded [`FlattenOptions::max_depth`].
    DepthExceeded {
        /// The configured limit that was exceeded.
        max_depth: usize,
    },
    /// Flattening produced more than [`FlattenOptions::max_fields`] unique fields.
    FieldsExceeded {
        /// The configured limit that was exceeded.
        max_fields: usize,
    },
    /// Two distinct JSON paths resolved to the same flattened dotted field name
    /// while [`CollisionPolicy::StrictReject`] was active.
    PathCollision {
        /// The collided dotted field path.
        path: String,
    },
}

impl std::fmt::Display for FlattenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FlattenError::Parse(e) => write!(f, "JSON parse error: {e}"),
            FlattenError::NotAnObject => {
                write!(f, "JSON event must be an object at the top level")
            }
            FlattenError::DepthExceeded { max_depth } => {
                write!(f, "JSON nesting exceeds maximum depth of {max_depth}")
            }
            FlattenError::FieldsExceeded { max_fields } => {
                write!(f, "JSON flattening exceeds maximum of {max_fields} fields")
            }
            FlattenError::PathCollision { path } => {
                write!(f, "JSON flattening path collision on field '{path}'")
            }
        }
    }
}

impl std::error::Error for FlattenError {}

/// Configuration for the flattening guards.
///
/// The defaults ([`DEFAULT_MAX_DEPTH`], [`DEFAULT_MAX_FIELDS`],
/// [`CollisionPolicy::StrictReject`]) reject nesting bombs, field amplification,
/// and ambiguous dotted-path collisions at the security ingestion boundary.
#[derive(Debug, Clone, Copy)]
pub struct FlattenOptions {
    /// Maximum nesting depth (objects + arrays) before rejection.
    ///
    /// For streaming string parsing ([`flatten_str_with`], [`with_flattened_str`],
    /// and `SigmaEngine::evaluate_json*_with`), values above [`HARD_MAX_DEPTH`]
    /// (`125`) are clamped to [`HARD_MAX_DEPTH`] so [`FlattenError::DepthExceeded`]
    /// fires deterministically before `serde_json`'s built-in recursion limit.
    pub max_depth: usize,
    /// Maximum number of unique flattened output fields before rejection.
    pub max_fields: usize,
    /// Policy governing dotted-path collisions.
    pub collision_policy: CollisionPolicy,
}

impl FlattenOptions {
    /// Strict security-ingestion options (rejects collisions with [`FlattenError::PathCollision`]).
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_fields: DEFAULT_MAX_FIELDS,
            collision_policy: CollisionPolicy::StrictReject,
        }
    }

    /// Permissive options preserving legacy deterministic first-write-wins behavior on collisions.
    #[must_use]
    pub const fn permissive() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_fields: DEFAULT_MAX_FIELDS,
            collision_policy: CollisionPolicy::FirstWriteWins,
        }
    }
}

impl Default for FlattenOptions {
    fn default() -> Self {
        Self::strict()
    }
}

/// Flatten a parsed JSON value into the engine's flat event format using
/// default [`FlattenOptions`].
///
/// See the module documentation for the full flattening specification.
///
/// # Errors
///
/// Returns [`FlattenError::NotAnObject`] for non-object documents, and
/// [`FlattenError::DepthExceeded`] / [`FlattenError::FieldsExceeded`] when a
/// guard trips.
pub fn flatten_value(value: &serde_json::Value) -> Result<HashMap<String, String>, FlattenError> {
    flatten_value_with(value, FlattenOptions::default())
}

/// Thread-local scratch buffers reused across JSON flattening and evaluation calls.
#[derive(Debug, Default)]
pub struct JsonScratch {
    /// Reusable map for flattened fields
    pub map: HashMap<String, String>,
    /// Reusable path buffer
    pub path_buf: String,
    /// Reusable per-object key sets for duplicate-key detection under `StrictReject`.
    key_sets_pool: Vec<HashSet<String>>,
}

impl JsonScratch {
    /// Create a new empty scratch buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset scratch buffers, preserving heap capacity up to bounded high-water caps.
    ///
    /// Buffers exceeding [`MAX_RETAINED_SCRATCH_FIELDS`] or
    /// [`MAX_RETAINED_PATH_BYTES`] are dropped and replaced with empty buffers
    /// so one oversized event cannot pin large allocations in thread-local storage.
    pub fn reset(&mut self) {
        if self.map.capacity() > MAX_RETAINED_SCRATCH_FIELDS {
            self.map = HashMap::new();
        } else {
            self.map.clear();
        }
        if self.path_buf.capacity() > MAX_RETAINED_PATH_BYTES {
            self.path_buf = String::new();
        } else {
            self.path_buf.clear();
        }
        for set in &mut self.key_sets_pool {
            set.clear();
        }
        self.key_sets_pool
            .retain(|set| set.capacity() <= MAX_RETAINED_SCRATCH_FIELDS);
        self.key_sets_pool.truncate(DEFAULT_MAX_DEPTH);
        if self.key_sets_pool.capacity() > MAX_RETAINED_SCRATCH_FIELDS {
            self.key_sets_pool = Vec::new();
        }
    }
}

/// RAII guard ensuring [`JsonScratch::reset`] runs even on early `Err` returns or panics.
struct ScratchGuard<'a>(&'a mut JsonScratch);

impl Drop for ScratchGuard<'_> {
    fn drop(&mut self) {
        self.0.reset();
    }
}

thread_local! {
    pub(crate) static JSON_SCRATCH: std::cell::RefCell<JsonScratch> = std::cell::RefCell::new(JsonScratch::new());
}

/// Flatten a parsed JSON value with explicit guard configuration.
///
/// # Errors
///
/// Same failure modes as [`flatten_value`].
pub fn flatten_value_with(
    value: &serde_json::Value,
    options: FlattenOptions,
) -> Result<HashMap<String, String>, FlattenError> {
    let serde_json::Value::Object(map) = value else {
        return Err(FlattenError::NotAnObject);
    };

    let mut out = HashMap::new();
    let mut path_buf = String::new();
    for (key, val) in map {
        path_buf.push_str(key);
        flatten_into_buf(&mut path_buf, val, &mut out, 1, options)?;
        path_buf.clear();
    }
    Ok(out)
}

/// Parse a JSON string and flatten it using default [`FlattenOptions`].
///
/// # Errors
///
/// Returns [`FlattenError::Parse`] for invalid JSON, plus the failure modes
/// of [`flatten_value`].
pub fn flatten_str(json: &str) -> Result<HashMap<String, String>, FlattenError> {
    flatten_str_with(json, FlattenOptions::default())
}

/// Parse a JSON string and flatten it with explicit guard configuration
/// using a streaming [`DeserializeSeed`] parser (no intermediate DOM).
///
/// # Errors
///
/// Same failure modes as [`flatten_str`], plus [`FlattenError::PathCollision`]
/// for duplicate keys within the same JSON object under
/// [`CollisionPolicy::StrictReject`].
pub fn flatten_str_with(
    json: &str,
    options: FlattenOptions,
) -> Result<HashMap<String, String>, FlattenError> {
    let mut scratch = JsonScratch::new();
    flatten_str_into_scratch(json, options, &mut scratch)?;
    Ok(scratch.map)
}

/// Insert a flattened field, enforcing the collision and unique field-count policies.
///
/// Checks for an existing path first so duplicate paths at exact capacity
/// never trigger [`FlattenError::FieldsExceeded`], and enforces `options.collision_policy`.
fn insert_field(
    out: &mut HashMap<String, String>,
    path: String,
    value: String,
    options: FlattenOptions,
) -> Result<(), FlattenError> {
    if out.contains_key(&path) {
        return match options.collision_policy {
            CollisionPolicy::StrictReject => Err(FlattenError::PathCollision { path }),
            CollisionPolicy::FirstWriteWins => Ok(()),
        };
    }
    if out.len() >= options.max_fields {
        return Err(FlattenError::FieldsExceeded {
            max_fields: options.max_fields,
        });
    }
    out.insert(path, value);
    Ok(())
}

/// Render a JSON scalar to its flat string form.
///
/// Numbers use `serde_json`'s canonical display — `i64`/`u64` round-trip exactly;
/// floats render with full precision. `null` becomes the empty string so the
/// Sigma `field: null` condition (matches empty) behaves correctly.
fn scalar_to_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => String::new(),
        // Callers only pass scalars; objects/arrays are handled structurally.
        serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
            unreachable!("scalar_to_string called on a container")
        }
    }
}

/// Recursively flatten one JSON value under `path_buf`.
///
/// `depth` counts nesting levels (top-level fields are depth 1); both objects
/// and arrays consume a level, so the recursion depth is bounded by
/// `options.max_depth` regardless of input shape.
fn flatten_into_buf(
    path_buf: &mut String,
    value: &serde_json::Value,
    out: &mut HashMap<String, String>,
    depth: usize,
    options: FlattenOptions,
) -> Result<(), FlattenError> {
    if depth > options.max_depth {
        return Err(FlattenError::DepthExceeded {
            max_depth: options.max_depth,
        });
    }

    match value {
        serde_json::Value::Object(map) => {
            let base_len = path_buf.len();
            for (key, val) in map {
                path_buf.push('.');
                path_buf.push_str(key);
                flatten_into_buf(path_buf, val, out, depth + 1, options)?;
                path_buf.truncate(base_len);
            }
        }

        serde_json::Value::Array(items) => match items.as_slice() {
            // Empty array: field carries no matchable value → empty string,
            // consistent with the null convention.
            [] => insert_field(out, path_buf.clone(), String::new(), options)?,

            // Single element collapses to the base key — the dominant real
            // case (e.g. one hash, one IP) should look like a plain field.
            [only] if !only.is_object() && !only.is_array() => {
                insert_field(out, path_buf.clone(), scalar_to_string(only), options)?;
            }

            _ => {
                let base_len = path_buf.len();
                // Indexed keys for exact per-element access…
                for (i, item) in items.iter().enumerate() {
                    path_buf.push('.');
                    let _ = write!(path_buf, "{i}");
                    flatten_into_buf(path_buf, item, out, depth + 1, options)?;
                    path_buf.truncate(base_len);
                }
                // …plus a newline-joined base key over the SCALAR elements so
                // `Field|contains` emulates "any element matches" (multi-value
                // field semantics à la Elasticsearch). Newline is the safest
                // separator: it cannot appear inside a JSON string without an
                // explicit \n escape, so accidental cross-element matches
                // require a pattern that itself spans lines. Trade-off
                // documented in the module docs.
                let scalars: Vec<String> = items
                    .iter()
                    .filter(|v| !v.is_object() && !v.is_array())
                    .map(scalar_to_string)
                    .collect();
                if !scalars.is_empty() {
                    insert_field(out, path_buf.clone(), scalars.join("\n"), options)?;
                }
            }
        },

        scalar => insert_field(out, path_buf.clone(), scalar_to_string(scalar), options)?,
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Streaming DeserializeSeed flattener (zero intermediate serde_json::Value DOM)
// ─────────────────────────────────────────────────────────────────────────────

/// Mutable state threaded through the streaming [`DeserializeSeed`] visitors.
struct FlattenState<'a> {
    scratch: &'a mut JsonScratch,
    options: FlattenOptions,
    max_depth: usize,
    error: Option<FlattenError>,
}

impl<'a> FlattenState<'a> {
    fn new(scratch: &'a mut JsonScratch, options: FlattenOptions) -> Self {
        Self {
            scratch,
            options,
            max_depth: options.max_depth.min(HARD_MAX_DEPTH),
            error: None,
        }
    }

    fn fail<E: de::Error>(&mut self, err: FlattenError) -> E {
        if self.error.is_none() {
            self.error = Some(err);
        }
        de::Error::custom("flattened event rejected")
    }

    fn check_depth<E: de::Error>(&mut self, depth: usize) -> Result<(), E> {
        if depth > self.max_depth {
            return Err(self.fail(FlattenError::DepthExceeded {
                max_depth: self.max_depth,
            }));
        }
        Ok(())
    }

    fn insert_path<E: de::Error>(&mut self, value: String) -> Result<(), E> {
        insert_field(
            &mut self.scratch.map,
            self.scratch.path_buf.clone(),
            value,
            self.options,
        )
        .map_err(|err| self.fail(err))
    }

    fn take_key_set(&mut self) -> Option<HashSet<String>> {
        if self.options.collision_policy == CollisionPolicy::StrictReject {
            let mut set = self.scratch.key_sets_pool.pop().unwrap_or_default();
            set.clear();
            Some(set)
        } else {
            None
        }
    }

    fn return_key_set(&mut self, mut set: HashSet<String>) {
        set.clear();
        if set.capacity() <= MAX_RETAINED_SCRATCH_FIELDS
            && self.scratch.key_sets_pool.len() < DEFAULT_MAX_DEPTH
        {
            self.scratch.key_sets_pool.push(set);
        }
    }

    fn flatten_map<'de, A: MapAccess<'de>>(
        &mut self,
        mut map: A,
        child_depth: usize,
        prepend_dot: bool,
    ) -> Result<(), A::Error> {
        let mut seen_keys = self.take_key_set();
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            let base_len = self.scratch.path_buf.len();
            if prepend_dot {
                self.scratch.path_buf.push('.');
            }
            self.scratch.path_buf.push_str(&key);

            if let Some(ref mut seen) = seen_keys {
                if seen.contains(key.as_ref()) {
                    let path = self.scratch.path_buf.clone();
                    return Err(self.fail(FlattenError::PathCollision { path }));
                }
                seen.insert(key.into_owned());
            }

            map.next_value_seed(ValueSeed {
                state: self,
                depth: child_depth,
            })?;
            self.scratch.path_buf.truncate(base_len);
        }
        if let Some(set) = seen_keys {
            self.return_key_set(set);
        }
        Ok(())
    }

    fn flatten_seq<'de, A: SeqAccess<'de>>(
        &mut self,
        mut seq: A,
        depth: usize,
    ) -> Result<(), A::Error> {
        let base_len = self.scratch.path_buf.len();
        let first = seq.next_element_seed(FirstElemSeed {
            state: self,
            depth,
            base_len,
        })?;

        let Some(first_elem) = first else {
            return self.insert_path(String::new());
        };

        let mut pending_first = first_elem;
        let mut scalars_joined = String::new();
        let mut has_scalars = false;
        let mut index = 1usize;

        while seq
            .next_element_seed(ArrayTailSeed {
                state: self,
                depth: depth + 1,
                base_len,
                index,
                pending_first: &mut pending_first,
                scalars_joined: &mut scalars_joined,
                has_scalars: &mut has_scalars,
            })?
            .is_some()
        {
            index += 1;
        }

        if let Some(only_scalar) = pending_first {
            self.insert_path(only_scalar)?;
        } else if has_scalars {
            self.insert_path(scalars_joined)?;
        }
        Ok(())
    }
}

fn push_scalar(joined: &mut String, has_scalars: &mut bool, scalar: &str) {
    if *has_scalars {
        joined.push('\n');
    } else {
        *has_scalars = true;
    }
    joined.push_str(scalar);
}

/// Top-level [`DeserializeSeed`] ensuring the root JSON value is an object.
struct RootSeed<'a, 's> {
    state: &'a mut FlattenState<'s>,
}

impl<'de> DeserializeSeed<'de> for RootSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(RootVisitor { state: self.state })
    }
}

struct RootVisitor<'a, 's> {
    state: &'a mut FlattenState<'s>,
}

impl RootVisitor<'_, '_> {
    fn reject_non_object<E: de::Error>(self) -> Result<(), E> {
        Err(self.state.fail(FlattenError::NotAnObject))
    }
}

impl<'de> Visitor<'de> for RootVisitor<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a top-level JSON object")
    }

    fn visit_bool<E: de::Error>(self, _v: bool) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_i64<E: de::Error>(self, _v: i64) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_u64<E: de::Error>(self, _v: u64) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_f64<E: de::Error>(self, _v: f64) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_str<E: de::Error>(self, _v: &str) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_string<E: de::Error>(self, _v: String) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.reject_non_object()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, _seq: A) -> Result<(), A::Error> {
        self.reject_non_object()
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        self.state.flatten_map(map, 1, false)
    }
}

/// [`DeserializeSeed`] for an object field value at `depth`.
struct ValueSeed<'a, 's> {
    state: &'a mut FlattenState<'s>,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for ValueSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.state.check_depth(self.depth)?;
        deserializer.deserialize_any(ValueVisitor {
            state: self.state,
            depth: self.depth,
            mode: ValueMode::ObjectField,
        })?;
        Ok(())
    }
}

/// [`DeserializeSeed`] for array element 0, deferring scalar insertion until
/// we know whether the array has 1 element (collapse) or >1 elements (`.0` + join).
struct FirstElemSeed<'a, 's> {
    state: &'a mut FlattenState<'s>,
    depth: usize,
    base_len: usize,
}

impl<'de> DeserializeSeed<'de> for FirstElemSeed<'_, '_> {
    type Value = Option<String>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(ValueVisitor {
            state: self.state,
            depth: self.depth,
            mode: ValueMode::ArrayFirstElem {
                base_len: self.base_len,
            },
        })
    }
}

/// [`DeserializeSeed`] for array elements at `index >= 1`.
struct ArrayTailSeed<'a, 's> {
    state: &'a mut FlattenState<'s>,
    depth: usize,
    base_len: usize,
    index: usize,
    pending_first: &'a mut Option<String>,
    scalars_joined: &'a mut String,
    has_scalars: &'a mut bool,
}

impl<'de> DeserializeSeed<'de> for ArrayTailSeed<'_, '_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.state.check_depth(self.depth)?;

        if let Some(first_scalar) = self.pending_first.take() {
            self.state.scratch.path_buf.push_str(".0");
            self.state.insert_path(first_scalar.clone())?;
            self.state.scratch.path_buf.truncate(self.base_len);
            push_scalar(self.scalars_joined, self.has_scalars, &first_scalar);
        }

        let _ = write!(self.state.scratch.path_buf, ".{}", self.index);
        let maybe_scalar = deserializer.deserialize_any(ValueVisitor {
            state: self.state,
            depth: self.depth,
            mode: ValueMode::ArrayTailElem,
        })?;
        self.state.scratch.path_buf.truncate(self.base_len);

        if let Some(scalar) = maybe_scalar {
            push_scalar(self.scalars_joined, self.has_scalars, &scalar);
        }
        Ok(())
    }
}

enum ValueMode {
    ObjectField,
    ArrayTailElem,
    ArrayFirstElem { base_len: usize },
}

struct ValueVisitor<'a, 's> {
    state: &'a mut FlattenState<'s>,
    depth: usize,
    mode: ValueMode,
}

impl ValueVisitor<'_, '_> {
    fn handle_scalar<E: de::Error>(self, s: String) -> Result<Option<String>, E> {
        match self.mode {
            ValueMode::ObjectField => {
                self.state.insert_path(s)?;
                Ok(None)
            }
            ValueMode::ArrayTailElem => {
                self.state.insert_path(s.clone())?;
                Ok(Some(s))
            }
            ValueMode::ArrayFirstElem { .. } => Ok(Some(s)),
        }
    }
}

impl<'de> Visitor<'de> for ValueVisitor<'_, '_> {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.handle_scalar(v.to_string())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.handle_scalar(v.to_string())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.handle_scalar(v.to_string())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        let s = serde_json::Number::from_f64(v).map_or_else(|| v.to_string(), |n| n.to_string());
        self.handle_scalar(s)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.handle_scalar(v.to_owned())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.handle_scalar(v)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.handle_scalar(String::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.handle_scalar(String::new())
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        match self.mode {
            ValueMode::ObjectField | ValueMode::ArrayTailElem => {
                self.state.flatten_map(map, self.depth + 1, true)?;
            }
            ValueMode::ArrayFirstElem { base_len } => {
                let next_depth = self.depth + 1;
                self.state.check_depth(next_depth)?;
                self.state.scratch.path_buf.push_str(".0");
                self.state.flatten_map(map, next_depth + 1, true)?;
                self.state.scratch.path_buf.truncate(base_len);
            }
        }
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        match self.mode {
            ValueMode::ObjectField | ValueMode::ArrayTailElem => {
                self.state.flatten_seq(seq, self.depth)?;
            }
            ValueMode::ArrayFirstElem { base_len } => {
                let next_depth = self.depth + 1;
                self.state.check_depth(next_depth)?;
                self.state.scratch.path_buf.push_str(".0");
                self.state.flatten_seq(seq, next_depth)?;
                self.state.scratch.path_buf.truncate(base_len);
            }
        }
        Ok(None)
    }
}

/// Stream-parse and flatten `json` directly into `scratch.map` without
/// allocating an intermediate [`serde_json::Value`] DOM.
fn flatten_str_into_scratch(
    json: &str,
    options: FlattenOptions,
    scratch: &mut JsonScratch,
) -> Result<(), FlattenError> {
    let mut de = serde_json::Deserializer::from_str(json);
    let mut state = FlattenState::new(scratch, options);
    let res = RootSeed { state: &mut state }.deserialize(&mut de);
    if let Some(err) = state.error.take() {
        return Err(err);
    }
    res.map_err(|e| FlattenError::Parse(e.to_string()))?;
    de.end().map_err(|e| FlattenError::Parse(e.to_string()))?;
    Ok(())
}

/// Helper to parse and flatten JSON while reusing thread-local scratch maps/buffers.
///
/// Uses an RAII [`Drop`] guard so early `Err` returns or panics never leak
/// partial state in thread-local storage, and falls back to a local temporary
/// [`JsonScratch`] if invoked re-entrantly from inside `f`.
///
/// # Errors
///
/// Returns [`FlattenError`] if `json` is invalid JSON, not a top-level object,
/// or violates [`FlattenOptions`] depth, field-count, or collision limits.
pub fn with_flattened_str<R>(
    json: &str,
    options: FlattenOptions,
    f: impl FnOnce(&HashMap<String, String>) -> R,
) -> Result<R, FlattenError> {
    JSON_SCRATCH.with(|cell| {
        if let Ok(mut borrowed) = cell.try_borrow_mut() {
            let guard = ScratchGuard(&mut borrowed);
            guard.0.reset();
            flatten_str_into_scratch(json, options, guard.0)?;
            Ok(f(&guard.0.map))
        } else {
            let mut local_scratch = JsonScratch::new();
            flatten_str_into_scratch(json, options, &mut local_scratch)?;
            Ok(f(&local_scratch.map))
        }
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// SigmaEngine convenience — defined HERE so engine.rs stays JSON-free
// ─────────────────────────────────────────────────────────────────────────────

impl SigmaEngine {
    /// Parse a JSON event string, flatten it, and evaluate it against all
    /// loaded rules using thread-local pooled buffers.
    ///
    /// ```
    /// # use null_sigma::SigmaEngine;
    /// let mut engine = SigmaEngine::new();
    /// engine.load_rule(r#"
    /// title: Encoded PowerShell
    /// logsource: {}
    /// detection:
    ///     sel:
    ///         process.command_line|contains: '-EncodedCommand'
    ///     condition: sel
    /// "#).unwrap();
    ///
    /// let matches = engine.evaluate_json(
    ///     r#"{"process": {"command_line": "powershell -EncodedCommand SQBFAFgA"}}"#,
    /// ).unwrap();
    /// assert_eq!(matches.len(), 1);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json<'a>(&'a self, json: &str) -> Result<Vec<RuleMatch<'a>>, FlattenError> {
        self.evaluate_json_with(json, FlattenOptions::default())
    }

    /// Parse a JSON event string with explicit [`FlattenOptions`], flatten it,
    /// and evaluate it against all loaded rules using thread-local pooled buffers.
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json_with<'a>(
        &'a self,
        json: &str,
        options: FlattenOptions,
    ) -> Result<Vec<RuleMatch<'a>>, FlattenError> {
        with_flattened_str(json, options, |event| self.evaluate_event(event))
    }

    /// Parse JSON and count matching rules reusing thread-local scratch maps without building [`RuleMatch`] payloads.
    ///
    /// Same semantics as [`Self::evaluate_json`], but skips result metadata
    /// allocation — use for throughput-sensitive JSONL ingestion paths.
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json_count(&self, json: &str) -> Result<usize, FlattenError> {
        self.evaluate_json_count_with(json, FlattenOptions::default())
    }

    /// Parse JSON with explicit [`FlattenOptions`] and count matching rules
    /// reusing thread-local scratch maps without building [`RuleMatch`] payloads.
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json_count_with(
        &self,
        json: &str,
        options: FlattenOptions,
    ) -> Result<usize, FlattenError> {
        with_flattened_str(json, options, |event| self.evaluate_event_count(event))
    }

    /// Parse JSON and evaluate into a reusable matches buffer using thread-local scratch maps.
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json_into<'a>(
        &'a self,
        json: &str,
        matches_buf: &mut Vec<RuleMatch<'a>>,
    ) -> Result<(), FlattenError> {
        self.evaluate_json_into_with(json, FlattenOptions::default(), matches_buf)
    }

    /// Parse JSON with explicit [`FlattenOptions`] and evaluate into a reusable
    /// matches buffer using thread-local scratch maps.
    ///
    /// # Errors
    ///
    /// Returns [`FlattenError`] for invalid JSON, non-object documents, or
    /// guard violations. Evaluation itself cannot fail.
    pub fn evaluate_json_into_with<'a>(
        &'a self,
        json: &str,
        options: FlattenOptions,
        matches_buf: &mut Vec<RuleMatch<'a>>,
    ) -> Result<(), FlattenError> {
        with_flattened_str(json, options, |event| {
            self.evaluate_event_into(event, matches_buf);
        })
    }
}
