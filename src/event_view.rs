use crate::fold::fold_str_into;
use std::collections::HashMap;
use std::hash::BuildHasher;

/// Maximum number of event fields stored on the stack without heap allocation.
///
/// Events exceeding this field count spill overflow values into a heap `Vec` and
/// bypass the zero-allocation inline guarantee.
pub const STACK_VALUES_CAPACITY: usize = 48;

/// Maximum per-thread pooled buffers retained across evaluations in `EventScratch`.
pub const MAX_SCRATCH_POOL_RETAIN: usize = 64;

/// Maximum retained per-buffer capacity (elements/bytes) before shrinking back on reset.
/// Sized to keep typical multi-kilobyte `CommandLine` / `ScriptBlockText` buffers warm while
/// releasing pathological megabyte payloads.
pub const MAX_SCRATCH_ENTRY_CAP: usize = 8_192;

/// Reusable thread-local scratchpad for [`EventView`] to eliminate per-event allocations.
#[derive(Debug, Default)]
pub struct EventScratch {
    /// Pooled key string allocations to avoid reallocating during key folding
    pub(crate) key_pool: Vec<String>,
    /// Pooled index vectors
    pub(crate) vec_pool: Vec<Vec<usize>>,
    /// Reusable index mapping folded key -> list of value indices in this event
    pub(crate) index: HashMap<String, Vec<usize>>,
    /// Pooled string allocations for folded values
    pub(crate) value_string_pool: Vec<String>,
    /// Reusable storage for cached folded values (Strings)
    pub(crate) value_folded: Vec<Option<String>>,
    /// Pooled char vector allocations
    pub(crate) char_vec_pool: Vec<Vec<char>>,
    /// Reusable storage for cached char vectors
    pub(crate) value_chars: Vec<Option<Vec<char>>>,
    /// Reusable storage for cached Bloom filters
    pub(crate) value_bloom: Vec<Option<crate::bloom::Bloom256>>,
}

impl EventScratch {
    /// Return retained pool sizes `(keys, vecs, value_strings, char_vecs)` for diagnostics.
    #[doc(hidden)]
    #[must_use]
    pub fn retained_pool_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.key_pool.len(),
            self.vec_pool.len(),
            self.value_string_pool.len(),
            self.char_vec_pool.len(),
        )
    }

    /// Reset and recycle event buffers into pools, bounding high-water retention
    /// so single oversized events cannot pin unbounded thread-local memory.
    pub(crate) fn reset(&mut self) {
        for (mut k, mut v) in self.index.drain() {
            if self.vec_pool.len() < MAX_SCRATCH_POOL_RETAIN
                && v.capacity() <= MAX_SCRATCH_ENTRY_CAP
            {
                v.clear();
                self.vec_pool.push(v);
            }
            if self.key_pool.len() < MAX_SCRATCH_POOL_RETAIN
                && k.capacity() <= MAX_SCRATCH_ENTRY_CAP
            {
                k.clear();
                self.key_pool.push(k);
            }
        }
        if self.index.capacity() > MAX_SCRATCH_ENTRY_CAP {
            self.index.shrink_to(MAX_SCRATCH_POOL_RETAIN);
        }

        for mut s in self.value_folded.drain(..).flatten() {
            if self.value_string_pool.len() < MAX_SCRATCH_POOL_RETAIN
                && s.capacity() <= MAX_SCRATCH_ENTRY_CAP
            {
                s.clear();
                self.value_string_pool.push(s);
            }
        }
        if self.value_folded.capacity() > MAX_SCRATCH_ENTRY_CAP {
            self.value_folded.shrink_to(MAX_SCRATCH_POOL_RETAIN);
        }

        for mut v in self.value_chars.drain(..).flatten() {
            if self.char_vec_pool.len() < MAX_SCRATCH_POOL_RETAIN
                && v.capacity() <= MAX_SCRATCH_ENTRY_CAP
            {
                v.clear();
                self.char_vec_pool.push(v);
            }
        }
        if self.value_chars.capacity() > MAX_SCRATCH_ENTRY_CAP {
            self.value_chars.shrink_to(MAX_SCRATCH_POOL_RETAIN);
        }

        self.value_bloom.clear();
        if self.value_bloom.capacity() > MAX_SCRATCH_ENTRY_CAP {
            self.value_bloom.shrink_to(MAX_SCRATCH_POOL_RETAIN);
        }
    }
}

/// Indirection for borrowed vs owned [`EventScratch`] references.
pub(crate) enum ScratchRef<'s> {
    Borrowed(&'s mut EventScratch),
    Owned(Box<EventScratch>),
}

impl std::ops::Deref for ScratchRef<'_> {
    type Target = EventScratch;
    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            ScratchRef::Borrowed(s) => s,
            ScratchRef::Owned(s) => s,
        }
    }
}

impl std::ops::DerefMut for ScratchRef<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            ScratchRef::Borrowed(s) => s,
            ScratchRef::Owned(s) => s,
        }
    }
}

enum FoldedKey<'a> {
    Borrowed(&'a str),
    Owned(String),
}

fn register_field_index(
    scratch: &mut EventScratch,
    canonical_slots: &mut [u32; 64],
    present_fields_mask: &mut u64,
    key: FoldedKey<'_>,
    idx: usize,
) {
    let folded: &str = match &key {
        FoldedKey::Borrowed(s) => s,
        FoldedKey::Owned(s) => s.as_str(),
    };

    if let Some(bit) = crate::field_mask::field_bit(folded) {
        let b = usize::from(bit);
        let mask = 1u64 << bit;
        if (*present_fields_mask & mask) == 0 {
            canonical_slots[b] = u32::try_from(idx).unwrap_or(u32::MAX);
        } else {
            canonical_slots[b] = u32::MAX;
        }
        *present_fields_mask |= mask;
    }

    if let Some(entry) = scratch.index.get_mut(folded) {
        entry.push(idx);
        if let FoldedKey::Owned(mut k) = key {
            if scratch.key_pool.len() < MAX_SCRATCH_POOL_RETAIN
                && k.capacity() <= MAX_SCRATCH_ENTRY_CAP
            {
                k.clear();
                scratch.key_pool.push(k);
            }
        }
    } else {
        let k = match key {
            FoldedKey::Owned(k) => k,
            FoldedKey::Borrowed(s) => {
                let mut k = scratch
                    .key_pool
                    .pop()
                    .unwrap_or_else(|| String::with_capacity(32));
                k.clear();
                k.push_str(s);
                k
            }
        };
        let mut v = scratch
            .vec_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(4));
        v.clear();
        v.push(idx);
        scratch.index.insert(k, v);
    }
}

/// Case-insensitive borrowed view over one event.
///
/// Field names are indexed by folded key at construction. Field *values* are
/// folded (and optionally char-tokenized for wildcards) lazily on first use
/// and cached for the lifetime of the view — typically one event evaluation
/// across all rules.
pub(crate) struct EventView<'a, 's> {
    scratch: ScratchRef<'s>,
    stack_values: [&'a str; STACK_VALUES_CAPACITY],
    heap_values: Vec<&'a str>,
    total_values: usize,
    canonical_slots: [u32; 64],
    present_fields_mask: u64,
    /// When true, all Bloom pre-rejection checks are skipped (used for differential parity verification).
    bypass_bloom: bool,
}

/// Borrowed representations of an event field value prepared for matching.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FieldInputs<'f> {
    pub(crate) raw: &'f str,
    pub(crate) folded: &'f str,
    pub(crate) chars: Option<&'f [char]>,
    pub(crate) bloom: crate::bloom::Bloom256,
}

impl<'a> EventView<'a, 'static> {
    /// Build a one-pass case-insensitive index over event keys (allocates standalone scratch).
    #[must_use]
    pub(crate) fn from_map<S: BuildHasher>(event: &'a HashMap<String, String, S>) -> Self {
        let scratch = Box::new(EventScratch::default());
        Self::build_view(ScratchRef::Owned(scratch), event)
    }
}

impl<'a, 's> EventView<'a, 's> {
    /// Build a one-pass case-insensitive index using thread-local pooled scratch (zero-allocation).
    #[must_use]
    pub(crate) fn from_scratch_and_map<S: BuildHasher>(
        scratch: &'s mut EventScratch,
        event: &'a HashMap<String, String, S>,
    ) -> Self {
        Self::build_view(ScratchRef::Borrowed(scratch), event)
    }

    fn build_view<S: BuildHasher>(
        mut scratch_ref: ScratchRef<'s>,
        event: &'a HashMap<String, String, S>,
    ) -> Self {
        scratch_ref.reset();
        let num_fields = event.len();
        scratch_ref.value_folded.resize_with(num_fields, || None);
        scratch_ref.value_chars.resize_with(num_fields, || None);
        scratch_ref.value_bloom.resize_with(num_fields, || None);

        let mut stack_values = [""; STACK_VALUES_CAPACITY];
        let mut heap_values = if num_fields > STACK_VALUES_CAPACITY {
            Vec::with_capacity(num_fields - STACK_VALUES_CAPACITY)
        } else {
            Vec::new()
        };
        let mut canonical_slots = [u32::MAX; 64];
        let mut present_fields_mask: u64 = 0;
        let mut total_values = 0;

        let mut key_buf = [0u8; 64];

        for (key, value) in event {
            let idx = total_values;
            total_values += 1;
            if idx < STACK_VALUES_CAPACITY {
                stack_values[idx] = value.as_str();
            } else {
                heap_values.push(value.as_str());
            }

            if key.len() <= 64 && key.is_ascii() {
                let kbytes = key.as_bytes();
                for (dst, &src) in key_buf[..key.len()].iter_mut().zip(kbytes) {
                    *dst = src.to_ascii_lowercase();
                }
                let Ok(folded_str) = std::str::from_utf8(&key_buf[..key.len()]) else {
                    continue;
                };
                register_field_index(
                    &mut scratch_ref,
                    &mut canonical_slots,
                    &mut present_fields_mask,
                    FoldedKey::Borrowed(folded_str),
                    idx,
                );
            } else {
                let mut k = scratch_ref
                    .key_pool
                    .pop()
                    .unwrap_or_else(|| String::with_capacity(key.len().max(32)));
                fold_str_into(&mut k, key);
                register_field_index(
                    &mut scratch_ref,
                    &mut canonical_slots,
                    &mut present_fields_mask,
                    FoldedKey::Owned(k),
                    idx,
                );
            }
        }

        Self {
            scratch: scratch_ref,
            stack_values,
            heap_values,
            total_values,
            canonical_slots,
            present_fields_mask,
            bypass_bloom: false,
        }
    }

    /// Enable or disable Bloom filter bypassing on this view (for differential soundness tests).
    #[inline]
    pub(crate) fn set_bypass_bloom(&mut self, bypass: bool) {
        self.bypass_bloom = bypass;
    }

    /// 64-bit mask of canonical fields present in this event.
    #[inline]
    #[must_use]
    pub(crate) fn present_fields_mask(&self) -> u64 {
        self.present_fields_mask
    }

    /// Return the single value index for a canonical field bit, or `u32::MAX` if multi-value / absent.
    #[inline]
    #[must_use]
    pub(crate) fn canonical_slot(&self, bit: u8) -> u32 {
        self.canonical_slots
            .get(usize::from(bit))
            .copied()
            .unwrap_or(u32::MAX)
    }

    /// Return the indices slice for a folded field, or `None` if absent.
    #[inline]
    #[must_use]
    pub(crate) fn field_indices(&self, field_folded: &str) -> Option<&[usize]> {
        self.scratch.index.get(field_folded).map(Vec::as_slice)
    }

    /// Visit value indices mapped to canonical `bit` (across all aliases if multi-key),
    /// or look up `fallback_folded` when `bit >= 64`.
    ///
    /// Short-circuits and returns `true` as soon as `f(idx)` returns `true`;
    /// returns `false` if absent or `f` returns `false` for all indices.
    #[allow(dead_code)] // Consumed by engine.rs multi-alias slot traversal
    #[inline]
    pub(crate) fn for_each_slot_index_or<F>(&self, bit: u8, fallback_folded: &str, mut f: F) -> bool
    where
        F: FnMut(usize) -> bool,
    {
        if usize::from(bit) < 64 {
            if (self.present_fields_mask & (1u64 << bit)) == 0 {
                return false;
            }
            let slot_idx = self.canonical_slots[usize::from(bit)];
            if slot_idx != u32::MAX {
                return f(slot_idx as usize);
            }
            for &alias in crate::field_mask::bit_fields(bit) {
                if let Some(indices) = self.scratch.index.get(alias) {
                    for &idx in indices {
                        if f(idx) {
                            return true;
                        }
                    }
                }
            }
            return false;
        }

        if !fallback_folded.is_empty() {
            if let Some(indices) = self.scratch.index.get(fallback_folded) {
                for &idx in indices {
                    if f(idx) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Collect all value indices for `bit` (including all aliases in
    /// [`crate::field_mask::bit_fields`] when `canonical_slot == u32::MAX`, deduplicated)
    /// or for `field_folded` when `bit` is `None` (or `>= 64`).
    ///
    /// Avoids heap allocation when `<= 8` indices are present by returning a slice into `stack`.
    #[allow(dead_code)] // Consumed by engine.rs / matcher.rs multi-alias index collection
    #[inline]
    #[must_use]
    pub(crate) fn collect_slot_indices<'b>(
        &self,
        bit: Option<u8>,
        field_folded: &str,
        stack: &'b mut [usize; 8],
        heap: &'b mut Vec<usize>,
    ) -> &'b [usize] {
        #[inline]
        fn push_unique_index(
            idx: usize,
            stack_len: &mut usize,
            stack: &mut [usize; 8],
            heap: &mut Vec<usize>,
            spilled: &mut bool,
        ) {
            if !*spilled {
                if stack[..*stack_len].contains(&idx) {
                    return;
                }
                if *stack_len < stack.len() {
                    stack[*stack_len] = idx;
                    *stack_len += 1;
                    return;
                }
                heap.clear();
                heap.extend_from_slice(&stack[..*stack_len]);
                *spilled = true;
            }
            heap.push(idx);
        }

        if let Some(b) = bit {
            if usize::from(b) < 64 {
                if (self.present_fields_mask & (1u64 << b)) == 0 {
                    return &[];
                }
                let slot_idx = self.canonical_slots[usize::from(b)];
                if slot_idx != u32::MAX {
                    stack[0] = slot_idx as usize;
                    return &stack[..1];
                }
                let mut stack_len = 0usize;
                let mut spilled = false;
                for &alias in crate::field_mask::bit_fields(b) {
                    if let Some(indices) = self.scratch.index.get(alias) {
                        for &idx in indices {
                            push_unique_index(idx, &mut stack_len, stack, heap, &mut spilled);
                        }
                    }
                }
                if spilled {
                    heap.sort_unstable();
                    heap.dedup();
                    return heap.as_slice();
                }
                return &stack[..stack_len];
            }
        }

        let Some(stored) = self.scratch.index.get(field_folded) else {
            return &[];
        };
        if stored.len() <= stack.len() {
            stack[..stored.len()].copy_from_slice(stored);
            return &stack[..stored.len()];
        }
        heap.clear();
        heap.extend_from_slice(stored);
        heap.as_slice()
    }

    /// Total number of raw values stored in this event view.
    #[inline]
    #[must_use]
    pub(crate) fn total_values(&self) -> usize {
        self.total_values
    }

    /// Iterate values whose field name folds to `field_folded`.
    #[cfg(test)]
    pub(crate) fn values_for_field<'m>(
        &'m self,
        field_folded: &'m str,
    ) -> impl Iterator<Item = (usize, &'a str)> + 'm {
        self.scratch
            .index
            .get(field_folded)
            .into_iter()
            .flat_map(move |indices| indices.iter().copied().map(|idx| (idx, self.raw_at(idx))))
    }

    /// Iterate all values with stable per-event indices.
    #[cfg(test)]
    pub(crate) fn values_all(&self) -> impl Iterator<Item = (usize, &'a str)> + '_ {
        (0..self.total_values).map(|idx| (idx, self.raw_at(idx)))
    }

    /// Does at least one field with this folded name exist?
    #[must_use]
    pub(crate) fn has_field_folded(&self, field_folded: &str) -> bool {
        if let Some(bit) = crate::field_mask::field_bit(field_folded) {
            return (self.present_fields_mask & (1u64 << bit)) != 0;
        }
        self.scratch
            .index
            .get(field_folded)
            .is_some_and(|indices| !indices.is_empty())
    }

    /// Ensure the folded (lowercased) form of `idx` is cached.
    pub(crate) fn ensure_folded(&mut self, idx: usize) {
        debug_assert!(idx < self.total_values);
        if self.scratch.value_folded[idx].is_none() {
            let raw = self.raw_at(idx);
            let mut s = self
                .scratch
                .value_string_pool
                .pop()
                .unwrap_or_else(|| String::with_capacity(128));
            fold_str_into(&mut s, raw);
            self.scratch.value_folded[idx] = Some(s);
        }
    }

    /// Borrow the cached folded value. Call [`Self::ensure_folded`] first.
    #[must_use]
    pub(crate) fn folded_at(&self, idx: usize) -> &str {
        self.scratch.value_folded[idx]
            .as_deref()
            .expect("ensure_folded must be called before folded_at")
    }

    /// Ensure `idx` has a char vector of its folded form (for wildcard matching).
    pub(crate) fn ensure_chars(&mut self, idx: usize) {
        self.ensure_folded(idx);
        if self.scratch.value_chars[idx].is_none() {
            let mut v = self
                .scratch
                .char_vec_pool
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(128));
            v.clear();
            let folded = self.scratch.value_folded[idx]
                .as_deref()
                .expect("ensure_folded just ran");
            v.extend(folded.chars());
            self.scratch.value_chars[idx] = Some(v);
        }
    }

    /// Ensure the 256-bit bigram bloom filter for `idx` is computed and cached.
    pub(crate) fn ensure_bloom(&mut self, idx: usize) {
        debug_assert!(idx < self.total_values);
        if self.bypass_bloom {
            self.scratch.value_bloom[idx] = Some(crate::bloom::Bloom256::ALL_ONES);
        } else if self.scratch.value_bloom[idx].is_none() {
            let raw = self.raw_at(idx);
            self.scratch.value_bloom[idx] = Some(crate::bloom::compute_event_bloom256(raw));
        }
    }

    /// Borrow the cached 256-bit bloom mask. Call [`Self::ensure_bloom`] first.
    #[inline]
    #[must_use]
    pub(crate) fn bloom_at(&self, idx: usize) -> crate::bloom::Bloom256 {
        if self.bypass_bloom {
            crate::bloom::Bloom256::ALL_ONES
        } else {
            self.scratch.value_bloom[idx].expect("ensure_bloom must be called before bloom_at")
        }
    }

    /// Borrow the cached folded char vector. Call [`Self::ensure_chars`] first.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn chars_at(&self, idx: usize) -> &[char] {
        self.scratch.value_chars[idx]
            .as_deref()
            .expect("ensure_chars must be called before chars_at")
    }

    /// Raw (unfolded) event value at `idx`.
    #[inline]
    #[must_use]
    pub(crate) fn raw_at(&self, idx: usize) -> &'a str {
        if idx < STACK_VALUES_CAPACITY {
            self.stack_values[idx]
        } else {
            self.heap_values[idx - STACK_VALUES_CAPACITY]
        }
    }

    /// Borrow raw + folded (+ optional chars) + 256-bit bloom mask after caches are prepared.
    ///
    /// Returns a [`FieldInputs`] view over the value at `idx`.
    #[must_use]
    pub(crate) fn match_inputs(&self, idx: usize, with_chars: bool) -> FieldInputs<'_> {
        let raw = self.raw_at(idx);
        let folded = self.scratch.value_folded[idx]
            .as_deref()
            .expect("ensure_folded/ensure_chars must run before match_inputs");
        let chars = if with_chars {
            Some(
                self.scratch.value_chars[idx]
                    .as_deref()
                    .expect("ensure_chars must run before match_inputs(with_chars)"),
            )
        } else {
            None
        };
        let bloom = if self.bypass_bloom {
            crate::bloom::Bloom256::ALL_ONES
        } else {
            self.scratch.value_bloom[idx].unwrap_or(crate::bloom::Bloom256::ALL_ONES)
        };
        FieldInputs {
            raw,
            folded,
            chars,
            bloom,
        }
    }
}

impl Drop for EventView<'_, '_> {
    fn drop(&mut self) {
        if matches!(self.scratch, ScratchRef::Borrowed(_)) {
            self.scratch.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{EventScratch, EventView};
    use crate::bloom::Bloom256;
    use std::collections::HashMap;

    #[test]
    fn duplicate_case_keys_are_preserved() {
        let mut event = HashMap::new();
        event.insert("Image".to_string(), "A".to_string());
        event.insert("image".to_string(), "B".to_string());
        event.insert("Other".to_string(), "C".to_string());

        let view = EventView::from_map(&event);
        let mut vals: Vec<&str> = view.values_for_field("image").map(|(_, v)| v).collect();
        vals.sort_unstable();
        assert_eq!(vals, vec!["A", "B"]);
    }

    #[test]
    fn keyword_iteration_covers_all_values() {
        let mut event = HashMap::new();
        event.insert("A".to_string(), "1".to_string());
        event.insert("B".to_string(), "2".to_string());
        event.insert("C".to_string(), "3".to_string());
        let view = EventView::from_map(&event);
        assert_eq!(view.values_all().count(), 3);
    }

    #[test]
    fn folded_value_is_cached_and_matches_final_sigma() {
        let mut event = HashMap::new();
        event.insert("CommandLine".to_string(), "PowerShell -ENC ΑΒΣ".to_string());
        let mut view = EventView::from_map(&event);
        let idx = view.values_for_field("commandline").next().unwrap().0;
        view.ensure_folded(idx);
        assert_eq!(view.folded_at(idx), "powershell -enc αβς");
        // Second call must return the same cached string (pointer-stable after ensure).
        let ptr1 = view.folded_at(idx).as_ptr();
        let ptr2 = view.folded_at(idx).as_ptr();
        assert_eq!(ptr1, ptr2);
    }

    #[test]
    fn chars_cache_matches_folded_string() {
        let mut event = HashMap::new();
        event.insert("Image".to_string(), "TeSt.EXE".to_string());
        let mut view = EventView::from_map(&event);
        let idx = view.values_for_field("image").next().unwrap().0;
        view.ensure_chars(idx);
        let expected: Vec<char> = "test.exe".chars().collect();
        assert_eq!(view.chars_at(idx), expected.as_slice());
    }

    #[test]
    fn present_fields_mask_matches_canonical_keys() {
        let mut event = HashMap::new();
        event.insert("CommandLine".to_string(), "foo".to_string());
        event.insert("Image".to_string(), "bar".to_string());
        event.insert("CustomNonCanonicalField".to_string(), "baz".to_string());

        let view = EventView::from_map(&event);
        let mask = view.present_fields_mask();

        let cmdline_bit = crate::field_mask::field_bit("commandline").unwrap();
        let image_bit = crate::field_mask::field_bit("image").unwrap();

        assert_ne!(mask & (1 << cmdline_bit), 0);
        assert_ne!(mask & (1 << image_bit), 0);
        assert_eq!(mask, (1 << cmdline_bit) | (1 << image_bit));
    }

    #[test]
    fn bloom_filter_is_cached_and_consistent_and_uncached_is_all_ones() {
        let mut event = HashMap::new();
        event.insert("CommandLine".to_string(), "cmd.exe /c echo hi".to_string());
        let mut view = EventView::from_map(&event);
        let idx = view.values_for_field("commandline").next().unwrap().0;
        view.ensure_folded(idx);
        assert_eq!(view.match_inputs(idx, false).bloom, Bloom256::ALL_ONES);

        view.ensure_bloom(idx);
        let b = view.bloom_at(idx);
        assert!(!b.is_empty());
        let needle_b = crate::bloom::compute_bloom256("echo hi");
        assert!(needle_b.is_subset_of(&b));
        assert_eq!(view.match_inputs(idx, false).bloom, b);
    }

    #[test]
    fn collect_slot_indices_collects_all_aliases_without_heap_alloc_up_to_8() {
        let mut event = HashMap::new();
        event.insert("CommandLine".to_string(), "v1".to_string());
        event.insert("command_line".to_string(), "v2".to_string());
        event.insert("COMMANDLINE".to_string(), "v3".to_string());
        event.insert("COMMAND_LINE".to_string(), "v4".to_string());

        let view = EventView::from_map(&event);
        assert_eq!(view.canonical_slot(0), u32::MAX);

        let mut stack = [0usize; 8];
        let mut heap = Vec::new();
        let indices = view.collect_slot_indices(Some(0), "commandline", &mut stack, &mut heap);
        let mut vals: Vec<&str> = indices.iter().map(|&i| view.raw_at(i)).collect();
        assert_eq!(heap.capacity(), 0);
        vals.sort_unstable();
        assert_eq!(vals, vec!["v1", "v2", "v3", "v4"]);
    }

    #[test]
    fn collect_slot_indices_spills_to_heap_above_8_and_resets_for_small_calls() {
        let mut event = HashMap::new();
        let keys = [
            "CommandLine",
            "commandline",
            "COMMANDLINE",
            "commandLine",
            "Command_Line",
            "command_line",
            "COMMAND_LINE",
            "cOmMaNdLiNe",
            "CoMmAnDlInE",
            "cOmMaNd_LiNe",
        ];
        for (i, key) in keys.iter().enumerate() {
            event.insert((*key).to_string(), format!("val_{i}"));
        }
        event.insert("Image".to_string(), "only_image".to_string());

        let view = EventView::from_map(&event);
        let mut stack = [0usize; 8];
        let mut heap = Vec::new();
        let indices = view.collect_slot_indices(Some(0), "commandline", &mut stack, &mut heap);
        assert_eq!(indices.len(), 10);
        let mut dedup_check = indices.to_vec();
        dedup_check.sort_unstable();
        dedup_check.dedup();
        assert_eq!(dedup_check.len(), 10);

        // Reusing the same non-empty `heap` for a <= 8 lookup must return `&stack[..]` cleanly.
        let image_indices = view.collect_slot_indices(Some(1), "image", &mut stack, &mut heap);
        assert_eq!(image_indices.len(), 1);
        assert_eq!(view.raw_at(image_indices[0]), "only_image");

        // Absent canonical field returns empty slice.
        assert!(view
            .collect_slot_indices(Some(2), "parentimage", &mut stack, &mut heap)
            .is_empty());

        // Non-canonical fallback.
        assert!(view
            .collect_slot_indices(None, "missing_field", &mut stack, &mut heap)
            .is_empty());
    }

    #[test]
    fn for_each_slot_index_or_visits_all_aliases_and_fallback() {
        let mut event = HashMap::new();
        event.insert("CommandLine".to_string(), "alpha".to_string());
        event.insert("command_line".to_string(), "beta".to_string());
        event.insert("EventID".to_string(), "4688".to_string());

        let view = EventView::from_map(&event);
        let mut visited = Vec::new();
        let stopped = view.for_each_slot_index_or(0, "commandline", |idx| {
            visited.push(view.raw_at(idx));
            false
        });
        assert!(!stopped);
        visited.sort_unstable();
        assert_eq!(visited, vec!["alpha", "beta"]);

        assert!(view.for_each_slot_index_or(0, "commandline", |idx| { view.raw_at(idx) == "beta" }));
        assert!(!view.for_each_slot_index_or(1, "image", |_| true));

        // Out-of-range bit falls back to `fallback_folded`.
        let mut event_ids = Vec::new();
        let hit = view.for_each_slot_index_or(u8::MAX, "eventid", |idx| {
            event_ids.push(view.raw_at(idx));
            true
        });
        assert!(hit);
        assert_eq!(event_ids, vec!["4688"]);
    }

    #[test]
    fn scratch_reset_clears_and_reuses_keys_on_slow_path() {
        let mut scratch = EventScratch::default();
        let long_or_unicode_key = format!("Custom_Key_Σ_{}", "x".repeat(64));

        {
            let mut event = HashMap::new();
            event.insert(long_or_unicode_key.clone(), "v1".to_string());
            let _view = EventView::from_scratch_and_map(&mut scratch, &event);
        }

        // After drop, borrowed scratch was reset and key was cleared before pushing to key_pool.
        assert_eq!(scratch.retained_pool_counts().0, 1);
        assert!(scratch.key_pool[0].is_empty());

        let pooled_ptr = scratch.key_pool[0].as_ptr();
        {
            let mut event2 = HashMap::new();
            event2.insert(long_or_unicode_key, "v2".to_string());
            let view2 = EventView::from_scratch_and_map(&mut scratch, &event2);
            // Key was popped from key_pool (reused without new heap alloc).
            let (stored_k, _) = view2.scratch.index.iter().next().unwrap();
            assert_eq!(stored_k.as_ptr(), pooled_ptr);
        }
    }
}
