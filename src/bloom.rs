// =============================================================================
// Sigma Rule Engine — 256-Bit Rolling Bigram Bloom Filter (`Bloom256`)
// =============================================================================
// High-volume string conditions (especially `CommandLine|contains`) can dominate
// matcher latency when candidate rules search long text buffers.
//
// `Bloom256` computes a 256-bit (`[u64; 4]`) rolling bigram filter over
// ASCII-lowercased text:
//   - An event field's bloom mask is computed lazily in O(L) time.
//   - If non-ASCII bytes are present, `Bloom256::ALL_ONES` is returned so
//     Unicode case-folding edge cases never suffer false-negative pruning.
//   - A needle's bloom mask is precomputed once at rule load time.
//   - If `!needle_bloom.is_subset_of(&event_bloom)`, the needle CANNOT match.
//
// Rejects non-matching ASCII substring checks in 4 `u64` bitwise checks before
// any byte scan occurs.
// =============================================================================

/// 256-bit rolling bigram bloom filter (`[u64; 4]`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct Bloom256(pub [u64; 4]);

impl Bloom256 {
    pub const ZERO: Bloom256 = Bloom256([0; 4]);
    /// Top element of the 256-bit Bloom lattice (all bits set).
    ///
    /// Used on the event/haystack side when non-ASCII Unicode characters prevent
    /// proving soundness of ASCII-lowercased bigram filtering: every needle mask
    /// is trivially a subset of `ALL_ONES`, bypassing Bloom rejection cleanly.
    pub const ALL_ONES: Bloom256 = Bloom256([u64::MAX; 4]);

    #[inline(always)]
    #[allow(clippy::inline_always)]
    #[must_use]
    pub fn count_ones(&self) -> u32 {
        self.0[0].count_ones()
            + self.0[1].count_ones()
            + self.0[2].count_ones()
            + self.0[3].count_ones()
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }

    #[inline(always)]
    #[allow(clippy::inline_always, clippy::needless_bitwise_bool)]
    #[must_use]
    pub fn is_subset_of(&self, haystack: &Bloom256) -> bool {
        (self.0[0] & haystack.0[0] == self.0[0])
            & (self.0[1] & haystack.0[1] == self.0[1])
            & (self.0[2] & haystack.0[2] == self.0[2])
            & (self.0[3] & haystack.0[3] == self.0[3])
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    #[must_use]
    pub fn intersect(&self, other: &Bloom256) -> Bloom256 {
        Bloom256([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    #[must_use]
    pub fn union(&self, other: &Bloom256) -> Bloom256 {
        Bloom256([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub fn set_bit(&mut self, h: usize) {
        let word = (h >> 6) & 3;
        let bit = h & 63;
        self.0[word] |= 1u64 << bit;
    }
}

/// Compute a 256-bit bigram bloom filter over case-folded ASCII bytes.
///
/// Returns `Bloom256::ZERO` if the string has fewer than 2 characters (not enough for bigrams).
#[inline]
#[must_use]
pub fn compute_bloom256(s: &str) -> Bloom256 {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return Bloom256::ZERO;
    }
    let mut bloom = Bloom256::ZERO;
    let mut prev = bytes[0].to_ascii_lowercase();
    for &curr_raw in &bytes[1..] {
        let curr = curr_raw.to_ascii_lowercase();
        let h = ((usize::from(prev) * 31) ^ usize::from(curr)) & 255;
        let word = (h >> 6) & 3;
        let bit = h & 63;
        bloom.0[word] |= 1u64 << bit;
        prev = curr;
    }
    bloom
}

/// Compute a sound 256-bit event-side Bloom filter over an event field value.
///
/// When `raw` is strictly ASCII, `raw.to_lowercase()` is byte-for-byte identical
/// to `raw.to_ascii_lowercase()`, so ASCII bigram hashing is exact.
/// When `raw` contains any non-ASCII byte (e.g. Unicode uppercase, Kelvin sign `\u{212A}`,
/// Turkish `\u{0130}`, accented letters), returns `Bloom256::ALL_ONES` to conservatively
/// disable Bloom pruning rather than risk a false negative from Unicode case-folding.
#[inline]
#[must_use]
pub(crate) fn compute_event_bloom256(raw: &str) -> Bloom256 {
    if !raw.is_ascii() {
        return Bloom256::ALL_ONES;
    }
    compute_bloom256(raw)
}

/// Compute a sound 256-bit needle-side Bloom filter over a case-folded literal needle.
///
/// Returns `Bloom256::ZERO` (skipping Bloom pruning) whenever the needle contains
/// any non-ASCII character or fewer than 2 bytes.
#[inline]
#[must_use]
pub(crate) fn compute_needle_bloom256(folded: &str) -> Bloom256 {
    if !folded.is_ascii() {
        return Bloom256::ZERO;
    }
    compute_bloom256(folded)
}

/// Compute bloom mask from pattern tokens by accumulating bigrams from all
/// contiguous literal segments of length >= 2.
#[must_use]
pub(crate) fn compute_tokens_bloom256(tokens: &[crate::types::PatToken]) -> Bloom256 {
    use crate::types::PatToken;
    let mut bloom = Bloom256::ZERO;
    let mut prev_ascii: Option<u8> = None;
    for token in tokens {
        match token {
            PatToken::Lit(c) if c.is_ascii() => {
                let curr = *c as u8;
                if let Some(prev) = prev_ascii {
                    let b0 = prev.to_ascii_lowercase();
                    let b1 = curr.to_ascii_lowercase();
                    let h = ((usize::from(b0) * 31) ^ usize::from(b1)) & 255;
                    bloom.set_bit(h);
                }
                prev_ascii = Some(curr);
            }
            _ => {
                prev_ascii = None;
            }
        }
    }
    bloom
}

/// Legacy 64-bit bigram bloom filter over case-folded ASCII bytes.
#[allow(dead_code)]
#[inline]
#[must_use]
pub(crate) fn compute_bloom64(s: &str) -> u64 {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return 0;
    }
    let mut bloom = 0u64;
    for window in bytes.windows(2) {
        let b0 = window[0].to_ascii_lowercase();
        let b1 = window[1].to_ascii_lowercase();
        let h = ((u64::from(b0) * 31) ^ u64::from(b1)) & 63;
        bloom |= 1u64 << h;
    }
    bloom
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bloom256_subset_property() {
        let haystack = "C:\\Windows\\System32\\cmd.exe /c echo hello";
        let needle1 = "cmd.exe";
        let needle2 = "echo hello";
        let needle_absent = "powershell";

        let h_bloom = compute_bloom256(haystack);
        let n1_bloom = compute_bloom256(needle1);
        let n2_bloom = compute_bloom256(needle2);
        let absent_bloom = compute_bloom256(needle_absent);

        assert!(!h_bloom.is_empty());
        assert!(!n1_bloom.is_empty());
        assert!(!n2_bloom.is_empty());
        assert!(!absent_bloom.is_empty());

        // Substrings must be subsets of haystack bloom
        assert!(n1_bloom.is_subset_of(&h_bloom));
        assert!(n2_bloom.is_subset_of(&h_bloom));

        // Absent needle must NOT be a subset
        assert!(!absent_bloom.is_subset_of(&h_bloom));
    }

    #[test]
    fn test_bloom256_case_insensitivity() {
        let a = compute_bloom256("PowerShell.EXE");
        let b = compute_bloom256("powershell.exe");
        assert_eq!(a, b);
    }

    #[test]
    fn test_tokens_bloom256() {
        use crate::types::PatToken;
        let tokens = vec![
            PatToken::Star,
            PatToken::Lit('c'),
            PatToken::Lit('m'),
            PatToken::Lit('d'),
            PatToken::Star,
            PatToken::Lit('e'),
            PatToken::Lit('x'),
            PatToken::Lit('e'),
        ];
        let t_bloom = compute_tokens_bloom256(&tokens);
        let h_bloom = compute_bloom256("c:\\temp\\cmd_test_exe.txt");
        assert!(!t_bloom.is_empty());
        assert!(t_bloom.is_subset_of(&h_bloom));

        let h_absent = compute_bloom256("notepad");
        assert!(!t_bloom.is_subset_of(&h_absent));
    }
}
