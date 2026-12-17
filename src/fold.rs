/// Fold `raw` into `buf` using full Unicode lowercase (`str::to_lowercase`) semantics.
///
/// Clears `buf` first and reuses its existing capacity. Pure ASCII inputs take
/// a byte-level fast path with zero intermediate allocation, while non-ASCII
/// inputs delegate to [`str::to_lowercase`] so context-sensitive mappings
/// (such as final Greek sigma `\u{03A3}` -> `\u{03C2}`) match [`fold_key`] and
/// [`fold_value`] identically.
#[inline]
pub(crate) fn fold_str_into(buf: &mut String, raw: &str) {
    buf.clear();
    if raw.is_ascii() {
        buf.reserve(raw.len());
        for b in raw.bytes() {
            buf.push(char::from(b.to_ascii_lowercase()));
        }
    } else {
        buf.push_str(&raw.to_lowercase());
    }
}

/// Fold event/rule field keys for case-insensitive matching.
#[inline]
#[must_use]
pub(crate) fn fold_key(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
    }
}

/// Fold string values for case-insensitive matching.
#[inline]
#[must_use]
pub(crate) fn fold_value(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.to_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::{fold_key, fold_str_into, fold_value};

    #[test]
    fn fold_helpers_match_std_lowercase_including_final_sigma() {
        let samples = [
            "",
            "CommandLine",
            "IMAGE",
            "İstanbul",
            "ß",
            "σ",
            "Σ",
            "ΑΒΣ",
            "Straße",
            "C:\\Windows\\System32\\CMD.EXE",
        ];
        let mut buf = String::with_capacity(64);
        for sample in samples {
            let expected = sample.to_lowercase();
            assert_eq!(fold_key(sample), expected);
            assert_eq!(fold_value(sample), expected);
            buf.push_str("stale_prefix");
            fold_str_into(&mut buf, sample);
            assert_eq!(buf, expected);
        }
        assert_eq!(fold_value("ΑΒΣ"), "αβς");
    }

    #[test]
    fn fold_str_into_reuses_buffer_capacity_on_ascii() {
        let mut buf = String::with_capacity(64);
        let ptr = buf.as_ptr();
        let cap = buf.capacity();
        fold_str_into(&mut buf, "PowerShell.EXE -NoProfile");
        assert_eq!(buf, "powershell.exe -noprofile");
        assert_eq!(buf.as_ptr(), ptr);
        assert_eq!(buf.capacity(), cap);
    }
}
