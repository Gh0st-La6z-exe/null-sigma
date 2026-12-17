// =============================================================================
// Sigma Rule Engine — Field-Presence Bitmask
// =============================================================================
// Maps canonical Sigma field names (and common snake_case aliases) to a compact
// 64-bit mask representation.
//
// Allows O(1) single-cycle bitwise rejection of rules that require fields absent
// from the event being evaluated.
// =============================================================================

/// Canonical Sigma field names and their `snake_case` aliases indexed by bit slot (`0..64`).
///
/// The first entry in each slice is the canonical folded Sigma name returned by [`bit_field`].
/// Every entry in `CANONICAL_FIELDS[bit]` maps back to `Some(bit)` via [`field_bit`].
pub(crate) const CANONICAL_FIELDS: [&[&str]; 64] = [
    &["commandline", "command_line"],
    &["image"],
    &["parentimage", "parent_image"],
    &["parentcommandline", "parent_command_line"],
    &["originalfilename", "original_file_name"],
    &["currentdirectory", "current_directory"],
    &["user"],
    &["logonid", "logon_id"],
    &["integritylevel", "integrity_level"],
    &["hashes"],
    &["processid", "process_id"],
    &["parentprocessid", "parent_process_id"],
    &["processguid", "process_guid"],
    &["parentprocessguid", "parent_process_guid"],
    &["company"],
    &["product"],
    &["description"],
    &["fileversion", "file_version"],
    &["targetfilename", "target_filename"],
    &["targetobject", "target_object"],
    &["details"],
    &["destinationip", "destination_ip"],
    &["destinationport", "destination_port"],
    &["destinationhostname", "destination_hostname"],
    &["sourceip", "source_ip"],
    &["sourceport", "source_port"],
    &["protocol"],
    &["queryname", "query_name"],
    &["pipename", "pipe_name"],
    &["scriptblocktext", "script_block_text"],
    &["scriptblockid", "script_block_id"],
    &["targetusername", "target_user_name"],
    &["targetdomainname", "target_domain_name"],
    &["subjectusername", "subject_user_name"],
    &["subjectdomainname", "subject_domain_name"],
    &["servicename", "service_name"],
    &["servicefilename", "service_file_name"],
    &["taskname", "task_name"],
    &["eventtype", "event_type"],
    &["imageloaded", "image_loaded"],
    &["sourceimage", "source_image"],
    &["targetimage", "target_image"],
    &["calltrace", "call_trace"],
    &["grantedaccess", "granted_access"],
    &["hostapplication", "host_application"],
    &["hostname", "host_name"],
    &["newvalue", "new_value"],
    &["oldvalue", "old_value"],
    &["threatname", "threat_name"],
    &["path"],
    &["comm"],
    &["exe"],
    &["key"],
    &["syscall"],
    &["cwd"],
    &["proctitle"],
    &["md5"],
    &["sha1"],
    &["sha256"],
    &["imphash"],
    &["utctime", "utc_time"],
    &["creationutctime", "creation_utc_time"],
    &["signature"],
    &["signed"],
];

/// Compile-time bucket mask keyed by ASCII lowercase first byte (`a..=z`).
/// Derived directly from [`CANONICAL_FIELDS`] so `field_bit` and `bit_fields`
/// remain exact inverses with zero duplicate tables.
const FIRST_BYTE_BUCKETS: [u64; 26] = {
    let mut buckets = [0u64; 26];
    let mut bit = 0usize;
    while bit < CANONICAL_FIELDS.len() {
        let aliases = CANONICAL_FIELDS[bit];
        let mut i = 0usize;
        while i < aliases.len() {
            let first = aliases[i].as_bytes()[0];
            assert!(
                first.is_ascii_lowercase(),
                "canonical field aliases must start with ASCII lowercase"
            );
            buckets[(first - b'a') as usize] |= 1u64 << bit;
            i += 1;
        }
        bit += 1;
    }
    buckets
};

/// Return the dense bit index (`0..64`) for a folded (lowercased) field name, if known.
#[inline]
#[must_use]
pub(crate) fn field_bit(s: &str) -> Option<u8> {
    let first = *s.as_bytes().first()?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    let mut mask = FIRST_BYTE_BUCKETS[usize::from(first - b'a')];
    while mask != 0 {
        let bit = mask.trailing_zeros();
        mask &= mask - 1;
        if CANONICAL_FIELDS[bit as usize].contains(&s) {
            return u8::try_from(bit).ok();
        }
    }
    None
}

/// Return all folded field name aliases mapped to `bit` (`0..64`), or `&[]` if out of range.
#[inline]
#[must_use]
pub(crate) fn bit_fields(bit: u8) -> &'static [&'static str] {
    CANONICAL_FIELDS
        .get(usize::from(bit))
        .copied()
        .unwrap_or(&[])
}

/// Return the primary canonical folded field name for a given bit (`0..64`).
#[inline]
#[must_use]
pub(crate) fn bit_field(bit: u8) -> Option<&'static str> {
    bit_fields(bit).first().copied()
}

/// Compute the 64-bit mask for a single folded field name.
/// Returns `0` if the field is not in the canonical bit dictionary.
#[cfg(test)]
#[inline]
#[must_use]
pub(crate) fn single_field_mask(s: &str) -> u64 {
    field_bit(s).map_or(0, |bit| 1u64 << bit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_all_64_bits_unique() {
        let mut seen = [false; 64];
        let primary_fields = [
            "commandline",
            "image",
            "parentimage",
            "parentcommandline",
            "originalfilename",
            "currentdirectory",
            "user",
            "logonid",
            "integritylevel",
            "hashes",
            "processid",
            "parentprocessid",
            "processguid",
            "parentprocessguid",
            "company",
            "product",
            "description",
            "fileversion",
            "targetfilename",
            "targetobject",
            "details",
            "destinationip",
            "destinationport",
            "destinationhostname",
            "sourceip",
            "sourceport",
            "protocol",
            "queryname",
            "pipename",
            "scriptblocktext",
            "scriptblockid",
            "targetusername",
            "targetdomainname",
            "subjectusername",
            "subjectdomainname",
            "servicename",
            "servicefilename",
            "taskname",
            "eventtype",
            "imageloaded",
            "sourceimage",
            "targetimage",
            "calltrace",
            "grantedaccess",
            "hostapplication",
            "hostname",
            "newvalue",
            "oldvalue",
            "threatname",
            "path",
            "comm",
            "exe",
            "key",
            "syscall",
            "cwd",
            "proctitle",
            "md5",
            "sha1",
            "sha256",
            "imphash",
            "utctime",
            "creationutctime",
            "signature",
            "signed",
        ];

        assert_eq!(primary_fields.len(), 64);

        for (expected_bit, name) in primary_fields.iter().enumerate() {
            let bit = field_bit(name).expect("must be mapped");
            assert_eq!(bit as usize, expected_bit, "field {name} at wrong bit");
            assert_eq!(
                bit_field(bit),
                Some(*name),
                "bit_field({bit}) must round-trip to {name}"
            );
            assert!(!seen[bit as usize], "bit {bit} used multiple times");
            seen[bit as usize] = true;
        }
        assert_eq!(bit_field(64), None);
        assert!(bit_fields(64).is_empty());

        assert!(seen.iter().all(|&b| b), "all 64 bits must be covered");
    }

    #[test]
    fn test_every_alias_round_trips_through_field_bit() {
        let mut all_aliases = HashSet::new();
        for slot in 0u8..64 {
            let aliases = bit_fields(slot);
            assert!(!aliases.is_empty(), "slot {slot} must have >= 1 alias");
            assert_eq!(bit_field(slot), aliases.first().copied());
            for &alias in aliases {
                assert!(
                    all_aliases.insert(alias),
                    "duplicate alias {alias} across slots"
                );
                assert_eq!(
                    field_bit(alias),
                    Some(slot),
                    "alias {alias} in bit_fields({slot}) must round-trip to {slot}"
                );
            }
        }
    }

    #[test]
    fn test_snake_case_aliases_map_to_same_bits() {
        assert_eq!(field_bit("commandline"), field_bit("command_line"));
        assert_eq!(field_bit("parentimage"), field_bit("parent_image"));
        assert_eq!(field_bit("targetfilename"), field_bit("target_filename"));
        assert_eq!(field_bit("scriptblocktext"), field_bit("script_block_text"));
    }

    #[test]
    fn test_unknown_field_returns_none() {
        assert_eq!(field_bit(""), None);
        assert_eq!(field_bit("CommandLine"), None);
        assert_eq!(field_bit("totally_unknown_custom_field"), None);
        assert_eq!(single_field_mask("totally_unknown_custom_field"), 0);
    }
}
