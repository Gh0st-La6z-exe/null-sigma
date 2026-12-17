// =============================================================================
// Sigma Rule Engine — Field Name Mapping
// =============================================================================
// Sigma rules use canonical field names from Windows Event Logs, Sysmon, etc.
// The consuming application may use a different naming convention (e.g.,
// snake_case fields in an event_data JSON payload).
// This module translates between the two transparently.
//
// Example:
//   Sigma rule has: `CommandLine|contains: "powershell -enc"`
//   Application event has: `event_data.command_line: "powershell -enc ..."`
//   FieldMapping translates "CommandLine" → "command_line" transparently.
//
// EXTENSIBLE: Users can provide custom mappings for non-standard field names
// from their specific log sources (custom EDR, cloud, SaaS, etc.).
// =============================================================================

use std::collections::HashMap;

/// Field name mapping configuration. Maps Sigma canonical field names
/// to the consuming application's field names.
///
/// Lookups are case-insensitive since Sigma field names can vary in casing
/// across different rule repositories.
#[derive(Debug, Clone)]
pub struct FieldMapping {
    /// Mapping from lowercase Sigma field name → application field name.
    mappings: HashMap<String, String>,
    /// Reverse mapping: lowercase application field name → lowercase Sigma field name.
    /// Pre-built at construction time so `enrich_event_cow` can iterate `O(n_event)`
    /// instead of `O(n_mappings)` on the hot path.
    reverse: HashMap<String, String>,
}

/// Each entry is `(sigma_name, canonical_name)`. Keys are lowercased at insert
/// time via `FieldMapping::insert_mapping`. This table is the single source of
/// truth for all field name translations and can be extended without touching `new()`.
const SIGMA_FIELD_PAIRS: &[(&str, &str)] = &[
    // Sysmon Process Events (EID 1, 5, 6, 7, 8, 9, 10, 25)
    ("CommandLine", "command_line"),
    ("Image", "image"),
    ("ParentImage", "parent_image"),
    ("ParentCommandLine", "parent_command_line"),
    ("OriginalFileName", "original_file_name"),
    ("CurrentDirectory", "current_directory"),
    ("User", "user"),
    ("LogonId", "logon_id"),
    ("IntegrityLevel", "integrity_level"),
    ("Hashes", "hashes"),
    ("ProcessId", "process_id"),
    ("ParentProcessId", "parent_process_id"),
    ("ProcessGuid", "process_guid"),
    ("ParentProcessGuid", "parent_process_guid"),
    ("Company", "company"),
    ("Product", "product"),
    ("Description", "description"),
    ("FileVersion", "file_version"),
    ("UtcTime", "utc_time"),
    // Sysmon Network Events (EID 3)
    ("DestinationIp", "destination_ip"),
    ("DestinationPort", "destination_port"),
    ("DestinationHostname", "destination_hostname"),
    ("SourceIp", "source_ip"),
    ("SourcePort", "source_port"),
    ("Protocol", "protocol"),
    ("Initiated", "initiated"),
    ("SourceIsIpv6", "source_is_ipv6"),
    ("DestinationIsIpv6", "destination_is_ipv6"),
    // Sysmon File Events (EID 11, 15, 23, 26)
    ("TargetFilename", "target_filename"),
    ("CreationUtcTime", "creation_utc_time"),
    // Sysmon Registry Events (EID 12, 13, 14)
    ("TargetObject", "target_object"),
    ("EventType", "event_type"),
    ("Details", "details"),
    // Sysmon DNS Events (EID 22)
    ("QueryName", "query_name"),
    ("QueryStatus", "query_status"),
    ("QueryResults", "query_results"),
    // Sysmon Pipe Events (EID 17, 18)
    ("PipeName", "pipe_name"),
    // Sysmon WMI Events (EID 19, 20, 21)
    ("EventNamespace", "event_namespace"),
    ("Name", "name"),
    ("Destination", "destination"),
    ("Consumer", "consumer"),
    ("Filter", "filter"),
    // Sysmon Driver/Image Load (EID 6, 7)
    ("ImageLoaded", "image_loaded"),
    ("SignatureStatus", "signature_status"),
    ("Signature", "signature"),
    ("Signed", "signed"),
    // Sysmon LSASS/Process Access (EID 10)
    ("SourceImage", "source_image"),
    ("TargetImage", "target_image"),
    ("GrantedAccess", "granted_access"),
    ("CallTrace", "call_trace"),
    // Sysmon Clipboard (EID 24)
    ("ClientInfo", "client_info"),
    // Sysmon FileDelete (EID 23, 26)
    ("IsExecutable", "is_executable"),
    ("Archived", "archived"),
    // Windows Security Log
    ("EventID", "event_id"),
    ("TargetUserName", "target_user_name"),
    ("TargetDomainName", "target_domain_name"),
    ("SubjectUserName", "subject_user_name"),
    ("SubjectDomainName", "subject_domain_name"),
    ("LogonType", "logon_type"),
    ("IpAddress", "ip_address"),
    ("IpPort", "ip_port"),
    ("WorkstationName", "workstation_name"),
    ("AuthenticationPackageName", "authentication_package_name"),
    ("Status", "status"),
    ("SubStatus", "sub_status"),
    ("FailureReason", "failure_reason"),
    ("TargetLogonId", "target_logon_id"),
    ("SubjectLogonId", "subject_logon_id"),
    ("PrivilegeList", "privilege_list"),
    ("ServiceName", "service_name"),
    ("ServiceFileName", "service_file_name"),
    ("ServiceType", "service_type"),
    ("ServiceStartType", "service_start_type"),
    ("ObjectName", "object_name"),
    ("ObjectType", "object_type"),
    ("AccessMask", "access_mask"),
    ("TaskName", "task_name"),
    ("TaskContent", "task_content"),
    // Windows PowerShell / Script Block Logging
    ("ScriptBlockText", "script_block_text"),
    ("ScriptBlockId", "script_block_id"),
    ("Path", "path"),
    ("HostApplication", "host_application"),
    ("HostName", "host_name"),
    // Windows Defender / AV
    ("ThreatName", "threat_name"),
    ("NewValue", "new_value"),
    ("OldValue", "old_value"),
    // Linux auditd / syslog
    ("comm", "comm"),
    ("exe", "exe"),
    ("key", "key"),
    ("syscall", "syscall"),
    ("type", "audit_type"),
    ("uid", "uid"),
    ("gid", "gid"),
    ("euid", "euid"),
    ("pid", "pid"),
    ("ppid", "ppid"),
    ("a0", "a0"),
    ("a1", "a1"),
    ("a2", "a2"),
    ("a3", "a3"),
    ("cwd", "cwd"),
    ("proctitle", "proctitle"),
    // Generic / Cross-Platform
    ("md5", "md5"),
    ("sha1", "sha1"),
    ("sha256", "sha256"),
    ("imphash", "imphash"),
];

impl FieldMapping {
    /// Create a new `FieldMapping` with default Sigma → `snake_case` translations.
    /// Covers Sysmon, Windows Security, Linux auditd, and generic fields.
    #[must_use]
    pub fn new() -> Self {
        let mut fm = Self {
            mappings: HashMap::with_capacity(SIGMA_FIELD_PAIRS.len()),
            reverse: HashMap::with_capacity(SIGMA_FIELD_PAIRS.len()),
        };
        for &(sigma, canonical) in SIGMA_FIELD_PAIRS {
            fm.insert_mapping(sigma, canonical);
        }
        fm
    }

    /// Create an empty mapping (for testing or when no translation is wanted).
    #[must_use]
    pub fn empty() -> Self {
        Self {
            mappings: HashMap::new(),
            reverse: HashMap::new(),
        }
    }

    /// Insert or update a single `sigma_name` → `canonical_name` entry while
    /// keeping `reverse` consistent on overrides.
    fn insert_mapping(&mut self, sigma_name: &str, canonical_name: &str) {
        let sigma_lower = sigma_name.to_lowercase();
        let canonical_lower = canonical_name.to_lowercase();
        if let Some(old_canonical) = self
            .mappings
            .insert(sigma_lower.clone(), canonical_name.to_string())
        {
            let old_canonical_lower = old_canonical.to_lowercase();
            if old_canonical_lower != canonical_lower
                && self.reverse.get(&old_canonical_lower) == Some(&sigma_lower)
            {
                self.reverse.remove(&old_canonical_lower);
                if let Some(fallback_sigma) = self
                    .mappings
                    .iter()
                    .filter(|(_, v)| v.to_lowercase() == old_canonical_lower)
                    .map(|(k, _)| k)
                    .min()
                {
                    self.reverse
                        .insert(old_canonical_lower, fallback_sigma.clone());
                }
            }
        }
        self.reverse.entry(canonical_lower).or_insert(sigma_lower);
    }

    /// Check whether `event` already contains a key matching `target_lower`
    /// case-insensitively (zero-allocation for ASCII keys).
    fn contains_key_ci(event: &HashMap<String, String>, target_lower: &str) -> bool {
        if target_lower.is_ascii() {
            event.keys().any(|existing| {
                if existing.is_ascii() {
                    existing.eq_ignore_ascii_case(target_lower)
                } else {
                    existing.to_lowercase() == target_lower
                }
            })
        } else {
            event
                .keys()
                .any(|existing| existing.to_lowercase() == target_lower)
        }
    }

    /// Add a custom field mapping.
    pub fn add_mapping(&mut self, sigma_name: &str, canonical_name: &str) {
        self.insert_mapping(sigma_name, canonical_name);
    }

    /// Add multiple custom mappings at once.
    pub fn add_mappings(&mut self, map: &HashMap<String, String>) {
        let mut entries: Vec<(&String, &String)> = map.iter().collect();
        entries.sort_by_key(|(a, _)| *a);
        for (k, v) in entries {
            self.insert_mapping(k, v);
        }
    }

    /// Translate a Sigma field name to the application's field name.
    /// Returns the original name if no mapping exists (passthrough for
    /// events that already use the correct naming convention).
    #[must_use]
    pub fn translate(&self, sigma_field: &str) -> String {
        let lower = sigma_field.to_lowercase();
        self.mappings
            .get(&lower)
            .cloned()
            .unwrap_or_else(|| sigma_field.to_string())
    }

    /// Translate event data keys from application format back to Sigma format.
    ///
    /// Returns a new map containing all original keys PLUS any Sigma-canonical
    /// aliases for application field names found in the event.  If no aliases are
    /// needed the event is cloned as-is.
    ///
    /// For callers that can accept a `Cow`, prefer [`enrich_event_cow`] which
    /// avoids the clone entirely when the event already uses Sigma field names.
    ///
    /// [`enrich_event_cow`]: FieldMapping::enrich_event_cow
    #[must_use]
    pub fn enrich_event(
        &self,
        event: &std::collections::HashMap<String, String>,
    ) -> std::collections::HashMap<String, String> {
        self.enrich_event_cow(event).into_owned()
    }

    /// Like [`enrich_event`] but returns a [`Cow`] to avoid the heap allocation
    /// when the event already uses Sigma-canonical field names.
    ///
    /// - **`Cow::Borrowed`** — event already has the right field names; zero
    ///   allocation on the caller side.
    /// - **`Cow::Owned`** — event had application `snake_case` names; aliases were
    ///   added and the map was cloned once.
    ///
    /// Uses the pre-built reverse map to iterate `O(n_event)` rather than
    /// `O(n_mappings)` per call.
    ///
    /// [`enrich_event`]: FieldMapping::enrich_event
    /// [`Cow`]: std::borrow::Cow
    #[must_use]
    pub fn enrich_event_cow<'a>(
        &self,
        event: &'a std::collections::HashMap<String, String>,
    ) -> std::borrow::Cow<'a, std::collections::HashMap<String, String>> {
        // Collect only the aliases that are actually needed.
        // Iterates the event entries (typically 10-30) — not all ~120 mapping pairs.
        let mut stack_buf = [0u8; 64];
        let mut aliases: Vec<(String, String)> = Vec::new();
        for (key, value) in event {
            let owned_lower;
            let key_lower = if key.len() <= stack_buf.len() && key.is_ascii() {
                for (dst, &src) in stack_buf[..key.len()].iter_mut().zip(key.as_bytes()) {
                    *dst = src.to_ascii_lowercase();
                }
                std::str::from_utf8(&stack_buf[..key.len()]).ok()
            } else {
                owned_lower = key.to_lowercase();
                Some(owned_lower.as_str())
            };

            let Some(lower_str) = key_lower else {
                continue;
            };
            let Some(target_lower) = self.reverse.get(lower_str) else {
                continue;
            };
            if lower_str != target_lower.as_str() && !Self::contains_key_ci(event, target_lower) {
                aliases.push((target_lower.clone(), value.clone()));
            }
        }

        if aliases.is_empty() {
            // Fast path: event already uses Sigma names — no allocation needed.
            return std::borrow::Cow::Borrowed(event);
        }

        // Slow path: clone once, then insert only the needed aliases.
        let mut enriched = event.clone();
        for (k, v) in aliases {
            enriched.insert(k, v);
        }
        std::borrow::Cow::Owned(enriched)
    }

    /// Get the number of configured mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.mappings.len()
    }

    /// Check if the mapping table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }
}

impl Default for FieldMapping {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;
    use std::collections::HashSet;

    #[test]
    fn default_pairs_are_unique_and_include_event_id() {
        let mut sigma_seen = HashSet::new();
        let mut canonical_seen = HashSet::new();
        for &(sigma, canonical) in SIGMA_FIELD_PAIRS {
            assert!(
                sigma_seen.insert(sigma.to_lowercase()),
                "duplicate sigma key in SIGMA_FIELD_PAIRS: {sigma}"
            );
            assert!(
                canonical_seen.insert(canonical.to_lowercase()),
                "duplicate canonical key in SIGMA_FIELD_PAIRS: {canonical}"
            );
        }

        let fm = FieldMapping::new();
        assert_eq!(fm.translate("EventID"), "event_id");
        assert_eq!(fm.translate("eventid"), "event_id");

        let mut event = HashMap::new();
        event.insert("event_id".to_string(), "4688".to_string());
        let enriched = fm.enrich_event_cow(&event);
        assert!(matches!(enriched, Cow::Owned(_)));
        assert_eq!(enriched.get("eventid").map(String::as_str), Some("4688"));
        assert_eq!(enriched.get("event_id").map(String::as_str), Some("4688"));
    }

    #[test]
    fn enrich_event_cow_case_insensitive_collision_avoids_duplicates() {
        let fm = FieldMapping::new();

        // When EventID (mixed/upper case) is already present alongside event_id,
        // enrich_event_cow must not insert a duplicate lowercase "eventid" key.
        let mut event = HashMap::new();
        event.insert("EventID".to_string(), "4688".to_string());
        event.insert("event_id".to_string(), "1".to_string());
        let enriched = fm.enrich_event_cow(&event);
        assert!(matches!(enriched, Cow::Borrowed(_)));
        assert_eq!(enriched.len(), 2);
        assert_eq!(enriched.get("EventID").map(String::as_str), Some("4688"));
        assert!(!enriched.contains_key("eventid"));

        // Mixed-case CommandLine already present alongside command_line.
        let mut cmd_event = HashMap::new();
        cmd_event.insert("CommandLine".to_string(), "whoami".to_string());
        cmd_event.insert("command_line".to_string(), "id".to_string());
        let cmd_enriched = fm.enrich_event_cow(&cmd_event);
        assert!(matches!(cmd_enriched, Cow::Borrowed(_)));
        assert!(!cmd_enriched.contains_key("commandline"));

        // Custom mapping with mixed-case Sigma key already present.
        let mut custom = FieldMapping::new();
        custom.add_mapping("Image", "process.executable");
        let mut img_event = HashMap::new();
        img_event.insert("Image".to_string(), "a.exe".to_string());
        img_event.insert("process.executable".to_string(), "b.exe".to_string());
        let img_enriched = custom.enrich_event_cow(&img_event);
        assert!(matches!(img_enriched, Cow::Borrowed(_)));
        assert!(!img_enriched.contains_key("image"));

        // Non-ASCII custom field key collision check.
        let mut unicode_map = FieldMapping::empty();
        unicode_map.add_mapping("Üser", "app_user");
        let mut unicode_event = HashMap::new();
        unicode_event.insert("ÜSER".to_string(), "alice".to_string());
        unicode_event.insert("app_user".to_string(), "bob".to_string());
        let unicode_enriched = unicode_map.enrich_event_cow(&unicode_event);
        assert!(matches!(unicode_enriched, Cow::Borrowed(_)));
        assert!(!unicode_enriched.contains_key("üser"));
    }

    #[test]
    fn add_mapping_override_updates_reverse_consistently() {
        let mut fm = FieldMapping::new();
        fm.add_mapping("CommandLine", "process.command_line");
        assert_eq!(fm.translate("CommandLine"), "process.command_line");

        // Old canonical name must no longer reverse-map to "commandline".
        let mut old_event = HashMap::new();
        old_event.insert("command_line".to_string(), "legacy".to_string());
        let old_enriched = fm.enrich_event_cow(&old_event);
        assert!(matches!(old_enriched, Cow::Borrowed(_)));
        assert!(!old_enriched.contains_key("commandline"));

        // New canonical name must reverse-map to "commandline".
        let mut new_event = HashMap::new();
        new_event.insert("process.command_line".to_string(), "whoami".to_string());
        let new_enriched = fm.enrich_event_cow(&new_event);
        assert!(matches!(new_enriched, Cow::Owned(_)));
        assert_eq!(
            new_enriched.get("commandline").map(String::as_str),
            Some("whoami")
        );

        // Shared canonical fallback when one of two aliases is remapped.
        let mut shared = FieldMapping::empty();
        shared.add_mapping("AliasA", "shared_col");
        shared.add_mapping("AliasB", "shared_col");
        shared.add_mapping("AliasA", "other_col");

        let mut shared_event = HashMap::new();
        shared_event.insert("shared_col".to_string(), "v1".to_string());
        let shared_enriched = shared.enrich_event_cow(&shared_event);
        assert_eq!(
            shared_enriched.get("aliasb").map(String::as_str),
            Some("v1")
        );
        assert!(!shared_enriched.contains_key("aliasa"));

        let mut other_event = HashMap::new();
        other_event.insert("other_col".to_string(), "v2".to_string());
        let other_enriched = shared.enrich_event_cow(&other_event);
        assert_eq!(other_enriched.get("aliasa").map(String::as_str), Some("v2"));
    }

    #[test]
    fn add_mappings_override_maintains_reverse_consistency() {
        let mut fm = FieldMapping::new();
        let mut overrides = HashMap::new();
        overrides.insert("Image".to_string(), "process.executable".to_string());
        overrides.insert("EventID".to_string(), "winlog.event_id".to_string());
        fm.add_mappings(&overrides);

        let mut old_event = HashMap::new();
        old_event.insert("event_id".to_string(), "4688".to_string());
        let old_enriched = fm.enrich_event_cow(&old_event);
        assert!(matches!(old_enriched, Cow::Borrowed(_)));
        assert!(!old_enriched.contains_key("eventid"));

        let mut new_event = HashMap::new();
        new_event.insert("winlog.event_id".to_string(), "4688".to_string());
        new_event.insert("process.executable".to_string(), "cmd.exe".to_string());
        let new_enriched = fm.enrich_event_cow(&new_event);
        assert!(matches!(new_enriched, Cow::Owned(_)));
        assert_eq!(
            new_enriched.get("eventid").map(String::as_str),
            Some("4688")
        );
        assert_eq!(
            new_enriched.get("image").map(String::as_str),
            Some("cmd.exe")
        );
    }
}
