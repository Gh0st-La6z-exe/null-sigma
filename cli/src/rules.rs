//! Load Sigma YAML rules recursively from a directory into a [`null_sigma::SigmaEngine`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Maximum subdirectory nesting depth allowed during recursive rule discovery.
pub const MAX_RULE_DIR_DEPTH: usize = 32;

/// One rule parse/compile error attributed to its source file.
#[derive(Debug, Clone)]
pub struct RuleLoadWarning {
    pub path: PathBuf,
    pub error: String,
}

/// Detailed result of loading a rule directory.
pub struct RuleLoadReport {
    pub engine: null_sigma::SigmaEngine,
    pub loaded: usize,
    pub skipped: usize,
    pub load_ms: u128,
    pub warnings: Vec<RuleLoadWarning>,
}

fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn collect_rule_paths(
    dir: &Path,
    depth: usize,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_RULE_DIR_DEPTH {
        return Err(format!(
            "rule directory depth exceeds {MAX_RULE_DIR_DEPTH} at '{}'",
            dir.display()
        ));
    }

    let canonical = std::fs::canonicalize(dir)
        .map_err(|e| format!("cannot resolve rule dir '{}': {e}", dir.display()))?;
    if !visited_dirs.insert(canonical) {
        return Err(format!(
            "rule directory cycle detected at '{}'",
            dir.display()
        ));
    }

    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read rule dir '{}': {e}", dir.display()))?;

    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read entry in '{}': {e}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("cannot inspect '{}': {e}", path.display()))?;

        // Never follow symlinked files or directories (avoids cycles and non-regular targets).
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            collect_rule_paths(&path, depth + 1, visited_dirs, out)?;
        } else if file_type.is_file() && is_yaml_path(&path) {
            out.push(path);
        }
    }

    Ok(())
}

/// Recursively discover and load Sigma rules per file with per-file error attribution.
pub fn load_rules_from_dir_detailed(rule_dir: &Path) -> Result<RuleLoadReport, String> {
    let start = std::time::Instant::now();
    let mut paths = Vec::new();
    let mut visited_dirs = HashSet::new();
    collect_rule_paths(rule_dir, 0, &mut visited_dirs, &mut paths)?;
    paths.sort();

    if paths.is_empty() {
        return Err(format!(
            "no rule files (.yml/.yaml) found in '{}'",
            rule_dir.display()
        ));
    }

    let mut engine = null_sigma::SigmaEngine::new();
    let mut loaded = 0usize;
    let mut skipped = 0usize;
    let mut warnings = Vec::new();

    for path in &paths {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read rule '{}': {e}", path.display()))?;
        let (file_loaded, file_errors) = engine.load_rules(&content);
        loaded += file_loaded.len();
        skipped += file_errors.len();
        for err in file_errors {
            warnings.push(RuleLoadWarning {
                path: path.clone(),
                error: err.to_string(),
            });
        }
    }

    if loaded == 0 {
        let detail = warnings
            .first()
            .map(|w| format!("; first error in '{}': {}", w.path.display(), w.error))
            .unwrap_or_default();
        return Err(format!(
            "no valid rules loaded from '{}' ({skipped} skipped){detail}",
            rule_dir.display()
        ));
    }

    Ok(RuleLoadReport {
        engine,
        loaded,
        skipped,
        load_ms: start.elapsed().as_millis(),
        warnings,
    })
}

/// Load rules from `rule_dir`, logging per-file parse/compile errors to stderr.
pub fn load_rules_from_dir(
    rule_dir: &Path,
) -> Result<(null_sigma::SigmaEngine, usize, usize, u128), String> {
    let report = load_rules_from_dir_detailed(rule_dir)?;
    for warning in &report.warnings {
        eprintln!(
            "rule_load_error: file='{}' error={}",
            warning.path.display(),
            warning.error
        );
    }
    Ok((report.engine, report.loaded, report.skipped, report.load_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "null_sigma_cli_rules_{label}_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp rule dir");
        dir
    }

    fn valid_rule(id: &str, title: &str) -> String {
        format!(
            "title: {title}\n\
             id: {id}\n\
             logsource:\n  category: process_creation\n\
             detection:\n  sel:\n    Image|endswith: whoami.exe\n  condition: sel\n"
        )
    }

    #[test]
    fn loads_recursively_with_case_insensitive_extensions() {
        let dir = make_temp_dir("recursive");
        let nested = dir.join("windows").join("process_creation");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            dir.join("top.YAML"),
            valid_rule("00000000-0000-0000-0000-000000000011", "Top Rule"),
        )
        .unwrap();
        std::fs::write(
            nested.join("sub.YmL"),
            valid_rule("00000000-0000-0000-0000-000000000012", "Sub Rule"),
        )
        .unwrap();
        std::fs::write(nested.join("ignored.txt"), "not yaml").unwrap();

        let report = load_rules_from_dir_detailed(&dir).expect("load recursive rules");
        assert_eq!(report.loaded, 2);
        assert_eq!(report.skipped, 0);
        assert!(report.warnings.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attributes_invalid_rule_errors_to_file_path() {
        let dir = make_temp_dir("attr");
        let bad_path = dir.join("broken.yml");
        std::fs::write(
            dir.join("good.yml"),
            valid_rule("00000000-0000-0000-0000-000000000021", "Good Rule"),
        )
        .unwrap();
        std::fs::write(&bad_path, "title: [unterminated").unwrap();

        let report = load_rules_from_dir_detailed(&dir).expect("should keep valid rule");
        assert_eq!(report.loaded, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(report.warnings[0].path, bad_path);
        assert!(!report.warnings[0].error.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_directory_fails_with_descriptive_error() {
        let dir = make_temp_dir("empty");
        let err = load_rules_from_dir(&dir)
            .err()
            .expect("empty dir must fail");
        assert!(err.contains("no rule files"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_with_only_invalid_rules_fails() {
        let dir = make_temp_dir("all_bad");
        let bad_path = dir.join("bad.yaml");
        std::fs::write(&bad_path, "title: [unterminated").unwrap();
        let err = load_rules_from_dir(&dir)
            .err()
            .expect("zero valid rules must fail");
        assert!(err.contains("no valid rules loaded"), "err={err}");
        assert!(err.contains("bad.yaml"), "err={err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn depth_limit_rejects_excessive_nesting() {
        let dir = make_temp_dir("deep");
        let mut cur = dir.clone();
        for i in 0..=(MAX_RULE_DIR_DEPTH + 1) {
            cur = cur.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(
            cur.join("leaf.yml"),
            valid_rule("00000000-0000-0000-0000-000000000031", "Too Deep"),
        )
        .unwrap();

        let err = load_rules_from_dir(&dir)
            .err()
            .expect("deep tree must fail");
        assert!(err.contains("depth exceeds"), "err={err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_alias_amplified_rule_while_loading_valid_siblings() {
        let dir = make_temp_dir("alias_bomb");
        std::fs::write(
            dir.join("good.yml"),
            valid_rule("00000000-0000-0000-0000-000000000041", "Good Sibling"),
        )
        .unwrap();

        let anchor_items: Vec<String> = (0..50).map(|i| format!("\"item_{i:04}\"")).collect();
        let alias_refs: Vec<&str> = vec!["*a"; 100];
        let bomb = format!(
            "title: alias-bomb\nlogsource:\n  category: process_creation\ndetection:\n  sel:\n    CommandLine: test\n  condition: sel\nx_a: &a [{}]\nx_b: [{}]\n",
            anchor_items.join(", "),
            alias_refs.join(", ")
        );
        let bomb_path = dir.join("bomb.yml");
        std::fs::write(&bomb_path, bomb).unwrap();

        let report = load_rules_from_dir_detailed(&dir).expect("valid sibling should load");
        assert_eq!(report.loaded, 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.warnings.len(), 1);
        assert_eq!(report.warnings[0].path, bomb_path);
        assert!(
            report.warnings[0].error.contains("node count"),
            "expected YAML node limit warning, got: {}",
            report.warnings[0].error
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
