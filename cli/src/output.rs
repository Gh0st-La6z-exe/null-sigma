//! Alert writers for stdout — lean NDJSON or text (§11.10 / Day 2).
//!
//! Callers own flush policy: default is buffered `BufWriter` with end-of-run
//! flush; `--flush-alerts` flushes after each released chunk.

use std::collections::HashMap;
use std::io::{self, Write};

use null_sigma::RuleMatch;
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputFormat {
    Ndjson,
    Text,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ndjson" => Ok(Self::Ndjson),
            "text" => Ok(Self::Text),
            _ => Err(format!(
                "invalid --format value: {raw} (expected ndjson|text)"
            )),
        }
    }
}

/// Write one alert line into `out`. Does **not** flush.
pub fn write_alert(
    out: &mut impl Write,
    format: OutputFormat,
    include_event: bool,
    m: &RuleMatch<'_>,
    event: &HashMap<String, String>,
) -> io::Result<()> {
    match format {
        OutputFormat::Ndjson => write_ndjson(out, include_event, m, event),
        OutputFormat::Text => {
            out.write_all(m.rule_level.as_str().as_bytes())?;
            out.write_all(b" ")?;
            write_sanitized_text(out, m.rule_id)?;
            out.write_all(b" ")?;
            write_sanitized_text(out, m.rule_title)?;
            out.write_all(b"\n")
        }
    }
}

/// Write text for `--format text` while escaping newlines and control characters
/// to prevent log/terminal line injection.
fn write_sanitized_text(out: &mut impl Write, s: &str) -> io::Result<()> {
    if !s
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
    {
        return out.write_all(s.as_bytes());
    }
    for c in s.chars() {
        match c {
            '\n' => out.write_all(b"\\n")?,
            '\r' => out.write_all(b"\\r")?,
            '\t' => out.write_all(b"\\t")?,
            c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                write!(out, "\\u{{{:04x}}}", c as u32)?;
            }
            c => {
                let mut buf = [0u8; 4];
                out.write_all(c.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    Ok(())
}

fn write_ndjson(
    out: &mut impl Write,
    include_event: bool,
    m: &RuleMatch<'_>,
    event: &HashMap<String, String>,
) -> io::Result<()> {
    let mut obj = Map::new();
    obj.insert("rule_id".into(), Value::String(m.rule_id.to_string()));
    obj.insert("rule_title".into(), Value::String(m.rule_title.to_string()));
    obj.insert(
        "rule_level".into(),
        Value::String(m.rule_level.as_str().to_string()),
    );
    obj.insert(
        "tags".into(),
        Value::Array(m.tags.iter().cloned().map(Value::String).collect()),
    );
    obj.insert("score".into(), json!(m.score));
    if include_event {
        let mut ev = Map::new();
        for (k, v) in event {
            ev.insert(k.clone(), Value::String(v.clone()));
        }
        obj.insert("event".into(), Value::Object(ev));
    }
    serde_json::to_writer(&mut *out, &Value::Object(obj))?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Map write failures for CLI exit policy.
pub fn map_write_err(err: io::Error) -> String {
    if err.kind() == io::ErrorKind::BrokenPipe {
        "broken_pipe".to_string()
    } else {
        format!("stdout write error: {err}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use null_sigma::SeverityLevel;

    #[test]
    fn text_format_escapes_newlines_and_control_chars() {
        let tags = Vec::new();
        let m = RuleMatch {
            rule_id: "id-1\r\nlow forged-id",
            rule_title: "Bad\nTitle\t\x1b[31mred\u{2028}sep",
            rule_level: SeverityLevel::High,
            tags: &tags,
            score: 0.7,
        };
        let mut buf = Vec::new();
        write_alert(&mut buf, OutputFormat::Text, false, &m, &HashMap::new()).unwrap();
        let out = String::from_utf8(buf).expect("valid utf8");
        assert_eq!(
            out.lines().count(),
            1,
            "must emit exactly one line: {out:?}"
        );
        assert!(out.contains(r"id-1\r\nlow forged-id"), "out={out:?}");
        assert!(
            out.contains(r"Bad\nTitle\t\u{001b}[31mred\u{2028}sep"),
            "out={out:?}"
        );
    }

    #[test]
    fn text_format_preserves_clean_ascii() {
        let tags = Vec::new();
        let m = RuleMatch {
            rule_id: "00000000-0000-0000-0000-000000000001",
            rule_title: "Detect whoami",
            rule_level: SeverityLevel::Medium,
            tags: &tags,
            score: 0.5,
        };
        let mut buf = Vec::new();
        write_alert(&mut buf, OutputFormat::Text, false, &m, &HashMap::new()).unwrap();
        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "medium 00000000-0000-0000-0000-000000000001 Detect whoami\n"
        );
    }
}
