//! null-sigma-cli — ROADMAP §4 product CLI (sequenced block-chunk MT, §4b).
//!
//! Usage:
//!   null-sigma-cli --rules <dir> [options] [events.jsonl | -]
//!
//! Omit the events path or pass `-` to read JSONL from stdin.
//! Stdout = alerts only (buffered / ordered chunks); stderr = trust / tax.

mod chunker;
mod ingest;
mod output;
mod pipeline;
mod rules;

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ingest::{EmitOptions, IngestConfig, OnErrorMode, DEFAULT_MAX_LINE_BYTES};
use null_sigma::json::FlattenOptions;
use output::OutputFormat;
use pipeline::{resolve_threads, run_pipeline};

enum ParseOutcome {
    Run(Args),
    Help,
}

struct Args {
    threads: usize,
    on_error: OnErrorMode,
    max_line_bytes: usize,
    max_error_samples: usize,
    format: OutputFormat,
    include_event: bool,
    flush_alerts: bool,
    rule_dir: PathBuf,
    /// `None` means stdin.
    events_path: Option<PathBuf>,
}

fn next_flag_value(
    inline: Option<&str>,
    iter: &mut impl Iterator<Item = String>,
    missing_msg: &str,
) -> Result<String, String> {
    match inline {
        Some(v) => Ok(v.to_string()),
        None => iter.next().ok_or_else(|| missing_msg.to_string()),
    }
}

fn parse_args() -> Result<ParseOutcome, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let mut threads = 1usize;
    let mut on_error = OnErrorMode::Continue;
    let mut max_line_bytes = DEFAULT_MAX_LINE_BYTES;
    let mut max_error_samples = 0usize;
    let mut format = OutputFormat::Ndjson;
    let mut include_event = false;
    let mut flush_alerts = false;
    let mut rule_dir: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut end_of_options = false;

    while let Some(arg) = iter.next() {
        if end_of_options {
            positional.push(arg);
            continue;
        }
        if arg == "--" {
            end_of_options = true;
            continue;
        }

        let (flag_name, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg.as_str(), None),
        };

        match flag_name {
            "--rules" => {
                let p =
                    next_flag_value(inline_val, &mut iter, "--rules requires a directory path")?;
                rule_dir = Some(PathBuf::from(p));
            }
            "--threads" => {
                let n = next_flag_value(inline_val, &mut iter, "--threads requires a value")?;
                threads = n
                    .parse()
                    .map_err(|_| format!("invalid --threads value: {n}"))?;
            }
            "--on-error" => {
                let mode = next_flag_value(inline_val, &mut iter, "--on-error requires a value")?;
                on_error = parse_on_error_mode(&mode)?;
            }
            "--max-line-bytes" => {
                let n =
                    next_flag_value(inline_val, &mut iter, "--max-line-bytes requires a value")?;
                max_line_bytes = parse_positive_usize("--max-line-bytes", &n)?;
            }
            "--max-error-samples" => {
                let n = next_flag_value(
                    inline_val,
                    &mut iter,
                    "--max-error-samples requires a value",
                )?;
                max_error_samples = n
                    .parse()
                    .map_err(|_| format!("invalid --max-error-samples value: {n}"))?;
            }
            "--format" => {
                let v = next_flag_value(inline_val, &mut iter, "--format requires a value")?;
                format = OutputFormat::parse(&v)?;
            }
            "--include-event" if inline_val.is_none() => include_event = true,
            "--flush-alerts" if inline_val.is_none() => flush_alerts = true,
            "--help" | "-h" if inline_val.is_none() => return Ok(ParseOutcome::Help),
            _ if arg.starts_with('-') && arg != "-" => {
                return Err(format!("unknown flag: {arg}"));
            }
            _ => positional.push(arg),
        }
    }

    let rule_dir = rule_dir.ok_or_else(|| {
        "missing --rules <dir>\n\
         usage: null-sigma-cli --rules <dir> [options] [events.jsonl | -]"
            .to_string()
    })?;

    let events_path = match positional.len() {
        0 => None,
        1 => {
            let p = &positional[0];
            if p == "-" {
                None
            } else {
                Some(PathBuf::from(p))
            }
        }
        _ => {
            return Err(
                "too many positional arguments (expected at most one events path or -)".to_string(),
            )
        }
    };

    Ok(ParseOutcome::Run(Args {
        threads,
        on_error,
        max_line_bytes,
        max_error_samples,
        format,
        include_event,
        flush_alerts,
        rule_dir,
        events_path,
    }))
}

fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let n: usize = raw
        .parse()
        .map_err(|_| format!("invalid {flag} value: {raw}"))?;
    if n == 0 {
        return Err(format!("{flag} must be > 0"));
    }
    Ok(n)
}

fn parse_on_error_mode(raw: &str) -> Result<OnErrorMode, String> {
    match raw {
        "continue" => Ok(OnErrorMode::Continue),
        "fail-fast" => Ok(OnErrorMode::FailFast),
        _ => Err(format!(
            "invalid --on-error value: {raw} (expected continue|fail-fast)"
        )),
    }
}

fn print_help() {
    eprintln!(
        "usage: null-sigma-cli --rules <dir> [options] [events.jsonl | -]\n\
         \n\
         --rules <dir>         Sigma YAML rule directory (required)\n\
         --on-error continue   count bad events and continue (default)\n\
         --on-error fail-fast  exit non-zero on first event error\n\
         --max-line-bytes N    reject lines larger than N bytes (default {DEFAULT_MAX_LINE_BYTES})\n\
         --max-error-samples N emit up to N ingest_error_sample lines (default 0)\n\
         --format ndjson|text  alert stdout format (default ndjson)\n\
         --include-event       include full flattened event in NDJSON alerts\n\
         --flush-alerts        flush stdout after each released chunk (live pipes)\n\
         --threads N           eval workers (1=default; 0=all cores); ordered alerts\n\
         \n\
         events path omitted or '-' reads JSONL from stdin.\n\
         stdout = alerts only (sequenced chunks); stderr = trust/tax diagnostics.\n\
         See PERFORMANCE.md §11.10 / §4b for I/O + pipeline policy."
    );
}

fn main() {
    let args = match parse_args() {
        Ok(ParseOutcome::Run(args)) => args,
        Ok(ParseOutcome::Help) => {
            print_help();
            std::process::exit(0);
        }
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    let (engine, loaded, skipped, load_ms) = match rules::load_rules_from_dir(&args.rule_dir) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(1);
        }
    };
    let engine = Arc::new(engine);

    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    let stats = match run_ingest(&args, Arc::clone(&engine), &mut out) {
        Ok(stats) => stats,
        Err(msg) if msg == "broken_pipe" => {
            let _ = out.flush();
            std::process::exit(0);
        }
        Err(msg) => {
            let _ = out.flush();
            eprintln!("{msg}");
            std::process::exit(1);
        }
    };

    if let Err(err) = out.flush() {
        if err.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("stdout flush error: {err}");
        std::process::exit(1);
    }

    emit_summary(&args, loaded, skipped, load_ms, &stats);

    let invariant_ok = stats.events_total == stats.events_ok + stats.events_failed;
    eprintln!(
        "ingest_accounting: events_total={} events_ok={} events_failed={} invariant_ok={invariant_ok}",
        stats.events_total, stats.events_ok, stats.events_failed,
    );
    if !invariant_ok {
        eprintln!(
            "FATAL: ingest accounting invariant violated: events_total={} != events_ok({}) + events_failed({})",
            stats.events_total, stats.events_ok, stats.events_failed,
        );
        std::process::exit(1);
    }
}

fn run_ingest(
    args: &Args,
    engine: Arc<null_sigma::SigmaEngine>,
    out: &mut impl Write,
) -> Result<ingest::IngestStats, String> {
    let cfg = IngestConfig {
        on_error: args.on_error,
        max_line_bytes: args.max_line_bytes,
        max_error_samples: args.max_error_samples,
        flatten_options: FlattenOptions::default(),
        emit: EmitOptions {
            format: args.format,
            include_event: args.include_event,
            flush_alerts: args.flush_alerts,
        },
    };
    if let Some(path) = &args.events_path {
        let file = File::open(path)
            .map_err(|e| format!("cannot open events '{}': {e}", path.display()))?;
        run_pipeline(file, out, engine, &cfg, args.threads)
    } else {
        let stdin = std::io::stdin();
        let locked = stdin.lock();
        run_pipeline(locked, out, engine, &cfg, args.threads)
    }
}

fn emit_summary(
    args: &Args,
    loaded: usize,
    skipped: usize,
    load_ms: u128,
    stats: &ingest::IngestStats,
) {
    let threads = resolve_threads(args.threads);
    let stage_sum = stats.t_read + stats.t_parse + stats.t_flat + stats.t_eval + stats.t_emit;
    let wall = if stats.t_wall.is_zero() {
        stage_sum
    } else {
        stats.t_wall
    };
    let (denom, other) = if threads == 1 {
        (wall.max(stage_sum), wall.saturating_sub(stage_sum))
    } else {
        // In MT mode, parse/flat/eval/emit are summed across worker threads while t_read is
        // coordinator wall time; normalize against stage_sum so ratios stay within [0%, 100%]
        // while `scan:` and `events/sec` use true wall-clock elapsed time.
        (stage_sum, Duration::ZERO)
    };
    let pct = |d: Duration| -> f64 {
        if denom.is_zero() {
            0.0
        } else {
            100.0 * d.as_secs_f64() / denom.as_secs_f64()
        }
    };
    let on_error = match args.on_error {
        OnErrorMode::Continue => "continue",
        OnErrorMode::FailFast => "fail-fast",
    };
    let format = match args.format {
        OutputFormat::Ndjson => "ndjson",
        OutputFormat::Text => "text",
    };
    let input = args
        .events_path
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "- (stdin)".to_string());

    eprintln!(
        "rules: {loaded} loaded, {skipped} skipped ({load_ms} ms) | events: {} | \
         ok: {} failed: {} | matches: {} | threads: {threads} | \
         on_error: {on_error} | format: {format} | include_event: {} | flush_alerts: {} | \
         max_line_bytes: {} | max_error_samples: {} | input: {input} | \
         scan: {:.3}s ({:.0} events/sec)",
        stats.events_total,
        stats.events_ok,
        stats.events_failed,
        stats.matches,
        args.include_event,
        args.flush_alerts,
        args.max_line_bytes,
        args.max_error_samples,
        wall.as_secs_f64(),
        if wall.is_zero() {
            0.0
        } else {
            stats.events_total as f64 / wall.as_secs_f64()
        },
    );
    if threads == 1 {
        eprintln!(
            "tier_b_tax: read={:.3}s ({:.1}%) parse={:.3}s ({:.1}%) flat={:.3}s ({:.1}%) \
             eval={:.3}s ({:.1}%) emit={:.3}s ({:.1}%) other={:.3}s ({:.1}%)",
            stats.t_read.as_secs_f64(),
            pct(stats.t_read),
            stats.t_parse.as_secs_f64(),
            pct(stats.t_parse),
            stats.t_flat.as_secs_f64(),
            pct(stats.t_flat),
            stats.t_eval.as_secs_f64(),
            pct(stats.t_eval),
            stats.t_emit.as_secs_f64(),
            pct(stats.t_emit),
            other.as_secs_f64(),
            pct(other),
        );
    } else {
        eprintln!(
            "tier_b_tax: read={:.3}s ({:.1}%) parse={:.3}s ({:.1}%) flat={:.3}s ({:.1}%) \
             eval={:.3}s ({:.1}%) emit={:.3}s ({:.1}%) other={:.3}s ({:.1}%) \
             wall={:.3}s thread_sum={:.3}s",
            stats.t_read.as_secs_f64(),
            pct(stats.t_read),
            stats.t_parse.as_secs_f64(),
            pct(stats.t_parse),
            stats.t_flat.as_secs_f64(),
            pct(stats.t_flat),
            stats.t_eval.as_secs_f64(),
            pct(stats.t_eval),
            stats.t_emit.as_secs_f64(),
            pct(stats.t_emit),
            other.as_secs_f64(),
            pct(other),
            wall.as_secs_f64(),
            stage_sum.as_secs_f64(),
        );
    }
    eprintln!(
        "ingest_errors: io_read={} line_too_large={} json_parse={} flatten_not_object={} \
         flatten_depth={} flatten_fields={} flatten_total={} total={} flatten_collision={}",
        stats.errors.err_io_read,
        stats.errors.err_line_too_large,
        stats.errors.err_json_parse,
        stats.errors.err_flatten_not_object,
        stats.errors.err_flatten_depth,
        stats.errors.err_flatten_fields,
        stats.errors.flatten_total(),
        stats.errors.total(),
        stats.errors.err_flatten_collision,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<ParseOutcome, String> {
        parse_args_from(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn parse_args_supports_double_dash_end_of_options() {
        let outcome = parse(&["--rules", "rules_dir", "--", "-leading-dash.jsonl"])
            .expect("should parse positional starting with dash after --");
        match outcome {
            ParseOutcome::Run(args) => {
                assert_eq!(args.rule_dir, PathBuf::from("rules_dir"));
                assert_eq!(args.events_path, Some(PathBuf::from("-leading-dash.jsonl")));
            }
            ParseOutcome::Help => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_args_supports_double_dash_followed_by_stdin_dash() {
        let outcome = parse(&["--rules=rules_dir", "--threads=2", "--", "-"])
            .expect("should parse stdin dash after --");
        match outcome {
            ParseOutcome::Run(args) => {
                assert_eq!(args.rule_dir, PathBuf::from("rules_dir"));
                assert_eq!(args.threads, 2);
                assert_eq!(args.events_path, None);
            }
            ParseOutcome::Help => panic!("expected Run"),
        }
    }

    #[test]
    fn parse_args_rejects_flag_value_syntax_on_bool_flags() {
        assert!(parse(&["--rules", "rules_dir", "--include-event=true"]).is_err());
        assert!(parse(&["--rules", "rules_dir", "--flush-alerts=1"]).is_err());
    }

    #[test]
    fn parse_args_handles_help_flag() {
        assert!(matches!(parse(&["--help"]), Ok(ParseOutcome::Help)));
        assert!(matches!(parse(&["-h"]), Ok(ParseOutcome::Help)));
    }
}
