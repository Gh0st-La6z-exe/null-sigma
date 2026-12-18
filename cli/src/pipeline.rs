//! Sequenced block-chunk pipeline: chunker → Rayon workers → ordered sink.
//!
//! Workers never touch stdout. The main thread releases `(ChunkID, alerts)` in
//! order and merges [`ChunkTrustMetrics`] sequentially.

use std::any::Any;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use rayon::ThreadPoolBuilder;

use crate::chunker::{ChunkItem, Chunker};
use crate::ingest::{
    eval_line, record_invalid_utf8, record_line_too_large, ChunkTrustMetrics, IngestConfig,
    IngestStats, LineEvalParams,
};
use crate::output;

/// Worker / sink unit.
struct ChunkResult {
    id: u64,
    alerts: Vec<u8>,
    trust: ChunkTrustMetrics,
    /// Fail-fast message, if this chunk hit a fatal event error.
    fatal: Option<String>,
    /// Wall time attributed to chunker wait / submit path (read) — filled by main.
    t_read: Duration,
}

enum WorkerMsg {
    Done(ChunkResult),
    Panicked(String),
}

#[derive(Default)]
struct WorkerTracker {
    active: Mutex<usize>,
    idle: Condvar,
}

impl WorkerTracker {
    fn register(&self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *active += 1;
    }

    fn finish(&self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        if *active == 0 {
            self.idle.notify_all();
        }
    }

    fn wait_all(&self) {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *active > 0 {
            active = self.idle.wait(active).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct WorkerGuard {
    tx: Option<SyncSender<WorkerMsg>>,
    tracker: Arc<WorkerTracker>,
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(WorkerMsg::Panicked(
                "worker panicked or exited unexpectedly".to_string(),
            ));
        }
        self.tracker.finish();
    }
}

fn panic_payload_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn process_data_chunk(
    engine: &null_sigma::SigmaEngine,
    params: &LineEvalParams,
    start_line: u64,
    bytes: &[u8],
    samples: &AtomicUsize,
) -> ChunkResult {
    let mut alerts = Vec::new();
    let mut trust = ChunkTrustMetrics::default();
    let mut fatal = None;
    let mut line_number = start_line;

    for raw in bytes.split_inclusive(|&b| b == b'\n') {
        let line_len = raw.strip_suffix(b"\n").unwrap_or(raw).len();
        if line_len > params.max_line_bytes {
            if let Err(msg) = record_line_too_large(&mut trust, params, line_number, samples) {
                fatal = Some(msg);
                break;
            }
            line_number += 1;
            continue;
        }
        let trimmed = match std::str::from_utf8(raw) {
            Ok(s) => s.trim(),
            Err(_) => {
                if let Err(msg) = record_invalid_utf8(&mut trust, params, line_number, samples) {
                    fatal = Some(msg);
                    break;
                }
                line_number += 1;
                continue;
            }
        };
        if trimmed.is_empty() {
            line_number += 1;
            continue;
        }
        if let Err(msg) = eval_line(
            engine,
            params,
            line_number,
            trimmed,
            &mut alerts,
            &mut trust,
            samples,
        ) {
            fatal = Some(msg);
            break;
        }
        line_number += 1;
    }

    ChunkResult {
        id: 0, // filled by caller
        alerts,
        trust,
        fatal,
        t_read: Duration::ZERO,
    }
}

fn process_item(
    engine: &null_sigma::SigmaEngine,
    params: &LineEvalParams,
    item: ChunkItem,
    samples: &AtomicUsize,
) -> ChunkResult {
    match item {
        ChunkItem::Data {
            id,
            start_line,
            bytes,
        } => {
            let mut r = process_data_chunk(engine, params, start_line, &bytes, samples);
            r.id = id;
            r
        }
        ChunkItem::LineTooLarge { id, line_number } => {
            let mut trust = ChunkTrustMetrics::default();
            let fatal = record_line_too_large(&mut trust, params, line_number, samples).err();
            ChunkResult {
                id,
                alerts: Vec::new(),
                trust,
                fatal,
                t_read: Duration::ZERO,
            }
        }
    }
}

fn read_next_chunk<R: Read>(
    chunker: &mut Chunker<R>,
) -> Result<Option<(ChunkItem, Duration)>, String> {
    let t0 = Instant::now();
    let item = chunker.next_item()?;
    Ok(item.map(|item| (item, t0.elapsed())))
}

/// Resolve CLI `--threads` (`0` means all available cores, minimum `1`).
pub fn resolve_threads(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .max(1)
    } else {
        threads.max(1)
    }
}

/// Run the sequenced pipeline. `threads == 1` uses the same chunker/worker/sink path synchronously.
pub fn run_pipeline<R: Read, W: Write>(
    reader: R,
    out: &mut W,
    engine: Arc<null_sigma::SigmaEngine>,
    cfg: &IngestConfig,
    threads: usize,
) -> Result<IngestStats, String> {
    let threads = resolve_threads(threads);
    let params = LineEvalParams::from_config(cfg);
    let samples = Arc::new(AtomicUsize::new(0));
    let wall_t0 = Instant::now();

    let mut stats = if threads == 1 {
        run_pipeline_st(
            reader,
            out,
            &params,
            &engine,
            &samples,
            cfg.emit.flush_alerts,
        )?
    } else {
        run_pipeline_mt_with(
            reader,
            out,
            &params,
            engine,
            samples,
            threads,
            cfg.emit.flush_alerts,
            process_item,
        )?
    };
    stats.t_wall = wall_t0.elapsed();
    Ok(stats)
}

fn release_result<W: Write>(
    out: &mut W,
    stats: &mut IngestStats,
    result: ChunkResult,
    flush_alerts: bool,
) -> Result<(), String> {
    stats.t_read += result.t_read;
    result.trust.merge_into(stats);
    if !result.alerts.is_empty() {
        out.write_all(&result.alerts)
            .map_err(output::map_write_err)?;
        if flush_alerts {
            out.flush().map_err(output::map_write_err)?;
        }
    }
    if let Some(msg) = result.fatal {
        return Err(msg);
    }
    Ok(())
}

fn run_pipeline_st<R: Read, W: Write>(
    reader: R,
    out: &mut W,
    params: &LineEvalParams,
    engine: &null_sigma::SigmaEngine,
    samples: &AtomicUsize,
    flush_alerts: bool,
) -> Result<IngestStats, String> {
    let mut chunker = Chunker::new(reader, params.max_line_bytes);
    let mut stats = IngestStats::default();
    while let Some((item, t_read)) = read_next_chunk(&mut chunker)? {
        let mut result = process_item(engine, params, item, samples);
        result.t_read = t_read;
        release_result(out, &mut stats, result, flush_alerts)?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn run_pipeline_mt_with<R, W, F>(
    reader: R,
    out: &mut W,
    params: &LineEvalParams,
    engine: Arc<null_sigma::SigmaEngine>,
    samples: Arc<AtomicUsize>,
    threads: usize,
    flush_alerts: bool,
    process_fn: F,
) -> Result<IngestStats, String>
where
    R: Read,
    W: Write,
    F: Fn(&null_sigma::SigmaEngine, &LineEvalParams, ChunkItem, &AtomicUsize) -> ChunkResult
        + Send
        + Sync
        + 'static,
{
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| format!("failed to build Rayon thread pool: {e}"))?;

    let max_buffered = threads.saturating_mul(2).max(2);
    let (tx, rx) = sync_channel::<WorkerMsg>(max_buffered);
    let mut tx = Some(tx);
    let tracker = Arc::new(WorkerTracker::default());
    let process_fn = Arc::new(process_fn);

    let mut chunker = Chunker::new(reader, params.max_line_bytes);
    let mut stats = IngestStats::default();
    let mut pending: BTreeMap<u64, ChunkResult> = BTreeMap::new();
    let mut next_expected = 0u64;
    let mut inflight = 0usize;
    let mut eof = false;

    let params = *params;

    let outcome: Result<(), String> = (|| {
        loop {
            // Bound total in-flight + out-of-order buffered chunks to prevent OOM on HoL stalls.
            while !eof && inflight.saturating_add(pending.len()) < max_buffered {
                let Some((item, t_read)) = read_next_chunk(&mut chunker)? else {
                    eof = true;
                    tx.take();
                    break;
                };

                let worker_tx = tx.as_ref().expect("sender present before EOF").clone();
                let eng = Arc::clone(&engine);
                let samp = Arc::clone(&samples);
                let proc_fn = Arc::clone(&process_fn);
                let guard_tracker = Arc::clone(&tracker);
                guard_tracker.register();
                inflight += 1;
                pool.spawn(move || {
                    let mut guard = WorkerGuard {
                        tx: Some(worker_tx),
                        tracker: guard_tracker,
                    };
                    let res = catch_unwind(AssertUnwindSafe(|| {
                        let mut r = proc_fn(&eng, &params, item, &samp);
                        r.t_read = t_read;
                        r
                    }));
                    let msg = match res {
                        Ok(r) => WorkerMsg::Done(r),
                        Err(payload) => WorkerMsg::Panicked(format!(
                            "worker panicked: {}",
                            panic_payload_message(&*payload)
                        )),
                    };
                    if let Some(worker_tx) = guard.tx.take() {
                        let _ = worker_tx.send(msg);
                    }
                });
            }

            if inflight == 0 {
                if eof {
                    break;
                }
                return Err(
                    "pipeline stall: no in-flight workers while pending buffer is full".to_string(),
                );
            }

            let Ok(msg) = rx.recv() else {
                return Err("worker channel disconnected unexpectedly".to_string());
            };
            inflight -= 1;

            let result = match msg {
                WorkerMsg::Done(r) => r,
                WorkerMsg::Panicked(err) => return Err(err),
            };
            pending.insert(result.id, result);

            while let Some(result) = pending.remove(&next_expected) {
                release_result(out, &mut stats, result, flush_alerts)?;
                next_expected += 1;
            }
        }
        Ok(())
    })();

    // Drop senders and receiver before joining workers so no blocked send can deadlock shutdown.
    drop(tx);
    drop(rx);
    tracker.wait_all();

    outcome?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::{EmitOptions, OnErrorMode};
    use crate::output::OutputFormat;
    use null_sigma::json::FlattenOptions;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};

    fn test_params(on_error: OnErrorMode, max_line_bytes: usize) -> LineEvalParams {
        LineEvalParams {
            on_error,
            max_line_bytes,
            max_error_samples: 0,
            flatten_options: FlattenOptions::default(),
            emit: EmitOptions {
                format: OutputFormat::Ndjson,
                include_event: false,
                flush_alerts: false,
            },
        }
    }

    #[test]
    fn worker_panic_propagates_without_deadlock() {
        let engine = Arc::new(null_sigma::SigmaEngine::new());
        let params = test_params(OnErrorMode::Continue, 10);
        let samples = Arc::new(AtomicUsize::new(0));
        let mut out = Vec::new();
        let mut data = Vec::new();
        for _ in 0..16 {
            data.extend_from_slice(b"{\"a\":1234}\n");
        }

        let res = run_pipeline_mt_with(
            Cursor::new(data),
            &mut out,
            &params,
            engine,
            samples,
            2,
            false,
            |_eng, _params, item, _samp| match item {
                ChunkItem::Data { id: 0, .. } => panic!("boom in worker"),
                other => {
                    let id = match other {
                        ChunkItem::Data { id, .. } | ChunkItem::LineTooLarge { id, .. } => id,
                    };
                    ChunkResult {
                        id,
                        alerts: Vec::new(),
                        trust: ChunkTrustMetrics::default(),
                        fatal: None,
                        t_read: Duration::ZERO,
                    }
                }
            },
        );
        let err = res.expect_err("panicking worker must return Err");
        assert!(
            err.contains("worker panicked") && err.contains("boom in worker"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn reader_io_error_propagates_in_continue_mode() {
        struct FailAfterOne {
            sent: bool,
        }
        impl Read for FailAfterOne {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.sent {
                    self.sent = true;
                    let line = b"{\"ok\":1}\n";
                    buf[..line.len()].copy_from_slice(line);
                    Ok(line.len())
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated read failure",
                    ))
                }
            }
        }

        let engine = Arc::new(null_sigma::SigmaEngine::new());
        let cfg = IngestConfig {
            on_error: OnErrorMode::Continue,
            max_line_bytes: 64,
            max_error_samples: 0,
            flatten_options: FlattenOptions::default(),
            emit: EmitOptions {
                format: OutputFormat::Ndjson,
                include_event: false,
                flush_alerts: false,
            },
        };

        for threads in [1usize, 2usize] {
            let mut out = Vec::new();
            let err = run_pipeline(
                FailAfterOne { sent: false },
                &mut out,
                Arc::clone(&engine),
                &cfg,
                threads,
            )
            .expect_err("reader I/O error must propagate");
            assert!(
                err.contains("simulated read failure"),
                "threads={threads}: unexpected err={err}"
            );
        }
    }

    #[test]
    fn backpressure_bounds_inflight_plus_pending() {
        // With max_line_bytes=10 and 8 lines of 10 bytes (each emitted as its own chunk),
        // chunk 0 stalls while chunks 1..=3 complete into `pending`. With threads=2,
        // max_buffered=4 so chunks >= 4 must NOT be spawned until chunk 0 finishes.
        let engine = Arc::new(null_sigma::SigmaEngine::new());
        let params = test_params(OnErrorMode::Continue, 10);
        let samples = Arc::new(AtomicUsize::new(0));
        let mut out = Vec::new();
        let mut input = Vec::new();
        for _ in 0..8 {
            input.extend_from_slice(b"{\"a\":1234}\n");
        }

        let other_done = Arc::new((Mutex::new(0usize), Condvar::new()));
        let chunk0_blocking = Arc::new(AtomicBool::new(true));
        let exceeded = Arc::new(AtomicBool::new(false));
        let seen_before_unblock = Arc::new(AtomicUsize::new(0));

        let other_done_c = Arc::clone(&other_done);
        let blocking_c = Arc::clone(&chunk0_blocking);
        let exceeded_c = Arc::clone(&exceeded);
        let seen_c = Arc::clone(&seen_before_unblock);

        let res = run_pipeline_mt_with(
            Cursor::new(input),
            &mut out,
            &params,
            engine,
            samples,
            2,
            false,
            move |_eng, _params, item, _samp| {
                let id = match item {
                    ChunkItem::Data { id, .. } | ChunkItem::LineTooLarge { id, .. } => id,
                };
                if id == 0 {
                    let (lock, cvar) = &*other_done_c;
                    {
                        let guard = lock.lock().unwrap();
                        let (_guard, _) = cvar
                            .wait_timeout_while(guard, Duration::from_secs(2), |n| *n < 3)
                            .unwrap();
                    }
                    // Hold chunk 0 briefly to confirm no extra chunks (>= 4) are submitted.
                    std::thread::sleep(Duration::from_millis(50));
                    let count = *lock.lock().unwrap();
                    seen_c.store(count, Ordering::SeqCst);
                    blocking_c.store(false, Ordering::SeqCst);
                } else {
                    if id >= 4 && blocking_c.load(Ordering::SeqCst) {
                        exceeded_c.store(true, Ordering::SeqCst);
                    }
                    let (lock, cvar) = &*other_done_c;
                    let mut count = lock.lock().unwrap();
                    *count += 1;
                    cvar.notify_all();
                }
                ChunkResult {
                    id,
                    alerts: Vec::new(),
                    trust: ChunkTrustMetrics::default(),
                    fatal: None,
                    t_read: Duration::ZERO,
                }
            },
        );
        res.expect("pipeline should finish cleanly");
        assert!(
            !exceeded.load(Ordering::SeqCst),
            "chunk >= max_buffered spawned while chunk 0 was still blocked"
        );
        assert_eq!(
            seen_before_unblock.load(Ordering::SeqCst),
            3,
            "expected exactly 3 out-of-order chunks completed during HoL stall"
        );
    }

    #[test]
    fn oversize_invalid_utf8_classified_as_line_too_large() {
        let engine = null_sigma::SigmaEngine::new();
        let params = test_params(OnErrorMode::Continue, 10);
        let samples = AtomicUsize::new(0);
        let bad_utf8_long = [0xffu8; 12];
        let res = process_data_chunk(&engine, &params, 1, &bad_utf8_long, &samples);
        assert_eq!(res.trust.events_total, 1);
        assert_eq!(res.trust.events_failed, 1);
        assert_eq!(res.trust.errors.err_line_too_large, 1);
        assert_eq!(res.trust.errors.err_json_parse, 0);
    }

    #[test]
    fn short_invalid_utf8_records_json_parse_and_sample_counter() {
        let engine = null_sigma::SigmaEngine::new();
        let mut params = test_params(OnErrorMode::Continue, 10);
        params.max_error_samples = 1;
        let samples = AtomicUsize::new(0);
        let bad_utf8 = b"\xff\xfe\n\xfd\xfc\n";
        let res = process_data_chunk(&engine, &params, 1, bad_utf8, &samples);
        assert_eq!(res.trust.events_total, 2);
        assert_eq!(res.trust.events_failed, 2);
        assert_eq!(res.trust.errors.err_json_parse, 2);
        assert_eq!(samples.load(Ordering::Relaxed), 1);
    }
}
