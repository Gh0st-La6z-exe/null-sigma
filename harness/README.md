# null-sigma head-to-head benchmark harness

Roadmap item 3. Compares **null-sigma**, **rsigma-eval** (double-array indexed multi-rule engine), **tau-engine** (Chainsaw's matching core), and **sigma-rust** on the same SigmaHQ rules and seeded event stream.
Also measures CLI end-to-end wall-clock vs Hayabusa and Chainsaw.

The harness is a standalone crate — it does not modify the core library except
to consume it. For the installable product CLI (alerts on stdout), see
[`cli/`](../cli/) (`null-sigma-cli`); `null_sigma_run` here is the Tier B
count-only bench / trust runner.

## Prerequisites

```bash
# SigmaHQ corpus (dev-only, gitignored)
git clone --depth 1 https://github.com/SigmaHQ/sigma.git corpus/sigmahq

# Tier B only
brew install hyperfine
```

## Measurement tiers

| Tier | What | Command | Comparable? |
|---|---|---|---|
| **0** | Synthetic micro-rules (prefilter scaling) | `cargo bench --bench sigma_bench` (root crate) | Internal only |
| **A** | Matcher-level, real rules, library APIs | `cargo bench --bench head_to_head` | null-sigma vs tau vs sigma-rust |
| **B** | Full CLI wall-clock (count-only harness) | `./scripts/run_cli_bench.sh` | Includes parse/enrich/output |
| **B-product** | Product CLI alerts vs Hayabusa | `./scripts/run_product_cli_bench.sh` | §11.12 — quiet corpus |
| **A4** | Controlled hit-rate tax / Falcon slope | `./scripts/run_a4_firehose_sweep.sh` | §11.13 — sibling to B-product |

**Never conflate meters.** Tier A times only the matching call with pre-built
native event representations. Tier B / B-product / A4 include pipeline costs;
A4 must not overwrite §11.12 numbers.

## Correctness gate (run first)

```bash
cd harness
cargo run --release --bin cross_check
```

Loads SigmaHQ `rules/windows/process_creation` (`1,193` files) into all three
engines, evaluates every common rule (`1,109` rules) against `10,000` seeded events
(`11,090,000` evaluations), and reports pairwise disagreements.

```bash
cd harness
cargo run --release --bin cross_check -- ../corpus/sigmahq/rules/windows/process_creation 10000
```

Verified result (`2026-12-16`, `11,090,000` evaluations, SigmaHQ `53b90df`):

| Pair | Disagreements | Notes | Rate |
|---|---|---|---|
| **null-sigma vs sigma-rust** | **0** | Exact match (`4,132` vs `4,132` hits) | **0.0000%** |
| null-sigma vs tau-engine | 53 | `tau-engine` `4,079` vs `4,132` hits | 0.0005% |
| tau-engine vs sigma-rust | 53 | All on `Suspicious SYSTEM User Process Creation` | 0.0005% |

The 53 misses are all on `Suspicious SYSTEM User Process Creation` (`proc_creation_win_susp_system_user_anomaly.yml`),
where Chainsaw's `convert.rs` lowers a YAML sequence-of-maps OR list into `all of` AND conjunctions.

Load compatibility (`windows/process_creation`, `1,193` files; `test_rsigma` / `cross_check`, `2026-12-16`):

| Engine | Loaded | Coverage | Compile Time (`1,109` common) |
|---|:---:|:---:|---:|
| **`null-sigma`** (default limits) | **1,192 / 1,193*** | **99.9%** | **144.01 ms** |
| `rsigma-eval` `v0.27.0` | **1,193 / 1,193** | **100.0%** | 277.29 ms (`1.93×` slower) |
| `sigma-rust` `v0.7.0` | 1,192 / 1,193 | 99.9% (1 error) | 96.12 ms (unindexed) |
| `tau-engine` `v1.16.0` (Chainsaw) | 1,110 / 1,193 | 93.0% (rejects 83) | 443.55 ms (`3.08×` slower) |

*\*Note: Under default `RuleLoadLimits` (`max_regex_size_limit = 1 MiB`), `null-sigma` rejects 1 oversized regex rule (`proc_creation_win_svchost_uncommon_command_line_flags.yml`). Across all `2,427` Windows rules, `2,425 / 2,427` (`99.9%`) load in `281.12 ms` under default limits (`RuleLoadLimits::unlimited()` loads `100%`).*

## Tier A — Matcher Benchmarks & Diagnostics (Release, `2026-12-16`)

Matcher-level binaries time pre-built native event representations without CLI JSON I/O:

```bash
cd harness
cargo bench --bench head_to_head
cargo run --release --bin prof_benign -- ../corpus/sigmahq/rules/windows/process_creation 10000
cargo run --release --bin test_rsigma -- ../corpus/sigmahq/rules/windows/process_creation 50000
```

Verified Windows x86_64 (`rustc 1.98.1`, `--release`, `1,109` common `process_creation` rules):

- **`prof_benign`:**
  - Benign `chrome.exe`: **`27.57 µs / event`** (`rsigma-eval` `20.48 µs`, `tau-engine` `446.49 µs`, `sigma-rust` `11,219.00 µs`)
  - Attack (`-EncodedCommand`, `5` hits): **`42.61 µs / event`** (`rsigma-eval` `83.44 µs`, `tau-engine` `514.40 µs`, `sigma-rust` `15,466.08 µs`)
  - 10k mixed stream (`3,990` hits): **`33.27 µs / event`** (**`30,059 EPS`**; `rsigma-eval` `31.59 µs` / `31,659 EPS`, `tau-engine` `438.61 µs` / `2,280 EPS` [`3,890` hits], `sigma-rust` `9,943.00 µs` / `101 EPS` [`50`-event sample, `29` hits])
- **`test_rsigma` (50k mixed events, `20,660` hits):** **`33.54 µs / event`** (**`29,817 EPS`**) vs `rsigma-eval` `30.24 µs` (**`33,068 EPS`**) vs `tau-engine` `442.45 µs` (`2,260 EPS`, `5k` scale) vs `sigma-rust` `9,387.50 µs` (`107 EPS`, `200`-event sample)
- **`audit_payloads` (64 KiB & 1,024 KiB linear scan):** `224.96 MiB/s` at `64 KiB` (`4.05×` vs `rsigma-eval`, `64.03×` vs `tau-engine`, `13,789.03×` vs `sigma-rust`); **`1.07 µs`** (**`934,545 EPS`**, `498.57×` faster than `rsigma-eval`) on bypassed 64 KiB payloads

Interactive HTML report: `harness/target/criterion/report/index.html`

## Active Benchmark & Diagnostic Binaries (`src/bin/`)

| Binary | Target / Scenario | Key Verified Metric (`2026-12-16` unless noted) |
|---|---|---|
| `test_rsigma` | Head-to-head vs `rsigma-eval` (50k events) | `29,817 EPS` (`33.54 µs`), `144.01 ms` compile (`1.93×` faster) |
| `audit_payloads` | Linear byte scan (16–64 KiB, 256K–1M Mega) | `183–225 MiB/s` (`4.05×` @ 64K); `121–141 MiB/s` Mega (`2.00–2.34×`); `1.07 µs` fast prune |
| `stress_concurrency` | SMP scaling sweep (100k `ns`/`rsigma`; 10k `tau`) | `135,260 EPS` on 8T vs `rsigma` `140,925 EPS` & `tau` `10,779 EPS` |
| `stress_gauntlet` | Adversarial gauntlet (V1 64K, V2 storm, V4 2k, V5 100k) | `281.08 µs` V1 (`3.65×`), `309.21 µs` V2, `18.08 µs` V4, `56,297 EPS` V5 (`0.0000 MB` delta) |
| `cross_category` | Windows Registry, File, Network, PowerShell | `1.97×–3.03×` faster than `rsigma-eval` (Reg/File/PS common); Net `1.56 µs` vs `0.28 µs` |
| `cross_check` | 11.09M-eval differential parity gate | Exact `0` disagreements (`0.0000%`) vs `sigma-rust` `v0.7.0` (`4,132` hits) |
| `prof_benign` | Tight-loop benign / attack / 10k mixed | `27.57 µs` benign, `42.61 µs` attack (`1.96×`), `33.27 µs` (`30,059 EPS`) mixed |
| `titan_gauntlet` | Historical `v0.1.5` 50M-event 8T soak (`2026-11-22`) | `102,027` sustained EPS, `490.07 s` (not re-run post-hardening) |
| `stress_soak` | Historical `v0.1.5` 10M-event 1T soak (`2026-11-22`) | `27,732 EPS` (`360 s`), `+0.45 MB` RSS (not re-run post-hardening) |
| `audit_front1` | Discriminator & unconstrained accounting | Hard Logsource Partition validation |
| `audit_categories` | Category distribution & compilation | Ingestion across all SigmaHQ categories |
| `inspect_net` | Diagnostic inspect runner | Windows Network & DNS rules |
| `inspect_storm` | Diagnostic inspect runner | High-saturation attack storms |
| `inspect_tau` | Diagnostic inspect runner | Chainsaw converter AST analysis |
| `null_sigma_run` | Reference bench runner | Count-only CLI benchmark runner |
| `gen_dataset` | Deterministic synthetic generator | Reproducible event streams |

## Profiling gate (local only)

Tier A `prof_benign` — same workload as `single_benign_event`. Run before and
after matcher changes to validate hotspot shifts. Output under `harness/prof/`
(gitignored).

```bash
cargo install samply   # once
cd harness && ./scripts/prof_benign.sh
```

Produces:
- `prof/samply_*.json.gz` — open with `samply load …` (Firefox Profiler)
- `prof/sample_*.txt` — run `sample $BPID` during the 100k loop for symbolicated stacks (see script output)
- `prof/summary_*.txt` — fill after review (template: `scripts/prof_NOTES.template.md`)

Do not commit `harness/prof/` artifacts.

## Tier B — CLI end-to-end (hyperfine)

```bash
cd harness
./scripts/run_cli_bench.sh          # default: 100k events, seed 42
EVENTS=10000 ./scripts/run_cli_bench.sh   # smaller smoke run

# Trust-policy smoke (mixed good/bad JSONL)
./scripts/smoke_error_policy.sh

# Day 2 robustness corpus (depth/field guards, line limit)
./scripts/smoke_robustness.sh

# Day 3 determinism gate (identical ingest accounting across two runs)
./scripts/smoke_determinism.sh

# Day 4 hermetic trust umbrella (committed rules + robustness fixtures)
./scripts/smoke_trust.sh
```

**CI:** every push/PR to `main` runs the `Harness trust smoke` job
(`.github/workflows/ci.yml`): `cargo test` in `harness/` plus
`./scripts/smoke_trust.sh`. Hermetic — committed fixtures only; no SigmaHQ
clone. Local `./scripts/smoke_trust.sh` is the same gate developers run.

Downloads pinned binaries to `harness/bin/` (gitignored):

- Hayabusa **3.9.0** (native aarch64)
- Chainsaw **2.13.1** (x86_64 under Rosetta 2 on Apple Silicon — noted in report)

Dataset: deterministic flat JSONL (`gen_dataset` binary, seed 42).

Latest hyperfine (100k events, **2026-07-13**, Rayon; warmup 1 + 5 runs).
Prior published baseline (2026-07-08): default-threads 15.2 s / ~1.57× vs Hayabusa.

| Command | Mean | Events/sec |
|---|---|---|
| `null-sigma-runner-default-threads` | **7.257 s ± 0.044** | **13 780** |
| `null-sigma-runner-4-thread` | 11.502 s ± 0.475 | 8 690 |
| `hayabusa-default-threads` | 15.534 s ± 0.239 | 6 440 |
| `chainsaw-hunt` | 28.370 s ± 0.719 | 3 530 |
| `null-sigma-runner` | **36.616 s ± 0.158** | **2 730** |
| `hayabusa-1-thread` | 54.403 s ± 1.457 | 1 840 |

**Single-thread win:** null-sigma ~1.49× faster than Hayabusa `--threads 1`.
**Multi-thread win:** null-sigma `--threads 0` ~2.14× faster than Hayabusa default.
Parity gate: `./scripts/smoke_parallel.sh` (10k events, threads 1/2/4/8/0).
Tax split: **eval 99%** — see `PERFORMANCE.md` §11.5a.

Written to `harness/data/tier_b_results.md` (gitignored).

### Tier B-product — `null-sigma-cli` (≠ harness Tier B)

Measures the **installable product** path: lean NDJSON alerts → `/dev/null`,
same SigmaHQ `process_creation` + seed-42 JSONL, vs pinned Hayabusa 3.9.0.
Includes a count-only `null_sigma_run` row so the **emit / pipeline tax** is
visible. **Do not** paste results into the harness Tier B table above.

```bash
cd harness
EVENTS=100000 ./scripts/run_product_cli_bench.sh   # candidate (prefer Linux)
EVENTS=5000 ./scripts/run_product_cli_bench.sh     # local pilot / smoke
```

Artifacts (gitignored): `data/tier_b_product_meta.txt`,
`data/tier_b_product_results.md` (science header + hyperfine markdown).

**CI:** Actions → **Product CLI bench** (`workflow_dispatch` only; not on
push/PR). Download the artifact and compare to `PERFORMANCE.md` §11.12.
Label GHA numbers as shared-metal noise.

**Inked (2026-07-14 GHA):** see `PERFORMANCE.md` §11.12 — count-only ceiling
**27.97 s**, CLI default **28.84 s** (~1.03× tax), Hayabusa default **51.69 s**.
Protocol, pilot disposition, and regression markers live in that section.

### A4 Alert-Firehose Sweep (§11.13 — sibling to B-product)

Controlled event-hit rate \(p \in \{1\%,10\%,50\%\}\) with multiplicity
\(m \approx 1\) (one rule: `tests/fixtures/rules/a4_hit/`). Measures **H1 tax**
and **H2 Falcon** independently. Does **not** replace §11.12.

```bash
cd harness
EVENTS=5000 ./scripts/run_a4_firehose_sweep.sh      # pilot / script smoke
EVENTS=100000 ./scripts/run_a4_firehose_sweep.sh    # candidate (prefer Linux)
```

Artifacts: `data/a4_meta.txt`, `data/a4_slope.csv`, `data/a4_results.md`.
Generator: `gen_dataset … --a4-hit-bpm N`. CI: Actions → **A4 firehose sweep**
(`workflow_dispatch`). Full protocol + gates: `PERFORMANCE.md` §11.13.

### Chainsaw JSON mapping

Chainsaw's bundled EVTX mapping expects nested `Event.System.*` documents.
For JSONL input we ship `config/chainsaw-json-mapping.yml` (`kind: json`) so
flat nxlog-style records produce non-zero detections. Without it, Chainsaw
silently matches nothing on JSONL and looks artificially fast.

## Binaries

| Binary | Purpose |
|---|---|
| `cross_check` | Correctness gate — run before publishing numbers |
| `null_sigma_run` | Tier B reference CLI (`[--threads N] [--on-error continue\|fail-fast] [--max-line-bytes N] [--max-error-samples N] rule_dir events.jsonl`); prints `tier_b_tax` + honest ingest error accounting |
| `gen_dataset` | Deterministic JSONL event generator |
| `prof_benign` | Tier A profiling target (`--profile prof`) |

Scripts: `scripts/smoke_parallel.sh` (thread-count parity on 10k events;
requires SigmaHQ + generated dataset — not in CI),
`scripts/smoke_trust.sh` (hermetic trust umbrella; CI-enforced),
`scripts/smoke_error_policy.sh` (continue/fail-fast trust checks),
`scripts/smoke_robustness.sh` (malformed corpus + guard checks; asserts
`ingest_errors` line parity across `--threads 1` and `--threads 0`),
`scripts/smoke_determinism.sh` (identical `ingest_errors` / `ingest_accounting`
across two runs on the mixed fixture).

### Trust-first ingestion policy

- Default mode is `--on-error continue`: event-level parse/flatten/read errors
  are counted and reported, and the run completes.
- `--on-error fail-fast` exits non-zero on the first event-level error.
- Startup/config errors (cannot read rules/events file) always exit non-zero.
- Summary accounting invariant (`events_total = events_ok + events_failed`) is
  reported on stderr and **enforced**: violation prints `FATAL:` and exits 1
  before match output.
- Flatten failures are split honestly:
  `flatten_not_object`, `flatten_depth`, `flatten_fields`.
- `--max-line-bytes` (default 8 MiB) rejects oversize JSONL lines before parse.
  Enforced after `read_line`, so it blocks JSON parse/flatten heap growth but not
  line-buffer allocation on pathological unterminated lines; bounded byte-loop
  ingest is deferred to Phase 3 streaming rewrite.
- Ingest error counters are single-threaded (no atomics); Rayon parallelizes eval only.
- `--max-error-samples N` (default 0) emits up to N `ingest_error_sample:` lines
  during ingest for debugging (`line`, `kind`, `msg`); does not affect counters
  or exit codes. Samples are deterministic for a given input file.
- Malformed corpus fixtures live in `tests/fixtures/robustness/` (see README there).
- Trust smokes default to committed synthetic rules in
  `tests/fixtures/rules/minimal/` (hermetic CI). Override with
  `RULE_DIR=corpus/sigmahq/rules/windows/process_creation` for local Tier B runs.
- Rust integration tests: from `harness/`, run `cargo test` (`tests/runner_trust.rs`).
  (Harness is its own Cargo workspace — not `-p` from the repo root.)
- CI enforces trust via the `trust-smoke` job (Days 1–5 Week 1 closeout).

### Stderr contract (`null_sigma_run`)

Stable stderr layout (stdout is match count only):

**During ingest** (when `--max-error-samples N > 0`):

- `ingest_error_sample:` — up to N lines as failures occur (`line`, `kind`, `msg`)

**End of run** (always, in order):

1. `rules:` — load summary, thread/error policy, scan timing
2. `tier_b_tax:` — read / parse / flat / eval / other timing split
3. `ingest_errors:` — `io_read`, `line_too_large`, `json_parse`,
   `flatten_not_object`, `flatten_depth`, `flatten_fields`, `flatten_total`, `total`
4. `ingest_accounting:` — `events_total`, `events_ok`, `events_failed`, `invariant_ok`

Exit codes:

| Condition | Code |
|---|---|
| Bad CLI arguments | 2 |
| Startup/config failure (rules, events file, Rayon pool) | 1 |
| `--on-error fail-fast` on first event error | 1 |
| Accounting invariant violation | 1 |
| `--on-error continue` with event errors, scan completes | 0 |

Determinism gate: `smoke_determinism.sh` asserts `ingest_errors` and
`ingest_accounting` lines are identical across two consecutive runs.

## Layout

```
harness/
├── benches/head_to_head.rs    # Tier A
├── src/
│   ├── lib.rs                 # Engine wrappers, rule compatibility
│   ├── convert.rs             # Sigma → tau (Chainsaw path)
│   └── gen.rs                 # Event generator
├── src/bin/
│   ├── cross_check.rs
│   ├── null_sigma_run.rs
│   ├── gen_dataset.rs
│   └── prof_benign.rs         # Profiling gate (local)
├── scripts/
│   ├── run_cli_bench.sh       # Tier B harness (count-only)
│   ├── run_product_cli_bench.sh  # Tier B-product (null-sigma-cli alerts)
│   ├── run_a4_firehose_sweep.sh  # A4 tax/Falcon slope (§11.13)
│   ├── smoke_parallel.sh      # Thread-count parity (10k)
│   ├── smoke_error_policy.sh  # continue/fail-fast policy
│   ├── smoke_robustness.sh    # malformed corpus + guards
│   ├── smoke_determinism.sh   # ingest accounting determinism
│   ├── smoke_trust.sh         # hermetic trust umbrella (Day 4)
│   ├── lib/rule_dir.sh        # RULE_DIR resolver (default minimal rules)
│   └── prof_benign.sh         # samply profiling (local output → prof/)
├── prof/                      # gitignored — profiles + summary notes
├── config/chainsaw-json-mapping.yml
└── data/                      # gitignored — tier_b_*.md / product_* / datasets
```

Full performance analysis: `../PERFORMANCE.md` §11 (§11.12 = Tier B-product;
§11.13 = A4 firehose sweep).
