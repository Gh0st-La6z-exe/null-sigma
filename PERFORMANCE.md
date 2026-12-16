# null-sigma — Performance Engineering Report

*Current Baseline Build: `2026-12-15` (Post-Audit Hardening & 14-File Core Correctness Sweep)*  
*Baseline Hardware: Windows 11 x86_64, Intel Core i7 (Kaby Lake, 4 Cores / 8 SMT Threads), `rustc 1.98.1`, `--release`, SigmaHQ commit `53b90df`*

For full terminal logs, historical multi-minute soak results (`v0.1.5`), and head-to-head fairness disclosures, see [`EMPIRICAL_PROOF.md`](EMPIRICAL_PROOF.md).

---

## 1. Measurement Discipline & Engine Meters

To prevent category confusion between library matching speed and full CLI ingestion pipelines, every benchmark in this repository stays strictly separated by meter:

| Meter | Target / Binary | What It Measures |
|---|---|---|
| **Tier 0 (Micro)** | `cargo bench --bench sigma_bench` / `json_bench` | Synthetic micro-rules and JSON flattening in isolation |
| **Tier A (Matcher)** | `prof_benign`, `test_rsigma`, `audit_payloads`, `cross_category`, `stress_*`, `head_to_head` | Pre-built native event evaluation across real SigmaHQ corpora (no JSON I/O) |
| **Tier B (Harness CLI)** | `harness/scripts/run_cli_bench.sh` (`null_sigma_run`) | Count-only CLI end-to-end wall clock (read + parse + flatten + eval) vs Hayabusa / Chainsaw |
| **Tier B-product (CLI)** | `harness/scripts/run_product_cli_bench.sh` (`null-sigma-cli`) | Installable product CLI with ordered alert serialization vs Hayabusa (`§11.12`) |
| **A4 Firehose** | `harness/scripts/run_a4_firehose_sweep.sh` | Alert-emission tax scaling under controlled hit rates `1% / 10% / 50%` (`§11.13`) |

Every optimization must satisfy the **No-Regression & Soundness Gate**: zero disagreements against reference engines (`cross_check`), zero test failures (`cargo test --offline --all-targets --features json` — currently **331 / 331** passing), zero clippy `-D warnings`, and measured gains exceeding run-to-run noise.

---

## 2. Current Engine Architecture (`src/`)

`null-sigma` compiles Sigma rules into a cache-coherent multi-stage pipeline with `#![forbid(unsafe_code)]` across the core library crate (`src/`):

1. **Logsource Partitioning & Discriminator Indexing (`src/engine.rs`, `src/discriminator.rs`):**
   - Rules are partitioned by `category`, `product`, and `service` hashes (FNV-1a with `0 = wildcard`; non-zero hashes remap `0 -> 1` so an absent event field with hash `0` immediately fails non-wildcard rules). Every candidate passing the hash check re-verifies exact string `LogSource::matches` on the cold path.
   - Rules constrained by `Image` or `ParentImage` suffixes/basenames are indexed into bucketed discriminator maps; unconstrained rules live in per-partition `RuleBitSet` masks.
   - Candidate rules are merged into thread-local `EvalScratch::candidate_mask` (`RuleBitSet`) and walked in-order with `TZCNT` (`trailing_zeros`) and `BLSR` (`w &= w - 1`) without evaluating unrelated log categories.
2. **Single-Cacheline `RuleHotData` Prefilter (`src/engine.rs`):**
   - Each compiled rule owns an aligned `RuleHotData` entry (`#[repr(C, align(64))]`, **exact 64 bytes, align 64**, verified by compile-time `const _: () = assert!` and runtime unit test; `1,000` rules = `64 KB`):
     - `required_fields_mask: u64`: monotonic canonical field-presence mask computed over boolean ASTs (`AND` = OR of child masks, `OR` = AND of child masks, `NOT` = `0` — negations never set required bits).
     - `cat_hash`, `prod_hash`, `svc_hash: u32`: logsource FNV-32 filter.
     - `bloom_field: u8` (`255` = none) + `mandatory_bloom: Bloom256` (32 bytes): 256-bit rolling bigram filter populated from mandatory substring/regex literals (via `regex-syntax` AST extraction).
     - **Unicode soundness rule:** `compute_bloom256` ASCII-folds bytes. If an event string contains non-ASCII characters (or cannot be proven ASCII-sound for a field), Bloom rejection is skipped cleanly rather than risking Unicode case-folding false negatives.
3. **Flat Register `DecisionTape` & `MatchMode` Dispatch (`src/condition.rs`, `src/matcher.rs`):**
   - Conditions compile into a linear bytecode tape (`JumpIfFalse`, `Quantifier`, `Jump`, `Return`) with checked `u16` resource bounds (`MAX_DECISION_OPS`, `MAX_RULE_IDENTIFIERS`, `MAX_QUANTIFIER_LISTS`, `MAX_QUANTIFIER_LIST_LEN`). Single-identifier conditions bypass tape state initialization entirely (`CompiledCondition::Single`).
   - Value matchers use precomputed folded targets and `ValueMatchCache` tokenized wildcards (`MatchMode` jump table), skipping repeated pattern tokenization on hot paths.
4. **Zero-Allocation Warmed Evaluation (`src/event_view.rs`):**
   - `EventView` stores up to **48** field values in an inline stack array (`stack_values`) backed by thread-local `EventScratch` object pools (`key_pool`, `vec_pool`, `value_string_pool`, `char_vec_pool`), avoiding heap allocations on warmed worker threads when field cardinality fits within the inline/retained envelope.

---

## 3. Rejected Candidates & Measured Regression Lessons

Preserved as permanent engineering guardrails:

### 3a. Closure-Based Lazy Identifier Evaluation (Rolled Back)
- **Attempt:** Replaced pre-evaluation with a `FnMut(&str) -> bool` closure over a `HashMap<String, bool>` cache.
- **Measured Impact:** `+3.5%` regression on `1000_rules_single_event`, `+2.8%` regression on `100_rules_100_events_batch` — single-identifier Sigma rules pay hash + scan + closure indirection with zero short-circuit benefit. Rolled back in favor of flat `DecisionTape` register bytecode and `CompiledCondition::Single`.

### 3b. Earlier Prefilter Experiments (Rolled Back)
- **Modifier-Flags Precompute Struct:** Regressed batch evaluation (`Vec::contains` over 1–5 modifiers is faster than heap metadata indirection). Rolled back; replaced later by compact `MatchMode` enum dispatch.
- **Per-Rule `Vec<bool>` Name-to-Index Map:** Added `+6%` construction overhead at 1,000 rules before the static `DecisionTape` compiler existed. Rolled back.
- **Field-Aware AC HashMap Prefilter:** `HashMap` construction overhead regressed both single-event and batch runs; later superseded entirely by replacing Aho-Corasick with the Inverted Dispatch Matrix.
- **Eager Char-Vec Caching on Backslashes:** Building `Vec<char>` on every `\` in `EventView` regressed Windows path matching heavily; char caching in `EventView` is strictly gated on active wildcard tokens (`*` / `?`).
- **`100_regex_rules_single_event` Jitter Note:** Regex microbenchmarks naturally show ~5–6% run-to-run jitter across runs; single small deltas on `100_regex_rules_single_event` should not be treated as algorithmic signal in isolation.

---

## 4. Current Criterion & Head-to-Head Measurements (`2026-12-15`)

All numbers below were measured on the current hardened build (`Windows 11 x86_64`, Core i7 Kaby Lake 4C/8T, `rustc 1.98.1`, `--release`, SigmaHQ `53b90df`).

### 4a. Core & JSON Criterion Suites (`sigma_bench`, `json_bench`)

| Benchmark | Measured Latency (`2026-12-15`) | Scope |
|---|---|---|
| `single_rule_single_event` | **2.02 µs** (`2.0180 µs`) | `sigma_bench` (core) |
| `100_rules_single_event` | **2.41 µs** (`2.4140 µs`) | `sigma_bench` (core) |
| `1000_rules_single_event` | **10.52 µs** (`10.518 µs`) | `sigma_bench` (core) |
| `1000_rules_mixed_field_noise_single_event` | **15.47 µs** (`15.466 µs`) | `sigma_bench` (core) |
| `100_rules_100_events_batch` | **230.42 µs** (`2.30 µs / event`) | `sigma_bench` (core) |
| `1000_rules_logsource_mismatch` | **1.66 µs** (`1.6619 µs`) | `sigma_bench` (core) |
| `1000_rules_ac_prefilter_zero_match` | **9.84 µs** (`9.8355 µs`) | `sigma_bench` (core) |
| `100_regex_rules_single_event` | **4.61 µs** (`4.6083 µs`) | `sigma_bench` (core) |
| `enrich_event_cow_sigma_keys_borrowed` | **237.38 ns** | Zero-alloc borrowed path |
| `enrich_event_cow_canonical_keys_owned` | **1.77 µs** (`1.7673 µs`) | Owned canonical mapping |
| `flatten_ecs_event_30_fields` | **18.10 µs** (`18.096 µs`) | `json_bench` (`--features json`) |
| `evaluate_json_ecs_event` | **21.22 µs** (`21.217 µs`) | `json_bench` (`--features json`) |
| `evaluate_preflattened_ecs_event` | **4.57 µs** (`4.5671 µs`, `-6.92%`) | `json_bench` (`--features json`) |

### 4b. Corpus Loading, Parity & Allocation Verification

- **Full Windows Corpus (`corpus_report`):** Loaded **2,425 / 2,427 (99.9%)** rules under `RuleLoadLimits::default()` in **311.65 ms** (`driver_load_win_vuln_drivers.yml` exceeded the default `4,096` value limit with `4,432` values; `proc_creation_win_svchost_uncommon_command_line_flags.yml` hit the `1 MiB` regex DFA cap; `RuleLoadLimits::unlimited()` restores 100%).
- **Process Creation Compile (`test_rsigma`, `1,109` common rules):** `null-sigma` **141.20 ms** vs `rsigma-eval` `276.14 ms` (**1.96× faster**) vs `tau-engine` `462.02 ms` (**3.27× faster**).
- **Correctness Parity (`cross_check`, `1,109` common × `10,000` events = `11,090,000` evals):** **0 disagreements (`0.0000%`, `4,132` vs `4,132` hits)** vs `sigma-rust` `v0.2.0`; `tau-engine` missed `53` alerts (`4,079` hits) on `Suspicious SYSTEM User Process Creation` (`convert.rs` lowering sequence-of-maps OR lists into `all of` ANDs). `rsigma-eval` `v0.27.0` matched `null-sigma` `20,660 / 20,660` (50k single-core) and `41,320 / 41,320` (100k multi-core).
- **Warmed Hot-Path Allocations (`allocation_tests --features json --release`):** **0 heap allocations (`0` bytes)** across `30,000` warmed evaluations and `10,000` `evaluate_event_into` calls over `1,192` loaded `process_creation` rules (scoped to warmed worker threads on events `<= 48` fields).

### 4c. Tier A Head-to-Head Summary (`1,109` Common Process Creation & Windows Categories)

| Workload | `null-sigma` | `rsigma-eval` `v0.27.0` | `tau-engine` `v1.16.0` | `sigma-rust` `v0.2.0` | Ratio / Notes |
|---|---:|---:|---:|---:|---|
| **Benign Telemetry (`prof_benign`)** | **26.12 µs** | 21.93 µs | 472.64 µs | 11,244.66 µs | **`18.1×`** vs `tau`, **`430.5×`** vs `sigma-rust` |
| **Attack Telemetry (`-EncodedCommand`)** | **45.20 µs** | 77.44 µs | 543.84 µs | 13,286.13 µs | **`1.71×`** vs `rsigma-eval`, **`12.0×`** vs `tau` |
| **10k Mixed Stream (`prof_benign`)** | **34.59 µs** (`28,912 EPS`) | 32.29 µs (`30,973 EPS`) | 458.86 µs (`2,179 EPS`) | 9,918.13 µs (`101 EPS`) | `3,990` hits (`tau` `3,890`; `sigma-rust` 50-ev sample) |
| **50k Mixed (`test_rsigma`)** | **34.44 µs** (`29,035 EPS`) | 30.65 µs (`32,631 EPS`) | 487.47 µs (`2,051 EPS`) | 10,045.61 µs (`100 EPS`) | Exact `20,660` hit parity with `rsigma-eval` |
| **64 KiB Linear Scan (`audit_payloads`)** | **270.72 µs** (`230.9 MiB/s`) | 1,395.95 µs | 14,911.24 µs | — (`14,423×` slow) | **`5.17×`** vs `rsigma-eval`, **`55.08×`** vs `tau` |
| **1 MiB Linear Scan (2,425 vs 2,427 Mega)** | **6,849.45 µs** (`146.0 MiB/s`) | 17,696.47 µs | N/A | N/A | **`2.58×`** vs `rsigma-eval` |
| **Bypassed 64 KiB Fast Prune** | **1.10 µs** (`912,234 EPS`) | 549.07 µs | — | — | **`500.88×`** vs `rsigma-eval` (O(1) logsource prune) |
| **Registry (`250` common)** | **7.39 µs** | 18.65 µs | 124.82 µs | 594.26 µs | **`2.52×`** vs `rsigma-eval` |
| **File (`186` common)** | **4.47 µs** | 7.59 µs | 57.32 µs | 759.60 µs | **`1.70×`** vs `rsigma-eval` |
| **PowerShell (`210` common)** | **5.65 µs** | 14.76 µs | 63.43 µs | 1,121.64 µs | **`2.61×`** vs `rsigma-eval` |
| **Network (`38` common)** | **1.45 µs** | **0.25 µs** | 3.15 µs | 21.51 µs | `rsigma-eval` `5.82×` faster here (active `v0.2.0` target) |
| **4 Physical Cores SMP (100k evals)** | **101,067 EPS** (`3.47×`, `86.7%`) | 98,395 EPS | 6,747 EPS (10k) | — | Ahead of `rsigma-eval` at 4 physical cores |
| **8 SMT Threads SMP (100k evals)** | **140,442 EPS** (`4.82×`) | 142,869 EPS | 10,008 EPS (10k) | — | Near-tie across Hyper-Threading saturation |
| **Adversarial Gauntlet (`stress_gauntlet`)** | **52,339 EPS** (`19.11 µs`) 100k | 271.80 µs V2 storm | 1,197.42 µs V2 | 102,799.50 µs V2 | V5 100k RSS delta: **`-0.0391 MB`**; V4 p99: **`40.70 µs`** |

---

## 5. Historical CLI Bench Reference (`2026-07` Tier B & Tier B-Product)

*(Retained verbatim from the dated July 2026 CLI runs; pre-dates the November/December engine overhaul and safety-hardened build, and has not yet been re-run on dedicated Linux hardware.)*

### 11.5 Historical Tier B Harness Results (`2026-07-13`, Apple M4, 100k events)

Measured via `run_cli_bench.sh` (`hyperfine` warmup 1 + 5 runs, SigmaHQ `process_creation`, seed-42 flat/EVTX JSONL):

| Command | Mean | Events/sec |
|---|---|---|
| `null-sigma-runner-default-threads` | **7.257 s ± 0.044** | **13 780** |
| `null-sigma-runner-4-thread` | 11.502 s ± 0.475 | 8 690 |
| `hayabusa-default-threads` | 15.534 s ± 0.239 | 6 440 |
| `chainsaw-hunt` (Rosetta 2) | 28.370 s ± 0.719 | 3 530 |
| `null-sigma-runner` (`1`-thread) | **36.616 s ± 0.158** | **2 730** |
| `hayabusa-1-thread` | 54.403 s ± 1.457 | 1 840 |

### 11.5a Tier B Tax Split (`2026-07-08`, 100k Flat JSONL)

| Stage | Seconds | Share of scan |
|---|---:|---:|
| read (`read_line` reuse) | 0.044 | 0.1% |
| parse (`serde_json::from_str`) | 0.169 | 0.4% |
| flatten (`flatten_value`) | 0.133 | 0.3% |
| **eval** (`evaluate_event_count`) | **44.0** | **99.0%** |
| other | 0.089 | 0.2% |

### 11.12 Tier B-product — `null-sigma-cli` hyperfine (≠ harness Tier B)

**Why a fourth meter.** Harness Tier B (`null_sigma_run`, count-only) answers "how fast is match eval after parse?" Product CLI answers "how fast is the installable tool when it **emits alerts**?" Publishing harness wins as product claims is a methods regression.

#### Protocol (reproduce)

```bash
cd harness
EVENTS=100000 ./scripts/run_product_cli_bench.sh
# GitHub Actions (manual only): Actions -> "Product CLI bench"
```

Fixed factors: SigmaHQ `rules/windows/process_creation`, `gen_dataset` seed **42**, Hayabusa **3.9.0**, hyperfine warmup **1** + **5** runs, CLI stdout -> `/dev/null`, `--on-error continue`, lean NDJSON (no `--include-event`).

#### Authoritative Linux 100k (GHA, `2026-07-14` — shared-host label)

| Field | Value |
|---|---|
| Run | [29375233276](https://github.com/Gh0st-La6z-exe/null-sigma/actions/runs/29375233276) |
| `date_utc` | `2026-07-14T23:09:15Z` |
| `git_sha` | `58adec63f46a31e1eed4ecee8f6340b1cc6e2025` (`58adec6`) |
| Host | Linux Azure x86_64 (`runnervm5mmn9`), **ncpu=4** |
| Events / seed | 100000 / 42 |
| Hayabusa | 3.9.0 (`hayabusa-3.9.0-lin-x64-gnu`) |
| Status | `candidate_authoritative` (label GHA noise) |

| Command | Mean [s] | Rel. to count-only |
|---|---:|---:|
| `null-sigma-runner-default-threads-count-only` | **27.968 ± 0.220** | **1.00** |
| `null-sigma-cli-4-thread` | 28.769 ± 0.149 | 1.03 |
| `null-sigma-cli-default-threads` | 28.841 ± 0.139 | 1.03 |
| `hayabusa-default-threads` | 51.685 ± 0.675 | 1.85 |
| `null-sigma-cli-1-thread` | 74.802 ± 0.547 | 2.67 |
| `hayabusa-1-thread` | 109.313 ± 2.242 | 3.91 |

- **Product tax envelope:** CLI default − count-only ≈ **0.87 s (`~1.03×`)**.
- **Product meter only:** CLI default beats Hayabusa default **~1.79×** (`28.841 s` vs `51.685 s`); CLI ST beats Hayabusa ST **~1.46×** (`74.802 s` vs `109.313 s`).

*(A smaller `2026-07-14` Darwin arm64 `EVENTS=5000` pilot was superseded and falsified on GHA 100k and is retained only as a regression warning against small-N Mac extrapolations.)*

### 11.13 A4 Alert-Firehose Sweep (protocol — sibling to §11.12)

Controls event-hit rate \(p \in \{1\%, 10\%, 50\%\}\) with multiplicity \(m \approx 1\) (`tests/fixtures/rules/a4_hit/`, `gen_dataset ... --a4-hit-bpm B`) to measure **H1 Tax** (\(T_{\mathrm{CLI\,default}} / T_{\mathrm{count\text{-}only\,runner}}\)) and **H2 Speedup** (\(T_{\mathrm{Hayabusa\,default}} / T_{\mathrm{CLI\,default}}\)) independently of `§11.12`.

- **Profiles:** **L** (`B=100`, 1%), **M** (`B=1000`, 10%), **H** (`B=5000`, 50%).
- **Command:** `cd harness && EVENTS=100000 ./scripts/run_a4_firehose_sweep.sh`
- **Pre-committed gates:** H1 @ M `tax <= 1.15x` (pass), `1.15-1.50x` (soft), `> 1.50x` (hard); H1 @ H `<= 1.50x` (pass); H2 @ M `>= 1.0`.
- **Results:** **TBD** — queued for dedicated-metal Linux run.
