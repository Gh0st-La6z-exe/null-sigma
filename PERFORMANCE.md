# null-sigma — Performance Engineering Report

*Current Baseline Build: `2026-12-16` (Post-Audit Hardening, Core Sweep & Pedantic Clippy Clean)*  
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

## 4. Current Criterion & Head-to-Head Measurements (`2026-12-16`)

All numbers below were measured sequentially on the hardened `5136fa0` build (`Windows 11 x86_64`, Core i7 Kaby Lake 4C/8T, `rustc 1.98.1`, `--release`, SigmaHQ `53b90df`).

### 4a. Core & JSON Criterion Suites (`sigma_bench`, `json_bench`)

| Benchmark | Measured Latency (`2026-12-16`) | Scope |
|---|---|---|
| `single_rule_single_event` | **1.36 µs** (`1.3627 µs`) | `sigma_bench` (core) |
| `100_rules_single_event` | **2.12 µs** (`2.1156 µs`) | `sigma_bench` (core) |
| `1000_rules_single_event` | **10.02 µs** (`10.018 µs`) | `sigma_bench` (core) |
| `1000_rules_mixed_field_noise_single_event` | **14.86 µs** (`14.859 µs`) | `sigma_bench` (core) |
| `100_rules_100_events_batch` | **220.32 µs** (`2.20 µs / event`) | `sigma_bench` (core) |
| `1000_rules_logsource_mismatch` | **1.54 µs** (`1.5412 µs`) | `sigma_bench` (core) |
| `1000_rules_ac_prefilter_zero_match` | **9.49 µs** (`9.4897 µs`) | `sigma_bench` (core) |
| `100_regex_rules_single_event` | **4.42 µs** (`4.4180 µs`) | `sigma_bench` (core) |
| `enrich_event_cow_sigma_keys_borrowed` | **234.31 ns** | Zero-alloc borrowed path |
| `enrich_event_cow_canonical_keys_owned` | **1.69 µs** (`1.6922 µs`) | Owned canonical mapping |
| `flatten_ecs_event_30_fields` | **19.81 µs** (`19.812 µs`) | `json_bench` (`--features json`) |
| `evaluate_json_ecs_event` | **25.76 µs** (`25.759 µs`) | `json_bench` (`--features json`) |
| `evaluate_preflattened_ecs_event` | **4.57 µs** (`4.5723 µs`) | `json_bench` (`--features json`) |

### 4b. Corpus Loading, Parity & Allocation Verification

- **Full Windows Corpus (`corpus_report`):** Loaded **2,425 / 2,427 (99.9%)** rules under `RuleLoadLimits::default()` in **281.12 ms** (`driver_load_win_vuln_drivers.yml` exceeded `4,096` values with `4,432` values; `proc_creation_win_svchost_uncommon_command_line_flags.yml` hit the `1 MiB` regex DFA cap; `RuleLoadLimits::unlimited()` restores 100%).
- **Process Creation Compile (`test_rsigma`, `1,109` common rules):** `null-sigma` **144.01 ms** vs `rsigma-eval` `277.29 ms` (**1.93× faster**) vs `tau-engine` `443.55 ms` (**3.08× faster**); `sigma-rust` `96.12 ms` (unindexed).
- **Correctness Parity (`cross_check`, `1,109` common × `10,000` events = `11,090,000` evals):** **0 disagreements (`0.0000%`, `4,132` vs `4,132` hits)** vs `sigma-rust` `v0.7.0`; `tau-engine` `v1.16.0` missed `53` alerts (`4,079` hits) on `Suspicious SYSTEM User Process Creation` (`convert.rs` lowering sequence-of-maps OR lists into `all of` ANDs). `rsigma-eval` `v0.27.0` matched `null-sigma` `20,660 / 20,660` (`50k` single-core) and `41,320 / 41,320` (`100k` multi-core).
- **Warmed Hot-Path Allocations (`allocation_tests --features json --release`):** **0 heap allocations (`0` bytes)** across `30,000` warmed evaluations and `10,000` `evaluate_event_into` calls over `1,192` loaded `process_creation` rules (scoped to warmed worker threads on events `<= 48` fields).

### 4c. Tier A Head-to-Head Summary (`1,109` Common Process Creation & Windows Categories)

| Workload | `null-sigma` | `rsigma-eval` `v0.27.0` | `tau-engine` `v1.16.0` | `sigma-rust` `v0.7.0` | Scope & Ratio (`null-sigma` vs peer) |
|---|---:|---:|---:|---:|---|
| **Benign Telemetry (`prof_benign`)** | `27.57 µs` | **`20.48 µs`** | `446.49 µs` | `11,219.00 µs` | `0.74×` vs `rsigma`, **`16.20×`** vs `tau`, **`406.9×`** vs `sigma-rust` |
| **Attack Telemetry (`-EncodedCommand`, `5` hits)** | **`42.61 µs`** | `83.44 µs` | `514.40 µs` | `15,466.08 µs` | **`1.96×`** vs `rsigma`, **`12.07×`** vs `tau`, **`363.0×`** vs `sigma-rust` |
| **10k Mixed Stream (`prof_benign`)** | `33.27 µs` (`30,059 EPS`) | **`31.59 µs`** (`31,659 EPS`) | `438.61 µs` (`2,280 EPS`) | `9,943.00 µs` (`101 EPS`) | `3,990` hits (`tau` `3,890`; `sigma-rust` `50`-ev sample/`29` hits) |
| **50k Mixed (`test_rsigma`)** | `33.54 µs` (`29,817 EPS`) | **`30.24 µs`** (`33,068 EPS`) | `442.45 µs` (`2,260 EPS`) | `9,387.50 µs` (`107 EPS`) | Exact `20,660` hits (`tau` `5k`/`2,018`; `sigma-rust` `200`/`98`) |
| **Attack Storm (`stress_gauntlet` V2, `20` hits)** | `309.21 µs` (`3,234 EPS`) | **`257.24 µs`** (`3,887 EPS`) | `1,185.49 µs` (`18` hits) | `103,608.94 µs` (`10 EPS`) | `0.83×` vs `rsigma`, **`3.83×`** vs `tau`, **`335.07×`** vs `sigma-rust` |
| **64 KiB Linear Scan (`audit_payloads`, `1,109`)** | **`277.83 µs`** (`224.96 MiB/s`) | `1,125.75 µs` | `17,788.60 µs` | `3,830,968.50 µs` | **`4.05×`** vs `rsigma`, **`64.03×`** vs `tau`, **`13,789×`** vs `sigma-rust` |
| **1 MiB Linear Scan (`2,425` vs `2,427` Mega)** | **`8,289.14 µs`** (`120.6 MiB/s`) | `16,555.74 µs` | N/A (unindexed) | N/A (unindexed) | **`2.00×`** vs `rsigma` (default limits skip 2 rules) |
| **Bypassed 64 KiB Fast Prune (`1,109`)** | **`1.07 µs`** (`934,545 EPS`) | `533.50 µs` | N/A (unindexed) | N/A (unindexed) | **`498.57×`** vs `rsigma` (O(1) logsource/discriminator prune) |
| **Registry (`250` common / `250` full)** | **`7.34 µs`** | `20.53 µs` | `124.48 µs` | `542.72 µs` | **`2.80×`** vs `rsigma`, **`16.96×`** vs `tau`, **`73.94×`** vs `sigma-rust` |
| **File (`186` common; full `189`: `4.74` vs `8.56 µs`)** | **`4.15 µs`** | `8.18 µs` | `58.87 µs` | `899.49 µs` | **`1.97×`** vs `rsigma`, **`14.18×`** vs `tau`, **`216.74×`** vs `sigma-rust` |
| **PowerShell (`210` common; full `211`: `5.45` vs `16.37 µs`)** | **`5.35 µs`** | `16.20 µs` | `63.72 µs` | `1,213.09 µs` | **`3.03×`** vs `rsigma`, **`11.92×`** vs `tau`, **`226.75×`** vs `sigma-rust` |
| **Network (`38` common; full `51`: `1.68` vs `0.27 µs`)** | `1.56 µs` | **`0.28 µs`** | `2.86 µs` | `13.26 µs` | `5.57×` slower vs `rsigma` (`v0.2.0` target); **`1.83×`** vs `tau` |
| **4 Physical Cores SMP (`100k` `ns`/`rsigma`; `10k` `tau`)** | `108,464 EPS` | **`114,204 EPS`** | `8,302 EPS` (`10k`) | Unmeasured | `0.95×` vs `rsigma`, **`13.06×`** vs `tau` |
| **8 SMT Threads SMP (`100k` `ns`/`rsigma`; `10k` `tau`)** | `135,260 EPS` | **`140,925 EPS`** | `10,779 EPS` (`10k`) | Unmeasured | `0.96×` vs `rsigma`, **`12.55×`** vs `tau` |
| **100k Sustained Memory & 2k Cache (`stress_gauntlet` V4/V5)** | **`56,297 EPS`** (`17.76 µs`) | — (standalone) | — (standalone) | — (standalone) | V5 RSS delta: **`0.0000 MB`** (`233.73 MB`); V4 2k p99: **`39.20 µs`** |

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
