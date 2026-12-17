# Empirical Proof & Adversarial Stress Testing Dossier: null-sigma

**Document Version:** 1.3.0  
**Engine Version:** `null-sigma` v0.1.5+ (current hardened working tree, post-sweep)  
**Classification:** Audit-Grade Verification & Empirical Benchmark Report  
**Date:** December 2026 (Current `--release` re-verification: `2026-12-16` on `5136fa0`; Historical `v0.1.5` long soaks: `2026-11-22`)  
**Compiler Guarantees:** `#![forbid(unsafe_code)]` enforced at published core crate root (`src/`)  

---

## Executive Summary

This dossier establishes one single source of truth for `null-sigma` correctness, resource bounds, and measured `--release` performance across **one sequential post-hardening verification run (`2026-12-16`, `rustc 1.98.1`, Intel Core i7 Kaby Lake 4C/8T, Windows 11, commit `5136fa0`)** and **historical `v0.1.5` multi-minute soak runs (`2026-11-22`)**, separated clearly by build:

### A. Current Hardened Build Verification (`2026-12-16`, Sequential `--release`)
1. **Differential Parity Across `11,090,000` Evaluations + `50k`/`100k` Peer Parity:** In `cross_check.exe` over `1,109` common SigmaHQ `process_creation` rules × `10,000` events (`11,090,000` checks), `null-sigma` and reference `sigma-rust` `v0.7.0` had **0 disagreements (`0.0000%`, `4,132` vs `4,132` hits)**, while `rsigma-eval` `v0.27.0` matched `null-sigma` identically across `50k` single-core (`20,660 / 20,660` hits) and `100k` multi-core (`41,320 / 41,320` hits) workloads. Using the pinned pre-`v2.18.0` Chainsaw converter + `tau-engine v1.16.0`, `tau-engine` dropped `83` rules and missed `53` alerts on `proc_creation_win_susp_system_user_anomaly.yml`.
2. **Corpus Load Coverage Under Default Resource Limits (`corpus_report`):** Under `RuleLoadLimits::default()` (`MAX_VALUES_PER_CONDITION = 4,096`, `MAX_REGEX_SIZE_LIMIT = 1 MiB`), `null-sigma` loads **2,425 / 2,427 (99.9%)** Windows rules in **281.12 ms** and **1,192 / 1,193 (99.9%)** Process Creation rules (`1,109` common rules in **144.01 ms** vs `rsigma-eval`'s `277.29 ms`, **1.93× faster**). The exact 2 rules exceeding default caps are `driver_load_win_vuln_drivers.yml` (`4,432` hashes > `4,096`) and `proc_creation_win_svchost_uncommon_command_line_flags.yml` (exceeding `1 MiB` compiled regex DFA); callers can raise limits via `SigmaEngine::with_limits`.
3. **Criterion Microbenchmarks (`sigma_bench`, `json_bench`):** `1000_rules_single_event` **10.02 µs** (~99.8k EPS), `1000_rules_ac_prefilter_zero_match` **9.49 µs** (~105k EPS), `1000_rules_mixed_field_noise_single_event` **14.86 µs**, `1000_rules_logsource_mismatch` **1.54 µs**, `100_rules_100_events_batch` **220.32 µs**, `flatten_ecs_event_30_fields` **19.81 µs**, `evaluate_json_ecs_event` **25.76 µs**, `evaluate_preflattened_ecs_event` **4.57 µs**.
4. **Head-to-Head Throughput (`prof_benign`, `test_rsigma`, `audit_payloads`, `cross_category`, `stress_concurrency`, `stress_gauntlet`):**
   - **Process & Attack Telemetry (`1,109` common rules):** Attack `-EncodedCommand` **42.61 µs** vs `rsigma-eval` `83.44 µs` (**1.96× faster**); Benign `chrome.exe` **27.57 µs** vs `rsigma-eval` `20.48 µs` (`0.74×`); Mixed `10k` **33.27 µs** (`30,059 EPS`) vs `rsigma-eval` `31.59 µs` (`31,659 EPS`) and `tau-engine` `438.61 µs` (**13.18× faster**, `tau` missed `100` hits).
   - **SMP Concurrency (`stress_concurrency`):** On `100k` evals (`41,320` hits), `null-sigma` scales **23,757 EPS (1T)** $\to$ **55,142 EPS (2T)** $\to$ **108,464 EPS (4T)** $\to$ **135,260 EPS (8T SMT, 5.69×)** vs `rsigma-eval` **140,925 EPS** and `tau-engine` **10,779 EPS** (measured on `10k` evals / `4,079` hits).
   - **Active Linear Scanning (`audit_payloads`):** `16 KiB` **85.26 µs** (`183.26 MiB/s`, **3.25×** vs `rsigma`), `32 KiB` **149.15 µs** (`209.52 MiB/s`, **3.53×** vs `rsigma`), `64 KiB` **277.83 µs** (`224.96 MiB/s`, **4.05×** vs `rsigma-eval`, **64.03×** vs `tau-engine`, **13,789×** vs `sigma-rust` `v0.7.0`); Bypassed 64 KiB **1.07 µs** (`934,545 EPS`, **498.57× faster** than `rsigma-eval`'s `533.50 µs`). Mega-Engine (`2,425` `null-sigma` vs `2,427` `rsigma-eval`) at `1,024 KiB`: **8,289.14 µs** (`120.6 MiB/s`, **2.00×** vs `16,555.74 µs`).
   - **Multi-Category (`cross_category`):** Common-rule subsets (`250` Registry, `186` File, `38` Network, `210` PowerShell) show `null-sigma` leading `rsigma-eval` by **2.80×** on Registry (`7.34` vs `20.53 µs`), **1.97×** on File (`4.15` vs `8.18 µs`), and **3.03×** on PowerShell (`5.35` vs `16.20 µs`), while `rsigma-eval` leads Network/DNS (`0.28` vs `1.56 µs`). Across `100%` loaded category rules (`250` Reg, `189` File, `51` Net, `211` PS), `null-sigma` runs `7.41 / 4.74 / 1.68 / 5.45 µs` vs `rsigma-eval` `20.32 / 8.56 / 0.27 / 16.37 µs`.
   - **Adversarial & Memory Vectors (`stress_gauntlet`, `allocation_tests --release`):** Attack Storm `20` hits **309.21 µs** vs `rsigma-eval` `257.24 µs` (`tau` `1,185.49 µs` [`18` hits]); 512 fields **136.60 µs**; 2,000-binary cache-thrash **18.08 µs** mean (`17.00 µs` p50, `55,312 EPS`); V5 100k sustained **56,297 EPS** (`0.0000 MB` RSS delta at `233.73 MB`); `allocation_tests --release` **0 allocations / 0 bytes** across 30,000 evaluations and 10,000 corpus `evaluate_event_into` calls (`<= 48` fields, warmed TLS).
   - **Workspace Test & Lint Gate:** **331 / 331 tests passing** (`310` root unit/integration + `3` doctests + `5` CLI + `13` harness) + `cargo clippy -- -W clippy::all -W clippy::pedantic` clean (default & `--features json`) + `RUSTDOCFLAGS=-D warnings cargo doc` clean + `cargo fmt --check` clean.

### B. Historical `v0.1.5` Long-Duration Soaks (`2026-11-22`, Pre-Hardening Build)
*The following multi-minute endurance runs were recorded on `v0.1.5` prior to the `[Unreleased]` P0/P1/core-sweep hardening edits and are kept explicitly separated here until re-run:*
- **Titan Gauntlet (50M Events / 55.5B Checks):** 8 SMT threads in `490.07 s` at `102,027 EPS` (`+4.70 MB` net RSS delta).
- **111M `cross_check` (100k Events × 1,110 Rules):** `41,409` vs `41,409` (`0` disagreements vs `sigma-rust`; `tau-engine` `40,920` = `489` missed).
- **10M Event Continuous Soak (`stress_soak`):** `27,732 EPS` over `360 s`, flat RSS `89.71 MB -> 90.16 MB` (`+0.45 MB`).
- **1M Raw JSON String Soak (`evaluate_json_count`):** `65.66 s` (`15,230 EPS`), `+0.35 MB` warmup delta, `0.00 MB` drift over final 500k.

---

## 1. Environment & Hardware Specifications

All empirical tests and benchmarks recorded in this dossier were executed on the following standardized hardware and toolchain:

| Parameter | Specification |
| :--- | :--- |
| **Processor** | Intel Core i7 (Kaby Lake Desktop, Family 6 Model 158 Stepping 9) |
| **Microarchitecture** | 4 Physical Cores / 8 Logical SMT Threads (x86_64) |
| **Operating System** | Microsoft Windows 11 Enterprise (AMD64) |
| **Rust Toolchain** | `rustc 1.98.1 (48a229cea 2026-09-01)` / `cargo 1.98.1` |
| **Profile** | `release` (opt-level = 3, lto = "thin", codegen-units = 1) |
| **Code Safety Invariant** | `#![forbid(unsafe_code)]` enforced on core crate `src/` (`unsafe` only in test `GlobalAlloc` & harness Windows FFI) |
| **Corpus Repository** | SigmaHQ (`corpus/sigmahq`), pinned at Git commit `53b90df66c5b6d1b9be6ba9289c56fe49dd74a73` |
| **Corpus Rule Count** | 1,193 Process Creation Rules (1,192 loaded / 1,109 common under default limits) / 2,427 Windows Rules (2,425 loaded under default limits) |

---

## 2. Comparative Scorecards (Current Hardened Build, `2026-12-16`)

To maintain strict scientific hygiene, benchmark results are divided into **Head-to-Head Measured Benchmarks** (sequential `--release` runs on the current `5136fa0` build) and **Standalone Stress & Scalability Benchmarks**, with full-category vs. common-subset runs separated explicitly. Historical `v0.1.5` long-duration soak runs remain archived separately in Section 6 (`2026-11-22`).

### Table 1: Measured Head-to-Head Benchmarks (Current `--release` Build, `2026-12-16`)
*All rows below were measured sequentially on the current hardened build (`2026-12-16`, 4 physical cores / 8 logical SMT threads, Intel Kaby Lake Desktop); exact per-engine sample or rule-count differences are stated directly in each row.*

| Benchmark Scenario | `null-sigma` (Current) | `rsigma-eval` `v0.27.0` | `tau-engine` `v1.16.0` (pre-v2.18 conv.) | `sigma-rust` `v0.7.0` | Measured Comparison |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Rule Load Compatibility (`process_creation`)** | **1,192 / 1,193 (99.9%)*** | **1,193 / 1,193 (100.0%)** | 1,110 / 1,193 (93.0%) | 1,192 / 1,193 (99.9%) | Default `1 MiB` regex DFA cap rejects 1 rule; configurable |
| **Common Set Compilation (`1,109` rules)** | **144.01 ms** | 277.29 ms | 443.55 ms | 96.12 ms (unindexed) | **`null-sigma` (`1.93×` vs `rsigma`, `3.08×` vs `tau`)** |
| **11.09M Cross-Check Agreement (`10k` × `1,109`)** | **100.0000% (0 Disagree)** | Exact Parity (`50k` & `100k`)** | 99.9995% (`53` missed alerts) | Reference Baseline | **`null-sigma` (Exact Parity)** |
| **Single-Core Telemetry (`test_rsigma`, `50k` evals)** | `33.54 µs` (`29,817 EPS`) | **`30.24 µs`** (`33,068 EPS`) | `442.45 µs` (`2,260 EPS`, `5k` scale) | `9,387.50 µs` (`107 EPS`, `200` sample) | `0.90×` vs rsigma, **`13.19×` vs tau**, **`279.91×` vs sigma-rust** |
| **Benign Telemetry (`chrome.exe`, `prof_benign`)** | `27.57 µs` (`36,271 EPS`) | **`20.48 µs`** (`48,828 EPS`) | `446.49 µs` (`2,240 EPS`) | `11,219.00 µs` (`89 EPS`) | `0.74×` vs rsigma, **`16.20×` vs tau**, **`406.9×` vs sigma-rust** |
| **Attack Telemetry (`prof_benign`, `5` hits)** | **`42.61 µs`** (`23,469 EPS`) | `83.44 µs` (`11,985 EPS`) | `514.40 µs` (`1,944 EPS`) | `15,466.08 µs` (`65 EPS`) | **`1.96×` vs rsigma**, **`12.07×` vs tau**, **`363.0×` vs sigma-rust** |
| **Mixed Stream (`prof_benign`, `10k` evals)** | `33.27 µs` (`30,059 EPS`) | **`31.59 µs`** (`31,659 EPS`) | `438.61 µs` (`2,280 EPS`, `3,890` hits) | `9,943.00 µs` (`101 EPS`, `50` ev / `29` hits) | Exact `3,990` parity vs rsigma; **`13.18×` vs tau** (`tau` missed `100`) |
| **Attack Storm (`stress_gauntlet` V2, `20` hits)** | `309.21 µs` (`3,234 EPS`) | **`257.24 µs`** (`3,887 EPS`) | `1,185.49 µs` (`844 EPS`, `18` hits) | `103,608.94 µs` (`10 EPS`) | `0.83×` vs rsigma; **`3.83×` vs tau**, **`335.07×` vs sigma-rust** |
| **Active Linear Scan (`16 KiB`, `1,109` rules)** | **`85.26 µs`** (`11,729 EPS`, `183.26 MiB/s`) | `276.97 µs` (`3,610 EPS`, `56.41 MiB/s`) | `3,974.57 µs` (`252 EPS`, `3.93 MiB/s`) | `963,775.00 µs` (`1 EPS`, `0.02 MiB/s`) | **`3.25×` vs rsigma**, **`46.62×` vs tau**, **`11,304×` vs sigma-rust** |
| **Active Linear Scan (`32 KiB`, `1,109` rules)** | **`149.15 µs`** (`6,704 EPS`, `209.52 MiB/s`) | `526.52 µs` (`1,899 EPS`, `59.35 MiB/s`) | `7,339.85 µs` (`136 EPS`, `4.26 MiB/s`) | `1,902,126.30 µs` (`1 EPS`, `0.02 MiB/s`) | **`3.53×` vs rsigma**, **`49.21×` vs tau**, **`12,753×` vs sigma-rust** |
| **Active Linear Scan (`64 KiB`, `1,109` rules)** | **`277.83 µs`** (`3,599 EPS`, `224.96 MiB/s`) | `1,125.75 µs` (`888 EPS`, `55.52 MiB/s`) | `17,788.60 µs` (`56 EPS`, `3.51 MiB/s`) | `3,830,968.50 µs` (`0 EPS`, `0.02 MiB/s`) | **`4.05×` vs rsigma**, **`64.03×` vs tau**, **`13,789×` vs sigma-rust** |
| **Active Linear Scan (`256 KiB`, Mega-Engine)** | **`1,772.76 µs`** (`564 EPS`, `141.0 MiB/s`) | `4,142.81 µs` (`241 EPS`, `60.3 MiB/s`) | N/A (unindexed triage) | N/A (unindexed triage) | **`2.34×` faster than `rsigma-eval`** (`2,425` vs `2,427` rules) |
| **Active Linear Scan (`512 KiB`, Mega-Engine)** | **`3,718.06 µs`** (`269 EPS`, `134.5 MiB/s`) | `8,204.60 µs` (`122 EPS`, `60.9 MiB/s`) | N/A (unindexed triage) | N/A (unindexed triage) | **`2.21×` faster than `rsigma-eval`** (`2,425` vs `2,427` rules) |
| **Active Linear Scan (`1,024 KiB`, Mega-Engine)** | **`8,289.14 µs`** (`121 EPS`, `120.6 MiB/s`) | `16,555.74 µs` (`60 EPS`, `60.4 MiB/s`) | N/A (unindexed triage) | N/A (unindexed triage) | **`2.00×` faster than `rsigma-eval`** (`2,425` vs `2,427` rules) |
| **Bypassed Rejection (`64 KiB`, `audit_payloads`)** | **`1.07 µs`** (`934,545 EPS`) | `533.50 µs` (`1,874 EPS`) | N/A (unindexed triage) | N/A (unindexed triage) | **`498.57×` faster than `rsigma-eval`** |
| **SMP Concurrency: 1 Thread (`ns`/`rsigma` `100k`; `tau` `10k`)** | `23,757 EPS` (`1.00×`) | **`32,761 EPS`** (`1.00×`) | `2,174 EPS` (`1.00×`, `10k`) | Unmeasured | **`10.93×` vs tau** (`0.73×` vs `rsigma`) |
| **SMP Concurrency: 2 Threads (`ns`/`rsigma` `100k`; `tau` `10k`)** | `55,142 EPS` (`2.32×`) | **`61,301 EPS`** (`1.87×`) | `4,328 EPS` (`1.99×`, `10k`) | Unmeasured | **`12.74×` vs tau** (`0.90×` vs `rsigma`) |
| **SMP Concurrency: 4 Threads (`ns`/`rsigma` `100k`; `tau` `10k`)** | `108,464 EPS` (`4.57×`) | **`114,204 EPS`** (`3.49×`) | `8,302 EPS` (`3.82×`, `10k`) | Unmeasured | **`13.06×` vs tau** (`0.95×` vs `rsigma`) |
| **SMP Concurrency: 8 Threads (`ns`/`rsigma` `100k`; `tau` `10k`)** | `135,260 EPS` (`5.69×`) | **`140,925 EPS`** (`4.30×`) | `10,779 EPS` (`4.96×`, `10k`) | Unmeasured | **`12.55×` vs tau** (`0.96×` vs `rsigma`) |
| **Windows Registry (`250` common / `250` full)** | **`7.34 µs`** (full `7.41 µs`) | `20.53 µs` (full `20.32 µs`) | `124.48 µs` | `542.72 µs` | **`2.80×` vs rsigma**, **`16.96×` vs tau**, **`73.94×` vs sigma-rust** |
| **Windows File Events (`186` common; full `189`)** | **`4.15 µs`** (full `4.74 µs`) | `8.18 µs` (full `8.56 µs`) | `58.87 µs` | `899.49 µs` | **`1.97×` vs rsigma**, **`14.18×` vs tau**, **`216.74×` vs sigma-rust** |
| **Windows Network & DNS (`38` common; full `51`)** | `1.56 µs` (full `1.68 µs`) | **`0.28 µs`** (full `0.27 µs`) | `2.86 µs` | `13.26 µs` | `5.57×` slower vs rsigma (witness routing); **`1.83×` vs tau** |
| **PowerShell (`210` common; full `211`)** | **`5.35 µs`** (full `5.45 µs`) | `16.20 µs` (full `16.37 µs`) | `63.72 µs` | `1,213.09 µs` | **`3.03×` vs rsigma**, **`11.92×` vs tau**, **`226.75×` vs sigma-rust** |

*\* Default limits note: Under `RuleLoadLimits::default()`, `proc_creation_win_svchost_uncommon_command_line_flags.yml` exceeds the `1 MiB` `MAX_REGEX_SIZE_LIMIT` guard (and `driver_load_win_vuln_drivers.yml` exceeds `4,096` values/condition). Raising limits via `SigmaEngine::with_limits` restores 100% ingestion.*  
*\*\* Discrepancy notes: `rsigma-eval` parity verified on `50k` (`20,660 / 20,660` in `test_rsigma`) and `100k` (`41,320 / 41,320` in `stress_concurrency`). `tau-engine` (`1.16.0` + pre-`v2.18.0` converter) dropped `2` hits on Attack Storm (`18` vs `20`) and `100` hits on `prof_benign` mixed stream (`3,890` vs `3,990`); upstream Chainsaw `v2.18.0`/`v2.18.1` shipped PR `#251` on `2026-11-15`.*

### Table 2: Standalone Stress & Hardening Benchmarks (`null-sigma`)
| Stress Vector | Scale / Scope | Measured Result | Build / Date |
| :--- | :--- | :---: | :--- |
| **Windows Mega-Engine Bulk Load (`corpus_report`)** | `2,425 / 2,427` Windows Rules (default limits) | **281.12 ms** | Current (`2026-12-16`) |
| **Criterion Microbenchmarks (`sigma_bench`)** | `1,000` rules single event / zero-match / noise | **10.02 µs / 9.49 µs / 14.86 µs** | Current (`2026-12-16`) |
| **Criterion JSON Bench (`json_bench`)** | Flatten 30-field ECS / Full JSON / Preflattened | **19.81 µs / 25.76 µs / 4.57 µs** | Current (`2026-12-16`) |
| **Cache-Thrashing (`stress_gauntlet` V4)** | `10,000` events × `2,000` binaries | **18.08 µs mean (`17.00 µs` p50, `55,312 EPS`)** | Current (`2026-12-16`) |
| **100k Memory Stability (`stress_gauntlet` V5)** | `100,000` sequential evaluations | **56,297 EPS**, `0.0000 MB` RSS delta (`233.73 MB`) | Current (`2026-12-16`) |
| **Hot-Path Allocations (`allocation_tests --release`)** | `30,000` warmed + `10,000` across `1,192` rules | **0 allocations / 0 bytes** (`<= 48` fields) | Current (`2026-12-16`) |
| **Titan Multi-Threaded Firehose (`titan_gauntlet`)** | `50M` events / `55.5B` checks (`8` SMT threads) | **102,027 EPS (`490.07 s`)**, `+4.70 MB` RSS | `v0.1.5` (`2026-11-22`) |
| **Continuous Soak (`stress_soak`, 1T)** | `10,000,000` events | **27,732 EPS (`360 s`)**, `+0.45 MB` RSS | `v0.1.5` (`2026-11-22`) |
| **Raw JSON Ingestion Soak (`1M` strings)** | `1,000,000` raw JSON payloads | **15,230 EPS (`65.66 s`)**, `0.00 MB` drift (final 500k) | `v0.1.5` (`2026-11-22`) |
| **Property-Based Fuzzing (`property_tests`)** | `14` properties × `10,000` cases | **140,000 / 140,000 OK** | Current (`2026-12-16`) |
| **Full Workspace Test Suite** | Root (`json`) + Doctests + CLI + Harness | **331 / 331 Passed** (`0` clippy pedantic warnings) | Current (`2026-12-16`) |

### Table 3: Safety & Dependency Audit (Direct vs. Transitive)
*Verified via `cargo tree --prefix none | Sort-Object -Unique` on workspace manifests.*

| Metric | `null-sigma` (Default) | `null-sigma` (`--features json`) | `rsigma-eval` `v0.27.0` | `tau-engine` `v1.16.0` | `sigma-rust` `v0.7.0` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Crate-Level Safety Invariant** | **`#![forbid(unsafe_code)]`** | **`#![forbid(unsafe_code)]`** | Safe Rust (lib) | `#![forbid(unsafe_code)]` | Safe Rust |
| **Direct `unsafe` Blocks** | **0** | **0** | 0 | 0 | 0 |
| **Direct Crate Dependencies** | **4 dependencies** | **5 dependencies** | **15 dependencies** | 8 dependencies | 4 dependencies |
| **Unique External Crates in Tree** | **19 crates** | **21 crates** | **78 crates** | 28 crates | 30 crates |
| **C Dependencies / FFI / Compilers** | **Zero (Pure Rust)** | **Zero (Pure Rust)** | Yes (`tree-sitter`, C grammar)* | Zero | Zero |

*\*Footnote: Verified via `cargo tree --manifest-path harness/Cargo.toml -p rsigma-eval -i tree-sitter`. `tree-sitter` v0.27.2 is pulled directly by `rsigma-parser` and `yamlpath` inside `rsigma-eval`; `flate2` v1.1.11 is a direct dependency; `ciborium` v0.2.2 is pulled by `rsigma-ir`; `pest` v2.9.6 is pulled by `rsigma-parser`.*

---

## 3. Correctness, Corpus Loading & Peer Parity (`2026-12-16`)

### 3.1 Differential Cross-Check (`cross_check`, `test_rsigma`, `corpus_report`)

- **Default Bounds Loading (`corpus_report -- corpus/sigmahq/rules/windows`):** Loaded **2,425 / 2,427 (99.9%)** Windows rules in **281.12 ms** under `RuleLoadLimits::default()`. Exactly two corpus rules intentionally tripped default untrusted-rule limits:
  - `driver_load_win_vuln_drivers.yml` (`4,432` values > default `MAX_VALUES_PER_CONDITION = 4,096`)
  - `proc_creation_win_svchost_uncommon_command_line_flags.yml` (regex compiled size exceeding `1 MiB` DFA limit)
  Raising `RuleLoadLimits` recovers `100.0%` ingestion.
- **Process Creation (`1,193` files, `cross_check` `10,000` events):**
  - Loaded: `null-sigma` `1,192 / 1,193` (`99.9%`), `sigma-rust` `v0.7.0` `1,192 / 1,193` (`99.9%`), `tau-engine` `v1.16.0` `1,110 / 1,193` (`93.0%` — drops `83` rules due to unsupported modifiers/shapes in the pinned pre-`v2.18.0` converter).
  - Common `1,109` rules × `10,000` events = `11,090,000` checks: `null-sigma` fired `4,132` alerts vs reference `sigma-rust` `4,132` (**0 disagreements, `0.0000%`**). `tau-engine` fired `4,079` alerts (**53 missed alerts**).
- **Indexed Peer Parity (`rsigma-eval` `v0.27.0`):** `null-sigma` matched `rsigma-eval` on every evaluated alert total (`20,660 / 20,660` across `50k` single-core evals in `test_rsigma`, `41,320 / 41,320` across `100k` multi-core evals in `stress_concurrency`, and `3,990 / 3,990` in `prof_benign` `10k` mixed). `null-sigma` compiled the `1,109` common rules in **144.01 ms** vs `rsigma-eval`'s **277.29 ms** (**1.93× faster**) and `tau-engine`'s **443.55 ms** (**3.08× faster**).

### 3.2 Root-Cause of `tau-engine`'s Missed Detections (Pre-`v2.18.0` Converter)

Every disagreement observed between `tau-engine` (`1.16.0` + pre-`v2.18.0` converter) and the consensus engines (`null-sigma`, `sigma-rust`, `rsigma-eval`) — **53** missed detections on `11.09M` checks and **489** misses on the historical `111M` run — traces directly to `proc_creation_win_susp_system_user_anomaly.yml` (*Suspicious SYSTEM User Process Creation*):

```yaml
detection:
    selection:
        IntegrityLevel:
            - 'System'
            - 'S-1-16-16384'
        User|contains:
            - 'AUTHORI'
            - 'AUTORI'
    selection_special:
        - Image|endswith:
              - '\calc.exe'
              - '\cscript.exe'
              # ...
        - CommandLine|re: 'net\s+user\s+'
        - CommandLine|contains:
              - ' -NoP '
              - ' -W Hidden '
              # ...
    condition: all of selection* and not 1 of filter_*
```

Under the Sigma specification, a sequence of mappings (`selection_special`) is an **OR** across list elements. Chainsaw's converter split `selection_special` into `selection_special_0`, `selection_special_1`, and `selection_special_2`, causing `all of selection*` to lower into:

```text
expression: "(selection and selection_special_0 and selection_special_1 and selection_special_2) and not (...)"
```

Requiring an event to match all three alternative attack techniques simultaneously caused `tau-engine` to drop single-branch attacks cleanly caught by `null-sigma`, `sigma-rust`, and `rsigma-eval`. *(Note: upstream Chainsaw shipped PR `#251` in `v2.18.0` / `v2.18.1` on `2026-11-15` after our local `convert.rs` pin.)*

---

## 4. Linear Byte-Scanning, Attack Storm & Adversarial Stress (`2026-12-16`)

### 4.1 Pathological Payloads & O(1) Fast Prune (`audit_payloads`)
- **Active Linear Scanning (`1,109` common rules):** `16 KiB` **85.26 µs** (`183.26 MiB/s`, **3.25×** vs `rsigma-eval`, **46.62×** vs `tau-engine`, **11,303.87×** vs `sigma-rust`); `32 KiB` **149.15 µs** (`209.52 MiB/s`, **3.53×** vs `rsigma-eval`, **49.21×** vs `tau-engine`, **12,752.78×** vs `sigma-rust`); `64 KiB` **277.83 µs** (`224.96 MiB/s`, **4.05×** vs `rsigma-eval`, **64.03×** vs `tau-engine`, **13,789.03×** vs `sigma-rust`).
- **Windows Mega-Engine Active Scan (`2,425` `null-sigma` vs `2,427` `rsigma-eval`):** `256 KiB` **1,772.76 µs** (`141.0 MiB/s`, **2.34×** vs `4,142.81 µs`); `512 KiB` **3,718.06 µs** (`134.5 MiB/s`, **2.21×** vs `8,204.60 µs`); `1,024 KiB` **8,289.14 µs** (`120.6 MiB/s`, **2.00×** vs `16,555.74 µs`).
- **Bypassed Telemetry ($O(1)$ Prune):** When a logsource or field discriminator excludes unconstrained scanning across `16 KiB / 32 KiB / 64 KiB` payloads, `null-sigma` exits in **1.11 µs / 1.13 µs / 1.07 µs** (**`934,545 EPS`**, **`498.57×` faster** than `rsigma-eval`'s `533.50 µs` at `64 KiB`).

### 4.2 Multi-Category & SMP Scaling (`cross_category`, `stress_concurrency`)
- **Multi-Category Windows Evaluation (Common Subset vs. `100%` Full Corpus):**
  - **Registry (`250` common / `250` full):** `7.34 µs` (`2.80×` vs `rsigma-eval` `20.53 µs`, `16.96×` vs `tau-engine` `124.48 µs`, `73.94×` vs `sigma-rust` `542.72 µs`). Full `250`: `7.41 µs` vs `20.32 µs` (`2.74×`).
  - **File (`186` common / `189` full):** `4.15 µs` (`1.97×` vs `rsigma-eval` `8.18 µs`, `14.18×` vs `tau-engine` `58.87 µs`, `216.74×` vs `sigma-rust` `899.49 µs`). Full `189`: `4.74 µs` vs `8.56 µs` (`1.80×`).
  - **PowerShell (`210` common / `211` full):** `5.35 µs` (`3.03×` vs `rsigma-eval` `16.20 µs`, `11.92×` vs `tau-engine` `63.72 µs`, `226.75×` vs `sigma-rust` `1,213.09 µs`). Full `211`: `5.45 µs` vs `16.37 µs` (`3.00×`).
  - **Network (`38` common / `51` full):** `1.56 µs` vs `rsigma-eval` `0.28 µs` (`5.57×` slower — queued for `v0.2.0` witness-key routing; `1.83×` vs `tau-engine` `2.86 µs` and `8.50×` vs `sigma-rust` `13.26 µs`). Full `51`: `1.68 µs` vs `0.27 µs` (`6.26×` slower).
- **SMP Scaling (`stress_concurrency`, `1,109` common):** `null-sigma` (`100k` evals, `41,320` hits): `1T` **23,757 EPS** (`4.209 s`) $\to$ `2T` **55,142 EPS** (`1.814 s`, `2.32×`) $\to$ `4T` **108,464 EPS** (`921.964 ms`, `4.57×`) $\to$ `8T` **135,260 EPS** (`739.318 ms`, `5.69×`), vs `rsigma-eval` (`100k`, `41,320` hits) `32,761 / 61,301 / 114,204 / 140,925 EPS` and `tau-engine` (`10k`, `4,079` hits) `2,174 / 4,328 / 8,302 / 10,779 EPS`.

### 4.3 Adversarial Gauntlet Vectors V1–V5 (`stress_gauntlet`, `1,109` common)
- **V1 (Linear Scan `16K / 32K / 64K`):** `88.06 / 152.94 / 281.08 µs` (**3.07× / 3.55× / 3.65×** vs `rsigma-eval` `270.74 / 542.22 / 1,024.91 µs`).
- **V2 (Attack Storm, `484` -> `205` cold -> `20` hits):** **309.21 µs** (`3,234 EPS`, `20` hits) vs `rsigma-eval` `257.24 µs` (`3,887 EPS`, `20` hits), `tau-engine` `1,185.49 µs` (`18` hits — `2` misses), `sigma-rust` `103,608.94 µs` (`20` hits).
- **V3 (Extreme Cardinality, Unicode & Depth):** `512` fields **136.60 µs** (`7,321 EPS`); `8 KiB` padding **138.30 µs** (`7,231 EPS`); null/emoji/homoglyphs **251.20 µs** (`3,981 EPS`); `35`-level nested JSON **4.06 µs** (`246,117 EPS`).
- **V4 (2,000 Unique Binaries Cache-Thrash):** **18.08 µs** mean (`55,312 EPS`), **17.00 µs** p50, **21.10 µs** p95, **39.20 µs** p99 (`16.20 µs` min, `153.40 µs` peak).
- **V5 (100k Sustained Memory Stability):** **56,297 EPS** (`17.76 µs/eval`), RSS `233.73 MB -> 233.73 MB` (**`0.0000 MB`** delta).

---

## 5. Scoped Zero-Allocation Guarantee, Resource Bounds & Fuzzing (`2026-12-16`)

- **Scoped Zero-Allocation Boundary (`allocation_tests --features json --release`):**
  `EventView` holds up to **48** field values in an inline stack array (`stack_values`) backed by thread-local `EventScratch` pools (`key_pool`, `vec_pool`, `value_string_pool`, `char_vec_pool`). Under a counting `#[global_allocator]` (`tests/allocation_tests.rs`, `3` integration tests covering warmed steady state and >48-field / cold-call boundaries), warmed worker threads perform **0 heap allocations and 0 bytes allocated** across `30,000` single/multi-event evaluations and `10,000` corpus `evaluate_event_into` calls over `1,192` loaded rules for events within the `<= 48`-field inline capacity. Cold initialization and events exceeding `48` values intentionally grow/retain thread-local buffers as documented in [`SECURITY.md`](SECURITY.md).
- **Bounded Resource Guards & Soundness Guarantees:**
  - `ParseLimits` & `RuleLoadLimits` bound YAML bytes, identifier/value counts, regex pattern & compiled DFA size, total rules, and condition nesting (`MAX_CONDITION_DEPTH = 128`).
  - `DecisionTape` bytecode compilation enforces checked `usize -> u16` bounds (`MAX_DECISION_OPS`, `MAX_RULE_IDENTIFIERS`, `MAX_QUANTIFIER_LISTS`, `MAX_QUANTIFIER_LIST_LEN`) returning typed `CompileError` variants on overflow rather than wrapping.
  - Non-ASCII strings bypass `Bloom256` rejection rather than risking case-folding false negatives (verified across `unicode_bloom_tests` and `spec_edge_cases`).
  - Under `--features json`, `CollisionPolicy::StrictReject` rejects ambiguous dotted vs. nested JSON flattening collisions at the trust boundary.
- **Verification Totals:**
  - `property_tests`: **14 / 14** properties × `10,000` cases (**140,000 generative cases passed**).
  - Full workspace suite (`cargo test --offline --all-targets --features json`): **331 / 331 passing** (`310` crate unit/integration + `3` doctests + `5` CLI + `13` harness), `0` clippy `-D warnings`, `cargo fmt --check` clean.

---

## 6. Historical `v0.1.5` Long-Duration Soak Archive (`2026-11-22`, Pre-Hardening)

*Retained strictly as historical endurance evidence from release `v0.1.5` (measured prior to the `[Unreleased]` P0/P1 hardening and core bug sweep). Current post-hardening `cross_check`, `audit_payloads`, `prof_benign`, `test_rsigma`, `stress_concurrency`, `stress_gauntlet`, and `cross_category` metrics appear in Sections 2–5 above.*

1. **Historical 111M Differential Cross-Check (`cross_check.exe`, `100,000` events × `1,110` rules):** `null-sigma` and `sigma-rust` both produced **`41,409`** alert hits (**0 disagreements, `0.0000%`**); `tau-engine` produced `40,920` hits (**489 misses** on `proc_creation_win_susp_system_user_anomaly.yml`).
2. **Historical Titan Gauntlet (`titan_gauntlet.exe`, `50,000,000` events, 8 SMT threads):**
   - Executed **`55,500,000,000` rule×event checks** in **`490.07 s`** (**`102,027 EPS`**), producing `20,660,000` alert fires with RSS rising `148.82 MB -> 153.52 MB` (`+4.70 MB` net delta).
   - Within the same binary's Vector 3 (**`1,000,000` raw JSON strings** via `evaluate_json_count`), processed `1,000,000` payloads in **`65.66 s`** (**`15,230 EPS`**, `595,800` alerts), with RSS stabilizing at `98.35 MB` (`+0.35 MB` initial warmup delta, `0.00 MB` drift over the final `500,000` payloads).
3. **Historical 10M Continuous Soak (`stress_soak.exe`, 1T, `1,110` rules):**
   - Executed `10,000,000` sequential evaluations over **`360 s`** (**`27,732 EPS`**) with RSS `89.71 MB -> 90.16 MB` (`+0.45 MB` total delta; `<0.13 MB` between checkpoint 1M and 10M).

---

## 7. Reproduction Guide

Pin the SigmaHQ corpus and run all current `--release` verification gates from the workspace root:

```powershell
# 1. Pin SigmaHQ corpus revision
git submodule update --init
git -C corpus/sigmahq checkout 53b90df66c5b6d1b9be6ba9289c56fe49dd74a73

# 2. Core crate Criterion microbenchmarks & JSON bench
cargo bench --offline --bench sigma_bench
cargo bench --offline --features json --bench json_bench

# 3. Bounded corpus load, differential parity & allocation proof
cargo run --offline --example corpus_report -- corpus/sigmahq/rules/windows
cargo run --manifest-path harness/Cargo.toml --release --bin cross_check -- corpus/sigmahq/rules/windows/process_creation 10000
cargo test --offline --test allocation_tests --features json --release -- --nocapture

# 4. Head-to-head matcher, scanning, concurrency & gauntlet suites
cargo run --manifest-path harness/Cargo.toml --release --bin prof_benign -- corpus/sigmahq/rules/windows/process_creation 10000
cargo run --manifest-path harness/Cargo.toml --release --bin test_rsigma -- corpus/sigmahq/rules/windows/process_creation 50000
cargo run --manifest-path harness/Cargo.toml --release --bin audit_payloads
cargo run --manifest-path harness/Cargo.toml --release --bin cross_category
cargo run --manifest-path harness/Cargo.toml --release --bin stress_concurrency
cargo run --manifest-path harness/Cargo.toml --release --bin stress_gauntlet

# 5. Multi-minute endurance soaks (optional long runs)
cargo run --manifest-path harness/Cargo.toml --release --bin titan_gauntlet
cargo run --manifest-path harness/Cargo.toml --release --bin stress_soak

# 6. Full workspace tests, property fuzzing & lints
cargo test --offline --test property_tests --features json --release
cargo test --offline --all-targets --features json
cargo test --offline --manifest-path cli/Cargo.toml
cargo test --offline --manifest-path harness/Cargo.toml
cargo clippy --offline --all-targets --features json -- -D warnings
cargo fmt -- --check
```

---

## 8. Conclusion

Across both the **current sequential `--release` baseline (`2026-12-16` on `5136fa0`)** and the **archived `v0.1.5` (`2026-11-22`) multi-minute soaks**, these measurements establish that `null-sigma`:
1. **Maintains Exact Mathematical Parity:** On the current hardened build, achieves `0` disagreements (`0.0000%`, `4,132` vs `4,132` hits across `11,090,000` checks) against reference `sigma-rust` `v0.7.0` (`111M` / `41,409` vs `41,409` in `v0.1.5`), and exact hit parity (`20,660 / 20,660` single-core; `41,320 / 41,320` multi-core) against indexed peer `rsigma-eval` `v0.27.0`.
2. **Exhibits Robust Concurrency Scaling (`stress_concurrency`):** On `100k` evals (`41,320` hits), scales from `23,757 EPS` (1T) $\to$ `55,142 EPS` (2T) $\to$ **108,464 EPS** (4T) $\to$ **135,260 EPS** (8T SMT, `5.69×` scaling), vs `rsigma-eval` `140,925 EPS` (`100k`) and `tau-engine` `v1.16.0` `10,779 EPS` (`10k`, **`12.55×` faster**).
3. **Sustains Historical `v0.1.5` Firehose Scale (`titan_gauntlet`, `2026-11-22`):** Evaluated `50,000,000` events across 8 SMT threads (`55.50B` rule checks) in `490.07 s` at `102,027 EPS` (`+4.70 MB` net RSS delta).
4. **Delivers Bounded Multi-Category Windows Coverage (`corpus_report`, `cross_category`):** Loads **2,425 / 2,427 (99.9%)** Windows rules in **281.12 ms** under `RuleLoadLimits::default()` (`1,192 / 1,193` Process Creation; `2` rules intentionally bounded by `4,096`-value and `1 MiB` regex-DFA limits; `100.0%` coverage across Registry `250`, File `189`, Network `51`, PowerShell `211`), beating `rsigma-eval` by **1.97× to 3.03×** and `tau-engine` by **11.92× to 16.96×** on common subsets outside Network/DNS (`1.80×–3.00×` vs `rsigma-eval` on `100%` full-category rules).
5. **Maintains Linear Scanning Bandwidth & Fast Bypass:** On the current build, scans `64 KiB` active payloads at **224.96 MiB/s** (**277.83 µs**, `4.05×` vs `rsigma-eval`, `64.03×` vs `tau-engine`, `13,789×` vs `sigma-rust` `v0.7.0`), while bypassing non-matching `64 KiB` telemetry in **1.07 µs** (`934,545 EPS`, **`498.57×` faster** than `rsigma-eval`).
6. **Proves Scoped Zero Hot-Path Heap Allocations (`allocation_tests --release`):** Verified via counting `#[global_allocator]` to perform **0 heap allocations and 0 bytes allocated** during `30,000` warmed evaluations and `10,000` `evaluate_event_into` calls across `1,192` loaded rules (`<= 48` inline fields), with `#![forbid(unsafe_code)]` enforced on `src/`.
7. **Maintains Audit-Grade Code Hygiene:** Backed by **331 automated tests passing** with `--features json` (`310` root + `3` doctests + `5` CLI + `13` harness) plus **276 default-feature tests**, `140,000` generative proptest cases, zero `clippy::pedantic` warnings (`RUSTFLAGS=-D warnings`), zero `rustdoc` warnings (`RUSTDOCFLAGS=-D warnings`), and a `19`-crate external dependency footprint (`21` with `--features json`).
