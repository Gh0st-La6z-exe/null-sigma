# Empirical Proof & Adversarial Stress Testing Dossier: null-sigma

**Document Version:** 1.3.0  
**Engine Version:** `null-sigma` v0.1.5+ (current hardened working tree, post-sweep)  
**Classification:** Audit-Grade Verification & Empirical Benchmark Report  
**Date:** December 2026 (Current `--release` re-verification: `2026-12-15`; Historical `v0.1.5` long soaks: `2026-11-22`)  
**Compiler Guarantees:** `#![forbid(unsafe_code)]` enforced at published core crate root (`src/`)  

---

## Executive Summary

This dossier establishes one single source of truth for `null-sigma` correctness, resource bounds, and measured `--release` performance across **current post-hardening verification runs (`2026-12-15`, `rustc 1.98.1`, Intel Core i7 Kaby Lake 4C/8T, Windows 11)** and **historical `v0.1.5` multi-minute soak runs (`2026-11-22`)**, separated clearly by build:

### A. Current Hardened Build Verification (`2026-12-15`, Post-Sweep `--release`)
1. **Differential Parity Across `11,090,000` Evaluations + `50k`/`100k` Peer Parity:** In `cross_check.exe` over `1,109` common SigmaHQ `process_creation` rules × `10,000` events (`11,090,000` checks), `null-sigma` and reference `sigma-rust` `v0.2.0` had **0 disagreements (`0.0000%`, `4,132` vs `4,132` hits)**, while `rsigma-eval` `v0.27.0` matched `null-sigma` identically across `50k` single-core (`20,660 / 20,660` hits) and `100k` multi-core (`41,320 / 41,320` hits) workloads. Using the pinned pre-`v2.18.0` Chainsaw converter + `tau-engine v1.16.0`, `tau-engine` dropped `83` rules and missed `53` alerts on `proc_creation_win_susp_system_user_anomaly.yml`.
2. **Corpus Load Coverage Under Default Resource Limits (`corpus_report`):** Under `RuleLoadLimits::default()` (`MAX_VALUES_PER_CONDITION = 4,096`, `MAX_REGEX_SIZE_LIMIT = 1 MiB`), `null-sigma` loads **2,425 / 2,427 (99.9%)** Windows rules in **311.65 ms** and **1,192 / 1,193 (99.9%)** Process Creation rules (`1,109` common rules in **141.20 ms** vs `rsigma-eval`'s `276.14 ms`, **1.96× faster**). The exact 2 rules exceeding default caps are `driver_load_win_vuln_drivers.yml` (`4,432` hashes > `4,096`) and `proc_creation_win_svchost_uncommon_command_line_flags.yml` (exceeding `1 MiB` compiled regex DFA); callers can raise limits via `SigmaEngine::with_limits`.
3. **Criterion Microbenchmarks (`sigma_bench`, `json_bench`):** `1000_rules_single_event` **10.52 µs** (~95k EPS), `1000_rules_ac_prefilter_zero_match` **9.84 µs** (>101k EPS), `1000_rules_mixed_field_noise_single_event` **15.47 µs**, `1000_rules_logsource_mismatch` **1.66 µs**, `100_rules_100_events_batch` **230.42 µs**, `flatten_ecs_event_30_fields` **18.10 µs**, `evaluate_json_ecs_event` **21.22 µs**, `evaluate_preflattened_ecs_event` **4.57 µs** (`-6.92%` vs baseline).
4. **Head-to-Head Throughput (`prof_benign`, `test_rsigma`, `audit_payloads`, `cross_category`, `stress_concurrency`, `stress_gauntlet`):**
   - **Process & Attack Telemetry (`1,109` common rules):** Attack `-EncodedCommand` **45.20 µs** vs `rsigma-eval` `77.44 µs` (**1.71× faster**); Benign `chrome.exe` **26.12 µs** vs `rsigma-eval` `21.93 µs` (`0.84×`); Mixed `10k` **34.59 µs** (`28,912 EPS`) vs `rsigma-eval` `32.29 µs` (`30,973 EPS`) and `tau-engine` `458.86 µs` (**13.3× faster**, `tau` missed `100` hits).
   - **SMP Concurrency (`stress_concurrency`, `100k` evals):** **29,130 EPS (1T)** $\to$ **55,047 EPS (2T)** $\to$ **101,067 EPS (4T, 86.7% eff — beating `rsigma-eval`'s `98,395 EPS`)** $\to$ **140,442 EPS (8T SMT, 4.82× speedup)** vs `rsigma-eval` `142,869 EPS` and `tau-engine` `10,008 EPS` (**14.0× faster**).
   - **Active Linear Scanning (`audit_payloads`):** `16 KiB` **89.57 µs** (`174.5 MiB/s`, **4.12×** vs rsigma), `32 KiB` **164.47 µs** (`190.0 MiB/s`, **4.37×** vs rsigma), `64 KiB` **270.72 µs** (`230.9 MiB/s`, **5.17×** vs `rsigma-eval`, **55.08×** vs `tau-engine`, **14,423×** vs `sigma-rust`); Bypassed 64 KiB **1.10 µs** (`912,234 EPS`, **500.88× faster** than `rsigma-eval`'s `549.07 µs`). Mega-Engine (`2,425` rules) at `1,024 KiB`: **6,849.45 µs** (`146.0 MiB/s`, **2.58×** vs `rsigma-eval`).
   - **Multi-Category (`cross_category`):** `null-sigma` loads `100.0%` across Registry (`250`), File (`189`), Network (`51`), PowerShell (`211`), beating `rsigma-eval` by **2.52×** on Registry (`7.39` vs `18.65 µs`), **1.70×** on File (`4.47` vs `7.59 µs`), and **2.61×** on PowerShell (`5.65` vs `14.76 µs`), while `rsigma-eval` leads Network/DNS (`0.25` vs `1.45 µs`).
   - **Adversarial & Memory Vectors (`stress_gauntlet`, `allocation_tests --release`):** Attack Storm `20` hits **315.53 µs** vs `rsigma-eval` `271.80 µs`; 512 fields **128.64 µs**; 2,000-binary cache-thrash **18.16 µs** mean (`17.10 µs` p50, `55,071 EPS`); 100k sustained RSS delta **-0.0391 MB**; `allocation_tests --release` **0 allocations / 0 bytes** across 30,000 evaluations and 10,000 corpus `evaluate_event_into` calls (`<= 48` fields, warmed TLS).
   - **Workspace Test & Lint Gate:** **331 / 331 tests passing** (`310` root unit/integration + `3` doctests + `5` CLI + `13` harness) + `cargo clippy --all-targets --features json -- -D warnings` clean + `cargo fmt --check` clean.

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

## 2. Comparative Scorecards (Current Hardened Build, `2026-12-15`)

To maintain strict scientific hygiene, benchmark results are divided into **Head-to-Head Measured Benchmarks** (synchronous `--release` runs on the current hardened build) and **Standalone Stress & Scalability Benchmarks**. Historical `v0.1.5` long-duration soak runs remain archived separately in Section 6, clearly labeled `v0.1.5` (`2026-11-22`).

### Table 1: Measured Head-to-Head Benchmarks (Equal Ground, Current `--release` Build)
*All rows below were measured synchronously on the current hardened build (`2026-12-15`, 4 physical cores / 8 logical SMT threads, Intel Kaby Lake Desktop).*

| Benchmark Scenario | `null-sigma` (Current) | `rsigma-eval` v0.27.0 | `tau-engine` v1.16.0 (pre-v2.18 conv.) | `sigma-rust` v0.2.0 | Measured Comparison |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Rule Load Compatibility (`process_creation`)** | **1,192 / 1,193 (99.9%)*** | **1,193 / 1,193 (100.0%)** | 1,110 / 1,193 (93.0%) | 1,192 / 1,193 (99.9%) | Default `1 MiB` regex DFA cap rejects 1 rule; configurable |
| **Common Set Compilation (`1,109` rules)** | **141.20 ms** | 276.14 ms | 462.02 ms | 95.04 ms (unindexed) | **`null-sigma` (1.96× faster than `rsigma-eval`)** |
| **11.09M Cross-Check Agreement (`10k` × `1,109`)** | **100.0000% (0 Disagree)** | Exact Parity (50k & 100k)** | 99.9995% (53 missed alerts) | Reference Baseline | **`null-sigma` (Exact Parity)** |
| **Single-Core Telemetry (`test_rsigma`, 50k evals)** | 34.44 µs (29,035 EPS) | **30.65 µs** (32,631 EPS) | 487.47 µs (2,051 EPS) | 10,045.61 µs (100 EPS)** | `0.89×` vs rsigma, **`14.15×` vs tau**, **`291.7×` vs sigma-rust** |
| **Benign Telemetry (`chrome.exe`, `prof_benign`)** | 26.12 µs (38,285 EPS) | **21.93 µs** (45,600 EPS) | 472.64 µs (2,116 EPS) | 11,244.66 µs (89 EPS) | `0.84×` vs rsigma, **`18.1×` vs tau**, **`430×` vs sigma-rust** |
| **Attack Telemetry (`prof_benign`, 5 hits)** | **45.20 µs** (22,124 EPS) | 77.44 µs (12,913 EPS) | 543.84 µs (1,839 EPS) | 13,286.13 µs (75 EPS) | **`1.71×` vs rsigma**, **`12.0×` vs tau**, **`294×` vs sigma-rust** |
| **Mixed Stream (`prof_benign`, 10k evals)** | 34.59 µs (28,912 EPS) | **32.29 µs** (30,973 EPS) | 458.86 µs (2,179 EPS)** | 9,918.13 µs (101 EPS)** | Exact `3,990` parity vs rsigma; **`13.3×` vs tau** (`tau` missed 100) |
| **Attack Storm (`stress_gauntlet`, 20 hits)** | 315.53 µs (3,169 EPS) | **271.80 µs** (3,679 EPS) | 1,197.42 µs (835 EPS)** | 102,799.50 µs (10 EPS) | `0.86×` vs rsigma; **`3.79×` vs tau**, **`325.8×` vs sigma-rust** |
| **Active Linear Scan (`16 KiB`, `1,109` rules)** | **89.57 µs** (11,165 EPS, 174.5 MiB/s) | 369.06 µs (2,710 EPS, 42.3 MiB/s) | 3,785.15 µs (264 EPS, 4.13 MiB/s) | 945,366.07 µs (1 EPS, 0.02 MiB/s) | **`4.12×` vs rsigma**, **`42.26×` vs tau**, **`10,555×` vs sigma-rust** |
| **Active Linear Scan (`32 KiB`, `1,109` rules)** | **164.47 µs** (6,080 EPS, 190.0 MiB/s) | 718.93 µs (1,391 EPS, 43.5 MiB/s) | 7,573.70 µs (132 EPS, 4.13 MiB/s) | 1,930,738.30 µs (1 EPS, 0.02 MiB/s) | **`4.37×` vs rsigma**, **`46.05×` vs tau**, **`11,739×` vs sigma-rust** |
| **Active Linear Scan (`64 KiB`, `1,109` rules)** | **270.72 µs** (3,694 EPS, 230.9 MiB/s) | 1,400.26 µs (714 EPS, 44.6 MiB/s) | 14,910.96 µs (67 EPS, 4.19 MiB/s) | 3,904,662.20 µs (0 EPS, 0.02 MiB/s) | **`5.17×` vs rsigma**, **`55.08×` vs tau**, **`14,423×` vs sigma-rust** |
| **Active Linear Scan (`256 KiB`, Mega-Engine)** | **1,327.10 µs** (754 EPS, 188.4 MiB/s) | 4,415.36 µs (226 EPS, 56.6 MiB/s) | N/A (unindexed triage) | N/A (unindexed triage) | **`3.33×` faster than `rsigma-eval`** (2,425 vs 2,427 rules) |
| **Active Linear Scan (`512 KiB`, Mega-Engine)** | **3,186.17 µs** (314 EPS, 156.9 MiB/s) | 8,730.05 µs (115 EPS, 57.3 MiB/s) | N/A (unindexed triage) | N/A (unindexed triage) | **`2.74×` faster than `rsigma-eval`** |
| **Active Linear Scan (`1,024 KiB`, Mega-Engine)** | **6,849.45 µs** (146 EPS, 146.0 MiB/s) | 17,696.47 µs (57 EPS, 56.5 MiB/s) | N/A (unindexed triage) | N/A (unindexed triage) | **`2.58×` faster than `rsigma-eval`** |
| **Bypassed Rejection (`64 KiB`, `audit_payloads`)** | **1.10 µs** (912,234 EPS) | 549.07 µs (1,821 EPS) | N/A (unindexed triage) | N/A (unindexed triage) | **`500.88×` faster than `rsigma-eval`** |
| **SMP Concurrency: 1 Thread (`100k` evals)** | 29,130 EPS (1.00×) | **30,975 EPS** (1.00×) | 2,120 EPS (1.00×) | Unmeasured | **`13.7×` vs tau** |
| **SMP Concurrency: 2 Threads (`100k` evals)** | 55,047 EPS (1.89×, 94.5% eff) | **56,594 EPS** (1.83×, 91.4% eff) | 4,142 EPS (1.95×, 97.7% eff) | Unmeasured | **`13.3×` vs tau** |
| **SMP Concurrency: 4 Threads (`100k` evals)** | **101,067 EPS** (3.47×, 86.7% eff) | 98,395 EPS (3.18×, 79.4% eff) | 6,747 EPS (3.18×, 79.6% eff) | Unmeasured | **`1.03×` vs rsigma**, **`15.0×` vs tau** |
| **SMP Concurrency: 8 Threads (`100k` evals)** | 140,442 EPS (4.82×) | **142,869 EPS** (4.61×) | 10,008 EPS (4.72×) | Unmeasured | `0.98×` vs rsigma, **`14.0×` vs tau** |
| **Windows Registry (`250` common rules)** | **7.39 µs** | 18.65 µs | 124.82 µs | 594.26 µs | **`2.52×` vs rsigma**, **`16.89×` vs tau**, **`80.4×` vs sigma-rust** |
| **Windows File Events (`186` common rules)** | **4.47 µs** | 7.59 µs | 57.32 µs | 759.60 µs | **`1.70×` vs rsigma**, **`12.82×` vs tau**, **`169.9×` vs sigma-rust** |
| **Windows Network & DNS (`38` common rules)** | 1.45 µs | **0.25 µs** | 3.15 µs | 21.51 µs | `5.82×` slower vs rsigma (witness routing); **`2.18×` vs tau** |
| **PowerShell (`210` common rules)** | **5.65 µs** | 14.76 µs | 63.43 µs | 1,121.64 µs | **`2.61×` vs rsigma**, **`11.24×` vs tau**, **`198.5×` vs sigma-rust** |

*\* Default limits note: Under `RuleLoadLimits::default()`, `proc_creation_win_svchost_uncommon_command_line_flags.yml` exceeds the `1 MiB` `MAX_REGEX_SIZE_LIMIT` guard (and `driver_load_win_vuln_drivers.yml` exceeds `4,096` values/condition). Raising limits via `SigmaEngine::with_limits` restores 100% ingestion.*  
*\*\* Sampling & discrepancy notes: `rsigma-eval` parity verified on `50k` (`20,660 / 20,660` in `test_rsigma`) and `100k` (`41,320 / 41,320` in `stress_concurrency`). `sigma-rust` scaled to `200` events in `test_rsigma` (`98` hits) and `50` events in `prof_benign` (`29` hits). `tau-engine` (`1.16.0` + pre-`v2.18.0` converter) dropped `2` hits on Attack Storm (`18` vs `20`) and `100` hits on `prof_benign` mixed stream (`3,890` vs `3,990`); upstream Chainsaw `v2.18.0`/`v2.18.1` shipped PR `#251` on `2026-11-15`.*

### Table 2: Standalone Stress & Hardening Benchmarks (`null-sigma`)
| Stress Vector | Scale / Scope | Measured Result | Build / Date |
| :--- | :--- | :---: | :--- |
| **Windows Mega-Engine Bulk Load (`corpus_report`)** | `2,425 / 2,427` Windows Rules (default limits) | **311.65 ms** | Current (`2026-12-15`) |
| **Criterion Microbenchmarks (`sigma_bench`)** | `1,000` rules single event / zero-match AC / noise | **10.52 µs / 9.84 µs / 15.47 µs** | Current (`2026-12-15`) |
| **Criterion JSON Bench (`json_bench`)** | Flatten 30-field ECS / Full JSON / Preflattened | **18.10 µs / 21.22 µs / 4.57 µs** | Current (`2026-12-15`) |
| **Cache-Thrashing (`stress_gauntlet` V4)** | `10,000` events × `2,000` binaries | **18.16 µs mean (`17.10 µs` p50, `55,071 EPS`)** | Current (`2026-12-15`) |
| **100k Memory Stability (`stress_gauntlet` V5)** | `100,000` sequential evaluations | **52,339 EPS**, `-0.0391 MB` RSS delta | Current (`2026-12-15`) |
| **Hot-Path Allocations (`allocation_tests --release`)** | `30,000` warmed + `10,000` across `1,192` rules | **0 allocations / 0 bytes** (`<= 48` fields) | Current (`2026-12-15`) |
| **Titan Multi-Threaded Firehose (`titan_gauntlet`)** | `50M` events / `55.5B` checks (`8` SMT threads) | **102,027 EPS (`490.07 s`)**, `+4.70 MB` RSS | `v0.1.5` (`2026-11-22`) |
| **Continuous Soak (`stress_soak`, 1T)** | `10,000,000` events | **27,732 EPS (`360 s`)**, `+0.45 MB` RSS | `v0.1.5` (`2026-11-22`) |
| **Raw JSON Ingestion Soak (`1M` strings)** | `1,000,000` raw JSON payloads | **15,230 EPS (`65.66 s`)**, `0.00 MB` drift (final 500k) | `v0.1.5` (`2026-11-22`) |
| **Property-Based Fuzzing (`property_tests`)** | `14` properties × `10,000` cases | **140,000 / 140,000 OK** | Current (`2026-12-15`) |
| **Full Workspace Test Suite** | Root + Doctests + CLI + Harness | **331 / 331 Passed** (`0` clippy warnings) | Current (`2026-12-15`) |

### Table 3: Safety & Dependency Audit (Direct vs. Transitive)
*Verified via `cargo tree --prefix none | Sort-Object -Unique` on workspace manifests.*

| Metric | `null-sigma` (Default) | `null-sigma` (`--features json`) | `rsigma-eval` v0.27.0 | `tau-engine` (Chainsaw) | `sigma-rust` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Crate-Level Safety Invariant** | **`#![forbid(unsafe_code)]`** | **`#![forbid(unsafe_code)]`** | Safe Rust (lib) | `#![forbid(unsafe_code)]` | Safe Rust |
| **Direct `unsafe` Blocks** | **0** | **0** | 0 | 0 | 0 |
| **Direct Crate Dependencies** | **4 dependencies** | **5 dependencies** | **15 dependencies** | 8 dependencies | 4 dependencies |
| **Unique External Crates in Tree** | **19 crates** | **21 crates** | **78 crates** | 28 crates | 30 crates |
| **C Dependencies / FFI / Compilers** | **Zero (Pure Rust)** | **Zero (Pure Rust)** | Yes (`tree-sitter`, C grammar)* | Zero | Zero |

*\*Footnote: Verified via `cargo tree --manifest-path harness/Cargo.toml -p rsigma-eval -i tree-sitter`. `tree-sitter` v0.27.2 is pulled directly by `rsigma-parser` and `yamlpath` inside `rsigma-eval`; `flate2` v1.1.11 is a direct dependency; `ciborium` v0.2.2 is pulled by `rsigma-ir`; `pest` v2.9.6 is pulled by `rsigma-parser`.*

---

## 3. Correctness, Corpus Loading & Peer Parity (`2026-12-15`)

### 3.1 Differential Cross-Check (`cross_check`, `test_rsigma`, `corpus_report`)

- **Default Bounds Loading (`corpus_report -- corpus/sigmahq/rules/windows`):** Loaded **2,425 / 2,427 (99.9%)** Windows rules in **311.65 ms** under `RuleLoadLimits::default()`. Exactly two corpus rules intentionally tripped default untrusted-rule limits:
  - `driver_load_win_vuln_drivers.yml` (`4,432` values > default `MAX_VALUES_PER_CONDITION = 4,096`)
  - `proc_creation_win_svchost_uncommon_command_line_flags.yml` (regex compiled size exceeding `1 MiB` DFA limit)
  Raising `RuleLoadLimits` recovers `100.0%` ingestion.
- **Process Creation (`1,193` files, `cross_check` `10,000` events):**
  - Loaded: `null-sigma` `1,192 / 1,193` (`99.9%`), `sigma-rust` `1,192 / 1,193` (`99.9%`), `tau-engine` `1,110 / 1,193` (`93.0%` — drops `83` rules due to unsupported modifiers/shapes in the pinned pre-`v2.18.0` converter).
  - Common `1,109` rules × `10,000` events = `11,090,000` checks: `null-sigma` fired `4,132` alerts vs reference `sigma-rust` `4,132` (**0 disagreements, `0.0000%`**). `tau-engine` fired `4,079` alerts (**53 missed alerts**).
- **Indexed Peer Parity (`rsigma-eval` `v0.27.0`):** `null-sigma` matched `rsigma-eval` on every evaluated alert total (`20,660 / 20,660` across `50k` single-core evals in `test_rsigma`, `41,320 / 41,320` across `100k` multi-core evals in `stress_concurrency`, and `3,990 / 3,990` in `prof_benign` 10k mixed). `null-sigma` compiled the `1,109` common rules in **141.20 ms** vs `rsigma-eval`'s **276.14 ms** (**1.96× faster**) and `tau-engine`'s **462.02 ms** (**3.27× faster**).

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

## 4. Linear Byte-Scanning, Attack Storm & Adversarial Stress (`2026-12-15`)

### 4.1 Pathological Payloads & O(1) Fast Prune (`audit_payloads`)
- **Active Linear Scanning (`1,109` common rules):** `16 KiB` **89.57 µs** (`174.45 MiB/s`, **4.12×** vs `rsigma-eval`, **42.26×** vs `tau-engine`, **10,554.90×** vs `sigma-rust`); `32 KiB` **164.47 µs** (`190.00 MiB/s`, **4.37×** vs `rsigma-eval`, **46.05×** vs `tau-engine`, **11,738.89×** vs `sigma-rust`); `64 KiB` **270.72 µs** (`230.87 MiB/s`, **5.17×** vs `rsigma-eval`, **55.08×** vs `tau-engine`, **14,423.26×** vs `sigma-rust`).
- **Windows Mega-Engine Active Scan (`2,425` `null-sigma` vs `2,427` `rsigma-eval`):** `256 KiB` **1,327.10 µs** (`188.4 MiB/s`, **3.33×** vs `4,415.36 µs`); `512 KiB` **3,186.17 µs** (`156.9 MiB/s`, **2.74×** vs `8,730.05 µs`); `1,024 KiB` **6,849.45 µs** (`146.0 MiB/s`, **2.58×** vs `17,696.47 µs`).
- **Bypassed Telemetry ($O(1)$ Prune):** When a logsource or field discriminator excludes unconstrained scanning across `16 KiB / 32 KiB / 64 KiB` payloads, `null-sigma` exits in **1.22 µs / 1.12 µs / 1.10 µs** (**`912,234 EPS`**, **`500.88×` faster** than `rsigma-eval`'s `549.07 µs` at `64 KiB`).

### 4.2 Multi-Category & SMP Scaling (`cross_category`, `stress_concurrency`)
- **Multi-Category Windows Evaluation:**
  - **Registry (`250` common):** `7.39 µs` (`2.52×` vs `rsigma-eval` `18.65 µs`, `16.89×` vs `tau-engine` `124.82 µs`, `80.4×` vs `sigma-rust` `594.26 µs`). Full category: `7.27 µs` vs `18.95 µs`.
  - **File (`186` common):** `4.47 µs` (`1.70×` vs `rsigma-eval` `7.59 µs`, `12.82×` vs `tau-engine` `57.32 µs`, `169.9×` vs `sigma-rust` `759.60 µs`). Full category (`189`): `4.56 µs` vs `7.95 µs`.
  - **PowerShell (`210` common):** `5.65 µs` (`2.61×` vs `rsigma-eval` `14.76 µs`, `11.24×` vs `tau-engine` `63.43 µs`, `198.5×` vs `sigma-rust` `1,121.64 µs`). Full category (`211`): `5.86 µs` vs `15.68 µs`.
  - **Network (`38` common):** `1.45 µs` vs `rsigma-eval` `0.25 µs` (`5.82×` slower — queued for `v0.2.0` witness-key routing; still `2.18×` faster than `tau-engine` `3.15 µs` and `14.8×` vs `sigma-rust` `21.51 µs`). Full category (`51`): `2.18 µs` vs `0.25 µs`.
- **SMP Scaling (`stress_concurrency`, `1,109` common, `100k` evals, `41,320` hits):** `1T` **29,130 EPS** (`3.433 s`) $\to$ `2T` **55,047 EPS** (`1.817 s`, `1.89×`, `94.5%` physical efficiency) $\to$ `4T` **101,067 EPS** (`989.442 ms`, `3.47×`, `86.7%` efficiency, ahead of `rsigma-eval`'s `98,395 EPS`) $\to$ `8T` **140,442 EPS** (`712.038 ms`, `4.82×`), vs `tau-engine` `10,008 EPS` (`14.0×` faster; `10k` / `4,079` hits).

### 4.3 Adversarial Gauntlet Vectors V1–V5 (`stress_gauntlet`, `1,109` common)
- **V1 (64 KiB CommandLine Linear Scan):** **257.60 µs** (**5.61×** faster than `rsigma-eval` `1,445.61 µs`).
- **V2 (Attack Storm, `484` -> `205` cold -> `20` hits):** **315.53 µs** (`3,169 EPS`, `20` hits) vs `rsigma-eval` `271.80 µs` (`20` hits), `tau-engine` `1,197.42 µs` (`18` hits — 2 misses), `sigma-rust` `102,799.50 µs` (`20` hits).
- **V3 (Extreme Cardinality, Unicode & Depth):** `512` fields **128.64 µs** (`7,773 EPS`); `8 KiB` padding **129.85 µs** (`7,701 EPS`); null/emoji/homoglyphs **240.65 µs** (`4,155 EPS`); `35`-level nested JSON **3.82 µs** (`261,732 EPS`).
- **V4 (2,000 Unique Binaries Cache-Thrash):** **18.16 µs** mean (`55,071 EPS`), **17.10 µs** p50, **21.30 µs** p95, **40.70 µs** p99.
- **V5 (100k Sustained Memory Stability):** **52,339 EPS** (`19.11 µs`), RSS `234.49 MB -> 234.45 MB` (**`-0.0391 MB`** delta).

---

## 5. Scoped Zero-Allocation Guarantee, Resource Bounds & Fuzzing (`2026-12-15`)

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

Across both the **current hardened `--release` baseline (`2026-12-15`, post-sweep)** and the **archived `v0.1.5` (`2026-11-22`) multi-minute soaks**, these measurements establish that `null-sigma`:
1. **Maintains Exact Mathematical Parity:** On the current hardened build, achieves `0` disagreements (`0.0000%`, `4,132` vs `4,132` hits across `11,090,000` checks) against reference `sigma-rust` `v0.2.0` (`111M` / `41,409` vs `41,409` in `v0.1.5`), and exact hit parity (`20,660 / 20,660` single-core; `41,320 / 41,320` multi-core) against indexed peer `rsigma-eval` `v0.27.0`.
2. **Exhibits Robust Concurrency Scaling (`stress_concurrency`):** On the current build, scales to **101,067 EPS** on 4 physical cores (`86.7%` efficiency, ahead of `rsigma-eval` `98,395 EPS`) and **140,442 EPS** on 8 SMT threads (`14.0×` faster than `tau-engine` `v1.16.0` `10,008 EPS`).
3. **Sustains Historical `v0.1.5` Firehose Scale (`titan_gauntlet`, `2026-11-22`):** Evaluated `50,000,000` events across 8 SMT threads (`55.50B` rule checks) in `490.07 s` at `102,027 EPS` (`+4.70 MB` net RSS delta).
4. **Delivers Bounded Multi-Category Windows Coverage (`corpus_report`, `cross_category`):** Loads **2,425 / 2,427 (99.9%)** Windows rules in **311.65 ms** under `RuleLoadLimits::default()` (`1,192 / 1,193` Process Creation; `2` rules intentionally bounded by `4,096`-value and `1 MiB` regex-DFA limits; `100.0%` coverage across Registry `250`, File `189`, Network `51`, PowerShell `211`), beating `rsigma-eval` by **1.70× to 2.61×** and `tau-engine` by **11.24× to 16.89×** across non-network categories.
5. **Maintains Linear Scanning Bandwidth & Fast Bypass:** On the current build, scans `64 KiB` active payloads at **230.87 MiB/s** (**270.72 µs**, `5.17×` vs `rsigma-eval`, `55.08×` vs `tau-engine`, `14,423×` vs `sigma-rust`), while bypassing non-matching `64 KiB` telemetry in **1.10 µs** (`912,234 EPS`, **`500.88×` faster** than `rsigma-eval`).
6. **Proves Scoped Zero Hot-Path Heap Allocations (`allocation_tests --release`):** Verified via counting `#[global_allocator]` to perform **0 heap allocations and 0 bytes allocated** during `30,000` warmed evaluations and `10,000` `evaluate_event_into` calls across `1,192` loaded rules (`<= 48` inline fields), with `#![forbid(unsafe_code)]` enforced on `src/`.
7. **Maintains Audit-Grade Code Hygiene:** Backed by **331 automated tests passing** (`310` root + `3` doctests + `5` CLI + `13` harness), `140,000` generative proptest cases, zero clippy warnings (`-D warnings`), and a minimal `19`-crate external dependency footprint (`21` with `--features json`).
