# null-sigma — High-Performance Pure-Rust Sigma Engine

[![CI](https://github.com/Gh0st-La6z-exe/null-sigma/actions/workflows/ci.yml/badge.svg)](https://github.com/Gh0st-La6z-exe/null-sigma/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/null-sigma.svg)](https://crates.io/crates/null-sigma)
[![docs.rs](https://docs.rs/null-sigma/badge.svg)](https://docs.rs/null-sigma)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Safety: Forbid Unsafe](https://img.shields.io/badge/unsafe-forbidden-success.svg)](src/lib.rs)

A high-performance, high-assurance pure-Rust [Sigma](https://sigmahq.io) rule evaluation engine.

Parse YAML detection rules once, compile them into an optimized internal representation, and evaluate high-throughput streams of security telemetry against thousands of rules concurrently.

```toml
[dependencies]
null-sigma = "0.1"
```

> **Project Status — Academic Maintenance Notice:**  
> Following the upcoming **SigmaHQ v2.1 compliance & unoptimized-oracle verification** update, `null-sigma` will move to a **maintenance, bug-hunting, and cleanup cadence** for the remainder of the academic year due to university coursework commitments. **This project has NOT been abandoned and we are NOT finished** — the full roadmap scope remains intact, and active feature expansion is only temporarily on hold until the academic year concludes.

---

## Key Highlights

*(All `[Unreleased]` / post-`v0.1.5` engine metrics below were measured sequentially on the pushed `5136fa0` hardened `--release` build on `2026-12-16` [Windows 11 x86_64, Intel Core i7 Kaby Lake 4C/8T, `rustc 1.98.1`, SigmaHQ `53b90df`].)*

- **Single-Core Criterion Microbenchmarks (`sigma_bench` & `json_bench`):** Evaluates `1,000` synthetic rules in **10.02 µs** (~99.8k EPS; **9.49 µs** / ~105k EPS zero-match `RuleHotData` / `Bloom256` prefilter [bench ID: `1000_rules_ac_prefilter_zero_match`], **14.86 µs** mixed field noise, **1.54 µs** logsource mismatch), and flattens + evaluates 30-field ECS JSON events in **25.76 µs** (`4.57 µs` preflattened).
- **Competitive Performance vs. Indexed Peer (`rsigma-eval` `v0.27.0`), Chainsaw (`tau-engine` `v1.16.0`), & `sigma-rust` `v0.7.0`:** Outperforms `rsigma-eval` by **1.96×** on attack telemetry (`42.61 µs` vs `83.44 µs`), **1.97× to 3.03×** across Windows Registry/File/PowerShell common rules, **4.05×** on active 64 KiB payload scans (`277.83 µs` / `224.96 MiB/s` vs `1,125.75 µs`), **2.00×–2.34×** on 256 KiB–1 MiB Windows Mega-Engine scans, and **498.6×** on bypassed 64 KiB telemetry (`1.07 µs` / `935k EPS` vs `533.50 µs`), while compiling the `1,109` common rule set **1.93× faster** (`144.01 ms` vs `277.29 ms`). Outperforms `tau-engine` by **13.19×** on 50k single-core streams (`33.54 µs` vs `442.45 µs`), **12.55×** at 8 threads (`135,260 EPS` [`100k`] vs `10,779 EPS` [`10k`]), and **64.03×** on 64 KiB scans (**13,789×** faster than `sigma-rust` `v0.7.0`).
- **8-Thread Concurrency Scaling (`stress_concurrency`):** Scales from **23,757 EPS (1T)** to **55,142 EPS (2T)**, **108,464 EPS (4T)**, and **135,260 EPS (8T SMT, `5.69×` scaling)** over `100,000` evaluations on `1,109` common rules (vs `rsigma-eval` `140,925 EPS`, `tau-engine` `10,779 EPS` on `10k`).
- **Bounded Resource Limits & Corpus Coverage (`corpus_report`):** Under `RuleLoadLimits::default()` (`4,096` values/condition, `1 MiB` compiled regex DFA limit), loads **1,192 / 1,193 (99.9%)** Process Creation rules and **2,425 / 2,427 (99.9%)** total Windows rules in **281.12 ms** (exact 2 rejections are rules intentionally exceeding those defaults; callers using `SigmaEngine::with_limits(...)` can raise bounds). In the same `1,193`-rule Process Creation corpus, `tau-engine` `v1.16.0` with pre-`v2.18.0` converter logic drops 83 rules (`93.0%`).
- **Differential Parity (`11,090,000` Evaluations + `50k`/`100k` Peer Parity):** **0 disagreements (0.0000%)** against `sigma-rust` `v0.7.0` across `11,090,000` checks (`4,132` vs `4,132` hits) and exact parity with `rsigma-eval` across `50k` (`20,660 / 20,660` hits) and `100k` (`41,320 / 41,320` hits) runs, while `tau-engine` `v1.16.0` misses alerts on `proc_creation_win_susp_system_user_anomaly.yml` (`53` misses in 11.09M; `489` in historical `v0.1.5` 111M run).
- **Historical `v0.1.5` Enterprise Soak Runs (`titan_gauntlet`, `stress_soak`):** Prior to the current `[Unreleased]` hardening pass, `v0.1.5` completed **50,000,000 events** across 8 SMT threads (`490.07 s`, **102,027 EPS**, `+4.70 MB` RSS delta) and a **10,000,000-event** single-thread soak (`360 s`, `27,732 EPS`, `0.45 MB` RSS drift). See [`EMPIRICAL_PROOF.md`](EMPIRICAL_PROOF.md) for which numbers belong to the current hardened build vs. `v0.1.5` soaks.
- **Scoped Zero Hot-Path Heap Allocations:** Verified in `--release` via a custom counting `#[global_allocator]` integration test asserting strictly **0 heap allocations and 0 bytes allocated** across 30,000 evaluations and 10,000 corpus `evaluate_event_into` calls on warmed workloads up to 48 inline stack fields (`STACK_VALUES_CAPACITY = 48`). Overflow fields spill to a heap vector with bounded thread-local scratchpad retention (`MAX_SCRATCH_POOL_RETAIN = 64`).
- **Zero `unsafe` Code in Published Core Crate:** Enforced at the `null-sigma` library crate root via `#![forbid(unsafe_code)]` with zero C/FFI dependencies (`unsafe` exists strictly in non-published integration test `GlobalAlloc` tracking and Windows benchmark harness RSS telemetry).
- **Single-Source Verification Dossier:** Full current + historical benchmark logs, hardware specs, and exclusions published in [`EMPIRICAL_PROOF.md`](EMPIRICAL_PROOF.md).

---

## Quick Start

### Library Usage

```rust
use null_sigma::SigmaEngine;
use std::collections::HashMap;

let yaml = r#"
title: Suspicious PowerShell Encoded Command
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: '-EncodedCommand'
        Image|endswith: '\powershell.exe'
    condition: selection
"#;

let mut engine = SigmaEngine::new();
engine.load_rule(yaml).expect("valid rule");

let mut event = HashMap::new();
event.insert("CommandLine".to_string(), "powershell.exe -EncodedCommand SQBFAFgA".to_string());
event.insert("Image".to_string(), r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string());
event.insert("event_category".to_string(), "process_creation".to_string());
event.insert("event_product".to_string(), "windows".to_string());

// Evaluate concurrently across threads with zero locking (&self)
let matches = engine.evaluate_event(&event);
assert_eq!(matches.len(), 1);
assert_eq!(matches[0].rule_title, "Suspicious PowerShell Encoded Command");
```

### JSON Telemetry Evaluation (`json` feature)

Enable the optional `json` feature in `Cargo.toml` to evaluate nested JSON records (ECS, Sysmon, CloudTrail) directly:

```toml
[dependencies]
null-sigma = { version = "0.1", features = ["json"] }
```

```rust
use null_sigma::SigmaEngine;

let mut engine = SigmaEngine::new();
engine.load_rule(yaml).unwrap();

let json_event = r#"{
    "process": {
        "command_line": "powershell.exe -EncodedCommand SQBFAFgA",
        "name": "powershell.exe"
    }
}"#;

let matches = engine.evaluate_json(json_event).expect("valid JSON event");
assert_eq!(matches.len(), 1);
```

### Product CLI (`null-sigma-cli`)

For production log processing, the repository includes `null-sigma-cli`:

```bash
# Install the product CLI
cargo install --path cli

# Stream NDJSON events into alert output
null-sigma-cli --rules ./rules < events.jsonl
# or format as human-readable text
null-sigma-cli --rules ./rules events.jsonl --format text
```

---

## Architecture: Why It's Fast

Rather than scanning all event fields against all rules with a monolithic string automaton (which suffers from whole-event scanning and field bleed), `null-sigma` routes events through an inverted dispatch matrix designed for CPU cache efficiency.

### 1. 3-Tier Inverted Dispatch Matrix with Hard Logsource Partitioning

Rather than maintaining a monolithic automaton or scanning unconstrained rules across all categories, `null-sigma` implements a multi-tier dispatch pipeline designed for strict CPU cache residency:

1. **Tier 1 — Hard Logsource Partitioning (`RuleBitSet`):**
   - Rules without strict process binary discriminators are partitioned into dedicated logsource buckets ([`src/engine.rs`](src/engine.rs)): `category_unconstrained`, `service_unconstrained`, `product_unconstrained`, and `wildcard_unconstrained`.
   - When a Registry, File, or PowerShell event arrives, non-matching Process Creation rules are never loaded into the candidate mask, completely eliminating cross-category evaluation waste and preventing state-table cache thrashing.
   - Wildcard rules (`cat=0, prod=0, svc=0`) are merged in a single bitwise OR.

2. **Tier 2 — Canonical Field-Presence Bitmask (`u64`):**
   - 64 canonical Sigma fields are mapped to dense unique bit positions (`0..63`) in [`src/field_mask.rs`](src/field_mask.rs).
   - At rule compile time, boolean AST derivation computes `RuleHotData::required_fields_mask` — a bitmask of fields logically required for the rule to fire.
   - At event evaluation time, `EventView` sets bits for present fields in a single pass.
   - Non-matching rules are rejected in **1 bitwise instruction**:
     ```rust
     if (hot.required_fields_mask & event_fields_mask) != hot.required_fields_mask {
         continue; // 1-cycle bitwise rejection
     }
     ```

3. **Tier 3 — Primary & Secondary Basename Discriminators with Dense `RuleBitSet`:**
   - In process telemetry (`process_creation`), 85%+ of rules inspect binary names (`Image`, `OriginalFileName`, `ParentImage`).
   - Binary basenames are indexed into inverted buckets (`image_discriminator_index` and `parent_image_discriminator_index`).
   - Candidate rules are accumulated into a thread-local `scratch.candidate_mask: RuleBitSet` (152 bytes for 1,200 rules, fitting within 2.4 L1 cachelines):
     ```rust
     candidate_mask.copy_from(&self.wildcard_unconstrained);
     if let Some(cat_mask) = self.category_unconstrained.get(&event_cat_hash) {
         candidate_mask.union_with(cat_mask);
     }
     if let Some(rules) = self.image_discriminator_index.get(&base) {
         for &r in rules { candidate_mask.set(r as usize); }
     }
     if let Some(rules) = self.parent_image_discriminator_index.get(&parent_base) {
         for &r in rules { candidate_mask.set(r as usize); }
     }
     for rule_idx in candidate_mask.iter_set_bits() {
         // Direct set-bit iteration with TZCNT and BLSR hardware intrinsics
     }
     ```
   - Because bit-setting is idempotent, rules appearing in multiple discriminator buckets are never evaluated more than once.

### 2. Cacheline-Aligned 64-Byte `RuleHotData` Split

Each rule is divided into hot prefilter metadata and cold AST storage:
- **`RuleHotData` (64 bytes, `#[repr(C, align(64))]`):** Occupies exactly one CPU cache line per rule with zero cache-line splits. Stores `required_fields_mask: u64`, 32-bit FNV-1a logsource hashes (`cat_hash`, `prod_hash`, `svc_hash`), canonical `bloom_field: u8`, and the embedded 256-bit `mandatory_bloom: Bloom256`. At 64 bytes/rule, 1,110 rules occupy **71.04 KB**—residing cleanly within per-core L2 (and modern 96 KB Zen 5 L1d) cache.
- **`CompiledRule` (200–500 bytes):** Holds condition bytecode (`DecisionTape`), identifier mappings, and parsed strings. Dereferenced **only** when candidate rules pass all hot prefilters (typically < 1% of rules).

### 3. 256-Bit Vectorized Bigram Bloom Filter (`Bloom256`)

For substring search (`contains`), string scans across hundreds of rule patterns can be costly. `null-sigma` implements a 256-bit vectorized rolling bigram Bloom filter in [`src/bloom.rs`](src/bloom.rs):
- At rule compilation time, patterns compute a 256-bit bigram mask (`Bloom256([u64; 4])`).
- At runtime, `EventView` lazily computes the event field's 256-bit bigram mask (emitting `Bloom256::ALL_ONES` conservatively if non-ASCII Unicode bytes are present, so Bloom prefiltering never causes Unicode case-folding false negatives).
- Substring non-matches on ASCII fields are rejected in **4 `u64` bitwise checks** before any byte scans:
  ```rust
  if (field_bloom & pattern_bloom) != pattern_bloom {
      return false; // guaranteed non-match
  }
  ```

### 4. Zero-Allocation `EventView` Buffer Pooling

On the evaluation hot path, allocating per-event `HashMap`, `Vec`, or lowercase strings destroys CPU throughput. `null-sigma` eliminates hot-path allocations via object pooling in [`src/event_view.rs`](src/event_view.rs) and [`src/engine.rs`](src/engine.rs):
- **Stack-Allocated Value Slicing:** Events with up to 48 fields slice directly into fixed stack arrays without allocating a heap vector.
- **Thread-Local `EventScratch` Object Pools:** Reusable memory pools for event keys (`key_pool`), value index vectors (`vec_pool`), folded string buffers (`value_string_pool`), and character decomposition vectors (`char_vec_pool`). Memory is cleared without releasing heap capacity, achieving amortized zero allocations per event.
- **In-Place Basename Normalization:** Basenames for `Image`, `OriginalFileName`, and `ParentImage` are Unicode-lowercased in-place (`fold_basename_into`) using pre-allocated thread-local buffers, eliminating per-event `String` heap allocations while preserving full UTF-8 parity.

### 5. Flat Register Decision Tape & `MatchMode` Dispatch

- **Flat Linear Bytecode (`DecisionTape`):** Replaces recursive boolean AST tree-walking and boxed pointer dereferences with a flat contiguous tape of instructions (`JumpIfFalse`, `Quantifier`, `Jump`, `Return`) in [`src/condition.rs`](src/condition.rs). The entire decision tape for most rules fits within a single 64-byte L1 cacheline. Short-circuit jumps are resolved via syntax-directed backpatching and jump-threading optimization.
- **Single-Cycle `MatchMode` Jump Tables:** Eliminates repeated linear searches across the `modifiers` slice by classifying field conditions into a compact `MatchMode` enum (`WildcardOrExact`, `Contains`, `StartsWith`, `EndsWith`, `Regex`, `Cidr`, `Numeric`). Evaluates conditions via direct hardware jump tables rather than multi-pass slice iteration.
- **Pre-Tokenized `ValueMatchCache`:** String patterns are folded and pre-tokenized into literals or wildcard slices at compile time, eliminating runtime string parsing on the hot path.

---

## Head-to-Head Benchmarks

The benchmark suite in [`harness/`](harness/) compares `null-sigma` (`[Unreleased]` post-hardening), `rsigma-eval` `v0.27.0`, `tau-engine` `v1.16.0` (with Chainsaw's pre-`v2.18.0` converter ported in [`harness/src/convert.rs`](harness/src/convert.rs)), and `sigma-rust` `v0.7.0` on pinned SigmaHQ rules (`53b90df`).

```bash
# Clone the official SigmaHQ rules corpus (pin 53b90df for exact match)
git clone --depth 1 https://github.com/SigmaHQ/sigma.git corpus/sigmahq

# Run the 11.09M-evaluation differential cross-check (1,109 common rules x 10,000 events)
cd harness && cargo run --release --bin cross_check -- ../corpus/sigmahq/rules/windows/process_creation 10000
```

### Differential Correctness & Coverage (11,090,000 Evaluations — `2026-12-16` Run)

Evaluated across `10,000` generated events (`seed 42`) against all `1,109` common rules (`11,090,000` rule×event checks):

| Engine | Rules Loaded (`process_creation`) | Corpus Coverage | Disagreements vs `null-sigma` | Bulk Compile Time (`1,109` common) |
|---|:---:|:---:|:---:|:---:|
| **`null-sigma` (default limits)** | **1,192 / 1,193** | **99.9%** (1 rule hits `1 MiB` DFA cap)* | **0 (0.0000%)** [`4,132` vs `4,132` hits] | **144.01 ms** |
| `rsigma-eval` `v0.27.0` | 1,193 / 1,193 | 100.0% | **0** on `50k` (`20,660`) & `100k` (`41,320`) | 277.29 ms |
| `tau-engine` `v1.16.0` (pre-v2.18 conv.) | 1,110 / 1,193 | 93.0% (rejects 83 rules)** | `53` (`0.0005%`) [`4,079` vs `4,132` hits]*** | 443.55 ms |
| `sigma-rust` `v0.7.0` | 1,192 / 1,193 | 99.9% (rejects 1 rule) | **0 (0.0000%)** [`4,132` vs `4,132` hits] | 96.12 ms (unindexed) |

*\* Under `RuleLoadLimits::default()`, `proc_creation_win_svchost_uncommon_command_line_flags.yml` is rejected cleanly because its compiled regex DFA reaches the `1 MiB` `MAX_REGEX_SIZE_LIMIT` guard (similarly across all `2,427` Windows rules, `2,425 / 2,427` load by default in `281.12 ms` and `driver_load_win_vuln_drivers.yml` exceeds the `4,096`-value condition cap; callers with trusted corpora can raise limits via `SigmaEngine::with_limits`).*  
*\*\* Peer note: `harness/src/convert.rs` tracks a pre-`v2.18.0` port of Chainsaw's converter + `tau-engine 1.16.0`; upstream `WithSecureOpenSource/chainsaw v2.18.0`/`v2.18.1` shipped PR `#251` on `2026-11-15` with `windash` permutations, `|i` flag support, and `all of <prefix>*` expansion fixes (`tau-engine 1.16.1`).*  
*\*\*\* All 53 disagreements in `11.09M` (and `489` in historical `v0.1.5` `111M`) isolate to `proc_creation_win_susp_system_user_anomaly.yml` (`selection_special` mapping sequence flattened as AND under `all of selection*`).*

`null-sigma` natively implements all 19 Sigma modifiers below, keyless identifiers, and multi-document YAML without an external rule converter.

### Matcher Latency & Throughput (Head-to-Head — `2026-12-16` Sequential Release Run)

Measured sequentially in `--release` (`rustc 1.98.1`, Intel Core i7 Kaby Lake 4C/8T, Windows 11) over `1,109` common SigmaHQ `process_creation` rules (exact per-cell event counts noted where peers are sampled/scaled):

| Workload | `null-sigma` (current) | `rsigma-eval` `v0.27.0` | `tau-engine` `v1.16.0` | `sigma-rust` `v0.7.0` | Measured Comparison (`null-sigma` vs peer) |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Benign Telemetry (`chrome.exe`, `prof_benign`)** | `27.57 µs` (`36,271 EPS`) | **`20.48 µs`** (`48,828 EPS`) | `446.49 µs` (`2,240 EPS`) | `11,219.00 µs` (`89 EPS`) | `0.74×` vs rsigma; **`16.20×` vs tau**, **`406.9×` vs sigma-rust** |
| **Attack Telemetry (`5` hits, `prof_benign`)** | **`42.61 µs`** (`23,469 EPS`) | `83.44 µs` (`11,985 EPS`) | `514.40 µs` (`1,944 EPS`) | `15,466.08 µs` (`65 EPS`) | **`1.96×` vs rsigma**, **`12.07×` vs tau**, **`363.0×` vs sigma-rust** |
| **Mixed Stream (`10k` `prof_benign`)** | `33.27 µs` (`30,059 EPS`, `3,990` hits) | **`31.59 µs`** (`31,659 EPS`, `3,990` hits) | `438.61 µs` (`2,280 EPS`, `3,890` hits) | `9,943.00 µs` (`101 EPS`, `50` ev / `29` hits) | `0.95×` vs rsigma; **`13.18×` vs tau**, **`298.9×` vs sigma-rust** |
| **Single-Core `50k` Mixed (`test_rsigma`)** | `33.54 µs` (`29,817 EPS`, `20,660` hits) | **`30.24 µs`** (`33,068 EPS`, `20,660` hits) | `442.45 µs` (`2,260 EPS`, `5k` / `2,018`) | `9,387.50 µs` (`107 EPS`, `200` / `98`) | `0.90×` vs rsigma; **`13.19×` vs tau**, **`279.91×` vs sigma-rust** |
| **Linear Scan (`64 KiB`, `audit_payloads`)** | **`277.83 µs`** (`224.96 MiB/s`) | `1,125.75 µs` (`55.52 MiB/s`) | `17,788.60 µs` (`3.51 MiB/s`) | `3,830,968.50 µs` (`0.02 MiB/s`) | **`4.05×` vs rsigma**, **`64.03×` vs tau**, **`13,789×` vs sigma-rust** |
| **Bypassed Rejection (`64 KiB`, `audit_payloads`)** | **`1.07 µs`** (`934,545 EPS`) | `533.50 µs` (`1,874 EPS`) | N/A (unindexed) | N/A (unindexed) | **`498.57×` faster than `rsigma-eval`** |
| **8-Thread SMP (`stress_concurrency`)** | `135,260 EPS` (`100k`, `41,320` hits) | **`140,925 EPS`** (`100k`, `41,320` hits) | `10,779 EPS` (`10k`, `4,079` hits) | Unmeasured | `0.96×` vs rsigma; **`12.55×` vs tau** |

*For complete verbatim outputs (multi-category Registry/File/Network/PowerShell `common` vs `100%` full rules, 256 KiB–1 MiB Windows Mega-Engine scans, `stress_gauntlet` V1–V5, hardware specs, and historical `v0.1.5` long soaks), see [`EMPIRICAL_PROOF.md`](EMPIRICAL_PROOF.md).*

### Tier B End-to-End CLI Performance (Historical `2026-07-13`, Apple M4, 100k Events)

Dated `hyperfine` measurement on **Apple M4 (macOS arm64)** measuring full end-to-end JSONL file read, parse, flatten, and evaluation via `null_sigma_run` against Hayabusa `3.9.0` and Chainsaw `2.13.1` (`2026-07-13`; Tier B includes JSON ingest/serialization on different hardware from the Windows `2026-12-16` Tier A matcher table above — see [`PERFORMANCE.md §11.12`](PERFORMANCE.md#1112-tier-b-product--null-sigma-cli-hyperfine--harness-tier-b) for Linux `null-sigma-cli` alert-emitting benchmarks):

![Tier B CLI End-to-End Latency: 100,000 JSONL process_creation events](assets/tier_b.svg)

| Tool | Wall Time | Events / sec |
|---|:---:|:---:|
| **`null-sigma-runner` (default threads, Rayon)** | **7.26 s** | **13,780** |
| `null-sigma-runner` (4 threads) | 11.50 s | 8,690 |
| `hayabusa` (default threads) | 15.53 s | 6,440 |
| `chainsaw hunt` | 28.37 s | 3,530 |
| **`null-sigma-runner` (1 thread)** | **36.62 s** | **2,730** |
| `hayabusa` (1 thread) | 54.40 s | 1,840 |

---

## Sigma Feature Coverage

### Value Modifiers (19 Supported)

| Category | Modifiers | Description |
|---|---|---|
| **String Match** | `contains`, `startswith`, `endswith` | Case-insensitive substring, prefix, and suffix matching |
| **Pattern** | `re` (with flags `re\|i`, `re\|m`, `re\|s`), `cidr` | Pre-compiled regex and IP subnet CIDR matching |
| **Quantifier** | `all` | Requires all condition values to match |
| **Transform** | `base64`, `base64offset`, `wide`, `windash` | Multi-offset base64, UTF-16LE, and typographic dash expansion |
| **Numeric** | `gt`, `gte`, `lt`, `lte` | Numeric comparisons (`i64` exact integer domain + finite `f64` floats) |
| **Existence** | `exists` | Field presence validation |
| **Field Reference** | `fieldref` | Compares one event field directly against another (Sigma v2) |

### Condition Expressions

The condition compiler implements recursive-descent parsing with standard boolean operator precedence (`NOT > AND > OR`):
- **Simple conditions:** `condition: selection`
- **Boolean expressions:** `condition: (selection_process and selection_cmdline) and not filter`
- **Quantifiers:** `1 of selection*`, `all of them`, `3 of (sel_a, sel_b, sel_c)`
- **Multi-condition rules:** List of independent conditions where any match triggers an alert

### Field Matching & Escaping Semantics

- **Case-Insensitive:** Field names and string values conform to the Sigma specification.
- **Keyword Search:** Empty field names match against all values in the event.
- **Wildcard Syntax:** `*` matches any character sequence; `?` matches a single character.
- **Spec-Conformant Escaping:** `\*` and `\?` are treated as literal characters; `\\` represents a single backslash; lone backslashes before alphanumeric characters remain unescaped (e.g. Windows paths like `\cmd.exe` require no extra escaping). Escaped literals remain eligible for Bloom filtering and literal fast paths.

---

## Thread Safety & Concurrency

After compiling rules, `SigmaEngine::evaluate_event` and `SigmaEngine::evaluate_batch` take immutable references (`&self`). An engine instance can be wrapped in `std::sync::Arc` and queried from multiple threads simultaneously with zero lock contention:

```rust
use std::sync::Arc;
use std::thread;

let engine = Arc::new(engine);

let handles: Vec<_> = events_chunks
    .into_iter()
    .map(|chunk| {
        let eng = Arc::clone(&engine);
        thread::spawn(move || {
            for event in &chunk {
                let _ = eng.evaluate_event(event);
            }
        })
    })
    .collect();

for h in handles {
    h.join().unwrap();
}
```

---

## Testing & Quality Assurance

Every release and commit is validated against an automated workspace test suite (**331 tests passing** across root crate, doctests, CLI, and harness):

```text
$ cargo test --all-targets --features json && cargo test --doc --features json
$ cargo test --manifest-path cli/Cargo.toml && cargo test --manifest-path harness/Cargo.toml

running 331 tests across workspace crates:
   45  library unit tests (src/)
    3  allocation & TLS pool retention tests (tests/allocation_tests.rs)
    3  checked DecisionTape bytecode limit tests (tests/condition_limits_tests.rs)
   10  corpus replay tests (tests/corpus_tests.rs)
   31  JSON flattening & strict collision tests (tests/json_tests.rs)
   14  generative property suites (tests/property_tests.rs)
    4  untrusted rule resource limit tests (tests/resource_limits_tests.rs)
  192  SigmaHQ integration tests (tests/sigma_tests.rs)
    6  pinned specification edge-case & regression tests (tests/spec_edge_cases.rs)
    2  Unicode Bloom differential parity tests (tests/unicode_bloom_tests.rs)
    3  documentation tests (src/{lib,engine,json}.rs)
    5  product CLI tests (3 unit + 2 schema integration in cli/)
   13  harness unit & runner_trust integration tests (harness/)
```

### Proptest Property Invariants

- **Crash Freedom:** Arbitrary printable and malformed inputs to `parse_rule` and `load_rule` never panic.
- **Determinism:** The same event evaluated against the engine always yields identical match results.
- **Soundness:** Events missing required fields are proven never to fire rules.
- **Monotonicity:** Adding extra unrelated fields to an event never suppresses a valid detection.
- **Wildcard Logsource:** Rules with empty logsource constraints match any event source.

### Robustness & Hardening

- Tested against null bytes, RTL override characters, and zero-width spaces in values.
- Validated on 10,000-character field values and 1,000-field events without memory explosion.
- Brute-forced FNV-1a logsource hash collisions proven not to misroute events.
- Negated conditions (`not selection`) proven never to be skipped by field-presence or discriminator prefilters.

---

## Safety Guarantees

- **Zero `unsafe` in Published Core Crate:** `#![forbid(unsafe_code)]` is compiler-enforced across the published `null-sigma` library crate (`src/`). `cli/src/` contains zero `unsafe` blocks, and repository `unsafe` code exists strictly in non-published integration test `GlobalAlloc` tracking ([`tests/allocation_tests.rs`](tests/allocation_tests.rs)) and Windows RSS queries in harness benchmarks ([`stress_gauntlet.rs`](harness/src/bin/stress_gauntlet.rs), [`stress_soak.rs`](harness/src/bin/stress_soak.rs), [`titan_gauntlet.rs`](harness/src/bin/titan_gauntlet.rs)).
- **No C / FFI Dependencies in Core:** 100% pure Rust for predictable cross-compilation and memory safety.
- **Bounded Resource Ingestion:** Untrusted YAML (`ParseLimits`, `RuleLoadLimits`), decision bytecode (`MAX_DECISION_OPS`, `MAX_RULE_IDENTIFIERS`, `MAX_QUANTIFIER_LISTS`, `MAX_QUANTIFIER_LIST_LEN`), JSON dotted-path flattening (`CollisionPolicy::StrictReject`), and regex DFA compilation sizes are strictly bounded with typed errors and atomic failure rollback.
- **Fail Loud, Never Fail Silent:** Malformed YAML returns `ParseError`, invalid conditions return `CompileError`, and invalid regex patterns return `EngineError::InvalidRegex` at load time.
- **Zero Warnings:** Enforced across workspace targets with `cargo clippy --all-targets --features json -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --features json`.
- **`#![deny(missing_docs)]`:** All public APIs and types are documented.

---

## Cargo Features

| Feature | Default | Description |
|---|:---:|---|
| `json` | Off | Nested JSON event ingestion (`evaluate_json`, `flatten_str`) via `serde_json` |

Minimal direct dependencies (`Cargo.toml`):

| Crate | Purpose |
|---|---|
| `serde` + `serde_norway` | YAML deserialization into `SigmaRule` |
| `regex` | Pre-compiled regex matching for `\|re` modifiers |
| `regex-syntax` | Static AST extraction of mandatory literals for `Bloom256` prefiltering |
| `serde_json` | Optional flattening layer for nested JSON events (`json` feature only) |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

Copyright 2026 Gh0st-La6z-exe
