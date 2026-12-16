# null-sigma — Roadmap

Strategic direction, in priority order. Ground rule for every change: **correctness
first, no unverified regressions** — the full test suite must stay green and
benchmarks must remain within noise after each change.

Structural rule: the core crate stays I/O-free — events in, matches out, four
direct default dependencies (`serde`, `serde_norway`, `regex`, `regex-syntax`;
optional `serde_json` behind `json`). File reading, JSON flattening CLI policy,
and alert formatting live outside `matcher.rs` / `engine.rs` (for example in
`null-sigma-cli` or `src/json.rs`).

---

## 1. Shipped Foundation (`v0.1.0` – Current Hardened Build)

For release history and full empirical evidence, see [`CHANGELOG.md`](CHANGELOG.md),
[`EMPIRICAL_PROOF.md`](EMPIRICAL_PROOF.md), and [`PERFORMANCE.md`](PERFORMANCE.md).

- **Core Detection Engine (`src/`):** `#![forbid(unsafe_code)]`, 64-byte
  `#[repr(C, align(64))]` `RuleHotData` prefilter (`Bloom256`, `RuleFeasibility`
  field masks, logsource hashes), Logsource Partitioning, `RuleBitSet` dispatch,
  Flat Register `DecisionTape` bytecode compiler/evaluator (`u16` checked limits),
  thread-local `EventScratch` object pools, and regex AST literal extraction via
  `regex-syntax`.
- **Security & Trust Hardening:** Unicode-sound Bloom bypass fallback, checked
  bytecode limits (`MAX_DECISION_OPS`, `MAX_RULE_IDENTIFIERS`,
  `MAX_QUANTIFIER_LISTS`, `MAX_QUANTIFIER_LIST_LEN`), configurable
  `RuleLoadLimits` & `ParseLimits`, and strict `json` feature collision
  rejection (`CollisionPolicy::StrictReject`) at the flatten boundary
  (`1,192 / 1,193` `process_creation` and `2,425 / 2,427` Windows SigmaHQ rules
  load under default `RuleLoadLimits`).
- **Correctness & Test Coverage:** **331** passing workspace tests (`310` root
  + `3` doc + `5` CLI + `13` harness) and **0** disagreements across
  **11,090,000** cross-engine evaluations (`1,109` common `process_creation`
  rules × `10,000` events) against `sigma-rust` and `rsigma-eval`.
- **Product CLI (`cli/`, `null-sigma-cli`):** Streaming JSONL ingest (file +
  stdin), Rayon worker chunks with ordered sink, `--on-error continue|fail-fast`,
  `v1` lean NDJSON / text alert output, and CI-enforced trust/parity gates.
- **Benchmark & Proof Harness (`harness/`):** Multi-tier evaluation (`sigma_bench`,
  `json_bench`, `cross_check`, `prof_benign`, `test_rsigma`, `audit_payloads`,
  `cross_category`, `stress_concurrency`, `stress_gauntlet`), plus Linux CLI
  hyperfine (`run_cli_bench.sh`, `run_product_cli_bench.sh`) and A4 firehose
  (`run_a4_firehose_sweep.sh`) runners.

---

## 2. Active Phase — Pre-Compliance & Sigma v2.1 Oracle

1. **Invariant — Keep `DecisionTape` Out of `RuleHotData`:**
   `RuleHotData` (`src/engine.rs`, `#[repr(C, align(64))]`) remains strictly a
   conservative, monotone rejection filter (`cat`/`prod`/`svc` hashes,
   `required_fields_mask`, `mandatory_bloom`). Exact condition evaluation
   (`DecisionTape`, `src/matcher.rs`) stays on `CompiledRule`. Any non-monotone
   construct must leave `required_fields_mask` / `Bloom256` / `BranchCheck`
   unconstrained rather than risking false negatives in prefilters.
2. **Unoptimized Sigma Oracle Differential Suite:**
   Build a reference unoptimized evaluator (`proptest` random rules/events +
   full SigmaHQ corpus) verifying that every prefilter, discriminator, field mask,
   and bytecode optimization preserves exact detection parity across edge cases.
3. **SigmaHQ v2.1 Compliance & Remaining Hardening:**
   - Implement missing Sigma v2.1 modifiers and condition semantics (`|cased`,
     `|utf16le`/`|utf16be`/`|utf16`, `|expand`, `field: null` matching absent
     fields, arbitrary `*` globs in `of` expressions).
   - Bound CLI directory rule ingestion and add dedicated tests for malformed
     transform chains.
   - Keep `type: correlation` / `| count()` explicitly out of scope for the
     stateless matching core.

> **Schedule & Versioning Reminder:** Crates remain at **`0.1.5`** (`[Unreleased]` in `CHANGELOG.md`) until the SigmaHQ v2.1 compliance & unoptimized-oracle updates above land — **bump to `0.1.6` and tag once those scoped updates finish**. After `0.1.6`, feature expansion (Sections 3–5 below) will be placed on hold until the end of the academic year while the repository remains actively maintained in bug-hunting and cleanup mode. The project is not abandoned and full roadmap scope remains planned.

---

## 3. Open CLI & Release Items (`null-sigma-cli`)

- **Live Tail (`--follow`):** Streaming file tailing for `null-sigma-cli`.
- **Registry Publish:** Publish `null-sigma` / `null-sigma-cli` to crates.io once
  the Sigma v2.1 compliance & oracle phase closes.
- **Dedicated-Metal Recheck (`§11.12` / `§11.13`):** Re-run Linux product CLI
  `hyperfine` (`§11.12`) and A4 alert-firehose sweep (`run_a4_firehose_sweep.sh`,
  `§11.13`) on non-virtualized Linux metal to establish clean emit-tax baselines.

---

## 4. Engine Optimization Frontiers (`v0.2.0`)

Gated strictly behind zero-disagreement verification against the unoptimized oracle:

- **Category Witness-Key Early Pruning:** Check partition `present_fields_mask`
  against required rule bits before invoking Bloom hashing in noisy categories
  (e.g., Windows Network & DNS).
- **SIMD-Accelerated Bitset & Scanning Operations:** Vectorized `RuleBitSet`
  intersection and multi-pattern candidate generation.

---

## 5. Reach Multipliers (Later)

- **Python Bindings (`pyo3`):** Separate workspace crate exposing native
  `null-sigma` speed to the pySigma ecosystem.
- **Sigma v2 Correlation Crate:** Stateful `event_count` / temporal correlation
  layer built on top of the stateless core.

---

## Working agreements

- Full regression gate after every change: `cargo fmt --check`,
  `cargo clippy --all-targets --features json -- -D warnings`, `cargo test --all-targets --features json`,
  and benchmark/cross-check spot-check within noise.
- Fail loud, never silent: any input we accept must either work per spec or
  return a typed error.
- SigmaHQ / vendored rule corpora are dev-only inputs — gitignored, never
  committed, never a runtime dependency. Small synthetic fixtures under
  `tests/fixtures/` (robustness JSONL, minimal rules) are committed CI inputs
  only — not corpus vendoring.
