# Flamegraph notes — prof_benign (local only, do not commit)

**Date:**  
**Machine:**  
**Workload:** Tier A `prof_benign` — 1,109 common SigmaHQ `process_creation` rules, seed-42 benign (`chrome.exe`)  
**API:** `evaluate_event_count`  
**Profile file:** `harness/prof/samply_YYYYMMDD_HHMMSS.json.gz`

## Wall-clock (from prof_benign stderr)

| Metric | Value |
|---|---|
| µs/event (1,000 loop benign) | |
| µs/event (10,000 mixed) | |
| Current reference (`2026-12-16` sequential `--release`, Windows i7) | `27.57 µs` benign / `33.27 µs` (`30,059 EPS`) 10k mixed |

## Top frames (self time / total time)

Fill from Firefox Profiler after `prof_benign.sh`:

| Rank | Function | Self % | Total % | Notes |
|---|---|---:|---:|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |
| 4 | | | | |
| 5 | | | | |

## Active Engine Optimization Stack

| Area | Status | Mechanism |
|---|---|---|
| Logsource & basename discriminators | Shipped | Partitioned buckets + `Image`/`ParentImage` index |
| Field-presence bitmask rejection | Shipped | `RuleHotData::required_fields_mask` 1-op reject |
| Candidate bitset iteration | Shipped | `RuleBitSet` with `TZCNT`/`BLSR` |
| 256-bit rolling bigram Bloom filter | Shipped | `Bloom256` (with non-ASCII `ALL_ONES` fallback) |
| Decision tape / flat interpreter | Shipped | Checked `u16` `DecisionTape` bytecode |
| EventView buffer pooling | Shipped | 48-field stack envelope + bounded `EventScratch` TLS |
