# GeometerDB Phase 1 Scoped-Read Benchmark Results

**Date:** 2026-12-10
**Reproduce:**
```bash
cargo run --release -j 4 -p geometerdb-cli -- bench scoped-read --scales 1,10,100 --base-facts 1000 --iterations 25
```

- **Backend:** SQLite WAL (local disk tempfile, Apple Silicon macOS)
- **Cache state:** warm (3 warmup runs per arm)
- **Parameters:** `base_facts = 1000`, `iterations = 25` per arm
- **Workload:** 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) held constant while scaling unrelated tenant customers/facts from 1,000 to 100,000.

| Scale | Unrelated Facts | Legacy Full-Scan p50 / p95 / p99 (ms) | GeometerDB Scoped p50 / p95 / p99 (ms) | Direct Indexed SQLite + Receipt p50 / p95 / p99 (ms) | Speedup (p95) | Receipt Sign Overhead p50 (ms) | Write-to-Visible p50 / p95 (ms) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1000 | 2.13 / 2.43 / 2.52 | 0.27 / 0.32 / 0.36 | 0.06 / 0.06 / 0.07 | 7.6x | 0.053 | 0.49 / 0.54 | PASS (5/5) |
| 10x | 10000 | 27.47 / 28.39 / 28.64 | 0.24 / 0.32 / 0.33 | 0.06 / 0.06 / 0.06 | 88.9x | 0.053 | 0.48 / 0.91 | PASS (5/5) |
| 100x | 100000 | 324.10 / 384.17 / 394.41 | 0.24 / 0.34 / 0.38 | 0.06 / 0.06 / 0.06 | 1118.5x | 0.052 | 2.40 / 5.58 | PASS (5/5) |

## Scaling & Parity Summary

- **Fact ID, Fact Digest & Snapshot Root Parity:** 100% matched across all scales (`5/5` facts, identical digests and `memory_snapshot_id`).
- **GeometerDB Scoped p95 growth (1x -> 100x):** **1.08x** (ADR 0002 gate: `< 2.0x` — **PASS**).
- **Legacy Full-Scan p95 growth (1x -> 100x):** **158.29x**.
- **First-run discovery fixed before recording:** An initial run using SQL `subject_id = ? OR subject_id IS NULL` with a branch range caused SQLite to scan the branch index (`15.55 ms` p95 at 100x, `42.08x` growth). Splitting `query_facts_scoped` into two O(log N) indexed seeks (`idx_facts_eavt_tenant_subject_time` + partial index `idx_facts_eavt_tenant_global_policy`) dropped 100x p95 from `15.55 ms` to **`0.34 ms`** (`1.08x` growth).

## ADR 0002 Storage Engine Fork Decision

- **Verdict:** **Keep `GDB-D1` (custom physical storage engine) DEFERRED.**
- **Reason:** Scoped composite indexes + O(1) incremental 256-bucket snapshot roots deliver `0.34 ms` p95 warm scoped reads at 100,000 unrelated tenant facts (within `0.28 ms` of bare indexed SQLite + Ed25519 signing, including full ACL evaluation, bitemporal filtering, BM25, bounded k-hop PPR, and audit-chain persistence).
- **Next measurement needed:** Re-run the identical 1x/10x/100x harness against a live PostgreSQL 17 instance with `FORCE ROW LEVEL SECURITY` and forced cold-cache trials before public launch.

## Untested Boundaries

- `sqlite_wal_local_disk_only_postgres_rls_bench_is_separate_gate`
- `single_process_interleaved_writes_not_multi_host_network_contention`
- `warm_page_cache_only_cold_disk_eviction_not_forced`
