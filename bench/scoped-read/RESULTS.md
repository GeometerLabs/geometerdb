# GeometerDB Scoped-Read Benchmark Results

**Date:** 2026-12-10 (Release-readiness verification)
**Reproduce:**
```bash
cargo run --release -j 4 -p geometerdb-cli -- bench scoped-read --scales 1,10,100 --base-facts 1000 --iterations 25
# Or against a live PostgreSQL 17 instance with FORCE ROW LEVEL SECURITY:
cargo run --release -j 4 -p geometerdb-cli -- bench scoped-read --scales 1,10,100 --postgres-url "$GEOMETERDB_POSTGRES_URL"
```

- **Backend:** SQLite WAL (local disk tempfile, Apple Silicon macOS)
- **Cache state:** warm (3 warmup runs per arm)
- **Parameters:** `base_facts = 1000`, `iterations = 25` per arm
- **Workload:** 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) held constant while scaling unrelated tenant customers/facts from 1,000 to 100,000.

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Parity |
| --- | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 2.12 | 0.28 | 7.7x | PASS (5/5) |
| 10x | 10,000 | 28.25 | 0.24 | 118.8x | PASS (5/5) |
| 100x | 100,000 | 343.91 | 0.24 | 1,418.7x | PASS (5/5) |

## Scaling, Parity & Workspace Verification

- **Fact ID, Fact Digest & Snapshot Root Parity:** 100% matched across all scales (`PASS (5/5)` facts, identical digests and `memory_snapshot_id`).
- **GeometerDB Scoped p95 growth (1x -> 100x):** **`0.87x`** (ADR 0002 gate: `< 2.0x` — **PASS**).
- **Legacy Full-Scan p95 growth (1x -> 100x):** **`161.91x`**.
- **Workspace verification:** `116` passing Rust tests (`14`-scenario billing credit pilot + SQLite/PostgreSQL `backend_parity` suite including populated `efdcebc` previous-release `v1 -> v3` upgrade test + core/verify/sql/index/storage tests) and `6/6` automated workspace gates (`purity`, `isolation`, `layers`, `licences`, `words`, `boundary`).
- **First-run discovery fixed before recording:** An initial run using SQL `subject_id = ? OR subject_id IS NULL` with a branch range caused SQLite to scan the branch index (`15.55 ms` p95 at 100x, `42.08x` growth). Splitting `query_facts_scoped` into two O(log N) indexed seeks (`idx_facts_eavt_tenant_subject_time` + partial index `idx_facts_eavt_tenant_global_policy`) dropped 100x p95 from `15.55 ms` to **`0.24 ms`** (`0.87x` growth).

## ADR 0002 Storage Engine Fork Decision

- **Verdict:** **Keep `GDB-D1` (custom physical storage engine) DEFERRED.**
- **Reason:** Scoped composite indexes + O(1) incremental 256-bucket snapshot roots deliver **`0.24 ms`** p95 warm scoped reads at 100,000 unrelated tenant facts (`0.87x` growth from 1x to 100x, **`1,418.7x`** faster than legacy full-scan), including full ACL evaluation, bitemporal filtering, BM25, bounded k-hop PPR, Ed25519 signing, and audit-chain persistence.
- **PostgreSQL 17 status:** Live PostgreSQL 17 `FORCE ROW LEVEL SECURITY` ordered migrations (`v1 -> v3`), populated previous-release (`efdcebc`) upgrade checks, tenant isolation, and full SQLite/PostgreSQL public-API parity run end-to-end in CI (`postgres:17`). Latency on a target PostgreSQL host can be measured directly using `geometerdb bench scoped-read --postgres-url <url>`.

## Untested Boundaries

- `sqlite_wal_local_disk_only_postgres_rls_bench_is_separate_gate`
- `single_process_interleaved_writes_not_multi_host_network_contention`
- `warm_page_cache_only_cold_disk_eviction_not_forced`
