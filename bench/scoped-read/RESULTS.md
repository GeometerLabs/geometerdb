# GeometerDB Scoped-Read Benchmark Results

**Date:** 2026-12-17 (Production-hardening verification — PostgreSQL TLS + pooling + v4 incremental freshness)
**Reproduce:**
```bash
cargo run --release -j 4 -p geometerdb-cli -- bench scoped-read --scales 1,10,100 --base-facts 1000 --iterations 25
# Or against a live PostgreSQL instance with FORCE ROW LEVEL SECURITY and TLS (verify-full):
cargo run --release -j 4 -p geometerdb-cli -- bench scoped-read --scales 1,10,100 --postgres-url "$GEOMETERDB_POSTGRES_URL"
```

## 1. Local SQLite WAL (1x / 10x / 100x)

- **Backend:** SQLite WAL (local disk tempfile, Apple Silicon macOS, all unrelated facts hydrated in BM25 + live multi-replica freshness check on every read)
- **Cache state:** warm (3 warmup runs + 25 timed iterations per arm)
- **Workload:** 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) held constant while scaling unrelated tenant customers/facts from 1,000 to 100,000.

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Write-to-Visible p50 / p95 (ms) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 2.47 | 0.33 | 7.4x | 0.57 / 0.75 | PASS (5/5) |
| 10x | 10,000 | 31.34 | 0.34 | 92.3x | 0.57 / 1.10 | PASS (5/5) |
| 100x | 100,000 | 458.75 | 0.26 | 1,746.8x | 2.33 / 4.45 | PASS (5/5) |

- **GeometerDB Scoped p95 growth (1x -> 100x):** **`0.79x`** (ADR 0002 gate: `< 2.0x` — **PASS**).
- **Legacy Full-Scan p95 growth (1x -> 100x):** **`185.79x`**.

## 2. Live PostgreSQL TLS (`sslmode=verify-full`, `FORCE ROW LEVEL SECURITY`) (1x / 10x / 100x)

- **Backend:** PostgreSQL 16.15 (localhost TCP over TLS 1.3 `sslmode=verify-full` with custom CA cert, `hostssl`-enforced, `FORCE ROW LEVEL SECURITY`, least-privilege `memory_app` role, pooled `SyncPostgresStore`)
- **Cache state:** warm shared buffers (3 warmup runs + 25 timed iterations per arm)
- **Workload:** Identical 5-fact target customer workload scaling unrelated tenant facts from 1,000 to 100,000.

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Write-to-Visible p50 / p95 (ms) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 7.20 | 3.16 | 2.3x | 4.92 / 5.38 | PASS (5/5) |
| 10x | 10,000 | 64.23 | 4.51 | 14.2x | 5.26 / 8.29 | PASS (5/5) |
| 100x | 100,000 | 528.64 | 3.18 | 166.0x | 6.12 / 8.17 | PASS (5/5) |

- **GeometerDB Scoped p95 growth (1x -> 100x):** **`1.01x`** (ADR 0002 gate: `< 2.0x` — **PASS**).
- **Legacy Full-Scan p95 growth (1x -> 100x):** **`73.47x`**.
- **Query-planner discovery fixed during measurement:** Before `ANALYZE`, PostgreSQL selected `idx_facts_eavt_tenant_branch_time` and filtered out 99,996 rows on subject-scoped queries (`39.28 ms` p95 at 100x). Adding the v4 partial index `idx_facts_eavt_tenant_subject_active` (`WHERE subject_id IS NOT NULL AND erased = FALSE AND superseded_at = 9007199254740991`) and matching it with literal predicates dropped 100x PostgreSQL TLS p95 from `39.28 ms` to **`3.18 ms`** (`1.01x` growth).

## Scaling, Parity & Workspace Verification

- **Fact ID, Fact Digest & Snapshot Root Parity:** 100% matched across all scales (`PASS (5/5)` facts, identical digests and `memory_snapshot_id`) on both SQLite WAL and live PostgreSQL TLS.
- **ADR 0002 Storage Engine Fork Decision:** **Keep `GDB-D1` (custom physical storage engine) DEFERRED.** Both SQLite WAL (`0.26 ms` p95, `0.79x` growth) and live PostgreSQL TLS with `FORCE ROW LEVEL SECURITY` (`3.18 ms` p95, `1.01x` growth) stay flat at 100,000 unrelated tenant facts.
- **Multi-replica & pool verification:** Cross-replica BM25/erasure freshness (`O(|delta|)` incremental sync via v4 partial indexes) and 8-thread / 4-tenant concurrent pooled PostgreSQL RLS isolation pass end-to-end against live TLS PostgreSQL, alongside ordered `efdcebc (v1) -> v4` upgrade checks.

## Untested Boundaries

- `warm_cache_and_shared_buffers_only_cold_disk_eviction_not_forced`
- `localhost_tls_loopback_not_multi_host_wan_write_contention`
