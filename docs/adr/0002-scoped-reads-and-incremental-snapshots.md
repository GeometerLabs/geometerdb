# ADR 0002 — Scoped-Read Storage, Incremental Snapshot Digests, and the Postgres Benchmark Gate

**Date:** 2026-12-10
**Status:** Accepted — Public alpha (v0.1.0-alpha, Apache-2.0)

## Context

Profiling the legacy full-scan query planner identified two `O(N_tenant)` bottlenecks on every `recall` call:
1. Full-tenant fact fetch (`all_tenant_visible_facts`) across the *entire tenant* (unfiltered by `subject_id` or `branch_prefix_hex`) to compute `memory_snapshot_id`, applying subject and branch filters only afterward in Rust memory.
2. Full-tenant `list_entities(&tenant_id)` (every entity in the tenant) and full-tenant edge scans before constructing the authorized subgraph.

As unrelated customer records in a tenant grow by 10x–100x, a narrow single-customer lookup performs linear work across unrelated customers.

## Decision

1. **Push selective predicates into indexed SQL reads:**
   - Add composite indexes in SQLite and PostgreSQL for `(tenant_id, subject_id, erased, superseded_at, recorded_at, valid_from, valid_to)`, `(tenant_id, branch_prefix_hex, erased, superseded_at, recorded_at, valid_from, valid_to)` (using `text_pattern_ops` on Postgres and prefix-range bounds `>= lo AND < hi`), and a partial index on global branch policy rows (`subject_id IS NULL AND erased = 0`).
   - A subject-scoped read queries *only* `(subject_id = $target OR subject_id IS NULL)` intersected with the principal's allowed branch prefix cones and the requested bitemporal window.
   - Replace full-tenant `list_entities` and edge scans with bounded seed-to-k-hop entity/edge fetches constrained to authorized prefixes.
2. **Maintain incremental versioned snapshot digests:**
   - Stop hashing all active facts in a tenant on every read.
   - Maintain an O(1)-read, O(1)-update bucketed Merkle accumulator (`snapshot_buckets` + `snapshot_log`, 256 deterministic buckets keyed by `fact_id` hash prefix) updated transactionally on every `insert_fact`, `supersede_fact`, and `forget_subject`.
   - Maintain a monotonic per-tenant `acl_revisions` counter bumped on every ACL grant or revocation.
   - Preserve exact historical replay (`as_of`, `recorded_as_of`), retroactive corrections, and erasure by storing periodic immutable snapshot checkpoints and replaying only bounded deltas from the nearest prior checkpoint.
   - Enforce a **strict dual-mode parity test** asserting 100% bit-for-bit agreement on returned facts and snapshot digests between the scoped+incremental path and a full-scan reference oracle across randomized mutation traces.
3. **Mandate a head-to-head Postgres benchmark before any custom storage engine work:**
   - Hold one customer's facts, applicable policies, and expected results fixed; grow unrelated tenant data 1x → 10x → 100x under concurrent writes and ACL revocations.
   - Measure warm & cold p50/p95/p99 latency, write-to-visible lag, receipt generation overhead, and 100% fact parity against a strong hand-tuned indexed PostgreSQL baseline.
   - Stay on SQLite + PostgreSQL if indexed Postgres + incremental snapshot roots meets latency/cost bars; open `GDB-D1` (specialized storage index) *only* if benchmark data proves snapshot maintenance or graph traversal is the bottleneck.

## Consequences

- Single-customer reads become independent of unrelated tenant growth.
- Live receipt generation drops from `O(N_tenant)` hashing to `O(1)` root lookup + `O(K_returned)` fact digests.
- Historical replay remains deterministic and verifiable, with explicit parity tests guarding against subtle retroactive-correction bugs.
