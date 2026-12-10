# ADR 0001 — GeometerDB Scope, Open-Core IP Boundary, and Geometer Memory Architecture

**Date:** 2026-12-10
**Status:** Accepted — Public alpha (v0.1.0-alpha, Apache-2.0)

## Context

GeometerDB is the open-source, embeddable database engine (`GeometerLabs/geometerdb`, Apache-2.0) under the **Geometer Memory** product banner ([memory.geometer.dev/db](https://memory.geometer.dev/db)). Its storage performance, action-verification guarantees, and open-source IP boundaries are empirically measured and enforced by automated workspace gates.

## Decision

1. **Single product banner, explicit Open-Core IP Boundary:**
   - **GeometerDB (`geometerdb`, Apache-2.0, strictly permissive-only dependencies — zero AGPL/GPL/LGPL/MPL/SSPL/BSL):**
     - `geometerdb-core`: pure deterministic domain kernel (epistemic planes, 5-tier authority lattice, bitemporal windows, supplied taxonomy prefix cones, ACL + `act-as` delegation intersection, Write/Read Guards, pluggable `PoisonScreener` trait + minimal `BaselinePoisonScreener`, incremental 256-bucket snapshot accumulator, action preconditions, task-proposal merge rules, and canonical receipt signing/hashing).
     - `geometerdb-verify`: standalone zero-I/O offline & WASM verifier for `ContextReceipt`, `ActionReceipt`, `SnapshotManifest`, `ErasureReceipt`, `TermsAcceptanceReceipt`, and receipt hash chains.
     - `geometerdb-storage`: standard per-subject `HKDF-SHA256` + `AES-256-GCM` envelope encryption and cryptographic key-shredding primitives.
     - `geometerdb-sql`: 16 tenant-scoped bitemporal EAVT, snapshot, action-commit, and task-proposal tables for SQLite (WAL) and PostgreSQL (`FORCE ROW LEVEL SECURITY`).
     - `geometerdb-index`: pure-Rust Okapi BM25 lexical index, compressed `AliasFst`, atomic `ErasedSubjects` tombstone mask, and lean `MultiTenantIndex`.
     - `geometerdb-query`: Phase 1 scoped recall planner (indexed SQL + scoped BM25 + AliasFst + bounded k-hop CSR PPR), Phase 2 action preconditions & commit receipts, Phase 3 task-scoped proposed writes & re-validated merge, two-stage cryptographic erasure, ACL-fenced visualiser neighborhood queries, and embedded `GeometerDb` facade.
     - `geometerdb-cli`: developer-friendly `geometerdb` binary (`init`, `status`, `check-action`, `explain-action`, `verify`, `bench scoped-read`).
   - **Geometer Memory (commercial & enterprise product layered cleanly on GeometerDB):**
     - HTTP/gRPC & Remote OAuth 2.1 MCP server, SSO/OIDC + SCIM, SaaS & folder connectors, Guided Setup Wizard, embedded 5-mode Visualiser & Quarantine Console, desktop installers, proprietary geometric/vector storage & indexing engines, confidential-computing / zero-knowledge privacy tiers, and curated enterprise threat/secret screening rulepacks (plugged in via `PoisonScreener`).
2. **Automated Open-Source IP Boundary Gate:**
   - `scripts/check-open-source-boundary.sh` (wired into `make gates`) enforces zero leakage of proprietary engine internals, commercial confidential-computing formats, or internal workspace paths into `geometerdb`.
3. **No premature custom physical storage engine:**
   - GeometerDB starts on embedded SQLite (WAL) and PostgreSQL (`FORCE ROW LEVEL SECURITY`) plus incremental snapshot digests and bounded graph/lexical indexing.
   - A custom physical storage format (`GDB-D1`) or S3 object-storage tiering (`GDB-D2`) is explicitly gated behind Phase 1's 1x/10x/100x scoped-read benchmark and real pilot cold-data evidence.
4. **Empirically gated public release discipline:**
   - `GeometerLabs/geometerdb` publishes as `v0.1.0-alpha` (Apache-2.0) once Phase 1 scoped-read SQLite WAL benchmarks, Phase 2 (`prepare_action` / `commit_action_outcome` + `ActionReceipt` verifier + billing credit pilot), Phase 3 task-scoped merge, and clean-room licence/boundary scans pass, while tracking live PostgreSQL 17 benchmarks, cold-cache trials, and trademark clearance (`GDB-D11`) openly in `bench/scoped-read/RESULTS.md` and `docs/Deferred.md`.
5. **Zero duplicate open-core logic:**
   - Geometer Memory consumes `geometerdb-*` crates directly via workspace/git dependencies so bitemporal algebra, ACL evaluation, Write Guard, scoped reads, action preconditions, task merge, and receipt verification have **one single source of truth**.

## Consequences

- Developers can embed or run `geometerdb` locally with zero lock-in, inspect the exact verification and query logic, plug in custom `PoisonScreener` rulepacks, and benchmark it honestly against Postgres.
- Non-technical and enterprise teams continue adopting **Geometer Memory** through one simple product story ([memory.geometer.dev/db](https://memory.geometer.dev/db), [docs.geometer.dev/memory/geometerdb/](https://docs.geometer.dev/memory/geometerdb/)) without brand confusion.
- Open-source and proprietary boundaries remain enforced automatically on every change.
