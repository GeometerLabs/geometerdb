# Changelog

All notable changes to GeometerDB are documented in this file.

## [v0.1.0] - 2026-12-18

Initial Apache-2.0 release of GeometerDB: a Rust-native bitemporal agent memory engine, scoped fact recall, guarded action preconditions, and offline-verifiable Ed25519 receipts.

### Core Engine
- **Bitemporal EAVT facts & taxonomy prefix cones:** Transaction-time and valid-time fact versioning with deterministic taxonomy prefix-cone scoping and epistemic write/read separation (`world` vs. untrusted proposals).
- **ACL & `act-as` delegation:** Role, branch, subject, and sensitivity enforcement with `act-as` delegation intersection and instant revocation checks.
- **Scoped recall:** Authorization-first scoped reads combining restart-hydrated BM25 lexical search with bounded k-hop Personalized PageRank (PPR).
- **O(1) incremental snapshots:** 256-bucket incremental snapshot digests maintained per tenant without full-table rescans.
- **7-table cryptographic erasure:** Per-subject `HKDF-SHA256` + `AES-256-GCM` envelope encryption, key-shredding across all 7 tables, and synchronous `ErasedSubjects` tombstone enforcement.

### Action Safety & Typed Rules
- **Typed rule comparisons:** Structured `Rule` preconditions (`<=`, `<`, `>=`, `>`, `==`, `!=`) evaluated over pinned fact versions and typed action arguments.
- **Durable action lifecycle:** Persistent `prepared_actions` records, `recheck_action` freshness checks (`acl_revision` and pinned fact digests), `reject_replay` protection, and atomic `commit_action` / `reconcile_action` outcome recording with honest `ConditionalWriteSupport` reporting (`advisory_only` vs. conditional adapter enforcement).
- **Task-scoped proposals & quarantine:** Untrusted agent notes and candidate writes stay isolated in review quarantine until `merge_task` re-validates permissions and policies.

### Production Storage, Security & Operations
- **PostgreSQL TLS & bounded async pool:** Pure-Rust `rustls` TLS negotiation (`sslmode=disable|prefer|require|verify-ca|verify-full`, `sslrootcert` / `GEOMETERDB_POSTGRES_CA_CERT`; no downgrade for `require`/`verify-ca`/`verify-full`), bounded async connection pooling (`GEOMETERDB_POSTGRES_MAX_CONNS`, default 16, range 1–128) with automatic reconnect, and per-tenant advisory locks serializing snapshot and audit-chain writes.
- **Ordered SQL migrations & RLS:** Ordered `v1 -> v4` SQLite WAL and PostgreSQL migrations with `ENABLE`/`FORCE ROW LEVEL SECURITY` and least-privilege `memory_app` grants on PostgreSQL.
- **Multi-replica freshness:** O(|delta|) incremental BM25 and erasure catch-up across replicas via `v4` schema tracking.
- **Signing key hygiene & rotation:** Fail-closed `GEOMETERDB_SIGNING_KEY_HEX` requirement for PostgreSQL, `geometerdb keygen`, and `TrustedKeyRing` active/retired/revoked offline receipt verification (`geometerdb verify --keyring`, `POST /v1/verify`).
- **Hardened local HTTP server & scoped MCP:** `geometerdb serve` enforces bounded concurrent connections (`GEOMETERDB_MAX_CONNS`, default 256, HTTP 503 on saturation) and clean `SIGINT`/`SIGTERM` draining (up to 10s). `geometerdb mcp` defaults to a scoped 3-tool profile (search, advisory check, propose) with administrative operations isolated behind `--admin`.
- **Packaging & SDKs:** Zero-dependency Python (`geometerdb`) and TypeScript/Node (`geometerdb` + `@geometer/geometerdb-cli-*`) SDKs, prebuilt GitHub Release binaries/wheels/npm tarballs, and `ghcr.io/geometerlabs/geometerdb:v0.1.0` container image.

### Verified Benchmarks (1x / 10x / 100x Scoped Read)
Measured holding 1 target customer (5 authorized facts) constant while scaling unrelated tenant facts from 1,000 to 100,000 (warm cache / shared buffers, Apple Silicon macOS, full multi-replica freshness checks, Ed25519 signing, and audit-chain persistence enabled; full ledger and untested boundaries in [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md)):
- **SQLite WAL:** `0.26 ms` p95 at 100k facts (`0.79x` p95 growth from 1k to 100k; `1,746.8x` faster than full-scan), `PASS (5/5)` exact parity.
- **PostgreSQL 16.15 TLS (`sslmode=verify-full`, `FORCE ROW LEVEL SECURITY`, pooled):** `3.18 ms` p95 at 100k facts (`1.01x` p95 growth from 1k to 100k; `166.0x` faster than full-scan), `PASS (5/5)` exact parity.

### `v0.1.x` Compatibility & Operational Scope
- **SQL migrations:** Ordered, non-breaking SQLite and PostgreSQL schema migrations are maintained forward from `v0.1.0` across `v0.1.x`.
- **Offline receipts:** The `geometer-memory-attest/1` receipt envelope and offline verification format remain stable across `v0.1.x`.
- **Pre-1.0 API notice:** Rust crate APIs, HTTP endpoints, and SDK ergonomics may evolve across `0.x` minor releases; breaking changes will be called out explicitly in release notes.
- **`geometerdb serve` operational scope:** `geometerdb serve` is designed as a localhost/sidecar HTTP service speaking plain HTTP on loopback by default. For network-exposed production deployments, terminate TLS and access controls at a reverse proxy/ingress in front of the sidecar, or embed the Rust `geometerdb` crate directly in your application.
