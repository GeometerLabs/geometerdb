# GeometerDB — Master Implementation Plan

**Date:** 2026-12-10
**Status:** Public alpha (v0.1.0-alpha, Apache-2.0)
**Parent Product Banner:** Geometer Memory (`https://memory.geometer.dev/db`)
**Public Repo:** `GeometerLabs/geometerdb` (Apache-2.0)

---

## 0. Standing Rules, Empirical Discipline & Release Gates

1. **Empirically gated public alpha (`v0.1.0-alpha`):** GeometerDB is published under Apache-2.0 (`GeometerLabs/geometerdb`) with Phase 1 SQLite WAL scoped-read benchmarks (`0.34 ms` p95 at 100k unrelated facts, `1.08x` growth, `PASS (5/5)` parity), Phase 2 action preconditions + `ActionReceipt` verifier + billing credit pilot, and Phase 3 task-scoped re-validated merge verified. Live PostgreSQL 17 1x/10x/100x benchmarks and forced cold-cache trials remain tracked openly in `bench/scoped-read/RESULTS.md`.
2. **Explicit release gates required before:**
   - Publishing packages to crates.io, npm, or PyPI (`v1.0` / post-alpha release).
   - Running paid LLM/embedding API benchmarks or provisioning cloud VMs/databases (including live confidential VMs in Phase 5).
   - Registering domains or filing trademarks (`GDB-D11`).
3. **Measurement settles architecture:** Every storage optimization must be benchmarked head-to-head against a strong tuned PostgreSQL baseline running identical bitemporal, authority, permission, and receipt semantics. Never claim "faster for AI" without specifying the operation, dataset scale, cache state (warm vs. cold), concurrency, and guarantees.
4. **Counts, never grades; state untested boundaries:** Report exact test counts, p50/p95/p99 latencies, write-to-visible lag, and parity checks. Explicitly document every boundary outside offline verification (see §6).
5. **Permissive-only supply chain:** Zero AGPL, GPL, LGPL, MPL, SSPL, or BSL/BUSL dependencies (`cargo deny --offline check licenses` + automated licence gate). Explicitly banned: `graphiti-core`, `falkordblite`/FalkorDB, Neo4j, XTDB, CozoDB, SurrealDB, `pymupdf`/`fitz`, archived `kuzu`.
6. **Hardware discipline:** Single active heavy Cargo build on Apple Silicon dev machines (`cargo ... -j 4`) to prevent thermal throttling; x86/Linux CI gates remain explicitly tracked.
7. **Simplicity as a first-class requirement:** Both GeometerDB (for developers) and Geometer Memory (for non-technical teams) must remain simple to install, configure, understand, and audit—no geometry lectures or database PhDs required to get value in 5 minutes.

---

## 1. Thesis, Target Buyer & Competitive Reality

### 1.1 The Core Thesis

> **GeometerDB is a database for the facts an AI agent can rely on before taking an action — and for validating what the agent is allowed to change afterward.**

Most 2025–2026 AI databases optimize for raw vector recall speed, cheap object storage, or rapid sandbox database provisioning. GeometerDB targets a different, narrower, higher-value boundary: **the read-and-write trust boundary between enterprise records and autonomous agents acting on them.**

### 1.2 First Target Customer & Anchor Workflow

- **First buyer:** Engineering lead owning a production **billing or customer support agent** who carries the operational cost of incorrect credits, policy violations, or slow post-incident investigations.
- **Anchor question:** *"Can this support agent issue Customer X a ₹5,000 credit under the policy effective for this case?"*
- **The failure mode existing stacks miss:** Between reading the policy/account state and executing the credit tool (TOCTOU window), the customer's remaining allowance can be used, the employee's delegation can be revoked, or Finance can publish a retroactive policy correction. Even a signed receipt of the earlier read is stale at execution time unless the database emits explicit commit-time preconditions and binds the tool's conditional commit outcome back to the receipt.

### 1.3 Competitive Map & Honest Differentiation

| Competitor / Stack | What it already does well | Where GeometerDB competes (and where it does not) |
| --- | --- | --- |
| **Zep Context Lake** | Governed enterprise context with temporal graphs, source provenance, access controls, and point-in-time retrieval. Explicitly leaves tool authorization and external-action validation to the application. | Closest competitor. Do **not** position GeometerDB as merely "governed memory with history." Compete directly on the **read-to-action handoff** (preconditions + commit receipts), **epistemic write guards**, and **re-validated agent write merges**. |
| **Mem0 & AWS Bedrock AgentCore** | Easy cross-session personalization and managed agent memory. | Do **not** compete on generic chatbot recall. Buyers who only need session memory already have zero-friction options. |
| **turbopuffer & LanceDB** | High-throughput serverless vector/multimodal search on object storage (e.g., turbopuffer's published 1M-doc workload: 14 ms warm p50 / 874 ms cold p50). | Do **not** fight a generic ANN-on-S3 price war. Compete on **total time to deliver authorized, bitemporally current, non-poisoned evidence with verifiable receipts**. |
| **Databricks Lakebase (Neon) & Supabase (Turso)** | Instant serverless SQL database provisioning & branching for coding agents. | Do **not** build another branching Postgres cloud. Build **task-scoped proposed writes with re-validated merge** (checking live ACLs/policy versions when an agent commits facts). |
| **XTDB + Authzed SpiceDB** | Bitemporal SQL queries (XTDB) + ZedToken consistency-bounded authorization (SpiceDB). | **Primary DIY benchmark.** Any serious enterprise team can assemble Postgres/XTDB + SpiceDB. GeometerDB must prove simpler operations, unified bitemporal + authority + taxonomy ACL evaluation, and competitive latency against this assembled stack. |
| **Paybond & agent-custody** | Portable signed receipts binding policy, payment, and upstream authorization logs. | Signed JSON alone is not a moat. GeometerDB's edge is **selecting, scoping, keeping current, and pre-validating the underlying business evidence** that goes into the receipt. |
| **IronCore Cloaked AI** | Searchable encrypted vectors compatible with existing indexes. | For Geometer Memory's commercial **confidential retrieval** track, compete specifically on **running full policy checks, BM25/PPR, and write guards inside an attested hardware trust boundary** rather than encrypted ANN alone. |

---

## 2. How GeometerDB and Geometer Memory Fit Together

- **`geometerdb` (this repo, Apache-2.0) owns the open core engine:**
  - `geometerdb-core` — Pure deterministic domain algebra (zero I/O, zero async, zero network): epistemic planes, authority tiers, bitemporal windows, supplied taxonomy prefix cones, ACL + `act-as` delegation intersection, write/read guards, pluggable `PoisonScreener` trait + minimal `BaselinePoisonScreener`, incremental snapshot accumulator math, action preconditions, task-proposal merge rules, and canonical receipt hashing.
  - `geometerdb-verify` — Standalone zero-IO offline verifier (CLI + library + optional WASM) verifying `ContextReceipt`, `ActionReceipt`, `SnapshotManifest`, and `ErasureReceipt`.
  - `geometerdb-sql` — Bitemporal EAVT persistence for embedded SQLite (WAL) and PostgreSQL (`FORCE ROW LEVEL SECURITY`) with **scoped composite indexes**, incremental snapshot root tables, action-commit log, and task-proposal tables.
  - `geometerdb-index` — Scoped lexical BM25, compressed `AliasFst`, and synchronous `ErasedSubjects` tombstone bitmap.
  - `geometerdb-storage` — Per-subject `HKDF-SHA256` + `AES-256-GCM` envelope encryption and cryptographic key-shredding primitives.
  - `geometerdb-query` — Scoped query planner (scoped BM25 + AliasFst + bounded k-hop CSR PPR), `recall`, `prepare_action`, `commit_action_outcome`, `propose_task_writes`, `merge_task`, `forget_subject`, and bounded Visualiser neighborhood queries.
  - `geometerdb-cli` — Single developer-friendly `geometerdb` binary (`init`, `status`, `check-action`, `explain-action`, `verify`, `bench`) designed to be as approachable as `sqlite3` / `duckdb`.
- **Geometer Memory ([memory.geometer.dev/db](https://memory.geometer.dev/db)) is the complete product layered cleanly on GeometerDB:**
  - Consumes `geometerdb-*` crates directly (eliminating duplicated engine logic — see [docs.geometer.dev/memory/geometerdb/](https://docs.geometer.dev/memory/geometerdb/)).
  - Owns the **product & enterprise experience**: HTTP/gRPC server, Remote OAuth 2.1 + Streamable HTTP MCP, `geometer-memory start` & `connect` installers, Guided Setup Wizard, Simple/Technical Console UI, 5-mode Memory Visualiser & Quarantine Diff, SaaS/folder connectors, plain-English `"Draft My Setup"`, enterprise SSO/OIDC + licence enforcement, desktop installers, proprietary vector/geometric storage & indexing, curated enterprise screening rulepacks, and confidential-computing server transport.

---

## 3. Core Technical Problems Solved First

### 3.1 Full-Tenant Recall Bottleneck in the Legacy Query Planner

Profiling the legacy full-scan recall planner revealed a critical scaling defect:
1. Every `recall` call executed `query_facts(&tenant_id, ...)` **without** `subject_id` or `branch_prefix_hex` predicates, fetching *every* temporally visible fact in the entire tenant to hash `memory_snapshot_id`, and only filtered by `req.subject_id` and `branch_filter` afterward in Rust memory.
2. Every `recall` call loaded `list_entities(&tenant_id)` (all tenant entities) and `list_edges(&tenant_id, ...)` (all temporally visible tenant edges) before building the authorized CSR graph.

**Consequence:** A narrow request about one customer does `O(N_tenant)` SQL I/O, deserialization, and SHA-256 hashing proportional to completely unrelated customers in the same tenant. Fixing this cleanly—while keeping exact bitemporal replay, retroactive correction, revocation, and erasure semantics—is **Phase 1**.

### 3.2 Action-Time Precondition & Commit Contract (Closing the TOCTOU Gap)

Current `ContextReceipt` (`memory-verify/src/types.rs:101`) proves what Memory signed as returned at `(as_of, recorded_as_of)`, but does not bind the execution-time checks of the downstream business tool. Phase 2 introduces:

- **`prepare_action(ActionPrepRequest) -> ActionPrepResponse`:**
  - Runs scoped authorized recall for `(principal, delegated_subject_id, branch, action_kind, target_entity_ids)`.
  - Returns:
    - Authorized facts + source episode hashes + authority tiers,
    - Signed `ContextReceipt` (`context_receipt_hash`),
    - `acl_revision: u64` (monotonic per-tenant ACL/delegation revision counter) + `taxonomy_snapshot_id`,
    - `preconditions: Vec<ActionPrecondition>` — explicit version guards (`fact_id`, `fact_digest`, `entity_id`, `predicate`, `expected_valid_from`, `expected_recorded_at`, `external_etag_or_version` if present),
    - `valid_until_ms: i64` (short TTL window for action execution),
    - `source_enforcement_mode: ConditionalWriteSupport` (`EnforcedCas`, `AdvisoryOnly`, or `Unknown`).
- **`commit_action_outcome(ActionCommitRequest) -> ActionReceipt`:**
  - Called after the downstream system (e.g., billing ledger) attempts its conditional transaction using the preconditions (or explicitly reports that it lacks CAS/ETag support).
  - Re-checks `acl_revision` and `preconditions` inside GeometerDB, records the execution outcome (`Committed`, `AbortedStalePrecondition`, `AbortedRevokedAcl`, `AbortedExpired`, or `CommittedUnconditionalWarning`), appends to the hash-chained `audit_chain`, and signs an offline-verifiable **`ActionReceipt`** referencing `context_receipt_hash`.

### 3.3 Task-Scoped Proposed Writes & Re-Validated Merge

Instead of premature copy-on-write full-DB forks, Phase 3 adds a lightweight, exact transactional proposal layer:
- **`open_task(tenant, principal, delegated_subject, base_snapshot_id, base_acl_revision)`** → returns `task_id`.
- **`propose_write(task_id, ProposedDelta)`** → attaches a proposed fact or action delta with mandatory source provenance (`episode_sha256`, `span_start..span_end`) and authority tier (`<= Extracted` / `Opinion` — never directly mutating `world`).
- **`merge_task(task_id, reviewer_principal?) -> MergeReport`:**
  - Re-evaluates *live* permissions (`current_acl_revision` vs. `base_acl_revision`), *live* delegation status, *live* policy/entity fact versions, and epistemic Write Guard rules.
  - Routes each delta deterministically:
    - `Accepted` (still authorized, zero conflict with higher-authority facts, allowed plane),
    - `RejectedStale` (underlying policy or subject fact changed since `base_snapshot_id`),
    - `RejectedRevoked` (principal or delegated subject lost authorization while task was open),
    - `Quarantined` (conflicts with `world` or touches protected policy/financial predicates — routed straight to Quarantine Diff for human approval).

---

## 4. Phased Implementation Plan

### Phase 0 — Repository Foundation, Shared Contracts & Gates
**Goal:** Establish a clean, compilable Rust workspace in `geometerdb` that stays 100% contract-compatible with Geometer Memory and standalone offline receipt verifiers, with automated architectural gates from Day 1.

**Deliverables:**
- Workspace `Cargo.toml` (`edition = "2021"`, `rust-version = "1.85"`, `license = "Apache-2.0"`, pinned permissive crates), `deny.toml`, `Makefile`.
- Crate skeletons: `crates/geometerdb-core`, `crates/geometerdb-verify`, `crates/geometerdb-sql`, `crates/geometerdb-index`, `crates/geometerdb-storage`, `crates/geometerdb-query`, `crates/geometerdb-cli`.
- Automated gates: `scripts/check-core-purity.sh`, `scripts/check-verify-isolation.sh`, `scripts/check-open-source-boundary.sh`, `tools/licensecheck`, `tools/layercheck`, `tools/wordcheck`.
- Shared golden test vectors under `vectors/` (`context_receipt`, `action_receipt`, `erasure_receipt`, `snapshot_manifest`, `taxonomy-prefix`, `task_merge`).
- Clean standalone core types and offline receipt verifier (`geometerdb-core` and `geometerdb-verify`) with zero semantic drift against Geometer Memory's receipt envelope format.

**Exit Gate (P0):**
- `cargo test --workspace -j 4` passes with 0 warnings.
- All 5 automated gates pass with 0 violations.
- Existing `memory` receipt test vectors verify identically under `geometerdb-verify`.

---

### Phase 1 — Scoped-Read Storage, Incremental Snapshots & 1x/10x/100x Postgres Benchmark
**Goal:** Eliminate the `O(N_tenant)` full-tenant scan on narrow reads, maintain deterministic incremental snapshot digests, and run an honest head-to-head benchmark against tuned indexed PostgreSQL. **This phase decides whether GeometerDB stays on SQLite/Postgres or earns investment in a custom storage index.**

**Deliverables:**
1. **Scoped SQL Schema & Composite Indexes (`geometerdb-sql`):**
   - Add composite indexes to both SQLite and PostgreSQL (`0002_scoped_reads_and_snapshots.sql`):
     - `idx_facts_eavt_tenant_subject_time` on `(tenant_id, subject_id, erased, superseded_at, recorded_at, valid_from, valid_to)`
     - `idx_facts_eavt_tenant_branch_time` on `(tenant_id, branch_prefix_hex text_pattern_ops, erased, superseded_at, recorded_at, valid_from, valid_to)` (prefix range query `branch_prefix_hex >= $lo AND branch_prefix_hex < $hi` in SQLite/Postgres!)
     - `idx_facts_eavt_tenant_global_policy` partial index where `subject_id IS NULL AND erased = 0` (so customer-scoped reads fetch *only* that customer's facts + applicable branch policy facts, never other customers' facts!).
     - `idx_edges_tenant_src_time` and `idx_edges_tenant_dst_time` for bounded k-hop neighbor traversal.
     - `idx_entities_tenant_branch_id` for scoped entity loading.
   - Add `acl_revisions` table (`tenant_id`, `acl_revision` monotonic integer bumped atomically on every grant/revoke).
   - Add `snapshot_log` & `snapshot_buckets` tables for **incremental versioned snapshot digests**:
     - Maintain a 256-bucket (or Merkle-trie) digest accumulator keyed by `(tenant_id, bucket_id)` updated in O(1) per fact insert/supersede/erase inside the same SQL transaction.
     - Record immutable `(tenant_id, snapshot_seq, recorded_at, taxonomy_snapshot_id, root_digest)` checkpoints so live reads fetch `memory_snapshot_id` in **O(1)** (1 row read) instead of scanning & hashing every fact in the tenant.
     - Preserve exact historical `as_of` / `recorded_as_of` replay via deterministic checkpoint + delta application (plus a verified fallback parity test asserting 100% identical `memory_snapshot_id` and returned facts vs. full-scan oracle across inserts, supersedes, retroactive corrections, revocations, and crypto-erasure).
2. **Scoped Query Planner (`geometerdb-query`):**
   - Replace `all_tenant_visible_facts` in `planner.rs` with scoped SQL queries: fetch only `(subject_id = $sub OR subject_id IS NULL)` within the intersection of requested branch prefix ranges and principal's allowed branch prefix cones, filtered by `(as_of, recorded_as_of)` at the SQL index level.
   - Replace `list_entities(&tenant_id)` and full-tenant edge scans with **bounded seed-to-k-hop expansion** (seed entities from scoped facts + BM25/alias hits -> fetch authorized 1..k-hop neighbors only).
   - Maintain a **dual-mode parity test** comparing scoped planner output bit-for-bit against the legacy full-scan reference planner across random multi-tenant, multi-branch, retroactive-correction, ACL-revocation, and erasure fuzz traces.
3. **Head-to-Head Scoped-Read Benchmark Harness (`bench/scoped-read/`):**
   - **Workload:** Hold one target customer's facts, applicable branch policies, authorized result set, and query constant. Grow unrelated tenant data **1x (1,000 facts) → 10x (10,000 facts) → 100x (100,000 facts)** (and optional 1,000x stress run).
   - **Axes measured:**
     - Warm and cold p50 / p95 / p99 latency,
     - Concurrent write + ACL revocation background load (write-to-visible lag),
     - Receipt generation overhead (with vs. without signing + snapshot root),
     - 100% returned-fact & receipt-digest parity.
   - **Comparison arms:**
     1. Legacy `memory` full-scan baseline (`planner.rs:611`),
     2. `GeometerDB` scoped SQLite (WAL),
     3. `GeometerDB` scoped PostgreSQL (with `FORCE RLS` + incremental snapshot root),
     4. Hand-tuned standalone indexed PostgreSQL baseline (equivalent bitemporal + ACL + receipt work, representing a team's best DIY Postgres build).

**Exit Gate (P1 — Storage Engine Fork Decision):**
- 100% fact + receipt parity across live reads, historical replay, retroactive corrections, ACL revocations, and subject erasure.
- Target customer read p95 grows sub-linearly (flat within noise, `< 2x` variance from 1x to 100x unrelated tenant size).
- **Explicit Architectural Decision Recorded in Benchmark Ledger:**
  - *If indexed Postgres + incremental snapshot roots meets latency & cost targets:* ship GeometerDB on SQLite + Postgres and keep `GDB-D1` (custom physical storage engine) deferred.
  - *Only if snapshot maintenance or prefix/graph traversal dominates cost under concurrent writes:* open `GDB-D1` with the exact measured bottleneck as spec.

---

### Phase 2 — Action-Time Preconditions, `ActionReceipt` & Billing Credit Reference Pilot
**Goal:** Build the concrete workflow that separates GeometerDB from Zep Context Lake and generic memory tools — preventing stale/revoked agent actions and making incident reconstruction instant and verifiable.

**Deliverables:**
1. **Core Action Algebra (`geometerdb-core` & `geometerdb-verify`):**
   - Data structures & canonical JSON digests for `ActionPrepRequest`, `ActionPrecondition`, `ConditionalWriteSupport`, `ActionCommitRequest`, `ActionOutcome`, and `ActionReceipt` (`kind = "action_receipt"`).
   - Offline verification in `geometerdb-verify`: verifies `ActionReceipt` Ed25519 signature, verifies `context_receipt_hash` linkage against the paired `ContextReceipt`, verifies precondition match/mismatch status, and explicitly prints `untested_boundaries` (including when `source_enforcement_mode != EnforcedCas`).
2. **Engine Implementation (`geometerdb-sql` & `geometerdb-query`):**
   - New `action_commits` table (tenant-scoped, Postgres RLS enabled) linked into `audit_chain`.
   - `prepare_action(...)` returning authorized facts, signed `ContextReceipt`, `acl_revision`, `taxonomy_snapshot_id`, explicit `preconditions`, and `valid_until_ms`.
   - `commit_action_outcome(...)` validating `acl_revision` + `preconditions` + TTL, recording downstream CAS/ETag enforcement result (or surfacing explicit `CommittedUnconditionalWarning` when the downstream system lacks conditional writes), and returning a signed `ActionReceipt`.
3. **End-to-End Billing Credit Adjustment Pilot (`examples/billing-credit-pilot/`):**
   - Models a realistic billing ledger (supporting SQLite/Postgres conditional CAS on `account_credit_balance` & `policy_version`) + support agent workflow:
     *"Can support agent `agent_support_1` acting for `emp_asha` issue `cust_418` a ₹5,000 credit under current India Retail policy?"*
   - Replays 5 mandatory real-world scenarios:
     1. **Clean authorized credit** → preconditions match → CAS succeeds → signed `ContextReceipt` + `ActionReceipt` verified offline.
     2. **Mid-flight balance race** → another agent consumes the remaining ₹5,000 cap between `prepare_action` and tool execution → CAS fails → `AbortedStalePrecondition` recorded.
     3. **Mid-flight policy correction** → Finance lowers the cap from ₹5,000 to ₹2,500 between read and commit → `expected_policy_version` fails → credit blocked.
     4. **Mid-flight delegation revocation** → `emp_asha`'s manager revokes approval between read and commit → `acl_revision` bumped → `AbortedRevokedAcl`.
     5. **Unconditional legacy target** → downstream API has no CAS/ETag → explicit `CommittedUnconditionalWarning` surfaced in both API response and `ActionReceipt` (zero false safety claim).
   - **Incident Reconstruction CLI (`geometerdb explain-action <action_receipt_id>`):** Reconstructs in < 1 second: exact policy text effective at the time, exact customer balance seen, exact delegation overlap, whether anything changed before execution, and offline cryptographic verification status.

**Exit Gate (P2):**
- All 5 billing credit pilot scenarios pass end-to-end with offline `geometerdb-verify` checks (0 false passes, 0 silent downgrades).
- Disputed-case reconstruction runs in one command and passes offline verification.

---

### Phase 3 — Task-Scoped Proposed Writes & Re-Validated Merge
**Goal:** Complete the **read-and-write** trust loop cleanly without overbuilding full copy-on-write DB forks.

**Deliverables:**
1. **Task Proposal Tables (`geometerdb-sql`):**
   - `agent_tasks` (`tenant_id`, `task_id`, `principal_id`, `delegated_subject_id`, `base_snapshot_id`, `base_acl_revision`, `status`, `created_at`, `closed_at`).
   - `task_proposals` (`tenant_id`, `proposal_id`, `task_id`, `delta_kind`, `entity_id`, `predicate`, `value_json`, `plane`, `authority_tier`, `episode_sha256`, `span_start`, `span_end`, `disposition`, `reason_code`).
2. **Re-Validated Merge Engine (`geometerdb-core` & `geometerdb-query`):**
   - `open_task`, `propose_write`, `inspect_task`, `merge_task`.
   - Enforces the **ticket-vs-truth rule**: an agent reading a ticket saying *"customer was promised ₹5,000"* can cite that ticket (`episode_sha256`) and propose a credit or observation, **never** directly mutating `world` policy or account facts.
   - `merge_task` re-verifies live ACLs, delegation validity, and base-snapshot freshness:
     - Policy/account changed since `base_snapshot_id` → `RejectedStale` (with diff showing what changed).
     - Permission/delegation revoked while task was open → `RejectedRevoked`.
     - Conflicts with `world` or touches guarded predicates → `Quarantined` (promoted only by authorized human reviewer via one-shot Quarantine approval).
     - Uncontested allowed scratchpad/observation note with valid provenance → `Accepted`.
3. **End-to-End Task Merge Tests:**
   - Ticket-claim proposal quarantined while preserving source citation; stale-task rejection when policy changes mid-task; revoked-delegation rejection; zero silent promotion to `world`.

**Exit Gate (P3):**
- All task-proposal and re-validated-merge tests pass across SQLite and PostgreSQL RLS.
- Zero unauthorized mutations to `world` across all adversarial prompt-injection and mid-task-revocation tests.

---

### Phase 4 — Developer & Non-Technical Simplicity + Coherent Geometer Memory Product Integration
**Goal:** Make GeometerDB genuinely easy to adopt (SQLite/DuckDB ergonomics) and integrate Geometer Memory cleanly onto `geometerdb` so there is **one coherent engine and one coherent product** (documented at [docs.geometer.dev/memory/geometerdb/](https://docs.geometer.dev/memory/geometerdb/)).

**Deliverables:**
1. **Dead-Simple `geometerdb` CLI & Embedded Library Experience:**
   - Zero-config local start: `geometerdb init` creates a single `./geometer.db` file with a working 30-second sample policy + customer demo.
   - Clear, plain-English CLI verbs:
     - `geometerdb init [--demo billing-credit]`
     - `geometerdb status` (shows tables, snapshot root, privacy mode, pending reviews)
     - `geometerdb check-action --agent ... --for ... --ask "..."` (runs `prepare_action` and prints a human-readable **Allow / Block / Needs Review** summary + preconditions)
     - `geometerdb explain-action <receipt_id>` (instant disputed-case timeline)
     - `geometerdb verify <receipt.json>` (offline check with plain-English verdict + honest boundary notice)
     - `geometerdb bench scoped-read` (reproducible 1x/10x/100x benchmark)
   - Plain-English error diagnostics (every guard code like `ERR_STALE_PRECONDITION`, `ERR_DELEGATION_REVOKED`, `ERR_WORLD_WRITE_BLOCKED` explains *what happened*, *which rule blocked it*, and *how to fix or review it*).
   - Zero-dependency thin Rust / TypeScript / Python client helpers for `prepare_action`, `commit_action_outcome`, and `merge_task`.
2. **Coherent Geometer Memory Integration:**
   - Geometer Memory engine crates delegate to (or import from) `geometerdb-*` rather than maintaining forked copies of core bitemporal, ACL, snapshot, and receipt code.
   - Expose `prepare_action`, `commit_action_outcome`, and `task` workflows over HTTP, MCP tools, TypeScript/Python SDKs, and the embedded Memory Console.
   - Update Memory Console **Simple Mode** with two plain-language views:
     - **"Action Check & Receipts"** (shows *"Safe to Act?"*, what preconditions were checked, and 1-click disputed-case replay).
     - **"Proposed Changes"** (unifies `task_proposals` + Quarantine Diff so non-technical reviewers approve/reject agent proposals with side-by-side source citations).
   - Keep `https://memory.geometer.dev/db` and `https://docs.geometer.dev/memory/` aligned in plain everyday language explaining how **GeometerDB** powers **Geometer Memory** (zero jargon, zero hype, honest claims).

**Exit Gate (P4):**
- All Geometer Memory end-to-end scenarios plus Phase 1–3 scenarios (scoped read, action preconditions, task merge) pass 100% green.
- A fresh user can follow the 5-minute quickstart with zero external services and run an end-to-end check + receipt verification.

---

### Phase 5 — Parallel Confidential Retrieval Buyer Validation & Post-Alpha Hardening
**Goal:** Validate commercial confidential retrieval with a real security-blocked prospect (separate commercial wedge in Geometer Memory) and complete post-alpha hardening for `GeometerLabs/geometerdb`.

**Deliverables:**
1. **Confidential Retrieval Buyer Track (Parallel — commercial Geometer Memory track, does not block Phases 1–4):**
   - Identify a prospect who names the **forbidden observer** (cloud admin / DBA / SaaS operator), required queries (policy + BM25 + graph + write guards), and latency bar.
   - On approval for cloud spend (`GDB-D7`), run the live confidential-VM benchmark in Geometer Memory comparing `standard-vpc` vs. confidential deployment tiers (attestation time, transport overhead, scoped-read p95/p99).
2. **Post-Alpha Hardening Checklist (`v0.1.0-alpha` -> `v1.0`):**
   - Publish live PostgreSQL 17 1x/10x/100x scoped-read benchmark and forced cold-cache trial results verbatim in `bench/scoped-read/RESULTS.md` alongside the measured SQLite WAL results.
   - Maintain Phase 2 billing-credit pilot + `ActionReceipt` verifier coverage and live PostgreSQL 17 RLS CI verification.
   - Keep clean-room Apache-2.0 licence audit + open-source IP boundary gate green (`scripts/check-open-source-boundary.sh`, `cargo deny --offline check licenses`, `gitleaks`).
   - Complete trademark clearance & domain check (`GDB-D11`) before crates.io/npm/PyPI package publication.

---

## 5. Commercial Go / No-Go Criteria (Customer Validation Protocol)

Do not expand into a custom physical storage engine or heavy distributed architecture without passing this real-world demand gate:

1. **Discovery test (before writing custom integrations):** Ask prospective billing/support engineering leads for **one recent disputed agent action** and have them reconstruct it with their current tools:
   - How long did reconstruction take?
   - Could they recover the exact policy effective *and* known at that timestamp?
   - Could they tell whether the policy, balance, or permission changed between retrieval and execution?
2. **Pilot Go / No-Go Bar:**
   - **2 teams** willing to supply representative disputed cases and latency budgets,
   - **1 team** willing to pay for a scoped pilot,
   - **Head-to-head proof** that GeometerDB + Geometer Memory either **(a)** prevents stale/revoked actions their current stack permits, or **(b)** materially reduces disputed-action reconstruction time.
3. **Stop condition:** If prospects only remark *"the receipt looks nice"* without willingness to integrate commit-time checks or pay to solve stale actions / reconstruction pain, **defer further storage engine investment** and reassess positioning.

---

## 6. Threat Model & Receipt Honesty Boundaries

Every GeometerDB CLI output, SDK helper, and verifier report must keep these boundaries explicit:

| What GeometerDB **DOES** prove | What GeometerDB **DOES NOT** prove (explicitly listed in `untested_boundaries`) |
| --- | --- |
| The exact facts, authority tiers, source episode SHA-256s, taxonomy snapshot, and snapshot root that GeometerDB signed as returned for `(principal, delegated_subject, as_of, recorded_as_of)`. | Other context injected into the LLM outside GeometerDB (system prompt edits, unsanctioned tool outputs, model hallucinations ignoring returned facts). |
| The exact preconditions emitted by `prepare_action` and the outcome reported by `commit_action_outcome` (`Committed`, `AbortedStalePrecondition`, `AbortedRevokedAcl`, or `CommittedUnconditionalWarning`). | Whether a downstream system that reported `CommittedUnconditionalWarning` (no CAS/ETag) actually remained unchanged during execution. |
| Offline Ed25519 signature validity, hash-chain linkage (`context_receipt_hash` -> `action_receipt`), and active-index crypto-shredding of a subject's key. | Online ledger completeness (whether a compromised server withheld newer chain entries), signer-key revocation status, or historical wrapped keys inside immutable offline cold backups. |
| Deployment `privacy_mode` metadata slug (default `"standard-vpc"`, extensible for commercial tiers) bound into every signed receipt. | External hardware attestation evidence or confidential-computing guarantees outside GeometerDB's offline receipt signature check. |
