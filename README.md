# GeometerDB

**GeometerDB is a verifiable, policy-aware database for AI agents — built to store and serve the facts an agent can safely rely on before taking a real-world action, and to prove afterward why it acted.**

> **Status (`v0.1.0-alpha`, Apache-2.0):** Embedded SQLite WAL and live PostgreSQL 17 (`FORCE ROW LEVEL SECURITY`) backends behind one `GeometerDb` API with ordered versioned migrations (`v1 -> v3`), `6/6` automated workspace gates (`purity`, `isolation`, `layers`, `licences`, `words`, `boundary`), 14-scenario billing credit pilot + SQLite/PostgreSQL backend parity suite, and measured SQLite WAL 1x/10x/100x scoped-read benchmark (`0.34 ms` p95 at 100,000 unrelated facts, `1.08x` growth, `PASS (5/5)` parity). Live PostgreSQL 17 1x/10x/100x benchmarks and forced cold-cache trials are tracked openly in [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md).

*(GeometerDB is the open-source database engine under [Geometer Memory](https://memory.geometer.dev/db) — see the [GeometerDB documentation](https://docs.geometer.dev/memory/geometerdb/).)*

---

## Why GeometerDB exists

Traditional databases (like PostgreSQL) store your company's records, and vector databases help AI search documents. Neither was built for the moment an AI agent actually **does something** — like issuing a refund, approving a credit, or updating a customer account.

Between the moment an agent reads a policy and the moment it takes an action, things go wrong:

- A customer chat or uploaded PDF tries to slip a fake rule into the AI's memory.
- A policy, account balance, or employee approval changes mid-flight.
- Something goes wrong a week later and nobody can prove what rule was active or what the agent was allowed to see.

**GeometerDB** sits at that trust boundary. It keeps official company facts strictly separated from untrusted chats and documents, enforces your real org-chart permissions on every read, hands the agent the exact conditions that must still hold when its tool executes, and produces a tamper-evident receipt anyone can verify offline.

---

## A concrete example

Suppose a support agent asks:

> *"Can I issue this customer a ₹5,000 credit under current policy?"*

With GeometerDB:

1. **Before acting**, the database returns only the facts that apply to *that* customer, *that* branch, and *that* agent's exact permissions — plus a checklist of what must still be true when the billing tool runs (policy version, remaining credit cap, and active manager approval).
2. **At execution time**, if Finance changed the policy, the credit balance was already spent, or the approval was revoked seconds earlier, the action stops instead of going through on stale data.
3. **When the agent writes back** (for example, noting a promise from a support ticket), it submits a cited proposal rather than silently overwriting company truth.
4. **Afterward**, if anyone disputes the credit, one lookup reconstructs the exact policy, balance, permissions, and outcome — backed by a cryptographically signed receipt.

---

## How it fits alongside existing databases

| Database type | Built for |
| --- | --- |
| **PostgreSQL / SQLite** | General application data and transactions |
| **Vector DBs** (Pinecone, Qdrant, turbopuffer) | Fast similarity search over large document sets |
| **AI Memory tools** (Mem0, Letta, Zep) | Helping assistants remember past conversations and context |
| **GeometerDB** | **Trusted, permission-scoped, time-accurate facts for agents taking real actions** — runs embedded (SQLite) or on top of your existing PostgreSQL, with no separate graph cluster required |

### What it is *not*

- **Not a replacement for PostgreSQL** for everyday application tables — it works directly with PostgreSQL (`FORCE ROW LEVEL SECURITY`) or locally as a single SQLite file.
- **Not a general chatbot memory or RAG search engine** — if you only need a chatbot to remember preferences or search docs, simpler tools are plenty. GeometerDB is for workflows where a stale fact, leaked record, or bad agent action costs real money or fails an audit.

---

## What is open in GeometerDB vs. Geometer Memory

| Layer | What it includes | Home |
| --- | --- | --- |
| **GeometerDB** *(open-source engine, Apache-2.0)* | Embeddable Rust/SQLite/PostgreSQL (`SyncPostgresStore` + `FORCE ROW LEVEL SECURITY`) engine with ordered versioned migrations (`v1 -> v3`): bitemporal EAVT facts, supplied taxonomy prefix cones, ACL + `act-as` delegation intersection, epistemic write/read guards, scoped reads with automatic restart BM25 hydration, O(1) incremental 256-bucket snapshot digests, 7-table subject erasure & per-subject `AES-256-GCM` crypto-shredding, durable `prepare_action` / idempotent `commit_action_outcome` / `reconcile_action` (`RequiredEvidence`, `args_digest`, `AwaitingReconciliation`, server vs. trusted-connector `ClockSource`) & `ActionReceipt`, task-scoped proposed writes & re-validated merge, standalone zero-I/O offline verifier (`geometerdb-verify`), and CLI (`geometerdb`). | `GeometerLabs/geometerdb` *(this repo)* |
| **Geometer Memory** *(complete enterprise product)* | Built on GeometerDB: HTTP/gRPC & Remote OAuth 2.1 MCP server, SSO/OIDC + SCIM, SaaS & folder connectors, guided browser setup wizard, 5-mode private Memory Visualiser & Quarantine Console, Simple/Technical UI modes, desktop packaging, curated enterprise screening rulepacks, and confidential-computing deployments. | [memory.geometer.dev/db](https://memory.geometer.dev/db) |

---

## Verified Measured Numbers (Scoped-Read Benchmark & Gates)

Measured on local SQLite WAL (warm cache, 3 warmup runs + 25 timed iterations per arm, Apple Silicon macOS) while holding 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) constant and scaling unrelated tenant facts from 1,000 to 100,000:

| Scale | Unrelated Facts | Legacy Full-Scan p50 / p95 / p99 (ms) | GeometerDB Scoped p50 / p95 / p99 (ms) | Direct Indexed SQLite + Receipt p50 / p95 / p99 (ms) | Speedup (p95) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 2.13 / 2.43 / 2.52 | 0.27 / 0.32 / 0.36 | 0.06 / 0.06 / 0.07 | 7.6x | PASS (5/5) |
| 10x | 10,000 | 27.47 / 28.39 / 28.64 | 0.24 / 0.32 / 0.33 | 0.06 / 0.06 / 0.06 | 88.9x | PASS (5/5) |
| 100x | 100,000 | 324.10 / 384.17 / 394.41 | 0.24 / 0.34 / 0.38 | 0.06 / 0.06 / 0.06 | 1,118.5x | PASS (5/5) |

- **p95 scaling (1x -> 100x):** **`1.08x`** for GeometerDB Scoped vs. **`158.29x`** for legacy full-scan (`PASS (5/5)` exact fact ID, digest, and snapshot root parity at every scale).
- **Ed25519 receipt signing overhead:** `0.052–0.053 ms` p50; write-to-visible lag `0.49–2.40 ms` p50 (`0.54–5.58 ms` p95).
- **Verification suite:** full workspace unit/integration tests, 14-scenario billing credit pilot, SQLite/PostgreSQL end-to-end backend parity tests, PostgreSQL `v0.1.0-alpha -> v3` upgrade verification in CI, and `6/6` automated workspace gates (`purity`, `isolation`, `layers`, `licences`, `words`, `boundary`).
- **Untested boundaries (tracked in [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md)):**
  - Table numbers above were measured on local-disk SQLite WAL; run `geometerdb bench scoped-read --postgres-url <URL>` to measure live PostgreSQL 17 RLS scaling on your target host (PostgreSQL 17 RLS isolation and full public-API backend parity are verified in CI).
  - Warm page cache only; forced cold-disk eviction trials have not yet been run.
  - Single-process interleaved writes; multi-host network write contention has not yet been benchmarked.

---

## 5-Minute Quickstart (SQLite or PostgreSQL)

Requires Rust `1.85+`. Every CLI command accepts `--db <path>` (local SQLite WAL, default `./geometer.db`) or `--postgres-url <URL>` (or `GEOMETERDB_POSTGRES_URL`).

```bash
# 1. Initialize a local SQLite database with the billing-credit example
cargo run --release -p geometerdb-cli -- init \
  --db ./geometer.db \
  --demo billing-credit

# 2. Prepare an action with mandatory evidence checks and bound arguments
#    (prints `Prepared Action ID: prep_...` — no intermediate temp file required)
cargo run --release -p geometerdb-cli -- check-action \
  --db ./geometer.db \
  --agent agent_support_1 \
  --for customer_418 \
  --branch india_retail \
  --action billing.issue_credit \
  --target customer_418 \
  --target policy_india_credit_v1 \
  --require policy_india_credit_v1:policy.max_credit_inr \
  --require customer_418:billing.remaining_credit_inr:exec \
  --args-json '{"amount_inr":5000,"currency":"INR"}' \
  --ask "Can I issue a 5000 INR credit?"

# 3. Record the downstream outcome by prepared action ID (`committed`, `aborted`, or `reconciling`).
#    For delayed webhooks from a trusted connector, pass `--connector-id <id> --executed-at <unix_ms>`
#    so execution time is recorded distinctly from server `received_at_ms`.
cargo run --release -p geometerdb-cli -- commit-action \
  --db ./geometer.db \
  --id <prepared_action_id> \
  --outcome committed \
  --ref ledger_tx_1001 \
  --args-json '{"amount_inr":5000,"currency":"INR"}' \
  --out ./action_receipt.json

# 3b. If an action timed out (`--outcome reconciling`), settle it later with a superseding receipt
#     while preserving both the initial AwaitingReconciliation and final resolution receipts:
# cargo run --release -p geometerdb-cli -- reconcile-action \
#   --db ./geometer.db \
#   --id <prepared_action_id> \
#   --outcome committed \
#   --ref ledger_tx_1001 \
#   --connector-id billing_ledger_webhook \
#   --executed-at 1700000011200 \
#   --out ./reconciled_receipt.json

# 4. Reconstruct the action timeline (shows all related receipts when reconciled)
cargo run --release -p geometerdb-cli -- explain-action \
  --db ./geometer.db \
  <action_receipt_id>

# 5. Verify the signed ActionReceipt offline using geometerdb-verify
cargo run --release -p geometerdb-cli -- verify ./action_receipt.json

# 6. Reproduce the 1x / 10x / 100x scoped-read benchmark (SQLite WAL or live PostgreSQL RLS)
cargo run --release -p geometerdb-cli -- bench scoped-read --scales 1,10,100
# cargo run --release -p geometerdb-cli -- bench scoped-read --scales 1,10 --postgres-url "$GEOMETERDB_POSTGRES_URL"
```

---

## Embedded Rust API (SQLite & PostgreSQL)

`GeometerDb` exposes the same API over SQLite WAL (`open_sqlite`), in-memory SQLite (`open_in_memory`), and PostgreSQL with `FORCE ROW LEVEL SECURITY` (`open_postgres`). Ordered versioned migrations (`v1 -> v3`, tracked in `schema_migrations` for both SQLite and PostgreSQL; inspectable via `db.schema_version()` and `geometerdb status`) upgrade previous-release databases in place, and startup automatically hydrates the in-memory BM25 index and erased-subject mask from persisted rows so lexical recall works across restarts without manual re-indexing.

```rust
use geometerdb_core::action::{
    compute_args_digest, ClockSource, ConditionalWriteSupport, ExternalOutcome, RequiredEvidence,
    ValidityScope,
};
use geometerdb_query::{ActionCommitRequest, ActionPrepRequest, GeometerDb, RecallRequest};
use serde_json::json;

// Open durable SQLite WAL (or use `GeometerDb::open_postgres(&pg_url, signing_key)`).
let db = GeometerDb::open_sqlite(std::path::Path::new("./geometer.db"), signing_key)?;

let args = json!({ "amount_inr": 5000, "currency": "INR" });
let mut recall = RecallRequest::action_grade("credit policy billing allowance", now_ms);
recall.subject_id = Some("customer_418".into());
recall.branch_id = Some("india_retail".into());

// 1. Prepare action: fails closed if required evidence is missing or unauthorized.
let prep = db.prepare_action(
    &principal,
    &ActionPrepRequest {
        recall,
        action_kind: "billing.issue_credit".into(),
        target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
        ttl_ms: 60_000,
        source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
        required_evidence: vec![
            RequiredEvidence {
                entity_id: "policy_india_credit_v1".into(),
                predicate: "policy.max_credit_inr".into(),
                validity_scope: ValidityScope::ExecutionTime,
                min_authority: None,
            },
        ],
        args_json: Some(args.clone()),
        idempotency_key: Some("credit-req-418-q4".into()),
        case_as_of: None,
    },
)?;

// 2. Execute downstream tool with prep.preconditions (e.g., ETag/version CAS), then commit by ID.
//    Retries with the same prepared_action_id return the exact same receipt (idempotent).
//    If a downstream write committed after a local precondition expired, GeometerDB records
//    `ActionOutcome::AwaitingReconciliation` instead of falsely claiming it was blocked — settle
//    later with `db.reconcile_action(...)` while preserving both receipts in the audit chain.
let commit = db.commit_action(
    &ActionCommitRequest {
        tenant_id: "tenant_acme_retail".into(),
        prepared_action_id: prep.prepared_action_id,
        external_outcome: ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("ledger_tx_1001".into()),
        },
        committed_at_ms: now_ms + 1_500,
        received_at_ms: Some(now_ms + 1_500),
        executed_at_ms: None,
        clock_source: Some(ClockSource::ServerClock),
        args_digest: Some(compute_args_digest(&args)?),
        principal_id: None,
        delegated_subject_id: None,
    },
)?;

// 3. Cryptographic subject erasure scrubs all 7 subject-bearing tables (facts_eavt,
//    associative_edges, experience_log, episodes, task_proposals, quarantine, prepared_actions)
//    and persists a signed zero-PII ErasureReceipt.
let erasure_receipt = db.forget_subject(&admin_principal, "customer_418", "dsar-418", now_ms + 5_000)?;
```

---

## Design & Empirical Discipline

1. **Decisions are settled by measurement, not spec assertion.** We do not build a new physical storage format unless our 1x/10x/100x scoped-read benchmark proves indexed SQLite/PostgreSQL + incremental snapshot digests cannot meet latency and cost budgets.
2. **Honesty about receipt boundaries.** A receipt proves what GeometerDB signed as returned or recorded. It does *not* prove what else entered the agent's system prompt, online ledger completeness, signer-key revocation, or erasure of cold offline backups containing historical keys.
3. **Permissive-only dependencies.** Zero AGPL, GPL, LGPL, MPL, SSPL, or BSL/BUSL dependencies (enforced via [deny.toml](deny.toml)).

---

## Documentation Map

- [GeometerDB Docs](https://docs.geometer.dev/memory/geometerdb/) — Hosted documentation and guides under Geometer Memory.
- [Geometer Memory Product Overview](https://memory.geometer.dev/db) — How GeometerDB powers Geometer Memory.
- [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md) — Full 1x/10x/100x scoped-read benchmark ledger and open Postgres/cold-cache tracking.
- [docs/plan.md](docs/plan.md) — Full phased implementation plan (Phases 0–5), architecture, benchmark methodology, and go/no-go gates.
- [docs/Deferred.md](docs/Deferred.md) — Every intentionally deferred capability (`GDB-D1`–`GDB-D11`) with exact revisit conditions.
- [docs/adr/README.md](docs/adr/README.md) — Architecture Decision Records (`0001`–`0003`).
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution guidelines, permissive-only dependency rules, and local test/gate commands.
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure policy, security scope, and explicit receipt boundaries.
- [LICENSE](LICENSE) — Apache License, Version 2.0.
