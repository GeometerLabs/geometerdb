# GeometerDB

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Release: v0.1.0-alpha](https://img.shields.io/badge/release-v0.1.0--alpha-informational.svg)](#verified-benchmarks-sqlite-wal-1x10x100x)
[![Backends: SQLite + PostgreSQL 17](https://img.shields.io/badge/backends-SQLite%20WAL%20%7C%20PostgreSQL%2017-green.svg)](#how-it-fits-alongside-your-stack)

**The verifiable, policy-aware database between your AI agents and real-world actions.**

Keep official company facts strictly separate from untrusted chats, enforce customer and branch permissions on every read, and verify that required policies still hold right before an agent's tool executes. Every decision produces a cryptographically signed receipt anyone can verify offline — on a single embedded SQLite file or your existing PostgreSQL 17 database.

```text
  Put official facts  ──▶  Agent checks before acting  ──▶  Mid-flight change? Blocked.
  (policy, cap, ACL)       (pins live preconditions)        (or flagged for review)
                                      │
                                      ▼
                       Signed receipt verified offline
```

*(Open-source engine under [Geometer Memory](https://memory.geometer.dev/db) · [Documentation](https://docs.geometer.dev/memory/geometerdb/) · [Examples & SDK Recipes](examples/README.md))*

---

## Try it in 30 seconds

### Option A: 1-command interactive demo (`< 1s`)

Watch all four acts run end-to-end (pre-action credit check, mid-flight policy drop caught, prompt-injection write quarantined, and offline receipt verification):

```bash
# With the installed binary:
geometerdb demo

# Or from source (Rust 1.85+):
cargo run --release -p geometerdb-cli -- demo

# Or via Docker (zero local Rust toolchain needed):
docker build -t geometerdb . && docker run --rm geometerdb demo
```

### Option B: Local HTTP server + visual Studio inspector

Start the local REST server with the pre-seeded billing-credit scenario and open the built-in Studio at `http://127.0.0.1:7432`:

```bash
geometerdb serve --demo
# Open http://127.0.0.1:7432 to inspect facts, permissions, quarantine, and signed receipts
```

### Option C: Plug into Claude Code, Cursor, or Claude Desktop (MCP)

Drop [`examples/mcp-config.json`](examples/mcp-config.json) into your MCP client settings:

```json
{
  "mcpServers": {
    "geometerdb": {
      "command": "geometerdb",
      "args": ["mcp", "--db", "./agent.db"]
    }
  }
}
```

---

## 10-line Code Quickstarts

Start `geometerdb serve --db ./agent.db` for the zero-dependency Python and TypeScript clients, or embed the unified Rust crate directly in-process.

### Python (zero dependencies, stdlib only)

Uses [`sdk/python/geometerdb.py`](sdk/python/geometerdb.py) (Python 3.9+):

```python
from geometerdb import GeometerDB, RequireSpec

db = GeometerDB()  # http://127.0.0.1:7432
db.put_fact("customer_418", "billing.credit_cap_inr", 5000, official=True, customer="customer_418", branch="billing")
db.allow("support_bot", branch="billing", customer="customer_418")

checked = db.check_action("support_bot", "issue_credit", customer="customer_418", branch="billing",
                          require=[RequireSpec("customer_418", "billing.credit_cap_inr", live=True)],
                          args={"amount_inr": 5000})
commit = db.commit_action(checked.prepared_action_id, "committed", ref="ledger_tx_1001")
assert db.verify(commit.receipt).ok  # Offline-verifiable signed receipt
```

### TypeScript (zero dependencies, native `fetch`)

Uses [`sdk/typescript/geometerdb.ts`](sdk/typescript/geometerdb.ts) (Node 18+, Deno, Bun):

```ts
import { GeometerDB } from "./sdk/typescript/geometerdb.ts";

const db = new GeometerDB(); // http://127.0.0.1:7432
await db.putFact({ entity: "customer_418", predicate: "billing.credit_cap_inr", value: 5000, official: true, customer: "customer_418", branch: "billing" });
await db.allow({ agent: "support_bot", branch: "billing", customer: "customer_418" });

const checked = await db.checkAction({
  agent: "support_bot", action: "issue_credit", customer: "customer_418", branch: "billing",
  require: [{ entity: "customer_418", predicate: "billing.credit_cap_inr", live: true }], args: { amount_inr: 5000 },
});
const commit = await db.commitAction({ id: checked.prepared_action_id, outcome: "committed", ref: "ledger_tx_1001" });
const report = await db.verify({ receipt: commit.receipt }); // status === "ok"
```

### Rust (embedded, in-process SQLite or PostgreSQL 17)

Uses the unified `geometerdb` crate (`crates/geometerdb`) with `geometerdb::prelude::*`:

```rust
use geometerdb::prelude::*;

let db = GeometerDb::open("./agent.db")?; // or GeometerDb::open_postgres(&pg_url)?
db.put_fact("customer_418", "billing.credit_cap_inr", json!(5000)).official().for_customer("customer_418").in_branch("billing").save()?;
db.allow("support_bot").in_branch("billing").save()?;

let checked = db.check_action("support_bot", "issue_credit").for_customer("customer_418").in_branch("billing")
    .require_live("customer_418", "billing.credit_cap_inr").args(json!({"amount_inr": 5000})).run()?;
let commit = db.commit(&checked.id).confirmed("ledger_tx_1001").args(json!({"amount_inr": 5000})).run()?;
let report = commit.verify_offline(Some(&db.verifying_key_hex()));
```

See [`examples/agent_tool_guard_recipes.md`](examples/agent_tool_guard_recipes.md) for ~15-line wrappers for OpenAI, Anthropic, LangGraph, and the Vercel AI SDK.

---

## Why developers use GeometerDB

| What it solves | What happens in practice |
| --- | --- |
| **Stops stale actions** | Pins the exact policies, balances, and approvals required for a tool call. If one changes or expires mid-flight, the action stops — or marks an already-executed write for reconciliation instead of hiding it. |
| **Blocks prompt-injection overwrites** | Official company truth stays read-only to agents. Untrusted ticket notes, PDFs, or agent writes go through a deterministic guard and wait in quarantine for human approval. |
| **Enforces org & customer permissions** | Every read is scoped to the agent's branch grants and delegated customer (`act-as`). Cross-customer leaks are rejected before facts ever leave the database. |
| **Proves what happened offline** | Every read, action check, outcome, and erasure produces an Ed25519-signed JSON receipt anyone can check offline with zero network or database access. |
| **Actually forgets a customer across all 7 tables** | One `forget` call removes a customer across facts, search text, edges, experience logs, episodes, proposals, quarantine, and prepared actions, returning a signed zero-PII erasure receipt. |

---

## How it fits alongside your stack

| Tool category | Built for |
| --- | --- |
| **PostgreSQL / SQLite** | General application tables and OLTP transactions |
| **Vector DBs** (Pinecone, Qdrant, turbopuffer) | Fast similarity search over large document collections |
| **AI Memory tools** (Mem0, Letta, Zep) | Helping assistants remember past conversations and user preferences |
| **GeometerDB** | **Trusted, permission-scoped, time-accurate facts for agents taking real actions** — runs embedded on one SQLite file or directly on your PostgreSQL 17 (`FORCE ROW LEVEL SECURITY`), with no separate graph cluster |

### When NOT to use GeometerDB

- **Everyday app CRUD:** Keep PostgreSQL or SQLite for your normal application tables — GeometerDB sits beside them at the agent action boundary.
- **Casual chat memory or public RAG:** If your assistant only needs to remember chat preferences or search public docs, simpler vector or chat-memory tools are enough. Reach for GeometerDB when a stale fact, cross-customer leak, or unchecked agent action costs real money or fails an audit.

---

## Verified Benchmarks (SQLite WAL 1x/10x/100x)

Measured on local SQLite WAL (warm page cache, 3 warmup runs + 25 timed iterations per arm, Apple Silicon macOS) holding 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) constant while scaling unrelated tenant facts from 1,000 to 100,000:

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Parity |
| --- | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 2.12 | 0.28 | 7.7x | PASS (5/5) |
| 10x | 10,000 | 28.25 | 0.24 | 118.8x | PASS (5/5) |
| 100x | 100,000 | 343.91 | 0.24 | 1,418.7x | PASS (5/5) |

- **Flat scaling:** **`0.87x`** p95 growth from 1x to 100x for GeometerDB Scoped (`0.28 ms` -> `0.24 ms`) vs. **`161.91x`** for legacy full-scan (**`1,418.7x`** speedup at 100k facts).
- **Exact parity:** `PASS (5/5)` matched fact IDs, fact digests, and snapshot roots across every scale, including full ACL evaluation, bitemporal filtering, BM25, bounded k-hop PPR, Ed25519 signing, and audit-chain persistence.
- **Untested boundaries (tracked openly in [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md)):**
  - Table numbers above were measured on local SQLite WAL with a warm page cache; forced cold-cache eviction trials and multi-host network write contention have not yet been benchmarked.
  - Live PostgreSQL 17 `FORCE ROW LEVEL SECURITY` ordered migrations (`v1 -> v3`), populated previous-release upgrade checks, tenant isolation, and full SQLite/PostgreSQL public-API parity run end-to-end in CI (`postgres:17`). Measure live PostgreSQL latency on your own host with `geometerdb bench scoped-read --postgres-url "$GEOMETERDB_POSTGRES_URL"`.

---

## Open-Source GeometerDB vs. Geometer Memory

| Capability | GeometerDB *(Apache-2.0, this repo)* | Geometer Memory *(enterprise product)* |
| --- | --- | --- |
| **Core engine** (SQLite WAL & PostgreSQL 17 RLS, bitemporal facts, ACLs, Pre-Action Checks, reconciliation, 7-table erasure, signed receipts) | Included | Built on GeometerDB |
| **Developer interfaces** (`geometerdb` CLI, local REST server + built-in Studio inspector, local stdio MCP, zero-dependency Python / TypeScript / Rust clients, offline verifier) | Included | Included + gRPC & Remote OAuth 2.1 MCP |
| **Enterprise identity & connectors** (SSO/OIDC + SCIM, SaaS & shared-folder connectors) | — | Included |
| **Non-technical operations** (5-step guided browser setup wizard, full 5-mode Memory Visualiser & Quarantine Console, Simple/Technical UI modes, desktop packaging) | — | Included |
| **Security & compliance extensions** (curated enterprise screening rulepacks, confidential-computing deployments) | — | Included |

Learn more at [memory.geometer.dev/db](https://memory.geometer.dev/db).

---

<details>
<summary><strong>Deep Architecture, Daily & Advanced CLI, and Workspace Gates</strong></summary>

### Daily CLI commands

Every command works against `--db ./agent.db` (local SQLite WAL) or `--postgres-url "$GEOMETERDB_POSTGRES_URL"` (PostgreSQL 17 with `FORCE ROW LEVEL SECURITY`):

```bash
geometerdb demo                                                    # 4-act interactive walkthrough (< 1s)
geometerdb serve --demo                                            # Local REST API + Studio UI on :7432
geometerdb mcp --db ./agent.db                                     # Local stdio MCP server for AI editors
geometerdb put --db ./agent.db customer_418 billing.cap 5000       # Store an official fact
geometerdb allow --db ./agent.db support_bot --branch billing      # Grant scoped branch access
geometerdb revoke --db ./agent.db support_bot                      # Revoke agent access (fail-closed)
geometerdb ask --db ./agent.db --agent support_bot "credit cap"    # Scoped recall + signed ContextReceipt
geometerdb propose --db ./agent.db --agent support_bot ...         # Guarded write proposal (quarantined if official/untrusted)
geometerdb forget --db ./agent.db customer_418 --reason dsar-418   # 7-table crypto-shredding + ErasureReceipt
geometerdb verify ./action_receipt.json                            # Zero-I/O offline signature & digest check
```

### Advanced CLI: Pre-Action Checks, Reconciliation, Migrations & Benchmarks

```bash
# Seed billing-credit demo and inspect schema version (`v1 -> v3` ordered migrations)
geometerdb init --db ./geometer.db --demo billing-credit
geometerdb status --db ./geometer.db

# Prepare an action with dual-scope evidence (`case` vs `exec`) and JCS argument digest
geometerdb check-action --db ./geometer.db --agent agent_support_1 --for customer_418 \
  --branch india_retail --action billing.issue_credit \
  --target customer_418 --target policy_india_credit_v1 \
  --require policy_india_credit_v1:policy.max_credit_inr \
  --require customer_418:billing.remaining_credit_inr:exec \
  --args-json '{"amount_inr":5000,"currency":"INR"}' \
  --ask "Can I issue a 5000 INR credit?"

# Commit outcome (`committed`, `aborted`, or `reconciling`) and optionally settle a timeout later
geometerdb commit-action --db ./geometer.db --id <PREPARED_ACTION_ID> --outcome committed \
  --ref ledger_tx_1001 --args-json '{"amount_inr":5000,"currency":"INR"}' --out ./action_receipt.json
geometerdb reconcile-action --db ./geometer.db --id <PREPARED_ACTION_ID> --outcome committed \
  --ref ledger_tx_1001 --connector-id billing_ledger_webhook --executed-at 1700000011200

# Reconstruct the action timeline (including superseding receipts) and reproduce benchmarks
geometerdb explain-action --db ./geometer.db <ACTION_RECEIPT_ID>
geometerdb bench scoped-read --scales 1,10,100
geometerdb bench scoped-read --scales 1,10,100 --postgres-url "$GEOMETERDB_POSTGRES_URL"
```

### Workspace crates & architecture

| Crate | Role |
| --- | --- |
| `crates/geometerdb` | Unified ergonomic Rust facade (`geometerdb::prelude::*`), fluent builders, auto-managed signing keys |
| `crates/geometerdb-core` | Pure-Rust domain model: bitemporal EAVT facts, taxonomy prefix cones, ACL + `act-as` delegation, epistemic guards, O(1) incremental 256-bucket snapshot digests, Ed25519 receipts |
| `crates/geometerdb-verify` | Standalone zero-I/O offline verifier (Rust + WASM-ready) |
| `crates/geometerdb-storage` | Local cryptographic envelope and per-subject `AES-256-GCM` key-shredding primitives |
| `crates/geometerdb-sql` | Interchangeable SQLite WAL and PostgreSQL 17 (`FORCE ROW LEVEL SECURITY`) stores with ordered `v1 -> v3` migrations |
| `crates/geometerdb-index` | Restart-hydrated BM25 lexical index and bounded k-hop Personalized PageRank |
| `crates/geometerdb-query` | Low-level `GeometerDb` engine for scoped recall, durable `prepare_action` / `commit_action` / `reconcile_action`, task proposals, and 7-table erasure |
| `crates/geometerdb-cli` | `geometerdb` binary: `demo`, `serve` (REST + Studio), `mcp`, daily & advanced commands, and `bench` |

### Empirical discipline & automated gates

1. **Measured, not assumed:** Storage decisions follow the 1x/10x/100x scoped-read benchmark ([ADR 0002](docs/adr/README.md)).
2. **Honest receipt boundaries:** A receipt proves what GeometerDB signed as returned or recorded. It does *not* prove what else entered the agent's prompt, online ledger completeness, signer-key revocation, or erasure of cold offline backups.
3. **Permissive-only dependencies & 6/6 workspace gates:** Zero AGPL/GPL/LGPL/MPL/SSPL/BSL dependencies ([deny.toml](deny.toml)), verified alongside `purity`, `isolation`, `layers`, `licences`, `words`, and `boundary` gates.

</details>

---

## Documentation Map

- [GeometerDB Docs](https://docs.geometer.dev/memory/geometerdb/) — Hosted quickstart, CLI, SDKs, and architecture guides.
- [Geometer Memory Product Overview](https://memory.geometer.dev/db) — Plain-English overview and enterprise layer.
- [Examples & Tool-Guard Recipes](examples/README.md) — Runnable Python & TypeScript agents, MCP config, and OpenAI / Anthropic / LangGraph / Vercel AI SDK wrappers.
- [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md) — Full 1x/10x/100x benchmark ledger and open PostgreSQL/cold-cache tracking.
- [docs/plan.md](docs/plan.md) — Full phased implementation plan, architecture, and benchmark methodology.
- [docs/Deferred.md](docs/Deferred.md) — Intentionally deferred capabilities (`GDB-D1`–`GDB-D11`) with revisit conditions.
- [docs/adr/README.md](docs/adr/README.md) — Architecture Decision Records (`0001`–`0003`).
- [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [LICENSE](LICENSE)
