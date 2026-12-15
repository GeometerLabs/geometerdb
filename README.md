# GeometerDB

**Give AI agents memory they can safely act on.**

Keep business rules separate from chat. Check what an agent can see and whether an action fits those rules. Get a signed record of what happened.

[Try a credit in your browser](https://memory.geometer.dev/db/#playground) · [Install locally](#install-locally) · [Examples](examples/README.md) · [Apache-2.0](LICENSE)

```text
A support agent requests a $5,000 credit.
  ✓ The agent has permission and the current limit is $5,000.
    Finance lowers the limit to $2,000 before billing writes.
  ✗ The billing tool rejects the old policy version. Credit issued $0.
  ✓ GeometerDB records the refusal and signs a receipt.
```

Open [the standalone playground](crates/geometerdb-cli/src/playground.html) from a checkout for a browser simulation. Studio runs the real engine with a simulated billing ledger. Neither requires an LLM, a payment account or a cloud API key.

## Install locally

From a checkout with Rust 1.89 or newer, run the following. The first build can take a few minutes.

```sh
cargo install --locked --path crates/geometerdb-cli
geometerdb demo
geometerdb test --template support
geometerdb serve --demo
```

Open the private Studio link printed in your terminal. Choose **Lower the cap**, run the check and verify the signed receipt. Then try **Skip the recheck**. The older tool posts the credit, so the record needs review. Stop the server with Ctrl+C. Demo data disappears on exit.

[Distribution and Docker](docs/distribution.md) · [Write your own safety tests](examples/safety.md) · [Documentation](https://docs.geometer.dev/memory/geometerdb/)

## Guard a tool

With the CLI installed, run `python3 examples/python_agent.py` or `node --experimental-strip-types examples/ts_agent.ts`. Both start a private local process and discard the database when closed. For persistent storage pass a database path to `local`.

### Python

From a source checkout use `PYTHONPATH=sdk/python` or install the client with `python3 -m pip install ./sdk/python`.

```python
from geometerdb import GeometerDB, GeometerDBError

with GeometerDB.local() as db:
    db.set("refund_limit", 5000)
    db.allow("support_bot")

    @db.guard(agent="support_bot", require="amount <= refund_limit")
    def refund(amount):
        return "simulated_transaction_1"

    try:
        refund(5001)
    except GeometerDBError as error:
        print(error)  # RULE_DENIED before refund runs
    print(refund(2500).verdict)
```

### JavaScript and TypeScript

```js
import { GeometerDB } from "./sdk/typescript/geometerdb.mjs";

const db = await GeometerDB.local();
try {
  await db.set("refund_limit", 5000);
  await db.allow({ agent: "support_bot" });
  const refund = db.guard(
    { agent: "support_bot", action: "refund", require: "amount <= refund_limit" },
    () => "simulated_transaction_1",
  );
  console.log((await refund({ amount: 2500 })).verdict);
} finally {
  await db.close();
}
```

### Embedded Rust

```sh
cargo run -p geometerdb --example quickstart
cargo run -p geometerdb --example stale_policy_guard
```

Use the [Rust facade](crates/geometerdb/examples/quickstart.rs) for SQLite or PostgreSQL 17. Python and TypeScript use the HTTP service. Keep the trusted wrapper in your application and expose only its narrow tool to the agent.

**What the check covers.** A required fact pins a version. A comparison rule checks a value. The wrappers compare typed arguments, then recheck freshness before dispatch. The simple examples use advisory mode, so success carries a warning. Only the external tool can check the relevant versions atomically as it writes. Use [a conditional adapter](examples/agent_tool_guard_recipes.md) for real side effects. Never retry a payment just because the response timed out.

## Use your own facts

```sh
geometerdb put customer_418 billing.cap 5000 --branch billing
geometerdb allow support_bot --branch billing
geometerdb ask --agent support_bot "credit cap"
geometerdb status
```

This branch-wide example stores an unscoped policy. For a private customer record, add `--customer customer_418` on the write and `--for customer_418` on the grant and read. All commands default to tenant `default` and local file `./geometer.db` unless PostgreSQL is configured.

Start from a **new** local path with the `support`, `ecommerce`, `hr` or `finance` template. Import trusted facts only. The importer validates the file before writing, then saves rows individually. Existing matching facts can be superseded. Access grants stay unchanged.

```sh
geometerdb init --template support --db support.db
geometerdb import examples/customers.csv --dry-run
geometerdb import examples/customers.csv --db support.db
geometerdb import examples/policies.json --db support.db
geometerdb serve --db support.db
```

Use **View as agent** to compare access, **History & links** to explore earlier values and relationships, and **Quarantine** to review proposed changes. Keeping a note records a reference and leaves untrusted text in the review queue.

## Connect an agent

Copy [the MCP configuration](examples/mcp-config.json) to try the disposable dataset. For your own data, use `geometerdb mcp --db support.db --agent support_bot`. The default profile binds one identity and exposes scoped search, advisory checks and proposals. The optional `--admin` profile can grant access, directly change official records and erase data. Reserve it for trusted operators.

The HTTP server binds to loopback. Treat its private Studio URL like a password. For scripted access set `GEOMETERDB_TOKEN` to a random admin secret with at least 32 characters and pass the same value as the client’s `token`. Set a distinct `GEOMETERDB_AGENT_TOKEN` and `--agent` for restricted access. Keep the server on a trusted interface. See [key migration and authentication](docs/distribution.md).

## Where it fits

Keep your application database and search stack. Use GeometerDB alongside them when a stale approval, wrong customer or disputed tool call matters. A receipt authenticates the signed record when verified with a trusted public key. It cannot independently establish what happened in another system or everything the model saw.

GeometerDB includes the engine, local Studio, SDKs, CLI, local MCP, templates and safety checks. [Geometer Memory](https://memory.geometer.dev/) adds team identity, enterprise connectors, guided onboarding, operational administration and confidential deployment options.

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
