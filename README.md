# GeometerDB

**Give AI agents memory they can safely act on.**

Keep business rules separate from chat. Check what an agent can see and whether an action fits those rules. Get a signed record of what happened.

[Try a credit in your browser](https://memory.geometer.dev/db/#playground) · [Install locally](#install-locally) · [Examples](examples/README.md) · [Changelog](CHANGELOG.md) · [Apache-2.0](LICENSE)

```text
A support agent requests a $5,000 credit.
  ✓ The agent has permission and the current limit is $5,000.
    Finance lowers the limit to $2,000 before billing writes.
  ✗ The billing tool rejects the old policy version. Credit issued $0.
  ✓ GeometerDB records the refusal and signs a receipt.
```

Open [the standalone playground](crates/geometerdb-cli/src/playground.html) from a checkout for a browser simulation. Studio runs the real engine with a simulated billing ledger. Neither requires an LLM, a payment account or a cloud API key.

## Install locally

Install the prebuilt CLI and SDK from [PyPI](https://pypi.org/project/geometerdb/), [npm](https://www.npmjs.com/package/geometerdb), a `v0.1.0` [GitHub Release](https://github.com/GeometerLabs/geometerdb/releases/tag/v0.1.0) archive (macOS Apple Silicon/Intel and Linux x64/ARM64), the container image, or build from source with Rust 1.89+:

```sh
# Python (bundles the native geometerdb binary)
pip install geometerdb

# Node.js / TypeScript (bundles the native geometerdb binary)
npm install geometerdb

# Container image (no local toolchain required)
docker run --rm ghcr.io/geometerlabs/geometerdb:v0.1.0 demo

# Run the demo, safety test suite, and local Studio
geometerdb demo
geometerdb test --template support
geometerdb serve --demo
```

Open the private Studio link printed in your terminal. Choose **Lower the cap**, run the check and verify the signed receipt. Then try **Skip the recheck**. The older tool posts the credit, so the record needs review. Stop the server with Ctrl+C. Demo data disappears on exit.

[Distribution and Docker](docs/distribution.md) · [Changelog (`v0.1.0`)](CHANGELOG.md) · [Write your own safety tests](examples/safety.md) · [Documentation](https://docs.geometer.dev/memory/geometerdb/)

## Guard a tool

With the CLI installed, run `python3 examples/python_agent.py` or `node --experimental-strip-types examples/ts_agent.ts`. Both start a private local process and discard the database when closed. For persistent storage pass a database path to `local`.

### Python

Install with `pip install geometerdb` (or from a source checkout with `PYTHONPATH=sdk/python`).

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

Install with `npm install geometerdb` (or import `./sdk/typescript/geometerdb.mjs` from a source checkout).

```js
import { GeometerDB } from "geometerdb";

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

The HTTP server (`geometerdb serve`) binds to loopback and speaks plain HTTP. It is scoped for localhost and trusted sidecar deployments: treat its private Studio URL like a password, set `GEOMETERDB_TOKEN` to a random admin secret (32+ characters) for scripted access, and set a distinct `GEOMETERDB_AGENT_TOKEN` with `--agent` for restricted access. For network-exposed production workloads, place it behind a TLS-terminating reverse proxy or embed the Rust `geometerdb` crate directly. See [distribution, compatibility, and key management](docs/distribution.md).

**`v0.1.x` compatibility:** Ordered, non-breaking SQLite and PostgreSQL schema migrations (`v1 -> v4` and forward) and the `geometer-memory-attest/1` offline receipt format remain stable across `v0.1.x`; pre-1.0 Rust and SDK APIs may evolve between minor releases (tracked in [CHANGELOG.md](CHANGELOG.md)).

## Where it fits

Keep your application database and search stack. Use GeometerDB alongside them when a stale approval, wrong customer or disputed tool call matters. A receipt authenticates the signed record when verified with a trusted public key. It cannot independently establish what happened in another system or everything the model saw.

GeometerDB includes the engine, local Studio, SDKs, CLI, local MCP, templates and safety checks. [Geometer Memory](https://memory.geometer.dev/) adds team identity, enterprise connectors, guided onboarding, operational administration and confidential deployment options.

## Verified Benchmarks (1x / 10x / 100x)

Measured holding 1 target customer (3 customer facts + 2 India Retail branch policy facts = 5 authorized facts) constant while scaling unrelated tenant facts from 1,000 to 100,000 (warm cache / shared buffers, 3 warmup runs + 25 timed iterations per arm, Apple Silicon macOS, full multi-replica freshness checks enabled):

### SQLite WAL (local disk)

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Write-to-Visible p50 (ms) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 2.47 | 0.33 | 7.4x | 0.57 | PASS (5/5) |
| 10x | 10,000 | 31.34 | 0.34 | 92.3x | 0.57 | PASS (5/5) |
| 100x | 100,000 | 458.75 | 0.26 | 1,746.8x | 2.33 | PASS (5/5) |

### PostgreSQL TLS (`sslmode=verify-full`, `FORCE ROW LEVEL SECURITY`, pooled)

| Scale | Unrelated Facts | Legacy Full-Scan p95 (ms) | GeometerDB Scoped p95 (ms) | Speedup (p95) | Write-to-Visible p50 (ms) | Parity |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1x | 1,000 | 7.20 | 3.16 | 2.3x | 4.92 | PASS (5/5) |
| 10x | 10,000 | 64.23 | 4.51 | 14.2x | 5.26 | PASS (5/5) |
| 100x | 100,000 | 528.64 | 3.18 | 166.0x | 6.12 | PASS (5/5) |

- **Flat scaling on both backends:** **`0.79x`** p95 growth on SQLite WAL (`0.33 ms` -> `0.26 ms`, **`1,746.8x`** faster at 100k facts) and **`1.01x`** p95 growth on PostgreSQL TLS with `FORCE ROW LEVEL SECURITY` (`3.16 ms` -> `3.18 ms`, **`166.0x`** faster at 100k facts).
- **Exact parity:** `PASS (5/5)` matched fact IDs, fact digests, and snapshot roots across every scale on both backends, including full ACL evaluation, bitemporal filtering, BM25, bounded k-hop PPR, Ed25519 signing, and audit-chain persistence.
- **PostgreSQL production readiness:** Supports pure-Rust `rustls` TLS (`sslmode=disable|prefer|require|verify-ca|verify-full`, `sslrootcert` / `GEOMETERDB_POSTGRES_CA_CERT`), bounded async connection pooling (`GEOMETERDB_POSTGRES_MAX_CONNS`) with automatic reconnect, per-tenant advisory locks, incremental cross-replica BM25/erasure freshness (`v4` migrations), fail-closed `GEOMETERDB_SIGNING_KEY_HEX` (`geometerdb keygen`), and `TrustedKeyRing` active/retired/revoked offline verification (`geometerdb verify --keyring`).
- **Untested boundaries (tracked openly in [bench/scoped-read/RESULTS.md](bench/scoped-read/RESULTS.md)):**
  - Warm page cache / shared buffers on localhost; forced cold-cache disk eviction and multi-host WAN write contention have not yet been benchmarked. Measure live PostgreSQL latency on your own host with `geometerdb bench scoped-read --postgres-url "$GEOMETERDB_POSTGRES_URL"`.

---

### Workspace crates & architecture

| Crate | Role |
| --- | --- |
| `crates/geometerdb` | Unified ergonomic Rust facade (`geometerdb::prelude::*`), fluent builders, auto-managed signing keys |
| `crates/geometerdb-core` | Pure-Rust domain model: bitemporal EAVT facts, taxonomy prefix cones, ACL + `act-as` delegation, epistemic guards, O(1) incremental 256-bucket snapshot digests, Ed25519 receipts |
| `crates/geometerdb-verify` | Standalone zero-I/O offline verifier (Rust + WASM-ready) |
| `crates/geometerdb-storage` | Local cryptographic envelope and per-subject `AES-256-GCM` key-shredding primitives |
| `crates/geometerdb-sql` | Interchangeable SQLite WAL and PostgreSQL (`FORCE ROW LEVEL SECURITY`, `rustls` TLS, pooled) stores with ordered `v1 -> v4` migrations |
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
- [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [LICENSE](LICENSE)
