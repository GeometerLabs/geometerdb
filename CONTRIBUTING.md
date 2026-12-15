# Contributing to GeometerDB

Thank you for your interest in contributing to **GeometerDB**. GeometerDB is open-source under the [Apache License, Version 2.0](LICENSE).

## Pull Request Workflow

1. Fork the repository and create a focused branch from `main`.
2. Keep changes small, well-tested, and aligned with the crate layering in [docs/adr/0001-geometerdb-scope-and-memory-boundary.md](docs/adr/0001-geometerdb-scope-and-memory-boundary.md).
3. Run the local test suite and all automated workspace gates before opening a pull request.
4. Open a pull request describing the motivation, design trade-offs, and verification output.

### Licensing & Contributions (No Separate CLA)

GeometerDB does not require a separate Contributor License Agreement (CLA). Under **Section 5 of the Apache License, Version 2.0**, any contribution intentionally submitted for inclusion is licensed under Apache-2.0. Adding a `Signed-off-by:` trailer (`git commit -s`) is welcome but not required.

## Permissive-Only Dependency Policy

GeometerDB enforces a strict permissive-only supply chain via [deny.toml](deny.toml) and `tools/licensecheck/licensecheck.py`:

- **Allowed licences:** `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `BSL-1.0` (Boost), `CC0-1.0`, `Unicode-3.0`, `Unicode-DFS-2016`, `Unlicense`, `0BSD`, `MIT-0`.
- **Disallowed licences:** `AGPL`, `GPL`, `LGPL`, `MPL`, `SSPL`, `BUSL` / Business Source License.
- Pin exact crate versions in the root [Cargo.toml](Cargo.toml) (`wildcards = "deny"` in `deny.toml`).

## Crate Boundaries & Coding Standards

- **`geometerdb-core`** must remain pure and deterministic: zero filesystem I/O, zero network/SQL/async runtime dependencies, zero wall-clock or OS-randomness calls (enforced by `scripts/check-core-purity.sh`).
- **`geometerdb-verify`** must remain standalone and zero-I/O so it can run as a small CLI, library, or WASM verifier with zero dependency on `geometerdb-core` or storage/SQL crates (enforced by `scripts/check-verify-isolation.sh`).
- **Strict crate DAG** (enforced by `tools/layercheck/layercheck.py`):
  `geometerdb-verify` / `geometerdb-core` -> `geometerdb-storage`, `geometerdb-sql`, `geometerdb-index` -> `geometerdb-query` -> `geometerdb-cli`.
- **Empirical claims only:** Documentation, CLI messages, and comments must avoid unmeasured marketing claims or hype phrases (enforced by `tools/wordcheck/wordcheck.py`) and must keep open-source boundaries clean (enforced by `scripts/check-open-source-boundary.sh`).
- **Measure performance changes:** Any query or storage optimization should include reproducible measurements via `make bench-scoped` and parity checks.

## Running Tests and Gates Locally

Requires Rust `1.89+` and Python 3.

```bash
# Run the full workspace test suite (defaults to CARGO_JOBS=4)
make test

# Run all 6 automated workspace gates:
#   purity, isolation, layers, licences, words, boundary
make gates

# Run the 14-scenario billing credit pilot integration test
make pilot

# Run the reproducible 1x / 10x / 100x scoped-read benchmark (SQLite WAL)
make bench-scoped
```

To run the live PostgreSQL 17 Row-Level Security integration test locally:

```bash
psql "$GEOMETERDB_TEST_POSTGRES_URL" -v ON_ERROR_STOP=1 -f crates/geometerdb-sql/migrations/0001_init_postgres_rls.sql
GEOMETERDB_TEST_POSTGRES_URL=postgres://postgres:postgres@localhost:5432/geometerdb_test \
  cargo test -p geometerdb-sql postgres_rls_integration -- --nocapture
```

## Security Issues

If you discover a security vulnerability, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## A first contribution

Add a small policy case to [examples/safety.json](examples/safety.json), a template in
`starters.rs`, or an adapter that demonstrates a conditional write. Include a passing
case and one refused case. Use synthetic records and show whether the target actually
changed. Run `cargo build -p geometerdb-cli && scripts/test-clients.sh` for SDK changes.
Regenerate ESM with `node scripts/build-sdk.mjs` after editing the TypeScript client.
