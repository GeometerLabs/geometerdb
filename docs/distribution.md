# Local installation and release checks

Use Rust 1.89 or newer. Run `cargo install --locked --path crates/geometerdb-cli` from the repository root. To embed Rust, add `geometerdb` as a local path dependency pointing to `crates/geometerdb`. The workspace is not published to crates.io.

## Docker

```sh
docker build -t geometerdb .
docker run --rm geometerdb demo
export GEOMETERDB_TOKEN="$(openssl rand -hex 32)"
docker run --rm -e GEOMETERDB_TOKEN -p 127.0.0.1:7432:7432 geometerdb serve --demo --host 0.0.0.0
```

Open http://127.0.0.1:7432 and enter your token. This container runs as a non-root user. For durable storage mount a writable directory at /data and omit `--demo`. The service speaks plain HTTP. Keep it local.

## Migration

- Existing billing demo databases can be inspected with `--tenant tenant_acme_retail`. New sessions use `default`. The new sample uses whole US dollars. Existing data and receipts are never converted.
- SQLite stores a random signing key in `geometerdb.key` beside the database. Use a dedicated directory per trust boundary. On Unix restrict existing files with `chmod 600 geometerdb.key`. Back up keys privately. Do not commit them.
- Legacy CLI-created seeds were predictable. Retire those keys before trusting new receipts. Stop all writers, archive previous public keys and receipts as legacy evidence, and initialize a fresh database in a new, private directory. Import trusted records again and pin the new public key separately. Keep historical signatures separate from new trust decisions. Do not delete the old key or replace it on live data.
- For PostgreSQL, generate a stable 32-byte signing key with `geometerdb keygen` and set `GEOMETERDB_SIGNING_KEY_HEX` (64 hex characters). `GeometerDb::open_postgres` and the CLI fail closed when `GEOMETERDB_SIGNING_KEY_HEX` is unset so restarts cannot silently change the signer key. Use a dedicated store and a least-privileged PostgreSQL role (`memory_app`). Clear `GEOMETERDB_POSTGRES_URL` before working on local data.
- PostgreSQL TLS and pooling: GeometerDB negotiates pure-Rust `rustls` TLS according to standard `sslmode` (`disable`, `prefer` [default], `require`, `verify-ca`, `verify-full`) and `sslrootcert` URL parameters or `GEOMETERDB_POSTGRES_SSLMODE` and `GEOMETERDB_POSTGRES_CA_CERT` environment variables. Managed databases requiring TLS work out of the box; `require`, `verify-ca`, and `verify-full` never downgrade. Tune the bounded async connection pool with `GEOMETERDB_POSTGRES_MAX_CONNS` (default 16, range 1–128); broken sockets reconnect automatically and per-tenant advisory locks serialize snapshot and audit-chain writes across pooled connections and multiple app replicas.
- Key rotation and offline verification: Use `geometerdb verify --keyring keyring.json <receipt.json>` (or repeatable `--pubkey` flags, or `keyring` in `POST /v1/verify`) to verify receipts across active and retired signing keys (`gdbk_...` key IDs) and fail closed on revoked or unlisted keys.
- Treat the Studio URL and admin token as secrets. The app creates its own random credential for managed child processes. A restricted agent can search, propose and prepare advisory actions. Only an authenticated trusted adapter records external outcomes. Supplying no token to the standalone server prints a private local link. A supplied token must be 32–1024 visible ASCII characters. Tune concurrent HTTP connections with `GEOMETERDB_MAX_CONNS` (default 256; returns HTTP 503 when saturated). On `SIGINT` or `SIGTERM`, the server stops accepting and drains in-flight requests cleanly for up to 10 seconds.

## Release engineering

The manual Release GeometerDB workflow builds archives for macOS Apple Silicon and Intel and Linux x64 and ARM64, CLI-equipped wheels, npm packages (with `.d.mts` TypeScript declarations), a checksum file, a Homebrew formula and a Docker smoke test. Version tags additionally publish GitHub release assets and a tagged GHCR image. The workflow does not publish to npm, PyPI, crates.io or a Homebrew tap.

To build locally with Python 3.11+, wheel, packaging and npm, substitute your native target and platform as appropriate.

```sh
cargo build --locked --release -p geometerdb-cli
python3 scripts/build-packages.py --target aarch64-apple-darwin --binary target/release/geometerdb
bash scripts/test-packages.sh dist darwin-arm64
```

Install a matching verified wheel with `python3 -m pip install path/to/file.whl`. For Node, install both the main and matching native tarballs in one npm install command. Use `npx --no-install geometerdb demo` inside that project. A standalone source client needs the CLI on PATH or `GEOMETERDB_BIN`. The Python and Node SDKs use no third-party runtime libraries.

Before a public registry release, align the package versions to the tag, verify platform compatibility on native runners, reserve the names and configure registry credentials. Publish the four optional native npm packages before the client. Use the generated formula in a Homebrew tap after the archives are available.
