# Installation, Docker, and release engineering

## Prebuilt releases (`v0.1.0`)

Tagged GitHub Releases (`v0.1.0` and later) publish prebuilt standalone binaries for macOS (Apple Silicon and Intel) and Linux (`x86_64` and `aarch64`), CLI-equipped Python wheels (`geometerdb`), npm tarballs (`geometerdb` and `@geometer/geometerdb-cli-*`), a SHA-256 checksum file, and a Homebrew formula.

To build from source instead, use Rust 1.89 or newer and run `cargo install --locked --path crates/geometerdb-cli` from the repository root. To embed Rust directly, add `geometerdb` as a local path dependency pointing to `crates/geometerdb` (the workspace is not yet published to crates.io; see `GDB-D11` in [docs/Deferred.md](Deferred.md)).

## Docker (`ghcr.io/geometerlabs/geometerdb:v0.1.0`)

Pull the tagged GHCR image or build locally from the repository Dockerfile:

```sh
docker run --rm ghcr.io/geometerlabs/geometerdb:v0.1.0 demo
export GEOMETERDB_TOKEN="$(openssl rand -hex 32)"
docker run --rm -e GEOMETERDB_TOKEN -p 127.0.0.1:7432:7432 \
  ghcr.io/geometerlabs/geometerdb:v0.1.0 serve --demo --host 0.0.0.0
```

Or build locally:

```sh
docker build -t geometerdb .
docker run --rm geometerdb demo
```

Open http://127.0.0.1:7432 and enter your token. This container runs as a non-root user. For durable storage mount a writable directory at `/data` and omit `--demo`.

## `v0.1.x` compatibility and operational scope

- **Schema & receipts:** Ordered, non-breaking SQLite and PostgreSQL migrations (`v1 -> v4` and forward) and the `geometer-memory-attest/1` offline receipt format remain compatible across `v0.1.x`. Pre-1.0 Rust crate and SDK APIs may evolve across `0.x` minor releases.
- **`geometerdb serve` scope:** `geometerdb serve` speaks plain HTTP and is scoped for localhost or trusted sidecar deployment. For production network traffic, place it behind a TLS-terminating reverse proxy/ingress or embed the Rust `geometerdb` crate directly in your service.

## Migration

- Existing billing demo databases can be inspected with `--tenant tenant_acme_retail`. New sessions use `default`. The new sample uses whole US dollars. Existing data and receipts are never converted.
- SQLite stores a random signing key in `geometerdb.key` beside the database. Use a dedicated directory per trust boundary. On Unix restrict existing files with `chmod 600 geometerdb.key`. Back up keys privately. Do not commit them.
- Legacy CLI-created seeds were predictable. Retire those keys before trusting new receipts. Stop all writers, archive previous public keys and receipts as legacy evidence, and initialize a fresh database in a new, private directory. Import trusted records again and pin the new public key separately. Keep historical signatures separate from new trust decisions. Do not delete the old key or replace it on live data.
- For PostgreSQL, generate a stable 32-byte signing key with `geometerdb keygen` and set `GEOMETERDB_SIGNING_KEY_HEX` (64 hex characters). `GeometerDb::open_postgres` and the CLI fail closed when `GEOMETERDB_SIGNING_KEY_HEX` is unset so restarts cannot silently change the signer key. Use a dedicated store and a least-privileged PostgreSQL role (`memory_app`). Clear `GEOMETERDB_POSTGRES_URL` before working on local data.
- PostgreSQL TLS and pooling: GeometerDB negotiates pure-Rust `rustls` TLS according to standard `sslmode` (`disable`, `prefer` [default], `require`, `verify-ca`, `verify-full`) and `sslrootcert` URL parameters or `GEOMETERDB_POSTGRES_SSLMODE` and `GEOMETERDB_POSTGRES_CA_CERT` environment variables. Managed databases requiring TLS work out of the box; `require`, `verify-ca`, and `verify-full` never downgrade. Tune the bounded async connection pool with `GEOMETERDB_POSTGRES_MAX_CONNS` (default 16, range 1–128); broken sockets reconnect automatically and per-tenant advisory locks serialize snapshot and audit-chain writes across pooled connections and multiple app replicas.
- Key rotation and offline verification: Use `geometerdb verify --keyring keyring.json <receipt.json>` (or repeatable `--pubkey` flags, or `keyring` in `POST /v1/verify`) to verify receipts across active and retired signing keys (`gdbk_...` key IDs) and fail closed on revoked or unlisted keys.
- Treat the Studio URL and admin token as secrets. The app creates its own random credential for managed child processes. A restricted agent can search, propose and prepare advisory actions. Only an authenticated trusted adapter records external outcomes. Supplying no token to the standalone server prints a private local link. A supplied token must be 32–1024 visible ASCII characters. Tune concurrent HTTP connections with `GEOMETERDB_MAX_CONNS` (default 256; returns HTTP 503 when saturated). On `SIGINT` or `SIGTERM`, the server stops accepting and drains in-flight requests cleanly for up to 10 seconds.

## Release engineering

The Release GeometerDB workflow builds `v0.1.0` archives for macOS Apple Silicon and Intel and Linux x64 and ARM64, CLI-equipped Python wheels (`geometerdb-0.1.0-*.whl`), npm packages (`geometerdb` with `.d.mts` TypeScript declarations plus the four `@geometer/geometerdb-cli-*` native binary packages), a checksum file, a Homebrew formula, and a Docker smoke test. Version tags (`v0.1.0`, etc.) additionally publish GitHub Release assets, the tagged `ghcr.io/geometerlabs/geometerdb:v0.1.0` image, the verified platform wheels to PyPI via OIDC Trusted Publishing (`pypi` GitHub environment), and (when `NPM_TOKEN` is configured in the `npm` GitHub environment) the five npm packages with provenance attestations (`--access public --provenance`). To publish an already-tagged GitHub Release to npm afterward (for example after adding `NPM_TOKEN` or enabling npm Trusted Publishing on existing packages), run the manual `Publish npm packages` workflow (`publish-npm.yml`) with the release tag. The workflow does not publish to crates.io or a Homebrew tap.

To build locally with Python 3.11+, `wheel`, `packaging`, and `npm`, substitute your native target and platform as appropriate:

```sh
cargo build --locked --release -p geometerdb-cli
python3 scripts/build-packages.py --target aarch64-apple-darwin --binary target/release/geometerdb
bash scripts/test-packages.sh dist darwin-arm64
```

Install a matching verified wheel with `python3 -m pip install path/to/geometerdb-0.1.0-*.whl`. For Node, install both the main tarball and the matching `@geometer/geometerdb-cli-*` tarball (`geometer-geometerdb-cli-<platform>-<arch>-0.1.0.tgz`) in one `npm install` command, then run `npx --no-install geometerdb demo` inside that project. A standalone source client needs the CLI on `PATH` or `GEOMETERDB_BIN`. The Python and Node SDKs use no third-party runtime libraries.

Before a public registry release (see `GDB-D11` in [docs/Deferred.md](Deferred.md)), align the package versions to the tag, verify platform compatibility on native runners, complete trademark clearance, and configure registry credentials. Publish the four optional native npm packages under the `@geometer` scope (`@geometer/geometerdb-cli-linux-x64`, `@geometer/geometerdb-cli-linux-arm64`, `@geometer/geometerdb-cli-darwin-arm64`, `@geometer/geometerdb-cli-darwin-x64`) before publishing `geometerdb`. Use the generated formula in a Homebrew tap after the release archives are available.
