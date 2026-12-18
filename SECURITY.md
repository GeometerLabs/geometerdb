# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Instead, send a report to **security@geometer.dev** with:

- The affected crate(s) and version or commit SHA.
- A clear description of the issue and the security boundary violated.
- Minimal reproduction steps, proof-of-concept test case, or sample receipt JSON.
- Any suggested mitigation or patch, if available.

We aim to acknowledge reports within **48 hours** and provide an initial triage assessment within **5 business days**. We support coordinated disclosure and will credit reporters who wish to be acknowledged once a fix is released.

## Supported Versions

| Version | Supported |
| --- | --- |
| `v0.1.x` (`v0.1.0` / `main`) | Yes (security fixes) |

## Security Scope

The following mechanisms in GeometerDB are in scope for security reports:

1. **Receipt signing, canonicalization, key rotation, and offline verification** (`geometerdb-core`, `geometerdb-verify`):
   - Ed25519 signature validation, RFC 8785 JCS canonicalization, envelope hashing, hash-chain linkage (`context_receipt_hash` -> `ActionReceipt`), cross-receipt consistency checks, fail-closed `GEOMETERDB_SIGNING_KEY_HEX` handling, and `TrustedKeyRing` active/retired/revoked key verification (`geometerdb keygen`, `geometerdb verify --keyring`).
2. **SQL, PostgreSQL TLS verification, and Row-Level Security (RLS) tenant isolation** (`geometerdb-sql`):
   - Pure-Rust `rustls` PostgreSQL TLS verification (`sslmode=require|verify-ca|verify-full`, `sslrootcert` / `GEOMETERDB_POSTGRES_CA_CERT` with no downgrade), transaction-local tenant binding (`set_config('memory.tenant_id', $1, true)`), `ENABLE`/`FORCE ROW LEVEL SECURITY` policies, least-privilege grants for `memory_app`, and SQL injection resistance.
3. **ACL, prefix-cone, and delegation enforcement** (`geometerdb-core`, `geometerdb-query`):
   - Supplied taxonomy prefix-cone matching, `act-as` delegation intersection, sensitivity bounds, revocation checks, and epistemic write/read guards preventing untrusted writes to `world`.
4. **Per-subject envelope encryption and cryptographic key-shredding** (`geometerdb-storage`, `geometerdb-query`):
   - `HKDF-SHA256` key derivation, `AES-256-GCM` authenticated encryption, key destruction, and synchronous `ErasedSubjects` tombstone enforcement.
5. **Action precondition checks and task-scoped re-validated merge** (`geometerdb-core`, `geometerdb-query`):
   - `prepare_action` / `commit_action_outcome` precondition and TTL checks, `acl_revision` freshness checks, `ConditionalWriteSupport` honesty enforcement, and `merge_task` re-validation.

## Explicit Receipt & Security Boundaries

GeometerDB is explicit about what its offline receipts and local checks **do** and **do not** prove. The following items are documented boundaries (surfaced in `untested_boundaries` by `geometerdb-verify`), not hidden claims:

- **Context outside GeometerDB:** Receipts prove what GeometerDB signed as returned or recorded. They do not prove what else entered an LLM's system prompt, unsanctioned tool outputs, or whether a model obeyed the returned facts.
- **Downstream systems without conditional writes:** When a downstream tool lacks atomic CAS/ETag enforcement, GeometerDB records `source_enforcement_mode = advisory_only` and outcome `committed_unconditional_warning`. GeometerDB cannot enforce atomicity inside a third-party system that does not support conditional writes.
- **Online ledger completeness & key revocation:** Offline verification proves cryptographic integrity and linkage of the supplied receipts. It does not independently prove whether an online server withheld newer audit-chain entries or whether a signing key was later revoked.
- **Offline cold backups after crypto-shredding:** Destroying a subject's active key shreds live encrypted rows and index entries, but cannot reach immutable offline cold backups that still contain historical wrapped keys.
- **Confidential-computing hardware attestation:** Deployment `privacy_mode` metadata is bound into signed receipts, while external hardware attestation lives outside GeometerDB's offline receipt verifier.
