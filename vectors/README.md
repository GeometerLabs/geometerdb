<!-- Purpose: Documentation for shared deterministic verification test vectors (`geometer-memory-attest/1`). -->
<!-- Architectural layer: vectors/, shared cross-language test fixtures for crates/geometerdb-verify (Apache-2.0). -->

# Shared Verification Test Vectors (`geometer-memory-attest/1`)

All signed vectors in this directory are deterministically signed with the fixed test Ed25519 seed `[0x42u8; 32]` (public key `2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12`). **Never use this test key in production.**

| File | Kind | Expected `geometerdb-verify` status | Notes |
| --- | --- | --- | --- |
| `context_receipt_valid.json` | `context_receipt` | `proved_for_model` | Genesis signed receipt with 2 `world` facts and 1 segregated `opinion` proposal |
| `context_receipt_tampered.json` | `context_receipt` | `counterexample` | 1 hex nibble flipped in `facts[0].fact_digest` after signing |
| `snapshot_manifest_valid.json` | `snapshot_manifest` | `proved_for_model` | Signed manifest with 3 active fact digests and matching Merkle root `memory_snapshot_id` |
| `erasure_receipt_valid.json` | `erasure_receipt` | `proved_for_model` | Signed crypto-shredding receipt with 4-path zero-recall probes (`0, 0, 0, 0`) and `compaction_completed: true`, chained to `context_receipt_valid.json` |
| `receipt_chain_valid.json` | `receipt_chain` | `proved_for_model` | 3-receipt chain (`context` -> `erasure` -> `context`) with valid `prev_receipt_hash` links |
| `receipt_chain_broken.json` | `receipt_chain` | `counterexample` | 3 validly signed receipts where `chain[2].payload.prev_receipt_hash` does not match `sha256(jcs(chain[1]))` |
| `taxonomy-prefix/vectors.json` | `taxonomy-prefix/v1` | unit-tested | Deterministic prefix encoding, range bounds, LCA, and snapshot ID vectors |

Regenerate identically at any time with:

```sh
cargo run -p geometerdb-verify --example gen_vectors
```
