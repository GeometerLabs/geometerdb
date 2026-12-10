// Purpose: Domain-separated SHA-256 binary Merkle tree computation for `memory_snapshot_id`.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use sha2::{Digest, Sha256};

/// Domain separator prefix for Merkle leaf hashes.
pub const LEAF_DOMAIN: &[u8] = b"geometer-memory-leaf/1\0";

/// Domain separator prefix for Merkle internal node hashes.
pub const NODE_DOMAIN: &[u8] = b"geometer-memory-node/1\0";

/// Compute raw 32-byte SHA-256 digest of `data`.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out[..]);
    bytes
}

/// Compute lowercase hex-encoded SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

fn hash_leaf(label: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(label.as_bytes());
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out[..]);
    bytes
}

fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(NODE_DOMAIN);
    hasher.update(left);
    hasher.update(right);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out[..]);
    bytes
}

/// Compute the wall-clock-independent `memory_snapshot_id` Merkle root over
/// `taxonomy_snapshot_id_hex` and the active `fact_digests`.
///
/// Construction:
/// - Leaf 0: `SHA256(b"geometer-memory-leaf/1\0" || taxonomy_snapshot_id_hex.as_bytes())`
/// - Leaves 1..=N: deduplicated, lexicographically sorted `fact_digests`, each hashed as
///   `SHA256(b"geometer-memory-leaf/1\0" || d.as_bytes())`
/// - Internal nodes: `SHA256(b"geometer-memory-node/1\0" || left_32 || right_32)`
///   (if a level has an odd number of nodes, the last node is duplicated).
pub fn compute_memory_snapshot_id<S: AsRef<str>>(
    taxonomy_snapshot_id_hex: &str,
    fact_digests: &[S],
) -> String {
    let mut sorted_digests: Vec<&str> = fact_digests.iter().map(AsRef::as_ref).collect();
    sorted_digests.sort_unstable();
    sorted_digests.dedup();

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(1 + sorted_digests.len());
    level.push(hash_leaf(taxonomy_snapshot_id_hex));
    for digest in sorted_digests {
        level.push(hash_leaf(digest));
    }

    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        let mut idx = 0;
        while idx < level.len() {
            let left = &level[idx];
            let right = if idx + 1 < level.len() {
                &level[idx + 1]
            } else {
                &level[idx]
            };
            next_level.push(hash_node(left, right));
            idx += 2;
        }
        level = next_level;
    }

    hex::encode(level[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_id_is_order_and_duplicate_invariant() {
        let tax = "1111111111111111111111111111111111111111111111111111111111111111";
        let d1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let d2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let d3 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        let r1 = compute_memory_snapshot_id(tax, &[d3, d1, d2]);
        let r2 = compute_memory_snapshot_id(tax, &[d1, d2, d2, d3, d1]);
        assert_eq!(r1, r2);
        assert_eq!(r1.len(), 64);
    }

    #[test]
    fn empty_facts_returns_leaf_zero_hash() {
        let tax = "0000000000000000000000000000000000000000000000000000000000000000";
        let empty: [&str; 0] = [];
        let expected = hex::encode(hash_leaf(tax));
        assert_eq!(compute_memory_snapshot_id(tax, &empty), expected);
    }

    #[test]
    fn odd_leaf_count_duplicates_last_node() {
        let tax = "tax_root";
        let d1 = "fact_a";
        let d2 = "fact_b";
        let l0 = hash_leaf(tax);
        let l1 = hash_leaf(d1);
        let l2 = hash_leaf(d2);
        let n0 = hash_node(&l0, &l1);
        let n1 = hash_node(&l2, &l2);
        let root = hash_node(&n0, &n1);
        assert_eq!(
            compute_memory_snapshot_id(tax, &[d2, d1]),
            hex::encode(root)
        );
    }
}
