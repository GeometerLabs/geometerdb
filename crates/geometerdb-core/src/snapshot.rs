// Purpose: Zero-PII keyed HMAC subject digests, canonical fact digests, and wall-clock-independent
//          domain-separated SHA-256 Merkle `memory_snapshot_id` (ADR 0004).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::authority::AuthorityTier;
use crate::epistemic::EpistemicPlane;
use crate::jcs::to_jcs_bytes;

/// Domain separation prefix for Merkle leaf hashes (`memory_snapshot_id`).
pub const MERKLE_LEAF_DOMAIN: &[u8] = b"geometer-memory-leaf/1\0";

/// Domain separation prefix for Merkle internal node hashes (`memory_snapshot_id`).
pub const MERKLE_NODE_DOMAIN: &[u8] = b"geometer-memory-node/1\0";

/// Domain separation prefix for canonical `fact_digest` hashing.
pub const FACT_DIGEST_DOMAIN: &[u8] = b"geometer-memory-fact/1\0";

/// Compute a zero-PII keyed `HMAC-SHA256(tenant_salt, subject_id)` lowercase hex digest (ADR 0004).
pub fn hmac_subject_digest(tenant_salt: &[u8], subject_id: &str) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(tenant_salt)
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(subject_id.as_bytes());
    hex::encode(mac.finalize().into_bytes().as_slice())
}

/// Compute the zero-PII canonical `fact_digest` committing to HMAC-keyed subject digest,
/// value/ciphertext SHA-256, temporal validity window, epistemic plane, authority tier, and
/// sorted episode SHA-256 provenance digests (ADR 0004).
#[allow(clippy::too_many_arguments)]
pub fn compute_fact_digest(
    tenant_salt: &[u8],
    fact_id: &str,
    plane: EpistemicPlane,
    predicate: &str,
    authority: AuthorityTier,
    subject_id: Option<&str>,
    canonical_value_or_cipher: &[u8],
    valid_from: i64,
    valid_to: i64,
    episode_sha256s: &[String],
) -> String {
    let value_sha256 = sha256_hex(canonical_value_or_cipher);
    let subject_digest = subject_id.map(|s| hmac_subject_digest(tenant_salt, s));

    let mut sorted_episodes: Vec<&str> = episode_sha256s.iter().map(String::as_str).collect();
    sorted_episodes.sort_unstable();
    sorted_episodes.dedup();

    let canonical_obj = json!({
        "fact_id": fact_id,
        "plane": plane.as_str(),
        "predicate": predicate,
        "authority_tier": authority.rank(),
        "subject_digest_hmac": subject_digest,
        "value_sha256": value_sha256,
        "valid_from": valid_from,
        "valid_to": valid_to,
        "episode_sha256s": sorted_episodes,
    });
    let jcs = to_jcs_bytes(&canonical_obj).expect("fact digest payload is valid JCS");

    let mut hasher = Sha256::new();
    hasher.update(FACT_DIGEST_DOMAIN);
    hasher.update(&jcs);
    hex::encode(hasher.finalize().as_slice())
}

/// Compute the wall-clock-independent domain-separated SHA-256 binary Merkle root
/// `memory_snapshot_id` over `taxonomy_snapshot_id_hex` and active `fact_digests` (ADR 0004).
///
/// Construction:
/// - Leaf 0: `SHA256(b"geometer-memory-leaf/1\0" || taxonomy_snapshot_id_hex.as_bytes())`
/// - Leaves 1..=N: deduplicated, lexicographically sorted `fact_digests`, each hashed as
///   `SHA256(b"geometer-memory-leaf/1\0" || d.as_bytes())`
/// - Internal nodes: `SHA256(b"geometer-memory-node/1\0" || left_32 || right_32)` (if odd count
///   at any level, duplicate the final node).
pub fn compute_memory_snapshot_id(
    taxonomy_snapshot_id_hex: &str,
    fact_digests: &[String],
) -> String {
    let mut sorted: Vec<&str> = fact_digests.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    sorted.dedup();

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(1 + sorted.len());
    level.push(merkle_leaf(taxonomy_snapshot_id_hex.as_bytes()));
    for d in sorted {
        level.push(merkle_leaf(d.as_bytes()));
    }

    while level.len() > 1 {
        let len = level.len();
        let mut write_idx = 0usize;
        let mut read_idx = 0usize;
        while read_idx < len {
            let left = level[read_idx];
            let right = if read_idx + 1 < len {
                level[read_idx + 1]
            } else {
                left
            };
            level[write_idx] = merkle_node(&left, &right);
            write_idx += 1;
            read_idx += 2;
        }
        level.truncate(write_idx);
    }

    hex::encode(level[0])
}

fn merkle_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MERKLE_LEAF_DOMAIN);
    hasher.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(hasher.finalize().as_slice());
    out
}

fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MERKLE_NODE_DOMAIN);
    hasher.update(left);
    hasher.update(right);
    let mut out = [0u8; 32];
    out.copy_from_slice(hasher.finalize().as_slice());
    out
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize().as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_subject_digest_is_keyed_and_hides_raw_pii() {
        let d1 = hmac_subject_digest(b"tenant-salt-1", "alice@example.com");
        let d2 = hmac_subject_digest(b"tenant-salt-2", "alice@example.com");
        assert_eq!(d1.len(), 64);
        assert_ne!(d1, d2);
        assert!(!d1.contains("alice"));
    }

    #[test]
    fn memory_snapshot_id_is_order_and_duplicate_independent() {
        let tax = "11".repeat(32);
        let d1 = compute_fact_digest(
            b"salt",
            "f1",
            EpistemicPlane::World,
            "policy.refund_limit",
            AuthorityTier::Supplied,
            Some("user_42"),
            b"{\"limit\":250}",
            100,
            i64::MAX,
            &["aa".repeat(32), "bb".repeat(32)],
        );
        let d2 = compute_fact_digest(
            b"salt",
            "f2",
            EpistemicPlane::Experience,
            "tool.refund",
            AuthorityTier::DeterministicRule,
            None,
            b"{\"status\":\"ok\"}",
            200,
            i64::MAX,
            &[],
        );

        let snap_a = compute_memory_snapshot_id(&tax, &[d1.clone(), d2.clone()]);
        let snap_b = compute_memory_snapshot_id(&tax, &[d2.clone(), d1.clone(), d1.clone()]);
        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.len(), 64);

        // Changing taxonomy_snapshot_id MUST change memory_snapshot_id.
        let snap_c = compute_memory_snapshot_id(&"22".repeat(32), &[d1, d2]);
        assert_ne!(snap_a, snap_c);
    }
}
