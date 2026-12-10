// Purpose: Phase 1 incremental 256-bucket deterministic Merkle snapshot accumulator.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel; zero I/O, clocks, or RNG).

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

/// Fixed number of hash-partitioned buckets in the incremental snapshot accumulator.
pub const SNAPSHOT_BUCKET_COUNT: usize = 256;

/// Domain separation prefix for non-empty snapshot bucket digests.
pub const SNAPSHOT_BUCKET_DOMAIN: &[u8] = b"geometerdb-snapshot-bucket/1\0";

/// Domain separation input for empty snapshot bucket digests.
pub const SNAPSHOT_BUCKET_EMPTY_DOMAIN: &[u8] = b"geometerdb-snapshot-bucket/1\0empty";

/// Domain separation prefix for incremental snapshot roots combining taxonomy + 256 bucket digests.
pub const SNAPSHOT_ROOT_DOMAIN: &[u8] = b"geometerdb-snapshot-root/1\0";

/// Deterministically map a `fact_id` to its bucket index `0..=255` (first byte of `SHA256(fact_id)`).
pub fn bucket_index_for_fact_id(fact_id: &str) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(fact_id.as_bytes());
    let digest = hasher.finalize();
    digest.as_slice()[0]
}

/// Canonical deterministic SHA-256 hex digest for an empty snapshot bucket.
pub fn empty_bucket_digest() -> String {
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_BUCKET_EMPTY_DOMAIN);
    hex::encode(hasher.finalize().as_slice())
}

/// Compute the deterministic SHA-256 hex digest of a single snapshot bucket from its active fact digests.
///
/// Sorts and deduplicates input digests defensively so the digest is strictly order- and duplicate-independent.
/// An empty slice produces `SHA256(b"geometerdb-snapshot-bucket/1\0empty")`.
pub fn compute_bucket_digest(sorted_fact_digests: &[String]) -> String {
    if sorted_fact_digests.is_empty() {
        return empty_bucket_digest();
    }

    let mut unique: Vec<&str> = sorted_fact_digests.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();

    hash_sorted_unique_digests(unique.into_iter())
}

/// Compute the deterministic incremental snapshot root over `taxonomy_snapshot_id` and all 256 bucket
/// digests in index order `0..256`.
pub fn compute_incremental_snapshot_root(
    taxonomy_snapshot_id: &str,
    bucket_digests: &[String; SNAPSHOT_BUCKET_COUNT],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_ROOT_DOMAIN);
    hasher.update(taxonomy_snapshot_id.as_bytes());
    hasher.update([0u8]);
    for digest in bucket_digests.iter() {
        hasher.update(digest.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize().as_slice())
}

fn hash_sorted_unique_digests<'a>(mut iter: impl Iterator<Item = &'a str>) -> String {
    let Some(first) = iter.next() else {
        return empty_bucket_digest();
    };
    let mut hasher = Sha256::new();
    hasher.update(SNAPSHOT_BUCKET_DOMAIN);
    hasher.update(first.as_bytes());
    hasher.update([0u8]);
    for digest in iter {
        hasher.update(digest.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize().as_slice())
}

/// Pure in-memory 256-bucket deterministic snapshot accumulator for O(1)-bucket updates and parity checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotAccumulator {
    buckets: [BTreeSet<String>; SNAPSHOT_BUCKET_COUNT],
}

impl Default for SnapshotAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotAccumulator {
    /// Create a new empty 256-bucket accumulator.
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| BTreeSet::new()),
        }
    }

    /// Build a fresh accumulator from an iterator of `(fact_id, fact_digest)` pairs.
    pub fn from_active_facts<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut acc = Self::new();
        for (fact_id, fact_digest) in iter {
            acc.insert(fact_id.as_ref(), fact_digest.as_ref());
        }
        acc
    }

    /// Insert an active fact digest into the bucket assigned to `fact_id`.
    /// Returns the modified bucket index `0..=255`.
    pub fn insert(&mut self, fact_id: &str, fact_digest: impl AsRef<str>) -> u8 {
        let idx = bucket_index_for_fact_id(fact_id);
        self.buckets[idx as usize].insert(fact_digest.as_ref().to_string());
        idx
    }

    /// Remove a superseded or erased fact digest from the bucket assigned to `fact_id`.
    /// Returns `true` if the digest was present and removed.
    pub fn remove(&mut self, fact_id: &str, fact_digest: impl AsRef<str>) -> bool {
        let idx = bucket_index_for_fact_id(fact_id);
        self.buckets[idx as usize].remove(fact_digest.as_ref())
    }

    /// Compute the deterministic SHA-256 digest for bucket `idx`.
    pub fn bucket_digest(&self, idx: u8) -> String {
        let set = &self.buckets[idx as usize];
        hash_sorted_unique_digests(set.iter().map(String::as_str))
    }

    /// Compute all 256 deterministic bucket digests in index order `0..256`.
    pub fn bucket_digests(&self) -> [String; SNAPSHOT_BUCKET_COUNT] {
        std::array::from_fn(|i| self.bucket_digest(i as u8))
    }

    /// Compute the deterministic incremental snapshot root bound to `taxonomy_snapshot_id`.
    pub fn root(&self, taxonomy_snapshot_id: &str) -> String {
        let digests = self.bucket_digests();
        compute_incremental_snapshot_root(taxonomy_snapshot_id, &digests)
    }

    /// Total number of unique active fact digests tracked across all 256 buckets.
    pub fn len(&self) -> usize {
        self.buckets.iter().map(BTreeSet::len).sum()
    }

    /// Returns `true` iff all 256 buckets are empty.
    pub fn is_empty(&self) -> bool {
        self.buckets.iter().all(BTreeSet::is_empty)
    }

    /// Number of unique active fact digests in bucket `idx`.
    pub fn bucket_len(&self, idx: u8) -> usize {
        self.buckets[idx as usize].len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_digest(seed: u64) -> String {
        let mut hasher = Sha256::new();
        hasher.update(seed.to_be_bytes());
        hex::encode(hasher.finalize().as_slice())
    }

    #[test]
    fn empty_bucket_and_empty_accumulator_are_deterministic() {
        let acc = SnapshotAccumulator::new();
        assert!(acc.is_empty());
        assert_eq!(acc.len(), 0);

        let empty_direct = compute_bucket_digest(&[]);
        assert_eq!(empty_direct.len(), 64);
        assert_eq!(empty_direct, empty_bucket_digest());
        for idx in 0u8..=255 {
            assert_eq!(acc.bucket_digest(idx), empty_direct);
        }

        let tax = "11".repeat(32);
        let root_a = acc.root(&tax);
        let root_b = compute_incremental_snapshot_root(&tax, &acc.bucket_digests());
        assert_eq!(root_a, root_b);
        assert_eq!(root_a.len(), 64);

        // Changing taxonomy_snapshot_id changes the root.
        let root_c = acc.root(&"22".repeat(32));
        assert_ne!(root_a, root_c);
    }

    #[test]
    fn bucket_index_matches_first_byte_of_sha256() {
        for id in ["fact_1", "fact_2", "policy.refund_cap", "cust_418:balance"] {
            let mut hasher = Sha256::new();
            hasher.update(id.as_bytes());
            let expected = hasher.finalize().as_slice()[0];
            assert_eq!(bucket_index_for_fact_id(id), expected);
        }
    }

    #[test]
    fn compute_bucket_digest_is_order_and_duplicate_independent() {
        let d1 = fake_digest(1);
        let d2 = fake_digest(2);
        let d3 = fake_digest(3);

        let h_sorted = compute_bucket_digest(&[d1.clone(), d2.clone(), d3.clone()]);
        let h_shuffled = compute_bucket_digest(&[d3, d1.clone(), d2, d1]);
        assert_eq!(h_sorted, h_shuffled);
        assert_ne!(h_sorted, empty_bucket_digest());
    }

    #[test]
    fn incremental_updates_match_full_rebuild_bit_for_bit() {
        let tax = "ab".repeat(32);
        let mut inc = SnapshotAccumulator::new();

        // Insert 200 facts incrementally.
        let mut active: Vec<(String, String)> = Vec::new();
        for i in 0..200u64 {
            let fid = format!("fact_{i:04}");
            let dig = fake_digest(i);
            inc.insert(&fid, &dig);
            active.push((fid, dig));
        }

        let full_after_inserts = SnapshotAccumulator::from_active_facts(active.iter().cloned());
        assert_eq!(inc.bucket_digests(), full_after_inserts.bucket_digests());
        assert_eq!(inc.root(&tax), full_after_inserts.root(&tax));
        assert_eq!(inc.len(), 200);

        // Supersede 30 facts (remove old digest, insert new digest) and erase 20 facts.
        let mut surviving: Vec<(String, String)> = Vec::new();
        for (idx, (fid, dig)) in active.into_iter().enumerate() {
            if idx < 20 {
                // Erased
                assert!(inc.remove(&fid, &dig));
            } else if idx < 50 {
                // Superseded
                assert!(inc.remove(&fid, &dig));
                let new_dig = fake_digest(10_000 + idx as u64);
                inc.insert(&fid, &new_dig);
                surviving.push((fid, new_dig));
            } else {
                surviving.push((fid, dig));
            }
        }

        let full_after_mutations = SnapshotAccumulator::from_active_facts(surviving);
        assert_eq!(inc.bucket_digests(), full_after_mutations.bucket_digests());
        assert_eq!(inc.root(&tax), full_after_mutations.root(&tax));
        assert_eq!(inc.len(), 180);
    }

    #[test]
    fn single_fact_mutation_changes_only_its_single_bucket() {
        let mut acc = SnapshotAccumulator::new();
        let before = acc.bucket_digests();
        let target_bucket = acc.insert("fact_billing_001", fake_digest(42));
        let after = acc.bucket_digests();

        for i in 0..SNAPSHOT_BUCKET_COUNT {
            if i == target_bucket as usize {
                assert_ne!(before[i], after[i]);
            } else {
                assert_eq!(before[i], after[i]);
            }
        }
    }
}
