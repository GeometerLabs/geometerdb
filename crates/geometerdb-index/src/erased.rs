// Purpose: Thread-safe atomic `ErasedSubjects` tombstone mask and compact roaring-style chunked
//          `u64` `SubjectBitmap` enforcing immediate zero-recall privacy erasure across all index
//          readers (< 10 ms synchronous visibility).
// Architectural layer: crates/geometerdb-index (index-layer erasure gate; zero SQL/network/tokio).

//! Atomic subject erasure mask (`ErasedSubjects`) and chunked roaring-style bitset
//! (`SubjectBitmap`) for immediate zero-recall GDPR / right-to-be-forgotten enforcement.
//!
//! Calling [`ErasedSubjects::mark_erased`] updates the shared `Arc<RwLock<...>>` state
//! synchronously so every concurrent reader (BM25 lexical search and bounded graph traversal)
//! immediately observes zero recall for the erased subject.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::RwLock;

/// Number of `u64` words per chunk (`16 * 64 = 1024` IDs, 128 bytes per active chunk).
const CHUNK_WORDS: usize = 16;
const CHUNK_BITS_SHIFT: u32 = 10; // 2^10 = 1024 IDs per chunk
const WORD_INDEX_MASK: u64 = (CHUNK_WORDS as u64) - 1;

/// Compact roaring-style chunked `u64` bitset for O(1) numeric ID masking.
///
/// Partitions arbitrary `u64` IDs into 1024-bit chunks (`chunk_key = id >> 10`) stored in a
/// sparse hash table. Sparse numeric IDs allocate only 128-byte chunks for populated ranges
/// while `insert`, `contains`, and `remove` run in O(1) time with zero false positives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubjectBitmap {
    chunks: HashMap<u64, [u64; CHUNK_WORDS]>,
    len: usize,
}

impl SubjectBitmap {
    /// Create an empty bitmap.
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn locate(id: u64) -> (u64, usize, u64) {
        let chunk_key = id >> CHUNK_BITS_SHIFT;
        let word_idx = ((id >> 6) & WORD_INDEX_MASK) as usize;
        let bit_mask = 1u64 << (id & 63);
        (chunk_key, word_idx, bit_mask)
    }

    /// Mark `id` as set in O(1) time. Returns `true` if `id` was not previously set.
    #[inline]
    pub fn insert(&mut self, id: u64) -> bool {
        let (chunk_key, word_idx, bit_mask) = Self::locate(id);
        let chunk = self.chunks.entry(chunk_key).or_insert([0u64; CHUNK_WORDS]);
        let was_set = (chunk[word_idx] & bit_mask) != 0;
        if !was_set {
            chunk[word_idx] |= bit_mask;
            self.len += 1;
            true
        } else {
            false
        }
    }

    /// Check whether `id` is set in O(1) time.
    #[inline]
    pub fn contains(&self, id: u64) -> bool {
        let (chunk_key, word_idx, bit_mask) = Self::locate(id);
        self.chunks
            .get(&chunk_key)
            .is_some_and(|chunk| (chunk[word_idx] & bit_mask) != 0)
    }

    /// Clear `id` in O(1) time, pruning empty chunks. Returns `true` if `id` was set.
    pub fn remove(&mut self, id: u64) -> bool {
        let (chunk_key, word_idx, bit_mask) = Self::locate(id);
        let Some(chunk) = self.chunks.get_mut(&chunk_key) else {
            return false;
        };
        if (chunk[word_idx] & bit_mask) == 0 {
            return false;
        }
        chunk[word_idx] &= !bit_mask;
        self.len -= 1;
        if chunk.iter().all(|&w| w == 0) {
            self.chunks.remove(&chunk_key);
        }
        true
    }

    /// Number of distinct IDs set in this bitmap.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if no IDs are set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Number of allocated 1024-bit chunks.
    #[inline]
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Remove all entries from the bitmap.
    pub fn clear(&mut self) {
        self.chunks.clear();
        self.len = 0;
    }
}

/// Thread-safe, clone-shared atomic tombstone mask enforcing immediate zero-recall erasure.
///
/// Cloning `ErasedSubjects` shares the underlying `Arc<RwLock<...>>` state, so any
/// `mark_erased` / `mark_erased_id` call is immediately visible to all concurrent readers.
#[derive(Debug, Clone, Default)]
pub struct ErasedSubjects {
    /// Per-tenant erased string `subject_id` set (`tenant_id -> {subject_id}`).
    subjects: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    /// Per-tenant compact roaring-style bitset for O(1) numeric ID masking.
    bitmaps: Arc<RwLock<HashMap<String, SubjectBitmap>>>,
}

impl ErasedSubjects {
    /// Create a new empty atomic erasure mask.
    pub fn new() -> Self {
        Self {
            subjects: Arc::new(RwLock::new(HashMap::new())),
            bitmaps: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Synchronously mark `subject_id` as erased for `tenant_id`.
    ///
    /// Immediately visible to all readers sharing this [`ErasedSubjects`] handle.
    pub fn mark_erased(&self, tenant_id: &str, subject_id: &str) {
        let mut guard = self.subjects.write();
        guard
            .entry(tenant_id.to_string())
            .or_default()
            .insert(subject_id.to_string());
    }

    /// Synchronously mark a numeric record/subject ID as erased for `tenant_id` in O(1) time.
    pub fn mark_erased_id(&self, tenant_id: &str, numeric_id: u64) {
        let mut guard = self.bitmaps.write();
        guard
            .entry(tenant_id.to_string())
            .or_default()
            .insert(numeric_id);
    }

    /// Synchronously mark both `subject_id` and its associated numeric IDs as erased for `tenant_id`.
    pub fn mark_erased_with_ids<I>(&self, tenant_id: &str, subject_id: &str, numeric_ids: I)
    where
        I: IntoIterator<Item = u64>,
    {
        self.mark_erased(tenant_id, subject_id);
        let mut guard = self.bitmaps.write();
        let bm = guard.entry(tenant_id.to_string()).or_default();
        for id in numeric_ids {
            bm.insert(id);
        }
    }

    /// Return `true` iff `subject_id` has been marked erased for `tenant_id`.
    #[inline]
    pub fn is_erased(&self, tenant_id: &str, subject_id: &str) -> bool {
        let guard = self.subjects.read();
        guard
            .get(tenant_id)
            .is_some_and(|set| set.contains(subject_id))
    }

    /// Convenience helper for optional subject fields: returns `true` iff `subject_id` is `Some(s)`
    /// and `s` is marked erased for `tenant_id`.
    #[inline]
    pub fn is_opt_subject_erased(&self, tenant_id: &str, subject_id: Option<&str>) -> bool {
        subject_id.is_some_and(|s| self.is_erased(tenant_id, s))
    }

    /// Return `true` iff numeric `numeric_id` has been marked erased for `tenant_id` (O(1) bitmap).
    #[inline]
    pub fn is_id_erased(&self, tenant_id: &str, numeric_id: u64) -> bool {
        let guard = self.bitmaps.read();
        guard
            .get(tenant_id)
            .is_some_and(|bm| bm.contains(numeric_id))
    }

    /// Return a cloned snapshot of all erased string `subject_id`s for `tenant_id`.
    pub fn erased_for_tenant(&self, tenant_id: &str) -> HashSet<String> {
        let guard = self.subjects.read();
        guard.get(tenant_id).cloned().unwrap_or_default()
    }

    /// Count of erased string `subject_id`s for `tenant_id`.
    pub fn count(&self, tenant_id: &str) -> usize {
        let guard = self.subjects.read();
        guard.get(tenant_id).map_or(0, HashSet::len)
    }

    /// Count of erased numeric IDs tracked in the roaring-style bitmap for `tenant_id`.
    pub fn erased_id_count(&self, tenant_id: &str) -> usize {
        let guard = self.bitmaps.read();
        guard.get(tenant_id).map_or(0, SubjectBitmap::len)
    }

    /// Borrow a read snapshot copy of the numeric ID bitmap for `tenant_id` (empty if none).
    pub fn bitmap_for_tenant(&self, tenant_id: &str) -> SubjectBitmap {
        let guard = self.bitmaps.read();
        guard.get(tenant_id).cloned().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_bitmap_o1_insert_contains_remove_and_chunk_compaction() {
        let mut bm = SubjectBitmap::new();
        assert!(bm.is_empty());
        assert_eq!(bm.chunk_count(), 0);

        let ids = [0u64, 1, 63, 64, 1023, 1024, 1_000_000, u64::MAX - 1];
        for &id in &ids {
            assert!(bm.insert(id));
            assert!(!bm.insert(id));
            assert!(bm.contains(id));
        }
        assert_eq!(bm.len(), ids.len());
        assert!(!bm.contains(2));
        assert!(!bm.contains(1025));

        assert_eq!(bm.chunk_count(), 4);

        assert!(bm.remove(1024));
        assert!(!bm.contains(1024));
        assert!(!bm.remove(1024));
        assert_eq!(bm.chunk_count(), 3);
        assert_eq!(bm.len(), ids.len() - 1);
    }

    #[test]
    fn erased_subjects_tenant_isolated_and_immediately_visible_across_clones() {
        let writer = ErasedSubjects::new();
        let reader = writer.clone();

        assert!(!reader.is_erased("tenant_a", "alice"));
        assert_eq!(reader.count("tenant_a"), 0);

        let start = std::time::Instant::now();
        writer.mark_erased_with_ids("tenant_a", "alice", [10u64, 42, 9999]);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(10),
            "mark_erased took {elapsed:?}, exceeding 10ms SLA"
        );

        assert!(reader.is_erased("tenant_a", "alice"));
        assert!(reader.is_opt_subject_erased("tenant_a", Some("alice")));
        assert!(!reader.is_opt_subject_erased("tenant_a", None));
        assert!(reader.is_id_erased("tenant_a", 42));
        assert!(!reader.is_id_erased("tenant_a", 43));
        assert_eq!(reader.count("tenant_a"), 1);
        assert_eq!(reader.erased_id_count("tenant_a"), 3);
        assert_eq!(
            reader.erased_for_tenant("tenant_a"),
            HashSet::from(["alice".to_string()])
        );

        assert!(!reader.is_erased("tenant_b", "alice"));
        assert!(!reader.is_id_erased("tenant_b", 42));
        assert_eq!(reader.count("tenant_b"), 0);
        assert!(reader.erased_for_tenant("tenant_b").is_empty());
    }
}
