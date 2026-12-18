// Purpose: Public module exports and lean `MultiTenantIndex` for `geometerdb-index`
//          (pure-Rust Okapi BM25 inverted index, compressed AliasFst, and atomic `ErasedSubjects`
//          tombstone mask).
// Architectural layer: crates/geometerdb-index (zero SQL, storage, server, tokio, or CLI).

//! `geometerdb-index`: pure-Rust deterministic Okapi BM25 inverted index, compressed minimal
//! acyclic alias FST, and atomic subject erasure mask for GeometerDB.
//!
//! Modules:
//! - [`alias_fst`]: pure-Rust compressed minimal acyclic [`AliasFst`] + Levenshtein-1 matcher
//! - [`bm25`]: pure-Rust deterministic Okapi BM25 (`k1 = 1.2`, `b = 0.75`) with scoped candidate
//!   filtering and physical subject purge
//! - [`erased`]: thread-safe atomic [`ErasedSubjects`] tombstone mask + O(1) [`SubjectBitmap`]

use std::collections::HashSet;

pub mod alias_fst;
pub mod bm25;
pub mod erased;

pub use alias_fst::{
    normalize_alias, AliasFst, AliasFstBuilder, AliasFstError, ALIAS_FST_MAGIC, ALIAS_FST_VERSION,
};
pub use bm25::{tokenize, Bm25Doc, Bm25DocMeta, Bm25Hit, Bm25Index, BM25_B, BM25_K1};
pub use erased::{ErasedSubjects, SubjectBitmap};

/// Lean multi-tenant lexical index wrapping [`Bm25Index`] and [`ErasedSubjects`].
#[derive(Debug, Clone, Default)]
pub struct MultiTenantIndex {
    bm25: Bm25Index,
    erased: ErasedSubjects,
}

impl MultiTenantIndex {
    /// Create a new empty multi-tenant index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow the shared atomic [`ErasedSubjects`] tombstone mask.
    pub fn erased_subjects(&self) -> &ErasedSubjects {
        &self.erased
    }

    /// Alias for [`Self::erased_subjects`].
    pub fn erased(&self) -> &ErasedSubjects {
        &self.erased
    }

    /// Borrow the underlying [`Bm25Index`].
    pub fn bm25(&self) -> &Bm25Index {
        &self.bm25
    }

    /// Mutably borrow the underlying [`Bm25Index`].
    pub fn bm25_mut(&mut self) -> &mut Bm25Index {
        &mut self.bm25
    }

    /// Insert or replace a full [`Bm25Doc`] with immediate write visibility.
    pub fn upsert_bm25_doc(&mut self, doc: Bm25Doc) {
        self.bm25.upsert_doc(doc);
    }

    /// Convenience helper to index a document into BM25 from scalar metadata fields.
    pub fn index_bm25_doc(
        &mut self,
        tenant_id: &str,
        doc_id: &str,
        text: &str,
        subject_id: Option<&str>,
        branch_prefix_hex: Option<&str>,
    ) {
        let branch_prefix = branch_prefix_hex
            .and_then(|h| hex::decode(h).ok())
            .unwrap_or_default();
        self.bm25.upsert_doc(Bm25Doc {
            doc_id: doc_id.to_string(),
            tenant_id: tenant_id.to_string(),
            entity_id: doc_id.to_string(),
            subject_id: subject_id.map(ToString::to_string),
            plane: "world".to_string(),
            authority_tier: 1,
            branch_prefix,
            text: text.to_string(),
        });
    }

    /// Query BM25 within `tenant_id`, enforcing [`ErasedSubjects`] zero-recall masking.
    pub fn query_bm25(&self, tenant_id: &str, query: &str, k: usize) -> Vec<Bm25Hit> {
        self.bm25.search(tenant_id, query, k, &self.erased)
    }

    /// Query BM25 within `tenant_id` with a metadata filter predicate and [`ErasedSubjects`] masking.
    pub fn query_bm25_filtered<F>(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        predicate: F,
    ) -> Vec<Bm25Hit>
    where
        F: Fn(&Bm25DocMeta) -> bool,
    {
        self.bm25
            .search_filtered(tenant_id, query, k, &self.erased, predicate)
    }

    /// Scoped BM25 query restricting posting-list scoring to documents matching `allow_doc`
    /// while also enforcing [`ErasedSubjects`] zero-recall masking.
    pub fn query_bm25_scoped(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        allow_doc: impl Fn(&str) -> bool,
    ) -> Vec<Bm25Hit> {
        self.bm25
            .search_scoped_with_erased(tenant_id, query, k, &self.erased, allow_doc)
    }

    /// Scoped BM25 query over an optional precomputed set of `allowed_doc_ids` with
    /// [`ErasedSubjects`] zero-recall masking.
    pub fn query_bm25_candidates(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        allowed_doc_ids: Option<&HashSet<String>>,
    ) -> Vec<Bm25Hit> {
        self.bm25
            .search_candidates(tenant_id, query, k, &self.erased, allowed_doc_ids)
    }

    /// Mark `(tenant_id, subject_id)` erased in [`ErasedSubjects`] AND physically remove all of
    /// its documents and postings from [`Bm25Index`]. Returns the number of BM25 documents purged.
    pub fn purge_subject(&mut self, tenant_id: &str, subject_id: &str) -> usize {
        self.erased.mark_erased(tenant_id, subject_id);
        self.bm25.purge_subject(tenant_id, subject_id)
    }

    /// Clear all BM25 documents and postings for `tenant_id` without affecting other tenants,
    /// allowing multi-replica re-hydration to rebuild the tenant index with zero stale documents.
    pub fn reset_tenant_bm25(&mut self, tenant_id: &str) {
        self.bm25.clear_tenant(tenant_id);
    }

    /// Count all live BM25 documents tagged with `(tenant_id, subject_id)` directly from document
    /// metadata (independent of tokenized text contents).
    pub fn count_bm25_docs_for_subject(&self, tenant_id: &str, subject_id: &str) -> u64 {
        self.bm25.count_docs_for_subject(tenant_id, subject_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_tenant_index_scoped_search_and_subject_purge() {
        let mut idx = MultiTenantIndex::new();
        idx.index_bm25_doc(
            "t1",
            "doc_a",
            "billing credit policy refund",
            Some("subj_alice"),
            Some("0001"),
        );
        idx.index_bm25_doc(
            "t1",
            "doc_b",
            "billing credit limit escalation",
            Some("subj_bob"),
            Some("0002"),
        );

        let all = idx.query_bm25("t1", "billing credit", 10);
        assert_eq!(all.len(), 2);

        let scoped = idx.query_bm25_scoped("t1", "billing credit", 10, |id| id == "doc_b");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].doc_id, "doc_b");

        let allowed: HashSet<String> = ["doc_a".to_string()].into_iter().collect();
        let cand = idx.query_bm25_candidates("t1", "billing credit", 10, Some(&allowed));
        assert_eq!(cand.len(), 1);
        assert_eq!(cand[0].doc_id, "doc_a");

        let purged = idx.purge_subject("t1", "subj_alice");
        assert_eq!(purged, 1);
        assert!(idx.erased_subjects().is_erased("t1", "subj_alice"));
        let after = idx.query_bm25("t1", "billing credit", 10);
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].doc_id, "doc_b");
    }

    #[test]
    fn multi_tenant_index_reset_tenant_bm25_isolates_tenants() {
        let mut idx = MultiTenantIndex::new();
        idx.index_bm25_doc("tenant_a", "doc_a1", "refund ledger entry", None, None);
        idx.index_bm25_doc("tenant_b", "doc_b1", "refund ledger entry", None, None);

        idx.reset_tenant_bm25("tenant_a");

        assert!(idx.query_bm25("tenant_a", "refund", 10).is_empty());
        assert_eq!(idx.bm25().doc_count("tenant_a"), 0);

        let b_hits = idx.query_bm25("tenant_b", "refund", 10);
        assert_eq!(b_hits.len(), 1);
        assert_eq!(b_hits[0].doc_id, "doc_b1");
    }
}
