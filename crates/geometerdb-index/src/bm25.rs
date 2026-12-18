// Purpose: Pure-Rust deterministic Okapi BM25 inverted index (`k1 = 1.2`, `b = 0.75`) with
//          per-tenant isolation, immediate write visibility, physical subject purge, scoped
//          candidate filtering (`search_scoped`, `search_candidates`), and `ErasedSubjects`
//          zero-recall filtering.
// Architectural layer: crates/geometerdb-index (pure-Rust lexical index; zero SQL/network/tokio).

//! Pure-Rust deterministic Okapi BM25 inverted index for GeometerDB.
//!
//! Features:
//! - Standard Okapi BM25 (`k1 = 1.2`, `b = 0.75`) with non-negative IDF
//!   `ln((N - df + 0.5) / (df + 0.5) + 1.0)`.
//! - Deterministic ASCII lowercasing + alphanumeric splitting tokenizer.
//! - Strict per-tenant inverted index partitioning.
//! - Immediate write visibility (`upsert_doc`, `remove_doc`).
//! - Physical erasure (`purge_subject`) that removes all documents, postings, and text for a
//!   subject and prunes empty posting lists.
//! - Scoped candidate filtering ([`Bm25Index::search_scoped`], [`Bm25Index::search_candidates`])
//!   and immediate zero-recall gating via [`ErasedSubjects`] and arbitrary metadata predicates in
//!   [`Bm25Index::search_filtered`], with deterministic tie-breaking by `doc_id`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::erased::ErasedSubjects;

/// Standard Okapi BM25 term-frequency saturation parameter.
pub const BM25_K1: f64 = 1.2;

/// Standard Okapi BM25 document-length normalization parameter.
pub const BM25_B: f64 = 0.75;

/// Input document indexed into [`Bm25Index`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bm25Doc {
    pub doc_id: String,
    pub tenant_id: String,
    pub entity_id: String,
    pub subject_id: Option<String>,
    pub plane: String,
    pub authority_tier: u8,
    pub branch_prefix: Vec<u8>,
    pub text: String,
}

/// Filterable document metadata exposed to [`Bm25Index::search_filtered`] predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bm25DocMeta {
    pub doc_id: String,
    pub tenant_id: String,
    pub entity_id: String,
    pub subject_id: Option<String>,
    pub plane: String,
    pub authority_tier: u8,
    pub branch_prefix: Vec<u8>,
    pub doc_len: usize,
}

/// Ranked BM25 lexical search hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bm25Hit {
    pub doc_id: String,
    pub entity_id: String,
    pub score: f64,
}

/// Deterministic tokenizer: ASCII lowercasing + split on non-ASCII-alphanumeric boundaries.
pub fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if !cur.is_empty() {
            tokens.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

#[derive(Debug, Clone)]
struct StoredDoc {
    meta: Bm25DocMeta,
    term_freqs: BTreeMap<String, u32>,
    /// Retained raw text for audit/debug inspection; physically dropped on `remove_doc`/`purge_subject`.
    _text: String,
}

#[derive(Debug, Clone, Default)]
struct TenantBm25 {
    docs: BTreeMap<String, StoredDoc>,
    /// Inverted index: `term -> (doc_id -> term_frequency)`.
    postings: BTreeMap<String, BTreeMap<String, u32>>,
    /// Reverse index for O(subject_docs) physical erasure: `subject_id -> {doc_id}`.
    subject_docs: HashMap<String, BTreeSet<String>>,
    /// Sum of token counts across all live documents in this tenant.
    total_doc_len: usize,
}

impl TenantBm25 {
    fn upsert(&mut self, doc: Bm25Doc) {
        // Remove any prior version of this `doc_id` first so postings and `total_doc_len` stay exact.
        let _ = self.remove(&doc.doc_id);

        let tokens = tokenize(&doc.text);
        let doc_len = tokens.len();
        let mut term_freqs: BTreeMap<String, u32> = BTreeMap::new();
        for tok in tokens {
            *term_freqs.entry(tok).or_insert(0) += 1;
        }

        for (term, &tf) in &term_freqs {
            self.postings
                .entry(term.clone())
                .or_default()
                .insert(doc.doc_id.clone(), tf);
        }

        if let Some(subj) = &doc.subject_id {
            self.subject_docs
                .entry(subj.clone())
                .or_default()
                .insert(doc.doc_id.clone());
        }

        self.total_doc_len += doc_len;

        let meta = Bm25DocMeta {
            doc_id: doc.doc_id.clone(),
            tenant_id: doc.tenant_id,
            entity_id: doc.entity_id,
            subject_id: doc.subject_id,
            plane: doc.plane,
            authority_tier: doc.authority_tier,
            branch_prefix: doc.branch_prefix,
            doc_len,
        };
        let doc_id = meta.doc_id.clone();
        self.docs.insert(
            doc_id,
            StoredDoc {
                meta,
                term_freqs,
                _text: doc.text,
            },
        );
    }

    fn remove(&mut self, doc_id: &str) -> bool {
        let Some(removed) = self.docs.remove(doc_id) else {
            return false;
        };
        self.total_doc_len = self.total_doc_len.saturating_sub(removed.meta.doc_len);

        for term in removed.term_freqs.keys() {
            if let Some(posting) = self.postings.get_mut(term) {
                posting.remove(doc_id);
                if posting.is_empty() {
                    self.postings.remove(term);
                }
            }
        }

        if let Some(subj) = &removed.meta.subject_id {
            if let Some(set) = self.subject_docs.get_mut(subj) {
                set.remove(doc_id);
                if set.is_empty() {
                    self.subject_docs.remove(subj);
                }
            }
        }
        true
    }

    fn purge_subject(&mut self, subject_id: &str) -> usize {
        let Some(doc_ids) = self.subject_docs.remove(subject_id) else {
            return 0;
        };
        let mut purged = 0usize;
        for doc_id in doc_ids {
            if self.remove(&doc_id) {
                purged += 1;
            }
        }
        purged
    }

    fn search_with_gates<A, P>(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: Option<&ErasedSubjects>,
        allow_doc: A,
        predicate: P,
    ) -> Vec<Bm25Hit>
    where
        A: Fn(&str) -> bool,
        P: Fn(&Bm25DocMeta) -> bool,
    {
        if k == 0 || self.docs.is_empty() {
            return Vec::new();
        }
        let query_tokens = tokenize(query);
        if query_tokens.is_empty() {
            return Vec::new();
        }

        let n_docs = self.docs.len() as f64;
        let avgdl = (self.total_doc_len as f64 / n_docs).max(1.0);

        // Accumulate Okapi BM25 scores across candidate docs via BTreeMap for deterministic fold order.
        let mut scores: BTreeMap<&str, f64> = BTreeMap::new();

        for term in &query_tokens {
            let Some(posting) = self.postings.get(term) else {
                continue;
            };
            let df = posting.len() as f64;
            let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();

            for (doc_id, &tf_u32) in posting {
                // Fast pre-check on doc_id so scoped queries skip unrelated subjects without lookup.
                if !allow_doc(doc_id.as_str()) {
                    continue;
                }
                let Some(doc) = self.docs.get(doc_id) else {
                    continue;
                };
                if let Some(mask) = erased {
                    if mask.is_opt_subject_erased(tenant_id, doc.meta.subject_id.as_deref()) {
                        continue;
                    }
                }
                if !predicate(&doc.meta) {
                    continue;
                }
                let tf = tf_u32 as f64;
                let dl = doc.meta.doc_len as f64;
                let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl));
                let term_score = idf * (tf * (BM25_K1 + 1.0)) / denom;
                *scores.entry(doc_id.as_str()).or_insert(0.0) += term_score;
            }
        }

        let mut hits: Vec<Bm25Hit> = scores
            .into_iter()
            .filter_map(|(doc_id, score)| {
                let doc = self.docs.get(doc_id)?;
                Some(Bm25Hit {
                    doc_id: doc.meta.doc_id.clone(),
                    entity_id: doc.meta.entity_id.clone(),
                    score,
                })
            })
            .collect();

        // Deterministic sort: highest score first, ties broken ascending by `doc_id`.
        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(k);
        hits
    }

    /// Direct O(|allowed| * |query_terms|) Okapi BM25 scoring when a small pre-scoped candidate
    /// set is provided. Uses the exact same corpus `N`, `df`, and `avgdl` as `search_with_gates`
    /// so scores are bit-for-bit identical while avoiding O(tenant_docs) posting-list scans.
    fn search_allowed_set(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: Option<&ErasedSubjects>,
        allowed: &HashSet<String>,
    ) -> Vec<Bm25Hit> {
        if k == 0 || self.docs.is_empty() || allowed.is_empty() {
            return Vec::new();
        }
        let query_tokens = tokenize(query);
        if query_tokens.is_empty() {
            return Vec::new();
        }

        let n_docs = self.docs.len() as f64;
        let avgdl = (self.total_doc_len as f64 / n_docs).max(1.0);

        // Precompute IDF per query token occurrence once (preserving duplicate query term weights
        // identical to `search_with_gates`).
        let mut term_idfs: Vec<(&str, f64)> = Vec::with_capacity(query_tokens.len());
        let mut total_posting_len = 0usize;
        for term in &query_tokens {
            if let Some(posting) = self.postings.get(term) {
                let df = posting.len() as f64;
                let idf = ((n_docs - df + 0.5) / (df + 0.5) + 1.0).ln();
                term_idfs.push((term.as_str(), idf));
                total_posting_len = total_posting_len.saturating_add(posting.len());
            }
        }
        if term_idfs.is_empty() {
            return Vec::new();
        }

        // Fall back to posting traversal only when the candidate set is larger than the postings.
        if allowed.len().saturating_mul(term_idfs.len()) > total_posting_len {
            return self.search_with_gates(
                tenant_id,
                query,
                k,
                erased,
                |doc_id| allowed.contains(doc_id),
                |_| true,
            );
        }

        let mut hits: Vec<Bm25Hit> = Vec::new();
        for doc_id in allowed {
            let Some(doc) = self.docs.get(doc_id) else {
                continue;
            };
            if let Some(mask) = erased {
                if mask.is_opt_subject_erased(tenant_id, doc.meta.subject_id.as_deref()) {
                    continue;
                }
            }
            let dl = doc.meta.doc_len as f64;
            let mut score = 0.0f64;
            let mut matched = false;
            for &(term, idf) in &term_idfs {
                if let Some(&tf_u32) = doc.term_freqs.get(term) {
                    let tf = tf_u32 as f64;
                    let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl));
                    score += idf * (tf * (BM25_K1 + 1.0)) / denom;
                    matched = true;
                }
            }
            if matched {
                hits.push(Bm25Hit {
                    doc_id: doc.meta.doc_id.clone(),
                    entity_id: doc.meta.entity_id.clone(),
                    score,
                });
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        hits.truncate(k);
        hits
    }
}

/// Multi-tenant, per-tenant-isolated pure-Rust Okapi BM25 inverted index.
#[derive(Debug, Clone, Default)]
pub struct Bm25Index {
    tenants: HashMap<String, TenantBm25>,
}

impl Bm25Index {
    /// Create a new empty BM25 index.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace `doc` in its `tenant_id` partition with immediate write visibility.
    pub fn upsert_doc(&mut self, doc: Bm25Doc) {
        self.tenants
            .entry(doc.tenant_id.clone())
            .or_default()
            .upsert(doc);
    }

    /// Remove `doc_id` from `tenant_id`'s index, dropping its postings and text.
    /// Returns `true` if the document existed.
    pub fn remove_doc(&mut self, tenant_id: &str, doc_id: &str) -> bool {
        let Some(t) = self.tenants.get_mut(tenant_id) else {
            return false;
        };
        let removed = t.remove(doc_id);
        if t.docs.is_empty() {
            self.tenants.remove(tenant_id);
        }
        removed
    }

    /// Physically remove all documents, postings, and text belonging to `(tenant_id, subject_id)`.
    /// Returns the number of documents purged.
    pub fn purge_subject(&mut self, tenant_id: &str, subject_id: &str) -> usize {
        let Some(t) = self.tenants.get_mut(tenant_id) else {
            return 0;
        };
        let purged = t.purge_subject(subject_id);
        if t.docs.is_empty() {
            self.tenants.remove(tenant_id);
        }
        purged
    }

    /// Remove the entire BM25 partition for `tenant_id` (all documents, postings, and subject
    /// mappings), leaving other tenants untouched so multi-replica re-hydration starts cleanly
    /// with zero stale or superseded documents.
    pub fn clear_tenant(&mut self, tenant_id: &str) {
        self.tenants.remove(tenant_id);
    }

    /// Count all live indexed BM25 documents belonging to `(tenant_id, subject_id)` by scanning
    /// document metadata directly (sound even when `subject_id` never appears in document text).
    pub fn count_docs_for_subject(&self, tenant_id: &str, subject_id: &str) -> u64 {
        let Some(t) = self.tenants.get(tenant_id) else {
            return 0;
        };
        t.docs
            .values()
            .filter(|doc| doc.meta.subject_id.as_deref() == Some(subject_id))
            .count() as u64
    }

    /// Search within `tenant_id` using Okapi BM25 (`k1 = 1.2`, `b = 0.75`), enforcing
    /// immediate [`ErasedSubjects`] zero-recall masking with deterministic tie-breaking.
    pub fn search(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: &ErasedSubjects,
    ) -> Vec<Bm25Hit> {
        self.search_filtered(tenant_id, query, k, erased, |_| true)
    }

    /// Search within `tenant_id` using Okapi BM25 (`k1 = 1.2`, `b = 0.75`), enforcing
    /// immediate [`ErasedSubjects`] zero-recall masking and the caller metadata `predicate`,
    /// with deterministic tie-breaking by `doc_id`.
    pub fn search_filtered<F>(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: &ErasedSubjects,
        predicate: F,
    ) -> Vec<Bm25Hit>
    where
        F: Fn(&Bm25DocMeta) -> bool,
    {
        let Some(t) = self.tenants.get(tenant_id) else {
            return Vec::new();
        };
        t.search_with_gates(tenant_id, query, k, Some(erased), |_| true, predicate)
    }

    /// Scoped lexical search over `tenant_id` checking `allow_doc(doc_id)` directly against
    /// posting lists before metadata inspection or scoring, allowing callers (such as
    /// `geometerdb-query`) to restrict BM25 strictly to a pre-scoped candidate set without
    /// touching unrelated subjects.
    pub fn search_scoped(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        allow_doc: impl Fn(&str) -> bool,
    ) -> Vec<Bm25Hit> {
        let Some(t) = self.tenants.get(tenant_id) else {
            return Vec::new();
        };
        t.search_with_gates(tenant_id, query, k, None, allow_doc, |_| true)
    }

    pub(crate) fn search_scoped_with_erased(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: &ErasedSubjects,
        allow_doc: impl Fn(&str) -> bool,
    ) -> Vec<Bm25Hit> {
        let Some(t) = self.tenants.get(tenant_id) else {
            return Vec::new();
        };
        t.search_with_gates(tenant_id, query, k, Some(erased), allow_doc, |_| true)
    }

    /// Scoped candidate lexical search enforcing both [`ErasedSubjects`] and an optional
    /// precomputed `allowed_doc_ids` candidate set.
    pub fn search_candidates(
        &self,
        tenant_id: &str,
        query: &str,
        k: usize,
        erased: &ErasedSubjects,
        allowed_doc_ids: Option<&HashSet<String>>,
    ) -> Vec<Bm25Hit> {
        let Some(t) = self.tenants.get(tenant_id) else {
            return Vec::new();
        };
        match allowed_doc_ids {
            Some(set) => t.search_allowed_set(tenant_id, query, k, Some(erased), set),
            None => t.search_with_gates(tenant_id, query, k, Some(erased), |_| true, |_| true),
        }
    }

    /// Number of indexed documents for `tenant_id`.
    pub fn doc_count(&self, tenant_id: &str) -> usize {
        self.tenants.get(tenant_id).map_or(0, |t| t.docs.len())
    }

    /// Number of distinct terms in `tenant_id`'s inverted posting table.
    pub fn term_count(&self, tenant_id: &str) -> usize {
        self.tenants.get(tenant_id).map_or(0, |t| t.postings.len())
    }

    /// True if `doc_id` is currently stored in `tenant_id`'s index.
    pub fn contains_doc(&self, tenant_id: &str, doc_id: &str) -> bool {
        self.tenants
            .get(tenant_id)
            .is_some_and(|t| t.docs.contains_key(doc_id))
    }

    /// True if `term` (normalized token) still exists in `tenant_id`'s posting lists.
    pub fn contains_term(&self, tenant_id: &str, term: &str) -> bool {
        self.tenants
            .get(tenant_id)
            .is_some_and(|t| t.postings.contains_key(term))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_doc(
        doc_id: &str,
        tenant_id: &str,
        subject_id: Option<&str>,
        branch: &[u8],
        text: &str,
    ) -> Bm25Doc {
        Bm25Doc {
            doc_id: doc_id.to_string(),
            tenant_id: tenant_id.to_string(),
            entity_id: format!("ent_{doc_id}"),
            subject_id: subject_id.map(ToString::to_string),
            plane: "world".to_string(),
            authority_tier: 1,
            branch_prefix: branch.to_vec(),
            text: text.to_string(),
        }
    }

    #[test]
    fn tokenizer_is_deterministic_ascii_alphanumeric() {
        assert_eq!(
            tokenize("Hello, World! Geometer-Memory_v2 (c=1.0)"),
            vec!["hello", "world", "geometer", "memory", "v2", "c", "1", "0"]
        );
        assert!(tokenize("   --- !!! ").is_empty());
    }

    #[test]
    fn bm25_ranking_deterministic_tie_breaking_and_upsert_update() {
        let mut idx = Bm25Index::new();
        let erased = ErasedSubjects::new();

        idx.upsert_doc(mk_doc(
            "d_low",
            "t1",
            None,
            b"root",
            "bitemporal ledger overview and unrelated padding words here",
        ));
        idx.upsert_doc(mk_doc(
            "d_high",
            "t1",
            None,
            b"root",
            "bitemporal ledger receipt receipt attestation",
        ));
        idx.upsert_doc(mk_doc("d_tie_b", "t1", None, b"root", "unique tie token"));
        idx.upsert_doc(mk_doc("d_tie_a", "t1", None, b"root", "unique tie token"));

        let hits = idx.search_filtered("t1", "receipt bitemporal", 10, &erased, |_| true);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].doc_id, "d_high");
        assert_eq!(hits[1].doc_id, "d_low");
        assert!(hits[0].score > hits[1].score);

        let tie_hits = idx.search("t1", "unique tie token", 10, &erased);
        assert_eq!(tie_hits.len(), 2);
        assert_eq!(tie_hits[0].doc_id, "d_tie_a");
        assert_eq!(tie_hits[1].doc_id, "d_tie_b");
        assert_eq!(tie_hits[0].score, tie_hits[1].score);

        idx.upsert_doc(mk_doc("d_high", "t1", None, b"root", "completely different"));
        assert!(!idx.contains_term("t1", "receipt"));
        let after = idx.search_filtered("t1", "receipt", 10, &erased, |_| true);
        assert!(after.is_empty());
    }

    #[test]
    fn bm25_subject_purge_physically_removes_postings_and_text() {
        let mut idx = Bm25Index::new();
        let erased = ErasedSubjects::new();

        idx.upsert_doc(mk_doc(
            "doc_alice_1",
            "t1",
            Some("alice"),
            b"b1",
            "secret_alice_token medical diagnosis",
        ));
        idx.upsert_doc(mk_doc(
            "doc_alice_2",
            "t1",
            Some("alice"),
            b"b1",
            "secret_alice_token billing address",
        ));
        idx.upsert_doc(mk_doc(
            "doc_bob_1",
            "t1",
            Some("bob"),
            b"b1",
            "public bob note medical",
        ));

        assert!(idx.contains_term("t1", "secret"));
        assert!(idx.contains_term("t1", "alice"));
        assert_eq!(idx.doc_count("t1"), 3);

        let purged = idx.purge_subject("t1", "alice");
        assert_eq!(purged, 2);
        assert_eq!(idx.doc_count("t1"), 1);
        assert!(!idx.contains_doc("t1", "doc_alice_1"));
        assert!(!idx.contains_doc("t1", "doc_alice_2"));
        assert!(!idx.contains_term("t1", "secret"));
        assert!(!idx.contains_term("t1", "alice"));
        assert!(!idx.contains_term("t1", "diagnosis"));
        assert!(idx.contains_term("t1", "medical"));

        let hits = idx.search_filtered("t1", "medical", 10, &erased, |_| true);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].doc_id, "doc_bob_1");
    }

    #[test]
    fn bm25_erased_subjects_immediate_zero_recall_and_tenant_branch_isolation() {
        let mut idx = Bm25Index::new();
        let erased = ErasedSubjects::new();

        idx.upsert_doc(mk_doc(
            "a1",
            "tenant_a",
            Some("subj_1"),
            b"/eng/core",
            "transport encryption protocol",
        ));
        idx.upsert_doc(mk_doc(
            "a2",
            "tenant_a",
            Some("subj_2"),
            b"/sales/emea",
            "transport encryption protocol",
        ));
        idx.upsert_doc(mk_doc(
            "b1",
            "tenant_b",
            Some("subj_1"),
            b"/eng/core",
            "transport encryption protocol",
        ));

        let eng_hits = idx.search_filtered("tenant_a", "transport", 10, &erased, |m| {
            m.branch_prefix.starts_with(b"/eng")
        });
        assert_eq!(eng_hits.len(), 1);
        assert_eq!(eng_hits[0].doc_id, "a1");

        erased.mark_erased("tenant_a", "subj_1");
        let after_erase = idx.search_filtered("tenant_a", "transport", 10, &erased, |_| true);
        assert_eq!(after_erase.len(), 1);
        assert_eq!(after_erase[0].doc_id, "a2");

        let tenant_b_hits = idx.search_filtered("tenant_b", "transport", 10, &erased, |_| true);
        assert_eq!(tenant_b_hits.len(), 1);
        assert_eq!(tenant_b_hits[0].doc_id, "b1");
    }

    #[test]
    fn bm25_search_scoped_and_search_candidates_restrict_to_allowed_doc_ids() {
        let mut idx = Bm25Index::new();
        let erased = ErasedSubjects::new();

        idx.upsert_doc(mk_doc(
            "doc_s1",
            "t1",
            Some("subj_1"),
            b"/a",
            "geometer bitemporal policy rule",
        ));
        idx.upsert_doc(mk_doc(
            "doc_s2",
            "t1",
            Some("subj_2"),
            b"/b",
            "geometer bitemporal policy rule rule",
        ));
        idx.upsert_doc(mk_doc(
            "doc_s3",
            "t1",
            Some("subj_3"),
            b"/c",
            "geometer bitemporal policy",
        ));

        let allowed: HashSet<String> = ["doc_s1".to_string(), "doc_s3".to_string()]
            .into_iter()
            .collect();

        let scoped = idx.search_scoped("t1", "geometer policy rule", 10, |id| allowed.contains(id));
        assert_eq!(scoped.len(), 2);
        assert!(scoped.iter().all(|h| h.doc_id != "doc_s2"));
        assert_eq!(scoped[0].doc_id, "doc_s1");

        // `search_candidates` also enforces `ErasedSubjects`.
        erased.mark_erased("t1", "subj_1");
        let cand_hits = idx.search_candidates("t1", "geometer policy", 10, &erased, Some(&allowed));
        assert_eq!(cand_hits.len(), 1);
        assert_eq!(cand_hits[0].doc_id, "doc_s3");
    }

    #[test]
    fn bm25_clear_tenant_removes_only_target_tenant() {
        let mut idx = Bm25Index::new();
        let erased = ErasedSubjects::new();

        idx.upsert_doc(mk_doc(
            "a1",
            "tenant_a",
            Some("subj_a"),
            b"/a",
            "replica resync stale document",
        ));
        idx.upsert_doc(mk_doc(
            "a2",
            "tenant_a",
            None,
            b"/a",
            "replica resync second document",
        ));
        idx.upsert_doc(mk_doc(
            "b1",
            "tenant_b",
            Some("subj_b"),
            b"/b",
            "replica resync untouched tenant",
        ));

        assert_eq!(idx.doc_count("tenant_a"), 2);
        assert_eq!(idx.doc_count("tenant_b"), 1);

        idx.clear_tenant("tenant_a");

        assert_eq!(idx.doc_count("tenant_a"), 0);
        assert_eq!(idx.term_count("tenant_a"), 0);
        assert!(!idx.contains_doc("tenant_a", "a1"));
        assert!(!idx.contains_term("tenant_a", "stale"));
        assert!(idx.search("tenant_a", "replica", 10, &erased).is_empty());

        // Tenant B remains completely intact
        assert_eq!(idx.doc_count("tenant_b"), 1);
        assert!(idx.contains_doc("tenant_b", "b1"));
        let b_hits = idx.search("tenant_b", "replica", 10, &erased);
        assert_eq!(b_hits.len(), 1);
        assert_eq!(b_hits[0].doc_id, "b1");
    }
}
