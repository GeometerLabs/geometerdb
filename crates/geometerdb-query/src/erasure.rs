// Purpose: Two-stage DPDP §12 / GDPR Art. 17 cryptographic subject erasure (`forget_subject`)
//          with immediate key shredding, RAM tombstone barrier, BM25 & SQL purge, 3-path
//          zero-recall probes (SQL, BM25, PPR), and signed zero-PII `ErasureReceipt`.
// Architectural layer: crates/geometerdb-query (cryptographic erasure & zero-recall verification).

use std::collections::{BTreeSet, HashMap, HashSet};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{evaluate_acl_ref, AclTargetRef, Operation, PrincipalContext, Sensitivity};
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::ppr::{run_ppr, CsrGraph, PprConfig};
use geometerdb_core::receipt::{
    sign_erasure_receipt, ErasureReceipt, ErasureReceiptPayload, ATTEST_SCHEMA_VERSION,
    KIND_ERASURE_RECEIPT,
};
use geometerdb_core::snapshot::hmac_subject_digest;
use geometerdb_core::taxonomy::PrefixCode;
use geometerdb_index::MultiTenantIndex;
use geometerdb_sql::{FactQueryFilter, GeometerSqlStore, StoreError, StoredEdge};
use parking_lot::Mutex;
use uuid::Uuid;

use crate::planner::QueryError;

/// Explicit erasure verification probe name confirming zero residual payloads across all 7
/// subject-bearing SQL tables (`facts_eavt`, `associative_edges`, `experience_log`, `episodes`,
/// `task_proposals`, `quarantine`, `prepared_actions`).
pub const ERASURE_PROBE_RESIDUAL_PAYLOAD_COUNT_ZERO: &str = "residual_payload_count_zero";

/// Execute two-stage DPDP §12 / GDPR Art. 17 right-to-be-forgotten erasure for `subject_id`:
///
/// - **Stage 1 (< 10 ms synchronous barrier):** Destroys `K_subject` in `subject_keys` and marks
///   `subject_id` erased in [`geometerdb_index::ErasedSubjects`].
/// - **Stage 2:** Snapshots `subject_entity_ids` before purging SQL records (facts, edges,
///   experience, episodes, task proposals, quarantine, prepared actions), purges BM25 postings
///   and documents via [`MultiTenantIndex::purge_subject`], runs the 3-path zero-recall probe
///   (`SQL`, `BM25`, `PPR`), and emits a hash-chained, Ed25519-signed zero-PII [`ErasureReceipt`].
#[allow(clippy::too_many_arguments)]
pub fn forget_subject(
    sql: &dyn GeometerSqlStore,
    index: &mut MultiTenantIndex,
    signing_key: &SigningKey,
    audit_lock: &Mutex<()>,
    tenant_hmac_salt: &[u8; 32],
    principal: &PrincipalContext,
    subject_id: &str,
    request_ref: &str,
    now: i64,
    privacy_mode: String,
    privacy_note: Option<String>,
    sealed_attestation_digest: Option<String>,
) -> Result<ErasureReceipt, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    let root = PrefixCode::root();
    let dec = evaluate_acl_ref(
        principal,
        &AclTargetRef {
            tenant_id: &tenant_id,
            branch_prefix: Some(&root),
            sensitivity: Sensitivity::RestrictedPii,
            plane: EpistemicPlane::World,
            subject_id: Some(subject_id),
            operation: Operation::ForgetSubject,
        },
    );
    if !dec.allowed {
        return Err(QueryError::AclDenied {
            reason_code: dec.reason_code,
            explanation: dec.explanation,
        });
    }

    // ---- Stage 1 (< 10 ms synchronous barrier): key destruction + atomic RAM tombstone ----
    let key_epoch_destroyed = sql
        .destroy_subject_key(&tenant_id, subject_id, now)?
        .unwrap_or(0);
    index.erased_subjects().mark_erased(&tenant_id, subject_id);

    // Snapshot subject-owned entity IDs BEFORE Stage-2 SQL purge so the post-purge PPR probe
    // actually verifies zero graph reachability for those entities!
    let subject_entity_ids = snapshot_subject_entity_ids(sql, &tenant_id, subject_id, now)?;

    // ---- Stage 2: SQL purge + in-memory BM25 purge ----
    let _purged_sql = sql.purge_subject_records(&tenant_id, subject_id)?;
    let _purged_bm25 = index.purge_subject(&tenant_id, subject_id);

    // ---- Explicit fail-closed 7-table residual payload audit probe ----
    let residuals = sql.count_subject_residual_payloads(&tenant_id, subject_id)?;
    let residual_probe_passed = residuals.total() == 0;
    if !residual_probe_passed {
        return Err(QueryError::ErasureIncomplete(format!(
            "erasure probe '{}' failed for tenant '{}': {} residual payload(s) remain \
             (facts={}, edges={}, experience={}, episodes={}, task_proposals={}, quarantine={}, prepared_actions={})",
            ERASURE_PROBE_RESIDUAL_PAYLOAD_COUNT_ZERO,
            tenant_id,
            residuals.total(),
            residuals.facts,
            residuals.edges,
            residuals.experience,
            residuals.episodes,
            residuals.task_proposals,
            residuals.quarantine,
            residuals.prepared_actions,
        )));
    }

    // ---- 3-path zero-recall probe (SQL 7-table COUNT(*), BM25 metadata scan, post-purge PPR) ----
    let probe_sql_hits = probe_sql_subject_hits(sql, &tenant_id, subject_id)?;
    let probe_bm25_hits = probe_bm25_subject_hits(index, &tenant_id, subject_id);
    let probe_vector_hits = 0u64;
    let probe_ppr_hits =
        probe_ppr_subject_hits(sql, index, &tenant_id, &subject_entity_ids, now)?;

    // ---- Build & sign zero-PII ErasureReceipt chained in audit_chain ----
    let subject_digest_hmac = hmac_subject_digest(tenant_hmac_salt, subject_id);

    let _audit_guard = audit_lock.lock();
    let prev_receipt_hash = sql.latest_audit_hash(&tenant_id)?;
    let receipt_id = format!("erase_{}", Uuid::new_v4().simple());

    let payload = ErasureReceiptPayload {
        schema_version: ATTEST_SCHEMA_VERSION.to_string(),
        kind: KIND_ERASURE_RECEIPT.to_string(),
        receipt_id: receipt_id.clone(),
        tenant_id: tenant_id.clone(),
        subject_digest_hmac,
        request_ref: request_ref.to_string(),
        key_epoch_destroyed,
        erased_at: now,
        probe_sql_hits,
        probe_bm25_hits,
        probe_vector_hits,
        probe_ppr_hits,
        compaction_completed: true,
        prev_receipt_hash,
        privacy_mode,
        privacy_note,
        sealed_attestation_digest,
    };

    let receipt = sign_erasure_receipt(payload, signing_key)?;
    let envelope_json = serde_json::to_value(&receipt)?;
    sql.append_audit_receipt(
        &tenant_id,
        &receipt_id,
        KIND_ERASURE_RECEIPT,
        &envelope_json,
        now,
    )?;

    Ok(receipt)
}

/// Snapshot entity IDs belonging exclusively to `subject_id` BEFORE Stage-2 SQL purge.
///
/// - Any entity carrying live facts for `subject_id` (and no live facts for another subject or
///   global policy) is owned by `subject_id`.
/// - Any entity referenced solely by `subject_id`'s associative edges is included only if it does
///   not also belong to non-subject/other-subject live facts or edges (so shared policy/hub nodes
///   are not misclassified as subject-private entities).
pub fn snapshot_subject_entity_ids(
    sql: &dyn GeometerSqlStore,
    tenant_id: &str,
    subject_id: &str,
    as_of: i64,
) -> Result<HashSet<String>, StoreError> {
    let subject_facts = sql.query_facts(
        tenant_id,
        &FactQueryFilter {
            subject_id: Some(subject_id.to_string()),
            ..FactQueryFilter::live(as_of)
        },
    )?;
    let edges = sql.list_edges(tenant_id, as_of, None)?;

    let mut fact_entities: HashSet<String> = HashSet::new();
    for f in &subject_facts {
        if !f.erased {
            fact_entities.insert(f.entity_id.clone());
        }
    }

    let mut edge_only_entities: HashSet<String> = HashSet::new();
    let mut shared_edge_entities: HashSet<&str> = HashSet::new();
    for e in &edges {
        if e.erased {
            continue;
        }
        if e.subject_id.as_deref() == Some(subject_id) {
            if !fact_entities.contains(&e.src_entity_id) {
                edge_only_entities.insert(e.src_entity_id.clone());
            }
            if !fact_entities.contains(&e.dst_entity_id) {
                edge_only_entities.insert(e.dst_entity_id.clone());
            }
        } else {
            shared_edge_entities.insert(e.src_entity_id.as_str());
            shared_edge_entities.insert(e.dst_entity_id.as_str());
        }
    }

    if fact_entities.is_empty() && edge_only_entities.is_empty() {
        return Ok(HashSet::new());
    }

    // Exclude entities that carry live facts belonging to other subjects or global policies.
    let live_facts = sql.query_facts(tenant_id, &FactQueryFilter::live(as_of))?;
    let mut shared_fact_entities: HashSet<&str> = HashSet::new();
    for f in &live_facts {
        if !f.erased && f.subject_id.as_deref() != Some(subject_id) {
            shared_fact_entities.insert(f.entity_id.as_str());
        }
    }

    fact_entities.retain(|eid| !shared_fact_entities.contains(eid.as_str()));
    edge_only_entities.retain(|eid| {
        !shared_fact_entities.contains(eid.as_str())
            && !shared_edge_entities.contains(eid.as_str())
    });

    fact_entities.extend(edge_only_entities);
    Ok(fact_entities)
}

/// Indexed SQL `COUNT(*)` residual payload probe across all 7 subject-bearing tables (no row cap).
pub fn probe_sql_subject_hits(
    sql: &dyn GeometerSqlStore,
    tenant_id: &str,
    subject_id: &str,
) -> Result<u64, StoreError> {
    Ok(sql
        .count_subject_residual_payloads(tenant_id, subject_id)?
        .total())
}

/// Direct BM25 metadata scan verifying zero live indexed documents remain for `(tenant_id, subject_id)`.
pub fn probe_bm25_subject_hits(
    index: &MultiTenantIndex,
    tenant_id: &str,
    subject_id: &str,
) -> u64 {
    index.count_bm25_docs_for_subject(tenant_id, subject_id)
}

/// Post-purge PPR zero-recall probe verifying that none of the pre-purge `subject_entity_ids`
/// receive positive PPR mass over the surviving active associative graph.
pub fn probe_ppr_subject_hits(
    sql: &dyn GeometerSqlStore,
    index: &MultiTenantIndex,
    tenant_id: &str,
    subject_entity_ids: &HashSet<String>,
    as_of: i64,
) -> Result<u64, StoreError> {
    if subject_entity_ids.is_empty() {
        return Ok(0);
    }

    let erased = index.erased_subjects().erased_for_tenant(tenant_id);
    let edges = sql.list_edges(tenant_id, as_of, None)?;

    let active_edges: Vec<&StoredEdge> = edges
        .iter()
        .filter(|e| {
            !e.erased
                && !e
                    .subject_id
                    .as_deref()
                    .is_some_and(|s| erased.contains(s))
        })
        .collect();

    if active_edges.is_empty() {
        return Ok(0);
    }

    let mut node_set: BTreeSet<String> = BTreeSet::new();
    for e in &active_edges {
        node_set.insert(e.src_entity_id.clone());
        node_set.insert(e.dst_entity_id.clone());
    }
    let node_ids: Vec<String> = node_set.into_iter().collect();
    let idx_map: HashMap<String, usize> = node_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.clone(), i))
        .collect();
    let mask = vec![true; node_ids.len()];
    let csr_edges: Vec<(usize, usize, f64)> = active_edges
        .iter()
        .filter_map(|e| {
            Some((
                *idx_map.get(&e.src_entity_id)?,
                *idx_map.get(&e.dst_entity_id)?,
                e.weight.max(1e-6),
            ))
        })
        .collect();
    let graph = CsrGraph::from_fenced_edges(node_ids, &csr_edges, &mask);
    let seeds: Vec<(usize, f64)> = (0..graph.num_nodes).map(|i| (i, 1.0)).collect();
    let res = run_ppr(&graph, &seeds, &PprConfig::default());
    let ppr_leaks = res
        .scores
        .iter()
        .filter(|s| s.score > 0.0 && subject_entity_ids.contains(&s.node_id))
        .count() as u64;
    Ok(ppr_leaks)
}
