// Purpose: Phase 2c deterministic quarantine promotion and rejection workflow with taxonomy DAG/semantic guards.
// Provenance: Created 2026-12-07; enforces ADR 0002 (no self-loops, no cycles, no solely-semantic parents)
//             and ADR 0003 (one-shot bound human approval promoting to AuthorityTier::HumanApproved on EpistemicPlane::World).
// Architectural layer: crates/geometerdb-sql (quarantine adjudication & transactional promotion).

use std::collections::BTreeSet;

use geometerdb_core::acl::Sensitivity;
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::taxonomy::TaxonomySkeleton;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::models::{QuarantineItem, QuarantineKind, QuarantineStatus, StoreError, StoredFact};
use crate::store::{
    get_active_world_fact_with_conn, get_quarantine_with_conn, insert_fact_with_conn,
    supersede_fact_with_conn, SqliteStore,
};

/// Errors emitted during quarantine validation and promotion/rejection.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuarantineError {
    #[error("taxonomy promotion rejected (no_self_loops): node '{node_uuid}' cannot be its own parent")]
    SelfLoop { node_uuid: String },
    #[error("taxonomy promotion rejected (no_cycles): linking child '{child_uuid}' under parent '{parent_uuid}' creates a cycle")]
    CycleDetected {
        parent_uuid: String,
        child_uuid: String,
    },
    #[error("taxonomy promotion rejected (check_parent_not_solely_semantic): proposed edge ({parent_uuid:?} -> {child_uuid:?}) has solely_semantic = true")]
    SolelySemanticParent {
        parent_uuid: Option<String>,
        child_uuid: Option<String>,
    },
    #[error("taxonomy promotion rejected: proposed_parent_uuid and proposed_child_uuid are both required")]
    MissingTaxonomyEndpoints,
    #[error("taxonomy promotion rejected: parent node '{0}' does not exist in taxonomy skeleton")]
    UnknownParentNode(String),
    #[error("taxonomy promotion rejected: taxonomy skeleton is required for kind='taxonomy_edge'")]
    MissingTaxonomySkeleton,
    #[error("quarantine item '{quarantine_id}' is already '{current_status}' and cannot be decided again")]
    NotPending {
        quarantine_id: String,
        current_status: String,
    },
    #[error("invalid proposed_fact_json payload: {0}")]
    InvalidProposedFact(String),
}

/// Expected schema for `quarantine.proposed_fact_json` during promotion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposedFactSpec {
    #[serde(default)]
    pub fact_id: Option<String>,
    pub entity_id: String,
    pub predicate: String,
    pub value: Value,
    #[serde(default = "default_sensitivity")]
    pub sensitivity: Sensitivity,
    #[serde(default)]
    pub subject_id: Option<String>,
    #[serde(default)]
    pub branch_prefix_hex: Option<String>,
    #[serde(default)]
    pub episode_id: Option<String>,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub valid_from: Option<i64>,
    #[serde(default)]
    pub valid_to: Option<i64>,
}

fn default_sensitivity() -> Sensitivity {
    Sensitivity::Internal
}

fn default_confidence() -> f64 {
    1.0
}

/// Result of a successful one-shot quarantine promotion.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionOutcome {
    pub quarantine_id: String,
    pub promoted_fact: StoredFact,
    pub superseded_fact_id: Option<String>,
    pub decided_by: String,
    pub decided_at: i64,
}

/// Validate taxonomy promotion invariants (ADR 0002):
/// 1. `check_parent_not_solely_semantic`: rejects `item.solely_semantic == true`.
/// 2. `no_self_loops`: rejects `proposed_parent_uuid == proposed_child_uuid`.
/// 3. `no_cycles`: rejects any link where `proposed_child_uuid` is already an ancestor of
///    `proposed_parent_uuid` on either the primary prefix tree or the full secondary-parent DAG.
pub fn validate_taxonomy_promotion(
    skeleton: &TaxonomySkeleton,
    item: &QuarantineItem,
) -> Result<(), QuarantineError> {
    if item.solely_semantic {
        return Err(QuarantineError::SolelySemanticParent {
            parent_uuid: item.proposed_parent_uuid.clone(),
            child_uuid: item.proposed_child_uuid.clone(),
        });
    }

    let (Some(parent_uuid), Some(child_uuid)) = (
        item.proposed_parent_uuid.as_deref(),
        item.proposed_child_uuid.as_deref(),
    ) else {
        return Err(QuarantineError::MissingTaxonomyEndpoints);
    };

    if parent_uuid.trim().is_empty() || child_uuid.trim().is_empty() {
        return Err(QuarantineError::MissingTaxonomyEndpoints);
    }

    if parent_uuid == child_uuid {
        return Err(QuarantineError::SelfLoop {
            node_uuid: child_uuid.to_string(),
        });
    }

    if skeleton.get(parent_uuid).is_none() {
        return Err(QuarantineError::UnknownParentNode(parent_uuid.to_string()));
    }

    // Fast exact primary-tree ancestry check via ultrametric prefix codes.
    if skeleton.is_ancestor(child_uuid, parent_uuid) {
        return Err(QuarantineError::CycleDetected {
            parent_uuid: parent_uuid.to_string(),
            child_uuid: child_uuid.to_string(),
        });
    }

    // Full DAG reachability walk across primary + secondary parents from `parent_uuid` upward.
    if is_reachable_upward(skeleton, parent_uuid, child_uuid) {
        return Err(QuarantineError::CycleDetected {
            parent_uuid: parent_uuid.to_string(),
            child_uuid: child_uuid.to_string(),
        });
    }

    Ok(())
}

/// Returns `true` if `target_ancestor` is reachable from `start` following `parent_uuid` and
/// `secondary_parents` edges upward in the compiled taxonomy DAG.
fn is_reachable_upward(
    skeleton: &TaxonomySkeleton,
    start: &str,
    target_ancestor: &str,
) -> bool {
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = vec![start];

    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            continue;
        }
        let Some(node) = skeleton.get(curr) else {
            continue;
        };
        if let Some(ref p) = node.parent_uuid {
            if p == target_ancestor {
                return true;
            }
            stack.push(p.as_str());
        }
        for sp in &node.secondary_parents {
            if sp == target_ancestor {
                return true;
            }
            stack.push(sp.as_str());
        }
    }
    false
}

/// Atomically promote a `pending` quarantine item into `facts_eavt` on `EpistemicPlane::World`
/// at `AuthorityTier::HumanApproved` (tier 3), superseding any conflicting active `world` fact at `now`.
///
/// Enforces:
/// - One-shot bound approval: non-`pending` items fail with `QuarantineError::NotPending`.
/// - Taxonomy invariant validation whenever `item.kind == QuarantineKind::TaxonomyEdge`.
/// - All SQL mutations occur in a single atomic transaction.
pub fn promote_quarantine_item(
    store: &SqliteStore,
    tenant_id: &str,
    quarantine_id: &str,
    curator_id: &str,
    now: i64,
    skeleton: Option<&TaxonomySkeleton>,
) -> Result<PromotionOutcome, StoreError> {
    if curator_id.trim().is_empty() {
        return Err(StoreError::InvalidData(
            "curator_id cannot be empty".to_string(),
        ));
    }

    let mut conn = store.lock_conn();
    let tx = conn.transaction()?;

    let item = get_quarantine_with_conn(&tx, tenant_id, quarantine_id)?.ok_or_else(|| {
        StoreError::NotFound(format!(
            "quarantine item '{quarantine_id}' not found in tenant '{tenant_id}'"
        ))
    })?;

    if item.status != QuarantineStatus::Pending {
        return Err(StoreError::Quarantine(QuarantineError::NotPending {
            quarantine_id: item.quarantine_id,
            current_status: item.status.as_str().to_string(),
        }));
    }

    if item.kind == QuarantineKind::TaxonomyEdge {
        let Some(skel) = skeleton else {
            return Err(StoreError::Quarantine(
                QuarantineError::MissingTaxonomySkeleton,
            ));
        };
        validate_taxonomy_promotion(skel, &item)?;
    }

    let spec: ProposedFactSpec =
        serde_json::from_value(item.proposed_fact_json.clone()).map_err(|e| {
            StoreError::Quarantine(QuarantineError::InvalidProposedFact(e.to_string()))
        })?;

    if spec.entity_id.trim().is_empty() || spec.predicate.trim().is_empty() {
        return Err(StoreError::Quarantine(
            QuarantineError::InvalidProposedFact(
                "entity_id and predicate must be non-empty".to_string(),
            ),
        ));
    }

    // Supersede conflicting active world fact if present (either by active lookup or explicit existing_fact_id).
    let mut superseded_fact_id: Option<String> = None;
    if let Some(active) =
        get_active_world_fact_with_conn(&tx, tenant_id, &spec.entity_id, &spec.predicate, now)?
    {
        if supersede_fact_with_conn(&tx, tenant_id, &active.fact_id, now)? {
            superseded_fact_id = Some(active.fact_id);
        }
    } else if let Some(ref existing_id) = item.existing_fact_id {
        if supersede_fact_with_conn(&tx, tenant_id, existing_id, now)? {
            superseded_fact_id = Some(existing_id.clone());
        }
    }

    let fact_id = spec
        .fact_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("fact_{}", Uuid::new_v4().simple()));

    let valid_from = spec.valid_from.unwrap_or(now);
    let valid_to = spec.valid_to.unwrap_or(INFINITY_TS);
    let branch_prefix_hex = spec
        .branch_prefix_hex
        .or_else(|| item.branch_prefix_hex.clone());
    let episode_sha256s: Vec<String> = item.episode_sha256.iter().cloned().collect();
    let canonical_val = to_jcs_bytes(&spec.value)
        .map_err(|e| StoreError::InvalidData(format!("value JCS canonicalization failed: {e}")))?;

    let subject_id = spec.subject_id.or_else(|| item.subject_id.clone());
    let fact_digest = compute_fact_digest(
        tenant_id.as_bytes(),
        &fact_id,
        EpistemicPlane::World,
        &spec.predicate,
        AuthorityTier::HumanApproved,
        subject_id.as_deref(),
        &canonical_val,
        valid_from,
        valid_to,
        &episode_sha256s,
    );

    let promoted_fact = StoredFact {
        tenant_id: tenant_id.to_string(),
        fact_id,
        plane: EpistemicPlane::World,
        entity_id: spec.entity_id,
        predicate: spec.predicate,
        value_json: Some(spec.value),
        value_cipher: None,
        authority_tier: AuthorityTier::HumanApproved,
        sensitivity: spec.sensitivity,
        subject_id,
        branch_prefix_hex,
        episode_id: spec.episode_id,
        episode_sha256: item.episode_sha256.clone(),
        span_start: item.span_start,
        span_end: item.span_end,
        extractor_id: item.extractor_id.clone(),
        confidence: spec.confidence,
        valid_from,
        valid_to,
        recorded_at: now,
        superseded_at: INFINITY_TS,
        fact_digest,
        erased: false,
        search_text: None,
    };

    insert_fact_with_conn(&tx, &promoted_fact)?;

    let decision_note = format!("promoted to fact_id={}", promoted_fact.fact_id);
    let updated = tx.execute(
        "UPDATE quarantine
         SET status = 'approved', decided_by = ?1, decided_at = ?2, decision_note = ?3
         WHERE tenant_id = ?4 AND quarantine_id = ?5 AND status = 'pending'",
        params![
            curator_id,
            now,
            decision_note,
            tenant_id,
            quarantine_id,
        ],
    )?;
    if updated != 1 {
        return Err(StoreError::Quarantine(QuarantineError::NotPending {
            quarantine_id: quarantine_id.to_string(),
            current_status: "non-pending".to_string(),
        }));
    }

    tx.commit()?;

    Ok(PromotionOutcome {
        quarantine_id: quarantine_id.to_string(),
        promoted_fact,
        superseded_fact_id,
        decided_by: curator_id.to_string(),
        decided_at: now,
    })
}

/// Atomically reject a `pending` quarantine item with curator attribution and optional note.
pub fn reject_quarantine_item(
    store: &SqliteStore,
    tenant_id: &str,
    quarantine_id: &str,
    curator_id: &str,
    now: i64,
    decision_note: Option<&str>,
) -> Result<QuarantineItem, StoreError> {
    if curator_id.trim().is_empty() {
        return Err(StoreError::InvalidData(
            "curator_id cannot be empty".to_string(),
        ));
    }

    let mut conn = store.lock_conn();
    let tx = conn.transaction()?;

    let existing = get_quarantine_with_conn(&tx, tenant_id, quarantine_id)?.ok_or_else(|| {
        StoreError::NotFound(format!(
            "quarantine item '{quarantine_id}' not found in tenant '{tenant_id}'"
        ))
    })?;

    if existing.status != QuarantineStatus::Pending {
        return Err(StoreError::Quarantine(QuarantineError::NotPending {
            quarantine_id: existing.quarantine_id,
            current_status: existing.status.as_str().to_string(),
        }));
    }

    let updated = tx.execute(
        "UPDATE quarantine
         SET status = 'rejected', decided_by = ?1, decided_at = ?2, decision_note = ?3
         WHERE tenant_id = ?4 AND quarantine_id = ?5 AND status = 'pending'",
        params![curator_id, now, decision_note, tenant_id, quarantine_id],
    )?;
    if updated != 1 {
        return Err(StoreError::Quarantine(QuarantineError::NotPending {
            quarantine_id: quarantine_id.to_string(),
            current_status: "non-pending".to_string(),
        }));
    }

    let result = get_quarantine_with_conn(&tx, tenant_id, quarantine_id)?
        .ok_or_else(|| StoreError::NotFound(quarantine_id.to_string()))?;
    tx.commit()?;
    Ok(result)
}
