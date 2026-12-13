// Purpose: Phase 3 Task-Scoped Proposed Writes & Re-Validated Atomic Merge Engine (`open_task`,
//          `propose_write`, `merge_task`) preventing silent `world` mutation, enforcing live
//          ACL/delegation/snapshot re-validation, and executing idempotent atomic merges (ADR 0003).
// Architectural layer: crates/geometerdb-query (task proposal & merge adjudication layer).

use std::collections::BTreeSet;

use geometerdb_core::acl::{evaluate_acl, AclTarget, Operation, PrincipalContext, Sensitivity};
use geometerdb_core::authority::{AuthorityTier, ProtectedNamespaces};
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::incremental_snapshot::SnapshotAccumulator;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::poison::{scan_json_value, scan_text, PoisonVerdict};
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::{
    derive_proposal_fact_id, derive_proposal_quarantine_id, evaluate_proposal_merge, MergeContext,
    MergeDisposition, ProposedDelta, TaskStatus,
};
use geometerdb_index::{Bm25Doc, MultiTenantIndex};
use geometerdb_sql::{
    GeometerSqlStore, QuarantineItem, QuarantineKind, QuarantineStatus, StoredAgentTask,
    StoredFact, StoredTaskProposal, TaskMergeItemWrite,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::planner::{
    collect_erased_subjects, decode_prefix_opt, load_taxonomy_skeleton, QueryError,
};

/// Candidate task-scoped write delta submitted via [`propose_write`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposalInput {
    pub entity_id: String,
    pub predicate: String,
    pub value_json: Value,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub episode_sha256: String,
    pub span_start: Option<u32>,
    pub span_end: Option<u32>,
    pub extractor_id: Option<String>,
    pub confidence: f64,
    pub touches_guarded_predicate: bool,
    pub referenced_fact_ids: Vec<String>,
}

/// Deterministic merge outcome for a single proposal inside [`TaskMergeReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskMergeItemResult {
    pub proposal_id: String,
    pub disposition: MergeDisposition,
    pub reason_code: String,
    pub created_fact_id: Option<String>,
    pub quarantine_id: Option<String>,
}

/// Aggregate re-validated merge report returned by [`merge_task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskMergeReport {
    pub task_id: String,
    pub status: TaskStatus,
    pub base_snapshot_id: String,
    pub current_snapshot_id: String,
    pub base_acl_revision: u64,
    pub current_acl_revision: u64,
    pub results: Vec<TaskMergeItemResult>,
}

/// Open a new agent task pinned to the tenant's current `base_snapshot_id` (O(1) lookup) and
/// monotonic `base_acl_revision`.
pub fn open_task(
    sql: &dyn GeometerSqlStore,
    principal: &PrincipalContext,
    now: i64,
) -> Result<StoredAgentTask, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    if principal.effective.tenant_mismatch || principal.effective.subject_scope_conflict {
        return Err(QueryError::AclDenied {
            reason_code: "principal_context_invalid".to_string(),
            explanation: "principal has tenant mismatch or conflicting subject scope".to_string(),
        });
    }

    let can_propose = principal
        .effective
        .allowed_operations
        .iter()
        .any(|op| {
            matches!(
                op,
                Operation::ProposeMemory | Operation::WriteFact | Operation::UpdateBlock
            )
        });
    if !can_propose {
        return Err(QueryError::AclDenied {
            reason_code: "role_operation_denied".to_string(),
            explanation: "effective principal roles do not permit opening a write-proposal task"
                .to_string(),
        });
    }

    let base_acl_revision = sql.get_acl_revision(&tenant_id)?;
    let base_snapshot_id = current_snapshot_id_or_empty(sql, &tenant_id)?;

    let task = StoredAgentTask {
        tenant_id,
        task_id: format!("task_{}", Uuid::new_v4().simple()),
        principal_id: principal.agent_or_actor.principal_id.clone(),
        delegated_subject_id: principal.effective.subject_scope.clone(),
        base_snapshot_id,
        base_acl_revision,
        status: TaskStatus::Open,
        created_at: now,
        closed_at: None,
    };

    sql.create_task(&task)?;
    Ok(task)
}

/// Attach a sourced write proposal to an open agent task without mutating `facts_eavt`.
pub fn propose_write(
    sql: &dyn GeometerSqlStore,
    principal: &PrincipalContext,
    task_id: &str,
    input: ProposalInput,
    now: i64,
) -> Result<StoredTaskProposal, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    if principal.effective.tenant_mismatch || principal.effective.subject_scope_conflict {
        return Err(QueryError::AclDenied {
            reason_code: "principal_context_invalid".to_string(),
            explanation: "principal has tenant mismatch or conflicting subject scope".to_string(),
        });
    }

    let task = sql
        .get_task(&tenant_id, task_id)?
        .ok_or_else(|| QueryError::NotFound(format!("task '{task_id}' not found")))?;

    if task.status != TaskStatus::Open {
        return Err(QueryError::InvalidArgument(format!(
            "task '{}' is already '{}' and cannot accept new proposals",
            task.task_id,
            task.status.as_str()
        )));
    }
    if task.principal_id != principal.agent_or_actor.principal_id {
        return Err(QueryError::AclDenied {
            reason_code: "task_principal_mismatch".to_string(),
            explanation: format!(
                "principal '{}' cannot attach proposals to task '{}' owned by '{}'",
                principal.agent_or_actor.principal_id, task.task_id, task.principal_id
            ),
        });
    }
    if input.entity_id.trim().is_empty() || input.predicate.trim().is_empty() {
        return Err(QueryError::InvalidArgument(
            "proposal entity_id and predicate must be non-empty".to_string(),
        ));
    }

    let protected_ns = ProtectedNamespaces::default_enterprise();
    let touches_guarded_predicate =
        input.touches_guarded_predicate || protected_ns.is_protected(&input.predicate);

    let proposal = StoredTaskProposal {
        tenant_id,
        proposal_id: format!("prop_{}", Uuid::new_v4().simple()),
        task_id: task.task_id,
        entity_id: input.entity_id,
        predicate: input.predicate,
        value_json: input.value_json,
        plane: input.plane,
        authority_tier: input.authority_tier,
        sensitivity: input.sensitivity,
        subject_id: input.subject_id,
        branch_prefix_hex: input.branch_prefix_hex,
        episode_sha256: input.episode_sha256,
        span_start: input.span_start,
        span_end: input.span_end,
        extractor_id: input.extractor_id,
        confidence: input.confidence,
        touches_guarded_predicate,
        referenced_fact_ids: input.referenced_fact_ids,
        disposition: MergeDisposition::Pending,
        reason_code: None,
        created_at: now,
        created_fact_id: None,
        quarantine_id: None,
        erased: false,
    };

    sql.insert_task_proposal(&proposal)?;
    Ok(proposal)
}

/// Re-validate every proposal in `task_id` against live ACL revision, delegation status,
/// referenced fact versions, and `world` plane / guarded-predicate invariants, then persist
/// the entire merge in a single atomic transaction (`merge_task_atomic`):
///
/// - Already-closed tasks replay idempotently from persisted `task_proposals` with zero writes.
/// - `Accepted` -> deterministic `derive_proposal_fact_id`, inserted into `facts_eavt` (strictly
///   non-`world` plane!) and indexed into BM25 only after atomic SQL commit succeeds.
/// - `Quarantined` -> deterministic `derive_proposal_quarantine_id`, inserted into `quarantine`
///   with `subject_id` and source provenance preserved (zero mutation to `facts_eavt`).
/// - `RejectedStale` / `RejectedRevoked` -> persists disposition & reason on `task_proposals`
///   with zero mutation to `facts_eavt`.
pub fn merge_task(
    sql: &dyn GeometerSqlStore,
    index: &mut MultiTenantIndex,
    tenant_hmac_salt: &[u8; 32],
    principal: &PrincipalContext,
    task_id: &str,
    as_of: i64,
    now: i64,
) -> Result<TaskMergeReport, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    let task = sql
        .get_task(&tenant_id, task_id)?
        .ok_or_else(|| QueryError::NotFound(format!("task '{task_id}' not found")))?;

    let current_acl_revision = sql.get_acl_revision(&tenant_id)?;
    let current_snapshot_id = current_snapshot_id_or_empty(sql, &tenant_id)?;

    // Idempotent replay when the task is already closed: zero additional writes.
    if task.status != TaskStatus::Open {
        let proposals = sql.list_task_proposals(&tenant_id, task_id)?;
        let results = proposals_to_merge_results(proposals);
        return Ok(TaskMergeReport {
            task_id: task.task_id,
            status: task.status,
            base_snapshot_id: task.base_snapshot_id,
            current_snapshot_id,
            base_acl_revision: task.base_acl_revision,
            current_acl_revision,
            results,
        });
    }

    let erased_subjects = collect_erased_subjects(sql, index, &tenant_id)?;
    let protected_ns = ProtectedNamespaces::default_enterprise();
    let proposals = sql.list_task_proposals(&tenant_id, task_id)?;

    let mut writes: Vec<TaskMergeItemWrite> = Vec::with_capacity(proposals.len());
    let mut facts_to_index: Vec<StoredFact> = Vec::new();

    for prop in proposals {
        // 1. Live delegation check.
        let delegation_still_valid = if principal.effective.tenant_mismatch
            || principal.effective.subject_scope_conflict
            || task.principal_id != principal.agent_or_actor.principal_id
        {
            false
        } else if let Some(ref task_sub) = task.delegated_subject_id {
            principal.effective.subject_scope.as_deref() == Some(task_sub.as_str())
                && !erased_subjects.contains(task_sub)
        } else {
            true
        };

        // 2. Live principal branch / sensitivity / operation / subject_scope ACL check.
        let required_op = if prop.plane == EpistemicPlane::Experience {
            Operation::RecordExperience
        } else if prop.authority_tier <= AuthorityTier::ExtractedProposed {
            Operation::ProposeMemory
        } else {
            Operation::WriteFact
        };

        let branch_prefix = decode_prefix_opt(prop.branch_prefix_hex.as_deref());
        // For World proposals submitted at <= ExtractedProposed, evaluate branch/sensitivity/role
        // authorization against an allowed non-world plane if World isn't listed, so an otherwise
        // authorized agent trying to write World gets cleanly Quarantined (ERR_WORLD_WRITE_BLOCKED)
        // rather than misclassified, while a revoked/branch-denied agent gets RejectedRevoked.
        let acl_plane = if prop.plane == EpistemicPlane::World
            && !principal
                .effective
                .allowed_planes
                .contains(&EpistemicPlane::World)
        {
            principal
                .effective
                .allowed_planes
                .first()
                .copied()
                .unwrap_or(EpistemicPlane::Observation)
        } else {
            prop.plane
        };

        let acl_dec = evaluate_acl(
            principal,
            &AclTarget {
                tenant_id: tenant_id.clone(),
                branch_prefix,
                sensitivity: prop.sensitivity,
                plane: acl_plane,
                subject_id: prop.subject_id.clone(),
                operation: required_op,
            },
        );
        let principal_still_authorized = !prop.erased
            && acl_dec.allowed
            && !prop
                .subject_id
                .as_deref()
                .is_some_and(|s| erased_subjects.contains(s));

        // 3. Re-check every referenced fact ID for staleness (superseded, erased, or replaced).
        let referenced_facts_unchanged = check_referenced_facts_unchanged(
            sql,
            &tenant_id,
            &prop.referenced_fact_ids,
            as_of,
            &erased_subjects,
        )?;

        // 4. Check world conflict and guarded predicates.
        let existing_world =
            sql.get_active_world_fact(&tenant_id, &prop.entity_id, &prop.predicate, as_of)?;
        let conflicts_with_world = existing_world
            .as_ref()
            .is_some_and(|w| w.value_json.as_ref() != Some(&prop.value_json));
        let target_is_world_plane = prop.plane == EpistemicPlane::World;
        let touches_guarded_predicate =
            prop.touches_guarded_predicate || protected_ns.is_protected(&prop.predicate);

        let delta = ProposedDelta {
            proposal_id: prop.proposal_id.clone(),
            entity_id: prop.entity_id.clone(),
            predicate: prop.predicate.clone(),
            value_json: prop.value_json.clone(),
            plane: prop.plane,
            authority_tier: prop.authority_tier,
            sensitivity: prop.sensitivity,
            subject_id: prop.subject_id.clone(),
            branch_prefix_hex: prop.branch_prefix_hex.clone(),
            episode_sha256: prop.episode_sha256.clone(),
            span_start: prop.span_start.map(u64::from).unwrap_or(0),
            span_end: prop.span_end.map(u64::from).unwrap_or(0),
            extractor_id: prop
                .extractor_id
                .clone()
                .unwrap_or_else(|| principal.agent_or_actor.principal_id.clone()),
            confidence: prop.confidence,
            touches_guarded_predicate,
        };

        let merge_ctx = MergeContext {
            base_snapshot_id: task.base_snapshot_id.clone(),
            current_snapshot_id: current_snapshot_id.clone(),
            base_acl_revision: task.base_acl_revision,
            current_acl_revision,
            principal_still_authorized,
            delegation_still_valid,
            referenced_facts_unchanged,
            conflicts_with_world,
            target_is_world_plane,
        };

        let (mut disposition, mut reason) = evaluate_proposal_merge(&delta, &merge_ctx);

        // Defense-in-depth poison/secret screening: never admit poisoned payloads into facts_eavt.
        if disposition == MergeDisposition::Accepted {
            if let PoisonVerdict::Refused { rule, .. } = scan_text(&prop.predicate) {
                disposition = MergeDisposition::Quarantined;
                reason = format!(
                    "ERR_POISON_BLOCKED: predicate '{}' matched poison rule '{rule}' and was quarantined",
                    prop.predicate
                );
            } else if let PoisonVerdict::Refused { rule, .. } = scan_json_value(&prop.value_json) {
                disposition = MergeDisposition::Quarantined;
                reason = format!(
                    "ERR_POISON_BLOCKED: value on ({}:{}) matched poison rule '{rule}' and was quarantined",
                    prop.entity_id, prop.predicate
                );
            }
        }

        match disposition {
            MergeDisposition::Accepted => {
                // Hard safety fence: task merge NEVER writes directly to EpistemicPlane::World.
                debug_assert_ne!(prop.plane, EpistemicPlane::World);
                if prop.plane == EpistemicPlane::World {
                    let q_id =
                        derive_proposal_quarantine_id(&tenant_id, task_id, &prop.proposal_id);
                    let q_item = build_proposal_quarantine_item(
                        &tenant_id,
                        &q_id,
                        &prop,
                        existing_world.as_ref(),
                        "ERR_WORLD_WRITE_BLOCKED",
                        conflicts_with_world,
                        now,
                    );
                    writes.push(TaskMergeItemWrite {
                        proposal_id: prop.proposal_id,
                        disposition: MergeDisposition::Quarantined,
                        reason_code: "ERR_WORLD_WRITE_BLOCKED".to_string(),
                        fact_to_insert: None,
                        quarantine_to_insert: Some(q_item),
                    });
                    continue;
                }

                let fact_id = derive_proposal_fact_id(&tenant_id, task_id, &prop.proposal_id);
                let canonical_val = to_jcs_bytes(&prop.value_json).unwrap_or_default();
                let episodes: Vec<String> = if prop.episode_sha256.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![prop.episode_sha256.clone()]
                };
                let fact_digest = compute_fact_digest(
                    tenant_hmac_salt,
                    &fact_id,
                    prop.plane,
                    &prop.predicate,
                    prop.authority_tier,
                    prop.subject_id.as_deref(),
                    &canonical_val,
                    as_of,
                    INFINITY_TS,
                    &episodes,
                );

                let stored_fact = StoredFact {
                    tenant_id: tenant_id.clone(),
                    fact_id,
                    plane: prop.plane,
                    entity_id: prop.entity_id,
                    predicate: prop.predicate,
                    value_json: Some(prop.value_json),
                    value_cipher: None,
                    authority_tier: prop.authority_tier,
                    sensitivity: prop.sensitivity,
                    subject_id: prop.subject_id,
                    branch_prefix_hex: prop.branch_prefix_hex,
                    episode_id: None,
                    episode_sha256: if prop.episode_sha256.trim().is_empty() {
                        None
                    } else {
                        Some(prop.episode_sha256)
                    },
                    span_start: prop.span_start.map(u64::from),
                    span_end: prop.span_end.map(u64::from),
                    extractor_id: prop.extractor_id,
                    confidence: prop.confidence,
                    valid_from: as_of,
                    valid_to: INFINITY_TS,
                    recorded_at: now,
                    superseded_at: INFINITY_TS,
                    fact_digest,
                    erased: false,
                    search_text: None,
                };

                facts_to_index.push(stored_fact.clone());
                writes.push(TaskMergeItemWrite {
                    proposal_id: prop.proposal_id,
                    disposition: MergeDisposition::Accepted,
                    reason_code: reason,
                    fact_to_insert: Some(stored_fact),
                    quarantine_to_insert: None,
                });
            }
            MergeDisposition::Quarantined => {
                let q_id = derive_proposal_quarantine_id(&tenant_id, task_id, &prop.proposal_id);
                let q_item = build_proposal_quarantine_item(
                    &tenant_id,
                    &q_id,
                    &prop,
                    existing_world.as_ref(),
                    &reason,
                    conflicts_with_world,
                    now,
                );
                writes.push(TaskMergeItemWrite {
                    proposal_id: prop.proposal_id,
                    disposition: MergeDisposition::Quarantined,
                    reason_code: reason,
                    fact_to_insert: None,
                    quarantine_to_insert: Some(q_item),
                });
            }
            MergeDisposition::RejectedStale | MergeDisposition::RejectedRevoked => {
                writes.push(TaskMergeItemWrite {
                    proposal_id: prop.proposal_id,
                    disposition,
                    reason_code: reason,
                    fact_to_insert: None,
                    quarantine_to_insert: None,
                });
            }
            MergeDisposition::Pending => {
                // `evaluate_proposal_merge` never emits Pending; treat defensively as quarantined.
                let q_id = derive_proposal_quarantine_id(&tenant_id, task_id, &prop.proposal_id);
                let q_item = build_proposal_quarantine_item(
                    &tenant_id,
                    &q_id,
                    &prop,
                    existing_world.as_ref(),
                    "ERR_UNEXPECTED_PENDING",
                    conflicts_with_world,
                    now,
                );
                writes.push(TaskMergeItemWrite {
                    proposal_id: prop.proposal_id,
                    disposition: MergeDisposition::Quarantined,
                    reason_code: "ERR_UNEXPECTED_PENDING".to_string(),
                    fact_to_insert: None,
                    quarantine_to_insert: Some(q_item),
                });
            }
        }
    }

    let accepted_count = writes
        .iter()
        .filter(|w| w.disposition == MergeDisposition::Accepted)
        .count();
    let quarantined_count = writes
        .iter()
        .filter(|w| w.disposition == MergeDisposition::Quarantined)
        .count();

    let final_status = if writes.is_empty() || accepted_count == writes.len() {
        TaskStatus::Merged
    } else if accepted_count > 0 || quarantined_count > 0 {
        TaskStatus::PartiallyMerged
    } else {
        TaskStatus::Rejected
    };

    // Persist the entire task merge in ONE atomic SQL transaction.
    let persisted_proposals =
        sql.merge_task_atomic(&tenant_id, task_id, final_status, now, &writes)?;

    // Only AFTER atomic commit succeeds, index newly accepted facts into BM25.
    let persisted_fact_ids: BTreeSet<&str> = persisted_proposals
        .iter()
        .filter_map(|p| p.created_fact_id.as_deref())
        .collect();
    for fact in &facts_to_index {
        if persisted_fact_ids.contains(fact.fact_id.as_str()) {
            let branch_bytes = fact
                .branch_prefix_hex
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .unwrap_or_default();
            let lexical_text = build_lexical_text(
                &fact.entity_id,
                &fact.predicate,
                fact.value_json.as_ref().unwrap_or(&Value::Null),
            );
            index.upsert_bm25_doc(Bm25Doc {
                doc_id: fact.fact_id.clone(),
                tenant_id: fact.tenant_id.clone(),
                entity_id: fact.entity_id.clone(),
                subject_id: fact.subject_id.clone(),
                plane: fact.plane.as_str().to_string(),
                authority_tier: fact.authority_tier.rank(),
                branch_prefix: branch_bytes,
                text: lexical_text,
            });
        }
    }

    let persisted_status = sql
        .get_task(&tenant_id, task_id)?
        .map(|t| t.status)
        .unwrap_or(final_status);
    let final_snapshot_id = current_snapshot_id_or_empty(sql, &tenant_id)?;
    let results = proposals_to_merge_results(persisted_proposals);

    Ok(TaskMergeReport {
        task_id: task.task_id,
        status: persisted_status,
        base_snapshot_id: task.base_snapshot_id,
        current_snapshot_id: final_snapshot_id,
        base_acl_revision: task.base_acl_revision,
        current_acl_revision,
        results,
    })
}

fn proposals_to_merge_results(proposals: Vec<StoredTaskProposal>) -> Vec<TaskMergeItemResult> {
    proposals
        .into_iter()
        .map(|p| TaskMergeItemResult {
            proposal_id: p.proposal_id,
            disposition: p.disposition,
            reason_code: p.reason_code.unwrap_or_default(),
            created_fact_id: p.created_fact_id,
            quarantine_id: p.quarantine_id,
        })
        .collect()
}

fn check_referenced_facts_unchanged(
    sql: &dyn GeometerSqlStore,
    tenant_id: &str,
    referenced_fact_ids: &[String],
    as_of: i64,
    erased_subjects: &BTreeSet<String>,
) -> Result<bool, QueryError> {
    for ref_id in referenced_fact_ids {
        let Some(fact) = sql.get_fact_by_id(tenant_id, ref_id)? else {
            return Ok(false);
        };
        if fact.erased
            || fact.superseded_at != INFINITY_TS
            || fact
                .subject_id
                .as_deref()
                .is_some_and(|s| erased_subjects.contains(s))
        {
            return Ok(false);
        }
        if fact.plane == EpistemicPlane::World {
            if let Some(active) =
                sql.get_active_world_fact(tenant_id, &fact.entity_id, &fact.predicate, as_of)?
            {
                if active.fact_id != fact.fact_id || active.fact_digest != fact.fact_digest {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

fn build_proposal_quarantine_item(
    tenant_id: &str,
    quarantine_id: &str,
    prop: &StoredTaskProposal,
    existing_world: Option<&StoredFact>,
    reason: &str,
    conflicts_with_world: bool,
    now: i64,
) -> QuarantineItem {
    let guard_code = reason
        .split(':')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("proposal_quarantined")
        .to_string();

    let proposed_fact_json = json!({
        "entity_id": prop.entity_id,
        "predicate": prop.predicate,
        "value": prop.value_json,
        "sensitivity": prop.sensitivity,
        "subject_id": prop.subject_id,
        "branch_prefix_hex": prop.branch_prefix_hex,
        "confidence": prop.confidence,
        "task_id": prop.task_id,
        "proposal_id": prop.proposal_id,
    });

    QuarantineItem {
        tenant_id: tenant_id.to_string(),
        quarantine_id: quarantine_id.to_string(),
        kind: if conflicts_with_world {
            QuarantineKind::Contradiction
        } else {
            QuarantineKind::Proposal
        },
        status: QuarantineStatus::Pending,
        guard_code,
        proposed_fact_json,
        existing_fact_id: existing_world.map(|w| w.fact_id.clone()),
        existing_value_json: existing_world.and_then(|w| w.value_json.clone()),
        proposed_parent_uuid: None,
        proposed_child_uuid: None,
        proposed_relation: None,
        solely_semantic: false,
        episode_sha256: if prop.episode_sha256.trim().is_empty() {
            None
        } else {
            Some(prop.episode_sha256.clone())
        },
        span_start: prop.span_start.map(u64::from),
        span_end: prop.span_end.map(u64::from),
        extractor_id: prop.extractor_id.clone(),
        branch_prefix_hex: prop.branch_prefix_hex.clone(),
        created_at: now,
        decided_at: None,
        decided_by: None,
        decision_note: Some(reason.to_string()),
        subject_id: prop.subject_id.clone(),
        erased: false,
    }
}

fn current_snapshot_id_or_empty(
    sql: &dyn GeometerSqlStore,
    tenant_id: &str,
) -> Result<String, QueryError> {
    if let Some(snap) = sql.get_current_snapshot(tenant_id)? {
        return Ok(snap.incremental_root);
    }
    let taxonomy_snapshot_id = load_taxonomy_skeleton(sql, tenant_id)?
        .map(|s| s.taxonomy_snapshot_id)
        .unwrap_or_else(|| "0".repeat(64));
    Ok(SnapshotAccumulator::new().root(&taxonomy_snapshot_id))
}

fn build_lexical_text(entity_id: &str, predicate: &str, value: &Value) -> String {
    let val_str = match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    format!("{entity_id} {predicate} {val_str}")
}
