// Purpose: Phase 3 Task-Scoped Proposed Writes and Re-Validated Merge Evaluation.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel; zero I/O, clocks, or RNG).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::acl::Sensitivity;
use crate::authority::AuthorityTier;
use crate::epistemic::EpistemicPlane;

/// Lifecycle state of an agent task collecting proposed writes prior to re-validated merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Open,
    Merged,
    PartiallyMerged,
    Rejected,
    Aborted,
}

impl TaskStatus {
    /// Canonical snake_case wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Merged => "merged",
            Self::PartiallyMerged => "partially_merged",
            Self::Rejected => "rejected",
            Self::Aborted => "aborted",
        }
    }
}

/// Deterministic merge adjudication disposition for a single `ProposedDelta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeDisposition {
    Pending,
    Accepted,
    RejectedStale,
    RejectedRevoked,
    Quarantined,
}

impl MergeDisposition {
    /// Canonical snake_case wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::RejectedStale => "rejected_stale",
            Self::RejectedRevoked => "rejected_revoked",
            Self::Quarantined => "quarantined",
        }
    }
}

/// Task-scoped candidate write delta proposed by an agent with mandatory source provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposedDelta {
    pub proposal_id: String,
    pub entity_id: String,
    pub predicate: String,
    pub value_json: Value,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
    pub sensitivity: Sensitivity,
    pub subject_id: Option<String>,
    pub branch_prefix_hex: Option<String>,
    pub episode_sha256: String,
    pub span_start: u64,
    pub span_end: u64,
    pub extractor_id: String,
    pub confidence: f64,
    pub touches_guarded_predicate: bool,
}

/// Live re-validation snapshot and authorization context inspected during `merge_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeContext {
    pub base_snapshot_id: String,
    pub current_snapshot_id: String,
    pub base_acl_revision: u64,
    pub current_acl_revision: u64,
    pub principal_still_authorized: bool,
    pub delegation_still_valid: bool,
    pub referenced_facts_unchanged: bool,
    pub conflicts_with_world: bool,
    pub target_is_world_plane: bool,
}

/// Deterministically evaluate a single task-scoped `ProposedDelta` against live `MergeContext`.
///
/// Precedence rules:
/// 1. Revoked ACL or delegation (`!principal_still_authorized || !delegation_still_valid ||
///    current_acl_revision != base_acl_revision`) -> `RejectedRevoked`
/// 2. Referenced policy/subject facts changed since task opened (`!referenced_facts_unchanged`) ->
///    `RejectedStale`
/// 3. Targets `World` plane (`target_is_world_plane || delta.plane == EpistemicPlane::World`),
///    conflicts with `world`, or touches a guarded predicate -> `Quarantined`
///    (agents NEVER silently mutate `world`)
/// 4. Missing source provenance (`delta.episode_sha256.trim().is_empty()`) -> `Quarantined`
/// 5. Otherwise -> `Accepted`
pub fn evaluate_proposal_merge(
    delta: &ProposedDelta,
    ctx: &MergeContext,
) -> (MergeDisposition, String) {
    if !ctx.principal_still_authorized {
        return (
            MergeDisposition::RejectedRevoked,
            "ERR_PRINCIPAL_REVOKED: principal is no longer authorized to write this proposal"
                .to_string(),
        );
    }
    if !ctx.delegation_still_valid {
        return (
            MergeDisposition::RejectedRevoked,
            "ERR_DELEGATION_REVOKED: delegated user authorization was revoked while the task was open"
                .to_string(),
        );
    }
    if ctx.current_acl_revision != ctx.base_acl_revision {
        return (
            MergeDisposition::RejectedRevoked,
            format!(
                "ERR_ACL_REVISION_CHANGED: tenant ACL revision changed from {} to {} while the task was open",
                ctx.base_acl_revision, ctx.current_acl_revision
            ),
        );
    }

    if !ctx.referenced_facts_unchanged {
        return (
            MergeDisposition::RejectedStale,
            format!(
                "ERR_STALE_PRECONDITION: referenced policy or subject facts changed between base snapshot '{}' and current snapshot '{}'",
                ctx.base_snapshot_id, ctx.current_snapshot_id
            ),
        );
    }

    if ctx.target_is_world_plane || delta.plane == EpistemicPlane::World {
        return (
            MergeDisposition::Quarantined,
            format!(
                "ERR_WORLD_WRITE_BLOCKED: proposal '{}' targets the world plane ({}:{}) and requires human review before promotion",
                delta.proposal_id, delta.entity_id, delta.predicate
            ),
        );
    }
    if ctx.conflicts_with_world {
        return (
            MergeDisposition::Quarantined,
            format!(
                "ERR_WORLD_CONFLICT: proposal '{}' conflicts with an active world fact on ({}:{}) and was routed to quarantine",
                delta.proposal_id, delta.entity_id, delta.predicate
            ),
        );
    }
    if delta.touches_guarded_predicate {
        return (
            MergeDisposition::Quarantined,
            format!(
                "ERR_GUARDED_PREDICATE: proposal '{}' touches guarded predicate '{}' and requires human approval",
                delta.proposal_id, delta.predicate
            ),
        );
    }

    if delta.episode_sha256.trim().is_empty() {
        return (
            MergeDisposition::Quarantined,
            format!(
                "ERR_PROVENANCE_MISSING: proposal '{}' is missing source episode_sha256 citation and was routed to quarantine",
                delta.proposal_id
            ),
        );
    }

    (
        MergeDisposition::Accepted,
        format!(
            "accepted: proposal '{}' passed live ACL, snapshot freshness, plane, and provenance checks",
            delta.proposal_id
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_delta() -> ProposedDelta {
        ProposedDelta {
            proposal_id: "prop_001".to_string(),
            entity_id: "cust_418".to_string(),
            predicate: "support.ticket_note".to_string(),
            value_json: json!({"summary": "Customer asked for credit review under ticket #812"}),
            plane: EpistemicPlane::Observation,
            authority_tier: AuthorityTier::ExtractedProposed,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some("cust_418".to_string()),
            branch_prefix_hex: Some("0001".to_string()),
            episode_sha256: "ab".repeat(32),
            span_start: 12,
            span_end: 84,
            extractor_id: "support_agent_v1".to_string(),
            confidence: 0.92,
            touches_guarded_predicate: false,
        }
    }

    fn clean_ctx() -> MergeContext {
        MergeContext {
            base_snapshot_id: "11".repeat(32),
            current_snapshot_id: "11".repeat(32),
            base_acl_revision: 4,
            current_acl_revision: 4,
            principal_still_authorized: true,
            delegation_still_valid: true,
            referenced_facts_unchanged: true,
            conflicts_with_world: false,
            target_is_world_plane: false,
        }
    }

    #[test]
    fn clean_observation_with_provenance_is_accepted() {
        let (disp, reason) = evaluate_proposal_merge(&base_delta(), &clean_ctx());
        assert_eq!(disp, MergeDisposition::Accepted);
        assert!(reason.contains("accepted"));
    }

    #[test]
    fn revoked_principal_delegation_or_acl_revision_rejects_revoked() {
        let delta = base_delta();

        let mut ctx_principal = clean_ctx();
        ctx_principal.principal_still_authorized = false;
        let (disp, reason) = evaluate_proposal_merge(&delta, &ctx_principal);
        assert_eq!(disp, MergeDisposition::RejectedRevoked);
        assert!(reason.contains("ERR_PRINCIPAL_REVOKED"));

        let mut ctx_deleg = clean_ctx();
        ctx_deleg.delegation_still_valid = false;
        let (disp, reason) = evaluate_proposal_merge(&delta, &ctx_deleg);
        assert_eq!(disp, MergeDisposition::RejectedRevoked);
        assert!(reason.contains("ERR_DELEGATION_REVOKED"));

        let mut ctx_rev = clean_ctx();
        ctx_rev.current_acl_revision = 5;
        let (disp, reason) = evaluate_proposal_merge(&delta, &ctx_rev);
        assert_eq!(disp, MergeDisposition::RejectedRevoked);
        assert!(reason.contains("ERR_ACL_REVISION_CHANGED"));
    }

    #[test]
    fn changed_referenced_facts_rejects_stale() {
        let delta = base_delta();
        let mut ctx = clean_ctx();
        ctx.current_snapshot_id = "22".repeat(32);
        ctx.referenced_facts_unchanged = false;

        let (disp, reason) = evaluate_proposal_merge(&delta, &ctx);
        assert_eq!(disp, MergeDisposition::RejectedStale);
        assert!(reason.contains("ERR_STALE_PRECONDITION"));
    }

    #[test]
    fn world_writes_conflicts_guarded_predicates_and_missing_provenance_quarantine() {
        // 1. Delta explicitly targeting World plane
        let mut world_delta = base_delta();
        world_delta.plane = EpistemicPlane::World;
        let (disp, reason) = evaluate_proposal_merge(&world_delta, &clean_ctx());
        assert_eq!(disp, MergeDisposition::Quarantined);
        assert!(reason.contains("ERR_WORLD_WRITE_BLOCKED"));

        // 2. Context marks target_is_world_plane even if delta claims Observation
        let mut ctx_world = clean_ctx();
        ctx_world.target_is_world_plane = true;
        let (disp, reason) = evaluate_proposal_merge(&base_delta(), &ctx_world);
        assert_eq!(disp, MergeDisposition::Quarantined);
        assert!(reason.contains("ERR_WORLD_WRITE_BLOCKED"));

        // 3. Conflicts with active world fact
        let mut ctx_conflict = clean_ctx();
        ctx_conflict.conflicts_with_world = true;
        let (disp, reason) = evaluate_proposal_merge(&base_delta(), &ctx_conflict);
        assert_eq!(disp, MergeDisposition::Quarantined);
        assert!(reason.contains("ERR_WORLD_CONFLICT"));

        // 4. Touches guarded predicate
        let mut guarded = base_delta();
        guarded.predicate = "policy.max_credit_inr".to_string();
        guarded.touches_guarded_predicate = true;
        let (disp, reason) = evaluate_proposal_merge(&guarded, &clean_ctx());
        assert_eq!(disp, MergeDisposition::Quarantined);
        assert!(reason.contains("ERR_GUARDED_PREDICATE"));

        // 5. Missing episode_sha256 provenance
        let mut no_prov = base_delta();
        no_prov.episode_sha256 = String::new();
        let (disp, reason) = evaluate_proposal_merge(&no_prov, &clean_ctx());
        assert_eq!(disp, MergeDisposition::Quarantined);
        assert!(reason.contains("ERR_PROVENANCE_MISSING"));
    }

    #[test]
    fn task_status_and_merge_disposition_serialize_snake_case() {
        assert_eq!(
            serde_json::to_string(&TaskStatus::PartiallyMerged).unwrap(),
            "\"partially_merged\""
        );
        assert_eq!(
            serde_json::to_string(&MergeDisposition::RejectedStale).unwrap(),
            "\"rejected_stale\""
        );
        assert_eq!(
            serde_json::to_string(&MergeDisposition::RejectedRevoked).unwrap(),
            "\"rejected_revoked\""
        );
        assert_eq!(TaskStatus::Open.as_str(), "open");
        assert_eq!(MergeDisposition::Quarantined.as_str(), "quarantined");
    }
}
