// Purpose: Four-layer deterministic Access Control with mandatory agent ∩ user intersection,
//          ETC subtree inheritance, explicit Deny precedence, and deterministic explain (ADR 0006).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::epistemic::EpistemicPlane;
use crate::taxonomy::PrefixCode;

/// Built-in enterprise RBAC roles (ADR 0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    AgentRuntime,
    Extractor,
    Curator,
    PolicyAdmin,
    PrivacyOfficer,
    SecurityAdmin,
    SyncService,
}

/// Ordered sensitivity classification labels (`Public (0) < ... < RestrictedPii (4)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum Sensitivity {
    Public = 0,
    CustomerVisible = 1,
    Internal = 2,
    Confidential = 3,
    RestrictedPii = 4,
}

impl Sensitivity {
    /// Numeric sensitivity rank (`0..=4`).
    pub fn rank(&self) -> u8 {
        *self as u8
    }
}

/// Branch ACL rule effect (`Explicit Deny > Allow > Default Deny`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantEffect {
    Allow,
    Deny,
}

/// Controlled memory operations gated by role and branch ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    ReadFact,
    WriteFact,
    ProposeMemory,
    RecordExperience,
    UpdateBlock,
    PromoteQuarantine,
    ManageTaxonomy,
    ManageAcl,
    ForgetSubject,
    ViewVisualiser,
    SimulateAcl,
    VerifyReceipt,
}

/// Return the canonical set of operations licensed by a built-in `Role`.
pub fn operations_for_role(role: Role) -> &'static [Operation] {
    use Operation::*;
    match role {
        Role::Viewer => &[ReadFact, ViewVisualiser, VerifyReceipt],
        Role::AgentRuntime => &[
            ReadFact,
            ProposeMemory,
            RecordExperience,
            UpdateBlock,
            VerifyReceipt,
        ],
        Role::Extractor => &[ReadFact, WriteFact, ProposeMemory, VerifyReceipt],
        Role::Curator => &[
            ReadFact,
            WriteFact,
            PromoteQuarantine,
            ViewVisualiser,
            VerifyReceipt,
        ],
        Role::PolicyAdmin => &[
            ReadFact,
            WriteFact,
            ManageTaxonomy,
            ManageAcl,
            ViewVisualiser,
            SimulateAcl,
            VerifyReceipt,
        ],
        Role::PrivacyOfficer => &[ReadFact, ForgetSubject, ViewVisualiser, VerifyReceipt],
        Role::SecurityAdmin => &[
            ReadFact,
            ManageAcl,
            ViewVisualiser,
            SimulateAcl,
            VerifyReceipt,
        ],
        Role::SyncService => &[ReadFact, WriteFact, RecordExperience, VerifyReceipt],
    }
}

/// Collect the union of operations licensed by a principal's assigned roles.
pub fn operations_for_roles(roles: &[Role]) -> BTreeSet<Operation> {
    let mut ops = BTreeSet::new();
    for &role in roles {
        for &op in operations_for_role(role) {
            ops.insert(op);
        }
    }
    ops
}

/// Branch-level ACL rule anchored at an exact ETC `PrefixCode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchGrant {
    pub rule_id: String,
    pub prefix: PrefixCode,
    pub branch_label: String,
    pub effect: GrantEffect,
    pub max_sensitivity: Sensitivity,
    /// Operations governed by this grant. Empty means applies to all operations.
    pub operations: Vec<Operation>,
}

/// Full authorization grant for a single authenticated principal (agent key or human/customer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalGrant {
    pub principal_id: String,
    pub tenant_id: String,
    pub roles: Vec<Role>,
    pub branch_grants: Vec<BranchGrant>,
    pub allowed_planes: Vec<EpistemicPlane>,
    pub allowed_blocks: Vec<String>,
    pub max_sensitivity: Sensitivity,
    /// When set (e.g. end-customer delegation), restricts subject-tagged facts strictly to this `subject_id`.
    pub subject_scope: Option<String>,
}

/// Effective intersected grant enforced at evaluation time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveGrant {
    pub tenant_id: String,
    pub tenant_mismatch: bool,
    pub allowed_operations: Vec<Operation>,
    pub branch_grants: Vec<BranchGrant>,
    pub allowed_planes: Vec<EpistemicPlane>,
    pub allowed_blocks: Vec<String>,
    pub max_sensitivity: Sensitivity,
    pub subject_scope: Option<String>,
    pub subject_scope_conflict: bool,
}

/// Canonical caller authorization context supporting direct calls or `agent ∩ user` delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalContext {
    pub agent_or_actor: PrincipalGrant,
    pub delegated_user: Option<PrincipalGrant>,
    pub effective: EffectiveGrant,
}

impl PrincipalContext {
    /// Construct a direct (non-delegated) `PrincipalContext`.
    pub fn single(grant: PrincipalGrant) -> Self {
        let effective = effective_from_single(&grant);
        Self {
            agent_or_actor: grant,
            delegated_user: None,
            effective,
        }
    }

    /// Construct a delegated `PrincipalContext` enforcing mandatory `agent ∩ user` intersection.
    pub fn delegated(agent: PrincipalGrant, user: PrincipalGrant) -> Self {
        let effective = intersect_grants(&agent, &user);
        Self {
            agent_or_actor: agent,
            delegated_user: Some(user),
            effective,
        }
    }
}

/// Convert a single `PrincipalGrant` into an `EffectiveGrant`.
pub fn effective_from_single(grant: &PrincipalGrant) -> EffectiveGrant {
    let mut allowed_operations: Vec<Operation> =
        operations_for_roles(&grant.roles).into_iter().collect();
    allowed_operations.sort();

    let mut allowed_planes = grant.allowed_planes.clone();
    allowed_planes.sort();
    allowed_planes.dedup();

    let mut allowed_blocks = grant.allowed_blocks.clone();
    allowed_blocks.sort();
    allowed_blocks.dedup();

    let max_sensitivity = if grant.subject_scope.is_some() {
        grant.max_sensitivity.min(Sensitivity::CustomerVisible)
    } else {
        grant.max_sensitivity
    };

    EffectiveGrant {
        tenant_id: grant.tenant_id.clone(),
        tenant_mismatch: false,
        allowed_operations,
        branch_grants: grant.branch_grants.clone(),
        allowed_planes,
        allowed_blocks,
        max_sensitivity,
        subject_scope: grant.subject_scope.clone(),
        subject_scope_conflict: false,
    }
}

/// Mandatory strict intersection `agent ∩ user` preventing confused-deputy escalation (ADR 0006).
///
/// - Tenant mismatch -> fail-closed (`tenant_mismatch = true`, empty permissions).
/// - Permitted branches = pairwise intersection of `Allow` prefix trees minus union of all
///   explicit `Deny` prefixes from either side.
/// - `max_sensitivity = min(agent.max_sensitivity, user.max_sensitivity)`, additionally capped at
///   `CustomerVisible` whenever `user.subject_scope` (end-customer delegation) is active.
/// - `allowed_planes`, `allowed_blocks`, and role-licensed `allowed_operations` are intersected.
/// - Conflicting `subject_scope` values (`Some(a)` vs `Some(b)` with `a != b`) -> fail-closed
///   (`subject_scope_conflict = true`).
pub fn intersect_grants(agent: &PrincipalGrant, user: &PrincipalGrant) -> EffectiveGrant {
    if agent.tenant_id != user.tenant_id {
        return EffectiveGrant {
            tenant_id: agent.tenant_id.clone(),
            tenant_mismatch: true,
            allowed_operations: Vec::new(),
            branch_grants: Vec::new(),
            allowed_planes: Vec::new(),
            allowed_blocks: Vec::new(),
            max_sensitivity: Sensitivity::Public,
            subject_scope: None,
            subject_scope_conflict: false,
        };
    }

    let (subject_scope, subject_scope_conflict) = match (&agent.subject_scope, &user.subject_scope)
    {
        (None, None) => (None, false),
        (Some(a), None) => (Some(a.clone()), false),
        (None, Some(u)) => (Some(u.clone()), false),
        (Some(a), Some(u)) if a == u => (Some(a.clone()), false),
        (Some(_), Some(_)) => (None, true),
    };

    let agent_ops = operations_for_roles(&agent.roles);
    let user_ops = operations_for_roles(&user.roles);
    let allowed_operations: Vec<Operation> = agent_ops.intersection(&user_ops).copied().collect();

    let agent_planes: BTreeSet<EpistemicPlane> = agent.allowed_planes.iter().copied().collect();
    let user_planes: BTreeSet<EpistemicPlane> = user.allowed_planes.iter().copied().collect();
    let allowed_planes: Vec<EpistemicPlane> =
        agent_planes.intersection(&user_planes).copied().collect();

    let agent_blocks: BTreeSet<&str> = agent.allowed_blocks.iter().map(String::as_str).collect();
    let user_blocks: BTreeSet<&str> = user.allowed_blocks.iter().map(String::as_str).collect();
    let allowed_blocks: Vec<String> = agent_blocks
        .intersection(&user_blocks)
        .map(|s| (*s).to_string())
        .collect();

    let mut max_sensitivity = agent.max_sensitivity.min(user.max_sensitivity);
    if user.subject_scope.is_some() {
        max_sensitivity = max_sensitivity.min(Sensitivity::CustomerVisible);
    }

    let mut branch_grants: Vec<BranchGrant> = Vec::new();

    // 1. Union ALL explicit Deny grants from both agent and delegated user.
    for g in agent
        .branch_grants
        .iter()
        .chain(user.branch_grants.iter())
        .filter(|g| g.effect == GrantEffect::Deny)
    {
        branch_grants.push(g.clone());
    }

    // 2. Pairwise ultrametric subtree intersection of Allow grants.
    let agent_allows: Vec<&BranchGrant> = agent
        .branch_grants
        .iter()
        .filter(|g| g.effect == GrantEffect::Allow)
        .collect();
    let user_allows: Vec<&BranchGrant> = user
        .branch_grants
        .iter()
        .filter(|g| g.effect == GrantEffect::Allow)
        .collect();

    for a in &agent_allows {
        for u in &user_allows {
            let narrower = if a.prefix.is_ancestor_of(&u.prefix) {
                Some((u.prefix.clone(), u.branch_label.clone()))
            } else if u.prefix.is_ancestor_of(&a.prefix) {
                Some((a.prefix.clone(), a.branch_label.clone()))
            } else {
                None
            };

            let Some((prefix, branch_label)) = narrower else {
                continue;
            };

            let ops = intersect_grant_operations(&a.operations, &u.operations);
            let Some(ops) = ops else {
                continue;
            };

            branch_grants.push(BranchGrant {
                rule_id: format!("{}∩{}", a.rule_id, u.rule_id),
                prefix,
                branch_label,
                effect: GrantEffect::Allow,
                max_sensitivity: a
                    .max_sensitivity
                    .min(u.max_sensitivity)
                    .min(max_sensitivity),
                operations: ops,
            });
        }
    }

    EffectiveGrant {
        tenant_id: agent.tenant_id.clone(),
        tenant_mismatch: false,
        allowed_operations,
        branch_grants,
        allowed_planes,
        allowed_blocks,
        max_sensitivity,
        subject_scope,
        subject_scope_conflict,
    }
}

/// Intersect two grant operation lists where empty represents wildcard ("all operations").
/// Returns `None` if both lists are non-empty and their intersection is empty.
fn intersect_grant_operations(a: &[Operation], b: &[Operation]) -> Option<Vec<Operation>> {
    if a.is_empty() && b.is_empty() {
        return Some(Vec::new());
    }
    if a.is_empty() {
        return Some(b.to_vec());
    }
    if b.is_empty() {
        return Some(a.to_vec());
    }
    let set_a: BTreeSet<Operation> = a.iter().copied().collect();
    let set_b: BTreeSet<Operation> = b.iter().copied().collect();
    let inter: Vec<Operation> = set_a.intersection(&set_b).copied().collect();
    if inter.is_empty() {
        None
    } else {
        Some(inter)
    }
}

/// Access control evaluation target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclTarget {
    pub tenant_id: String,
    pub branch_prefix: Option<PrefixCode>,
    pub sensitivity: Sensitivity,
    pub plane: EpistemicPlane,
    pub subject_id: Option<String>,
    pub operation: Operation,
}

/// Zero-allocation borrowed access control evaluation target for hot-path read/write loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclTargetRef<'a> {
    pub tenant_id: &'a str,
    pub branch_prefix: Option<&'a PrefixCode>,
    pub sensitivity: Sensitivity,
    pub plane: EpistemicPlane,
    pub subject_id: Option<&'a str>,
    pub operation: Operation,
}

impl AclTarget {
    /// Borrow this owned target as an [`AclTargetRef`] without allocating.
    pub fn as_ref(&self) -> AclTargetRef<'_> {
        AclTargetRef {
            tenant_id: &self.tenant_id,
            branch_prefix: self.branch_prefix.as_ref(),
            sensitivity: self.sensitivity,
            plane: self.plane,
            subject_id: self.subject_id.as_deref(),
            operation: self.operation,
        }
    }
}

/// Deterministic access control decision with rule/branch provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclDecision {
    pub allowed: bool,
    pub reason_code: String,
    pub matched_rule_id: Option<String>,
    pub matched_branch: Option<String>,
    pub explanation: String,
}

impl AclDecision {
    fn deny(
        reason_code: impl Into<String>,
        matched_rule_id: Option<String>,
        matched_branch: Option<String>,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            allowed: false,
            reason_code: reason_code.into(),
            matched_rule_id,
            matched_branch,
            explanation: explanation.into(),
        }
    }

    fn allow(
        reason_code: impl Into<String>,
        matched_rule_id: Option<String>,
        matched_branch: Option<String>,
        explanation: impl Into<String>,
    ) -> Self {
        Self {
            allowed: true,
            reason_code: reason_code.into(),
            matched_rule_id,
            matched_branch,
            explanation: explanation.into(),
        }
    }
}

#[inline]
fn branch_grant_precedes(cand: &BranchGrant, current: &BranchGrant) -> bool {
    cand.prefix
        .depth()
        .cmp(&current.prefix.depth())
        .then_with(|| current.rule_id.cmp(&cand.rule_id))
        .is_gt()
}

/// Zero-allocation borrowed ACL evaluator enforcing:
/// **Explicit Deny at any ancestor or node > Explicit/Inherited Allow > Default Deny (fail closed)**,
/// tenant isolation, subject_scope enforcement, epistemic plane restriction, sensitivity ceiling,
/// and role-operation capability.
pub fn evaluate_acl_ref(ctx: &PrincipalContext, target: &AclTargetRef<'_>) -> AclDecision {
    let eff = &ctx.effective;

    if eff.tenant_mismatch || eff.tenant_id != target.tenant_id {
        return AclDecision::deny(
            "tenant_mismatch",
            None,
            None,
            format!(
                "principal tenant '{}' does not match target tenant '{}'",
                eff.tenant_id, target.tenant_id
            ),
        );
    }

    if eff.subject_scope_conflict {
        return AclDecision::deny(
            "subject_scope_conflict",
            None,
            None,
            "delegated principal subject_scope conflicts with agent subject_scope; failing closed",
        );
    }

    if !eff.allowed_operations.contains(&target.operation) {
        return AclDecision::deny(
            "role_operation_denied",
            None,
            None,
            format!(
                "effective roles do not permit operation {:?}",
                target.operation
            ),
        );
    }

    if !eff.allowed_planes.contains(&target.plane) {
        return AclDecision::deny(
            "plane_denied",
            None,
            None,
            format!(
                "epistemic plane '{}' is not permitted for effective principal",
                target.plane.as_str()
            ),
        );
    }

    if target.sensitivity > eff.max_sensitivity {
        return AclDecision::deny(
            "sensitivity_denied",
            None,
            None,
            format!(
                "target sensitivity {:?} exceeds effective ceiling {:?}",
                target.sensitivity, eff.max_sensitivity
            ),
        );
    }

    if let (Some(allowed_sub), Some(target_sub)) =
        (eff.subject_scope.as_deref(), target.subject_id)
    {
        if allowed_sub != target_sub {
            return AclDecision::deny(
                "subject_scope_denied",
                None,
                None,
                format!(
                    "target subject '{}' is outside delegated subject_scope '{}'",
                    target_sub, allowed_sub
                ),
            );
        }
    }

    let root = PrefixCode::root();
    let target_prefix = target.branch_prefix.unwrap_or(&root);

    // Single allocation-free scan over branch_grants preserving exact deterministic precedence:
    // Precedence 1: Explicit Deny at ANY ancestor or exact node beats every Allow (deepest, then rule_id ASC).
    // Precedence 2: Explicit/Inherited Allow covering operation & sensitivity (deepest, then rule_id ASC).
    let mut best_deny: Option<&BranchGrant> = None;
    let mut best_any_allow: Option<&BranchGrant> = None;
    let mut best_sens_allow: Option<&BranchGrant> = None;

    for g in &eff.branch_grants {
        if !g.prefix.is_ancestor_of(target_prefix) {
            continue;
        }
        if !g.operations.is_empty() && !g.operations.contains(&target.operation) {
            continue;
        }
        match g.effect {
            GrantEffect::Deny => {
                if best_deny.map_or(true, |cur| branch_grant_precedes(g, cur)) {
                    best_deny = Some(g);
                }
            }
            GrantEffect::Allow => {
                if best_any_allow.map_or(true, |cur| branch_grant_precedes(g, cur)) {
                    best_any_allow = Some(g);
                }
                if target.sensitivity <= g.max_sensitivity
                    && best_sens_allow.map_or(true, |cur| branch_grant_precedes(g, cur))
                {
                    best_sens_allow = Some(g);
                }
            }
        }
    }

    if let Some(deny_rule) = best_deny {
        return AclDecision::deny(
            "explicit_branch_deny",
            Some(deny_rule.rule_id.clone()),
            Some(deny_rule.branch_label.clone()),
            format!(
                "explicit deny rule '{}' on ancestor branch '{}' (prefix 0x{}) overrides allow",
                deny_rule.rule_id,
                deny_rule.branch_label,
                deny_rule.prefix.to_hex()
            ),
        );
    }

    if let Some(allow_rule) = best_sens_allow {
        return AclDecision::allow(
            "branch_allow",
            Some(allow_rule.rule_id.clone()),
            Some(allow_rule.branch_label.clone()),
            format!(
                "allowed by rule '{}' on branch '{}' (prefix 0x{}, max_sensitivity={:?})",
                allow_rule.rule_id,
                allow_rule.branch_label,
                allow_rule.prefix.to_hex(),
                allow_rule.max_sensitivity
            ),
        );
    }

    let Some(best) = best_any_allow else {
        return AclDecision::deny(
            "default_deny_no_branch_grant",
            None,
            None,
            format!(
                "no allow grant covers target branch prefix 0x{} for {:?}",
                target_prefix.to_hex(),
                target.operation
            ),
        );
    };

    AclDecision::deny(
        "branch_sensitivity_denied",
        Some(best.rule_id.clone()),
        Some(best.branch_label.clone()),
        format!(
            "branch allow rule '{}' on '{}' caps sensitivity at {:?}, below target {:?}",
            best.rule_id, best.branch_label, best.max_sensitivity, target.sensitivity
        ),
    )
}

/// Pure deterministic ACL evaluator enforcing:
/// **Explicit Deny at any ancestor or node > Explicit/Inherited Allow > Default Deny (fail closed)**,
/// tenant isolation, subject_scope enforcement, epistemic plane restriction, sensitivity ceiling,
/// and role-operation capability.
pub fn evaluate_acl(ctx: &PrincipalContext, target: &AclTarget) -> AclDecision {
    evaluate_acl_ref(ctx, &target.as_ref())
}

/// Deterministic `acl explain` returning the exact decision plus principal/delegation/prefix trace.
pub fn acl_explain(ctx: &PrincipalContext, target: &AclTarget) -> AclDecision {
    let mut decision = evaluate_acl(ctx, target);
    let actor = &ctx.agent_or_actor.principal_id;
    let delegated = ctx
        .delegated_user
        .as_ref()
        .map(|u| u.principal_id.as_str())
        .unwrap_or("none");
    let prefix_hex = target
        .branch_prefix
        .as_ref()
        .map(PrefixCode::to_hex)
        .unwrap_or_else(|| "root".to_string());

    decision.explanation = format!(
        "[actor={}, act_as={}, tenant={}, op={:?}, plane={}, target_prefix=0x{}] {}",
        actor,
        delegated,
        target.tenant_id,
        target.operation,
        target.plane.as_str(),
        prefix_hex,
        decision.explanation
    );
    decision
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_branch(
        rule_id: &str,
        path: &[u32],
        label: &str,
        max_sensitivity: Sensitivity,
    ) -> BranchGrant {
        BranchGrant {
            rule_id: rule_id.into(),
            prefix: PrefixCode::encode_path(path),
            branch_label: label.into(),
            effect: GrantEffect::Allow,
            max_sensitivity,
            operations: vec![],
        }
    }

    fn deny_branch(rule_id: &str, path: &[u32], label: &str) -> BranchGrant {
        BranchGrant {
            rule_id: rule_id.into(),
            prefix: PrefixCode::encode_path(path),
            branch_label: label.into(),
            effect: GrantEffect::Deny,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
        }
    }

    #[test]
    fn explicit_ancestor_deny_beats_descendant_allow() {
        let grant = PrincipalGrant {
            principal_id: "agent_support".into(),
            tenant_id: "t1".into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![
                allow_branch("r_root", &[], "Org", Sensitivity::Confidential),
                deny_branch("r_deny_hr", &[0, 2], "Org > HR"),
                allow_branch(
                    "r_allow_payroll",
                    &[0, 2, 1],
                    "Org > HR > Payroll",
                    Sensitivity::Confidential,
                ),
            ],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::Confidential,
            subject_scope: None,
        };
        let ctx = PrincipalContext::single(grant);

        let target = AclTarget {
            tenant_id: "t1".into(),
            branch_prefix: Some(PrefixCode::encode_path(&[0, 2, 1, 0])),
            sensitivity: Sensitivity::Internal,
            plane: EpistemicPlane::World,
            subject_id: None,
            operation: Operation::ReadFact,
        };
        let dec = acl_explain(&ctx, &target);
        assert!(!dec.allowed);
        assert_eq!(dec.reason_code, "explicit_branch_deny");
        assert_eq!(dec.matched_rule_id.as_deref(), Some("r_deny_hr"));
        assert!(dec.explanation.contains("actor=agent_support"));
    }

    #[test]
    fn agent_user_intersection_prevents_confused_deputy_and_enforces_subject_scope() {
        let broad_agent = PrincipalGrant {
            principal_id: "agent_global".into(),
            tenant_id: "t1".into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![allow_branch("r_agent_org", &[], "Org", Sensitivity::Confidential)],
            allowed_planes: vec![EpistemicPlane::World, EpistemicPlane::Opinion],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            max_sensitivity: Sensitivity::Confidential,
            subject_scope: None,
        };

        let end_customer = PrincipalGrant {
            principal_id: "cust_42".into(),
            tenant_id: "t1".into(),
            roles: vec![Role::Viewer],
            branch_grants: vec![allow_branch(
                "r_cust_emea",
                &[0, 1],
                "Org > EMEA",
                Sensitivity::Internal,
            )],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::Internal,
            subject_scope: Some("cust_42".into()),
        };

        let ctx = PrincipalContext::delegated(broad_agent, end_customer);
        // End-customer delegation caps max_sensitivity to CustomerVisible!
        assert_eq!(ctx.effective.max_sensitivity, Sensitivity::CustomerVisible);
        assert_eq!(ctx.effective.subject_scope.as_deref(), Some("cust_42"));

        // 1. Reading own customer_visible fact in EMEA -> ALLOWED
        let own_ok = AclTarget {
            tenant_id: "t1".into(),
            branch_prefix: Some(PrefixCode::encode_path(&[0, 1, 3])),
            sensitivity: Sensitivity::CustomerVisible,
            plane: EpistemicPlane::World,
            subject_id: Some("cust_42".into()),
            operation: Operation::ReadFact,
        };
        assert!(evaluate_acl(&ctx, &own_ok).allowed);

        // 2. Reading another customer's fact -> DENIED (subject_scope_denied)
        let other_cust = AclTarget {
            subject_id: Some("cust_99".into()),
            ..own_ok.clone()
        };
        let dec_other = evaluate_acl(&ctx, &other_cust);
        assert!(!dec_other.allowed);
        assert_eq!(dec_other.reason_code, "subject_scope_denied");

        // 3. Reading internal policy even in EMEA -> DENIED (sensitivity_denied)
        let internal_target = AclTarget {
            sensitivity: Sensitivity::Internal,
            subject_id: None,
            ..own_ok.clone()
        };
        let dec_sens = evaluate_acl(&ctx, &internal_target);
        assert!(!dec_sens.allowed);
        assert_eq!(dec_sens.reason_code, "sensitivity_denied");

        // 4. Reading APAC branch -> DENIED (default_deny_no_branch_grant)
        let apac_target = AclTarget {
            branch_prefix: Some(PrefixCode::encode_path(&[0, 2])),
            ..own_ok
        };
        let dec_apac = evaluate_acl(&ctx, &apac_target);
        assert!(!dec_apac.allowed);
        assert_eq!(dec_apac.reason_code, "default_deny_no_branch_grant");
    }

    #[test]
    fn conflicting_subject_scopes_fail_closed() {
        let a = PrincipalGrant {
            principal_id: "a".into(),
            tenant_id: "t1".into(),
            roles: vec![Role::Viewer],
            branch_grants: vec![allow_branch("r1", &[], "Org", Sensitivity::Public)],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec![],
            max_sensitivity: Sensitivity::Public,
            subject_scope: Some("sub_1".into()),
        };
        let mut b = a.clone();
        b.principal_id = "b".into();
        b.subject_scope = Some("sub_2".into());

        let ctx = PrincipalContext::delegated(a, b);
        let dec = evaluate_acl(
            &ctx,
            &AclTarget {
                tenant_id: "t1".into(),
                branch_prefix: Some(PrefixCode::root()),
                sensitivity: Sensitivity::Public,
                plane: EpistemicPlane::World,
                subject_id: None,
                operation: Operation::ReadFact,
            },
        );
        assert!(!dec.allowed);
        assert_eq!(dec.reason_code, "subject_scope_conflict");
    }
}
