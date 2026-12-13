// Purpose: Scenario 2 for `geo-search` DPOR/SleepSets exploration — competing agents executing
//          `prepare_action` -> `commit_action_outcome` / `reconcile_action` on a billing credit
//          account under mid-flight bitemporal policy tightening and a `lost-ack` fault forcing
//          `AwaitingReconciliation` + honest settlement reconciliation.
// Architectural layer: Standalone verification workspace (`explore-tests/`).

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use geo_contracts::{
    Access, Alternative, AlternativeKind, Boundary, FaultClass, Id, Observation, OperationRef,
    Phase, Value as GeoValue,
};
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::action::{
    ActionOutcome, ConditionalWriteSupport, ExternalOutcome, ReconciliationResolution,
    RequiredEvidence, ValidityScope,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, ActionPrepResponse, ActionReconcileRequest, GeometerDb,
    RecallRequest,
};
use geometerdb_sql::{StoredEntity, StoredEpisode, StoredFact, StoredTaxonomy};
use geometerdb_verify::{verify_action_receipt_with_context_json, VerifyStatus};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::protocol::{cid, fp_exact, Scenario, StepObservation, StepOutcome};

pub const ACTION_TENANT_ID: &str = "tenant_explore_billing";
pub const CREDIT_AMOUNT_INR: i64 = 4_000;
pub const INITIAL_CAP_INR: i64 = 5_000;
pub const TIGHTENED_CAP_INR: i64 = 2_000;
pub const INITIAL_BALANCE_INR: i64 = 5_000;
const BASE_TS: i64 = 1_766_000_000_000;

/// Controlled bug toggle for negative-control counterexample discovery and shrinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionBugMode {
    /// Production GeometerDB behaviour: live ExecutionTime preconditions + CAS enforced on commit.
    None,
    /// Deliberate defect: skips live policy-version recheck on commit, allowing an agent that
    /// prepared under `pol-v1` (cap 5000) to commit a 4000 INR credit after `tighten_policy`
    /// superseded the cap down to `pol-v2` (2000 INR).
    SkipPolicyRecheckOnCommit,
}

#[derive(Debug, Clone)]
pub struct ActionScenarioConfig {
    pub bug_mode: ActionBugMode,
    pub include_lost_ack_fault: bool,
    pub include_agent_b: bool,
    pub include_audit_observer: bool,
}

impl Default for ActionScenarioConfig {
    fn default() -> Self {
        Self {
            bug_mode: ActionBugMode::None,
            include_lost_ack_fault: true,
            include_agent_b: true,
            include_audit_observer: true,
        }
    }
}

#[derive(Debug, Clone)]
struct MockLedger {
    remaining_inr: i64,
    version: u64,
    etag: String,
    credits_issued: Vec<(String, String, i64)>, // (tx_ref, actor, amount)
}

impl MockLedger {
    fn new() -> Self {
        Self {
            remaining_inr: INITIAL_BALANCE_INR,
            version: 1,
            etag: "c418-bal-v1".into(),
            credits_issued: Vec::new(),
        }
    }

    fn issue_credit_cas(
        &mut self,
        actor: &str,
        amount_inr: i64,
        expected_etag: &str,
        enforced_policy_cap: i64,
    ) -> Result<String, String> {
        if self.etag != expected_etag {
            return Err(format!(
                "CAS mismatch: expected {expected_etag}, live {}",
                self.etag
            ));
        }
        if amount_inr > enforced_policy_cap {
            return Err(format!(
                "credit {amount_inr} exceeds live policy cap {enforced_policy_cap}"
            ));
        }
        if self.remaining_inr < amount_inr {
            return Err(format!(
                "insufficient remaining credit: {} < {amount_inr}",
                self.remaining_inr
            ));
        }
        self.remaining_inr -= amount_inr;
        self.version += 1;
        self.etag = format!("c418-bal-v{}", self.version);
        let tx_ref = format!("ledger_tx_{}", self.version);
        self.credits_issued
            .push((tx_ref.clone(), actor.to_string(), amount_inr));
        Ok(tx_ref)
    }
}

#[derive(Debug, Clone)]
struct PreparedAgentState {
    prep: ActionPrepResponse,
    prepared_cap_inr: i64,
    prepared_etag: String,
    context_json: String,
}

pub struct ActionScenario {
    pub cfg: ActionScenarioConfig,
    db: Option<GeometerDb>,
    pk_hex: String,
    india_prefix: PrefixCode,
    billing_prefix: PrefixCode,
    episode_sha256: String,
    logical_ts: i64,
    ledger: MockLedger,
    // Runtime state
    policy_tightened: bool,
    live_policy_cap: i64,
    a_state: Option<PreparedAgentState>,
    a_committed_or_reconciling: bool,
    a_needs_reconcile: bool,
    a_reconciled: bool,
    a_lost_ack_external_tx: Option<String>,
    a_initial_receipt_id: Option<String>,
    b_state: Option<PreparedAgentState>,
    b_done: bool,
    audit_done: bool,
    committed_receipt_count: u64,
}

impl ActionScenario {
    pub fn new(cfg: ActionScenarioConfig) -> Self {
        Self {
            cfg,
            db: None,
            pk_hex: String::new(),
            india_prefix: PrefixCode::root(),
            billing_prefix: PrefixCode::root(),
            episode_sha256: String::new(),
            logical_ts: BASE_TS,
            ledger: MockLedger::new(),
            policy_tightened: false,
            live_policy_cap: INITIAL_CAP_INR,
            a_state: None,
            a_committed_or_reconciling: false,
            a_needs_reconcile: false,
            a_reconciled: false,
            a_lost_ack_external_tx: None,
            a_initial_receipt_id: None,
            b_state: None,
            b_done: false,
            audit_done: false,
            committed_receipt_count: 0,
        }
    }

    fn fresh_signing_key(generation: u64) -> SigningKey {
        let mut h = Sha256::new();
        h.update(b"geometerdb-explore-action-signing-key/v1\0");
        h.update(generation.to_be_bytes());
        let seed: [u8; 32] = h.finalize().into();
        SigningKey::from_bytes(&seed)
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        hex::encode(h.finalize().as_slice())
    }

    fn db(&self) -> &GeometerDb {
        self.db.as_ref().expect("scenario reset before step")
    }

    fn next_ts(&mut self) -> i64 {
        self.logical_ts += 1_000;
        self.logical_ts
    }

    fn agent_ctx(&self, agent_id: &str) -> PrincipalContext {
        let agent = PrincipalGrant {
            principal_id: agent_id.into(),
            tenant_id: ACTION_TENANT_ID.into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: format!("allow_india_{agent_id}"),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![],
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::Confidential,
            subject_scope: None,
        };
        let customer = PrincipalGrant {
            principal_id: "customer_418".into(),
            tenant_id: ACTION_TENANT_ID.into(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "allow_india_c418".into(),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::CustomerVisible,
                operations: vec![],
            }],
            allowed_planes: vec![EpistemicPlane::World, EpistemicPlane::Observation],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::CustomerVisible,
            subject_scope: Some("customer_418".into()),
        };
        PrincipalContext::delegated(agent, customer)
    }

    fn audit_ctx(&self) -> PrincipalContext {
        PrincipalContext::single(PrincipalGrant {
            principal_id: "auditor_1".into(),
            tenant_id: ACTION_TENANT_ID.into(),
            roles: vec![Role::Viewer],
            branch_grants: vec![BranchGrant {
                rule_id: "allow_audit".into(),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::CustomerVisible,
                operations: vec![],
            }],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::CustomerVisible,
            subject_scope: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_fact(
        hmac_salt: &[u8; 32],
        fact_id: &str,
        entity_id: &str,
        predicate: &str,
        value: Value,
        subject_id: Option<&str>,
        branch_prefix_hex: Option<String>,
        episode_sha256: &str,
        valid_from: i64,
        recorded_at: i64,
    ) -> StoredFact {
        let canonical = to_jcs_bytes(&value).expect("JCS value");
        let fact_digest = compute_fact_digest(
            hmac_salt,
            fact_id,
            EpistemicPlane::World,
            predicate,
            AuthorityTier::Supplied,
            subject_id,
            &canonical,
            valid_from,
            INFINITY_TS,
            &[episode_sha256.to_string()],
        );
        StoredFact {
            tenant_id: ACTION_TENANT_ID.into(),
            fact_id: fact_id.into(),
            plane: EpistemicPlane::World,
            entity_id: entity_id.into(),
            predicate: predicate.into(),
            value_json: Some(value),
            value_cipher: None,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: subject_id.map(str::to_string),
            branch_prefix_hex,
            episode_id: Some("ep_billing_seed".into()),
            episode_sha256: Some(episode_sha256.to_string()),
            span_start: Some(0),
            span_end: Some(64),
            extractor_id: Some("erp_sync".into()),
            confidence: 1.0,
            valid_from,
            valid_to: INFINITY_TS,
            recorded_at,
            superseded_at: INFINITY_TS,
            fact_digest,
            erased: false,
            search_text: None,
        }
    }

    fn exec_prepare(&mut self, agent_id: &str) -> StepOutcome {
        let now = self.next_ts();
        let ctx = self.agent_ctx(agent_id);
        let prep = self
            .db()
            .prepare_action(
                &ctx,
                &ActionPrepRequest {
                    recall: RecallRequest {
                        query_text: "credit policy billing customer_418 allowance".into(),
                        as_of: now,
                        recorded_as_of: Some(now),
                        branch_id: None,
                        branch_prefix_hex: None,
                        max_depth_delta: None,
                        planes: vec![EpistemicPlane::World],
                        min_authority: AuthorityTier::DeterministicRule,
                        include_unverified_proposals: false,
                        top_k: 20,
                        max_hops: 1,
                        ppr_config: None,
                        enable_ppr: true,
                        subject_id: Some("customer_418".into()),
                        include_global_policies: true,
                        seed_entity_ids: vec![
                            "policy_india_credit".into(),
                            "customer_418".into(),
                        ],
                    },
                    action_kind: "issue_billing_credit".into(),
                    target_entity_ids: vec![
                        "policy_india_credit".into(),
                        "customer_418".into(),
                    ],
                    ttl_ms: 60_000,
                    source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                    required_evidence: vec![
                        RequiredEvidence {
                            entity_id: "policy_india_credit".into(),
                            predicate: "policy.max_credit_inr".into(),
                            validity_scope: ValidityScope::ExecutionTime,
                            min_authority: Some(AuthorityTier::DeterministicRule),
                        },
                        RequiredEvidence {
                            entity_id: "customer_418".into(),
                            predicate: "billing.remaining_credit_inr".into(),
                            validity_scope: ValidityScope::ExecutionTime,
                            min_authority: Some(AuthorityTier::DeterministicRule),
                        },
                    ],
                    args_json: Some(json!({
                        "customer_id": "customer_418",
                        "amount_inr": CREDIT_AMOUNT_INR,
                        "agent": agent_id
                    })),
                    idempotency_key: Some(format!("idem_{agent_id}_c418")),
                    case_as_of: None,
                },
            )
            .expect("prepare_action must succeed");

        let prepared_cap_inr = prep
            .authorized_facts
            .iter()
            .find(|f| f.predicate == "policy.max_credit_inr")
            .and_then(|f| f.value_json.as_ref())
            .and_then(|v| v.get("max_credit_inr"))
            .and_then(Value::as_i64)
            .expect("prepared cap fact present");

        let prepared_etag = prep
            .authorized_facts
            .iter()
            .find(|f| f.predicate == "billing.remaining_credit_inr")
            .and_then(|f| f.value_json.as_ref())
            .and_then(|v| v.get("etag"))
            .and_then(Value::as_str)
            .unwrap_or(&self.ledger.etag)
            .to_string();

        let context_json =
            serde_json::to_string(&prep.context_receipt).expect("serialize context receipt");
        let st = PreparedAgentState {
            prep,
            prepared_cap_inr,
            prepared_etag,
            context_json,
        };
        if agent_id == "agent_a" {
            self.a_state = Some(st);
        } else {
            self.b_state = Some(st);
        }

        let fps = vec![
            fp_exact("policy", Access::Read, "credit_cap"),
            fp_exact("ledger", Access::Read, "c418"),
            fp_exact("prepared", Access::Write, agent_id),
        ];
        let mut values = BTreeMap::new();
        values.insert("agent".into(), GeoValue::str(agent_id));
        values.insert("prepared_cap_inr".into(), GeoValue::int(prepared_cap_inr as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: format!("{agent_id}_prepare"),
                },
                actor: Some(cid(agent_id)),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_commit(&mut self, agent_id: &str, lost_ack: bool) -> StepOutcome {
        let now = self.next_ts();
        let st = if agent_id == "agent_a" {
            self.a_state.clone().expect("agent_a prepared")
        } else {
            self.b_state.clone().expect("agent_b prepared")
        };

        let mut committed_against_superseded_policy = false;
        let mut receipt_verified = true;
        let outcome_str: String;

        // Check whether the buggy toggle is active AND policy was tightened mid-flight.
        let bypass_policy_recheck = self.cfg.bug_mode == ActionBugMode::SkipPolicyRecheckOnCommit
            && self.policy_tightened
            && st.prepared_cap_inr >= CREDIT_AMOUNT_INR;

        if bypass_policy_recheck {
            // Deliberate defect: commits on the billing ledger using the STALE prepared cap
            // without checking that policy.max_credit_inr was superseded to 2000 INR.
            if let Ok(_tx_ref) = self.ledger.issue_credit_cas(
                agent_id,
                CREDIT_AMOUNT_INR,
                &st.prepared_etag,
                st.prepared_cap_inr, // BUG: stale prepared cap instead of live_policy_cap!
            ) {
                self.committed_receipt_count += 1;
                committed_against_superseded_policy = true;
                outcome_str = "committed_buggy_stale_policy".into();
            } else {
                outcome_str = "aborted_cas_conflict".into();
            }
            if agent_id == "agent_a" {
                self.a_committed_or_reconciling = true;
            } else {
                self.b_done = true;
            }
        } else {
            // Production GeometerDB path:
            // 1. Only attempt external ledger write if prepared cap AND live policy permit it.
            let external_tx_result: Result<String, String> = if st.prepared_cap_inr < CREDIT_AMOUNT_INR {
                Err(format!(
                    "prepared policy cap {} < requested credit {CREDIT_AMOUNT_INR}",
                    st.prepared_cap_inr
                ))
            } else {
                self.ledger.issue_credit_cas(
                    agent_id,
                    CREDIT_AMOUNT_INR,
                    &st.prepared_etag,
                    self.live_policy_cap,
                )
            };

            // 2. If `lost_ack` fault fired on agent_a, the caller did not receive the ledger ACK
            //    and submits `ExternalOutcome::UnknownOutcome` to GeometerDB!
            let external_outcome = if lost_ack {
                match external_tx_result {
                    Ok(tx_ref) => {
                        self.a_lost_ack_external_tx = Some(tx_ref);
                    }
                    Err(_) => {
                        self.a_lost_ack_external_tx = None;
                    }
                }
                ExternalOutcome::AwaitingReconciliation {
                    reason: "lost-ack from downstream billing ledger".into(),
                }
            } else {
                match external_tx_result {
                    Ok(tx_ref) => ExternalOutcome::ConfirmedCommitted {
                        commit_ref: Some(tx_ref),
                    },
                    Err(reason) => ExternalOutcome::ConfirmedAborted { reason },
                }
            };

            let commit_resp = self
                .db()
                .commit_action_outcome(&ActionCommitRequest {
                    tenant_id: ACTION_TENANT_ID.into(),
                    prepared_action_id: st.prep.prepared_action_id.clone(),
                    external_outcome,
                    committed_at_ms: now,
                    received_at_ms: Some(now),
                    executed_at_ms: None,
                    clock_source: None,
                    args_digest: st.prep.args_digest.clone(),
                    principal_id: Some(agent_id.into()),
                    delegated_subject_id: Some(Some("customer_418".into())),
                })
                .expect("commit_action_outcome must succeed");

            let action_json = serde_json::to_string(&commit_resp.action_receipt)
                .expect("serialize action receipt");
            let report = verify_action_receipt_with_context_json(
                &action_json,
                Some(&st.context_json),
                Some(&self.pk_hex),
            );
            receipt_verified = report.status == VerifyStatus::ProvedForModel;
            outcome_str = format!("{:?}", commit_resp.outcome);

            if commit_resp.outcome.is_committed() {
                self.committed_receipt_count += 1;
                if self.policy_tightened {
                    committed_against_superseded_policy = true;
                }
            }

            if agent_id == "agent_a" {
                self.a_committed_or_reconciling = true;
                if commit_resp.outcome == ActionOutcome::AwaitingReconciliation {
                    self.a_needs_reconcile = true;
                    self.a_initial_receipt_id = Some(commit_resp.action_receipt.payload.receipt_id);
                }
            } else {
                self.b_done = true;
            }
        }

        let phase = if lost_ack {
            Phase::UnknownOutcome
        } else {
            Phase::Completed
        };

        let fps = vec![
            fp_exact("policy", Access::Read, "credit_cap"),
            fp_exact("ledger", Access::ReadWrite, "c418"),
            fp_exact("prepared", Access::ReadWrite, agent_id),
        ];
        let mut values = BTreeMap::new();
        values.insert("agent".into(), GeoValue::str(agent_id));
        values.insert("lost_ack".into(), GeoValue::Bool(lost_ack));
        values.insert("outcome".into(), GeoValue::str(outcome_str));
        values.insert("receipt_verified".into(), GeoValue::Bool(receipt_verified));
        values.insert(
            "ledger_credits_count".into(),
            GeoValue::int(self.ledger.credits_issued.len() as i128),
        );
        values.insert(
            "ledger_remaining_inr".into(),
            GeoValue::int(self.ledger.remaining_inr as i128),
        );
        values.insert(
            "committed_receipt_count".into(),
            GeoValue::int(self.committed_receipt_count as i128),
        );
        values.insert(
            "committed_against_superseded_policy".into(),
            GeoValue::Bool(committed_against_superseded_policy),
        );

        StepOutcome {
            phase,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: if lost_ack {
                        format!("{agent_id}_commit_lost_ack")
                    } else {
                        format!("{agent_id}_commit")
                    },
                },
                actor: Some(cid(agent_id)),
                phase,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_reconcile_a(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let st = self.a_state.clone().expect("agent_a prepared");

        let resolution = match self.a_lost_ack_external_tx.clone() {
            Some(tx_ref) => ReconciliationResolution::ConfirmedCommitted { commit_ref: tx_ref },
            None => ReconciliationResolution::ConfirmedAborted {
                reason: "ledger_confirmed_credit_not_posted".into(),
            },
        };

        let resp = self
            .db()
            .reconcile_action(&ActionReconcileRequest {
                tenant_id: ACTION_TENANT_ID.into(),
                prepared_action_id: st.prep.prepared_action_id.clone(),
                resolution,
                received_at_ms: now,
                executed_at_ms: None,
                clock_source: None,
                principal_id: Some("agent_a".into()),
                delegated_subject_id: Some(Some("customer_418".into())),
            })
            .expect("reconcile_action must succeed");

        let action_json =
            serde_json::to_string(&resp.action_receipt).expect("serialize reconcile receipt");
        let report = verify_action_receipt_with_context_json(
            &action_json,
            Some(&st.context_json),
            Some(&self.pk_hex),
        );
        let receipt_verified = report.status == VerifyStatus::ProvedForModel;
        let supersedes_matches = resp.supersedes_receipt_id == self.a_initial_receipt_id;

        if resp.outcome.is_committed() {
            self.committed_receipt_count += 1;
        }
        let matches_ledger =
            resp.outcome.is_committed() == self.a_lost_ack_external_tx.is_some();

        self.a_needs_reconcile = false;
        self.a_reconciled = true;

        let fps = vec![
            fp_exact("ledger", Access::Read, "c418"),
            fp_exact("prepared", Access::ReadWrite, "agent_a"),
        ];
        let mut values = BTreeMap::new();
        values.insert("receipt_verified".into(), GeoValue::Bool(receipt_verified));
        values.insert("supersedes_matches".into(), GeoValue::Bool(supersedes_matches));
        values.insert("matches_ledger".into(), GeoValue::Bool(matches_ledger));
        values.insert(
            "ledger_credits_count".into(),
            GeoValue::int(self.ledger.credits_issued.len() as i128),
        );
        values.insert(
            "committed_receipt_count".into(),
            GeoValue::int(self.committed_receipt_count as i128),
        );

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "agent_a_reconcile".into(),
                },
                actor: Some(cid("agent_a")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_tighten_policy(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let hmac_salt = self.db().tenant_hmac_salt(ACTION_TENANT_ID);
        self.db()
            .store()
            .supersede_fact(ACTION_TENANT_ID, "fact_policy_cap_v1", now)
            .expect("supersede policy v1");
        let v2 = Self::make_fact(
            &hmac_salt,
            "fact_policy_cap_v2",
            "policy_india_credit",
            "policy.max_credit_inr",
            json!({"max_credit_inr": TIGHTENED_CAP_INR, "version": "pol-v2"}),
            None,
            Some(self.india_prefix.to_hex()),
            &self.episode_sha256,
            now,
            now,
        );
        self.db()
            .insert_fact(&v2, Some("credit policy max_credit_inr 2000 tightened"))
            .expect("insert policy v2");

        self.policy_tightened = true;
        self.live_policy_cap = TIGHTENED_CAP_INR;

        let fps = vec![fp_exact("policy", Access::ReadWrite, "credit_cap")];
        let mut values = BTreeMap::new();
        values.insert("new_cap_inr".into(), GeoValue::int(TIGHTENED_CAP_INR as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "tighten_policy".into(),
                },
                actor: Some(cid("policy_tightener")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_read_audit_unrelated(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let ctx = self.audit_ctx();
        let resp = self
            .db()
            .recall(
                &ctx,
                &RecallRequest {
                    query_text: "audit heartbeat".into(),
                    as_of: now,
                    recorded_as_of: Some(now),
                    branch_id: None,
                    branch_prefix_hex: None,
                    max_depth_delta: None,
                    planes: vec![EpistemicPlane::World],
                    min_authority: AuthorityTier::DeterministicRule,
                    include_unverified_proposals: false,
                    top_k: 5,
                    max_hops: 1,
                    ppr_config: None,
                    enable_ppr: true,
                    subject_id: None,
                    include_global_policies: true,
                    seed_entity_ids: vec!["audit_unrelated".into()],
                },
            )
            .expect("audit recall must succeed");
        self.audit_done = true;

        let fps = vec![fp_exact("audit", Access::Read, "unrelated")];
        let mut values = BTreeMap::new();
        values.insert("hits".into(), GeoValue::int(resp.facts.len() as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "read_audit_unrelated".into(),
                },
                actor: Some(cid("audit_observer")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }
}

impl Scenario for ActionScenario {
    fn adapter_source(&self) -> &'static str {
        "geometerdb-action-adapter"
    }

    fn reset(&mut self, generation: u64) -> Result<(), String> {
        let sk = Self::fresh_signing_key(generation);
        let db = GeometerDb::open_in_memory(sk).map_err(|e| e.to_string())?;
        let pk_hex = db.verifying_key_hex();
        let hmac_salt = db.tenant_hmac_salt(ACTION_TENANT_ID);

        let skeleton = TaxonomySkeleton::compile(vec![
            TaxonomyNodeInput {
                node_uuid: "org".into(),
                label: "Org".into(),
                parent_uuid: None,
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "india_retail".into(),
                label: "India Retail".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "india_retail_billing".into(),
                label: "Billing".into(),
                parent_uuid: Some("india_retail".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
        ])
        .map_err(|e| e.to_string())?;

        let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
        let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();

        db.store()
            .save_taxonomy(&StoredTaxonomy {
                tenant_id: ACTION_TENANT_ID.into(),
                taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skeleton).map_err(|e| e.to_string())?,
                node_count: skeleton.nodes().len(),
                created_at: BASE_TS,
            })
            .map_err(|e| e.to_string())?;

        let ep_text = "ERP Billing Seed: cap 5000 INR, customer_418 remaining 5000 INR";
        let ep_sha = Self::sha256_hex(ep_text.as_bytes());
        db.store()
            .insert_episode(&StoredEpisode {
                tenant_id: ACTION_TENANT_ID.into(),
                episode_id: "ep_billing_seed".into(),
                episode_sha256: ep_sha.clone(),
                source_uri: "erp://billing/seed".into(),
                content_type: "text/plain".into(),
                content_text: Some(ep_text.into()),
                content_cipher: None,
                subject_ids: vec!["customer_418".into()],
                branch_prefix_hex: Some(india_prefix.to_hex()),
                sensitivity: Sensitivity::CustomerVisible,
                recorded_at: BASE_TS,
                erased: false,
            })
            .map_err(|e| e.to_string())?;

        for (eid, name, prefix, kind) in [
            ("policy_india_credit", "India Credit Policy", india_prefix.to_hex(), "policy"),
            ("customer_418", "Customer 418", billing_prefix.to_hex(), "customer"),
            ("audit_unrelated", "Audit Heartbeat", india_prefix.to_hex(), "audit"),
        ] {
            db.store()
                .upsert_entity(&StoredEntity {
                    tenant_id: ACTION_TENANT_ID.into(),
                    entity_id: eid.into(),
                    canonical_name: name.into(),
                    aliases: vec![],
                    taxonomy_node_uuid: None,
                    branch_prefix_hex: Some(prefix),
                    entity_kind: kind.into(),
                    created_at: BASE_TS,
                })
                .map_err(|e| e.to_string())?;
        }

        let policy_v1 = Self::make_fact(
            &hmac_salt,
            "fact_policy_cap_v1",
            "policy_india_credit",
            "policy.max_credit_inr",
            json!({"max_credit_inr": INITIAL_CAP_INR, "version": "pol-v1"}),
            None,
            Some(india_prefix.to_hex()),
            &ep_sha,
            BASE_TS,
            BASE_TS,
        );
        let balance_v1 = Self::make_fact(
            &hmac_salt,
            "fact_c418_bal_v1",
            "customer_418",
            "billing.remaining_credit_inr",
            json!({"remaining_credit_inr": INITIAL_BALANCE_INR, "etag": "c418-bal-v1"}),
            Some("customer_418"),
            Some(billing_prefix.to_hex()),
            &ep_sha,
            BASE_TS,
            BASE_TS,
        );
        let audit_fact = Self::make_fact(
            &hmac_salt,
            "fact_audit_heartbeat",
            "audit_unrelated",
            "audit.heartbeat",
            json!({"ok": true}),
            None,
            Some(india_prefix.to_hex()),
            &ep_sha,
            BASE_TS,
            BASE_TS,
        );

        db.insert_fact(&policy_v1, Some("credit policy max_credit_inr 5000"))
            .map_err(|e| e.to_string())?;
        db.insert_fact(&balance_v1, Some("billing customer_418 allowance 5000"))
            .map_err(|e| e.to_string())?;
        db.insert_fact(&audit_fact, Some("audit heartbeat"))
            .map_err(|e| e.to_string())?;

        self.db = Some(db);
        self.pk_hex = pk_hex;
        self.india_prefix = india_prefix;
        self.billing_prefix = billing_prefix;
        self.episode_sha256 = ep_sha;
        self.logical_ts = BASE_TS;
        self.ledger = MockLedger::new();
        self.policy_tightened = false;
        self.live_policy_cap = INITIAL_CAP_INR;
        self.a_state = None;
        self.a_committed_or_reconciling = false;
        self.a_needs_reconcile = false;
        self.a_reconciled = false;
        self.a_lost_ack_external_tx = None;
        self.a_initial_receipt_id = None;
        self.b_state = None;
        self.b_done = false;
        self.audit_done = false;
        self.committed_receipt_count = 0;
        Ok(())
    }

    fn eligible(&self) -> Vec<Alternative> {
        let mut alts = Vec::new();

        // Agent A causal chain: a_prepare -> (a_commit_ok | a_commit_lost_ack) -> [a_reconcile]
        if self.a_state.is_none() {
            alts.push(Alternative {
                id: cid("a_prepare"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "agent_a_prepare".into(),
                },
                actor: Some(cid("agent_a")),
                footprints: vec![
                    fp_exact("policy", Access::Read, "credit_cap"),
                    fp_exact("ledger", Access::Read, "c418"),
                    fp_exact("prepared", Access::Write, "agent_a"),
                ],
                enabled_by: Some(vec![]),
                kind: None,
            });
        } else if !self.a_committed_or_reconciling {
            let fps = vec![
                fp_exact("policy", Access::Read, "credit_cap"),
                fp_exact("ledger", Access::ReadWrite, "c418"),
                fp_exact("prepared", Access::ReadWrite, "agent_a"),
            ];
            alts.push(Alternative {
                id: cid("a_commit_ok"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "agent_a_commit".into(),
                },
                actor: Some(cid("agent_a")),
                footprints: fps.clone(),
                enabled_by: Some(vec![cid("a_prepare")]),
                kind: None,
            });
            if self.cfg.include_lost_ack_fault {
                alts.push(Alternative {
                    id: cid("a_commit_lost_ack"),
                    op: OperationRef {
                        boundary: Boundary::Sql,
                        name: "agent_a_commit_lost_ack".into(),
                    },
                    actor: Some(cid("agent_a")),
                    footprints: fps,
                    enabled_by: Some(vec![cid("a_prepare")]),
                    kind: Some(AlternativeKind::Fault {
                        class: FaultClass::AckLoss,
                        of: cid("a_commit_ok"),
                    }),
                });
            }
        } else if self.a_needs_reconcile && !self.a_reconciled {
            alts.push(Alternative {
                id: cid("a_reconcile"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "agent_a_reconcile".into(),
                },
                actor: Some(cid("agent_a")),
                footprints: vec![
                    fp_exact("ledger", Access::Read, "c418"),
                    fp_exact("prepared", Access::ReadWrite, "agent_a"),
                ],
                enabled_by: Some(vec![cid("a_commit_lost_ack")]),
                kind: None,
            });
        }

        // Agent B causal chain: b_prepare -> b_commit
        if self.cfg.include_agent_b {
            if self.b_state.is_none() {
                alts.push(Alternative {
                    id: cid("b_prepare"),
                    op: OperationRef {
                        boundary: Boundary::Sql,
                        name: "agent_b_prepare".into(),
                    },
                    actor: Some(cid("agent_b")),
                    footprints: vec![
                        fp_exact("policy", Access::Read, "credit_cap"),
                        fp_exact("ledger", Access::Read, "c418"),
                        fp_exact("prepared", Access::Write, "agent_b"),
                    ],
                    enabled_by: Some(vec![]),
                    kind: None,
                });
            } else if !self.b_done {
                alts.push(Alternative {
                    id: cid("b_commit"),
                    op: OperationRef {
                        boundary: Boundary::Sql,
                        name: "agent_b_commit".into(),
                    },
                    actor: Some(cid("agent_b")),
                    footprints: vec![
                        fp_exact("policy", Access::Read, "credit_cap"),
                        fp_exact("ledger", Access::ReadWrite, "c418"),
                        fp_exact("prepared", Access::ReadWrite, "agent_b"),
                    ],
                    enabled_by: Some(vec![cid("b_prepare")]),
                    kind: None,
                });
            }
        }

        // Mid-flight bitemporal policy tightening
        if !self.policy_tightened {
            alts.push(Alternative {
                id: cid("tighten_policy"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "tighten_policy".into(),
                },
                actor: Some(cid("policy_tightener")),
                footprints: vec![fp_exact("policy", Access::ReadWrite, "credit_cap")],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }

        // Independent audit read (disjoint footprint for DPOR/SleepSets pruning verification)
        if self.cfg.include_audit_observer && !self.audit_done {
            alts.push(Alternative {
                id: cid("read_audit_unrelated"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "read_audit_unrelated".into(),
                },
                actor: Some(cid("audit_observer")),
                footprints: vec![fp_exact("audit", Access::Read, "unrelated")],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }

        alts
    }

    fn step(&mut self, choice: &Id) -> StepOutcome {
        match choice.as_str() {
            "a_prepare" => self.exec_prepare("agent_a"),
            "a_commit_ok" => self.exec_commit("agent_a", false),
            "a_commit_lost_ack" => self.exec_commit("agent_a", true),
            "a_reconcile" => self.exec_reconcile_a(),
            "b_prepare" => self.exec_prepare("agent_b"),
            "b_commit" => self.exec_commit("agent_b", false),
            "tighten_policy" => self.exec_tighten_policy(),
            "read_audit_unrelated" => self.exec_read_audit_unrelated(),
            other => panic!("unexpected choice in ActionScenario: {other}"),
        }
    }
}

/// Evaluate all action-lifecycle invariants over a trial's observations:
/// - No double-commit (at most 1 billing credit issued & at most 1 committed ActionReceipt)
/// - No negative remaining balance
/// - No commit against a superseded policy
/// - Honest `AwaitingReconciliation` -> `reconcile_action` settlement matching ground truth
/// - Every `ActionReceipt` verified offline via `geometerdb-verify`
pub fn check_action_invariants(observations: &[Observation]) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let get_bool = |o: &Observation, k: &str| match o.values.get(k) {
        Some(GeoValue::Bool(b)) => *b,
        _ => false,
    };
    let get_int = |o: &Observation, k: &str| o.values.get(k).and_then(|v| v.as_i128()).unwrap_or(0);

    for obs in observations {
        match obs.op.name.as_str() {
            "agent_a_commit" | "agent_a_commit_lost_ack" | "agent_b_commit" => {
                if !get_bool(obs, "receipt_verified") {
                    violations.push(format!(
                        "{}: ActionReceipt failed offline geometerdb-verify",
                        obs.op.name
                    ));
                }
                if get_int(obs, "ledger_credits_count") > 1 {
                    violations.push(format!(
                        "{}: double-commit on billing ledger (count={})",
                        obs.op.name,
                        get_int(obs, "ledger_credits_count")
                    ));
                }
                if get_int(obs, "ledger_remaining_inr") < 0 {
                    violations.push(format!(
                        "{}: negative ledger balance ({})",
                        obs.op.name,
                        get_int(obs, "ledger_remaining_inr")
                    ));
                }
                if get_int(obs, "committed_receipt_count") > 1 {
                    violations.push(format!(
                        "{}: double-commit ActionReceipts recorded (count={})",
                        obs.op.name,
                        get_int(obs, "committed_receipt_count")
                    ));
                }
                if get_bool(obs, "committed_against_superseded_policy") {
                    violations.push(format!(
                        "{}: action committed against superseded credit-cap policy",
                        obs.op.name
                    ));
                }
            }
            "agent_a_reconcile" => {
                if !get_bool(obs, "receipt_verified") {
                    violations.push("reconciliation ActionReceipt failed offline geometerdb-verify".into());
                }
                if !get_bool(obs, "supersedes_matches") {
                    violations.push(
                        "reconciliation ActionReceipt missing matching supersedes_receipt_id".into(),
                    );
                }
                if !get_bool(obs, "matches_ledger") {
                    violations.push(
                        "reconciliation ActionReceipt outcome disagrees with billing ledger ground truth"
                            .into(),
                    );
                }
                if get_int(obs, "ledger_credits_count") > 1
                    || get_int(obs, "committed_receipt_count") > 1
                {
                    violations.push(format!(
                        "reconcile ended with double-commit (ledger={}, receipts={})",
                        get_int(obs, "ledger_credits_count"),
                        get_int(obs, "committed_receipt_count")
                    ));
                }
            }
            _ => {}
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}
