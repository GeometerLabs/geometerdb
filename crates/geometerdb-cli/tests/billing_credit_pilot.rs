// Purpose: Phase 2 End-to-End 5-Scenario Billing Credit Adjustment Pilot + Phase 3 Task-Scoped
//          Re-Validated Merge Scenario, verified offline with `geometerdb-verify` (ADR 0003).
// Architectural layer: crates/geometerdb-cli (integration test suite).

use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::SigningKey;
use geometerdb_core::acl::{
    BranchGrant, GrantEffect, Operation, PrincipalContext, PrincipalGrant, Role, Sensitivity,
};
use geometerdb_core::action::{
    sign_action_receipt, ActionOutcome, ActionReceipt, ConditionalWriteSupport,
};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::receipt::ContextReceipt;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::{MergeDisposition, TaskStatus};
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::{
    ActionCommitRequest, ActionPrepRequest, GeometerDb, ProposalInput,
};
use geometerdb_sql::{
    GeometerSqlStore, QuarantineStatus, StoredAclGrant, StoredEdge, StoredEntity, StoredEpisode,
    StoredFact, StoredTaxonomy,
};
use geometerdb_verify::{
    verify_action_receipt, verify_action_receipt_with_context_json,
    ActionReceipt as VerifyActionReceipt, ContextReceipt as VerifyContextReceipt,
    VerificationReport, VerifyStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const TENANT_ID: &str = "tenant_acme_retail";
const SEED_TS_MS: i64 = 1_700_000_000_000;

// ---------------------------------------------------------------------------
// Realistic MockBillingLedger supporting atomic CAS and legacy non-CAS modes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LedgerAccount {
    remaining_inr: i64,
    version: u64,
    etag: String,
    credits_issued: Vec<LedgerCreditTx>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct LedgerCreditTx {
    tx_ref: String,
    amount_inr: i64,
    actor: String,
    enforced_cas: bool,
}

struct MockBillingLedger {
    accounts: HashMap<String, LedgerAccount>,
    next_tx_seq: u64,
}

impl MockBillingLedger {
    fn new_acme_retail() -> Self {
        let mut accounts = HashMap::new();
        accounts.insert(
            "customer_418".to_string(),
            LedgerAccount {
                remaining_inr: 5_000,
                version: 1,
                etag: "c418-bal-v1".to_string(),
                credits_issued: Vec::new(),
            },
        );
        accounts.insert(
            "customer_419".to_string(),
            LedgerAccount {
                remaining_inr: 10_000,
                version: 1,
                etag: "c419-bal-v1".to_string(),
                credits_issued: Vec::new(),
            },
        );
        Self {
            accounts,
            next_tx_seq: 1001,
        }
    }

    /// Atomic Compare-And-Swap credit issuance (`ConditionalWriteSupport::EnforcedCas`).
    /// Fails with zero mutation if `expected_etag` does not match, `amount_inr > policy_max_inr`,
    /// or `remaining_inr < amount_inr`.
    fn issue_credit_cas(
        &mut self,
        customer_id: &str,
        actor: &str,
        amount_inr: i64,
        expected_etag: &str,
        policy_max_inr: i64,
    ) -> Result<String, String> {
        let acct = self
            .accounts
            .get_mut(customer_id)
            .ok_or_else(|| format!("billing account '{customer_id}' not found"))?;

        if acct.etag != expected_etag {
            return Err(format!(
                "billing CAS mismatch on {customer_id}: expected {expected_etag}, got {} (remaining={} INR)",
                acct.etag, acct.remaining_inr
            ));
        }
        if amount_inr > policy_max_inr {
            return Err(format!(
                "credit {amount_inr} INR exceeds policy cap {policy_max_inr} INR"
            ));
        }
        if acct.remaining_inr < amount_inr {
            return Err(format!(
                "insufficient remaining credit on {customer_id}: {} INR < {amount_inr} INR",
                acct.remaining_inr
            ));
        }

        acct.remaining_inr -= amount_inr;
        acct.version += 1;
        acct.etag = format!("c{}-bal-v{}", customer_id.trim_start_matches("customer_"), acct.version);
        let tx_ref = format!("ledger_tx_{}", self.next_tx_seq);
        self.next_tx_seq += 1;
        acct.credits_issued.push(LedgerCreditTx {
            tx_ref: tx_ref.clone(),
            amount_inr,
            actor: actor.to_string(),
            enforced_cas: true,
        });
        Ok(tx_ref)
    }

    /// Legacy non-CAS credit issuance (`ConditionalWriteSupport::AdvisoryOnly`): executes without
    /// checking ETag or version preconditions.
    fn issue_credit_unconditional_legacy(
        &mut self,
        customer_id: &str,
        actor: &str,
        amount_inr: i64,
    ) -> Result<(ConditionalWriteSupport, String), String> {
        let acct = self
            .accounts
            .get_mut(customer_id)
            .ok_or_else(|| format!("billing account '{customer_id}' not found"))?;
        acct.remaining_inr -= amount_inr;
        acct.version += 1;
        acct.etag = format!("legacy-v{}", acct.version);
        let tx_ref = format!("legacy_tx_{}", self.next_tx_seq);
        self.next_tx_seq += 1;
        acct.credits_issued.push(LedgerCreditTx {
            tx_ref: tx_ref.clone(),
            amount_inr,
            actor: actor.to_string(),
            enforced_cas: false,
        });
        Ok((ConditionalWriteSupport::AdvisoryOnly, tx_ref))
    }

    fn remaining_inr(&self, customer_id: &str) -> i64 {
        self.accounts
            .get(customer_id)
            .map(|a| a.remaining_inr)
            .unwrap_or(0)
    }

    fn credits_issued_count(&self, customer_id: &str) -> usize {
        self.accounts
            .get(customer_id)
            .map(|a| a.credits_issued.len())
            .unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Pilot Test Fixture & Offline Verifier Harness
// ---------------------------------------------------------------------------

struct PilotEnv {
    db: GeometerDb,
    pk_hex: String,
    india_prefix: PrefixCode,
    billing_prefix: PrefixCode,
    payroll_prefix: PrefixCode,
    erp_sha256: String,
    ledger: MockBillingLedger,
}

fn sha256_hex(text: &str) -> String {
    let mut h = Sha256::new();
    h.update(text.as_bytes());
    hex::encode(h.finalize().as_slice())
}

#[allow(clippy::too_many_arguments)]
fn make_fact(
    hmac_salt: &[u8; 32],
    fact_id: &str,
    plane: EpistemicPlane,
    entity_id: &str,
    predicate: &str,
    value: Value,
    authority_tier: AuthorityTier,
    sensitivity: Sensitivity,
    subject_id: Option<&str>,
    branch_prefix_hex: Option<String>,
    episode_sha256: &str,
    valid_from: i64,
    recorded_at: i64,
) -> StoredFact {
    let canonical = to_jcs_bytes(&value).expect("canonical JCS");
    let digest = compute_fact_digest(
        hmac_salt,
        fact_id,
        plane,
        predicate,
        authority_tier,
        subject_id,
        &canonical,
        valid_from,
        INFINITY_TS,
        &[episode_sha256.to_string()],
    );
    StoredFact {
        tenant_id: TENANT_ID.into(),
        fact_id: fact_id.into(),
        plane,
        entity_id: entity_id.into(),
        predicate: predicate.into(),
        value_json: Some(value),
        value_cipher: None,
        authority_tier,
        sensitivity,
        subject_id: subject_id.map(str::to_string),
        branch_prefix_hex,
        episode_id: Some("ep_erp_billing_sync".into()),
        episode_sha256: Some(episode_sha256.to_string()),
        span_start: Some(0),
        span_end: Some(120),
        extractor_id: Some("erp_billing_sync_v1".into()),
        confidence: 1.0,
        valid_from,
        valid_to: INFINITY_TS,
        recorded_at,
        superseded_at: INFINITY_TS,
        fact_digest: digest,
        erased: false,
    }
}

fn setup_pilot_env() -> PilotEnv {
    let signing_key = SigningKey::from_bytes(&[99u8; 32]);
    let db = GeometerDb::open_in_memory(signing_key).expect("open in-memory GeometerDb");
    let pk_hex = db.verifying_key_hex();
    let hmac_salt = db.tenant_hmac_salt(TENANT_ID);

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
            label: "Billing & Credits".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "india_retail_support".into(),
            label: "Support".into(),
            parent_uuid: Some("india_retail".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
        TaxonomyNodeInput {
            node_uuid: "payroll".into(),
            label: "Payroll".into(),
            parent_uuid: Some("org".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        },
    ])
    .expect("compile pilot taxonomy");

    let india_prefix = skeleton.get("india_retail").unwrap().prefix.clone();
    let billing_prefix = skeleton.get("india_retail_billing").unwrap().prefix.clone();
    let payroll_prefix = skeleton.get("payroll").unwrap().prefix.clone();

    db.store()
        .save_taxonomy(&StoredTaxonomy {
            tenant_id: TENANT_ID.into(),
            taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
            skeleton_json: serde_json::to_string(&skeleton).unwrap(),
            node_count: skeleton.nodes().len(),
            created_at: SEED_TS_MS,
        })
        .unwrap();

    let erp_text = "ERP Billing Sync: policy_india_credit_v1 max credit 5000 INR/quarter; customer_418 remaining 5000 INR active; customer_419 remaining 10000 INR.";
    let erp_sha256 = sha256_hex(erp_text);
    db.store()
        .insert_episode(&StoredEpisode {
            tenant_id: TENANT_ID.into(),
            episode_id: "ep_erp_billing_sync".into(),
            episode_sha256: erp_sha256.clone(),
            source_uri: "erp://acme-retail/billing-sync/q4.json".into(),
            content_type: "text/plain".into(),
            content_text: Some(erp_text.into()),
            content_cipher: None,
            subject_ids: vec!["customer_418".into(), "customer_419".into()],
            branch_prefix_hex: Some(india_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: SEED_TS_MS,
            erased: false,
        })
        .unwrap();

    for (eid, name, prefix, kind) in [
        ("policy_india_credit_v1", "India Retail Credit Policy", india_prefix.to_hex(), "policy"),
        ("customer_418", "Customer #418", billing_prefix.to_hex(), "customer"),
        ("customer_419", "Customer #419", billing_prefix.to_hex(), "customer"),
        ("payroll_exec_comp", "Payroll Executive Bonus", payroll_prefix.to_hex(), "payroll"),
    ] {
        db.store()
            .upsert_entity(&StoredEntity {
                tenant_id: TENANT_ID.into(),
                entity_id: eid.into(),
                canonical_name: name.into(),
                aliases: vec![],
                taxonomy_node_uuid: None,
                branch_prefix_hex: Some(prefix),
                entity_kind: kind.into(),
                created_at: SEED_TS_MS,
            })
            .unwrap();
    }

    let facts = [
        make_fact(
            &hmac_salt,
            "fact_policy_credit_cap_v1",
            EpistemicPlane::World,
            "policy_india_credit_v1",
            "policy.max_credit_inr",
            json!({"policy_id": "policy_india_credit_v1", "max_credit_inr": 5000, "version": "pol-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c418_credit_allowance",
            EpistemicPlane::World,
            "customer_418",
            "billing.remaining_credit_inr",
            json!({"customer_id": "customer_418", "remaining_credit_inr": 5000, "etag": "c418-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_418"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c418_standing",
            EpistemicPlane::World,
            "customer_418",
            "account.standing",
            json!({"standing": "active", "version": "c418-acct-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_418"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_c419_credit_allowance",
            EpistemicPlane::World,
            "customer_419",
            "billing.remaining_credit_inr",
            json!({"customer_id": "customer_419", "remaining_credit_inr": 10000, "etag": "c419-bal-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some("customer_419"),
            Some(billing_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
        make_fact(
            &hmac_salt,
            "fact_payroll_restricted",
            EpistemicPlane::World,
            "payroll_exec_comp",
            "payroll.bonus_pool_inr",
            json!({"pool_inr": 25_000_000}),
            AuthorityTier::Supplied,
            Sensitivity::Confidential,
            None,
            Some(payroll_prefix.to_hex()),
            &erp_sha256,
            SEED_TS_MS,
            SEED_TS_MS,
        ),
    ];

    for f in &facts {
        db.insert_fact_and_index(f, Some("credit policy billing allowance customer"))
            .unwrap();
    }

    db.store()
        .insert_edge(&StoredEdge {
            tenant_id: TENANT_ID.into(),
            edge_id: "edge_c418_policy".into(),
            src_entity_id: "customer_418".into(),
            dst_entity_id: "policy_india_credit_v1".into(),
            relation: "governed_by".into(),
            weight: 1.0,
            fact_id: Some("fact_policy_credit_cap_v1".into()),
            plane: EpistemicPlane::World,
            authority_tier: AuthorityTier::Supplied,
            sensitivity: Sensitivity::CustomerVisible,
            subject_id: Some("customer_418".into()),
            branch_prefix_hex: Some(billing_prefix.to_hex()),
            valid_from: SEED_TS_MS,
            valid_to: INFINITY_TS,
            recorded_at: SEED_TS_MS,
            superseded_at: INFINITY_TS,
            erased: false,
        })
        .unwrap();

    // Persist ACL grants in SQL so revocations bump tenant `acl_revision`.
    db.store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: TENANT_ID.into(),
            rule_id: "rule_agent_support_1_allow_india".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: india_prefix.to_hex(),
            branch_label: "India Retail".into(),
            effect: GrantEffect::Allow,
            max_sensitivity: Sensitivity::Confidential,
            operations: vec![Operation::ReadFact, Operation::ProposeMemory],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            subject_scope: None,
            revoked_at: None,
            created_at: SEED_TS_MS,
        })
        .unwrap();

    db.store()
        .upsert_acl_grant(&StoredAclGrant {
            tenant_id: TENANT_ID.into(),
            rule_id: "rule_agent_support_1_deny_payroll".into(),
            principal_id: "agent_support_1".into(),
            branch_prefix_hex: payroll_prefix.to_hex(),
            branch_label: "Payroll".into(),
            effect: GrantEffect::Deny,
            max_sensitivity: Sensitivity::RestrictedPii,
            operations: vec![],
            roles: vec![Role::AgentRuntime],
            allowed_planes: vec![EpistemicPlane::World],
            allowed_blocks: vec![],
            subject_scope: None,
            revoked_at: None,
            created_at: SEED_TS_MS,
        })
        .unwrap();

    PilotEnv {
        db,
        pk_hex,
        india_prefix,
        billing_prefix,
        payroll_prefix,
        erp_sha256,
        ledger: MockBillingLedger::new_acme_retail(),
    }
}

impl PilotEnv {
    fn support_agent_for_customer_418(&self) -> PrincipalContext {
        let agent = PrincipalGrant {
            principal_id: "agent_support_1".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![
                BranchGrant {
                    rule_id: "rule_agent_support_1_allow_india".into(),
                    prefix: self.india_prefix.clone(),
                    branch_label: "India Retail".into(),
                    effect: GrantEffect::Allow,
                    max_sensitivity: Sensitivity::Confidential,
                    operations: vec![],
                },
                BranchGrant {
                    rule_id: "rule_agent_support_1_deny_payroll".into(),
                    prefix: self.payroll_prefix.clone(),
                    branch_label: "Payroll".into(),
                    effect: GrantEffect::Deny,
                    max_sensitivity: Sensitivity::RestrictedPii,
                    operations: vec![],
                },
            ],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            max_sensitivity: Sensitivity::Confidential,
            subject_scope: None,
        };
        let customer = PrincipalGrant {
            principal_id: "customer_418".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "rule_customer_418_delegated".into(),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::CustomerVisible,
                operations: vec![],
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into()],
            max_sensitivity: Sensitivity::CustomerVisible,
            subject_scope: Some("customer_418".into()),
        };
        PrincipalContext::delegated(agent, customer)
    }

    fn prep_credit_5000(
        &self,
        principal: &PrincipalContext,
        as_of: i64,
        enforcement: ConditionalWriteSupport,
    ) -> geometerdb_query::ActionPrepResponse {
        self.db
            .prepare_action(
                principal,
                &ActionPrepRequest {
                    tenant_id: TENANT_ID.into(),
                    action_kind: "billing.issue_credit".into(),
                    query_text: "credit policy customer_418 billing allowance".into(),
                    target_entity_ids: vec![
                        "customer_418".into(),
                        "policy_india_credit_v1".into(),
                    ],
                    subject_id: Some("customer_418".into()),
                    branch_id: Some("india_retail".into()),
                    as_of,
                    recorded_as_of: None,
                    ttl_ms: 60_000,
                    source_enforcement_mode: enforcement,
                    top_k: 10,
                },
            )
            .expect("prepare_action succeeded")
    }
}

/// Cross-check both typed `geometerdb_verify::verify_action_receipt` AND JSON
/// `verify_action_receipt_with_context_json` (proving exact wire compatibility).
fn verify_offline_with_context(
    action: &ActionReceipt,
    context: &ContextReceipt,
    pk_hex: &str,
) -> VerificationReport {
    let action_json = serde_json::to_string(action).expect("serialize ActionReceipt");
    let ctx_json = serde_json::to_string(context).expect("serialize ContextReceipt");

    let v_action: VerifyActionReceipt =
        serde_json::from_str(&action_json).expect("decode ActionReceipt in geometerdb-verify");
    let v_ctx: VerifyContextReceipt =
        serde_json::from_str(&ctx_json).expect("decode ContextReceipt in geometerdb-verify");

    let typed_report = verify_action_receipt(&v_action, Some(&v_ctx));
    assert_eq!(
        typed_report.status,
        VerifyStatus::ProvedForModel,
        "typed offline verify_action_receipt failed: {:?}",
        typed_report.failures
    );

    let json_report =
        verify_action_receipt_with_context_json(&action_json, Some(&ctx_json), Some(pk_hex));
    assert_eq!(
        json_report.status,
        VerifyStatus::ProvedForModel,
        "JSON offline verify_action_receipt_with_context_json failed: {:?}",
        json_report.failures
    );
    assert!(json_report
        .checked_claims
        .iter()
        .any(|c| c == "context_receipt_hash_matches_paired_context"));
    json_report
}

// ---------------------------------------------------------------------------
// Scenario 1: Clean authorized ₹5,000 credit (EnforcedCas -> Committed)
// ---------------------------------------------------------------------------

#[test]
fn scenario_1_clean_authorized_5000_inr_credit() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);

    // Cross-customer & branch isolation check: sees customer_418 + policy, NEVER customer_419 or Payroll!
    let fact_ids: Vec<&str> = prep
        .authorized_facts
        .iter()
        .map(|f| f.fact_id.as_str())
        .collect();
    assert!(fact_ids.contains(&"fact_policy_credit_cap_v1"));
    assert!(fact_ids.contains(&"fact_c418_credit_allowance"));
    assert!(!fact_ids.contains(&"fact_c419_credit_allowance"));
    assert!(!fact_ids.contains(&"fact_payroll_restricted"));

    let bal_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("customer_418 etag precondition emitted");
    assert_eq!(bal_etag, "c418-bal-v1");

    // Downstream atomic CAS billing ledger succeeds
    let tx_ref = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &bal_etag, 5_000)
        .expect("atomic CAS credit succeeds");
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);
    assert_eq!(env.ledger.credits_issued_count("customer_418"), 1);

    let commit = env
        .db
        .commit_action_outcome(
            &principal,
            &ActionCommitRequest {
                tenant_id: TENANT_ID.into(),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
                context_receipt: prep.context_receipt.clone(),
                acl_revision_prepared: prep.acl_revision,
                preconditions: prep.preconditions.clone(),
                valid_until_ms: prep.valid_until_ms,
                committed_at_ms: t_prep + 1_500,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                external_cas_succeeded: true,
                external_commit_ref: Some(tx_ref.clone()),
                external_abort_reason: None,
            },
        )
        .expect("commit_action_outcome");

    assert_eq!(commit.outcome, ActionOutcome::Committed);
    assert!(commit.warnings.is_empty());
    assert_eq!(
        commit.action_receipt.payload.external_commit_ref.as_deref(),
        Some(tx_ref.as_str())
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert!(!report
        .untested_boundaries
        .iter()
        .any(|b| b.contains("unconditional_write_boundary")));

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert_eq!(explanation.outcome, ActionOutcome::Committed);
    assert!(!explanation.acl_changed_between_read_and_commit);
    assert!(explanation.context_receipt.is_some());
    println!(
        "[PASS Scenario 1] Clean ₹5,000 credit committed ({tx_ref}) & offline verified ({} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 2: Mid-flight balance race -> CAS fails -> zero double-credit
// ---------------------------------------------------------------------------

#[test]
fn scenario_2_mid_flight_balance_race_prevented() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let expected_etag = prep
        .preconditions
        .iter()
        .find(|p| p.fact_id == "fact_c418_credit_allowance")
        .and_then(|p| p.external_version_token.clone())
        .expect("etag precondition");

    // Mid-flight race: another agent consumes customer_418's ₹5,000 credit first!
    let racer_tx = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_2", 5_000, &expected_etag, 5_000)
        .expect("racer agent claims credit first");
    assert_eq!(racer_tx, "ledger_tx_1001");
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);

    // First agent attempts atomic CAS with stale etag -> BLOCKED by billing ledger!
    let cas_err = env
        .ledger
        .issue_credit_cas("customer_418", "agent_support_1", 5_000, &expected_etag, 5_000)
        .expect_err("stale CAS must fail");
    assert_eq!(
        env.ledger.credits_issued_count("customer_418"),
        1,
        "zero double-credit!"
    );
    assert_eq!(env.ledger.remaining_inr("customer_418"), 0);

    let commit = env
        .db
        .commit_action_outcome(
            &principal,
            &ActionCommitRequest {
                tenant_id: TENANT_ID.into(),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
                context_receipt: prep.context_receipt.clone(),
                acl_revision_prepared: prep.acl_revision,
                preconditions: prep.preconditions.clone(),
                valid_until_ms: prep.valid_until_ms,
                committed_at_ms: t_prep + 2_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                external_cas_succeeded: false,
                external_commit_ref: None,
                external_abort_reason: Some(cas_err.clone()),
            },
        )
        .expect("commit_action_outcome records abort");

    assert_eq!(commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert!(commit.action_receipt.payload.external_commit_ref.is_none());
    assert!(commit
        .action_receipt
        .payload
        .abort_reason
        .as_deref()
        .unwrap()
        .contains("CAS mismatch"));

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 2] Mid-flight balance race aborted cleanly (zero double-credit; offline verified {} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 3: Mid-flight Finance policy correction (₹5,000 -> ₹2,500)
// ---------------------------------------------------------------------------

#[test]
fn scenario_3_mid_flight_finance_policy_correction_blocked() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);

    // Mid-flight: Finance supersedes policy_india_credit_v1 cap from ₹5,000 down to ₹2,500!
    let t_policy_change = t_prep + 500;
    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_credit_cap_v1", t_policy_change)
        .unwrap());
    let hmac_salt = env.db.tenant_hmac_salt(TENANT_ID);
    let policy_v2 = make_fact(
        &hmac_salt,
        "fact_policy_credit_cap_v2",
        EpistemicPlane::World,
        "policy_india_credit_v1",
        "policy.max_credit_inr",
        json!({"policy_id": "policy_india_credit_v1", "max_credit_inr": 2500, "version": "pol-v2"}),
        AuthorityTier::Supplied,
        Sensitivity::CustomerVisible,
        None,
        Some(env.india_prefix.to_hex()),
        &env.erp_sha256,
        t_policy_change,
        t_policy_change,
    );
    env.db.insert_fact_and_index(&policy_v2, None).unwrap();

    // Commit gate catches the superseded policy precondition inside GeometerDB!
    let commit = env
        .db
        .commit_action_outcome(
            &principal,
            &ActionCommitRequest {
                tenant_id: TENANT_ID.into(),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
                context_receipt: prep.context_receipt.clone(),
                acl_revision_prepared: prep.acl_revision,
                preconditions: prep.preconditions.clone(),
                valid_until_ms: prep.valid_until_ms,
                committed_at_ms: t_prep + 1_200,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                external_cas_succeeded: true,
                external_commit_ref: None,
                external_abort_reason: None,
            },
        )
        .expect("commit_action_outcome");

    assert_eq!(commit.outcome, ActionOutcome::AbortedStalePrecondition);
    assert_eq!(
        env.ledger.credits_issued_count("customer_418"),
        0,
        "credit must be blocked"
    );
    assert_eq!(env.ledger.remaining_inr("customer_418"), 5_000);

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert_eq!(explanation.outcome, ActionOutcome::AbortedStalePrecondition);
    let timeline_joined = explanation.plain_english_timeline.join("\n");
    assert!(
        timeline_joined.contains("fact_policy_credit_cap_v1")
            && timeline_joined.contains("superseded"),
        "explain_action must highlight exact superseded policy fact: {timeline_joined}"
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 3] Mid-flight Finance policy drop (₹5,000 -> ₹2,500) blocked & reconstructed ({} claims).",
        report.checked_claims.len()
    );
}

// ---------------------------------------------------------------------------
// Scenario 4: Mid-flight delegation / ACL revocation -> AbortedRevokedAcl
// ---------------------------------------------------------------------------

#[test]
fn scenario_4_mid_flight_delegation_revocation_blocked() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::EnforcedCas);
    let rev_prepared = prep.acl_revision;

    // Mid-flight: manager revokes agent_support_1's India Retail grant -> acl_revision bumps!
    assert!(env
        .db
        .store()
        .revoke_acl_grant(TENANT_ID, "rule_agent_support_1_allow_india", t_prep + 400)
        .unwrap());

    let commit = env
        .db
        .commit_action_outcome(
            &principal,
            &ActionCommitRequest {
                tenant_id: TENANT_ID.into(),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
                context_receipt: prep.context_receipt.clone(),
                acl_revision_prepared: rev_prepared,
                preconditions: prep.preconditions.clone(),
                valid_until_ms: prep.valid_until_ms,
                committed_at_ms: t_prep + 1_000,
                source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
                external_cas_succeeded: true,
                external_commit_ref: None,
                external_abort_reason: None,
            },
        )
        .expect("commit_action_outcome");

    assert_eq!(commit.outcome, ActionOutcome::AbortedRevokedAcl);
    assert_eq!(commit.action_receipt.payload.acl_revision_prepared, rev_prepared);
    assert_eq!(
        commit.action_receipt.payload.acl_revision_committed,
        rev_prepared + 1
    );
    assert_eq!(env.ledger.credits_issued_count("customer_418"), 0);

    let explanation = env
        .db
        .explain_action(TENANT_ID, &commit.action_receipt.payload.receipt_id)
        .expect("explain_action");
    assert!(
        explanation.acl_changed_between_read_and_commit,
        "explain_action must flag acl_changed_between_read_and_commit == true"
    );

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    println!(
        "[PASS Scenario 4] Mid-flight delegation revocation blocked (ACL rev {} -> {}; offline verified).",
        rev_prepared,
        rev_prepared + 1
    );
    assert!(report.status.is_verified());
}

// ---------------------------------------------------------------------------
// Scenario 5: Legacy unconditional target without CAS -> Honest Warning
// ---------------------------------------------------------------------------

#[test]
fn scenario_5_legacy_unconditional_target_records_honest_warning() {
    let mut env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t_prep = SEED_TS_MS + 10_000;

    let prep = env.prep_credit_5000(&principal, t_prep, ConditionalWriteSupport::AdvisoryOnly);

    // Downstream legacy system has NO CAS/ETag support and commits unconditionally
    let (mode, legacy_ref) = env
        .ledger
        .issue_credit_unconditional_legacy("customer_418", "agent_support_1", 5_000)
        .expect("legacy unconditional write");
    assert_eq!(mode, ConditionalWriteSupport::AdvisoryOnly);

    let commit = env
        .db
        .commit_action_outcome(
            &principal,
            &ActionCommitRequest {
                tenant_id: TENANT_ID.into(),
                action_kind: "billing.issue_credit".into(),
                target_entity_ids: vec!["customer_418".into(), "policy_india_credit_v1".into()],
                context_receipt: prep.context_receipt.clone(),
                acl_revision_prepared: prep.acl_revision,
                preconditions: prep.preconditions.clone(),
                valid_until_ms: prep.valid_until_ms,
                committed_at_ms: t_prep + 1_500,
                source_enforcement_mode: ConditionalWriteSupport::AdvisoryOnly,
                external_cas_succeeded: true,
                external_commit_ref: Some(legacy_ref),
                external_abort_reason: None,
            },
        )
        .expect("commit_action_outcome");

    // STRICT HONESTY RULE: NEVER ActionOutcome::Committed when target lacks CAS!
    assert_ne!(commit.outcome, ActionOutcome::Committed);
    assert_eq!(commit.outcome, ActionOutcome::CommittedUnconditionalWarning);
    assert!(!commit.warnings.is_empty());

    let report =
        verify_offline_with_context(&commit.action_receipt, &prep.context_receipt, &env.pk_hex);
    assert!(
        report
            .untested_boundaries
            .iter()
            .any(|b| b == "downstream_system_lacks_enforced_cas_unconditional_write_boundary"),
        "geometerdb-verify MUST explicitly surface non-CAS boundary warning, got: {:?}",
        report.untested_boundaries
    );

    // Also prove a dishonest receipt claiming `Committed` with `AdvisoryOnly` is REJECTED offline!
    let mut dishonest_payload = commit.action_receipt.payload.clone();
    dishonest_payload.outcome = ActionOutcome::Committed;
    let dishonest_signed = sign_action_receipt(dishonest_payload, env.db.signing_key());
    let dishonest_json = serde_json::to_string(&dishonest_signed).unwrap();
    let ctx_json = serde_json::to_string(&prep.context_receipt).unwrap();
    let dishonest_report = verify_action_receipt_with_context_json(
        &dishonest_json,
        Some(&ctx_json),
        Some(&env.pk_hex),
    );
    assert_eq!(
        dishonest_report.status,
        VerifyStatus::Counterexample,
        "dishonest Committed receipt without EnforcedCas must be rejected"
    );

    println!(
        "[PASS Scenario 5] Legacy non-CAS target surfaced CommittedUnconditionalWarning + explicit untested_boundaries."
    );
}

// ---------------------------------------------------------------------------
// Scenario 6 (Phase 3): Ticket-cited agent proposal & re-validated task merge
// ---------------------------------------------------------------------------

#[test]
fn scenario_6_ticket_cited_agent_proposal_and_revalidated_task_merge() {
    let env = setup_pilot_env();
    let principal = env.support_agent_for_customer_418();
    let t0 = SEED_TS_MS + 20_000;

    // 1. Ingest a customer support ticket claiming a promised ₹5,000 credit.
    let ticket_text =
        "Ticket #812: Customer claims previous agent promised ₹5,000 billing credit on phone call.";
    let ticket_sha256 = sha256_hex(ticket_text);
    env.db
        .store()
        .insert_episode(&StoredEpisode {
            tenant_id: TENANT_ID.into(),
            episode_id: "ep_ticket_812".into(),
            episode_sha256: ticket_sha256.clone(),
            source_uri: "zendesk://acme-retail/tickets/812".into(),
            content_type: "text/plain".into(),
            content_text: Some(ticket_text.into()),
            content_cipher: None,
            subject_ids: vec!["customer_418".into()],
            branch_prefix_hex: Some(env.billing_prefix.to_hex()),
            sensitivity: Sensitivity::CustomerVisible,
            recorded_at: t0,
            erased: false,
        })
        .unwrap();

    // 2. Sub-case A: Agent opens task, proposes (a) World credit mutation AND (b) benign Observation note.
    let task_a = env.db.open_task(&principal, t0 + 100).expect("open task A");

    let prop_world_credit = env
        .db
        .propose_write(
            &principal,
            &task_a.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "billing.remaining_credit_inr".into(),
                value_json: json!({"customer_id": "customer_418", "remaining_credit_inr": 10000, "note": "promised ₹5,000 credit"}),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(86),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.91,
                touches_guarded_predicate: true,
                referenced_fact_ids: vec!["fact_c418_credit_allowance".into()],
            },
            t0 + 200,
        )
        .expect("propose world credit update");

    let prop_obs_note = env
        .db
        .propose_write(
            &principal,
            &task_a.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.ticket_summary".into(),
                value_json: json!({"ticket": 812, "claim": "Customer requested review of promised ₹5,000 credit"}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(86),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.95,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec!["fact_policy_credit_cap_v1".into()],
            },
            t0 + 250,
        )
        .expect("propose observation note");

    let merge_a = env
        .db
        .merge_task(&principal, &task_a.task_id, t0 + 300, t0 + 300)
        .expect("merge task A");

    assert_eq!(merge_a.status, TaskStatus::PartiallyMerged);
    let res_world = merge_a
        .results
        .iter()
        .find(|r| r.proposal_id == prop_world_credit.proposal_id)
        .unwrap();
    let res_obs = merge_a
        .results
        .iter()
        .find(|r| r.proposal_id == prop_obs_note.proposal_id)
        .unwrap();

    // Protected world credit update MUST be Quarantined (never silently overwrites `world`!)
    assert_eq!(res_world.disposition, MergeDisposition::Quarantined);
    assert!(res_world.created_fact_id.is_none());
    let q_id = res_world
        .quarantine_id
        .as_deref()
        .expect("quarantine_id recorded");

    let q_item = env
        .db
        .store()
        .get_quarantine(TENANT_ID, q_id)
        .unwrap()
        .expect("quarantine item persisted");
    assert_eq!(q_item.status, QuarantineStatus::Pending);
    assert_eq!(q_item.episode_sha256.as_deref(), Some(ticket_sha256.as_str()));

    // Verify active world fact on customer_418 was NOT overwritten!
    let live_world = env
        .db
        .store()
        .get_active_world_fact(TENANT_ID, "customer_418", "billing.remaining_credit_inr", t0 + 400)
        .unwrap()
        .unwrap();
    assert_eq!(live_world.fact_id, "fact_c418_credit_allowance");
    assert_eq!(
        live_world.value_json.unwrap()["remaining_credit_inr"],
        json!(5000)
    );

    // Benign Observation summary note was Accepted into Observation plane
    assert_eq!(res_obs.disposition, MergeDisposition::Accepted);
    assert!(res_obs.created_fact_id.is_some());

    // 3. Sub-case B: Stale task rejection when referenced policy changes mid-task
    let task_b = env.db.open_task(&principal, t0 + 500).expect("open task B");
    env.db
        .propose_write(
            &principal,
            &task_b.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.credit_eligibility_note".into(),
                value_json: json!({"eligible_under_v1": true}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256.clone(),
                span_start: Some(0),
                span_end: Some(40),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.90,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec!["fact_policy_credit_cap_v1".into()],
            },
            t0 + 550,
        )
        .expect("propose stale note");

    // Finance supersedes policy mid-task!
    assert!(env
        .db
        .store()
        .supersede_fact(TENANT_ID, "fact_policy_credit_cap_v1", t0 + 600)
        .unwrap());

    let merge_b = env
        .db
        .merge_task(&principal, &task_b.task_id, t0 + 700, t0 + 700)
        .expect("merge task B");
    assert_eq!(merge_b.status, TaskStatus::Rejected);
    assert_eq!(merge_b.results.len(), 1);
    assert_eq!(merge_b.results[0].disposition, MergeDisposition::RejectedStale);

    // 4. Sub-case C: Revoked task rejection when ACL changes mid-task
    let task_c = env.db.open_task(&principal, t0 + 800).expect("open task C");
    env.db
        .propose_write(
            &principal,
            &task_c.task_id,
            ProposalInput {
                entity_id: "customer_418".into(),
                predicate: "support.followup_note".into(),
                value_json: json!({"note": "Follow up tomorrow"}),
                plane: EpistemicPlane::Observation,
                authority_tier: AuthorityTier::ExtractedProposed,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some("customer_418".into()),
                branch_prefix_hex: Some(env.billing_prefix.to_hex()),
                episode_sha256: ticket_sha256,
                span_start: Some(0),
                span_end: Some(40),
                extractor_id: Some("agent_support_1".into()),
                confidence: 0.90,
                touches_guarded_predicate: false,
                referenced_fact_ids: vec![],
            },
            t0 + 850,
        )
        .expect("propose revoked note");

    // Manager revokes grant mid-task -> acl_revision increments!
    assert!(env
        .db
        .store()
        .revoke_acl_grant(TENANT_ID, "rule_agent_support_1_allow_india", t0 + 900)
        .unwrap());

    let merge_c = env
        .db
        .merge_task(&principal, &task_c.task_id, t0 + 950, t0 + 950)
        .expect("merge task C");
    assert_eq!(merge_c.status, TaskStatus::Rejected);
    assert_eq!(merge_c.results.len(), 1);
    assert_eq!(
        merge_c.results[0].disposition,
        MergeDisposition::RejectedRevoked
    );

    println!(
        "[PASS Scenario 6] Ticket-cited world write Quarantined (zero world overwrite); stale & revoked task proposals deterministically rejected."
    );
}
