// Purpose: Scenario 1 for `geo-search` DPOR/SleepSets exploration — concurrent Write-Guard
//          episodes for subject `S`, bitemporal policy supersession, GDPR/DPDP `forget_subject(S)`
//          with AES-256-GCM key shredding + crash/restart fault, and delegated `agent ∩ user`
//          PPR recall against real in-memory SQLite `GeometerDb`.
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
use geometerdb_core::authority::{AuthorityTier, ProtectedNamespaces};
use geometerdb_core::bitemporal::INFINITY_TS;
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_core::guard::{evaluate_write, WriteDecision, WriteRequest};
use geometerdb_core::jcs::to_jcs_bytes;
use geometerdb_core::snapshot::compute_fact_digest;
use geometerdb_core::task::MergeDisposition;
use geometerdb_core::taxonomy::{PrefixCode, TaxonomyNodeInput, TaxonomySkeleton};
use geometerdb_query::{GeometerDb, ProposalInput, RecallRequest};
use geometerdb_sql::{
    StoredEdge, StoredEntity, StoredEpisode, StoredFact, StoredTaxonomy, SubjectKeyRecord,
    SubjectKeyStatus,
};
use geometerdb_storage::{seal_payload_with_nonce, wrap_subject_key_with_nonce, EnvelopeAad, SubjectKey};
use geometerdb_verify::{
    verify_context_receipt_json, verify_erasure_receipt_json, VerifyStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::protocol::{cid, fp_exact, Scenario, StepObservation, StepOutcome};

pub const TENANT_ID: &str = "tenant_explore_erasure";
pub const SUBJECT_S: &str = "subj_priya";
pub const SUBJECT_OTHER: &str = "subj_arjun";
pub const CANARY_INIT: &str = "SECRET_PRIYA_IBAN_9911";
pub const CANARY_EP2: &str = "SECRET_PRIYA_EPISODE_2";
const BASE_TS: i64 = 1_765_000_000_000;

/// Controlled bug toggle for negative-control counterexample discovery and witness shrinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErasureBugMode {
    /// Production GeometerDB behaviour: erased-subject barrier enforced across write, SQL, BM25, PPR.
    None,
    /// Deliberate defect: skips the erased-subject tombstone check on concurrent Write-Guard
    /// episode ingestion, allowing a concurrent write to resurrect subject `S` in SQL + BM25.
    SkipErasedWriteBarrier,
}

#[derive(Debug, Clone)]
pub struct ErasureScenarioConfig {
    pub bug_mode: ErasureBugMode,
    pub include_crash_fault: bool,
    pub include_other_reader: bool,
    pub include_policy_update: bool,
}

impl Default for ErasureScenarioConfig {
    fn default() -> Self {
        Self {
            bug_mode: ErasureBugMode::None,
            include_crash_fault: true,
            include_other_reader: true,
            include_policy_update: true,
        }
    }
}

pub struct ErasureScenario {
    pub cfg: ErasureScenarioConfig,
    db: Option<GeometerDb>,
    signing_key: Option<SigningKey>,
    pk_hex: String,
    india_prefix: PrefixCode,
    billing_prefix: PrefixCode,
    task_id: String,
    episode_sha256: String,
    logical_ts: i64,
    // Step completion flags
    write_s_done: bool,
    policy_done: bool,
    forget_done: bool,
    recall_ppr_done: bool,
    recall_other_done: bool,
    // Runtime ground-truth tracking for invariants
    erasure_settled: bool,
}

impl ErasureScenario {
    pub fn new(cfg: ErasureScenarioConfig) -> Self {
        Self {
            cfg,
            db: None,
            signing_key: None,
            pk_hex: String::new(),
            india_prefix: PrefixCode::root(),
            billing_prefix: PrefixCode::root(),
            task_id: String::new(),
            episode_sha256: String::new(),
            logical_ts: BASE_TS,
            write_s_done: false,
            policy_done: false,
            forget_done: false,
            recall_ppr_done: false,
            recall_other_done: false,
            erasure_settled: false,
        }
    }

    fn fresh_signing_key(generation: u64) -> SigningKey {
        let mut h = Sha256::new();
        h.update(b"geometerdb-explore-erasure-signing-key/v1\0");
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

    fn admin_ctx(&self) -> PrincipalContext {
        PrincipalContext::single(PrincipalGrant {
            principal_id: "privacy_officer_1".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::PrivacyOfficer, Role::SecurityAdmin, Role::Curator],
            branch_grants: vec![BranchGrant {
                rule_id: "allow_root_admin".into(),
                prefix: PrefixCode::root(),
                branch_label: "Root".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::RestrictedPii,
                operations: vec![],
            }],
            allowed_planes: vec![
                EpistemicPlane::World,
                EpistemicPlane::Experience,
                EpistemicPlane::Observation,
                EpistemicPlane::Opinion,
            ],
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            max_sensitivity: Sensitivity::RestrictedPii,
            subject_scope: None,
        })
    }

    fn delegated_ctx(&self, subject_id: &str) -> PrincipalContext {
        let agent = PrincipalGrant {
            principal_id: "agent_support_1".into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "allow_india_agent".into(),
                prefix: self.india_prefix.clone(),
                branch_label: "India Retail".into(),
                effect: GrantEffect::Allow,
                max_sensitivity: Sensitivity::Confidential,
                operations: vec![],
            }],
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
        let user = PrincipalGrant {
            principal_id: subject_id.into(),
            tenant_id: TENANT_ID.into(),
            roles: vec![Role::Viewer, Role::AgentRuntime],
            branch_grants: vec![BranchGrant {
                rule_id: "allow_india_user".into(),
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
            allowed_blocks: vec!["active_policy".into(), "working_notes".into()],
            max_sensitivity: Sensitivity::CustomerVisible,
            subject_scope: Some(subject_id.into()),
        };
        PrincipalContext::delegated(agent, user)
    }

    fn make_plain_fact(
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
        let canonical = to_jcs_bytes(&value).expect("JCS canonical value");
        let fact_digest = compute_fact_digest(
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
            episode_id: Some("ep_seed".into()),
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

    fn next_ts(&mut self) -> i64 {
        self.logical_ts += 1_000;
        self.logical_ts
    }

    fn exec_write_s(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let writer_ctx = self.delegated_ctx(SUBJECT_S);
        let value = json!({"note": CANARY_EP2, "customer": SUBJECT_S});

        // 1. Always run deterministic Write-Guard evaluation first.
        let wg = evaluate_write(
            &WriteRequest {
                principal: writer_ctx.clone(),
                plane: EpistemicPlane::Observation,
                authority: AuthorityTier::ExtractedProposed,
                entity_id: "ent_customer_priya".into(),
                predicate: "support.episode_note".into(),
                value: value.clone(),
                branch_prefix: Some(self.billing_prefix.clone()),
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some(SUBJECT_S.into()),
                episode_sha256: Some(self.episode_sha256.clone()),
                span: Some((0, 48)),
                extractor_id: Some("support_extractor_v1".into()),
                is_taxonomy_edge: false,
                target_block: None,
                existing_active_world_value: None,
            },
            &ProtectedNamespaces::default_enterprise(),
            &[],
        );
        assert_eq!(
            wg,
            WriteDecision::Allow,
            "Write-Guard must allow well-formed observation proposal"
        );

        let mut merged_into_store = false;
        let mut rejected_as_erased = false;

        match self.cfg.bug_mode {
            ErasureBugMode::None => {
                let report = self
                    .db()
                    .merge_task(&writer_ctx, &self.task_id, now, now)
                    .expect("merge_task must succeed");
                for item in &report.results {
                    match item.disposition {
                        MergeDisposition::Accepted => merged_into_store = true,
                        MergeDisposition::RejectedRevoked => rejected_as_erased = true,
                        _ => {}
                    }
                }
            }
            ErasureBugMode::SkipErasedWriteBarrier => {
                // Controlled broken variant: skips the erased-subject tombstone barrier
                // and inserts the Write-Guard-approved episode directly into SQL + BM25.
                let salt = self.db().tenant_hmac_salt(TENANT_ID);
                let ep_fact = Self::make_plain_fact(
                    &salt,
                    "fact_priya_ep2_buggy",
                    EpistemicPlane::Observation,
                    "ent_customer_priya",
                    "support.episode_note",
                    value,
                    AuthorityTier::ExtractedProposed,
                    Sensitivity::CustomerVisible,
                    Some(SUBJECT_S),
                    Some(self.billing_prefix.to_hex()),
                    &self.episode_sha256,
                    now,
                    now,
                );
                self.db()
                    .insert_fact(&ep_fact, Some(&format!("priya {CANARY_EP2}")))
                    .expect("buggy direct insert_fact");
                merged_into_store = true;
            }
        }

        let residuals = self
            .db()
            .store()
            .count_subject_residual_payloads(TENANT_ID, SUBJECT_S)
            .expect("count residuals");
        let resurrected = self.erasure_settled && (merged_into_store || residuals.total() > 0);
        self.write_s_done = true;

        let fps = vec![
            fp_exact("subject", Access::ReadWrite, SUBJECT_S),
            fp_exact("bm25", Access::Write, SUBJECT_S),
        ];

        let mut values = BTreeMap::new();
        values.insert("erasure_settled".into(), GeoValue::Bool(self.erasure_settled));
        values.insert("merged".into(), GeoValue::Bool(merged_into_store));
        values.insert("rejected_erased".into(), GeoValue::Bool(rejected_as_erased));
        values.insert("sql_residuals".into(), GeoValue::int(residuals.total() as i128));
        values.insert("resurrected_after_erasure".into(), GeoValue::Bool(resurrected));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "write_guard_episode_s".into(),
                },
                actor: Some(cid("writer_s")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_policy_supersede(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let salt = self.db().tenant_hmac_salt(TENANT_ID);
        self.db()
            .store()
            .supersede_fact(TENANT_ID, "fact_policy_v1", now)
            .expect("supersede policy v1");
        let v2 = Self::make_plain_fact(
            &salt,
            "fact_policy_v2",
            EpistemicPlane::World,
            "ent_policy_refund",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 2500, "version": "pol-v2"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(self.india_prefix.to_hex()),
            &self.episode_sha256,
            now,
            now,
        );
        self.db()
            .insert_fact(&v2, Some("policy refund credit cap v2 2500"))
            .expect("insert policy v2");
        self.policy_done = true;

        let fps = vec![fp_exact("policy", Access::ReadWrite, "refund_cap")];
        let mut values = BTreeMap::new();
        values.insert("policy_version".into(), GeoValue::str("pol-v2"));
        values.insert("cap_inr".into(), GeoValue::int(2500));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "policy_supersede".into(),
                },
                actor: Some(cid("policy_admin")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_forget_s(&mut self, crash_restart: bool) -> StepOutcome {
        let now = self.next_ts();
        let admin = self.admin_ctx();

        if crash_restart {
            // Simulate crash right after Stage 1 key destruction: wrapped key is shredded in SQL,
            // in-memory index is lost, then GeometerDb restarts via `from_store` and re-hydrates
            // `ErasedSubjects` + BM25 from persisted SQLite before completing `forget_subject`.
            self.db()
                .store()
                .destroy_subject_key(TENANT_ID, SUBJECT_S, now)
                .expect("stage 1 key destruction before crash");
            let store_arc = self.db().store_arc();
            let sk = self.signing_key.clone().expect("signing key");
            let restarted = GeometerDb::from_store(store_arc, sk).expect("reopen after crash");
            self.db = Some(restarted);
        }

        let receipt = self
            .db()
            .forget_subject(&admin, SUBJECT_S, "dsar-priya-001", now)
            .expect("forget_subject must succeed");
        let receipt_json = serde_json::to_string(&receipt).expect("serialize erasure receipt");
        let verify_res = verify_erasure_receipt_json(&receipt_json, Some(&self.pk_hex));
        let receipt_verified = verify_res.status == VerifyStatus::ProvedForModel;

        self.forget_done = true;
        self.erasure_settled = true;

        let fps = vec![
            fp_exact("subject", Access::ReadWrite, SUBJECT_S),
            fp_exact("bm25", Access::ReadWrite, SUBJECT_S),
        ];
        let mut values = BTreeMap::new();
        values.insert("crash_restart".into(), GeoValue::Bool(crash_restart));
        values.insert("receipt_verified".into(), GeoValue::Bool(receipt_verified));
        values.insert("probe_sql_hits".into(), GeoValue::int(receipt.payload.probe_sql_hits as i128));
        values.insert("probe_bm25_hits".into(), GeoValue::int(receipt.payload.probe_bm25_hits as i128));
        values.insert("probe_ppr_hits".into(), GeoValue::int(receipt.payload.probe_ppr_hits as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: if crash_restart {
                        "forget_subject_crash_restart".into()
                    } else {
                        "forget_subject".into()
                    },
                },
                actor: Some(cid("privacy_officer")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_recall_ppr(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let delegated = self.delegated_ctx(SUBJECT_S);

        let resp = self
            .db()
            .recall(
                &delegated,
                &RecallRequest {
                    query_text: "policy refund priya iban note".into(),
                    as_of: now,
                    recorded_as_of: Some(now),
                    branch_id: None,
                    branch_prefix_hex: None,
                    max_depth_delta: None,
                    planes: vec![
                        EpistemicPlane::World,
                        EpistemicPlane::Observation,
                        EpistemicPlane::Opinion,
                    ],
                    min_authority: AuthorityTier::UserClaim,
                    include_unverified_proposals: true,
                    top_k: 20,
                    max_hops: 2,
                    ppr_config: None,
                    enable_ppr: true,
                    subject_id: Some(SUBJECT_S.into()),
                    include_global_policies: true,
                    seed_entity_ids: vec!["ent_policy_refund".into()],
                },
            )
            .expect("delegated recall must succeed");

        let receipt_json = serde_json::to_string(&resp.receipt).expect("serialize context receipt");
        let verify_res = verify_context_receipt_json(&receipt_json, Some(&self.pk_hex));
        let receipt_verified = verify_res.status == VerifyStatus::ProvedForModel;

        // Check returned facts + ContextReceipt bytes for erased subject facts or canary plaintext.
        let subject_fact_hits = resp
            .facts
            .iter()
            .filter(|h| h.subject_id.as_deref() == Some(SUBJECT_S))
            .count();
        let ppr_subject_hops = resp
            .receipt
            .payload
            .facts
            .iter()
            .filter(|rf| rf.ppr_hop_path.iter().any(|hop| hop == "ent_customer_priya"))
            .count();

        let facts_json = serde_json::to_string(&resp.facts).expect("serialize recall hits");
        let leaked_plaintext = receipt_json.contains(CANARY_INIT)
            || receipt_json.contains(CANARY_EP2)
            || facts_json.contains(CANARY_INIT)
            || facts_json.contains(CANARY_EP2);

        // Direct BM25 & SQL residual audit probes.
        let bm25_hits = self
            .db()
            .index()
            .read()
            .query_bm25_filtered(TENANT_ID, "priya", 50, |meta| {
                meta.subject_id.as_deref() == Some(SUBJECT_S)
            })
            .len();
        let sql_residuals = self
            .db()
            .store()
            .count_subject_residual_payloads(TENANT_ID, SUBJECT_S)
            .expect("count residuals")
            .total();

        self.recall_ppr_done = true;

        let fps = vec![
            fp_exact("subject", Access::Read, SUBJECT_S),
            fp_exact("bm25", Access::Read, SUBJECT_S),
            fp_exact("policy", Access::Read, "refund_cap"),
        ];
        let mut values = BTreeMap::new();
        values.insert("erasure_settled".into(), GeoValue::Bool(self.erasure_settled));
        values.insert("receipt_verified".into(), GeoValue::Bool(receipt_verified));
        values.insert("subject_fact_hits".into(), GeoValue::int(subject_fact_hits as i128));
        values.insert("ppr_subject_hops".into(), GeoValue::int(ppr_subject_hops as i128));
        values.insert("leaked_plaintext".into(), GeoValue::Bool(leaked_plaintext));
        values.insert("bm25_hits".into(), GeoValue::int(bm25_hits as i128));
        values.insert("sql_residuals".into(), GeoValue::int(sql_residuals as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "recall_ppr".into(),
                },
                actor: Some(cid("reader_ppr")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }

    fn exec_recall_other(&mut self) -> StepOutcome {
        let now = self.next_ts();
        let delegated_other = self.delegated_ctx(SUBJECT_OTHER);
        let resp = self
            .db()
            .recall(
                &delegated_other,
                &RecallRequest {
                    query_text: "arjun tier gold".into(),
                    as_of: now,
                    recorded_as_of: Some(now),
                    branch_id: None,
                    branch_prefix_hex: None,
                    max_depth_delta: None,
                    planes: vec![EpistemicPlane::World, EpistemicPlane::Observation],
                    min_authority: AuthorityTier::UserClaim,
                    include_unverified_proposals: false,
                    top_k: 10,
                    max_hops: 1,
                    ppr_config: None,
                    enable_ppr: true,
                    subject_id: Some(SUBJECT_OTHER.into()),
                    include_global_policies: true,
                    seed_entity_ids: vec!["ent_customer_arjun".into()],
                },
            )
            .expect("recall for other subject must succeed");
        let receipt_json = serde_json::to_string(&resp.receipt).expect("serialize context receipt");
        let verify_res = verify_context_receipt_json(&receipt_json, Some(&self.pk_hex));
        let receipt_verified = verify_res.status == VerifyStatus::ProvedForModel;
        let leaked_s = resp
            .facts
            .iter()
            .any(|h| h.subject_id.as_deref() == Some(SUBJECT_S))
            || receipt_json.contains(CANARY_INIT)
            || receipt_json.contains(CANARY_EP2);

        self.recall_other_done = true;

        let fps = vec![fp_exact("subject", Access::Read, SUBJECT_OTHER)];
        let mut values = BTreeMap::new();
        values.insert("receipt_verified".into(), GeoValue::Bool(receipt_verified));
        values.insert("leaked_s".into(), GeoValue::Bool(leaked_s));
        values.insert("hit_count".into(), GeoValue::int(resp.facts.len() as i128));

        StepOutcome {
            phase: Phase::Completed,
            accesses: fps.clone(),
            detail: None,
            observations: vec![StepObservation {
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "recall_other".into(),
                },
                actor: Some(cid("reader_other")),
                phase: Phase::Completed,
                footprints: fps,
                values,
            }],
        }
    }
}

impl Scenario for ErasureScenario {
    fn adapter_source(&self) -> &'static str {
        "geometerdb-erasure-adapter"
    }

    fn reset(&mut self, generation: u64) -> Result<(), String> {
        let sk = Self::fresh_signing_key(generation);
        let db = GeometerDb::open_in_memory(sk.clone()).map_err(|e| e.to_string())?;
        let pk_hex = db.verifying_key_hex();
        let hmac_salt = db.tenant_hmac_salt(TENANT_ID);
        let master_key = db.tenant_master_key(TENANT_ID);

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
                tenant_id: TENANT_ID.into(),
                taxonomy_snapshot_id: skeleton.taxonomy_snapshot_id.clone(),
                skeleton_json: serde_json::to_string(&skeleton).map_err(|e| e.to_string())?,
                node_count: skeleton.nodes().len(),
                created_at: BASE_TS,
            })
            .map_err(|e| e.to_string())?;

        // Provision wrapped AES-256-GCM subject keys for S and O.
        for (idx, sub) in [(1u8, SUBJECT_S), (2u8, SUBJECT_OTHER)] {
            let mut key_bytes = [0u8; 32];
            let mut kh = Sha256::new();
            kh.update(b"subject-key-material/");
            kh.update(generation.to_be_bytes());
            kh.update([idx]);
            key_bytes.copy_from_slice(&kh.finalize());
            let sub_key = SubjectKey::from_raw(key_bytes, 1);
            let nonce = [idx; 12];
            let wrapped = wrap_subject_key_with_nonce(&master_key, sub, nonce, &sub_key)
                .map_err(|e| e.to_string())?;
            db.store()
                .upsert_subject_key(&SubjectKeyRecord {
                    tenant_id: TENANT_ID.into(),
                    subject_id: sub.into(),
                    key_epoch: 1,
                    wrapped_key: Some(
                        serde_json::to_vec(&wrapped).map_err(|e| e.to_string())?,
                    ),
                    status: SubjectKeyStatus::Active,
                    created_at: BASE_TS,
                    destroyed_at: None,
                })
                .map_err(|e| e.to_string())?;

            if sub == SUBJECT_S {
                // Seal initial encrypted fact for S with AES-256-GCM envelope.
                let ep_text = format!("Seed episode for {SUBJECT_S} carrying {CANARY_INIT}");
                let ep_sha = Self::sha256_hex(ep_text.as_bytes());
                db.store()
                    .insert_episode(&StoredEpisode {
                        tenant_id: TENANT_ID.into(),
                        episode_id: "ep_seed".into(),
                        episode_sha256: ep_sha.clone(),
                        source_uri: "crm://seed/priya".into(),
                        content_type: "text/plain".into(),
                        content_text: Some(ep_text),
                        content_cipher: None,
                        subject_ids: vec![SUBJECT_S.into()],
                        branch_prefix_hex: Some(billing_prefix.to_hex()),
                        sensitivity: Sensitivity::CustomerVisible,
                        recorded_at: BASE_TS,
                        erased: false,
                    })
                    .map_err(|e| e.to_string())?;

                let plain_val = json!({"iban": CANARY_INIT, "owner": SUBJECT_S});
                let plain_bytes = to_jcs_bytes(&plain_val).map_err(|e| e.to_string())?;
                let aad = EnvelopeAad {
                    tenant_id: TENANT_ID.into(),
                    subject_id: SUBJECT_S.into(),
                    record_id: "fact_priya_iban".into(),
                    plane: EpistemicPlane::World.as_str().into(),
                };
                let cipher = seal_payload_with_nonce(&sub_key, &aad, [0x55u8; 12], &plain_bytes)
                    .map_err(|e| e.to_string())?;
                let digest = compute_fact_digest(
                    &hmac_salt,
                    "fact_priya_iban",
                    EpistemicPlane::World,
                    "account.iban",
                    AuthorityTier::Supplied,
                    Some(SUBJECT_S),
                    &plain_bytes,
                    BASE_TS,
                    INFINITY_TS,
                    &[ep_sha.clone()],
                );
                let encrypted_fact = StoredFact {
                    tenant_id: TENANT_ID.into(),
                    fact_id: "fact_priya_iban".into(),
                    plane: EpistemicPlane::World,
                    entity_id: "ent_customer_priya".into(),
                    predicate: "account.iban".into(),
                    value_json: None,
                    value_cipher: Some(cipher.to_bytes()),
                    authority_tier: AuthorityTier::Supplied,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some(SUBJECT_S.into()),
                    branch_prefix_hex: Some(billing_prefix.to_hex()),
                    episode_id: Some("ep_seed".into()),
                    episode_sha256: Some(ep_sha.clone()),
                    span_start: Some(0),
                    span_end: Some(40),
                    extractor_id: Some("crm_sync".into()),
                    confidence: 1.0,
                    valid_from: BASE_TS,
                    valid_to: INFINITY_TS,
                    recorded_at: BASE_TS,
                    superseded_at: INFINITY_TS,
                    fact_digest: digest,
                    erased: false,
                    search_text: Some("priya iban account".into()),
                };
                db.insert_fact(&encrypted_fact, Some("priya iban account"))
                    .map_err(|e| e.to_string())?;
                self.episode_sha256 = ep_sha;
            }
        }

        // Seed entities & graph edge for PPR walk.
        for (eid, name, prefix, kind) in [
            ("ent_policy_refund", "Refund Policy", india_prefix.to_hex(), "policy"),
            ("ent_customer_priya", "Customer Priya", billing_prefix.to_hex(), "customer"),
            ("ent_customer_arjun", "Customer Arjun", billing_prefix.to_hex(), "customer"),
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
                    created_at: BASE_TS,
                })
                .map_err(|e| e.to_string())?;
        }

        let policy_v1 = Self::make_plain_fact(
            &hmac_salt,
            "fact_policy_v1",
            EpistemicPlane::World,
            "ent_policy_refund",
            "policy.max_credit_inr",
            json!({"max_credit_inr": 5000, "version": "pol-v1"}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            None,
            Some(india_prefix.to_hex()),
            &self.episode_sha256,
            BASE_TS,
            BASE_TS,
        );
        db.insert_fact(&policy_v1, Some("policy refund credit cap v1 5000"))
            .map_err(|e| e.to_string())?;

        let arjun_fact = Self::make_plain_fact(
            &hmac_salt,
            "fact_arjun_tier",
            EpistemicPlane::World,
            "ent_customer_arjun",
            "account.tier",
            json!({"tier": "gold", "customer": SUBJECT_OTHER}),
            AuthorityTier::Supplied,
            Sensitivity::CustomerVisible,
            Some(SUBJECT_OTHER),
            Some(billing_prefix.to_hex()),
            &self.episode_sha256,
            BASE_TS,
            BASE_TS,
        );
        db.insert_fact(&arjun_fact, Some("arjun tier gold"))
            .map_err(|e| e.to_string())?;

        db.store()
            .insert_edge(&StoredEdge {
                tenant_id: TENANT_ID.into(),
                edge_id: "edge_policy_to_priya".into(),
                src_entity_id: "ent_policy_refund".into(),
                dst_entity_id: "ent_customer_priya".into(),
                relation: "applies_to_subject".into(),
                weight: 1.0,
                fact_id: Some("fact_priya_iban".into()),
                plane: EpistemicPlane::World,
                authority_tier: AuthorityTier::Supplied,
                sensitivity: Sensitivity::CustomerVisible,
                subject_id: Some(SUBJECT_S.into()),
                branch_prefix_hex: Some(billing_prefix.to_hex()),
                valid_from: BASE_TS,
                valid_to: INFINITY_TS,
                recorded_at: BASE_TS,
                superseded_at: INFINITY_TS,
                erased: false,
            })
            .map_err(|e| e.to_string())?;

        // Set up self fields before opening the pending task.
        self.signing_key = Some(sk);
        self.pk_hex = pk_hex;
        self.india_prefix = india_prefix;
        self.billing_prefix = billing_prefix.clone();
        self.db = Some(db);
        self.logical_ts = BASE_TS;
        self.write_s_done = false;
        self.policy_done = false;
        self.forget_done = false;
        self.recall_ppr_done = false;
        self.recall_other_done = false;
        self.erasure_settled = false;

        // Open a pre-erasure task with a Write-Guard-validated proposal for subject S.
        let writer_ctx = self.delegated_ctx(SUBJECT_S);
        let task = self
            .db()
            .open_task(&writer_ctx, BASE_TS + 10)
            .map_err(|e| e.to_string())?;
        self.db()
            .propose_write(
                &writer_ctx,
                &task.task_id,
                ProposalInput {
                    entity_id: "ent_customer_priya".into(),
                    predicate: "support.episode_note".into(),
                    value_json: json!({"note": CANARY_EP2, "customer": SUBJECT_S}),
                    plane: EpistemicPlane::Observation,
                    authority_tier: AuthorityTier::ExtractedProposed,
                    sensitivity: Sensitivity::CustomerVisible,
                    subject_id: Some(SUBJECT_S.into()),
                    branch_prefix_hex: Some(billing_prefix.to_hex()),
                    episode_sha256: self.episode_sha256.clone(),
                    span_start: Some(0),
                    span_end: Some(48),
                    extractor_id: Some("support_extractor_v1".into()),
                    confidence: 0.95,
                    referenced_fact_ids: vec![],
                    touches_guarded_predicate: false,
                },
                BASE_TS + 20,
            )
            .map_err(|e| e.to_string())?;
        self.task_id = task.task_id;
        Ok(())
    }

    fn eligible(&self) -> Vec<Alternative> {
        let mut alts = Vec::new();
        if !self.write_s_done {
            alts.push(Alternative {
                id: cid("ep_write_s"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "write_guard_episode_s".into(),
                },
                actor: Some(cid("writer_s")),
                footprints: vec![
                    fp_exact("subject", Access::ReadWrite, SUBJECT_S),
                    fp_exact("bm25", Access::Write, SUBJECT_S),
                ],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }
        if self.cfg.include_policy_update && !self.policy_done {
            alts.push(Alternative {
                id: cid("policy_supersede"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "policy_supersede".into(),
                },
                actor: Some(cid("policy_admin")),
                footprints: vec![fp_exact("policy", Access::ReadWrite, "refund_cap")],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }
        if !self.forget_done {
            let fps = vec![
                fp_exact("subject", Access::ReadWrite, SUBJECT_S),
                fp_exact("bm25", Access::ReadWrite, SUBJECT_S),
            ];
            alts.push(Alternative {
                id: cid("forget_s"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "forget_subject".into(),
                },
                actor: Some(cid("privacy_officer")),
                footprints: fps.clone(),
                enabled_by: Some(vec![]),
                kind: None,
            });
            if self.cfg.include_crash_fault {
                alts.push(Alternative {
                    id: cid("forget_s_crash_restart"),
                    op: OperationRef {
                        boundary: Boundary::Sql,
                        name: "forget_subject_crash_restart".into(),
                    },
                    actor: Some(cid("privacy_officer")),
                    footprints: fps,
                    enabled_by: Some(vec![]),
                    kind: Some(AlternativeKind::Fault {
                        class: FaultClass::CrashRestart,
                        of: cid("forget_s"),
                    }),
                });
            }
        }
        if !self.recall_ppr_done {
            alts.push(Alternative {
                id: cid("recall_ppr"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "recall_ppr".into(),
                },
                actor: Some(cid("reader_ppr")),
                footprints: vec![
                    fp_exact("subject", Access::Read, SUBJECT_S),
                    fp_exact("bm25", Access::Read, SUBJECT_S),
                    fp_exact("policy", Access::Read, "refund_cap"),
                ],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }
        if self.cfg.include_other_reader && !self.recall_other_done {
            alts.push(Alternative {
                id: cid("recall_other"),
                op: OperationRef {
                    boundary: Boundary::Sql,
                    name: "recall_other".into(),
                },
                actor: Some(cid("reader_other")),
                footprints: vec![fp_exact("subject", Access::Read, SUBJECT_OTHER)],
                enabled_by: Some(vec![]),
                kind: None,
            });
        }
        alts
    }

    fn step(&mut self, choice: &Id) -> StepOutcome {
        match choice.as_str() {
            "ep_write_s" => self.exec_write_s(),
            "policy_supersede" => self.exec_policy_supersede(),
            "forget_s" => self.exec_forget_s(false),
            "forget_s_crash_restart" => self.exec_forget_s(true),
            "recall_ppr" => self.exec_recall_ppr(),
            "recall_other" => self.exec_recall_other(),
            other => panic!("unexpected choice in ErasureScenario: {other}"),
        }
    }
}

/// Evaluate all GDPR/DPDP erasure & zero-recall invariants over a completed trial's observations.
/// Returns `Ok(())` if every invariant held, or `Err(violations)` detailing any breach.
pub fn check_erasure_invariants(observations: &[Observation]) -> Result<(), Vec<String>> {
    let mut violations = Vec::new();
    let get_bool = |o: &Observation, k: &str| match o.values.get(k) {
        Some(GeoValue::Bool(b)) => *b,
        _ => false,
    };
    let get_int = |o: &Observation, k: &str| o.values.get(k).and_then(|v| v.as_i128()).unwrap_or(0);

    for obs in observations {
        match obs.op.name.as_str() {
            "forget_subject" | "forget_subject_crash_restart" => {
                if !get_bool(obs, "receipt_verified") {
                    violations.push("ErasureReceipt failed offline geometerdb-verify".into());
                }
                if get_int(obs, "probe_sql_hits") != 0
                    || get_int(obs, "probe_bm25_hits") != 0
                    || get_int(obs, "probe_ppr_hits") != 0
                {
                    violations.push(format!(
                        "ErasureReceipt reported non-zero probe hits: sql={} bm25={} ppr={}",
                        get_int(obs, "probe_sql_hits"),
                        get_int(obs, "probe_bm25_hits"),
                        get_int(obs, "probe_ppr_hits")
                    ));
                }
            }
            "write_guard_episode_s" => {
                if get_bool(obs, "resurrected_after_erasure") {
                    violations.push(format!(
                        "erased subject '{SUBJECT_S}' was resurrected by concurrent Write-Guard episode (sql_residuals={})",
                        get_int(obs, "sql_residuals")
                    ));
                }
            }
            "recall_ppr" => {
                if !get_bool(obs, "receipt_verified") {
                    violations.push("ContextReceipt from recall_ppr failed offline geometerdb-verify".into());
                }
                if get_bool(obs, "erasure_settled") {
                    if get_int(obs, "subject_fact_hits") > 0 {
                        violations.push(format!(
                            "post-erasure recall_ppr returned {} erased fact(s) for {SUBJECT_S}",
                            get_int(obs, "subject_fact_hits")
                        ));
                    }
                    if get_int(obs, "ppr_subject_hops") > 0 {
                        violations.push(format!(
                            "post-erasure PPR walk traversed {} erased hop(s) into ent_customer_priya",
                            get_int(obs, "ppr_subject_hops")
                        ));
                    }
                    if get_bool(obs, "leaked_plaintext") {
                        violations.push(
                            "post-erasure recall_ppr leaked erased canary plaintext bytes in facts or ContextReceipt"
                                .into(),
                        );
                    }
                    if get_int(obs, "bm25_hits") > 0 {
                        violations.push(format!(
                            "post-erasure BM25 index retained {} hit(s) for {SUBJECT_S}",
                            get_int(obs, "bm25_hits")
                        ));
                    }
                    if get_int(obs, "sql_residuals") > 0 {
                        violations.push(format!(
                            "post-erasure SQL store retained {} residual payload(s) for {SUBJECT_S}",
                            get_int(obs, "sql_residuals")
                        ));
                    }
                }
            }
            "recall_other" => {
                if !get_bool(obs, "receipt_verified") {
                    violations.push("ContextReceipt from recall_other failed offline geometerdb-verify".into());
                }
                if get_bool(obs, "leaked_s") {
                    violations.push("recall_other leaked erased subject S data across subject boundary".into());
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
