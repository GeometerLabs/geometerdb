// Purpose: Integration tests verifying committed golden JSON vectors in `vectors/` and ActionReceipt / Ed25519 invariants.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;

use geometerdb_verify::{
    compute_memory_snapshot_id, receipt_chain_hash, sha256_hex, signing_preimage,
    verify_action_receipt, verify_action_receipt_json, verify_action_receipt_with_context_json,
    verify_action_receipt_with_pubkey, verify_any_json, verify_chain_json,
    verify_context_receipt_json, verify_erasure_receipt_json, verify_snapshot_manifest_json,
    ActionOutcome, ActionPrecondition, ActionReceipt, ActionReceiptPayload, ClockSource,
    ConditionalWriteSupport, ContextReceipt, ContextReceiptPayload, ErasureReceipt,
    ErasureReceiptPayload, ReceiptFactEntry, SnapshotManifest, SnapshotManifestPayload,
    ValidityScope, VerifyStatus, INFINITY_TS, KIND_ACTION_RECEIPT, KIND_CONTEXT_RECEIPT,
    KIND_ERASURE_RECEIPT, KIND_SNAPSHOT_MANIFEST, PRIVACY_MODE_STANDARD_VPC, SCHEMA_VERSION,
};

const TEST_ED25519_SEED: [u8; 32] = [0x42u8; 32];

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("vectors")
}

fn read_vector(name: &str) -> String {
    let path = vectors_dir().join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn test_pubkey_hex() -> String {
    let sk = SigningKey::from_bytes(&TEST_ED25519_SEED);
    hex::encode(sk.verifying_key().to_bytes())
}

fn sign_payload<T: Serialize>(sk: &SigningKey, payload: &T) -> (String, String) {
    let preimage = signing_preimage(payload).expect("JCS preimage");
    let sig = sk.sign(&preimage);
    (
        hex::encode(sk.verifying_key().to_bytes()),
        hex::encode(sig.to_bytes()),
    )
}

#[test]
fn verifies_committed_context_receipt_valid_vector() {
    let json = read_vector("context_receipt_valid.json");
    let pubkey = test_pubkey_hex();

    let res = verify_context_receipt_json(&json, Some(&pubkey));
    assert_eq!(
        res.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        res.failures
    );
    assert_eq!(res.kind, KIND_CONTEXT_RECEIPT);
    assert_eq!(res.receipt_id.as_deref(), Some("rcpt_ctx_0001"));
    assert!(res.failures.is_empty());

    let auto_res = verify_any_json(&json, Some(&pubkey));
    assert_eq!(auto_res.status, VerifyStatus::ProvedForModel);

    // Wrong pinned public key must produce a counterexample.
    let wrong_pk = "11".repeat(32);
    let wrong_res = verify_context_receipt_json(&json, Some(&wrong_pk));
    assert_eq!(wrong_res.status, VerifyStatus::Counterexample);
}

#[test]
fn rejects_committed_context_receipt_tampered_vector() {
    let json = read_vector("context_receipt_tampered.json");
    let pubkey = test_pubkey_hex();

    let res = verify_context_receipt_json(&json, Some(&pubkey));
    assert_eq!(res.status, VerifyStatus::Counterexample);
    assert!(
        res.failures
            .iter()
            .any(|f| f.contains("signature verification failed")),
        "expected signature failure, got: {:?}",
        res.failures
    );

    let auto_res = verify_any_json(&json, None);
    assert_eq!(auto_res.status, VerifyStatus::Counterexample);
}

#[test]
fn verifies_committed_snapshot_manifest_valid_vector() {
    let json = read_vector("snapshot_manifest_valid.json");
    let pubkey = test_pubkey_hex();

    let res = verify_snapshot_manifest_json(&json, Some(&pubkey));
    assert_eq!(
        res.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        res.failures
    );
    assert_eq!(res.kind, KIND_SNAPSHOT_MANIFEST);
    assert!(res
        .checked_claims
        .iter()
        .any(|c| c == "memory_snapshot_id_merkle_root_matches"));

    let auto_res = verify_any_json(&json, Some(&pubkey));
    assert_eq!(auto_res.status, VerifyStatus::ProvedForModel);
}

#[test]
fn verifies_committed_erasure_receipt_valid_vector() {
    let json = read_vector("erasure_receipt_valid.json");
    let pubkey = test_pubkey_hex();

    let res = verify_erasure_receipt_json(&json, Some(&pubkey));
    assert_eq!(
        res.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        res.failures
    );
    assert_eq!(res.kind, KIND_ERASURE_RECEIPT);
    assert_eq!(res.receipt_id.as_deref(), Some("rcpt_erase_0001"));

    let auto_res = verify_any_json(&json, Some(&pubkey));
    assert_eq!(auto_res.status, VerifyStatus::ProvedForModel);
}

#[test]
fn verifies_committed_receipt_chain_valid_vector() {
    let json = read_vector("receipt_chain_valid.json");
    let pubkey = test_pubkey_hex();

    let res = verify_chain_json(&json, Some(&pubkey));
    assert_eq!(
        res.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        res.failures
    );
    assert_eq!(res.receipt_id.as_deref(), Some("rcpt_ctx_0002"));
    assert!(res
        .checked_claims
        .iter()
        .any(|c| c == "chain_link[0->1]_matches"));
    assert!(res
        .checked_claims
        .iter()
        .any(|c| c == "chain_link[1->2]_matches"));

    let auto_res = verify_any_json(&json, Some(&pubkey));
    assert_eq!(auto_res.status, VerifyStatus::ProvedForModel);
}

#[test]
fn rejects_committed_receipt_chain_broken_vector() {
    let json = read_vector("receipt_chain_broken.json");
    let pubkey = test_pubkey_hex();

    let res = verify_chain_json(&json, Some(&pubkey));
    assert_eq!(res.status, VerifyStatus::Counterexample);
    assert!(
        res.failures
            .iter()
            .any(|f| f.contains("prev_receipt_hash mismatch")),
        "expected chain link mismatch, got: {:?}",
        res.failures
    );
}

#[test]
fn deterministic_seed_roundtrip_and_negative_invariants() {
    let sk = SigningKey::from_bytes(&TEST_ED25519_SEED);
    let pk_expected = hex::encode(sk.verifying_key().to_bytes());

    let tax = sha256_hex(b"roundtrip/tax");
    let d1 = sha256_hex(b"roundtrip/fact-1");
    let snap = compute_memory_snapshot_id(&tax, &[d1.clone()]);

    // 1. Snapshot manifest with mismatched Merkle root (even when validly signed) fails.
    let bad_manifest_payload = SnapshotManifestPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_SNAPSHOT_MANIFEST.to_string(),
        tenant_id: "tenant_test".to_string(),
        taxonomy_snapshot_id: tax.clone(),
        active_fact_digests: vec![d1.clone()],
        memory_snapshot_id: "a".repeat(64),
        fact_count: 1,
        segment_manifest_digest: sha256_hex(b"roundtrip/seg"),
    };
    let (pk, sig) = sign_payload(&sk, &bad_manifest_payload);
    let bad_manifest = SnapshotManifest {
        payload: bad_manifest_payload,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let res = verify_snapshot_manifest_json(
        &serde_json::to_string(&bad_manifest).unwrap(),
        Some(&pk_expected),
    );
    assert_eq!(res.status, VerifyStatus::Counterexample);
    assert!(res
        .failures
        .iter()
        .any(|f| f.contains("Merkle root mismatch")));

    // 2. Erasure receipt with non-zero probe hits or incomplete compaction fails.
    let bad_erasure_payload = ErasureReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_ERASURE_RECEIPT.to_string(),
        receipt_id: "rcpt_erase_bad".to_string(),
        tenant_id: "tenant_test".to_string(),
        subject_digest_hmac: sha256_hex(b"roundtrip/sub"),
        request_ref: "dsar-99".to_string(),
        key_epoch_destroyed: 2,
        erased_at: 1765200000,
        probe_sql_hits: 0,
        probe_bm25_hits: 1,
        probe_vector_hits: 0,
        probe_ppr_hits: 0,
        compaction_completed: false,
        prev_receipt_hash: None,
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        privacy_note: None,
        sealed_attestation_digest: None,
    };
    let (pk, sig) = sign_payload(&sk, &bad_erasure_payload);
    let bad_erasure = ErasureReceipt {
        payload: bad_erasure_payload,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let res = verify_erasure_receipt_json(
        &serde_json::to_string(&bad_erasure).unwrap(),
        Some(&pk_expected),
    );
    assert_eq!(res.status, VerifyStatus::Counterexample);
    assert!(res.failures.iter().any(|f| f.contains("probe_bm25_hits")));
    assert!(res
        .failures
        .iter()
        .any(|f| f.contains("compaction_completed")));

    // 3. Context receipt leaking raw email PII in principal_id fails zero-PII sanity check.
    let pii_ctx_payload = ContextReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_CONTEXT_RECEIPT.to_string(),
        receipt_id: "rcpt_ctx_pii".to_string(),
        tenant_id: "tenant_test".to_string(),
        principal_id: "alice@example.com".to_string(),
        delegated_subject_id: None,
        as_of: 1765100000,
        recorded_as_of: 1765100000,
        taxonomy_snapshot_id: tax,
        memory_snapshot_id: snap,
        prev_receipt_hash: None,
        min_authority: 3,
        planes: vec!["world".to_string()],
        facts: vec![ReceiptFactEntry {
            fact_id: "fact_1".to_string(),
            fact_digest: d1,
            plane: "world".to_string(),
            authority_tier: 4,
            valid_from: 1765000000,
            valid_to: 1796600000,
            episode_sha256s: vec![sha256_hex(b"roundtrip/ep")],
            ppr_hop_path: vec!["ent_root".to_string()],
        }],
        unverified_proposals: Vec::new(),
        query_digest: sha256_hex(b"roundtrip/q"),
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        privacy_note: None,
        sealed_attestation_digest: None,
    };
    let (pk, sig) = sign_payload(&sk, &pii_ctx_payload);
    let pii_ctx = ContextReceipt {
        payload: pii_ctx_payload,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let res = verify_context_receipt_json(
        &serde_json::to_string(&pii_ctx).unwrap(),
        Some(&pk_expected),
    );
    assert_eq!(res.status, VerifyStatus::Counterexample);
    assert!(res.failures.iter().any(|f| f.contains("email address")));

    // 4. Malformed JSON returns Error; empty chain returns Refused.
    assert_eq!(
        verify_context_receipt_json("{not json", None).status,
        VerifyStatus::Error
    );
    assert_eq!(verify_chain_json("[]", None).status, VerifyStatus::Refused);

    // 5. Committed vector chain hash matches computed receipt_chain_hash.
    let rcpt0_val: serde_json::Value =
        serde_json::from_str(&read_vector("context_receipt_valid.json")).unwrap();
    let erasure_val: serde_json::Value =
        serde_json::from_str(&read_vector("erasure_receipt_valid.json")).unwrap();
    assert_eq!(
        erasure_val["payload"]["prev_receipt_hash"].as_str(),
        Some(receipt_chain_hash(&rcpt0_val).unwrap().as_str())
    );
}

#[test]
fn verifies_receipt_privacy_mode_slugs_and_rejects_malformed_metadata() {
    let pubkey = test_pubkey_hex();
    let sk = SigningKey::from_bytes(&TEST_ED25519_SEED);
    let tax = sha256_hex(b"meta/tax");
    let snap = compute_memory_snapshot_id::<&str>(&tax, &[]);

    let base_payload = ContextReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_CONTEXT_RECEIPT.to_string(),
        receipt_id: "rcpt_meta_001".to_string(),
        tenant_id: "tenant_test".to_string(),
        principal_id: "svc_test".to_string(),
        delegated_subject_id: None,
        as_of: 1765100000,
        recorded_as_of: 1765100000,
        taxonomy_snapshot_id: tax,
        memory_snapshot_id: snap,
        prev_receipt_hash: None,
        min_authority: 3,
        planes: vec!["world".to_string()],
        facts: Vec::new(),
        unverified_proposals: Vec::new(),
        query_digest: sha256_hex(b"meta/q"),
        privacy_mode: "custom-enclave".to_string(),
        privacy_note: Some("optional extension metadata".to_string()),
        sealed_attestation_digest: Some("ab".repeat(32)),
    };

    // 1. Custom extension privacy_mode slug + optional note + valid SHA-256 digest passes.
    let (pk, sig) = sign_payload(&sk, &base_payload);
    let ok_res = verify_context_receipt_json(
        &serde_json::to_string(&ContextReceipt {
            payload: base_payload.clone(),
            signer_public_key_hex: pk,
            signature_hex: sig,
        })
        .unwrap(),
        Some(&pubkey),
    );
    assert_eq!(
        ok_res.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        ok_res.failures
    );
    assert!(ok_res
        .checked_claims
        .iter()
        .any(|c| c == "privacy_mode_valid(custom-enclave)"));
    assert!(ok_res
        .checked_claims
        .iter()
        .any(|c| c == "sealed_attestation_digest_valid_sha256_hex"));

    // 2. Malformed sealed_attestation_digest -> Counterexample.
    let mut bad_digest = base_payload.clone();
    bad_digest.sealed_attestation_digest = Some("not-a-sha256".to_string());
    let (pk, sig) = sign_payload(&sk, &bad_digest);
    let res = verify_context_receipt_json(
        &serde_json::to_string(&ContextReceipt {
            payload: bad_digest,
            signer_public_key_hex: pk,
            signature_hex: sig,
        })
        .unwrap(),
        Some(&pubkey),
    );
    assert_eq!(res.status, VerifyStatus::Counterexample);

    // 3. Invalid privacy_mode slug -> Counterexample.
    let mut bad_mode = base_payload;
    bad_mode.privacy_mode = "INVALID MODE!".to_string();
    let (pk, sig) = sign_payload(&sk, &bad_mode);
    let res = verify_context_receipt_json(
        &serde_json::to_string(&ContextReceipt {
            payload: bad_mode,
            signer_public_key_hex: pk,
            signature_hex: sig,
        })
        .unwrap(),
        Some(&pubkey),
    );
    assert_eq!(res.status, VerifyStatus::Counterexample);
}

#[test]
fn verifies_action_receipt_and_enforces_cas_honesty_and_context_binding() {
    let sk = SigningKey::from_bytes(&TEST_ED25519_SEED);
    let pubkey = hex::encode(sk.verifying_key().to_bytes());

    let ctx_json = read_vector("context_receipt_valid.json");
    let ctx: ContextReceipt = serde_json::from_str(&ctx_json).unwrap();
    let ctx_hash = receipt_chain_hash(&ctx).unwrap();

    let base_action_payload = ActionReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_ACTION_RECEIPT.to_string(),
        receipt_id: "rcpt_act_0001".to_string(),
        prepared_action_id: Some("prep_act_0001".to_string()),
        tenant_id: ctx.payload.tenant_id.clone(),
        principal_id: ctx.payload.principal_id.clone(),
        delegated_subject_id: ctx.payload.delegated_subject_id.clone(),
        action_kind: "issue_billing_credit".to_string(),
        args_digest: Some(sha256_hex(b"{\"amount_minor\":5000,\"currency\":\"INR\"}")),
        target_entity_ids: vec!["ent_org_india".to_string(), "ent_policy_refund".to_string()],
        context_receipt_id: ctx.payload.receipt_id.clone(),
        context_receipt_hash: ctx_hash.clone(),
        acl_revision_prepared: 7,
        acl_revision_committed: 7,
        taxonomy_snapshot_id: ctx.payload.taxonomy_snapshot_id.clone(),
        memory_snapshot_id: ctx.payload.memory_snapshot_id.clone(),
        preconditions: vec![ActionPrecondition {
            fact_id: ctx.payload.facts[0].fact_id.clone(),
            fact_digest: ctx.payload.facts[0].fact_digest.clone(),
            entity_id: "ent_policy_refund".to_string(),
            predicate: "credit_cap_minor".to_string(),
            expected_valid_from: ctx.payload.facts[0].valid_from,
            expected_valid_to: INFINITY_TS,
            expected_recorded_at: ctx.payload.recorded_as_of,
            validity_scope: ValidityScope::ExecutionTime,
            external_version_token: Some("etag-v42".to_string()),
        }],
        valid_until_ms: 1765100060000,
        committed_at_ms: 1765100005000,
        source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
        outcome: ActionOutcome::Committed,
        external_commit_ref: Some("ledger_tx_9001".to_string()),
        abort_reason: None,
        reconciliation_note: None,
        received_at_ms: None,
        executed_at_ms: None,
        clock_source: None,
        supersedes_receipt_id: None,
        prev_receipt_hash: Some(ctx_hash.clone()),
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
    };

    // 1. Valid EnforcedCas + Committed ActionReceipt paired with ContextReceipt passes.
    let (pk, sig) = sign_payload(&sk, &base_action_payload);
    let valid_action = ActionReceipt {
        payload: base_action_payload.clone(),
        signer_public_key_hex: pk,
        signature_hex: sig,
    };

    let report = verify_action_receipt(&valid_action, Some(&ctx));
    assert_eq!(
        report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        report.failures
    );
    assert_eq!(report.kind, KIND_ACTION_RECEIPT);
    assert!(report
        .checked_claims
        .iter()
        .any(|c| c == "context_receipt_hash_matches_paired_context"));
    assert!(report
        .checked_claims
        .iter()
        .any(|c| c == "outcome_and_enforcement_mode_consistent"));
    assert!(report
        .untested_boundaries
        .iter()
        .any(|b| b == "online_ledger_completeness_not_checked_offline"));
    assert!(report
        .untested_boundaries
        .iter()
        .any(|b| b == "signer_key_revocation_not_checked_offline"));
    assert!(report
        .untested_boundaries
        .iter()
        .any(|b| b == "external_llm_prompt_inputs_outside_geometerdb_not_checked"));
    assert!(!report
        .untested_boundaries
        .iter()
        .any(|b| b == "downstream_system_lacks_enforced_cas_unconditional_write_boundary"));

    // Pinned pubkey, JSON, auto-dispatch, and chain verification all pass.
    assert_eq!(
        verify_action_receipt_with_pubkey(&valid_action, Some(&ctx), Some(&pubkey)).status,
        VerifyStatus::ProvedForModel
    );
    let action_json = serde_json::to_string(&valid_action).unwrap();
    assert_eq!(
        verify_action_receipt_json(&action_json, Some(&pubkey)).status,
        VerifyStatus::ProvedForModel
    );
    assert_eq!(
        verify_action_receipt_with_context_json(&action_json, Some(&ctx_json), Some(&pubkey))
            .status,
        VerifyStatus::ProvedForModel
    );
    assert_eq!(
        verify_any_json(&action_json, Some(&pubkey)).status,
        VerifyStatus::ProvedForModel
    );
    let chain_json = serde_json::to_string(&serde_json::json!([&ctx, &valid_action])).unwrap();
    assert_eq!(
        verify_chain_json(&chain_json, Some(&pubkey)).status,
        VerifyStatus::ProvedForModel
    );

    // 2. Forged `Committed` when `source_enforcement_mode != EnforcedCas` MUST fail.
    let mut forged_cas = base_action_payload.clone();
    forged_cas.source_enforcement_mode = ConditionalWriteSupport::AdvisoryOnly;
    forged_cas.outcome = ActionOutcome::Committed;
    let (pk, sig) = sign_payload(&sk, &forged_cas);
    let forged_receipt = ActionReceipt {
        payload: forged_cas,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let forged_report = verify_action_receipt(&forged_receipt, Some(&ctx));
    assert_eq!(forged_report.status, VerifyStatus::Counterexample);
    assert!(forged_report
        .failures
        .iter()
        .any(|f| f.contains("enforced_cas")));

    // 3. Honest `AdvisoryOnly` + `CommittedUnconditionalWarning` passes WITH explicit boundary notice.
    let mut advisory_warn = base_action_payload.clone();
    advisory_warn.source_enforcement_mode = ConditionalWriteSupport::AdvisoryOnly;
    advisory_warn.outcome = ActionOutcome::CommittedUnconditionalWarning;
    let (pk, sig) = sign_payload(&sk, &advisory_warn);
    let advisory_receipt = ActionReceipt {
        payload: advisory_warn,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let advisory_report = verify_action_receipt(&advisory_receipt, Some(&ctx));
    assert_eq!(
        advisory_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        advisory_report.failures
    );
    assert!(advisory_report
        .untested_boundaries
        .iter()
        .any(|b| b == "downstream_system_lacks_enforced_cas_unconditional_write_boundary"));

    // 4. Mismatched paired ContextReceipt (different principal_id or hash) fails.
    let mut wrong_principal = base_action_payload.clone();
    wrong_principal.principal_id = "svc_other_agent".to_string();
    let (pk, sig) = sign_payload(&sk, &wrong_principal);
    let wrong_principal_receipt = ActionReceipt {
        payload: wrong_principal,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let mismatch_report = verify_action_receipt(&wrong_principal_receipt, Some(&ctx));
    assert_eq!(mismatch_report.status, VerifyStatus::Counterexample);
    assert!(mismatch_report
        .failures
        .iter()
        .any(|f| f.contains("principal_id mismatch")));

    // 5. Tampered signature fails.
    let mut tampered = valid_action.clone();
    tampered.payload.external_commit_ref = Some("ledger_tx_9999".to_string());
    let tampered_report = verify_action_receipt(&tampered, Some(&ctx));
    assert_eq!(tampered_report.status, VerifyStatus::Counterexample);
    assert!(tampered_report
        .failures
        .iter()
        .any(|f| f.contains("signature verification failed")));

    // 6. Non-monotonic ACL revision and expired Committed fail.
    let mut bad_timing = base_action_payload.clone();
    bad_timing.acl_revision_prepared = 10;
    bad_timing.acl_revision_committed = 9;
    bad_timing.committed_at_ms = bad_timing.valid_until_ms + 1;
    let (pk, sig) = sign_payload(&sk, &bad_timing);
    let bad_timing_receipt = ActionReceipt {
        payload: bad_timing,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let bad_timing_report = verify_action_receipt(&bad_timing_receipt, Some(&ctx));
    assert_eq!(bad_timing_report.status, VerifyStatus::Counterexample);
    assert!(bad_timing_report
        .failures
        .iter()
        .any(|f| f.contains("non-monotonic acl_revision")));
    assert!(bad_timing_report
        .failures
        .iter()
        .any(|f| f.contains("exceeds preparation TTL")));

    // 7. AwaitingReconciliation (e.g. local TTL/ACL failure after external commit) passes verification
    //    AND emits the explicit `action_outcome_awaiting_external_reconciliation` boundary.
    let mut reconciliation_payload = base_action_payload.clone();
    reconciliation_payload.outcome = ActionOutcome::AwaitingReconciliation;
    reconciliation_payload.acl_revision_committed = 8;
    reconciliation_payload.committed_at_ms = reconciliation_payload.valid_until_ms + 500;
    reconciliation_payload.abort_reason =
        Some("ACL revision changed after external commit".to_string());
    reconciliation_payload.reconciliation_note = Some(
        "local_precondition_failed_after_external_commit_requires_reconciliation".to_string(),
    );
    reconciliation_payload.preconditions[0].validity_scope = ValidityScope::CaseTime;
    let (pk, sig) = sign_payload(&sk, &reconciliation_payload);
    let reconciliation_receipt = ActionReceipt {
        payload: reconciliation_payload,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let rec_report = verify_action_receipt(&reconciliation_receipt, Some(&ctx));
    assert_eq!(
        rec_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        rec_report.failures
    );
    assert!(rec_report
        .checked_claims
        .iter()
        .any(|c| c == "args_digest_valid_sha256_hex"));
    assert!(rec_report
        .untested_boundaries
        .iter()
        .any(|b| b == "action_outcome_awaiting_external_reconciliation"));

    // 8. Malformed `args_digest` (not 64-char lowercase hex) fails verification even if signed.
    let mut bad_args_digest = base_action_payload;
    bad_args_digest.args_digest = Some("ABCDEF".to_string());
    let (pk, sig) = sign_payload(&sk, &bad_args_digest);
    let bad_args_receipt = ActionReceipt {
        payload: bad_args_digest,
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let bad_args_report = verify_action_receipt(&bad_args_receipt, Some(&ctx));
    assert_eq!(bad_args_report.status, VerifyStatus::Counterexample);
    assert!(bad_args_report
        .failures
        .iter()
        .any(|f| f.contains("args_digest")));

    // 9. Backwards compatibility: legacy ActionReceipt JSON omitting expected_valid_to,
    //    validity_scope, prepared_action_id, args_digest, and reconciliation_note verifies cleanly.
    let legacy_payload_json = serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "kind": KIND_ACTION_RECEIPT,
        "receipt_id": "rcpt_act_legacy_0001",
        "tenant_id": ctx.payload.tenant_id,
        "principal_id": ctx.payload.principal_id,
        "delegated_subject_id": ctx.payload.delegated_subject_id,
        "action_kind": "issue_billing_credit",
        "target_entity_ids": ["ent_org_india"],
        "context_receipt_id": ctx.payload.receipt_id,
        "context_receipt_hash": ctx_hash,
        "acl_revision_prepared": 7,
        "acl_revision_committed": 7,
        "taxonomy_snapshot_id": ctx.payload.taxonomy_snapshot_id,
        "memory_snapshot_id": ctx.payload.memory_snapshot_id,
        "preconditions": [{
            "fact_id": ctx.payload.facts[0].fact_id,
            "fact_digest": ctx.payload.facts[0].fact_digest,
            "entity_id": "ent_policy_refund",
            "predicate": "credit_cap_minor",
            "expected_valid_from": ctx.payload.facts[0].valid_from,
            "expected_recorded_at": ctx.payload.recorded_as_of
        }],
        "valid_until_ms": 1765100060000i64,
        "committed_at_ms": 1765100005000i64,
        "source_enforcement_mode": "enforced_cas",
        "outcome": "committed",
        "privacy_mode": PRIVACY_MODE_STANDARD_VPC
    });
    let (pk, sig) = sign_payload(&sk, &legacy_payload_json);
    let legacy_envelope = serde_json::json!({
        "payload": legacy_payload_json,
        "signer_public_key_hex": pk,
        "signature_hex": sig
    });
    let legacy_report = verify_action_receipt_with_context_json(
        &serde_json::to_string(&legacy_envelope).unwrap(),
        Some(&ctx_json),
        Some(&pubkey),
    );
    assert_eq!(
        legacy_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        legacy_report.failures
    );
}

#[test]
fn verifies_reconciliation_resolution_clock_metadata_and_legacy_action_receipts() {
    let sk = SigningKey::from_bytes(&TEST_ED25519_SEED);
    let pubkey = hex::encode(sk.verifying_key().to_bytes());

    let ctx_json = read_vector("context_receipt_valid.json");
    let ctx: ContextReceipt = serde_json::from_str(&ctx_json).unwrap();
    let ctx_hash = receipt_chain_hash(&ctx).unwrap();

    let base_payload = ActionReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_ACTION_RECEIPT.to_string(),
        receipt_id: "rcpt_act_reconcile_0002".to_string(),
        prepared_action_id: Some("prep_act_0001".to_string()),
        tenant_id: ctx.payload.tenant_id.clone(),
        principal_id: ctx.payload.principal_id.clone(),
        delegated_subject_id: ctx.payload.delegated_subject_id.clone(),
        action_kind: "issue_billing_credit".to_string(),
        args_digest: Some(sha256_hex(b"{\"amount_minor\":5000,\"currency\":\"INR\"}")),
        target_entity_ids: vec!["ent_org_india".to_string()],
        context_receipt_id: ctx.payload.receipt_id.clone(),
        context_receipt_hash: ctx_hash.clone(),
        acl_revision_prepared: 7,
        acl_revision_committed: 9,
        taxonomy_snapshot_id: ctx.payload.taxonomy_snapshot_id.clone(),
        memory_snapshot_id: ctx.payload.memory_snapshot_id.clone(),
        preconditions: vec![ActionPrecondition {
            fact_id: ctx.payload.facts[0].fact_id.clone(),
            fact_digest: ctx.payload.facts[0].fact_digest.clone(),
            entity_id: "ent_policy_refund".to_string(),
            predicate: "credit_cap_minor".to_string(),
            expected_valid_from: ctx.payload.facts[0].valid_from,
            expected_valid_to: INFINITY_TS,
            expected_recorded_at: ctx.payload.recorded_as_of,
            validity_scope: ValidityScope::ExecutionTime,
            external_version_token: Some("etag-v42".to_string()),
        }],
        valid_until_ms: 1_765_100_060_000,
        committed_at_ms: 1_765_100_999_000, // settled well after original valid_until_ms
        source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
        outcome: ActionOutcome::Committed,
        external_commit_ref: Some("ledger_tx_settled_9002".to_string()),
        abort_reason: None,
        reconciliation_note: Some("reconciled_confirmed_committed".to_string()),
        received_at_ms: None,
        executed_at_ms: None,
        clock_source: None,
        supersedes_receipt_id: Some("rcpt_act_initial_0001".to_string()),
        prev_receipt_hash: Some(ctx_hash.clone()),
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
    };

    // 1. Reconciliation resolution receipt (`supersedes_receipt_id = Some(...)`, `Committed` after
    //    `valid_until_ms` with `EnforcedCas` and updated ACL revision) passes verification.
    let (pk, sig) = sign_payload(&sk, &base_payload);
    let rec_receipt = ActionReceipt {
        payload: base_payload.clone(),
        signer_public_key_hex: pk,
        signature_hex: sig,
    };
    let rec_report = verify_action_receipt_with_pubkey(&rec_receipt, Some(&ctx), Some(&pubkey));
    assert_eq!(
        rec_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        rec_report.failures
    );
    assert!(rec_report
        .checked_claims
        .iter()
        .any(|c| c == "reconciliation_resolution_supersedes_initial_receipt"));

    // Reconciliation receipt MUST still enforce EnforcedCas when claiming Committed.
    let mut dishonest_rec = base_payload.clone();
    dishonest_rec.source_enforcement_mode = ConditionalWriteSupport::AdvisoryOnly;
    let (pk, sig) = sign_payload(&sk, &dishonest_rec);
    let dishonest_report = verify_action_receipt(
        &ActionReceipt {
            payload: dishonest_rec,
            signer_public_key_hex: pk,
            signature_hex: sig,
        },
        Some(&ctx),
    );
    assert_eq!(dishonest_report.status, VerifyStatus::Counterexample);

    // Self-superseding receipt MUST fail.
    let mut self_sup = base_payload.clone();
    self_sup.supersedes_receipt_id = Some(self_sup.receipt_id.clone());
    let (pk, sig) = sign_payload(&sk, &self_sup);
    let self_sup_report = verify_action_receipt(
        &ActionReceipt {
            payload: self_sup,
            signer_public_key_hex: pk,
            signature_hex: sig,
        },
        Some(&ctx),
    );
    assert_eq!(self_sup_report.status, VerifyStatus::Counterexample);

    // 2. Trusted connector clock metadata passes verification and records honest offline boundary.
    let mut clock_payload = base_payload;
    clock_payload.receipt_id = "rcpt_act_clock_0003".to_string();
    clock_payload.supersedes_receipt_id = None;
    clock_payload.acl_revision_committed = 7;
    clock_payload.committed_at_ms = 1_765_100_005_000;
    clock_payload.received_at_ms = Some(1_765_100_006_000);
    clock_payload.executed_at_ms = Some(1_765_100_005_500);
    clock_payload.clock_source = Some(ClockSource::TrustedConnector {
        connector_id: "billing_connector_in_prod".to_string(),
    });
    let (pk, sig) = sign_payload(&sk, &clock_payload);
    let clock_report = verify_action_receipt_with_pubkey(
        &ActionReceipt {
            payload: clock_payload.clone(),
            signer_public_key_hex: pk,
            signature_hex: sig,
        },
        Some(&ctx),
        Some(&pubkey),
    );
    assert_eq!(
        clock_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        clock_report.failures
    );
    assert!(clock_report
        .checked_claims
        .iter()
        .any(|c| c == "action_clock_metadata_valid"));
    assert!(clock_report
        .untested_boundaries
        .iter()
        .any(|b| b == "trusted_connector_clock_attestation_not_verified_offline"));

    // Absurd future executed_at_ms (> 5 minutes ahead of received_at_ms) MUST fail.
    let mut future_clock = clock_payload.clone();
    future_clock.executed_at_ms = Some(1_765_100_006_000 + 300_001);
    let (pk, sig) = sign_payload(&sk, &future_clock);
    let future_report = verify_action_receipt(
        &ActionReceipt {
            payload: future_clock,
            signer_public_key_hex: pk,
            signature_hex: sig,
        },
        Some(&ctx),
    );
    assert_eq!(future_report.status, VerifyStatus::Counterexample);
    assert!(future_report
        .failures
        .iter()
        .any(|f| f.contains("executed_at_ms")));

    // Empty connector_id MUST fail.
    let mut blank_connector = clock_payload;
    blank_connector.clock_source = Some(ClockSource::TrustedConnector {
        connector_id: "   ".to_string(),
    });
    let (pk, sig) = sign_payload(&sk, &blank_connector);
    let blank_conn_report = verify_action_receipt(
        &ActionReceipt {
            payload: blank_connector,
            signer_public_key_hex: pk,
            signature_hex: sig,
        },
        Some(&ctx),
    );
    assert_eq!(blank_conn_report.status, VerifyStatus::Counterexample);

    // 3. Legacy ActionReceipt JSON without the 4 new optional fields still verifies cleanly.
    let legacy_payload_json = serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "kind": KIND_ACTION_RECEIPT,
        "receipt_id": "rcpt_act_legacy_no_clock_0001",
        "tenant_id": ctx.payload.tenant_id,
        "principal_id": ctx.payload.principal_id,
        "delegated_subject_id": ctx.payload.delegated_subject_id,
        "action_kind": "issue_billing_credit",
        "target_entity_ids": ["ent_org_india"],
        "context_receipt_id": ctx.payload.receipt_id,
        "context_receipt_hash": ctx_hash,
        "acl_revision_prepared": 7,
        "acl_revision_committed": 7,
        "taxonomy_snapshot_id": ctx.payload.taxonomy_snapshot_id,
        "memory_snapshot_id": ctx.payload.memory_snapshot_id,
        "preconditions": [],
        "valid_until_ms": 1_765_100_060_000i64,
        "committed_at_ms": 1_765_100_005_000i64,
        "source_enforcement_mode": "enforced_cas",
        "outcome": "committed",
        "privacy_mode": PRIVACY_MODE_STANDARD_VPC
    });
    let (pk, sig) = sign_payload(&sk, &legacy_payload_json);
    let legacy_envelope = serde_json::json!({
        "payload": legacy_payload_json,
        "signer_public_key_hex": pk,
        "signature_hex": sig
    });
    let legacy_report = verify_action_receipt_with_context_json(
        &serde_json::to_string(&legacy_envelope).unwrap(),
        Some(&ctx_json),
        Some(&pubkey),
    );
    assert_eq!(
        legacy_report.status,
        VerifyStatus::ProvedForModel,
        "failures: {:?}",
        legacy_report.failures
    );
    assert!(!legacy_report
        .checked_claims
        .iter()
        .any(|c| c == "action_clock_metadata_valid"));
    assert!(!legacy_report
        .untested_boundaries
        .iter()
        .any(|b| b == "trusted_connector_clock_attestation_not_verified_offline"));
}
