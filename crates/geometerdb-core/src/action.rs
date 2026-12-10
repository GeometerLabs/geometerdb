// Purpose: Phase 2 Action-Time Preconditions, Conditional Commit Evaluation, and signed `ActionReceipt`.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel; zero I/O, clocks, or RNG).

use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::authority::AuthorityTier;
use crate::bitemporal::INFINITY_TS;
use crate::jcs::to_jcs_bytes;
pub use crate::receipt::KIND_ACTION_RECEIPT;
use crate::receipt::{
    default_privacy_mode, is_lowercase_hex, receipt_envelope_hash, signing_preimage,
    verify_ed25519_payload, ReceiptError, ReceiptVerification, ATTEST_SCHEMA_VERSION,
};
use crate::verify_types::VerifyStatus;

fn default_infinity_ts() -> i64 {
    INFINITY_TS
}

/// Temporal validity scope for required evidence and action preconditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidityScope {
    /// Fact must remain valid at the historical case timestamp recorded during context recall.
    CaseTime,
    /// Fact must remain valid at action execution/commit time (default).
    #[default]
    ExecutionTime,
}

impl ValidityScope {
    /// Canonical snake_case wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CaseTime => "case_time",
            Self::ExecutionTime => "execution_time",
        }
    }
}

/// Caller-declared evidence requirement pinned during `prepare_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredEvidence {
    pub entity_id: String,
    pub predicate: String,
    #[serde(default)]
    pub validity_scope: ValidityScope,
    #[serde(default)]
    pub min_authority: Option<AuthorityTier>,
}

/// Caller-reported outcome of the downstream external system call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExternalOutcome {
    /// Downstream system confirmed that the external mutation committed.
    ConfirmedCommitted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_ref: Option<String>,
    },
    /// Downstream system confirmed that the external mutation was aborted and did not commit.
    ConfirmedAborted { reason: String },
    /// Downstream outcome is ambiguous or timed out; requires out-of-band reconciliation.
    AwaitingReconciliation { reason: String },
}

/// Capability declaration describing how the downstream system enforced action preconditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalWriteSupport {
    /// Downstream system enforced atomic CAS / ETag / version preconditions in its commit transaction.
    EnforcedCas,
    /// Downstream system ran advisory checks only; concurrent mutation during execution cannot be ruled out.
    AdvisoryOnly,
    /// Downstream conditional-write enforcement capability is unknown.
    Unknown,
}

impl ConditionalWriteSupport {
    /// Canonical snake_case wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EnforcedCas => "enforced_cas",
            Self::AdvisoryOnly => "advisory_only",
            Self::Unknown => "unknown",
        }
    }
}

/// Deterministic outcome recorded in a signed `ActionReceipt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    /// Preconditions, TTL, ACL revision, and downstream CAS enforcement all succeeded.
    Committed,
    /// Action aborted because one or more fact preconditions or downstream CAS checks were stale.
    AbortedStalePrecondition,
    /// Action aborted because the tenant ACL or delegation revision changed between prepare and commit.
    AbortedRevokedAcl,
    /// Action aborted because `committed_at_ms > valid_until_ms`.
    AbortedExpired,
    /// Action committed after GeometerDB checks passed, but downstream lacked enforced CAS/ETag support.
    CommittedUnconditionalWarning,
    /// External outcome is unconfirmed or local validation failed after external commit; requires reconciliation.
    AwaitingReconciliation,
}

impl ActionOutcome {
    /// Canonical snake_case wire representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::AbortedStalePrecondition => "aborted_stale_precondition",
            Self::AbortedRevokedAcl => "aborted_revoked_acl",
            Self::AbortedExpired => "aborted_expired",
            Self::CommittedUnconditionalWarning => "committed_unconditional_warning",
            Self::AwaitingReconciliation => "awaiting_reconciliation",
        }
    }

    /// Returns `true` when the action executed (`Committed` or `CommittedUnconditionalWarning`).
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed | Self::CommittedUnconditionalWarning)
    }

    /// Returns `true` when the action requires out-of-band reconciliation (`AwaitingReconciliation`).
    pub fn needs_reconciliation(&self) -> bool {
        matches!(self, Self::AwaitingReconciliation)
    }
}

/// Explicit fact-version precondition emitted by `prepare_action` and verified at commit time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionPrecondition {
    pub fact_id: String,
    pub fact_digest: String,
    pub entity_id: String,
    pub predicate: String,
    pub expected_valid_from: i64,
    #[serde(default = "default_infinity_ts")]
    pub expected_valid_to: i64,
    pub expected_recorded_at: i64,
    #[serde(default)]
    pub validity_scope: ValidityScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_version_token: Option<String>,
}

/// Unsigned canonical payload for `ActionReceipt` (`kind = "action_receipt"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceiptPayload {
    pub schema_version: String,
    pub kind: String,
    pub receipt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_action_id: Option<String>,
    pub tenant_id: String,
    pub principal_id: String,
    #[serde(default)]
    pub delegated_subject_id: Option<String>,
    pub action_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_digest: Option<String>,
    pub target_entity_ids: Vec<String>,
    pub context_receipt_id: String,
    pub context_receipt_hash: String,
    pub acl_revision_prepared: u64,
    pub acl_revision_committed: u64,
    pub taxonomy_snapshot_id: String,
    pub memory_snapshot_id: String,
    pub preconditions: Vec<ActionPrecondition>,
    pub valid_until_ms: i64,
    pub committed_at_ms: i64,
    pub source_enforcement_mode: ConditionalWriteSupport,
    pub outcome: ActionOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_commit_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_note: Option<String>,
    #[serde(default)]
    pub prev_receipt_hash: Option<String>,
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
}

/// Ed25519-signed `ActionReceipt` envelope (`geometer-memory-attest/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceipt {
    pub payload: ActionReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Compute a deterministic SHA-256 lowercase hex digest over the RFC 8785 JCS canonical bytes
/// of `args_json`.
pub fn compute_args_digest(args_json: &serde_json::Value) -> Result<String, ReceiptError> {
    let jcs = to_jcs_bytes(args_json)?;
    let mut hasher = Sha256::new();
    hasher.update(&jcs);
    Ok(hex::encode(hasher.finalize().as_slice()))
}

/// Sign an `ActionReceiptPayload` with an Ed25519 `SigningKey` using the canonical
/// `b"geometer-memory-attest/1\0"` domain prefix and RFC 8785 JCS canonicalization.
pub fn sign_action_receipt(
    payload: ActionReceiptPayload,
    signing_key: &SigningKey,
) -> ActionReceipt {
    let preimage = signing_preimage(&payload)
        .expect("ActionReceiptPayload contains only deterministic JCS-safe types");
    let signature: Signature = signing_key.sign(&preimage);
    ActionReceipt {
        payload,
        signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    }
}

/// Verify an `ActionReceipt` and return its seven-state `VerifyStatus`.
pub fn verify_action_receipt(
    receipt: &ActionReceipt,
    expected_pubkey_hex: Option<&str>,
) -> VerifyStatus {
    verify_action_receipt_detailed(receipt, expected_pubkey_hex).status
}

/// Verify an `ActionReceipt` with full diagnostic detail and canonical envelope hash.
pub fn verify_action_receipt_detailed(
    receipt: &ActionReceipt,
    expected_pubkey_hex: Option<&str>,
) -> ReceiptVerification {
    if receipt.payload.schema_version != ATTEST_SCHEMA_VERSION {
        return ReceiptVerification {
            status: VerifyStatus::Refused,
            message: format!(
                "unsupported schema_version '{}' (expected '{}')",
                receipt.payload.schema_version, ATTEST_SCHEMA_VERSION
            ),
            envelope_hash: None,
        };
    }
    if receipt.payload.kind != KIND_ACTION_RECEIPT {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "unexpected kind '{}' for ActionReceipt (expected '{}')",
                receipt.payload.kind, KIND_ACTION_RECEIPT
            ),
            envelope_hash: None,
        };
    }
    if receipt.payload.outcome == ActionOutcome::Committed
        && receipt.payload.source_enforcement_mode != ConditionalWriteSupport::EnforcedCas
    {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: "ActionReceipt claims outcome=committed without source_enforcement_mode=enforced_cas".to_string(),
            envelope_hash: None,
        };
    }
    if let Some(ref digest) = receipt.payload.args_digest {
        if !is_lowercase_hex(digest, 64) {
            return ReceiptVerification {
                status: VerifyStatus::Counterexample,
                message: "ActionReceipt args_digest must be a 64-char lowercase hex SHA-256"
                    .to_string(),
                envelope_hash: None,
            };
        }
    }

    if let Err(v) = verify_ed25519_payload(
        &receipt.payload,
        &receipt.signer_public_key_hex,
        &receipt.signature_hex,
        expected_pubkey_hex,
    ) {
        return v;
    }

    let envelope_hash = serde_json::to_value(receipt)
        .ok()
        .and_then(|v| receipt_envelope_hash(&v).ok());

    ReceiptVerification {
        status: VerifyStatus::ProvedForModel,
        message: "ActionReceipt Ed25519 signature and JCS envelope verified".to_string(),
        envelope_hash,
    }
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Pure deterministic commit-time evaluator closing the read-to-action TOCTOU window.
///
/// Precedence rules:
/// 1. `external_outcome` is `AwaitingReconciliation { reason }` -> `AwaitingReconciliation`
///    with reconciliation note `"external_outcome_unconfirmed_awaiting_reconciliation"`.
/// 2. `external_outcome` is `ConfirmedCommitted { .. }` AND any local check failed
///    (`committed_at_ms > valid_until_ms`, `acl_rev_now != acl_rev_prepared`, or
///    `!internal_preconditions_ok`) -> `AwaitingReconciliation` with reconciliation note
///    `"local_precondition_failed_after_external_commit_requires_reconciliation"`
///    (honest boundary: never claims an already-committed external mutation was blocked).
/// 3. `committed_at_ms > valid_until_ms` -> `AbortedExpired`.
/// 4. `acl_rev_now != acl_rev_prepared` -> `AbortedRevokedAcl`.
/// 5. `!internal_preconditions_ok` or `ConfirmedAborted` -> `AbortedStalePrecondition`.
/// 6. `ConfirmedCommitted` + all local checks passed:
///    - `enforcement == ConditionalWriteSupport::EnforcedCas` -> `Committed`
///    - otherwise (`AdvisoryOnly` or `Unknown`) -> `CommittedUnconditionalWarning`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_action_commit(
    acl_rev_prepared: u64,
    acl_rev_now: u64,
    valid_until_ms: i64,
    committed_at_ms: i64,
    internal_preconditions_ok: bool,
    enforcement: ConditionalWriteSupport,
    external_outcome: &ExternalOutcome,
    internal_stale_reason: Option<&str>,
) -> (ActionOutcome, Option<String>, Option<String>) {
    if let ExternalOutcome::AwaitingReconciliation { reason } = external_outcome {
        let detail = non_empty_trimmed(Some(reason.as_str()))
            .unwrap_or_else(|| "external execution outcome unconfirmed".to_string());
        return (
            ActionOutcome::AwaitingReconciliation,
            Some(detail),
            Some("external_outcome_unconfirmed_awaiting_reconciliation".to_string()),
        );
    }

    let expired = committed_at_ms > valid_until_ms;
    let acl_changed = acl_rev_now != acl_rev_prepared;
    let local_failed = expired || acl_changed || !internal_preconditions_ok;

    if matches!(external_outcome, ExternalOutcome::ConfirmedCommitted { .. }) && local_failed {
        let mut details = Vec::new();
        if expired {
            details.push(
                "action authorization expired: committed_at_ms exceeded valid_until_ms".to_string(),
            );
        }
        if acl_changed {
            details.push(format!(
                "ACL or delegation revision changed between prepare and commit: {acl_rev_prepared} -> {acl_rev_now}"
            ));
        }
        if !internal_preconditions_ok {
            details.push(
                non_empty_trimmed(internal_stale_reason).unwrap_or_else(|| {
                    "one or more action preconditions no longer match current state".to_string()
                }),
            );
        }
        return (
            ActionOutcome::AwaitingReconciliation,
            Some(details.join("; ")),
            Some(
                "local_precondition_failed_after_external_commit_requires_reconciliation"
                    .to_string(),
            ),
        );
    }

    if expired {
        let reason =
            "action authorization expired: committed_at_ms exceeded valid_until_ms".to_string();
        return (ActionOutcome::AbortedExpired, Some(reason), None);
    }

    if acl_changed {
        let reason = format!(
            "ACL or delegation revision changed between prepare and commit: {acl_rev_prepared} -> {acl_rev_now}"
        );
        return (ActionOutcome::AbortedRevokedAcl, Some(reason), None);
    }

    if !internal_preconditions_ok {
        let reason = non_empty_trimmed(internal_stale_reason)
            .or_else(|| match external_outcome {
                ExternalOutcome::ConfirmedAborted { reason } => {
                    non_empty_trimmed(Some(reason.as_str()))
                }
                _ => None,
            })
            .unwrap_or_else(|| {
                "one or more action preconditions no longer match current state".to_string()
            });
        return (ActionOutcome::AbortedStalePrecondition, Some(reason), None);
    }

    if let ExternalOutcome::ConfirmedAborted { reason } = external_outcome {
        let detail = non_empty_trimmed(Some(reason.as_str())).unwrap_or_else(|| {
            "one or more action preconditions no longer match current state".to_string()
        });
        return (ActionOutcome::AbortedStalePrecondition, Some(detail), None);
    }

    if enforcement == ConditionalWriteSupport::EnforcedCas {
        (ActionOutcome::Committed, None, None)
    } else {
        (ActionOutcome::CommittedUnconditionalWarning, None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_payload(
        enforcement: ConditionalWriteSupport,
        outcome: ActionOutcome,
        abort_reason: Option<String>,
    ) -> ActionReceiptPayload {
        ActionReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_ACTION_RECEIPT.to_string(),
            receipt_id: "act_rcpt_001".to_string(),
            prepared_action_id: Some("prep_act_001".to_string()),
            tenant_id: "t_acme".to_string(),
            principal_id: "agent_support_1".to_string(),
            delegated_subject_id: Some("cust_418".to_string()),
            action_kind: "billing.issue_credit".to_string(),
            args_digest: Some(
                compute_args_digest(&json!({"amount_inr": 500, "currency": "INR"})).unwrap(),
            ),
            target_entity_ids: vec!["cust_418".to_string(), "policy_india_retail".to_string()],
            context_receipt_id: "ctx_rcpt_001".to_string(),
            context_receipt_hash: "11".repeat(32),
            acl_revision_prepared: 7,
            acl_revision_committed: 7,
            taxonomy_snapshot_id: "22".repeat(32),
            memory_snapshot_id: "33".repeat(32),
            preconditions: vec![ActionPrecondition {
                fact_id: "fact_policy_cap".to_string(),
                fact_digest: "44".repeat(32),
                entity_id: "policy_india_retail".to_string(),
                predicate: "policy.max_credit_inr".to_string(),
                expected_valid_from: 1_700_000_000,
                expected_valid_to: INFINITY_TS,
                expected_recorded_at: 1_700_000_100,
                validity_scope: ValidityScope::ExecutionTime,
                external_version_token: Some("etag-v4".to_string()),
            }],
            valid_until_ms: 1_765_000_060_000,
            committed_at_ms: 1_765_000_010_000,
            source_enforcement_mode: enforcement,
            outcome,
            external_commit_ref: Some("ledger_tx_9001".to_string()),
            abort_reason,
            reconciliation_note: None,
            prev_receipt_hash: Some("55".repeat(32)),
            privacy_mode: "standard-vpc".to_string(),
        }
    }

    #[test]
    fn evaluate_action_commit_covers_all_six_outcomes_and_honest_reconciliation() {
        let committed = ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("ledger_tx_1".to_string()),
        };
        let aborted_cas = ExternalOutcome::ConfirmedAborted {
            reason: "billing ledger ETag mismatch on cust_418".to_string(),
        };
        let unconfirmed = ExternalOutcome::AwaitingReconciliation {
            reason: "upstream payment gateway timed out after submit".to_string(),
        };

        // 1. Clean EnforcedCas commit (exact boundary committed_at_ms == valid_until_ms allowed)
        let (out, reason, rec) = evaluate_action_commit(
            5,
            5,
            1000,
            1000,
            true,
            ConditionalWriteSupport::EnforcedCas,
            &committed,
            None,
        );
        assert_eq!(out, ActionOutcome::Committed);
        assert!(out.is_committed());
        assert!(!out.needs_reconciliation());
        assert_eq!(reason, None);
        assert_eq!(rec, None);

        // 2. Unconfirmed external outcome always yields AwaitingReconciliation with explicit note
        let (out, reason, rec) = evaluate_action_commit(
            5,
            5,
            1000,
            900,
            true,
            ConditionalWriteSupport::EnforcedCas,
            &unconfirmed,
            None,
        );
        assert_eq!(out, ActionOutcome::AwaitingReconciliation);
        assert!(!out.is_committed());
        assert!(out.needs_reconciliation());
        assert!(reason.unwrap().contains("timed out"));
        assert_eq!(
            rec.as_deref(),
            Some("external_outcome_unconfirmed_awaiting_reconciliation")
        );

        // 3. CRITICAL HONESTY RULE: local failure AFTER ConfirmedCommitted must NOT claim Aborted*
        let (out, reason, rec) = evaluate_action_commit(
            5,
            6,
            1000,
            1001,
            false,
            ConditionalWriteSupport::EnforcedCas,
            &committed,
            Some("policy cap changed mid-flight"),
        );
        assert_eq!(out, ActionOutcome::AwaitingReconciliation);
        assert!(!out.is_committed());
        assert!(out.needs_reconciliation());
        let detail = reason.unwrap();
        assert!(detail.contains("expired"));
        assert!(detail.contains("5 -> 6"));
        assert!(detail.contains("policy cap changed mid-flight"));
        assert_eq!(
            rec.as_deref(),
            Some("local_precondition_failed_after_external_commit_requires_reconciliation")
        );

        // 4. Expired TTL wins over ACL change and stale precondition when external did not commit
        let (out, reason, rec) = evaluate_action_commit(
            5,
            6,
            1000,
            1001,
            false,
            ConditionalWriteSupport::EnforcedCas,
            &aborted_cas,
            Some("cas_conflict"),
        );
        assert_eq!(out, ActionOutcome::AbortedExpired);
        assert!(!out.is_committed());
        assert!(!out.needs_reconciliation());
        assert!(reason.unwrap().contains("expired"));
        assert_eq!(rec, None);

        // 5. Revoked ACL wins over stale precondition when external did not commit
        let (out, reason, rec) = evaluate_action_commit(
            5,
            6,
            1000,
            900,
            false,
            ConditionalWriteSupport::EnforcedCas,
            &aborted_cas,
            Some("cas_conflict"),
        );
        assert_eq!(out, ActionOutcome::AbortedRevokedAcl);
        assert!(reason.unwrap().contains("5 -> 6"));
        assert_eq!(rec, None);

        // 6. Stale precondition propagates internal reason or downstream ConfirmedAborted reason
        let (out, reason, rec) = evaluate_action_commit(
            5,
            5,
            1000,
            900,
            true,
            ConditionalWriteSupport::EnforcedCas,
            &aborted_cas,
            None,
        );
        assert_eq!(out, ActionOutcome::AbortedStalePrecondition);
        assert_eq!(
            reason.as_deref(),
            Some("billing ledger ETag mismatch on cust_418")
        );
        assert_eq!(rec, None);

        // 6b. Blank internal + blank external reason falls back to default message
        let blank_abort = ExternalOutcome::ConfirmedAborted {
            reason: "   ".to_string(),
        };
        let (out, reason, rec) = evaluate_action_commit(
            5,
            5,
            1000,
            900,
            false,
            ConditionalWriteSupport::EnforcedCas,
            &blank_abort,
            Some("   "),
        );
        assert_eq!(out, ActionOutcome::AbortedStalePrecondition);
        assert!(reason.unwrap().contains("preconditions"));
        assert_eq!(rec, None);

        // 7. Honest boundary: AdvisoryOnly and Unknown never emit Committed
        for mode in [
            ConditionalWriteSupport::AdvisoryOnly,
            ConditionalWriteSupport::Unknown,
        ] {
            let (out, reason, rec) =
                evaluate_action_commit(5, 5, 1000, 900, true, mode, &committed, None);
            assert_eq!(out, ActionOutcome::CommittedUnconditionalWarning);
            assert!(out.is_committed());
            assert!(!out.needs_reconciliation());
            assert_eq!(reason, None);
            assert_eq!(rec, None);
        }
    }

    #[test]
    fn compute_args_digest_is_jcs_canonical_and_deterministic() {
        let a = json!({"b": 2, "a": {"y": true, "x": 1}});
        let b = json!({"a": {"x": 1, "y": true}, "b": 2});
        let d_a = compute_args_digest(&a).expect("canonical digest a");
        let d_b = compute_args_digest(&b).expect("canonical digest b");
        assert_eq!(d_a, d_b);
        assert_eq!(d_a.len(), 64);
        assert!(is_lowercase_hex(&d_a, 64));

        let c = json!({"a": {"x": 2, "y": true}, "b": 2});
        let d_c = compute_args_digest(&c).expect("canonical digest c");
        assert_ne!(d_a, d_c);
    }

    #[test]
    fn validity_scope_required_evidence_and_external_outcome_serde_defaults() {
        // Default validity_scope is ExecutionTime and min_authority defaults to None
        let ev: RequiredEvidence =
            serde_json::from_str(r#"{"entity_id":"cust_1","predicate":"billing.tier"}"#).unwrap();
        assert_eq!(ev.validity_scope, ValidityScope::ExecutionTime);
        assert_eq!(ev.min_authority, None);

        let ev_case: RequiredEvidence = serde_json::from_str(
            r#"{"entity_id":"policy_1","predicate":"policy.cap","validity_scope":"case_time","min_authority":"supplied"}"#,
        )
        .unwrap();
        assert_eq!(ev_case.validity_scope, ValidityScope::CaseTime);
        assert_eq!(ev_case.min_authority, Some(AuthorityTier::Supplied));

        // Legacy ActionPrecondition JSON without expected_valid_to or validity_scope deserializes with safe defaults
        let legacy_pre: ActionPrecondition = serde_json::from_str(
            r#"{
                "fact_id": "f1",
                "fact_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "entity_id": "e1",
                "predicate": "p1",
                "expected_valid_from": 1700000000,
                "expected_recorded_at": 1700000050
            }"#,
        )
        .unwrap();
        assert_eq!(legacy_pre.expected_valid_to, INFINITY_TS);
        assert_eq!(legacy_pre.validity_scope, ValidityScope::ExecutionTime);
        assert_eq!(legacy_pre.external_version_token, None);

        // ExternalOutcome tagged enum serde round-trip
        let ext = ExternalOutcome::ConfirmedCommitted {
            commit_ref: Some("tx_1".to_string()),
        };
        let ext_json = serde_json::to_string(&ext).unwrap();
        assert!(ext_json.contains("\"status\":\"confirmed_committed\""));
        assert_eq!(
            serde_json::from_str::<ExternalOutcome>(&ext_json).unwrap(),
            ext
        );
    }

    #[test]
    fn action_receipt_sign_verify_serde_and_tamper_detection() {
        let sk = test_signing_key(42);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        let payload = sample_payload(
            ConditionalWriteSupport::EnforcedCas,
            ActionOutcome::Committed,
            None,
        );
        let receipt = sign_action_receipt(payload, &sk);

        assert_eq!(
            verify_action_receipt(&receipt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        // JSON round-trip preserves exact fields and omits None optional fields
        let json_str = serde_json::to_string(&receipt).expect("serialize");
        assert!(!json_str.contains("abort_reason"));
        assert!(!json_str.contains("reconciliation_note"));
        assert!(json_str.contains("\"enforced_cas\""));
        assert!(json_str.contains("\"committed\""));
        assert!(json_str.contains("\"execution_time\""));

        let parsed: ActionReceipt = serde_json::from_str(&json_str).expect("deserialize");
        assert_eq!(parsed, receipt);
        assert_eq!(
            verify_action_receipt(&parsed, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        // Tampering payload is caught
        let mut tampered = receipt.clone();
        tampered.payload.acl_revision_committed = 8;
        assert_eq!(
            verify_action_receipt(&tampered, Some(&pk_hex)),
            VerifyStatus::Counterexample
        );

        // Dishonest receipt claiming Committed without EnforcedCas is rejected even if signed
        let dishonest = sign_action_receipt(
            sample_payload(
                ConditionalWriteSupport::AdvisoryOnly,
                ActionOutcome::Committed,
                None,
            ),
            &sk,
        );
        assert_eq!(
            verify_action_receipt(&dishonest, Some(&pk_hex)),
            VerifyStatus::Counterexample
        );

        // Malformed args_digest is rejected even if signed
        let mut bad_digest_payload = sample_payload(
            ConditionalWriteSupport::EnforcedCas,
            ActionOutcome::Committed,
            None,
        );
        bad_digest_payload.args_digest = Some("NOT_HEX".to_string());
        let bad_digest_receipt = sign_action_receipt(bad_digest_payload, &sk);
        assert_eq!(
            verify_action_receipt(&bad_digest_receipt, Some(&pk_hex)),
            VerifyStatus::Counterexample
        );

        // AwaitingReconciliation receipt signs and verifies cleanly
        let mut rec_payload = sample_payload(
            ConditionalWriteSupport::EnforcedCas,
            ActionOutcome::AwaitingReconciliation,
            Some("ACL changed after external commit".to_string()),
        );
        rec_payload.reconciliation_note = Some(
            "local_precondition_failed_after_external_commit_requires_reconciliation".to_string(),
        );
        let rec_receipt = sign_action_receipt(rec_payload, &sk);
        assert_eq!(
            verify_action_receipt(&rec_receipt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        // Optional external_version_token is omitted when None
        let mut no_token_payload = sample_payload(
            ConditionalWriteSupport::AdvisoryOnly,
            ActionOutcome::CommittedUnconditionalWarning,
            None,
        );
        no_token_payload.preconditions[0].external_version_token = None;
        let json_no_tok = serde_json::to_string(&no_token_payload).unwrap();
        assert!(!json_no_tok.contains("external_version_token"));
    }
}
