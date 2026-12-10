// Purpose: Phase 2 Action-Time Preconditions, Conditional Commit Evaluation, and signed `ActionReceipt`.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel; zero I/O, clocks, or RNG).

use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

pub use crate::receipt::KIND_ACTION_RECEIPT;
use crate::receipt::{
    default_privacy_mode, receipt_envelope_hash, signing_preimage, verify_ed25519_payload,
    ReceiptVerification, ATTEST_SCHEMA_VERSION,
};
use crate::verify_types::VerifyStatus;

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
        }
    }

    /// Returns `true` when the action executed (`Committed` or `CommittedUnconditionalWarning`).
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed | Self::CommittedUnconditionalWarning)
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
    pub expected_recorded_at: i64,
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
    pub tenant_id: String,
    pub principal_id: String,
    #[serde(default)]
    pub delegated_subject_id: Option<String>,
    pub action_kind: String,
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

/// Pure deterministic commit-time evaluator closing the read-to-action TOCTOU window.
///
/// Evaluation order:
/// 1. `committed_at_ms > valid_until_ms` -> `AbortedExpired`
/// 2. `acl_rev_now != acl_rev_prepared` -> `AbortedRevokedAcl`
/// 3. `!preconditions_matched` -> `AbortedStalePrecondition`
/// 4. `enforcement == ConditionalWriteSupport::EnforcedCas` -> `Committed`
/// 5. Otherwise (`AdvisoryOnly` or `Unknown`) -> `CommittedUnconditionalWarning`
///    (honest boundary: never claims CAS safety when the downstream target lacks CAS).
pub fn evaluate_action_commit(
    acl_rev_prepared: u64,
    acl_rev_now: u64,
    valid_until_ms: i64,
    committed_at_ms: i64,
    preconditions_matched: bool,
    enforcement: ConditionalWriteSupport,
    external_abort_reason: Option<&str>,
) -> (ActionOutcome, Option<String>) {
    if committed_at_ms > valid_until_ms {
        let reason = format!(
            "action authorization expired: committed_at_ms ({committed_at_ms}) > valid_until_ms ({valid_until_ms})"
        );
        return (ActionOutcome::AbortedExpired, Some(reason));
    }

    if acl_rev_now != acl_rev_prepared {
        let reason = format!(
            "ACL or delegation revision changed between prepare and commit: {acl_rev_prepared} -> {acl_rev_now}"
        );
        return (ActionOutcome::AbortedRevokedAcl, Some(reason));
    }

    if !preconditions_matched {
        let reason = external_abort_reason
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                "one or more action preconditions no longer match current state".to_string()
            });
        return (ActionOutcome::AbortedStalePrecondition, Some(reason));
    }

    if enforcement == ConditionalWriteSupport::EnforcedCas {
        (ActionOutcome::Committed, None)
    } else {
        (ActionOutcome::CommittedUnconditionalWarning, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            tenant_id: "t_acme".to_string(),
            principal_id: "agent_support_1".to_string(),
            delegated_subject_id: Some("cust_418".to_string()),
            action_kind: "billing.issue_credit".to_string(),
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
                expected_recorded_at: 1_700_000_100,
                external_version_token: Some("etag-v4".to_string()),
            }],
            valid_until_ms: 1_765_000_060_000,
            committed_at_ms: 1_765_000_010_000,
            source_enforcement_mode: enforcement,
            outcome,
            external_commit_ref: Some("ledger_tx_9001".to_string()),
            abort_reason,
            prev_receipt_hash: Some("55".repeat(32)),
            privacy_mode: "standard-vpc".to_string(),
        }
    }

    #[test]
    fn evaluate_action_commit_covers_all_five_outcomes_and_precedence() {
        // 1. Clean EnforcedCas commit (exact boundary committed_at_ms == valid_until_ms allowed)
        let (out, reason) = evaluate_action_commit(
            5,
            5,
            1000,
            1000,
            true,
            ConditionalWriteSupport::EnforcedCas,
            None,
        );
        assert_eq!(out, ActionOutcome::Committed);
        assert!(out.is_committed());
        assert_eq!(reason, None);

        // 2. Expired TTL wins even if ACL changed and preconditions failed
        let (out, reason) = evaluate_action_commit(
            5,
            6,
            1000,
            1001,
            false,
            ConditionalWriteSupport::EnforcedCas,
            Some("cas_conflict"),
        );
        assert_eq!(out, ActionOutcome::AbortedExpired);
        assert!(!out.is_committed());
        assert!(reason.unwrap().contains("expired"));

        // 3. Revoked ACL wins over stale precondition
        let (out, reason) = evaluate_action_commit(
            5,
            6,
            1000,
            900,
            false,
            ConditionalWriteSupport::EnforcedCas,
            Some("cas_conflict"),
        );
        assert_eq!(out, ActionOutcome::AbortedRevokedAcl);
        assert!(reason.unwrap().contains("5 -> 6"));

        // 4. Stale precondition propagates external abort reason when supplied
        let (out, reason) = evaluate_action_commit(
            5,
            5,
            1000,
            900,
            false,
            ConditionalWriteSupport::EnforcedCas,
            Some("billing ledger ETag mismatch on cust_418"),
        );
        assert_eq!(out, ActionOutcome::AbortedStalePrecondition);
        assert_eq!(
            reason.as_deref(),
            Some("billing ledger ETag mismatch on cust_418")
        );

        // 4b. Stale precondition falls back to default message when external reason is absent/blank
        let (out, reason) = evaluate_action_commit(
            5,
            5,
            1000,
            900,
            false,
            ConditionalWriteSupport::EnforcedCas,
            Some("   "),
        );
        assert_eq!(out, ActionOutcome::AbortedStalePrecondition);
        assert!(reason.unwrap().contains("preconditions"));

        // 5. Honest boundary: AdvisoryOnly and Unknown never emit Committed
        for mode in [
            ConditionalWriteSupport::AdvisoryOnly,
            ConditionalWriteSupport::Unknown,
        ] {
            let (out, reason) = evaluate_action_commit(5, 5, 1000, 900, true, mode, None);
            assert_eq!(out, ActionOutcome::CommittedUnconditionalWarning);
            assert!(out.is_committed());
            assert_eq!(reason, None);
        }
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
        assert!(json_str.contains("\"enforced_cas\""));
        assert!(json_str.contains("\"committed\""));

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
