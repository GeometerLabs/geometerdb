// Purpose: Schema types for `geometer-memory-attest/1` context receipts, action receipts, manifests, erasure attestations, and seven-state verification results.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Canonical attestation schema version string.
pub const SCHEMA_VERSION: &str = "geometer-memory-attest/1";

/// Domain-separated signing preimage prefix (`b"geometer-memory-attest/1\0"`).
pub const ATTEST_DOMAIN_PREFIX: &[u8] = b"geometer-memory-attest/1\0";

/// Payload `kind` for signed context recall receipts.
pub const KIND_CONTEXT_RECEIPT: &str = "context_receipt";

/// Payload `kind` for signed action execution receipts (ADR 0003).
pub const KIND_ACTION_RECEIPT: &str = "action_receipt";

/// Payload `kind` for signed snapshot manifests.
pub const KIND_SNAPSHOT_MANIFEST: &str = "snapshot_manifest";

/// Payload `kind` for signed crypto-shredding erasure receipts.
pub const KIND_ERASURE_RECEIPT: &str = "erasure_receipt";

/// Payload `kind` for signed legal terms acceptance receipts.
pub const KIND_TERMS_ACCEPTANCE: &str = "terms_acceptance";

/// Synthetic result `kind` for verified receipt hash chains.
pub const KIND_RECEIPT_CHAIN: &str = "receipt_chain";

/// Default open-source privacy mode identifier.
pub const PRIVACY_MODE_STANDARD_VPC: &str = "standard-vpc";

/// Open-ended timestamp sentinel representing infinity (`2^53 - 1`, IEEE-754 / RFC 8785 safe integer).
pub const INFINITY_TS: i64 = 9_007_199_254_740_991;

fn default_privacy_mode() -> String {
    PRIVACY_MODE_STANDARD_VPC.to_string()
}

fn default_infinity_ts() -> i64 {
    INFINITY_TS
}

/// Geometer's seven-state formal verification outcome vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// A positive risk or anomaly finding was detected within scope.
    Finding,
    /// Cryptographic or structural verification failed with a concrete counterexample.
    Counterexample,
    /// No issue found within a bounded search space, without a full proof.
    BoundedNonFinding,
    /// All cryptographic signatures, digests, and schema invariants verified for the offline model.
    ProvedForModel,
    /// Insufficient evidence to decide.
    Unknown,
    /// Input refused (unsupported schema/kind, empty chain, or policy refusal).
    Refused,
    /// Malformed input or internal parsing error.
    Error,
}

impl VerifyStatus {
    /// Returns `true` iff the verification succeeded (`proved_for_model`).
    pub fn is_verified(self) -> bool {
        matches!(self, Self::ProvedForModel)
    }

    /// Returns the canonical snake_case wire representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Counterexample => "counterexample",
            Self::BoundedNonFinding => "bounded_non_finding",
            Self::ProvedForModel => "proved_for_model",
            Self::Unknown => "unknown",
            Self::Refused => "refused",
            Self::Error => "error",
        }
    }
}

impl fmt::Display for VerifyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured offline verification report returned by every verifier entry point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub status: VerifyStatus,
    pub kind: String,
    pub receipt_id: Option<String>,
    pub checked_claims: Vec<String>,
    pub failures: Vec<String>,
    pub untested_boundaries: Vec<String>,
}

/// Alias for `VerificationResult` used by `ActionReceipt` verification APIs.
pub type VerificationReport = VerificationResult;

/// Zero-PII fact entry recorded inside a signed `ContextReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptFactEntry {
    pub fact_id: String,
    pub fact_digest: String,
    pub plane: String,
    pub authority_tier: u8,
    pub valid_from: i64,
    pub valid_to: i64,
    pub episode_sha256s: Vec<String>,
    pub ppr_hop_path: Vec<String>,
}

/// Signed payload of a `ContextReceipt` (`kind = "context_receipt"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextReceiptPayload {
    pub schema_version: String,
    pub kind: String,
    pub receipt_id: String,
    pub tenant_id: String,
    pub principal_id: String,
    #[serde(default)]
    pub delegated_subject_id: Option<String>,
    pub as_of: i64,
    pub recorded_as_of: i64,
    pub taxonomy_snapshot_id: String,
    pub memory_snapshot_id: String,
    #[serde(default)]
    pub prev_receipt_hash: Option<String>,
    pub min_authority: u8,
    pub planes: Vec<String>,
    pub facts: Vec<ReceiptFactEntry>,
    pub unverified_proposals: Vec<ReceiptFactEntry>,
    pub query_digest: String,
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_attestation_digest: Option<String>,
}

/// Envelope for an Ed25519-signed `ContextReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextReceipt {
    pub payload: ContextReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Downstream system conditional-write enforcement capability (ADR 0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalWriteSupport {
    EnforcedCas,
    AdvisoryOnly,
    Unknown,
}

/// Temporal validity scope for an action precondition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidityScope {
    CaseTime,
    #[default]
    ExecutionTime,
}

/// Provenance of execution/receipt timestamps recorded on an `ActionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClockSource {
    /// Timestamp generated by the GeometerDB service / host server clock.
    #[default]
    ServerClock,
    /// Execution timestamp attested by a named trusted downstream connector.
    TrustedConnector { connector_id: String },
}

/// Recorded execution outcome of a prepared action (ADR 0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionOutcome {
    Committed,
    AbortedStalePrecondition,
    AbortedRevokedAcl,
    AbortedExpired,
    CommittedUnconditionalWarning,
    AwaitingReconciliation,
}

/// Explicit commit-time fact precondition emitted by `prepare_action` (ADR 0003).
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

/// Signed payload of an `ActionReceipt` (`kind = "action_receipt"`, ADR 0003).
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_source: Option<ClockSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supersedes_receipt_id: Option<String>,
    #[serde(default)]
    pub prev_receipt_hash: Option<String>,
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
}

/// Envelope for an Ed25519-signed `ActionReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceipt {
    pub payload: ActionReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Signed payload of a `SnapshotManifest` (`kind = "snapshot_manifest"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifestPayload {
    pub schema_version: String,
    pub kind: String,
    pub tenant_id: String,
    pub taxonomy_snapshot_id: String,
    pub active_fact_digests: Vec<String>,
    pub memory_snapshot_id: String,
    pub fact_count: u64,
    pub segment_manifest_digest: String,
}

/// Envelope for an Ed25519-signed `SnapshotManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub payload: SnapshotManifestPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Signed payload of an `ErasureReceipt` (`kind = "erasure_receipt"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureReceiptPayload {
    pub schema_version: String,
    pub kind: String,
    pub receipt_id: String,
    pub tenant_id: String,
    pub subject_digest_hmac: String,
    pub request_ref: String,
    pub key_epoch_destroyed: u64,
    pub erased_at: i64,
    pub probe_sql_hits: u64,
    pub probe_bm25_hits: u64,
    pub probe_vector_hits: u64,
    pub probe_ppr_hits: u64,
    pub compaction_completed: bool,
    #[serde(default)]
    pub prev_receipt_hash: Option<String>,
    #[serde(default = "default_privacy_mode")]
    pub privacy_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_attestation_digest: Option<String>,
}

/// Envelope for an Ed25519-signed `ErasureReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureReceipt {
    pub payload: ErasureReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Signed payload of a `TermsAcceptanceReceipt` (`kind = "terms_acceptance"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsAcceptancePayload {
    pub schema_version: String,
    pub kind: String,
    pub receipt_id: String,
    pub tenant_id: String,
    pub workspace: String,
    pub terms_version: String,
    pub terms_sha256: String,
    pub accepted: bool,
    pub accepted_by: String,
    pub accepted_at: String,
    pub recorded_at_unix: i64,
    #[serde(default)]
    pub prev_receipt_hash: Option<String>,
}

/// Envelope for an Ed25519-signed `TermsAcceptanceReceipt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsAcceptanceReceipt {
    pub payload: TermsAcceptancePayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}
