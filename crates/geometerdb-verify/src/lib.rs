// Purpose: Public library root for `geometerdb-verify` exporting JCS, Merkle, schema types, offline verifiers, and optional WASM bindings.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

#[cfg(feature = "cli")]
pub mod cli;
pub mod jcs;
pub mod keyring;
pub mod merkle;
pub mod types;
pub mod verify;

#[cfg(feature = "wasm")]
pub mod wasm;

#[cfg(feature = "cli")]
pub use cli::run_cli_with_policy;

pub use jcs::{serialize_to_jcs_bytes, to_jcs_bytes, to_jcs_string, JcsError};
pub use keyring::{key_id_for_pubkey_hex, KeyStatus, TrustedKeyEntry, TrustedKeyRing};
pub use merkle::{compute_memory_snapshot_id, sha256_bytes, sha256_hex, LEAF_DOMAIN, NODE_DOMAIN};
pub use types::{
    ActionOutcome, ActionPrecondition, ActionReceipt, ActionReceiptPayload, ClockSource,
    ConditionalWriteSupport, ContextReceipt, ContextReceiptPayload, ErasureReceipt,
    ErasureReceiptPayload, ReceiptFactEntry, SnapshotManifest, SnapshotManifestPayload,
    TermsAcceptancePayload, TermsAcceptanceReceipt, ValidityScope, VerificationReport,
    VerificationResult, VerifyStatus, ATTEST_DOMAIN_PREFIX, INFINITY_TS, KIND_ACTION_RECEIPT,
    KIND_CONTEXT_RECEIPT, KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN, KIND_SNAPSHOT_MANIFEST,
    KIND_TERMS_ACCEPTANCE, PRIVACY_MODE_STANDARD_VPC, SCHEMA_VERSION,
};
pub use verify::{
    format_verification_result_json, is_sha256_hex, receipt_chain_hash,
    receipt_chain_hash_from_value, signing_preimage, signing_preimage_from_value,
    verify_action_receipt, verify_action_receipt_json, verify_action_receipt_json_with_policy,
    verify_action_receipt_with_context_and_keyring,
    verify_action_receipt_with_context_and_keyring_and_policy,
    verify_action_receipt_with_context_json, verify_action_receipt_with_context_json_with_policy,
    verify_action_receipt_with_pubkey, verify_action_receipt_with_pubkey_and_policy,
    verify_any_json, verify_any_json_with_keyring, verify_any_json_with_keyring_and_policy,
    verify_any_json_with_policy, verify_chain_json, verify_chain_json_with_policy,
    verify_context_receipt_json, verify_context_receipt_json_with_policy,
    verify_erasure_receipt_json, verify_erasure_receipt_json_with_policy,
    verify_snapshot_manifest_json, verify_terms_acceptance_receipt_json, OpenPrivacyModePolicy,
    PrivacyModePolicy,
};
