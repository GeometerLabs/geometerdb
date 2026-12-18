// Purpose: Offline Ed25519 signature, action receipt, Merkle snapshot, erasure probe, zero-PII, and hash-chain verification engine.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::collections::HashSet;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use serde_json::Value;

use crate::jcs::{to_jcs_bytes, JcsError};
use crate::keyring::{key_id_for_pubkey_hex, KeyStatus, TrustedKeyRing};
use crate::merkle::{compute_memory_snapshot_id, sha256_hex};
use crate::types::{
    ActionOutcome, ActionPrecondition, ActionReceipt, ClockSource, ConditionalWriteSupport,
    ContextReceipt, ErasureReceipt, ReceiptFactEntry, SnapshotManifest, TermsAcceptanceReceipt,
    VerificationReport, VerificationResult, VerifyStatus, ATTEST_DOMAIN_PREFIX,
    KIND_ACTION_RECEIPT, KIND_CONTEXT_RECEIPT, KIND_ERASURE_RECEIPT, KIND_RECEIPT_CHAIN,
    KIND_SNAPSHOT_MANIFEST, KIND_TERMS_ACCEPTANCE, SCHEMA_VERSION,
};

const VALID_PLANES: &[&str] = &["world", "experience", "observation", "opinion"];
const MAX_AUTHORITY_TIER: u8 = 4;
const MAX_IDENTIFIER_LEN: usize = 256;

/// Serialize a [`VerificationResult`] into compact JSON with an infallible error fallback
/// (shared across WASM and edge entry points).
pub fn format_verification_result_json(result: &VerificationResult) -> String {
    serde_json::to_string(result).unwrap_or_else(|_| {
        format!(
            r#"{{"status":"{}","kind":"unknown","receipt_id":null,"checked_claims":[],"failures":["serialization error"],"untested_boundaries":[]}}"#,
            VerifyStatus::Error.as_str()
        )
    })
}

/// Pluggable privacy-mode validation policy allowing downstream verifier profiles
/// to enforce stricter privacy-mode invariants without duplicating signature,
/// schema, Merkle, erasure, or hash-chain verification logic.
pub trait PrivacyModePolicy {
    /// Validate privacy-mode fields on receipts (`ContextReceipt`, `ErasureReceipt`).
    fn check_receipt_privacy(
        &self,
        privacy_mode: &str,
        privacy_note: Option<&str>,
        sealed_attestation_digest: Option<&str>,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        untested_boundaries: &mut Vec<String>,
    );

    /// Validate `privacy_mode` on an `ActionReceipt`.
    fn check_action_privacy(
        &self,
        privacy_mode: &str,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        untested_boundaries: &mut Vec<String>,
    );
}

/// Default open-source GeometerDB privacy-mode policy: accepts any non-empty
/// lowercase ASCII slug and validates optional SHA-256 `sealed_attestation_digest` values.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenPrivacyModePolicy;

impl PrivacyModePolicy for OpenPrivacyModePolicy {
    fn check_receipt_privacy(
        &self,
        privacy_mode: &str,
        _privacy_note: Option<&str>,
        sealed_attestation_digest: Option<&str>,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        untested_boundaries: &mut Vec<String>,
    ) {
        if is_valid_privacy_mode_slug(privacy_mode) {
            checked_claims.push(format!("privacy_mode_valid({privacy_mode})"));
        } else {
            failures.push(format!(
                "invalid privacy_mode '{privacy_mode}' (expected non-empty lowercase ASCII slug)"
            ));
        }

        if let Some(digest) = sealed_attestation_digest {
            if is_sha256_hex(digest) {
                checked_claims.push("sealed_attestation_digest_valid_sha256_hex".to_string());
                untested_boundaries
                    .push("external_attestation_evidence_not_checked_offline".to_string());
            } else {
                failures.push(
                    "sealed_attestation_digest must be a valid 64-char lowercase hex SHA-256"
                        .to_string(),
                );
            }
        }
    }

    fn check_action_privacy(
        &self,
        privacy_mode: &str,
        checked_claims: &mut Vec<String>,
        failures: &mut Vec<String>,
        _untested_boundaries: &mut Vec<String>,
    ) {
        if is_valid_privacy_mode_slug(privacy_mode) {
            checked_claims.push(format!("privacy_mode_valid({privacy_mode})"));
        } else {
            failures.push(format!(
                "invalid privacy_mode '{privacy_mode}' (expected non-empty lowercase ASCII slug)"
            ));
        }
    }
}

/// Construct the domain-separated signing preimage for any serializable payload:
/// `b"geometer-memory-attest/1\0" || to_jcs_bytes(serde_json::to_value(payload)?)`.
pub fn signing_preimage<T: Serialize>(payload: &T) -> Result<Vec<u8>, JcsError> {
    let val = serde_json::to_value(payload)?;
    signing_preimage_from_value(&val)
}

/// Construct the domain-separated signing preimage directly from a JSON `Value`.
pub fn signing_preimage_from_value(payload: &Value) -> Result<Vec<u8>, JcsError> {
    let jcs = to_jcs_bytes(payload)?;
    let mut preimage = Vec::with_capacity(ATTEST_DOMAIN_PREFIX.len() + jcs.len());
    preimage.extend_from_slice(ATTEST_DOMAIN_PREFIX);
    preimage.extend_from_slice(&jcs);
    Ok(preimage)
}

/// Compute the chain link hash of a receipt: `sha256_hex(to_jcs_bytes(receipt))`.
pub fn receipt_chain_hash<T: Serialize>(receipt: &T) -> Result<String, JcsError> {
    let val = serde_json::to_value(receipt)?;
    receipt_chain_hash_from_value(&val)
}

/// Compute the chain link hash of a receipt JSON `Value`: `sha256_hex(to_jcs_bytes(receipt))`.
pub fn receipt_chain_hash_from_value(receipt: &Value) -> Result<String, JcsError> {
    let jcs = to_jcs_bytes(receipt)?;
    Ok(sha256_hex(&jcs))
}

/// Verify an Ed25519-signed `ContextReceipt` JSON document offline.
pub fn verify_context_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    verify_context_receipt_json_with_policy(json_str, expected_pubkey_hex, &OpenPrivacyModePolicy)
}

/// Verify an Ed25519-signed `ContextReceipt` JSON document offline under a custom [`PrivacyModePolicy`].
pub fn verify_context_receipt_json_with_policy(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_CONTEXT_RECEIPT,
                None,
                format!("malformed JSON: {err}"),
            );
        }
    };
    verify_context_receipt_value(&value, expected_pubkey_hex, policy)
}

/// Verify a typed Ed25519-signed `ActionReceipt` offline, optionally cross-checking
/// its envelope hash and scope bindings against the paired `ContextReceipt`.
pub fn verify_action_receipt(
    receipt: &ActionReceipt,
    expected_context_receipt: Option<&ContextReceipt>,
) -> VerificationReport {
    verify_action_receipt_with_pubkey(receipt, expected_context_receipt, None)
}

/// Verify a typed Ed25519-signed `ActionReceipt` offline with an optional pinned
/// signer public key and optional paired `ContextReceipt`.
pub fn verify_action_receipt_with_pubkey(
    receipt: &ActionReceipt,
    expected_context_receipt: Option<&ContextReceipt>,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    verify_action_receipt_with_pubkey_and_policy(
        receipt,
        expected_context_receipt,
        expected_pubkey_hex,
        &OpenPrivacyModePolicy,
    )
}

/// Verify a typed Ed25519-signed `ActionReceipt` offline under a custom [`PrivacyModePolicy`].
pub fn verify_action_receipt_with_pubkey_and_policy(
    receipt: &ActionReceipt,
    expected_context_receipt: Option<&ContextReceipt>,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationReport {
    let raw_payload = match serde_json::to_value(&receipt.payload) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_ACTION_RECEIPT,
                Some(receipt.payload.receipt_id.clone()),
                format!("failed to serialize action_receipt payload: {err}"),
            );
        }
    };

    let paired_context = match expected_context_receipt {
        Some(ctx) => match receipt_chain_hash(ctx) {
            Ok(hash) => Some((ctx, hash)),
            Err(err) => {
                return error_result(
                    KIND_ACTION_RECEIPT,
                    Some(receipt.payload.receipt_id.clone()),
                    format!("failed to hash paired context_receipt: {err}"),
                );
            }
        },
        None => None,
    };

    verify_action_receipt_core(
        receipt,
        &raw_payload,
        paired_context,
        expected_pubkey_hex,
        Vec::new(),
        policy,
    )
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline.
pub fn verify_action_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    verify_action_receipt_with_context_json(json_str, None, expected_pubkey_hex)
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline under a custom [`PrivacyModePolicy`].
pub fn verify_action_receipt_json_with_policy(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationReport {
    verify_action_receipt_with_context_json_with_policy(json_str, None, expected_pubkey_hex, policy)
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline, optionally
/// cross-checking against a paired `ContextReceipt` JSON document.
pub fn verify_action_receipt_with_context_json(
    action_json_str: &str,
    context_json_str: Option<&str>,
    expected_pubkey_hex: Option<&str>,
) -> VerificationReport {
    verify_action_receipt_with_context_json_with_policy(
        action_json_str,
        context_json_str,
        expected_pubkey_hex,
        &OpenPrivacyModePolicy,
    )
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document offline, optionally
/// cross-checking against a paired `ContextReceipt` JSON document under a custom [`PrivacyModePolicy`].
pub fn verify_action_receipt_with_context_json_with_policy(
    action_json_str: &str,
    context_json_str: Option<&str>,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationReport {
    let action_value: Value = match serde_json::from_str(action_json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_ACTION_RECEIPT,
                None,
                format!("malformed JSON: {err}"),
            );
        }
    };

    let mut extra_failures = Vec::new();
    let paired_owned: Option<(ContextReceipt, String)> = match context_json_str {
        Some(ctx_str) => {
            let ctx_val: Value = match serde_json::from_str(ctx_str) {
                Ok(v) => v,
                Err(err) => {
                    return error_result(
                        KIND_ACTION_RECEIPT,
                        extract_receipt_id(&action_value),
                        format!("malformed paired context_receipt JSON: {err}"),
                    );
                }
            };
            let ctx_receipt: ContextReceipt = match serde_json::from_value(ctx_val.clone()) {
                Ok(r) => r,
                Err(err) => {
                    return error_result(
                        KIND_ACTION_RECEIPT,
                        extract_receipt_id(&action_value),
                        format!("paired context_receipt schema decode error: {err}"),
                    );
                }
            };
            let ctx_res = verify_context_receipt_value(&ctx_val, expected_pubkey_hex, policy);
            if !ctx_res.status.is_verified() {
                for f in ctx_res.failures {
                    extra_failures.push(format!("paired_context_receipt: {f}"));
                }
            }
            let ctx_hash = match receipt_chain_hash_from_value(&ctx_val) {
                Ok(h) => h,
                Err(err) => {
                    return error_result(
                        KIND_ACTION_RECEIPT,
                        extract_receipt_id(&action_value),
                        format!("failed to hash paired context_receipt: {err}"),
                    );
                }
            };
            Some((ctx_receipt, ctx_hash))
        }
        None => None,
    };

    let paired_ref = paired_owned
        .as_ref()
        .map(|(ctx, hash)| (ctx, hash.clone()));
    verify_action_receipt_value(
        &action_value,
        paired_ref,
        expected_pubkey_hex,
        extra_failures,
        policy,
    )
}

/// Verify an Ed25519-signed `SnapshotManifest` JSON document offline,
/// including Merkle root (`compute_memory_snapshot_id`) and `fact_count` recomputation.
pub fn verify_snapshot_manifest_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_SNAPSHOT_MANIFEST,
                None,
                format!("malformed JSON: {err}"),
            );
        }
    };
    verify_snapshot_manifest_value(&value, expected_pubkey_hex)
}

/// Verify an Ed25519-signed `ErasureReceipt` JSON document offline,
/// including all four zero-recall probes and compaction completion.
pub fn verify_erasure_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    verify_erasure_receipt_json_with_policy(json_str, expected_pubkey_hex, &OpenPrivacyModePolicy)
}

/// Verify an Ed25519-signed `ErasureReceipt` JSON document offline under a custom [`PrivacyModePolicy`].
pub fn verify_erasure_receipt_json_with_policy(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_ERASURE_RECEIPT,
                None,
                format!("malformed JSON: {err}"),
            );
        }
    };
    verify_erasure_receipt_value(&value, expected_pubkey_hex, policy)
}

/// Verify an Ed25519-signed `TermsAcceptanceReceipt` JSON document offline.
pub fn verify_terms_acceptance_receipt_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(
                KIND_TERMS_ACCEPTANCE,
                None,
                format!("malformed JSON: {err}"),
            );
        }
    };
    verify_terms_acceptance_receipt_value(&value, expected_pubkey_hex)
}

/// Verify a JSON array of chained receipts offline.
///
/// Verifies every receipt individually AND asserts that for every `i > 0`,
/// `receipt[i].payload.prev_receipt_hash == sha256_hex(to_jcs_bytes(receipt[i - 1]))`.
pub fn verify_chain_json(
    json_array_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    verify_chain_json_with_policy(json_array_str, expected_pubkey_hex, &OpenPrivacyModePolicy)
}

/// Verify a JSON array of chained receipts offline under a custom [`PrivacyModePolicy`].
pub fn verify_chain_json_with_policy(
    json_array_str: &str,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_array_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result(KIND_RECEIPT_CHAIN, None, format!("malformed JSON: {err}"));
        }
    };
    verify_chain_value(&value, expected_pubkey_hex, policy)
}

/// Auto-dispatch verification based on JSON structure:
/// - JSON array -> receipt chain (`verify_chain_json`)
/// - JSON object -> dispatches on `payload.kind` (`context_receipt`, `action_receipt`, `snapshot_manifest`, `erasure_receipt`, `terms_acceptance`)
pub fn verify_any_json(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    verify_any_json_with_policy(json_str, expected_pubkey_hex, &OpenPrivacyModePolicy)
}

/// Auto-dispatch verification under a custom [`PrivacyModePolicy`].
pub fn verify_any_json_with_policy(
    json_str: &str,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let value: Value = match serde_json::from_str(json_str) {
        Ok(v) => v,
        Err(err) => {
            return error_result("unknown", None, format!("malformed JSON: {err}"));
        }
    };
    verify_any_value(&value, expected_pubkey_hex, policy)
}

/// Auto-dispatch verification against a multi-key [`TrustedKeyRing`] (supporting active,
/// rotated retired, and explicitly revoked keys, as well as optional validity windows).
pub fn verify_any_json_with_keyring(
    json_str: &str,
    keyring: &TrustedKeyRing,
) -> VerificationResult {
    verify_any_json_with_keyring_and_policy(json_str, keyring, &OpenPrivacyModePolicy)
}

/// Auto-dispatch verification against a [`TrustedKeyRing`] under a custom [`PrivacyModePolicy`].
pub fn verify_any_json_with_keyring_and_policy(
    json_str: &str,
    keyring: &TrustedKeyRing,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let mut result = verify_any_json_with_policy(json_str, None, policy);
    apply_keyring_to_document_result(&mut result, json_str, keyring);
    result
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document (optionally cross-checking against
/// a paired `ContextReceipt` JSON document) using a multi-key [`TrustedKeyRing`].
///
/// Supports key rotation across paired receipts (for example, when the context receipt was signed
/// by a `retired` key and the action receipt was signed by the current `active` key).
pub fn verify_action_receipt_with_context_and_keyring(
    action_json: &str,
    context_json: Option<&str>,
    keyring: &TrustedKeyRing,
) -> VerificationResult {
    verify_action_receipt_with_context_and_keyring_and_policy(
        action_json,
        context_json,
        keyring,
        &OpenPrivacyModePolicy,
    )
}

/// Verify an Ed25519-signed `ActionReceipt` JSON document (optionally cross-checking against
/// a paired `ContextReceipt` JSON document) using a [`TrustedKeyRing`] and custom
/// [`PrivacyModePolicy`].
pub fn verify_action_receipt_with_context_and_keyring_and_policy(
    action_json: &str,
    context_json: Option<&str>,
    keyring: &TrustedKeyRing,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let mut result =
        verify_action_receipt_with_context_json_with_policy(action_json, context_json, None, policy);
    if matches!(result.status, VerifyStatus::Error | VerifyStatus::Refused) {
        return result;
    }

    let mut signers = Vec::new();
    if let Ok(action_val) = serde_json::from_str::<Value>(action_json) {
        extract_signers_from_object(&action_val, None, &mut signers);
    }
    if let Some(ctx_str) = context_json {
        if let Ok(ctx_val) = serde_json::from_str::<Value>(ctx_str) {
            extract_signers_from_object(&ctx_val, Some("paired_context_receipt"), &mut signers);
        }
    }

    apply_keyring_to_signers(&mut result, &signers, keyring);
    result
}

struct ExtractedSigner {
    label: Option<String>,
    pubkey_hex: String,
    timestamp: Option<(&'static str, i64)>,
}

pub(crate) fn apply_keyring_to_document_result(
    result: &mut VerificationResult,
    json_str: &str,
    keyring: &TrustedKeyRing,
) {
    if matches!(result.status, VerifyStatus::Error | VerifyStatus::Refused) {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(json_str) else {
        return;
    };
    let mut signers = Vec::new();
    match &value {
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let label = format!("chain[{idx}]");
                extract_signers_from_object(item, Some(label.as_str()), &mut signers);
            }
        }
        Value::Object(_) => {
            extract_signers_from_object(&value, None, &mut signers);
        }
        _ => {}
    }
    apply_keyring_to_signers(result, &signers, keyring);
}

fn extract_signers_from_object(
    obj: &Value,
    label: Option<&str>,
    out: &mut Vec<ExtractedSigner>,
) {
    if let Some(pk) = obj.get("signer_public_key_hex").and_then(Value::as_str) {
        out.push(ExtractedSigner {
            label: label.map(ToOwned::to_owned),
            pubkey_hex: pk.to_owned(),
            timestamp: extract_receipt_timestamp_ms(obj),
        });
    }
}

fn extract_receipt_timestamp_ms(doc: &Value) -> Option<(&'static str, i64)> {
    let payload = doc.get("payload")?;
    for field in ["committed_at_ms", "recorded_as_of", "erased_at"] {
        if let Some(ts) = payload.get(field).and_then(Value::as_i64) {
            return Some((field, ts));
        }
    }
    None
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn apply_keyring_to_signers(
    result: &mut VerificationResult,
    signers: &[ExtractedSigner],
    keyring: &TrustedKeyRing,
) {
    // Caller supplied a keyring snapshot, so key pinning and snapshot revocation checks ran.
    result
        .untested_boundaries
        .retain(|b| b != "signer_public_key_not_pinned_by_caller");
    if let Some(pos) = result
        .untested_boundaries
        .iter()
        .position(|b| b == "signer_key_revocation_not_checked_offline")
    {
        result.untested_boundaries[pos] =
            "keyring_checked_against_supplied_snapshot".to_string();
    } else {
        push_unique(
            &mut result.untested_boundaries,
            "keyring_checked_against_supplied_snapshot".to_string(),
        );
    }

    if !keyring.keys.is_empty() {
        if let Err(err) = keyring.validate() {
            result.failures.push(format!("invalid trusted keyring: {err}"));
            result.status = VerifyStatus::Counterexample;
            return;
        }
    }

    if signers.is_empty() && result.status.is_verified() {
        result
            .failures
            .push("no signer_public_key_hex found for trusted keyring verification".to_string());
        result.status = VerifyStatus::Counterexample;
        return;
    }

    for signer in signers {
        let prefix = signer
            .label
            .as_deref()
            .map(|l| format!("{l}: "))
            .unwrap_or_default();
        let pk_norm = signer.pubkey_hex.to_ascii_lowercase();
        let kid = match key_id_for_pubkey_hex(&pk_norm) {
            Ok(k) => k,
            Err(err) => {
                result.failures.push(format!(
                    "{prefix}invalid signer_public_key_hex for keyring check: {err}"
                ));
                result.status = VerifyStatus::Counterexample;
                continue;
            }
        };

        match keyring.lookup(&pk_norm) {
            Some(entry) => match entry.status {
                KeyStatus::Active | KeyStatus::Retired => {
                    push_unique(&mut result.checked_claims, format!("signer_key_id({kid})"));
                    push_unique(
                        &mut result.checked_claims,
                        format!("keyring_key_trusted({kid}:{})", entry.status.as_str()),
                    );

                    if let Some((ts_field, ts)) = signer.timestamp {
                        let mut window_ok = true;
                        if let Some(not_before) = entry.not_before_ms {
                            if ts < not_before {
                                result.failures.push(format!(
                                    "{prefix}signer key {kid} ({pk_norm}) not yet valid at {ts_field}={ts} (not_before_ms={not_before})"
                                ));
                                result.status = VerifyStatus::Counterexample;
                                window_ok = false;
                            }
                        }
                        if let Some(not_after) = entry.not_after_ms {
                            if ts > not_after {
                                result.failures.push(format!(
                                    "{prefix}signer key {kid} ({pk_norm}) expired at {ts_field}={ts} (not_after_ms={not_after})"
                                ));
                                result.status = VerifyStatus::Counterexample;
                                window_ok = false;
                            }
                        }
                        if window_ok
                            && (entry.not_before_ms.is_some() || entry.not_after_ms.is_some())
                        {
                            push_unique(
                                &mut result.checked_claims,
                                format!("keyring_key_validity_window_ok({kid})"),
                            );
                        }
                    }
                }
                KeyStatus::Revoked => {
                    result.failures.push(format!(
                        "{prefix}signer key {kid} ({pk_norm}) is REVOKED in supplied keyring"
                    ));
                    result.status = VerifyStatus::Counterexample;
                }
            },
            None => {
                result.failures.push(format!(
                    "{prefix}signer key {kid} ({pk_norm}) is not present in supplied trusted keyring"
                ));
                result.status = VerifyStatus::Counterexample;
            }
        }
    }
}

fn verify_any_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    match value {
        Value::Array(_) => verify_chain_value(value, expected_pubkey_hex, policy),
        Value::Object(_) => {
            let kind = value
                .get("payload")
                .and_then(|p| p.get("kind"))
                .and_then(Value::as_str);
            match kind {
                Some(KIND_CONTEXT_RECEIPT) => {
                    verify_context_receipt_value(value, expected_pubkey_hex, policy)
                }
                Some(KIND_ACTION_RECEIPT) => verify_action_receipt_value(
                    value,
                    None,
                    expected_pubkey_hex,
                    Vec::new(),
                    policy,
                ),
                Some(KIND_SNAPSHOT_MANIFEST) => {
                    verify_snapshot_manifest_value(value, expected_pubkey_hex)
                }
                Some(KIND_ERASURE_RECEIPT) => {
                    verify_erasure_receipt_value(value, expected_pubkey_hex, policy)
                }
                Some(KIND_TERMS_ACCEPTANCE) => {
                    verify_terms_acceptance_receipt_value(value, expected_pubkey_hex)
                }
                Some(other) => VerificationResult {
                    status: VerifyStatus::Refused,
                    kind: other.to_string(),
                    receipt_id: extract_receipt_id(value),
                    checked_claims: Vec::new(),
                    failures: vec![format!("unsupported attestation kind: {other}")],
                    untested_boundaries: base_untested_boundaries(expected_pubkey_hex),
                },
                None => error_result(
                    "unknown",
                    extract_receipt_id(value),
                    "missing string field payload.kind".to_string(),
                ),
            }
        }
        _ => error_result(
            "unknown",
            None,
            "expected JSON object or JSON array of receipts".to_string(),
        ),
    }
}

fn verify_context_receipt_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let raw_payload = match value.get("payload") {
        Some(p) if p.is_object() => p,
        _ => {
            return error_result(
                KIND_CONTEXT_RECEIPT,
                extract_receipt_id(value),
                "missing or non-object payload field".to_string(),
            );
        }
    };

    let receipt: ContextReceipt = match serde_json::from_value(value.clone()) {
        Ok(r) => r,
        Err(err) => {
            return error_result(
                KIND_CONTEXT_RECEIPT,
                extract_receipt_id(value),
                format!("context_receipt schema decode error: {err}"),
            );
        }
    };

    let mut checked_claims = Vec::new();
    let mut failures = Vec::new();
    let mut untested_boundaries = base_untested_boundaries(expected_pubkey_hex);
    untested_boundaries.push("external_llm_prompt_inputs_outside_geometerdb_not_checked".to_string());
    let p = &receipt.payload;

    // 1. Schema version & kind checks
    check_schema_and_kind(
        &p.schema_version,
        &p.kind,
        KIND_CONTEXT_RECEIPT,
        &mut checked_claims,
        &mut failures,
    );

    // 2. Cryptographic Ed25519 signature over domain-separated JCS payload
    verify_ed25519_signature(
        raw_payload,
        &receipt.signer_public_key_hex,
        &receipt.signature_hex,
        expected_pubkey_hex,
        &mut checked_claims,
        &mut failures,
    );

    // 3. Digest & structural checks
    check_sha256_field(
        "taxonomy_snapshot_id",
        &p.taxonomy_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    check_sha256_field(
        "memory_snapshot_id",
        &p.memory_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    check_sha256_field(
        "query_digest",
        &p.query_digest,
        &mut checked_claims,
        &mut failures,
    );
    if let Some(ref prev) = p.prev_receipt_hash {
        check_sha256_field(
            "prev_receipt_hash",
            prev,
            &mut checked_claims,
            &mut failures,
        );
    }

    if p.min_authority > MAX_AUTHORITY_TIER {
        failures.push(format!(
            "min_authority {} exceeds maximum tier {MAX_AUTHORITY_TIER}",
            p.min_authority
        ));
    } else {
        checked_claims.push("min_authority_within_5_tier_lattice".to_string());
    }

    if p.planes.is_empty() {
        failures.push("planes list must not be empty".to_string());
    } else {
        let mut all_planes_valid = true;
        for plane in &p.planes {
            if !VALID_PLANES.contains(&plane.as_str()) {
                failures.push(format!("invalid epistemic plane in planes: {plane}"));
                all_planes_valid = false;
            }
        }
        if all_planes_valid {
            checked_claims.push("requested_planes_valid".to_string());
        }
    }

    // 4. Fact entries and unverified proposals
    let mut all_facts_ok = true;
    for (idx, fact) in p.facts.iter().enumerate() {
        if !validate_fact_entry(
            &format!("facts[{idx}]"),
            fact,
            Some((p.min_authority, &p.planes, p.as_of)),
            &mut failures,
        ) {
            all_facts_ok = false;
        }
    }
    if all_facts_ok {
        checked_claims.push(format!("facts_entries_valid(count={})", p.facts.len()));
    }

    let mut all_proposals_ok = true;
    for (idx, proposal) in p.unverified_proposals.iter().enumerate() {
        if !validate_fact_entry(
            &format!("unverified_proposals[{idx}]"),
            proposal,
            None,
            &mut failures,
        ) {
            all_proposals_ok = false;
        }
    }
    if all_proposals_ok {
        checked_claims.push(format!(
            "unverified_proposals_valid(count={})",
            p.unverified_proposals.len()
        ));
    }

    // 5. Privacy mode invariants
    check_privacy_mode_fields(
        policy,
        &p.privacy_mode,
        p.privacy_note.as_deref(),
        p.sealed_attestation_digest.as_deref(),
        &mut checked_claims,
        &mut failures,
        &mut untested_boundaries,
    );

    // 6. Zero raw-PII sanity checks on identifier fields
    let pii_failures_before = failures.len();
    check_no_raw_pii("receipt_id", &p.receipt_id, &mut failures);
    check_no_raw_pii("tenant_id", &p.tenant_id, &mut failures);
    check_no_raw_pii("principal_id", &p.principal_id, &mut failures);
    if let Some(ref sub) = p.delegated_subject_id {
        check_no_raw_pii("delegated_subject_id", sub, &mut failures);
    }
    if failures.len() == pii_failures_before {
        checked_claims.push("zero_raw_pii_sanity_passed".to_string());
    }

    finalize_result(
        KIND_CONTEXT_RECEIPT,
        Some(p.receipt_id.clone()),
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn verify_action_receipt_value(
    value: &Value,
    paired_context: Option<(&ContextReceipt, String)>,
    expected_pubkey_hex: Option<&str>,
    extra_failures: Vec<String>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationReport {
    let raw_payload = match value.get("payload") {
        Some(p) if p.is_object() => p,
        _ => {
            return error_result(
                KIND_ACTION_RECEIPT,
                extract_receipt_id(value),
                "missing or non-object payload field".to_string(),
            );
        }
    };

    let receipt: ActionReceipt = match serde_json::from_value(value.clone()) {
        Ok(r) => r,
        Err(err) => {
            return error_result(
                KIND_ACTION_RECEIPT,
                extract_receipt_id(value),
                format!("action_receipt schema decode error: {err}"),
            );
        }
    };

    verify_action_receipt_core(
        &receipt,
        raw_payload,
        paired_context,
        expected_pubkey_hex,
        extra_failures,
        policy,
    )
}

fn verify_action_receipt_core(
    receipt: &ActionReceipt,
    raw_payload: &Value,
    paired_context: Option<(&ContextReceipt, String)>,
    expected_pubkey_hex: Option<&str>,
    extra_failures: Vec<String>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationReport {
    let p = &receipt.payload;
    let mut checked_claims = Vec::new();
    let mut failures = extra_failures;
    let mut untested_boundaries = base_untested_boundaries(expected_pubkey_hex);
    untested_boundaries
        .push("external_llm_prompt_inputs_outside_geometerdb_not_checked".to_string());

    // 1. Schema version & kind checks
    check_schema_and_kind(
        &p.schema_version,
        &p.kind,
        KIND_ACTION_RECEIPT,
        &mut checked_claims,
        &mut failures,
    );

    // 2. Cryptographic Ed25519 signature over domain-separated JCS payload
    verify_ed25519_signature(
        raw_payload,
        &receipt.signer_public_key_hex,
        &receipt.signature_hex,
        expected_pubkey_hex,
        &mut checked_claims,
        &mut failures,
    );

    // 3. Required identifiers & SHA-256 digests
    if p.receipt_id.trim().is_empty() {
        failures.push("receipt_id must not be empty".to_string());
    }
    if p.tenant_id.trim().is_empty() {
        failures.push("tenant_id must not be empty".to_string());
    }
    if p.principal_id.trim().is_empty() {
        failures.push("principal_id must not be empty".to_string());
    }
    if p.action_kind.trim().is_empty() {
        failures.push("action_kind must not be empty".to_string());
    } else {
        checked_claims.push("action_kind_present".to_string());
    }
    if p.context_receipt_id.trim().is_empty() {
        failures.push("context_receipt_id must not be empty".to_string());
    } else {
        checked_claims.push("context_receipt_id_present".to_string());
    }
    if p.context_receipt_hash.trim().is_empty() {
        failures.push("context_receipt_hash must not be empty".to_string());
    } else {
        check_sha256_field(
            "context_receipt_hash",
            &p.context_receipt_hash,
            &mut checked_claims,
            &mut failures,
        );
    }

    check_sha256_field(
        "taxonomy_snapshot_id",
        &p.taxonomy_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    check_sha256_field(
        "memory_snapshot_id",
        &p.memory_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    if let Some(ref prev) = p.prev_receipt_hash {
        check_sha256_field(
            "prev_receipt_hash",
            prev,
            &mut checked_claims,
            &mut failures,
        );
    }
    if let Some(ref digest) = p.args_digest {
        check_sha256_field("args_digest", digest, &mut checked_claims, &mut failures);
    }

    // 4. Consistency between outcome, source_enforcement_mode, ACL revisions, and TTL
    const MAX_ACTION_CLOCK_SKEW_MS: i64 = 300_000;
    let is_reconciliation_resolution = p.supersedes_receipt_id.is_some();
    let mut any_pii_failure = false;

    let consistency_failures_before = failures.len();
    if p.outcome == ActionOutcome::Committed
        && p.source_enforcement_mode != ConditionalWriteSupport::EnforcedCas
    {
        failures.push(format!(
            "outcome 'committed' requires source_enforcement_mode 'enforced_cas', got '{}'; unconditional targets must record 'committed_unconditional_warning'",
            enforcement_mode_str(p.source_enforcement_mode)
        ));
    }
    if p.outcome == ActionOutcome::CommittedUnconditionalWarning
        && p.source_enforcement_mode == ConditionalWriteSupport::EnforcedCas
    {
        failures.push(
            "outcome 'committed_unconditional_warning' is inconsistent with source_enforcement_mode 'enforced_cas'"
                .to_string(),
        );
    }
    if !is_reconciliation_resolution && p.acl_revision_committed < p.acl_revision_prepared {
        failures.push(format!(
            "non-monotonic acl_revision: committed ({}) < prepared ({})",
            p.acl_revision_committed, p.acl_revision_prepared
        ));
    }
    if !is_reconciliation_resolution
        && p.outcome == ActionOutcome::Committed
        && p.committed_at_ms > p.valid_until_ms
    {
        failures.push(format!(
            "outcome 'committed' exceeds preparation TTL: committed_at_ms ({}) > valid_until_ms ({})",
            p.committed_at_ms, p.valid_until_ms
        ));
    }
    if failures.len() == consistency_failures_before {
        checked_claims.push("outcome_and_enforcement_mode_consistent".to_string());
    }

    // 4b. Optional clock metadata validation (`received_at_ms`, `executed_at_ms`, `clock_source`)
    let has_clock_metadata =
        p.received_at_ms.is_some() || p.executed_at_ms.is_some() || p.clock_source.is_some();
    if has_clock_metadata {
        let clock_failures_before = failures.len();
        if let Some(received_at_ms) = p.received_at_ms {
            if received_at_ms < 0 {
                failures.push(format!(
                    "received_at_ms must be non-negative, got {received_at_ms}"
                ));
            }
        }
        if let Some(executed_at_ms) = p.executed_at_ms {
            if executed_at_ms < 0 {
                failures.push(format!(
                    "executed_at_ms must be non-negative, got {executed_at_ms}"
                ));
            }
        }
        if let (Some(received_at_ms), Some(executed_at_ms)) = (p.received_at_ms, p.executed_at_ms) {
            if executed_at_ms > received_at_ms.saturating_add(MAX_ACTION_CLOCK_SKEW_MS) {
                failures.push(format!(
                    "executed_at_ms ({executed_at_ms}) exceeds received_at_ms ({received_at_ms}) by more than {MAX_ACTION_CLOCK_SKEW_MS}ms"
                ));
            }
        }
        if let Some(ref source) = p.clock_source {
            match source {
                ClockSource::ServerClock => {}
                ClockSource::TrustedConnector { connector_id } => {
                    if connector_id.trim().is_empty() {
                        failures.push("clock_source.connector_id must not be empty".to_string());
                    } else {
                        let pii_before = failures.len();
                        check_no_raw_pii("clock_source.connector_id", connector_id, &mut failures);
                        if failures.len() > pii_before {
                            any_pii_failure = true;
                        }
                    }
                    untested_boundaries
                        .push("trusted_connector_clock_attestation_not_verified_offline".to_string());
                }
            }
        }
        if failures.len() == clock_failures_before {
            checked_claims.push("action_clock_metadata_valid".to_string());
        }
    }

    // 4c. Optional reconciliation resolution linkage (`supersedes_receipt_id`)
    if let Some(ref orig_id) = p.supersedes_receipt_id {
        let sup_failures_before = failures.len();
        if orig_id.trim().is_empty() {
            failures.push("supersedes_receipt_id must not be empty".to_string());
        } else {
            if orig_id == &p.receipt_id {
                failures.push(format!(
                    "supersedes_receipt_id ('{orig_id}') must not equal receipt_id"
                ));
            }
            let pii_before = failures.len();
            check_no_raw_pii("supersedes_receipt_id", orig_id, &mut failures);
            if failures.len() > pii_before {
                any_pii_failure = true;
            }
        }
        if failures.len() == sup_failures_before {
            checked_claims.push("reconciliation_resolution_supersedes_initial_receipt".to_string());
        }
    }

    // Explicit boundary notice whenever downstream CAS was not enforced.
    if p.source_enforcement_mode != ConditionalWriteSupport::EnforcedCas
        || p.outcome == ActionOutcome::CommittedUnconditionalWarning
    {
        untested_boundaries
            .push("downstream_system_lacks_enforced_cas_unconditional_write_boundary".to_string());
    }

    // Explicit boundary notice whenever external outcome awaits reconciliation.
    if p.outcome == ActionOutcome::AwaitingReconciliation {
        untested_boundaries.push("action_outcome_awaiting_external_reconciliation".to_string());
    }

    // 5. Action preconditions validation
    let mut all_preconditions_ok = true;
    for (idx, pre) in p.preconditions.iter().enumerate() {
        if !validate_action_precondition(&format!("preconditions[{idx}]"), pre, &mut failures) {
            all_preconditions_ok = false;
        }
    }
    if all_preconditions_ok {
        checked_claims.push(format!(
            "action_preconditions_valid(count={})",
            p.preconditions.len()
        ));
    }

    // 6. Privacy mode check
    policy.check_action_privacy(
        &p.privacy_mode,
        &mut checked_claims,
        &mut failures,
        &mut untested_boundaries,
    );

    // 7. Paired ContextReceipt cross-check (if supplied)
    if let Some((expected_ctx, expected_hash)) = paired_context {
        if p.context_receipt_hash != expected_hash {
            failures.push(format!(
                "context_receipt_hash mismatch: action receipt declares '{}', paired context_receipt hash is '{expected_hash}'",
                p.context_receipt_hash
            ));
        } else {
            checked_claims.push("context_receipt_hash_matches_paired_context".to_string());
        }

        if p.context_receipt_id != expected_ctx.payload.receipt_id {
            failures.push(format!(
                "context_receipt_id mismatch: action receipt declares '{}', paired context_receipt has '{}'",
                p.context_receipt_id, expected_ctx.payload.receipt_id
            ));
        } else {
            checked_claims.push("context_receipt_id_matches_paired_context".to_string());
        }

        if p.tenant_id != expected_ctx.payload.tenant_id {
            failures.push(format!(
                "tenant_id mismatch with paired context_receipt: action='{}', context='{}'",
                p.tenant_id, expected_ctx.payload.tenant_id
            ));
        } else {
            checked_claims.push("tenant_id_matches_paired_context".to_string());
        }

        if p.principal_id != expected_ctx.payload.principal_id {
            failures.push(format!(
                "principal_id mismatch with paired context_receipt: action='{}', context='{}'",
                p.principal_id, expected_ctx.payload.principal_id
            ));
        } else {
            checked_claims.push("principal_id_matches_paired_context".to_string());
        }

        if p.delegated_subject_id != expected_ctx.payload.delegated_subject_id {
            failures.push(format!(
                "delegated_subject_id mismatch with paired context_receipt: action={:?}, context={:?}",
                p.delegated_subject_id, expected_ctx.payload.delegated_subject_id
            ));
        } else {
            checked_claims.push("delegated_subject_id_matches_paired_context".to_string());
        }

        if p.taxonomy_snapshot_id != expected_ctx.payload.taxonomy_snapshot_id {
            failures.push(format!(
                "taxonomy_snapshot_id mismatch with paired context_receipt: action='{}', context='{}'",
                p.taxonomy_snapshot_id, expected_ctx.payload.taxonomy_snapshot_id
            ));
        } else {
            checked_claims.push("taxonomy_snapshot_id_matches_paired_context".to_string());
        }
    } else {
        untested_boundaries.push("paired_context_receipt_not_supplied_for_cross_check".to_string());
    }

    // 8. Zero raw-PII sanity checks on identifier fields
    let pii_failures_before = failures.len();
    check_no_raw_pii("receipt_id", &p.receipt_id, &mut failures);
    check_no_raw_pii("tenant_id", &p.tenant_id, &mut failures);
    check_no_raw_pii("principal_id", &p.principal_id, &mut failures);
    if let Some(ref sub) = p.delegated_subject_id {
        check_no_raw_pii("delegated_subject_id", sub, &mut failures);
    }
    check_no_raw_pii("action_kind", &p.action_kind, &mut failures);
    check_no_raw_pii("context_receipt_id", &p.context_receipt_id, &mut failures);
    for (idx, ent) in p.target_entity_ids.iter().enumerate() {
        check_no_raw_pii(&format!("target_entity_ids[{idx}]"), ent, &mut failures);
    }
    if let Some(ref ext_ref) = p.external_commit_ref {
        check_no_raw_pii("external_commit_ref", ext_ref, &mut failures);
    }
    if let Some(ref prep_id) = p.prepared_action_id {
        check_no_raw_pii("prepared_action_id", prep_id, &mut failures);
    }
    if let Some(ref reason) = p.abort_reason {
        check_no_raw_pii("abort_reason", reason, &mut failures);
    }
    if let Some(ref rec_note) = p.reconciliation_note {
        check_no_raw_pii("reconciliation_note", rec_note, &mut failures);
    }
    if !any_pii_failure && failures.len() == pii_failures_before {
        checked_claims.push("zero_raw_pii_sanity_passed".to_string());
    }

    finalize_result(
        KIND_ACTION_RECEIPT,
        Some(p.receipt_id.clone()),
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn validate_action_precondition(
    prefix: &str,
    pre: &ActionPrecondition,
    failures: &mut Vec<String>,
) -> bool {
    let before = failures.len();

    if pre.fact_id.trim().is_empty() {
        failures.push(format!("{prefix}.fact_id must not be empty"));
    } else {
        check_no_raw_pii(&format!("{prefix}.fact_id"), &pre.fact_id, failures);
    }

    if !is_sha256_hex(&pre.fact_digest) {
        failures.push(format!(
            "{prefix}.fact_digest is not a valid 64-char lowercase SHA-256 hex digest"
        ));
    }

    if pre.entity_id.trim().is_empty() {
        failures.push(format!("{prefix}.entity_id must not be empty"));
    } else {
        check_no_raw_pii(&format!("{prefix}.entity_id"), &pre.entity_id, failures);
    }

    if pre.predicate.trim().is_empty() {
        failures.push(format!("{prefix}.predicate must not be empty"));
    } else {
        check_no_raw_pii(&format!("{prefix}.predicate"), &pre.predicate, failures);
    }

    if pre.expected_valid_from >= pre.expected_valid_to {
        failures.push(format!(
            "{prefix} invalid bitemporal window: expected_valid_from ({}) >= expected_valid_to ({})",
            pre.expected_valid_from, pre.expected_valid_to
        ));
    }

    if let Some(ref token) = pre.external_version_token {
        check_no_raw_pii(
            &format!("{prefix}.external_version_token"),
            token,
            failures,
        );
    }

    failures.len() == before
}

fn enforcement_mode_str(mode: ConditionalWriteSupport) -> &'static str {
    match mode {
        ConditionalWriteSupport::EnforcedCas => "enforced_cas",
        ConditionalWriteSupport::AdvisoryOnly => "advisory_only",
        ConditionalWriteSupport::Unknown => "unknown",
    }
}

fn verify_snapshot_manifest_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    let raw_payload = match value.get("payload") {
        Some(p) if p.is_object() => p,
        _ => {
            return error_result(
                KIND_SNAPSHOT_MANIFEST,
                None,
                "missing or non-object payload field".to_string(),
            );
        }
    };

    let manifest: SnapshotManifest = match serde_json::from_value(value.clone()) {
        Ok(m) => m,
        Err(err) => {
            return error_result(
                KIND_SNAPSHOT_MANIFEST,
                None,
                format!("snapshot_manifest schema decode error: {err}"),
            );
        }
    };

    let mut checked_claims = Vec::new();
    let mut failures = Vec::new();
    let untested_boundaries = base_untested_boundaries(expected_pubkey_hex);
    let p = &manifest.payload;

    // 1. Schema version & kind
    check_schema_and_kind(
        &p.schema_version,
        &p.kind,
        KIND_SNAPSHOT_MANIFEST,
        &mut checked_claims,
        &mut failures,
    );

    // 2. Cryptographic Ed25519 signature
    verify_ed25519_signature(
        raw_payload,
        &manifest.signer_public_key_hex,
        &manifest.signature_hex,
        expected_pubkey_hex,
        &mut checked_claims,
        &mut failures,
    );

    // 3. Digests
    check_sha256_field(
        "taxonomy_snapshot_id",
        &p.taxonomy_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    check_sha256_field(
        "memory_snapshot_id",
        &p.memory_snapshot_id,
        &mut checked_claims,
        &mut failures,
    );
    check_sha256_field(
        "segment_manifest_digest",
        &p.segment_manifest_digest,
        &mut checked_claims,
        &mut failures,
    );

    let mut digests_ok = true;
    let mut unique_digests = HashSet::with_capacity(p.active_fact_digests.len());
    for (idx, digest) in p.active_fact_digests.iter().enumerate() {
        if !is_sha256_hex(digest) {
            failures.push(format!(
                "active_fact_digests[{idx}] is not a valid 64-char lowercase SHA-256 hex digest"
            ));
            digests_ok = false;
        }
        if !unique_digests.insert(digest.as_str()) {
            failures.push(format!("active_fact_digests[{idx}] is a duplicate digest"));
            digests_ok = false;
        }
    }
    if digests_ok {
        checked_claims.push(format!(
            "active_fact_digests_valid_unique(count={})",
            p.active_fact_digests.len()
        ));
    }

    // 4. Fact count check
    let actual_count = p.active_fact_digests.len() as u64;
    if p.fact_count != actual_count {
        failures.push(format!(
            "fact_count mismatch: payload declares {}, active_fact_digests has {actual_count}",
            p.fact_count
        ));
    } else {
        checked_claims.push(format!("fact_count_matches({actual_count})"));
    }

    // 5. Recompute Merkle root `memory_snapshot_id`
    let recomputed = compute_memory_snapshot_id(&p.taxonomy_snapshot_id, &p.active_fact_digests);
    if recomputed != p.memory_snapshot_id {
        failures.push(format!(
            "memory_snapshot_id Merkle root mismatch: expected {recomputed}, got {}",
            p.memory_snapshot_id
        ));
    } else {
        checked_claims.push("memory_snapshot_id_merkle_root_matches".to_string());
    }

    // 6. Zero raw-PII sanity check
    let pii_before = failures.len();
    check_no_raw_pii("tenant_id", &p.tenant_id, &mut failures);
    if failures.len() == pii_before {
        checked_claims.push("zero_raw_pii_sanity_passed".to_string());
    }

    finalize_result(
        KIND_SNAPSHOT_MANIFEST,
        Some(p.memory_snapshot_id.clone()),
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn verify_erasure_receipt_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let raw_payload = match value.get("payload") {
        Some(p) if p.is_object() => p,
        _ => {
            return error_result(
                KIND_ERASURE_RECEIPT,
                extract_receipt_id(value),
                "missing or non-object payload field".to_string(),
            );
        }
    };

    let receipt: ErasureReceipt = match serde_json::from_value(value.clone()) {
        Ok(r) => r,
        Err(err) => {
            return error_result(
                KIND_ERASURE_RECEIPT,
                extract_receipt_id(value),
                format!("erasure_receipt schema decode error: {err}"),
            );
        }
    };

    let mut checked_claims = Vec::new();
    let mut failures = Vec::new();
    let mut untested_boundaries = base_untested_boundaries(expected_pubkey_hex);
    let p = &receipt.payload;

    // 1. Schema version & kind
    check_schema_and_kind(
        &p.schema_version,
        &p.kind,
        KIND_ERASURE_RECEIPT,
        &mut checked_claims,
        &mut failures,
    );

    // 2. Cryptographic Ed25519 signature
    verify_ed25519_signature(
        raw_payload,
        &receipt.signer_public_key_hex,
        &receipt.signature_hex,
        expected_pubkey_hex,
        &mut checked_claims,
        &mut failures,
    );

    // 3. Digests
    check_sha256_field(
        "subject_digest_hmac",
        &p.subject_digest_hmac,
        &mut checked_claims,
        &mut failures,
    );
    if let Some(ref prev) = p.prev_receipt_hash {
        check_sha256_field(
            "prev_receipt_hash",
            prev,
            &mut checked_claims,
            &mut failures,
        );
    }

    // 4. 4-path zero-recall probe + compaction completion
    if p.probe_sql_hits != 0 {
        failures.push(format!(
            "probe_sql_hits must be 0, got {}",
            p.probe_sql_hits
        ));
    } else {
        checked_claims.push("probe_sql_hits_zero".to_string());
    }
    if p.probe_bm25_hits != 0 {
        failures.push(format!(
            "probe_bm25_hits must be 0, got {}",
            p.probe_bm25_hits
        ));
    } else {
        checked_claims.push("probe_bm25_hits_zero".to_string());
    }
    if p.probe_vector_hits != 0 {
        failures.push(format!(
            "probe_vector_hits must be 0, got {}",
            p.probe_vector_hits
        ));
    } else {
        checked_claims.push("probe_vector_hits_zero".to_string());
    }
    if p.probe_ppr_hits != 0 {
        failures.push(format!(
            "probe_ppr_hits must be 0, got {}",
            p.probe_ppr_hits
        ));
    } else {
        checked_claims.push("probe_ppr_hits_zero".to_string());
    }
    if !p.compaction_completed {
        failures.push("compaction_completed must be true".to_string());
    } else {
        checked_claims.push("compaction_completed_true".to_string());
    }

    // 5. Privacy mode invariants
    check_privacy_mode_fields(
        policy,
        &p.privacy_mode,
        p.privacy_note.as_deref(),
        p.sealed_attestation_digest.as_deref(),
        &mut checked_claims,
        &mut failures,
        &mut untested_boundaries,
    );

    // 6. Zero raw-PII sanity checks
    let pii_before = failures.len();
    check_no_raw_pii("receipt_id", &p.receipt_id, &mut failures);
    check_no_raw_pii("tenant_id", &p.tenant_id, &mut failures);
    check_no_raw_pii("request_ref", &p.request_ref, &mut failures);
    if failures.len() == pii_before {
        checked_claims.push("zero_raw_pii_sanity_passed".to_string());
    }

    finalize_result(
        KIND_ERASURE_RECEIPT,
        Some(p.receipt_id.clone()),
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn verify_terms_acceptance_receipt_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
) -> VerificationResult {
    let raw_payload = match value.get("payload") {
        Some(v) if v.is_object() => v,
        _ => {
            return error_result(
                KIND_TERMS_ACCEPTANCE,
                extract_receipt_id(value),
                "missing or non-object payload field".to_string(),
            );
        }
    };

    let receipt: TermsAcceptanceReceipt = match serde_json::from_value(value.clone()) {
        Ok(r) => r,
        Err(err) => {
            return error_result(
                KIND_TERMS_ACCEPTANCE,
                extract_receipt_id(value),
                format!("terms_acceptance schema decode error: {err}"),
            );
        }
    };

    let p = &receipt.payload;
    let mut checked_claims = Vec::new();
    let mut failures = Vec::new();
    let untested_boundaries = base_untested_boundaries(expected_pubkey_hex);

    if p.schema_version != SCHEMA_VERSION {
        return VerificationResult {
            status: VerifyStatus::Refused,
            kind: KIND_TERMS_ACCEPTANCE.to_string(),
            receipt_id: Some(p.receipt_id.clone()),
            checked_claims,
            failures: vec![format!(
                "unsupported schema_version '{}' (expected '{SCHEMA_VERSION}')",
                p.schema_version
            )],
            untested_boundaries,
        };
    }
    check_schema_and_kind(
        &p.schema_version,
        &p.kind,
        KIND_TERMS_ACCEPTANCE,
        &mut checked_claims,
        &mut failures,
    );

    verify_ed25519_signature(
        raw_payload,
        &receipt.signer_public_key_hex,
        &receipt.signature_hex,
        expected_pubkey_hex,
        &mut checked_claims,
        &mut failures,
    );

    if p.accepted {
        checked_claims.push("terms_accepted_true".to_string());
    } else {
        failures.push("payload.accepted must be true".to_string());
    }
    if p.accepted_by.trim().is_empty() {
        failures.push("payload.accepted_by must not be empty".to_string());
    } else {
        checked_claims.push("accepted_by_present".to_string());
    }
    check_sha256_field(
        "terms_sha256",
        &p.terms_sha256,
        &mut checked_claims,
        &mut failures,
    );
    if p.terms_version.trim().is_empty() {
        failures.push("payload.terms_version must not be empty".to_string());
    }
    if p.accepted_at.trim().is_empty() {
        failures.push("payload.accepted_at must not be empty".to_string());
    }

    finalize_result(
        KIND_TERMS_ACCEPTANCE,
        Some(p.receipt_id.clone()),
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn verify_chain_value(
    value: &Value,
    expected_pubkey_hex: Option<&str>,
    policy: &dyn PrivacyModePolicy,
) -> VerificationResult {
    let items = match value.as_array() {
        Some(arr) => arr,
        None => {
            return error_result(
                KIND_RECEIPT_CHAIN,
                None,
                "expected JSON array of receipts".to_string(),
            );
        }
    };

    let mut untested_boundaries = base_untested_boundaries(expected_pubkey_hex);
    if items.is_empty() {
        return VerificationResult {
            status: VerifyStatus::Refused,
            kind: KIND_RECEIPT_CHAIN.to_string(),
            receipt_id: None,
            checked_claims: Vec::new(),
            failures: vec!["receipt chain is empty".to_string()],
            untested_boundaries,
        };
    }

    let mut checked_claims = Vec::new();
    let mut failures = Vec::new();
    let mut tip_receipt_id: Option<String> = None;

    for (idx, item) in items.iter().enumerate() {
        let kind = item
            .get("payload")
            .and_then(|p| p.get("kind"))
            .and_then(Value::as_str);

        let item_res = match kind {
            Some(KIND_CONTEXT_RECEIPT) => {
                verify_context_receipt_value(item, expected_pubkey_hex, policy)
            }
            Some(KIND_ACTION_RECEIPT) => verify_action_receipt_value(
                item,
                None,
                expected_pubkey_hex,
                Vec::new(),
                policy,
            ),
            Some(KIND_ERASURE_RECEIPT) => {
                verify_erasure_receipt_value(item, expected_pubkey_hex, policy)
            }
            Some(KIND_TERMS_ACCEPTANCE) => {
                verify_terms_acceptance_receipt_value(item, expected_pubkey_hex)
            }
            Some(other) => VerificationResult {
                status: VerifyStatus::Counterexample,
                kind: other.to_string(),
                receipt_id: extract_receipt_id(item),
                checked_claims: Vec::new(),
                failures: vec![format!(
                    "attestation kind '{other}' is not chainable (expected context_receipt, action_receipt, erasure_receipt, or terms_acceptance)"
                )],
                untested_boundaries: Vec::new(),
            },
            None => VerificationResult {
                status: VerifyStatus::Counterexample,
                kind: "unknown".to_string(),
                receipt_id: extract_receipt_id(item),
                checked_claims: Vec::new(),
                failures: vec!["missing string field payload.kind".to_string()],
                untested_boundaries: Vec::new(),
            },
        };

        if let Some(id) = item_res.receipt_id.clone() {
            tip_receipt_id = Some(id);
        }

        for boundary in item_res.untested_boundaries {
            if !untested_boundaries.contains(&boundary) {
                untested_boundaries.push(boundary);
            }
        }

        if item_res.status.is_verified() {
            checked_claims.push(format!("chain[{idx}]({})_verified", item_res.kind));
        } else {
            for f in item_res.failures {
                failures.push(format!("chain[{idx}]: {f}"));
            }
        }

        if idx > 0 {
            match receipt_chain_hash_from_value(&items[idx - 1]) {
                Ok(expected_prev) => {
                    let actual_prev = item
                        .get("payload")
                        .and_then(|p| p.get("prev_receipt_hash"))
                        .and_then(Value::as_str);
                    if actual_prev == Some(expected_prev.as_str()) {
                        checked_claims
                            .push(format!("chain_link[{idx_prev}->{idx}]_matches", idx_prev = idx - 1));
                    } else {
                        failures.push(format!(
                            "chain[{idx}] prev_receipt_hash mismatch: expected {expected_prev}, got {}",
                            actual_prev.unwrap_or("<null/missing>")
                        ));
                    }
                }
                Err(err) => {
                    failures.push(format!(
                        "chain[{}] canonicalization failed while computing link hash: {err}",
                        idx - 1
                    ));
                }
            }
        }
    }

    finalize_result(
        KIND_RECEIPT_CHAIN,
        tip_receipt_id,
        checked_claims,
        failures,
        untested_boundaries,
    )
}

fn check_schema_and_kind(
    schema_version: &str,
    kind: &str,
    expected_kind: &str,
    checked_claims: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    if schema_version != SCHEMA_VERSION {
        failures.push(format!(
            "unsupported schema_version: expected '{SCHEMA_VERSION}', got '{schema_version}'"
        ));
    } else {
        checked_claims.push(format!("schema_version_matches({SCHEMA_VERSION})"));
    }

    if kind != expected_kind {
        failures.push(format!(
            "unexpected payload.kind: expected '{expected_kind}', got '{kind}'"
        ));
    } else {
        checked_claims.push(format!("kind_matches({expected_kind})"));
    }
}

fn verify_ed25519_signature(
    raw_payload: &Value,
    signer_pubkey_hex: &str,
    signature_hex: &str,
    expected_pubkey_hex: Option<&str>,
    checked_claims: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    let pk_bytes = match decode_fixed_hex::<32>(signer_pubkey_hex) {
        Ok(b) => b,
        Err(msg) => {
            failures.push(format!("invalid signer_public_key_hex: {msg}"));
            return;
        }
    };

    if let Some(expected_hex) = expected_pubkey_hex {
        match decode_fixed_hex::<32>(expected_hex) {
            Ok(expected_bytes) => {
                if expected_bytes != pk_bytes {
                    failures.push(format!(
                        "signer_public_key_hex mismatch: expected {}, got {}",
                        hex::encode(expected_bytes),
                        hex::encode(pk_bytes)
                    ));
                } else {
                    checked_claims.push("signer_public_key_matches_expected".to_string());
                }
            }
            Err(msg) => {
                failures.push(format!("invalid expected_pubkey_hex: {msg}"));
            }
        }
    }

    let verifying_key = match VerifyingKey::from_bytes(&pk_bytes) {
        Ok(vk) => vk,
        Err(err) => {
            failures.push(format!("invalid Ed25519 verifying key: {err}"));
            return;
        }
    };

    let sig_bytes = match decode_fixed_hex::<64>(signature_hex) {
        Ok(b) => b,
        Err(msg) => {
            failures.push(format!("invalid signature_hex: {msg}"));
            return;
        }
    };
    let signature = Signature::from_bytes(&sig_bytes);

    let preimage = match signing_preimage_from_value(raw_payload) {
        Ok(bytes) => bytes,
        Err(err) => {
            failures.push(format!("JCS canonicalization failed: {err}"));
            return;
        }
    };

    match verifying_key.verify_strict(&preimage, &signature) {
        Ok(()) => checked_claims.push("ed25519_signature_valid_over_jcs_preimage".to_string()),
        Err(_) => failures.push("ed25519 signature verification failed".to_string()),
    }
}

fn validate_fact_entry(
    prefix: &str,
    entry: &ReceiptFactEntry,
    read_guard_bounds: Option<(u8, &[String], i64)>,
    failures: &mut Vec<String>,
) -> bool {
    let before = failures.len();

    if entry.fact_id.is_empty() {
        failures.push(format!("{prefix}.fact_id must not be empty"));
    } else {
        check_no_raw_pii(&format!("{prefix}.fact_id"), &entry.fact_id, failures);
    }

    if !is_sha256_hex(&entry.fact_digest) {
        failures.push(format!(
            "{prefix}.fact_digest is not a valid 64-char lowercase SHA-256 hex digest"
        ));
    }

    if !VALID_PLANES.contains(&entry.plane.as_str()) {
        failures.push(format!(
            "{prefix}.plane '{}' is not a valid epistemic plane",
            entry.plane
        ));
    }

    if entry.authority_tier > MAX_AUTHORITY_TIER {
        failures.push(format!(
            "{prefix}.authority_tier {} exceeds maximum tier {MAX_AUTHORITY_TIER}",
            entry.authority_tier
        ));
    }

    if entry.valid_from >= entry.valid_to {
        failures.push(format!(
            "{prefix} invalid bitemporal window: valid_from ({}) >= valid_to ({})",
            entry.valid_from, entry.valid_to
        ));
    }

    if let Some((min_authority, allowed_planes, as_of)) = read_guard_bounds {
        if entry.authority_tier < min_authority {
            failures.push(format!(
                "{prefix}.authority_tier {} is below receipt min_authority {min_authority}",
                entry.authority_tier
            ));
        }
        if !allowed_planes.iter().any(|pl| pl == &entry.plane) {
            failures.push(format!(
                "{prefix}.plane '{}' is not permitted by receipt planes",
                entry.plane
            ));
        }
        if !(entry.valid_from <= as_of && as_of < entry.valid_to) {
            failures.push(format!(
                "{prefix} bitemporal window [{}, {}) does not contain receipt as_of ({as_of})",
                entry.valid_from, entry.valid_to
            ));
        }
    }

    for (i, ep) in entry.episode_sha256s.iter().enumerate() {
        if !is_sha256_hex(ep) {
            failures.push(format!(
                "{prefix}.episode_sha256s[{i}] is not a valid 64-char lowercase SHA-256 hex digest"
            ));
        }
    }

    for (i, hop) in entry.ppr_hop_path.iter().enumerate() {
        check_no_raw_pii(&format!("{prefix}.ppr_hop_path[{i}]"), hop, failures);
    }

    failures.len() == before
}

fn is_valid_privacy_mode_slug(mode: &str) -> bool {
    !mode.is_empty()
        && mode.len() <= 64
        && mode
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn check_privacy_mode_fields(
    policy: &dyn PrivacyModePolicy,
    privacy_mode: &str,
    privacy_note: Option<&str>,
    sealed_attestation_digest: Option<&str>,
    checked_claims: &mut Vec<String>,
    failures: &mut Vec<String>,
    untested_boundaries: &mut Vec<String>,
) {
    policy.check_receipt_privacy(
        privacy_mode,
        privacy_note,
        sealed_attestation_digest,
        checked_claims,
        failures,
        untested_boundaries,
    );

    if let Some(note) = privacy_note {
        check_no_raw_pii("privacy_note", note, failures);
    }
}

fn check_sha256_field(
    name: &str,
    value: &str,
    checked_claims: &mut Vec<String>,
    failures: &mut Vec<String>,
) {
    if is_sha256_hex(value) {
        checked_claims.push(format!("{name}_valid_sha256_hex"));
    } else {
        failures.push(format!(
            "{name} is not a valid 64-char lowercase SHA-256 hex digest"
        ));
    }
}

/// Return `true` iff `s` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_fixed_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let expected_len = N * 2;
    if s.len() != expected_len {
        return Err(format!(
            "expected {expected_len} hex characters ({N} bytes), got {}",
            s.len()
        ));
    }
    let decoded = hex::decode(s).map_err(|e| format!("hex decode failed: {e}"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Pure-Rust zero raw-PII sanity check for receipt identifier fields.
///
/// Rejects raw email addresses, PEM private keys, bearer/API credentials,
/// US SSN patterns, Luhn-valid payment card numbers, control characters, and
/// oversized free-text payloads.
fn check_no_raw_pii(field_name: &str, value: &str, failures: &mut Vec<String>) {
    if value.len() > MAX_IDENTIFIER_LEN {
        failures.push(format!(
            "{field_name} exceeds maximum safe identifier length ({MAX_IDENTIFIER_LEN} bytes)"
        ));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        failures.push(format!(
            "{field_name} contains control characters or newlines"
        ));
    }
    if looks_like_email(value) {
        failures.push(format!("{field_name} appears to contain a raw email address"));
    }
    if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        failures.push(format!("{field_name} appears to contain a PEM private key"));
    }
    if value.contains("Bearer ") || value.contains("sk-") || value.contains("AKIA") {
        failures.push(format!(
            "{field_name} appears to contain a raw credential token"
        ));
    }
    if contains_us_ssn(value) {
        failures.push(format!("{field_name} appears to contain a raw SSN pattern"));
    }
    if contains_luhn_pan(value) {
        failures.push(format!(
            "{field_name} appears to contain a raw payment card number"
        ));
    }
}

fn looks_like_email(s: &str) -> bool {
    for token in s.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';')) {
        if let Some((local, domain)) = token.split_once('@') {
            if !local.is_empty()
                && !domain.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
            {
                return true;
            }
        }
    }
    false
}

fn contains_us_ssn(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 11 {
        return false;
    }
    for i in 0..=bytes.len() - 11 {
        let w = &bytes[i..i + 11];
        let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
        let next_ok = i + 11 == bytes.len() || !bytes[i + 11].is_ascii_digit();
        if prev_ok
            && next_ok
            && w[0].is_ascii_digit()
            && w[1].is_ascii_digit()
            && w[2].is_ascii_digit()
            && w[3] == b'-'
            && w[4].is_ascii_digit()
            && w[5].is_ascii_digit()
            && w[6] == b'-'
            && w[7].is_ascii_digit()
            && w[8].is_ascii_digit()
            && w[9].is_ascii_digit()
            && w[10].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

fn contains_luhn_pan(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        // Reject if preceded by an alphanumeric hex/id character (e.g. a hex digest).
        if i > 0 && bytes[i - 1].is_ascii_alphabetic() {
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            continue;
        }
        let mut digits: Vec<u8> = Vec::new();
        let mut j = i;
        while j < bytes.len() {
            let b = bytes[j];
            if b.is_ascii_digit() {
                digits.push(b - b'0');
                j += 1;
            } else if (b == b'-' || b == b' ')
                && j + 1 < bytes.len()
                && bytes[j + 1].is_ascii_digit()
            {
                j += 1;
            } else {
                break;
            }
        }
        let trailing_alpha = j < bytes.len() && bytes[j].is_ascii_alphabetic();
        if !trailing_alpha && (13..=19).contains(&digits.len()) && luhn_valid(&digits) {
            return true;
        }
        i = j.max(i + 1);
    }
    false
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut val = u32::from(d);
        if double {
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        sum += val;
        double = !double;
    }
    sum % 10 == 0
}

fn extract_receipt_id(value: &Value) -> Option<String> {
    value
        .get("payload")
        .and_then(|p| p.get("receipt_id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn base_untested_boundaries(expected_pubkey_hex: Option<&str>) -> Vec<String> {
    let mut boundaries = vec![
        "signer_key_revocation_not_checked_offline".to_string(),
        "online_ledger_completeness_not_checked_offline".to_string(),
    ];
    if expected_pubkey_hex.is_none() {
        boundaries.push("signer_public_key_not_pinned_by_caller".to_string());
    }
    boundaries
}

fn error_result(kind: &str, receipt_id: Option<String>, message: String) -> VerificationResult {
    VerificationResult {
        status: VerifyStatus::Error,
        kind: kind.to_string(),
        receipt_id,
        checked_claims: Vec::new(),
        failures: vec![message],
        untested_boundaries: Vec::new(),
    }
}

fn finalize_result(
    kind: &str,
    receipt_id: Option<String>,
    checked_claims: Vec<String>,
    failures: Vec<String>,
    untested_boundaries: Vec<String>,
) -> VerificationResult {
    let status = if failures.is_empty() {
        VerifyStatus::ProvedForModel
    } else {
        VerifyStatus::Counterexample
    };
    VerificationResult {
        status,
        kind: kind.to_string(),
        receipt_id,
        checked_claims,
        failures,
        untested_boundaries,
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;
    use crate::keyring::TrustedKeyEntry;
    use crate::types::{ActionReceiptPayload, ContextReceiptPayload, PRIVACY_MODE_STANDARD_VPC};

    fn sign_receipt_payload<T: Serialize>(sk: &SigningKey, payload: &T) -> (String, String) {
        let preimage = signing_preimage(payload).expect("JCS preimage");
        let sig = sk.sign(&preimage);
        (
            hex::encode(sk.verifying_key().to_bytes()),
            hex::encode(sig.to_bytes()),
        )
    }

    fn make_context_receipt(
        sk: &SigningKey,
        receipt_id: &str,
        recorded_as_of: i64,
        prev_receipt_hash: Option<String>,
    ) -> ContextReceipt {
        let tax = sha256_hex(b"keyring-test/tax");
        let snap = compute_memory_snapshot_id(&tax, &[] as &[&str]);
        let payload = ContextReceiptPayload {
            schema_version: SCHEMA_VERSION.to_string(),
            kind: KIND_CONTEXT_RECEIPT.to_string(),
            receipt_id: receipt_id.to_string(),
            tenant_id: "tenant_keyring".to_string(),
            principal_id: "svc_agent".to_string(),
            delegated_subject_id: Some("sub_01".to_string()),
            as_of: recorded_as_of,
            recorded_as_of,
            taxonomy_snapshot_id: tax,
            memory_snapshot_id: snap,
            prev_receipt_hash,
            min_authority: 1,
            planes: vec!["world".to_string()],
            facts: Vec::new(),
            unverified_proposals: Vec::new(),
            query_digest: sha256_hex(b"keyring-test/query"),
            privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        };
        let (pk, sig) = sign_receipt_payload(sk, &payload);
        ContextReceipt {
            payload,
            signer_public_key_hex: pk,
            signature_hex: sig,
        }
    }

    fn make_paired_action_receipt(
        sk: &SigningKey,
        receipt_id: &str,
        ctx: &ContextReceipt,
        committed_at_ms: i64,
    ) -> ActionReceipt {
        let ctx_hash = receipt_chain_hash(ctx).expect("context receipt hash");
        let payload = ActionReceiptPayload {
            schema_version: SCHEMA_VERSION.to_string(),
            kind: KIND_ACTION_RECEIPT.to_string(),
            receipt_id: receipt_id.to_string(),
            prepared_action_id: Some("prep_01".to_string()),
            tenant_id: ctx.payload.tenant_id.clone(),
            principal_id: ctx.payload.principal_id.clone(),
            delegated_subject_id: ctx.payload.delegated_subject_id.clone(),
            action_kind: "issue_refund".to_string(),
            args_digest: Some(sha256_hex(b"keyring-test/args")),
            target_entity_ids: vec!["ent_order_1".to_string()],
            context_receipt_id: ctx.payload.receipt_id.clone(),
            context_receipt_hash: ctx_hash,
            acl_revision_prepared: 1,
            acl_revision_committed: 1,
            taxonomy_snapshot_id: ctx.payload.taxonomy_snapshot_id.clone(),
            memory_snapshot_id: ctx.payload.memory_snapshot_id.clone(),
            preconditions: Vec::new(),
            valid_until_ms: committed_at_ms + 60_000,
            committed_at_ms,
            source_enforcement_mode: ConditionalWriteSupport::EnforcedCas,
            outcome: ActionOutcome::Committed,
            external_commit_ref: Some("ext_commit_1".to_string()),
            abort_reason: None,
            reconciliation_note: None,
            received_at_ms: None,
            executed_at_ms: None,
            clock_source: None,
            supersedes_receipt_id: None,
            prev_receipt_hash: None,
            privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        };
        let (pk, sig) = sign_receipt_payload(sk, &payload);
        ActionReceipt {
            payload,
            signer_public_key_hex: pk,
            signature_hex: sig,
        }
    }

    #[test]
    fn keyring_verifies_active_and_retired_and_rejects_revoked_or_unknown() {
        let sk_active = SigningKey::from_bytes(&[0x11u8; 32]);
        let sk_retired = SigningKey::from_bytes(&[0x22u8; 32]);
        let sk_revoked = SigningKey::from_bytes(&[0x33u8; 32]);
        let sk_unknown = SigningKey::from_bytes(&[0x44u8; 32]);

        let pk_active = hex::encode(sk_active.verifying_key().to_bytes());
        let pk_retired = hex::encode(sk_retired.verifying_key().to_bytes());
        let pk_revoked = hex::encode(sk_revoked.verifying_key().to_bytes());

        let kid_active = key_id_for_pubkey_hex(&pk_active).unwrap();
        let kid_retired = key_id_for_pubkey_hex(&pk_retired).unwrap();

        let mut keyring = TrustedKeyRing::with_active(pk_active.clone()).unwrap();
        keyring
            .add_retired(pk_retired.clone(), Some("prev-quarter".to_string()))
            .unwrap()
            .add_revoked(pk_revoked.clone(), Some("incident-42".to_string()))
            .unwrap();

        // 1. Active key passes
        let rcpt_active = make_context_receipt(&sk_active, "rcpt_active", 1_765_100_000_000, None);
        let res_active = verify_any_json_with_keyring(
            &serde_json::to_string(&rcpt_active).unwrap(),
            &keyring,
        );
        assert_eq!(res_active.status, VerifyStatus::ProvedForModel, "failures: {:?}", res_active.failures);
        assert!(res_active
            .checked_claims
            .contains(&format!("signer_key_id({kid_active})")));
        assert!(res_active
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_active}:active)")));
        assert!(!res_active
            .untested_boundaries
            .iter()
            .any(|b| b == "signer_key_revocation_not_checked_offline"));
        assert!(!res_active
            .untested_boundaries
            .iter()
            .any(|b| b == "signer_public_key_not_pinned_by_caller"));
        assert!(res_active
            .untested_boundaries
            .iter()
            .any(|b| b == "keyring_checked_against_supplied_snapshot"));

        // 2. Retired rotated key passes
        let rcpt_retired =
            make_context_receipt(&sk_retired, "rcpt_retired", 1_765_000_000_000, None);
        let res_retired = verify_any_json_with_keyring(
            &serde_json::to_string(&rcpt_retired).unwrap(),
            &keyring,
        );
        assert_eq!(res_retired.status, VerifyStatus::ProvedForModel, "failures: {:?}", res_retired.failures);
        assert!(res_retired
            .checked_claims
            .contains(&format!("signer_key_id({kid_retired})")));
        assert!(res_retired
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_retired}:retired)")));

        // 3. Revoked key fails with Counterexample
        let rcpt_revoked =
            make_context_receipt(&sk_revoked, "rcpt_revoked", 1_765_100_000_000, None);
        let res_revoked = verify_any_json_with_keyring(
            &serde_json::to_string(&rcpt_revoked).unwrap(),
            &keyring,
        );
        assert_eq!(res_revoked.status, VerifyStatus::Counterexample);
        assert!(res_revoked
            .failures
            .iter()
            .any(|f| f.contains("REVOKED in supplied keyring")));

        // 4. Unknown key fails with Counterexample
        let rcpt_unknown =
            make_context_receipt(&sk_unknown, "rcpt_unknown", 1_765_100_000_000, None);
        let res_unknown = verify_any_json_with_keyring(
            &serde_json::to_string(&rcpt_unknown).unwrap(),
            &keyring,
        );
        assert_eq!(res_unknown.status, VerifyStatus::Counterexample);
        assert!(res_unknown
            .failures
            .iter()
            .any(|f| f.contains("not present in supplied trusted keyring")));
    }

    #[test]
    fn keyring_verifies_receipt_chain_spanning_key_rotation() {
        let sk_old = SigningKey::from_bytes(&[0x51u8; 32]);
        let sk_new = SigningKey::from_bytes(&[0x52u8; 32]);
        let pk_old = hex::encode(sk_old.verifying_key().to_bytes());
        let pk_new = hex::encode(sk_new.verifying_key().to_bytes());
        let kid_old = key_id_for_pubkey_hex(&pk_old).unwrap();
        let kid_new = key_id_for_pubkey_hex(&pk_new).unwrap();

        let mut keyring = TrustedKeyRing::with_active(pk_new).unwrap();
        keyring.add_retired(pk_old, Some("rotated".to_string())).unwrap();

        let r1 = make_context_receipt(&sk_old, "rcpt_chain_1", 1_765_100_000_000, None);
        let r1_hash = receipt_chain_hash(&r1).unwrap();
        let r2 = make_context_receipt(&sk_new, "rcpt_chain_2", 1_765_200_000_000, Some(r1_hash));

        let chain_json = serde_json::to_string(&vec![r1, r2]).unwrap();
        let res = verify_any_json_with_keyring(&chain_json, &keyring);
        assert_eq!(res.status, VerifyStatus::ProvedForModel, "failures: {:?}", res.failures);
        assert!(res
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_old}:retired)")));
        assert!(res
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_new}:active)")));
    }

    #[test]
    fn keyring_verifies_paired_action_and_context_across_key_rotation() {
        let sk_retired = SigningKey::from_bytes(&[0x61u8; 32]);
        let sk_active = SigningKey::from_bytes(&[0x62u8; 32]);
        let pk_retired = hex::encode(sk_retired.verifying_key().to_bytes());
        let pk_active = hex::encode(sk_active.verifying_key().to_bytes());
        let kid_retired = key_id_for_pubkey_hex(&pk_retired).unwrap();
        let kid_active = key_id_for_pubkey_hex(&pk_active).unwrap();

        let mut keyring = TrustedKeyRing::with_active(pk_active.clone()).unwrap();
        keyring
            .add_retired(pk_retired.clone(), Some("pre-rotation".to_string()))
            .unwrap();

        let ctx = make_context_receipt(&sk_retired, "rcpt_ctx_rot", 1_765_100_000_000, None);
        let act = make_paired_action_receipt(&sk_active, "rcpt_act_rot", &ctx, 1_765_100_005_000);

        let ctx_json = serde_json::to_string(&ctx).unwrap();
        let act_json = serde_json::to_string(&act).unwrap();

        let res = verify_action_receipt_with_context_and_keyring(
            &act_json,
            Some(&ctx_json),
            &keyring,
        );
        assert_eq!(res.status, VerifyStatus::ProvedForModel, "failures: {:?}", res.failures);
        assert!(res
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_retired}:retired)")));
        assert!(res
            .checked_claims
            .contains(&format!("keyring_key_trusted({kid_active}:active)")));

        // If the paired context key is revoked, verification must fail.
        let mut revoked_ring = TrustedKeyRing::with_active(pk_active).unwrap();
        revoked_ring.add_revoked(pk_retired, None).unwrap();
        let res_rev = verify_action_receipt_with_context_and_keyring(
            &act_json,
            Some(&ctx_json),
            &revoked_ring,
        );
        assert_eq!(res_rev.status, VerifyStatus::Counterexample);
        assert!(res_rev
            .failures
            .iter()
            .any(|f| f.contains("paired_context_receipt") && f.contains("REVOKED")));
    }

    #[test]
    fn keyring_enforces_optional_validity_window() {
        let sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let pk = hex::encode(sk.verifying_key().to_bytes());
        let keyring = TrustedKeyRing {
            keys: vec![TrustedKeyEntry {
                kid: None,
                pubkey_hex: pk,
                status: KeyStatus::Active,
                label: Some("windowed".to_string()),
                not_before_ms: Some(1_000_000),
                not_after_ms: Some(2_000_000),
            }],
        };

        let in_window = make_context_receipt(&sk, "rcpt_ok", 1_500_000, None);
        let res_ok =
            verify_any_json_with_keyring(&serde_json::to_string(&in_window).unwrap(), &keyring);
        assert_eq!(res_ok.status, VerifyStatus::ProvedForModel, "failures: {:?}", res_ok.failures);

        let too_early = make_context_receipt(&sk, "rcpt_early", 999_999, None);
        let res_early =
            verify_any_json_with_keyring(&serde_json::to_string(&too_early).unwrap(), &keyring);
        assert_eq!(res_early.status, VerifyStatus::Counterexample);
        assert!(res_early
            .failures
            .iter()
            .any(|f| f.contains("not yet valid")));

        let too_late = make_context_receipt(&sk, "rcpt_late", 2_000_001, None);
        let res_late =
            verify_any_json_with_keyring(&serde_json::to_string(&too_late).unwrap(), &keyring);
        assert_eq!(res_late.status, VerifyStatus::Counterexample);
        assert!(res_late.failures.iter().any(|f| f.contains("expired")));
    }
}
