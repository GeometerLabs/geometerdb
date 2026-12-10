// Purpose: Canonical `geometer-memory-attest/1` signed receipts (`ContextReceipt`,
//          `SnapshotManifest`, `ErasureReceipt`, `TermsAcceptanceReceipt`), Ed25519 sign/verify,
//          and hash-chain verification (ADR 0004).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::jcs::{to_jcs_bytes, JcsError};
use crate::snapshot::compute_memory_snapshot_id;
use crate::verify_types::VerifyStatus;

pub(crate) fn is_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn default_privacy_mode() -> String {
    "standard-vpc".to_string()
}

/// Canonical attestation envelope schema version (`geometer-memory-attest/1`).
pub const ATTEST_SCHEMA_VERSION: &str = "geometer-memory-attest/1";

/// Domain-separated signing prefix prepended to canonical JCS payload bytes.
pub const SIGNING_DOMAIN_PREFIX: &[u8] = b"geometer-memory-attest/1\0";

/// Canonical `kind` values for `geometer-memory-attest/1` payloads.
pub const KIND_CONTEXT_RECEIPT: &str = "context_receipt";
pub const KIND_ACTION_RECEIPT: &str = "action_receipt";
pub const KIND_SNAPSHOT_MANIFEST: &str = "snapshot_manifest";
pub const KIND_ERASURE_RECEIPT: &str = "erasure_receipt";
pub const KIND_TERMS_ACCEPTANCE: &str = "terms_acceptance";

/// Errors during receipt canonicalization, signing, or hash-chain verification.
#[derive(Debug, Error)]
pub enum ReceiptError {
    #[error("serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("JCS canonicalization failed: {0}")]
    Jcs(#[from] JcsError),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(#[from] hex::FromHexError),
    #[error("invalid key or signature length: expected {expected} bytes, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("invalid ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("hash chain broken at index {index}: expected prev_receipt_hash={expected}, got={actual:?}")]
    HashChainBroken {
        index: usize,
        expected: String,
        actual: Option<String>,
    },
    #[error("malformed receipt envelope at index {index}: {reason}")]
    MalformedEnvelope { index: usize, reason: String },
}

/// Zero-PII per-fact attestation entry inside a `ContextReceipt`.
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

/// Unsigned canonical payload for `ContextReceipt` (`kind = "context_receipt"`).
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

/// Ed25519-signed `ContextReceipt` envelope (`geometer-memory-attest/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextReceipt {
    pub payload: ContextReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Unsigned canonical payload for `SnapshotManifest` (`kind = "snapshot_manifest"`).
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

/// Ed25519-signed `SnapshotManifest` envelope (`geometer-memory-attest/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub payload: SnapshotManifestPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Unsigned canonical payload for `ErasureReceipt` (`kind = "erasure_receipt"`, DPDP §12 / GDPR Art. 17).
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

impl ErasureReceiptPayload {
    /// Returns `true` iff all four recall probes (SQL, BM25, vector, PPR) reported zero hits.
    pub fn all_probes_zero(&self) -> bool {
        self.probe_sql_hits == 0
            && self.probe_bm25_hits == 0
            && self.probe_vector_hits == 0
            && self.probe_ppr_hits == 0
    }
}

/// Ed25519-signed `ErasureReceipt` envelope (`geometer-memory-attest/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureReceipt {
    pub payload: ErasureReceiptPayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Unsigned canonical payload for `TermsAcceptanceReceipt` (`kind = "terms_acceptance"`).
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

/// Ed25519-signed `TermsAcceptanceReceipt` envelope (`geometer-memory-attest/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TermsAcceptanceReceipt {
    pub payload: TermsAcceptancePayload,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
}

/// Detailed verification verdict for any signed attestation envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptVerification {
    pub status: VerifyStatus,
    pub message: String,
    pub envelope_hash: Option<String>,
}

/// Build the exact domain-separated signing preimage:
/// `b"geometer-memory-attest/1\0" || to_jcs_bytes(serde_json::to_value(payload)?)`.
pub fn signing_preimage<T: Serialize>(payload: &T) -> Result<Vec<u8>, ReceiptError> {
    let val = serde_json::to_value(payload)?;
    let jcs = to_jcs_bytes(&val)?;
    let mut preimage = Vec::with_capacity(SIGNING_DOMAIN_PREFIX.len() + jcs.len());
    preimage.extend_from_slice(SIGNING_DOMAIN_PREFIX);
    preimage.extend_from_slice(&jcs);
    Ok(preimage)
}

/// Sign a `ContextReceiptPayload` with an Ed25519 `SigningKey`.
pub fn sign_context_receipt(
    payload: ContextReceiptPayload,
    signing_key: &SigningKey,
) -> Result<ContextReceipt, ReceiptError> {
    let preimage = signing_preimage(&payload)?;
    let signature: Signature = signing_key.sign(&preimage);
    Ok(ContextReceipt {
        payload,
        signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verify a `ContextReceipt` and return its seven-state `VerifyStatus`.
pub fn verify_context_receipt(
    receipt: &ContextReceipt,
    expected_pubkey_hex: Option<&str>,
) -> VerifyStatus {
    verify_context_receipt_detailed(receipt, expected_pubkey_hex).status
}

/// Verify a `ContextReceipt` with full diagnostic detail and canonical envelope hash.
pub fn verify_context_receipt_detailed(
    receipt: &ContextReceipt,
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
    if receipt.payload.kind != KIND_CONTEXT_RECEIPT {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "unexpected kind '{}' for ContextReceipt (expected '{}')",
                receipt.payload.kind, KIND_CONTEXT_RECEIPT
            ),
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

    if let Err(v) = validate_receipt_privacy(
        &receipt.payload.privacy_mode,
        receipt.payload.privacy_note.as_deref(),
        receipt.payload.sealed_attestation_digest.as_deref(),
    ) {
        return v;
    }

    let envelope_hash = serde_json::to_value(receipt)
        .ok()
        .and_then(|v| receipt_envelope_hash(&v).ok());

    ReceiptVerification {
        status: VerifyStatus::ProvedForModel,
        message: "ContextReceipt Ed25519 signature and JCS envelope verified".to_string(),
        envelope_hash,
    }
}

/// Sign a `SnapshotManifestPayload` with an Ed25519 `SigningKey`.
pub fn sign_snapshot_manifest(
    payload: SnapshotManifestPayload,
    signing_key: &SigningKey,
) -> Result<SnapshotManifest, ReceiptError> {
    let preimage = signing_preimage(&payload)?;
    let signature: Signature = signing_key.sign(&preimage);
    Ok(SnapshotManifest {
        payload,
        signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verify a `SnapshotManifest` (signature + `fact_count` + recomputed Merkle `memory_snapshot_id`).
pub fn verify_snapshot_manifest(
    manifest: &SnapshotManifest,
    expected_pubkey_hex: Option<&str>,
) -> VerifyStatus {
    verify_snapshot_manifest_detailed(manifest, expected_pubkey_hex).status
}

/// Verify a `SnapshotManifest` with full diagnostic detail.
pub fn verify_snapshot_manifest_detailed(
    manifest: &SnapshotManifest,
    expected_pubkey_hex: Option<&str>,
) -> ReceiptVerification {
    if manifest.payload.schema_version != ATTEST_SCHEMA_VERSION {
        return ReceiptVerification {
            status: VerifyStatus::Refused,
            message: format!(
                "unsupported schema_version '{}' (expected '{}')",
                manifest.payload.schema_version, ATTEST_SCHEMA_VERSION
            ),
            envelope_hash: None,
        };
    }
    if manifest.payload.kind != KIND_SNAPSHOT_MANIFEST {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "unexpected kind '{}' for SnapshotManifest (expected '{}')",
                manifest.payload.kind, KIND_SNAPSHOT_MANIFEST
            ),
            envelope_hash: None,
        };
    }

    if let Err(v) = verify_ed25519_payload(
        &manifest.payload,
        &manifest.signer_public_key_hex,
        &manifest.signature_hex,
        expected_pubkey_hex,
    ) {
        return v;
    }

    if manifest.payload.fact_count as usize != manifest.payload.active_fact_digests.len() {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "fact_count ({}) does not match active_fact_digests.len() ({})",
                manifest.payload.fact_count,
                manifest.payload.active_fact_digests.len()
            ),
            envelope_hash: None,
        };
    }

    let recomputed = compute_memory_snapshot_id(
        &manifest.payload.taxonomy_snapshot_id,
        &manifest.payload.active_fact_digests,
    );
    let matches = bool::from(
        recomputed
            .as_bytes()
            .ct_eq(manifest.payload.memory_snapshot_id.as_bytes()),
    );
    if !matches {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "memory_snapshot_id mismatch: manifest claims '{}', recomputed Merkle root is '{}'",
                manifest.payload.memory_snapshot_id, recomputed
            ),
            envelope_hash: None,
        };
    }

    let envelope_hash = serde_json::to_value(manifest)
        .ok()
        .and_then(|v| receipt_envelope_hash(&v).ok());

    ReceiptVerification {
        status: VerifyStatus::ProvedForModel,
        message: "SnapshotManifest Ed25519 signature and Merkle root verified".to_string(),
        envelope_hash,
    }
}

/// Sign an `ErasureReceiptPayload` with an Ed25519 `SigningKey`.
pub fn sign_erasure_receipt(
    payload: ErasureReceiptPayload,
    signing_key: &SigningKey,
) -> Result<ErasureReceipt, ReceiptError> {
    let preimage = signing_preimage(&payload)?;
    let signature: Signature = signing_key.sign(&preimage);
    Ok(ErasureReceipt {
        payload,
        signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verify an `ErasureReceipt` (signature + `compaction_completed == true` + all 4 probe hits == 0).
pub fn verify_erasure_receipt(
    receipt: &ErasureReceipt,
    expected_pubkey_hex: Option<&str>,
) -> VerifyStatus {
    verify_erasure_receipt_detailed(receipt, expected_pubkey_hex).status
}

/// Verify an `ErasureReceipt` with full diagnostic detail.
pub fn verify_erasure_receipt_detailed(
    receipt: &ErasureReceipt,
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
    if receipt.payload.kind != KIND_ERASURE_RECEIPT {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "unexpected kind '{}' for ErasureReceipt (expected '{}')",
                receipt.payload.kind, KIND_ERASURE_RECEIPT
            ),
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

    if let Err(v) = validate_receipt_privacy(
        &receipt.payload.privacy_mode,
        receipt.payload.privacy_note.as_deref(),
        receipt.payload.sealed_attestation_digest.as_deref(),
    ) {
        return v;
    }

    if !receipt.payload.compaction_completed {
        return ReceiptVerification {
            status: VerifyStatus::Finding,
            message: "erasure compaction_completed is false".to_string(),
            envelope_hash: None,
        };
    }

    if !receipt.payload.all_probes_zero() {
        return ReceiptVerification {
            status: VerifyStatus::Finding,
            message: format!(
                "erasure 4-path probe returned non-zero hits: sql={}, bm25={}, vector={}, ppr={}",
                receipt.payload.probe_sql_hits,
                receipt.payload.probe_bm25_hits,
                receipt.payload.probe_vector_hits,
                receipt.payload.probe_ppr_hits
            ),
            envelope_hash: None,
        };
    }

    let envelope_hash = serde_json::to_value(receipt)
        .ok()
        .and_then(|v| receipt_envelope_hash(&v).ok());

    ReceiptVerification {
        status: VerifyStatus::ProvedForModel,
        message: "ErasureReceipt Ed25519 signature, compaction flag, and 4-path zero-recall probes verified".to_string(),
        envelope_hash,
    }
}

/// Sign a `TermsAcceptancePayload` with an Ed25519 `SigningKey`.
pub fn sign_terms_acceptance_receipt(
    payload: TermsAcceptancePayload,
    signing_key: &SigningKey,
) -> Result<TermsAcceptanceReceipt, ReceiptError> {
    let preimage = signing_preimage(&payload)?;
    let signature: Signature = signing_key.sign(&preimage);
    Ok(TermsAcceptanceReceipt {
        payload,
        signer_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

/// Verify a `TermsAcceptanceReceipt` and return its seven-state `VerifyStatus`.
pub fn verify_terms_acceptance_receipt(
    receipt: &TermsAcceptanceReceipt,
    expected_pubkey_hex: Option<&str>,
) -> VerifyStatus {
    verify_terms_acceptance_receipt_detailed(receipt, expected_pubkey_hex).status
}

/// Verify a `TermsAcceptanceReceipt` with full diagnostic detail and canonical envelope hash.
pub fn verify_terms_acceptance_receipt_detailed(
    receipt: &TermsAcceptanceReceipt,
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
    if receipt.payload.kind != KIND_TERMS_ACCEPTANCE {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "unexpected kind '{}' for TermsAcceptanceReceipt (expected '{}')",
                receipt.payload.kind, KIND_TERMS_ACCEPTANCE
            ),
            envelope_hash: None,
        };
    }
    if !receipt.payload.accepted {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: "TermsAcceptanceReceipt requires accepted=true".to_string(),
            envelope_hash: None,
        };
    }
    if receipt.payload.accepted_by.trim().is_empty() {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: "TermsAcceptanceReceipt requires non-empty accepted_by".to_string(),
            envelope_hash: None,
        };
    }
    if !is_lowercase_hex(&receipt.payload.terms_sha256, 64) {
        return ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: "TermsAcceptanceReceipt requires 64-char lowercase hex terms_sha256"
                .to_string(),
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
        message: "TermsAcceptanceReceipt Ed25519 signature and JCS envelope verified".to_string(),
        envelope_hash,
    }
}

/// Canonical SHA-256 hash of a receipt envelope serialized via RFC 8785 JCS (`SHA256(jcs_bytes)`).
pub fn receipt_envelope_hash(envelope: &Value) -> Result<String, ReceiptError> {
    let jcs = to_jcs_bytes(envelope)?;
    let mut hasher = Sha256::new();
    hasher.update(&jcs);
    Ok(hex::encode(hasher.finalize().as_slice()))
}

/// Verify an ordered sequence of receipt envelopes forms an unbroken `prev_receipt_hash` chain.
pub fn verify_hash_chain(envelopes: &[Value]) -> Result<(), ReceiptError> {
    let mut prev_hash: Option<String> = None;

    for (idx, env) in envelopes.iter().enumerate() {
        let payload = env.get("payload").ok_or_else(|| ReceiptError::MalformedEnvelope {
            index: idx,
            reason: "missing 'payload' field".to_string(),
        })?;

        let declared_prev = match payload.get("prev_receipt_hash") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ReceiptError::MalformedEnvelope {
                    index: idx,
                    reason: "'payload.prev_receipt_hash' must be string or null".to_string(),
                });
            }
        };

        if let Some(ref expected) = prev_hash {
            let ok = declared_prev
                .as_deref()
                .map(|actual| bool::from(actual.as_bytes().ct_eq(expected.as_bytes())))
                .unwrap_or(false);
            if !ok {
                return Err(ReceiptError::HashChainBroken {
                    index: idx,
                    expected: expected.clone(),
                    actual: declared_prev,
                });
            }
        }

        prev_hash = Some(receipt_envelope_hash(env)?);
    }

    Ok(())
}

pub(crate) fn verify_ed25519_payload<T: Serialize>(
    payload: &T,
    signer_pubkey_hex: &str,
    signature_hex: &str,
    expected_pubkey_hex: Option<&str>,
) -> Result<(), ReceiptVerification> {
    let pk_bytes = decode_fixed::<32>(signer_pubkey_hex).map_err(|e| ReceiptVerification {
        status: VerifyStatus::Counterexample,
        message: format!("malformed signer_public_key_hex: {e}"),
        envelope_hash: None,
    })?;

    if let Some(exp_hex) = expected_pubkey_hex {
        let exp_bytes = decode_fixed::<32>(exp_hex).map_err(|e| ReceiptVerification {
            status: VerifyStatus::Refused,
            message: format!("malformed expected_pubkey_hex: {e}"),
            envelope_hash: None,
        })?;
        if !bool::from(pk_bytes.ct_eq(&exp_bytes)) {
            return Err(ReceiptVerification {
                status: VerifyStatus::Counterexample,
                message: "signer public key does not match expected trusted key".to_string(),
                envelope_hash: None,
            });
        }
    }

    let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| ReceiptVerification {
        status: VerifyStatus::Counterexample,
        message: format!("invalid ed25519 public key: {e}"),
        envelope_hash: None,
    })?;

    let sig_bytes = decode_fixed::<64>(signature_hex).map_err(|e| ReceiptVerification {
        status: VerifyStatus::Counterexample,
        message: format!("malformed signature_hex: {e}"),
        envelope_hash: None,
    })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let preimage = signing_preimage(payload).map_err(|e| ReceiptVerification {
        status: VerifyStatus::Error,
        message: format!("failed to canonicalize payload: {e}"),
        envelope_hash: None,
    })?;

    verifying_key
        .verify_strict(&preimage, &signature)
        .map_err(|_| ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: "Ed25519 strict signature verification failed (payload tampered or wrong key)"
                .to_string(),
            envelope_hash: None,
        })
}

fn is_valid_privacy_mode_slug(mode: &str) -> bool {
    !mode.is_empty()
        && mode.len() <= 64
        && mode
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn validate_receipt_privacy(
    privacy_mode: &str,
    _privacy_note: Option<&str>,
    sealed_attestation_digest: Option<&str>,
) -> Result<(), ReceiptVerification> {
    if !is_valid_privacy_mode_slug(privacy_mode) {
        return Err(ReceiptVerification {
            status: VerifyStatus::Counterexample,
            message: format!(
                "invalid privacy_mode '{privacy_mode}' (expected non-empty lowercase ASCII slug)"
            ),
            envelope_hash: None,
        });
    }
    if let Some(digest) = sealed_attestation_digest {
        if !is_lowercase_hex(digest, 64) {
            return Err(ReceiptVerification {
                status: VerifyStatus::Counterexample,
                message: "sealed_attestation_digest must be a 64-char lowercase hex SHA-256"
                    .to_string(),
                envelope_hash: None,
            });
        }
    }
    Ok(())
}

fn decode_fixed<const N: usize>(hex_str: &str) -> Result<[u8; N], ReceiptError> {
    let bytes = hex::decode(hex_str)?;
    if bytes.len() != N {
        return Err(ReceiptError::InvalidLength {
            expected: N,
            actual: bytes.len(),
        });
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    #[test]
    fn context_receipt_sign_verify_and_tamper_detection() {
        let sk = test_signing_key(7);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        let payload = ContextReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_CONTEXT_RECEIPT.to_string(),
            receipt_id: "rcpt_001".to_string(),
            tenant_id: "t_acme".to_string(),
            principal_id: "agent_support".to_string(),
            delegated_subject_id: Some("cust_42".to_string()),
            as_of: 1_765_000_000,
            recorded_as_of: 1_765_000_000,
            taxonomy_snapshot_id: "bb".repeat(32),
            memory_snapshot_id: "aa".repeat(32),
            prev_receipt_hash: None,
            min_authority: 3,
            planes: vec!["world".to_string()],
            facts: vec![ReceiptFactEntry {
                fact_id: "f_1".to_string(),
                fact_digest: "cc".repeat(32),
                plane: "world".to_string(),
                authority_tier: 4,
                valid_from: 1_700_000_000,
                valid_to: i64::MAX,
                episode_sha256s: vec!["dd".repeat(32)],
                ppr_hop_path: vec!["ticket_1".into(), "comp_a".into(), "bulletin_9".into()],
            }],
            unverified_proposals: vec![],
            query_digest: "ee".repeat(32),
            privacy_mode: "standard-vpc".to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        };

        let receipt = sign_context_receipt(payload, &sk).expect("sign");
        assert_eq!(
            verify_context_receipt(&receipt, Some(&pk_hex)),
            VerifyStatus::ProvedForModel
        );

        // Tamper 1 byte in payload -> Counterexample
        let mut tampered = receipt.clone();
        tampered.payload.as_of += 1;
        assert_eq!(
            verify_context_receipt(&tampered, Some(&pk_hex)),
            VerifyStatus::Counterexample
        );

        // Wrong expected public key -> Counterexample
        let other_pk = hex::encode(test_signing_key(9).verifying_key().to_bytes());
        assert_eq!(
            verify_context_receipt(&receipt, Some(&other_pk)),
            VerifyStatus::Counterexample
        );
    }

    #[test]
    fn snapshot_manifest_recomputes_merkle_root() {
        let sk = test_signing_key(11);
        let tax_id = "12".repeat(32);
        let digests = vec!["34".repeat(32), "56".repeat(32)];
        let root = compute_memory_snapshot_id(&tax_id, &digests);

        let payload = SnapshotManifestPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_SNAPSHOT_MANIFEST.to_string(),
            tenant_id: "t_acme".to_string(),
            taxonomy_snapshot_id: tax_id,
            active_fact_digests: digests,
            memory_snapshot_id: root,
            fact_count: 2,
            segment_manifest_digest: "78".repeat(32),
        };
        let manifest = sign_snapshot_manifest(payload.clone(), &sk).expect("sign");
        assert_eq!(
            verify_snapshot_manifest(&manifest, None),
            VerifyStatus::ProvedForModel
        );

        // Even if signed with a forged memory_snapshot_id, verifier catches the Merkle mismatch!
        let mut forged_payload = payload;
        forged_payload.memory_snapshot_id = "ff".repeat(32);
        let forged_signed = sign_snapshot_manifest(forged_payload, &sk).expect("sign forged");
        assert_eq!(
            verify_snapshot_manifest(&forged_signed, None),
            VerifyStatus::Counterexample
        );
    }

    #[test]
    fn erasure_receipt_and_hash_chain_verification() {
        let sk = test_signing_key(23);

        let r1 = sign_context_receipt(
            ContextReceiptPayload {
                schema_version: ATTEST_SCHEMA_VERSION.to_string(),
                kind: KIND_CONTEXT_RECEIPT.to_string(),
                receipt_id: "rcpt_1".to_string(),
                tenant_id: "t1".to_string(),
                principal_id: "agent".to_string(),
                delegated_subject_id: None,
                as_of: 100,
                recorded_as_of: 100,
                taxonomy_snapshot_id: "bb".repeat(32),
                memory_snapshot_id: "aa".repeat(32),
                prev_receipt_hash: None,
                min_authority: 3,
                planes: vec!["world".to_string()],
                facts: vec![],
                unverified_proposals: vec![],
                query_digest: "ee".repeat(32),
                privacy_mode: "standard-vpc".to_string(),
                privacy_note: None,
                sealed_attestation_digest: None,
            },
            &sk,
        )
        .unwrap();
        let v1 = serde_json::to_value(&r1).unwrap();
        let h1 = receipt_envelope_hash(&v1).unwrap();

        let erasure_payload = ErasureReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_ERASURE_RECEIPT.to_string(),
            receipt_id: "erase_1".to_string(),
            tenant_id: "t1".to_string(),
            subject_digest_hmac: "99".repeat(32),
            request_ref: "DPDP-2026-0042".to_string(),
            key_epoch_destroyed: 1,
            erased_at: 200,
            probe_sql_hits: 0,
            probe_bm25_hits: 0,
            probe_vector_hits: 0,
            probe_ppr_hits: 0,
            compaction_completed: true,
            prev_receipt_hash: Some(h1),
            privacy_mode: "standard-vpc".to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        };
        let r2 = sign_erasure_receipt(erasure_payload.clone(), &sk).unwrap();
        assert_eq!(
            verify_erasure_receipt(&r2, None),
            VerifyStatus::ProvedForModel
        );

        // Non-zero probe hit must fail as Finding even with valid signature.
        let mut leaky = erasure_payload;
        leaky.probe_ppr_hits = 1;
        let r2_leaky = sign_erasure_receipt(leaky, &sk).unwrap();
        assert_eq!(verify_erasure_receipt(&r2_leaky, None), VerifyStatus::Finding);

        // Hash chain verification: valid chain passes, broken link fails.
        let v2 = serde_json::to_value(&r2).unwrap();
        assert!(verify_hash_chain(&[v1.clone(), v2.clone()]).is_ok());

        let mut broken_v2 = v2;
        broken_v2["payload"]["prev_receipt_hash"] = Value::String("00".repeat(32));
        assert!(matches!(
            verify_hash_chain(&[v1, broken_v2]),
            Err(ReceiptError::HashChainBroken { index: 1, .. })
        ));
    }

    #[test]
    fn receipt_metadata_serialization_and_validation() {
        let sk = test_signing_key(31);
        let base_ctx = ContextReceiptPayload {
            schema_version: ATTEST_SCHEMA_VERSION.to_string(),
            kind: KIND_CONTEXT_RECEIPT.to_string(),
            receipt_id: "rcpt_meta_1".to_string(),
            tenant_id: "t1".to_string(),
            principal_id: "agent".to_string(),
            delegated_subject_id: None,
            as_of: 100,
            recorded_as_of: 100,
            taxonomy_snapshot_id: "bb".repeat(32),
            memory_snapshot_id: "aa".repeat(32),
            prev_receipt_hash: None,
            min_authority: 3,
            planes: vec!["world".to_string()],
            facts: vec![],
            unverified_proposals: vec![],
            query_digest: "ee".repeat(32),
            privacy_mode: "standard-vpc".to_string(),
            privacy_note: None,
            sealed_attestation_digest: None,
        };

        // Standard receipt omits optional metadata fields when None and verifies cleanly.
        let r_std = sign_context_receipt(base_ctx.clone(), &sk).unwrap();
        let json_std = serde_json::to_string(&r_std).unwrap();
        assert!(!json_std.contains("privacy_note"));
        assert!(!json_std.contains("sealed_attestation_digest"));
        assert_eq!(
            verify_context_receipt(&r_std, None),
            VerifyStatus::ProvedForModel
        );

        // Custom extension privacy_mode slug with optional metadata fields round-trips cleanly.
        let mut ext = base_ctx.clone();
        ext.privacy_mode = "custom-enclave".to_string();
        ext.privacy_note = Some("Extension deployment metadata".to_string());
        ext.sealed_attestation_digest = Some("cd".repeat(32));
        let r_ext = sign_context_receipt(ext, &sk).unwrap();
        let json_ext = serde_json::to_string(&r_ext).unwrap();
        let parsed: ContextReceipt = serde_json::from_str(&json_ext).unwrap();
        assert_eq!(parsed, r_ext);
        assert_eq!(
            verify_context_receipt(&parsed, None),
            VerifyStatus::ProvedForModel
        );

        // Malformed sealed_attestation_digest -> Counterexample.
        let mut bad_digest = base_ctx.clone();
        bad_digest.sealed_attestation_digest = Some("not-a-sha256".to_string());
        let r_bad_digest = sign_context_receipt(bad_digest, &sk).unwrap();
        assert_eq!(
            verify_context_receipt(&r_bad_digest, None),
            VerifyStatus::Counterexample
        );

        // Empty or invalid privacy_mode slug -> Counterexample.
        let mut bad_mode = base_ctx;
        bad_mode.privacy_mode = "INVALID MODE!".to_string();
        let r_bad_mode = sign_context_receipt(bad_mode, &sk).unwrap();
        assert_eq!(
            verify_context_receipt(&r_bad_mode, None),
            VerifyStatus::Counterexample
        );
    }
}
