// Purpose: Multi-key rotation, revocation, and deterministic key ID (`gdbk_...`) support for offline verification.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::merkle::sha256_hex;

/// Compute the canonical deterministic key identifier (`gdbk_<16 lowercase hex chars>`)
/// for a 32-byte Ed25519 public key encoded as 64 lowercase hexadecimal characters.
///
/// The key ID is `format!("gdbk_{}", &sha256_hex(pubkey_bytes)[..16])`, which is
/// compatible with existing `geometer-memory-attest/1` receipts without changing receipt schemas.
pub fn key_id_for_pubkey_hex(pubkey_hex: &str) -> Result<String, String> {
    if pubkey_hex.len() != 64
        || !pubkey_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "invalid pubkey_hex: expected 64 lowercase hex characters (32 bytes), got '{}' (len={})",
            pubkey_hex,
            pubkey_hex.len()
        ));
    }
    let bytes = hex::decode(pubkey_hex).map_err(|e| format!("invalid pubkey_hex: {e}"))?;
    let digest = sha256_hex(&bytes);
    Ok(format!("gdbk_{}", &digest[..16]))
}

/// Lifecycle status of a signing key inside a [`TrustedKeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatus {
    /// Currently active signing key.
    Active,
    /// Rotated historical signing key still trusted for verifying past receipts.
    Retired,
    /// Explicitly revoked signing key that must fail verification.
    Revoked,
}

impl KeyStatus {
    /// Return the canonical lowercase string representation of this status.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }
}

fn default_active_status() -> KeyStatus {
    KeyStatus::Active
}

/// Single key entry in a [`TrustedKeyRing`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub pubkey_hex: String,
    #[serde(default = "default_active_status")]
    pub status: KeyStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<i64>,
}

/// Offline snapshot of trusted, retired, and revoked Ed25519 signer keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyRing {
    pub keys: Vec<TrustedKeyEntry>,
}

impl TrustedKeyRing {
    /// Deserialize and validate a [`TrustedKeyRing`] from JSON.
    ///
    /// Validates that:
    /// - The keyring is non-empty.
    /// - Every `pubkey_hex` is 64 lowercase hexadecimal characters (32 bytes).
    /// - Every optional `kid` matches [`key_id_for_pubkey_hex`].
    /// - Every optional `[not_before_ms, not_after_ms]` window has `not_before_ms <= not_after_ms`.
    /// - No duplicate `pubkey_hex` entries carry conflicting [`KeyStatus`] values.
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let ring: Self =
            serde_json::from_str(raw).map_err(|e| format!("invalid trusted keyring JSON: {e}"))?;
        ring.validate()?;
        Ok(ring)
    }

    /// Validate all structural and consistency invariants on this keyring.
    pub fn validate(&self) -> Result<(), String> {
        if self.keys.is_empty() {
            return Err("trusted keyring must contain at least one key".to_string());
        }

        let mut seen: HashMap<&str, KeyStatus> = HashMap::with_capacity(self.keys.len());
        for (idx, entry) in self.keys.iter().enumerate() {
            let canonical_kid = key_id_for_pubkey_hex(&entry.pubkey_hex)
                .map_err(|e| format!("keys[{idx}]: {e}"))?;
            if let Some(ref supplied_kid) = entry.kid {
                if supplied_kid != &canonical_kid {
                    return Err(format!(
                        "keys[{idx}]: supplied kid '{supplied_kid}' does not match canonical kid '{canonical_kid}'"
                    ));
                }
            }
            if let (Some(not_before), Some(not_after)) = (entry.not_before_ms, entry.not_after_ms) {
                if not_before > not_after {
                    return Err(format!(
                        "keys[{idx}]: not_before_ms ({not_before}) exceeds not_after_ms ({not_after})"
                    ));
                }
            }
            if let Some(&prev_status) = seen.get(entry.pubkey_hex.as_str()) {
                if prev_status != entry.status {
                    return Err(format!(
                        "keys[{idx}]: duplicate pubkey {} has conflicting statuses ('{}' vs '{}')",
                        entry.pubkey_hex,
                        prev_status.as_str(),
                        entry.status.as_str()
                    ));
                }
            } else {
                seen.insert(entry.pubkey_hex.as_str(), entry.status);
            }
        }
        Ok(())
    }

    /// Construct a [`TrustedKeyRing`] marking every supplied public key as [`KeyStatus::Active`].
    pub fn from_pubkeys(pubkeys: &[String]) -> Result<Self, String> {
        if pubkeys.is_empty() {
            return Err("trusted keyring requires at least one public key".to_string());
        }
        let mut ring = Self::default();
        for pk in pubkeys {
            ring.add_active(pk.clone(), None)?;
        }
        Ok(ring)
    }

    /// Construct a [`TrustedKeyRing`] with a single [`KeyStatus::Active`] key.
    pub fn with_active(pubkey_hex: impl Into<String>) -> Result<Self, String> {
        let mut ring = Self::default();
        ring.add_active(pubkey_hex, None)?;
        Ok(ring)
    }

    /// Add an [`KeyStatus::Active`] key to this keyring, rejecting conflicting statuses.
    pub fn add_active(
        &mut self,
        pubkey_hex: impl Into<String>,
        label: Option<String>,
    ) -> Result<&mut Self, String> {
        self.add_entry(pubkey_hex.into(), KeyStatus::Active, label)
    }

    /// Add a [`KeyStatus::Retired`] key to this keyring, rejecting conflicting statuses.
    pub fn add_retired(
        &mut self,
        pubkey_hex: impl Into<String>,
        label: Option<String>,
    ) -> Result<&mut Self, String> {
        self.add_entry(pubkey_hex.into(), KeyStatus::Retired, label)
    }

    /// Add a [`KeyStatus::Revoked`] key to this keyring, rejecting conflicting statuses.
    pub fn add_revoked(
        &mut self,
        pubkey_hex: impl Into<String>,
        label: Option<String>,
    ) -> Result<&mut Self, String> {
        self.add_entry(pubkey_hex.into(), KeyStatus::Revoked, label)
    }

    fn add_entry(
        &mut self,
        pubkey_hex: String,
        status: KeyStatus,
        label: Option<String>,
    ) -> Result<&mut Self, String> {
        let kid = key_id_for_pubkey_hex(&pubkey_hex)?;
        if let Some(existing) = self
            .keys
            .iter_mut()
            .find(|e| e.pubkey_hex.eq_ignore_ascii_case(&pubkey_hex))
        {
            if existing.status != status {
                return Err(format!(
                    "pubkey {pubkey_hex} already present in keyring with conflicting status '{}' (cannot add as '{}')",
                    existing.status.as_str(),
                    status.as_str()
                ));
            }
            if existing.label.is_none() && label.is_some() {
                existing.label = label;
            }
            return Ok(self);
        }

        self.keys.push(TrustedKeyEntry {
            kid: Some(kid),
            pubkey_hex,
            status,
            label,
            not_before_ms: None,
            not_after_ms: None,
        });
        Ok(self)
    }

    /// Look up a key entry by public key hex (case-insensitive match normalized to lowercase).
    pub fn lookup(&self, pubkey_hex: &str) -> Option<&TrustedKeyEntry> {
        let normalized = pubkey_hex.to_ascii_lowercase();
        self.keys
            .iter()
            .find(|entry| entry.pubkey_hex.eq_ignore_ascii_case(&normalized))
    }

    /// Compute and validate the canonical key ID for `entry`.
    pub fn effective_kid(entry: &TrustedKeyEntry) -> Result<String, String> {
        let canonical = key_id_for_pubkey_hex(&entry.pubkey_hex)?;
        if let Some(ref supplied) = entry.kid {
            if supplied != &canonical {
                return Err(format!(
                    "supplied kid '{supplied}' does not match canonical kid '{canonical}'"
                ));
            }
        }
        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PK_A: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    const PK_B: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const PK_C: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn key_id_is_deterministic_and_validates_lowercase_64_hex() {
        let kid1 = key_id_for_pubkey_hex(PK_A).expect("valid pubkey");
        let kid2 = key_id_for_pubkey_hex(PK_A).expect("valid pubkey");
        assert_eq!(kid1, kid2);
        assert!(kid1.starts_with("gdbk_"));
        assert_eq!(kid1.len(), 5 + 16);

        // Uppercase rejected
        assert!(key_id_for_pubkey_hex(&PK_A.to_ascii_uppercase()).is_err());
        // Short hex rejected
        assert!(key_id_for_pubkey_hex("abcd").is_err());
        // Non-hex rejected
        assert!(key_id_for_pubkey_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn keyring_builders_lookup_and_status_helpers() {
        let mut ring = TrustedKeyRing::with_active(PK_A).expect("active key");
        ring.add_retired(PK_B, Some("2025-q4".to_string()))
            .expect("retired key")
            .add_revoked(PK_C, Some("compromised".to_string()))
            .expect("revoked key");

        assert_eq!(ring.keys.len(), 3);
        assert_eq!(ring.lookup(PK_A).unwrap().status, KeyStatus::Active);
        assert_eq!(ring.lookup(PK_A).unwrap().status.as_str(), "active");
        // Case-insensitive lookup
        assert_eq!(
            ring.lookup(&PK_B.to_ascii_uppercase()).unwrap().status,
            KeyStatus::Retired
        );
        assert_eq!(ring.lookup(PK_B).unwrap().status.as_str(), "retired");
        assert_eq!(ring.lookup(PK_C).unwrap().status, KeyStatus::Revoked);
        assert_eq!(ring.lookup(PK_C).unwrap().status.as_str(), "revoked");
        assert!(ring.lookup(&"ff".repeat(32)).is_none());

        let expected_kid = key_id_for_pubkey_hex(PK_A).unwrap();
        assert_eq!(
            TrustedKeyRing::effective_kid(ring.lookup(PK_A).unwrap()).unwrap(),
            expected_kid
        );
    }

    #[test]
    fn keyring_rejects_duplicate_conflicting_status() {
        let mut ring = TrustedKeyRing::with_active(PK_A).unwrap();
        // Adding same key with same status is idempotent
        ring.add_active(PK_A, Some("primary".to_string())).unwrap();
        assert_eq!(ring.keys.len(), 1);
        assert_eq!(ring.keys[0].label.as_deref(), Some("primary"));

        // Adding same key with conflicting status fails
        let err = ring.add_revoked(PK_A, None).unwrap_err();
        assert!(err.contains("conflicting status"));

        let conflicting_json = format!(
            r#"{{"keys":[{{"pubkey_hex":"{PK_A}","status":"active"}},{{"pubkey_hex":"{PK_A}","status":"revoked"}}]}}"#
        );
        let json_err = TrustedKeyRing::from_json(&conflicting_json).unwrap_err();
        assert!(json_err.contains("conflicting statuses"));
    }

    #[test]
    fn keyring_from_json_validates_empty_invalid_hex_and_kid_mismatch() {
        assert!(TrustedKeyRing::from_json(r#"{"keys":[]}"#).is_err());
        assert!(TrustedKeyRing::from_pubkeys(&[]).is_err());

        let invalid_hex_json = r#"{"keys":[{"pubkey_hex":"not_hex","status":"active"}]}"#;
        assert!(TrustedKeyRing::from_json(invalid_hex_json).is_err());

        let wrong_kid_json = format!(
            r#"{{"keys":[{{"kid":"gdbk_0000000000000000","pubkey_hex":"{PK_A}","status":"active"}}]}}"#
        );
        let err = TrustedKeyRing::from_json(&wrong_kid_json).unwrap_err();
        assert!(err.contains("does not match canonical kid"));

        // Invalid validity window (not_before_ms > not_after_ms)
        let bad_window_json = format!(
            r#"{{"keys":[{{"pubkey_hex":"{PK_A}","status":"active","not_before_ms":2000,"not_after_ms":1000}}]}}"#
        );
        assert!(TrustedKeyRing::from_json(&bad_window_json).is_err());
    }

    #[test]
    fn keyring_json_round_trip_and_default_status() {
        let mut ring = TrustedKeyRing::with_active(PK_A).unwrap();
        ring.add_retired(PK_B, Some("rotated-2025".to_string()))
            .unwrap();
        ring.add_revoked(PK_C, Some("revoked-incident-1".to_string()))
            .unwrap();
        ring.keys[0].not_before_ms = Some(1_700_000_000_000);
        ring.keys[0].not_after_ms = Some(1_800_000_000_000);

        let serialized = serde_json::to_string_pretty(&ring).expect("serialize");
        let parsed = TrustedKeyRing::from_json(&serialized).expect("round-trip");
        assert_eq!(ring, parsed);

        // Omitting `status` and `kid` defaults status to `active`
        let minimal_json = format!(r#"{{"keys":[{{"pubkey_hex":"{PK_A}"}}]}}"#);
        let minimal = TrustedKeyRing::from_json(&minimal_json).expect("minimal json");
        assert_eq!(minimal.keys[0].status, KeyStatus::Active);
        assert_eq!(minimal.keys[0].kid, None);
        assert_eq!(
            TrustedKeyRing::effective_kid(&minimal.keys[0]).unwrap(),
            key_id_for_pubkey_hex(PK_A).unwrap()
        );
    }
}
