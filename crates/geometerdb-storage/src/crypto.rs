// Purpose: Per-subject HKDF-SHA256 + AES-256-GCM envelope encryption and key wrapping for
//          cryptographic erasure (`SubjectKey`, `EnvelopeAad`, `SubjectCiphertext`, `WrappedSubjectKey`).
// Architectural layer: crates/geometerdb-storage (pure-Rust crypto, zero OpenSSL/C crypto).

//! Per-subject envelope encryption and cryptographic erasure primitives.
//!
//! ## Key Hierarchy
//! - Tenant master key `tenant_master: [u8; 32]` (held by KMS / tenant keyring)
//! - Per-subject deterministic derivation (or CSPRNG generation):
//!   `K_subject = HKDF-SHA256(ikm = tenant_master, salt = subject_id || epoch_be_u64, info = b"geometer-memory subject-key v1\0")`
//! - Per-subject wrapped storage in `subject_keys`:
//!   `wrap_subject_key` / `unwrap_subject_key` protect a `SubjectKey` under a domain-separated
//!   HKDF wrapping key derived from `tenant_master`. Shredding the wrapped key permanently
//!   destroys decryption capability for all ciphertexts sealed under that `SubjectKey`.

use std::fmt;

use aes_gcm::aead::{array::Array, Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Envelope format version (v1).
pub const ENVELOPE_VERSION: u8 = 1;

/// Minimum canonical serialized byte length of a [`SubjectCiphertext`] envelope:
/// 1-byte version + 8-byte epoch + 12-byte AES-GCM nonce + 16-byte GCM authentication tag.
pub const MIN_ENVELOPE_BYTES: usize = 1 + 8 + 12 + 16;

/// HKDF info label for deriving a per-subject data encryption key.
pub const SUBJECT_KEY_INFO: &[u8] = b"geometer-memory subject-key v1\0";

/// HKDF info label for deriving the per-subject key-wrapping key from `tenant_master`.
pub const SUBJECT_KEY_WRAP_INFO: &[u8] = b"geometer-memory subject-key-wrap v1\0";

/// Domain prefix for deterministic length-prefixed payload AAD.
pub const ENVELOPE_AAD_DOMAIN: &[u8] = b"geometer-memory envelope-aad v1\0";

/// Domain prefix for deterministic length-prefixed key-wrap AAD.
pub const WRAP_AAD_DOMAIN: &[u8] = b"geometer-memory wrap-aad v1\0";

/// Cryptographic errors returned by envelope sealing, opening, and key wrapping.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("CSPRNG failure: {0}")]
    RandomFailure(String),

    #[error("AEAD encryption failed")]
    EncryptionFailed,

    #[error("AEAD authentication failed (wrong key, tampered ciphertext, or wrong AAD)")]
    AuthenticationFailed,

    #[error("unsupported envelope version: expected {expected}, got {got}")]
    UnsupportedVersion { expected: u8, got: u8 },

    #[error("subject key epoch mismatch: key epoch {key_epoch}, ciphertext epoch {ciphertext_epoch}")]
    EpochMismatch {
        key_epoch: u64,
        ciphertext_epoch: u64,
    },

    #[error("malformed ciphertext encoding: {0}")]
    MalformedCiphertext(String),

    #[error("invalid key material length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
}

/// Length-prefix helper `u32be(len(s)) || s`.
fn append_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Zeroizing wrapper for a 32-byte per-subject AES-256-GCM encryption key and its rotation epoch.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SubjectKey {
    key: [u8; 32],
    epoch: u64,
}

impl SubjectKey {
    /// Construct a `SubjectKey` from raw 32-byte key material and epoch.
    pub fn from_raw(key: [u8; 32], epoch: u64) -> Self {
        Self { key, epoch }
    }

    /// Generate a fresh CSPRNG 32-byte `SubjectKey` for `epoch` (ideal for wrapped key tables
    /// where shredding the wrapped key destroys the only copy of the random key material).
    pub fn generate(epoch: u64) -> Result<Self, CryptoError> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| CryptoError::RandomFailure(e.to_string()))?;
        Ok(Self { key, epoch })
    }

    /// Key epoch (monotonic rotation counter).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Borrow the raw 32-byte key slice.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// Constant-time equality comparison on both key bytes and epoch.
    pub fn ct_eq_key(&self, other: &Self) -> bool {
        bool::from(self.key.ct_eq(&other.key)) && self.epoch == other.epoch
    }
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectKey")
            .field("epoch", &self.epoch)
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Derive a deterministic per-subject key via HKDF-SHA256:
/// `K_subject = HKDF-SHA256(ikm = tenant_master, salt = subject_id || epoch_be_u64, info = b"geometer-memory subject-key v1\0")`.
pub fn derive_subject_key(
    tenant_master: &[u8; 32],
    subject_id: &str,
    epoch: u64,
) -> SubjectKey {
    let mut salt = Vec::with_capacity(subject_id.len() + 8);
    salt.extend_from_slice(subject_id.as_bytes());
    salt.extend_from_slice(&epoch.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), tenant_master);
    let mut key = [0u8; 32];
    hk.expand(SUBJECT_KEY_INFO, &mut key)
        .expect("32-byte HKDF-SHA256 output is always valid");
    SubjectKey { key, epoch }
}

/// Authenticated Additional Data (AAD) binding a ciphertext strictly to its
/// tenant, subject, record identifier, and epistemic plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeAad {
    pub tenant_id: String,
    pub subject_id: String,
    pub record_id: String,
    pub plane: String,
}

impl EnvelopeAad {
    /// Deterministic length-prefixed AAD bytes preventing field-boundary ambiguity:
    /// `ENVELOPE_AAD_DOMAIN || lp(tenant_id) || lp(subject_id) || lp(record_id) || lp(plane)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let cap = ENVELOPE_AAD_DOMAIN.len()
            + 16
            + self.tenant_id.len()
            + self.subject_id.len()
            + self.record_id.len()
            + self.plane.len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(ENVELOPE_AAD_DOMAIN);
        append_lp(&mut out, self.tenant_id.as_bytes());
        append_lp(&mut out, self.subject_id.as_bytes());
        append_lp(&mut out, self.record_id.as_bytes());
        append_lp(&mut out, self.plane.as_bytes());
        out
    }
}

/// Authenticated ciphertext envelope for a subject-scoped record payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectCiphertext {
    pub version: u8,
    pub epoch: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl SubjectCiphertext {
    /// Compact canonical binary serialization: `version:u8 | epoch:u64be | nonce:[u8;12] | ciphertext`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 12 + self.ciphertext.len());
        out.push(self.version);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Parse from compact binary serialization produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < MIN_ENVELOPE_BYTES {
            return Err(CryptoError::MalformedCiphertext(format!(
                "ciphertext envelope too short: {} bytes",
                bytes.len()
            )));
        }
        let version = bytes[0];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::UnsupportedVersion {
                expected: ENVELOPE_VERSION,
                got: version,
            });
        }
        let epoch = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
        let nonce: [u8; 12] = bytes[9..21].try_into().unwrap();
        let ciphertext = bytes[21..].to_vec();
        Ok(Self {
            version,
            epoch,
            nonce,
            ciphertext,
        })
    }
}

fn build_authenticated_aad(version: u8, epoch: u64, aad: &EnvelopeAad) -> Vec<u8> {
    let mut full = aad.to_bytes();
    full.push(version);
    full.extend_from_slice(&epoch.to_be_bytes());
    full
}

/// Seal `plaintext` under `key` and `aad` using a fresh 12-byte CSPRNG nonce (`getrandom`).
pub fn seal_payload(
    key: &SubjectKey,
    aad: &EnvelopeAad,
    plaintext: &[u8],
) -> Result<SubjectCiphertext, CryptoError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| CryptoError::RandomFailure(e.to_string()))?;
    seal_payload_with_nonce(key, aad, nonce, plaintext)
}

/// Seal `plaintext` under `key`, `aad`, and an explicit 12-byte `nonce` (for deterministic test vectors).
pub fn seal_payload_with_nonce(
    key: &SubjectKey,
    aad: &EnvelopeAad,
    nonce: [u8; 12],
    plaintext: &[u8],
) -> Result<SubjectCiphertext, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&key.key).map_err(|_| CryptoError::EncryptionFailed)?;
    let full_aad = build_authenticated_aad(ENVELOPE_VERSION, key.epoch, aad);
    let aead_nonce = Array(nonce);
    let ciphertext = cipher
        .encrypt(
            &aead_nonce,
            Payload {
                msg: plaintext,
                aad: &full_aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(SubjectCiphertext {
        version: ENVELOPE_VERSION,
        epoch: key.epoch,
        nonce,
        ciphertext,
    })
}

/// Authenticate and decrypt `sealed` using `key` and `aad`.
pub fn open_payload(
    key: &SubjectKey,
    aad: &EnvelopeAad,
    sealed: &SubjectCiphertext,
) -> Result<Vec<u8>, CryptoError> {
    if sealed.version != ENVELOPE_VERSION {
        return Err(CryptoError::UnsupportedVersion {
            expected: ENVELOPE_VERSION,
            got: sealed.version,
        });
    }
    if sealed.epoch != key.epoch {
        return Err(CryptoError::EpochMismatch {
            key_epoch: key.epoch,
            ciphertext_epoch: sealed.epoch,
        });
    }
    let cipher =
        Aes256Gcm::new_from_slice(&key.key).map_err(|_| CryptoError::AuthenticationFailed)?;
    let full_aad = build_authenticated_aad(sealed.version, sealed.epoch, aad);
    let aead_nonce = Array(sealed.nonce);
    cipher
        .decrypt(
            &aead_nonce,
            Payload {
                msg: &sealed.ciphertext,
                aad: &full_aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Wrapped per-subject key persisted in the `subject_keys` table; shredding this record
/// permanently destroys decryption capability for the subject's epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedSubjectKey {
    pub version: u8,
    pub epoch: u64,
    pub nonce: [u8; 12],
    pub wrapped_key: Vec<u8>,
}

impl WrappedSubjectKey {
    /// Overwrite and clear wrapped key bytes in memory (used during shredding).
    pub fn shred(&mut self) {
        self.wrapped_key.zeroize();
        self.wrapped_key.clear();
        self.nonce.zeroize();
    }
}

fn derive_wrapping_key(tenant_master: &[u8; 32], subject_id: &str, epoch: u64) -> [u8; 32] {
    let mut salt = Vec::with_capacity(subject_id.len() + 8);
    salt.extend_from_slice(subject_id.as_bytes());
    salt.extend_from_slice(&epoch.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), tenant_master);
    let mut kek = [0u8; 32];
    hk.expand(SUBJECT_KEY_WRAP_INFO, &mut kek)
        .expect("32-byte HKDF-SHA256 output is always valid");
    kek
}

fn wrap_aad(version: u8, subject_id: &str, epoch: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 1 + 4 + subject_id.len() + 8);
    out.extend_from_slice(WRAP_AAD_DOMAIN);
    out.push(version);
    append_lp(&mut out, subject_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out
}

/// Wrap `subject_key` under a domain-separated key-wrapping key derived from `tenant_master`
/// using a fresh 12-byte CSPRNG nonce.
pub fn wrap_subject_key(
    tenant_master: &[u8; 32],
    subject_id: &str,
    subject_key: &SubjectKey,
) -> Result<WrappedSubjectKey, CryptoError> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| CryptoError::RandomFailure(e.to_string()))?;
    wrap_subject_key_with_nonce(tenant_master, subject_id, nonce, subject_key)
}

/// Deterministic variant of [`wrap_subject_key`] with explicit 12-byte `nonce`.
pub fn wrap_subject_key_with_nonce(
    tenant_master: &[u8; 32],
    subject_id: &str,
    nonce: [u8; 12],
    subject_key: &SubjectKey,
) -> Result<WrappedSubjectKey, CryptoError> {
    let mut kek = derive_wrapping_key(tenant_master, subject_id, subject_key.epoch);
    let cipher = Aes256Gcm::new_from_slice(&kek).map_err(|_| CryptoError::EncryptionFailed)?;
    let aad = wrap_aad(ENVELOPE_VERSION, subject_id, subject_key.epoch);
    let aead_nonce = Array(nonce);
    let res = cipher.encrypt(
        &aead_nonce,
        Payload {
            msg: &subject_key.key,
            aad: &aad,
        },
    );
    kek.zeroize();
    let wrapped_key = res.map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(WrappedSubjectKey {
        version: ENVELOPE_VERSION,
        epoch: subject_key.epoch,
        nonce,
        wrapped_key,
    })
}

/// Unwrap a [`WrappedSubjectKey`] using `tenant_master` and `subject_id`.
pub fn unwrap_subject_key(
    tenant_master: &[u8; 32],
    subject_id: &str,
    wrapped: &WrappedSubjectKey,
) -> Result<SubjectKey, CryptoError> {
    if wrapped.version != ENVELOPE_VERSION {
        return Err(CryptoError::UnsupportedVersion {
            expected: ENVELOPE_VERSION,
            got: wrapped.version,
        });
    }
    let mut kek = derive_wrapping_key(tenant_master, subject_id, wrapped.epoch);
    let cipher = Aes256Gcm::new_from_slice(&kek).map_err(|_| CryptoError::AuthenticationFailed)?;
    let aad = wrap_aad(wrapped.version, subject_id, wrapped.epoch);
    let aead_nonce = Array(wrapped.nonce);
    let res = cipher.decrypt(
        &aead_nonce,
        Payload {
            msg: &wrapped.wrapped_key,
            aad: &aad,
        },
    );
    kek.zeroize();
    let mut raw = res.map_err(|_| CryptoError::AuthenticationFailed)?;
    if raw.len() != 32 {
        let len = raw.len();
        raw.zeroize();
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            got: len,
        });
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    raw.zeroize();
    Ok(SubjectKey {
        key,
        epoch: wrapped.epoch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_aad() -> EnvelopeAad {
        EnvelopeAad {
            tenant_id: "tenant_acme".into(),
            subject_id: "subj_alice".into(),
            record_id: "rec_0001".into(),
            plane: "world".into(),
        }
    }

    #[test]
    fn derive_subject_key_is_deterministic_and_domain_separated() {
        let master = [0x42u8; 32];
        let k1 = derive_subject_key(&master, "alice", 1);
        let k1_again = derive_subject_key(&master, "alice", 1);
        let k2_epoch = derive_subject_key(&master, "alice", 2);
        let k_bob = derive_subject_key(&master, "bob", 1);

        assert!(k1.ct_eq_key(&k1_again));
        assert!(!k1.ct_eq_key(&k2_epoch));
        assert!(!k1.ct_eq_key(&k_bob));
        assert_ne!(k1.as_bytes(), k2_epoch.as_bytes());
        assert_ne!(k1.as_bytes(), k_bob.as_bytes());
        assert!(format!("{k1:?}").contains("redacted"));
    }

    #[test]
    fn seal_open_roundtrip_and_binary_serialization() {
        let master = [0x11u8; 32];
        let key = derive_subject_key(&master, "subj_alice", 3);
        let aad = sample_aad();
        let plaintext = b"{\"preference\":\"dark_mode\",\"limit\":250}";

        let sealed = seal_payload(&key, &aad, plaintext).unwrap();
        assert_eq!(sealed.version, ENVELOPE_VERSION);
        assert_eq!(sealed.epoch, 3);
        assert_ne!(sealed.ciphertext.as_slice(), plaintext);

        let opened = open_payload(&key, &aad, &sealed).unwrap();
        assert_eq!(opened, plaintext);

        let wire = sealed.to_bytes();
        let decoded = SubjectCiphertext::from_bytes(&wire).unwrap();
        assert_eq!(decoded, sealed);
        assert_eq!(open_payload(&key, &aad, &decoded).unwrap(), plaintext);
    }

    #[test]
    fn deterministic_seal_with_fixed_nonce_is_reproducible() {
        let master = [0x99u8; 32];
        let key = derive_subject_key(&master, "subj_alice", 1);
        let aad = sample_aad();
        let nonce = [0x01u8; 12];

        let c1 = seal_payload_with_nonce(&key, &aad, nonce, b"hello world").unwrap();
        let c2 = seal_payload_with_nonce(&key, &aad, nonce, b"hello world").unwrap();
        assert_eq!(c1, c2);
        assert_eq!(open_payload(&key, &aad, &c1).unwrap(), b"hello world");
    }

    #[test]
    fn wrong_aad_or_tampered_ciphertext_is_rejected() {
        let master = [0x22u8; 32];
        let key = derive_subject_key(&master, "subj_alice", 1);
        let aad = sample_aad();
        let sealed = seal_payload(&key, &aad, b"sensitive memory").unwrap();

        let mut bad_tenant = aad.clone();
        bad_tenant.tenant_id = "tenant_other".into();
        assert_eq!(
            open_payload(&key, &bad_tenant, &sealed),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_subject = aad.clone();
        bad_subject.subject_id = "subj_mallory".into();
        assert_eq!(
            open_payload(&key, &bad_subject, &sealed),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_record = aad.clone();
        bad_record.record_id = "rec_9999".into();
        assert_eq!(
            open_payload(&key, &bad_record, &sealed),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_plane = aad.clone();
        bad_plane.plane = "opinion".into();
        assert_eq!(
            open_payload(&key, &bad_plane, &sealed),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 0xFF;
        assert_eq!(
            open_payload(&key, &aad, &tampered),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut bad_epoch = sealed.clone();
        bad_epoch.epoch = 2;
        assert!(matches!(
            open_payload(&key, &aad, &bad_epoch),
            Err(CryptoError::EpochMismatch { .. })
        ));
    }

    #[test]
    fn wrap_unwrap_and_key_shredding_permanently_erases_subject() {
        let master = [0x77u8; 32];
        let aad = sample_aad();
        let plaintext = b"gdpr right-to-be-forgotten payload";

        let key = SubjectKey::generate(1).unwrap();
        let mut wrapped = wrap_subject_key(&master, &aad.subject_id, &key).unwrap();
        let sealed = seal_payload(&key, &aad, plaintext).unwrap();

        drop(key);
        let unwrapped = unwrap_subject_key(&master, &aad.subject_id, &wrapped).unwrap();
        assert_eq!(open_payload(&unwrapped, &aad, &sealed).unwrap(), plaintext);
        drop(unwrapped);

        assert!(matches!(
            unwrap_subject_key(&master, "subj_other", &wrapped),
            Err(CryptoError::AuthenticationFailed)
        ));

        wrapped.shred();
        assert!(wrapped.wrapped_key.is_empty());
        assert!(matches!(
            unwrap_subject_key(&master, &aad.subject_id, &wrapped),
            Err(CryptoError::AuthenticationFailed)
        ));

        let replacement = SubjectKey::generate(1).unwrap();
        assert_eq!(
            open_payload(&replacement, &aad, &sealed),
            Err(CryptoError::AuthenticationFailed)
        );
    }
}
