// Purpose: Public module exports for `geometerdb-storage`.
// Architectural layer: crates/geometerdb-storage (pure-Rust envelope crypto and key-shredding).

//! `geometerdb-storage`: pure-Rust per-subject envelope encryption and cryptographic erasure
//! primitives for GeometerDB.
//!
//! Provides:
//! - [`crypto`]: per-subject HKDF-SHA256 + AES-256-GCM envelope encryption and key-wrapping erasure
//! - [`error`]: unified [`StorageError`] and [`Result`] types

pub mod crypto;
pub mod error;

pub use crypto::{
    derive_subject_key, open_payload, seal_payload, seal_payload_with_nonce, unwrap_subject_key,
    wrap_subject_key, wrap_subject_key_with_nonce, CryptoError, EnvelopeAad, SubjectCiphertext,
    SubjectKey, WrappedSubjectKey, ENVELOPE_VERSION,
};
pub use error::{Result, StorageError};
