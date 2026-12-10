// Purpose: Unified error and result types for `geometerdb-storage`.
// Architectural layer: crates/geometerdb-storage (pure-Rust envelope crypto and key-shredding).

use thiserror::Error;

/// Errors surfaced by the `geometerdb-storage` crate.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Convenience result alias for `geometerdb-storage`.
pub type Result<T> = std::result::Result<T, StorageError>;
