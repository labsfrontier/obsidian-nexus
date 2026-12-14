//! Typed error hierarchy for `obsidian-core`.

use thiserror::Error;

/// Unified error type returned across all `obsidian-core` subsystems.
#[derive(Debug, Error)]
pub enum NexusError {
    /// Requested resource (campaign, rule, host, or edge) was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Caller supplied invalid input parameters or malformed configuration.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Regular expression compilation failed for a detection rule.
    #[error("invalid rule regex: {0}")]
    InvalidRegex(#[from] regex::Error),

    /// Cryptographic vault signature, hash, or proof failure.
    #[error("vault integrity error: {0}")]
    VaultIntegrity(String),

    /// Serialization or deserialization error.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Network, filesystem, or terminal I/O failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Hex decoding failure.
    #[error("hex decode error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    /// Internal concurrency or state invariant error.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience result alias for `obsidian-core`.
pub type Result<T> = std::result::Result<T, NexusError>;
