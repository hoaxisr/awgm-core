use std::io;

use thiserror::Error;

/// Unified error type for `awgm-desync`.
#[derive(Debug, Error)]
pub enum DesyncError {
    #[error("protocol parse error: {0}")]
    Parse(String),

    #[error("invalid split marker: {0}")]
    InvalidMarker(String),

    #[error("invalid desync profile or strategy: {0}")]
    InvalidProfile(String),

    #[error("buffer too small: needed {needed} bytes, available {available}")]
    BufferTooSmall { needed: usize, available: usize },

    #[error("QUIC cryptographic error: {0}")]
    Crypto(String),

    #[error("socket option error ({option}): {source}")]
    SocketOption {
        option: &'static str,
        #[source]
        source: io::Error,
    },

    #[error("unsupported operation on this platform or mode: {0}")]
    Unsupported(String),

    #[error("all adaptive desync strategies exhausted for target")]
    Exhausted,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, DesyncError>;
