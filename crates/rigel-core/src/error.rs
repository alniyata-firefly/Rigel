use thiserror::Error;

#[derive(Debug, Error)]
pub enum RigelError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("plugin error: {0}")]
    Plugin(String),
    #[error("protocol error: {0}")]
    Proto(#[from] rigel_proto::ProtoError),
    #[error("network error: {0}")]
    Network(String),
    #[error("upstream response spoof/mismatch error: {0}")]
    SpoofMismatch(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl RigelError {
    #[inline]
    pub fn is_spoof_mismatch(&self) -> bool {
        matches!(self, Self::SpoofMismatch(_))
    }
}

pub type Result<T> = std::result::Result<T, RigelError>;
