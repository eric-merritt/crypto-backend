use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Generation of random bytes failed")]
    Rand(String),

    #[error("AEAD error")]
    Aead,

    #[error("Blob formatting error detected.")]
    Blob(String),
}
