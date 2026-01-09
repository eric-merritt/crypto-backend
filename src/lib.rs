pub mod crypto;

// Optional: re-export the “public surface” you want consumers to use.
pub use crypto::aead::{decrypt_whole, encrypt_whole, generate_dek};
pub use crypto::blob::{BlobHeader, EncryptedBlob};
pub use crypto::error::CryptoError;
