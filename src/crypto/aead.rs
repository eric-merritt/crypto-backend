use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::rand;

use crate::crypto::blob::{BlobHeader, EncryptedBlob};
use crate::crypto::error::CryptoError;

pub fn generate_dek() -> Result<[u8; 32], CryptoError> {
    let mut dek = [0u8; 32];
    rand::fill(&mut dek).map_err(|e| CryptoError::Rand(e.to_string()))?;
    Ok(dek)
}

pub fn encrypt_whole(
    plaintext: &[u8],
    aad: &[u8],
    dek: &[u8; 32],
) -> Result<EncryptedBlob, CryptoError> {
    let key = RandomizedNonceKey::new(&AES_256_GCM, dek).map_err(|_| CryptoError::Aead)?;

    let mut in_out = plaintext.to_vec();
    let nonce = key
        .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
        .map_err(|_| CryptoError::Aead)?;

    Ok(EncryptedBlob {
        header: BlobHeader {
            nonce: nonce.as_ref().to_vec(),
            aad: aad.to_vec(),
        },
        ciphertext_plus_tag: in_out,
    })
}

pub fn decrypt_whole(blob: &EncryptedBlob, dek: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    let key = RandomizedNonceKey::new(&AES_256_GCM, dek).map_err(|_| CryptoError::Aead)?;

    let mut in_out = blob.ciphertext_plus_tag.clone();
    let plaintext = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(&blob.header.nonce).map_err(|_| CryptoError::Aead)?,
            Aad::from(blob.header.aad.as_slice()),
            &mut in_out,
        )
        .map_err(|_| CryptoError::Aead)?;
    Ok(plaintext.to_vec())
}
