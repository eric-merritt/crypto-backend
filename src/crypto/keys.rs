use crate::crypto::error::CryptoError;

pub fn wrap_dek_for_server(_server_pubkey: &[u8], dek: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    // TODO: implement HPKE/age/etc. Keep the interface here so the rest of your app stays stable.
    Ok(dek.to_vec())
}

pub fn unwrap_dek_on_server(
    _server_privkey: &[u8],
    wrapped: &[u8],
) -> Result<[u8; 32], CryptoError> {
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&wrapped[..32]);
    Ok(dek)
}
