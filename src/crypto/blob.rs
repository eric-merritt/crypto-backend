use crate::crypto::error::CryptoError;

pub const MAGIC: &[u8; 8] = b"ITARv001";
pub const VERSION: u32 = 1;

#[derive(Debug, Clone)]
pub struct BlobHeader {
    pub nonce: Vec<u8>,
    pub aad: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EncryptedBlob {
    pub header: BlobHeader,
    pub ciphertext_plus_tag: Vec<u8>,
}

impl EncryptedBlob {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());

        out.extend_from_slice(&(self.header.nonce.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.header.nonce);

        out.extend_from_slice(&(self.header.aad.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.header.aad);

        out.extend_from_slice(&self.ciphertext_plus_tag);
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        let mut i = 0usize;

        fn need(b: &[u8], i: usize, n: usize) -> Result<(), CryptoError> {
            if b.len() < i + n {
                return Err(CryptoError::Blob("truncated".into()));
            }
            Ok(())
        }

        need(b, i, 8 + 4)?;
        if &b[i..i + 8] != MAGIC {
            return Err(CryptoError::Blob("bad magic".into()));
        }
        i += 8;

        let _version = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        i += 4;

        need(b, i, 4)?;
        let nonce_len = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        i += 4;

        need(b, i, nonce_len)?;
        let nonce = b[i..i + nonce_len].to_vec();
        i += nonce_len;

        need(b, i, 4)?;
        let aad_len = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        i += 4;

        need(b, i, aad_len)?;
        let aad = b[i..i + aad_len].to_vec();
        i += aad_len;

        let ciphertext_plus_tag = b[i..].to_vec();
        if ciphertext_plus_tag.is_empty() {
            return Err(CryptoError::Blob("Missing ciphertext".into()));
        }

        Ok(EncryptedBlob {
            header: BlobHeader { nonce, aad },
            ciphertext_plus_tag,
        })
    }
}
