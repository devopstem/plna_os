//! Cryptographic primitives for PLNA Store. Fail closed.
#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha512};
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("DENIED: I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("DENIED: public key must be 32 raw bytes")]
    BadPublicKey,
    #[error("DENIED: private key must be 32 raw bytes")]
    BadPrivateKey,
    #[error("DENIED: signature must be 64 raw bytes")]
    BadSignature,
    #[error("DENIED: Ed25519 signature invalid")]
    VerifyFailed,
    #[error("DENIED: content hash must be sha512:<128 hex>")]
    BadHashFormat,
    #[error("DENIED: SHA-512 mismatch")]
    HashMismatch,
}

/// Load a raw 32-byte Ed25519 public key.
pub fn load_public_key_raw(path: &Path) -> Result<[u8; 32], CryptoError> {
    let bytes = fs::read(path)?;
    if bytes.len() != 32 {
        return Err(CryptoError::BadPublicKey);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Sign message with raw 32-byte Ed25519 seed. Returns 64-byte signature.
pub fn sign_ed25519(message: &[u8], private_seed32: &[u8; 32]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(private_seed32);
    sk.sign(message).to_bytes()
}

/// Write detached `path.sig` (64 raw bytes) over file contents.
pub fn sign_detached_file(path: &Path, private_seed32: &[u8; 32]) -> Result<(), CryptoError> {
    let msg = fs::read(path)?;
    let sig = sign_ed25519(&msg, private_seed32);
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(CryptoError::BadSignature)?;
    let sig_file = path.with_file_name(format!("{name}.sig"));
    fs::write(sig_file, sig)?;
    Ok(())
}

pub fn load_private_key_raw(path: &Path) -> Result<[u8; 32], CryptoError> {
    let bytes = fs::read(path)?;
    if bytes.len() != 32 {
        return Err(CryptoError::BadPrivateKey);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Ed25519 public key for a raw 32-byte seed. Used to verify a catalog
/// before the same seed re-signs it.
pub fn public_key_from_seed(private_seed32: &[u8; 32]) -> [u8; 32] {
    *SigningKey::from_bytes(private_seed32)
        .verifying_key()
        .as_bytes()
}

/// Verify Ed25519 over `message` with raw 32-byte pubkey and 64-byte signature.
pub fn verify_ed25519(
    message: &[u8],
    signature64: &[u8],
    public_key32: &[u8; 32],
) -> Result<(), CryptoError> {
    if signature64.len() != 64 {
        return Err(CryptoError::BadSignature);
    }
    let vk = VerifyingKey::from_bytes(public_key32).map_err(|_| CryptoError::BadPublicKey)?;
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(signature64);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(message, &sig)
        .map_err(|_| CryptoError::VerifyFailed)
}

/// Verify detached signature file `path` + `.sig` (raw 64 bytes) over file bytes.
pub fn verify_detached_file(path: &Path, public_key32: &[u8; 32]) -> Result<(), CryptoError> {
    let msg = fs::read(path)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(CryptoError::BadSignature)?;
    let sig_file = path.with_file_name(format!("{name}.sig"));
    let sig = fs::read(&sig_file)?;
    verify_ed25519(&msg, &sig, public_key32)
}

pub fn sha512_hex(data: &[u8]) -> String {
    let mut h = Sha512::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Parse `sha512:<128 hex>` and compare to file contents.
pub fn verify_content_sha512(path: &Path, content_hash: &str) -> Result<(), CryptoError> {
    let prefix = "sha512:";
    if !content_hash.starts_with(prefix) {
        return Err(CryptoError::BadHashFormat);
    }
    let expect = &content_hash[prefix.len()..];
    if expect.len() != 128 || !expect.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(CryptoError::BadHashFormat);
    }
    let data = fs::read(path)?;
    let got = sha512_hex(&data);
    if !got.eq_ignore_ascii_case(expect) {
        return Err(CryptoError::HashMismatch);
    }
    Ok(())
}

/// Constant-time equality for secrets and MACs.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn ed25519_roundtrip() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let msg = b"plna-store";
        let sig = sk.sign(msg);
        verify_ed25519(msg, &sig.to_bytes(), vk.as_bytes()).expect("ok");
        assert!(verify_ed25519(b"tamper", &sig.to_bytes(), vk.as_bytes()).is_err());
    }

    #[test]
    fn sha512_format_gate() {
        let dir = std::env::temp_dir().join("plna-crypto-hash");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("blob");
        fs::write(&f, b"abc").unwrap();
        let h = format!("sha512:{}", sha512_hex(b"abc"));
        verify_content_sha512(&f, &h).unwrap();
        assert!(verify_content_sha512(&f, "sha256:dead").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
