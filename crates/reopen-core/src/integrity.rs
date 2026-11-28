use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use thiserror::Error;

pub const EMBEDDED_CHECKSUMS_JSON: &str = include_str!("../../../resources/checksums.json");

#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("manifest parse error: {0}")]
    ManifestParse(String),
    #[error("missing file: {0}")]
    MissingFile(String),
    #[error("checksum mismatch for {path}: expected {expected}, got {actual}")]
    ChecksumMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("invalid ed25519 public key")]
    InvalidPublicKey,
    #[error("invalid ed25519 signature")]
    InvalidSignature,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileHashEntry {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ZapretManifest {
    pub winws2_version: String,
    pub commit: String,
    pub files: BTreeMap<String, FileHashEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SingBoxManifest {
    pub version: String,
    pub archive_sha256: String,
    pub binary_rel_path: String,
    /// SHA-256 of `sing-box.exe` extracted from the verified archive.
    #[serde(default)]
    pub binary_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChecksumsManifest {
    pub version: String,
    pub zapret: ZapretManifest,
    pub sing_box: SingBoxManifest,
}

pub fn load_embedded_manifest() -> Result<ChecksumsManifest, IntegrityError> {
    serde_json::from_str(EMBEDDED_CHECKSUMS_JSON)
        .map_err(|e| IntegrityError::ManifestParse(e.to_string()))
}

pub fn sha256_file(path: &Path) -> Result<String, IntegrityError> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// Verifies `sing-box/sing-box.exe` inside `base_dir` against the pinned hash.
pub fn verify_singbox_binary(base_dir: &Path) -> Result<bool, IntegrityError> {
    let manifest = load_embedded_manifest()?;
    let full = base_dir.join(manifest.sing_box.binary_rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
    if !full.exists() {
        return Ok(false);
    }
    match manifest.sing_box.binary_sha256 {
        Some(expected) => Ok(sha256_file(&full)?.eq_ignore_ascii_case(&expected)),
        None => Ok(false),
    }
}

/// Verifies all pinned `winws2` files inside `base_dir` against embedded `checksums.json`.
/// Returns list of missing/corrupted relative paths (empty = all verified).
pub fn verify_winws2_bundle(base_dir: &Path) -> Result<Vec<String>, IntegrityError> {
    let manifest = load_embedded_manifest()?;
    let mut bad = Vec::new();
    for (rel, entry) in &manifest.zapret.files {
        let full = base_dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !full.exists() {
            bad.push(rel.clone());
            continue;
        }
        let actual = sha256_file(&full)?;
        if actual != entry.sha256.to_ascii_lowercase() {
            bad.push(rel.clone());
        }
    }
    Ok(bad)
}

/// Verifies detached Ed25519 signature (base64-encoded 64-byte signature) for remote catalogs
/// (Section 3.3 & 6.7). Rejects any catalog with an invalid or forged signature.
pub fn verify_catalog_signature(
    public_key_bytes: &[u8; 32],
    payload: &[u8],
    signature_b64: &str,
) -> Result<(), IntegrityError> {
    let vk = VerifyingKey::from_bytes(public_key_bytes)
        .map_err(|_| IntegrityError::InvalidPublicKey)?;
    let sig_raw = base64::engine::general_purpose::STANDARD
        .decode(signature_b64.trim())
        .map_err(|_| IntegrityError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| IntegrityError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(payload, &sig)
        .map_err(|_| IntegrityError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn embedded_manifest_loads_with_10_zapret_files() {
        let m = load_embedded_manifest().unwrap();
        assert_eq!(m.zapret.files.len(), 10);
        assert_eq!(m.sing_box.version, "1.14.6");
    }

    #[test]
    fn ed25519_catalog_signature_accepts_valid_and_rejects_tampered() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let catalog = br#"{"version":"2026-11-28","services":[]}"#;
        let sig = sk.sign(catalog);
        let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());

        assert!(verify_catalog_signature(&pk, catalog, &sig_b64).is_ok());

        let tampered = br#"{"version":"2026-11-28","services":[{"id":"evil"}]}"#;
        assert!(verify_catalog_signature(&pk, tampered, &sig_b64).is_err());
        assert!(verify_catalog_signature(&pk, catalog, "not-valid-base64!!!").is_err());
    }
}
