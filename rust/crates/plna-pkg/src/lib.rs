//! Package manifest + on-disk `.plna` directory layout. Fail closed.
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PkgError {
    #[error("DENIED: I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("DENIED: JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("DENIED: {0}")]
    Denied(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Abi {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Native,
    Art,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Mirrors schemas/manifest.schema.json (required fields + abi).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageManifest {
    pub plna_format: u32,
    pub package: String,
    pub version: String,
    pub version_code: u64,
    /// Anti-rollback watermark; enforced by C++ `packaged` on install.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub min_security_epoch: u64,
    pub runtime: Runtime,
    pub entry: String,
    pub content_hash: String,
    pub publisher: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<Abi>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_plna: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}

impl PackageManifest {
    pub fn validate(&self) -> Result<(), PkgError> {
        if self.plna_format != 1 {
            return Err(PkgError::Denied("plna_format must be 1"));
        }
        if self.package.is_empty() || self.version.is_empty() || self.entry.is_empty() {
            return Err(PkgError::Denied("package/version/entry required"));
        }
        if self.version_code < 1 {
            return Err(PkgError::Denied("version_code must be >= 1"));
        }
        if self.publisher.is_empty() {
            return Err(PkgError::Denied("publisher required"));
        }
        if !self.content_hash.starts_with("sha512:") || self.content_hash.len() != 7 + 128 {
            return Err(PkgError::Denied("content_hash must be sha512:<128 hex>"));
        }
        let hex = &self.content_hash[7..];
        if !hex.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')) {
            return Err(PkgError::Denied("content_hash hex must be lowercase"));
        }
        Ok(())
    }

    pub fn matches_host_abi(&self, host: Abi) -> bool {
        match self.abi.unwrap_or(Abi::Any) {
            Abi::Any => true,
            a => a == host,
        }
    }
}

/// Compile-time host ABI. Unsupported arches fail closed.
pub fn host_abi() -> Result<Abi, PkgError> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(Abi::X86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(Abi::Aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(PkgError::Denied("host ABI unsupported"))
    }
}

#[derive(Debug, Clone)]
pub struct PackageDir {
    pub root: PathBuf,
    pub manifest_path: PathBuf,
    pub content_path: PathBuf,
}

impl PackageDir {
    pub fn from_root(root: impl Into<PathBuf>) -> Result<Self, PkgError> {
        let root = root.into();
        if !root.is_dir() {
            return Err(PkgError::Denied("package root must be a directory"));
        }
        let manifest_path = root.join("manifest.json");
        let content_path = root.join("content.sqfs");
        if !manifest_path.is_file() || !content_path.is_file() {
            return Err(PkgError::Denied("manifest.json and content.sqfs required"));
        }
        Ok(Self {
            root,
            manifest_path,
            content_path,
        })
    }

    pub fn load_manifest(&self) -> Result<PackageManifest, PkgError> {
        let raw = fs::read_to_string(&self.manifest_path)?;
        let m: PackageManifest = serde_json::from_str(&raw)?;
        m.validate()?;
        Ok(m)
    }
}

/// Hub catalog index entry (signed site catalog).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: String,
    pub version: String,
    pub abi: Abi,
    pub sha256_sqfs: String,
    pub publisher: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubCatalog {
    pub plna_store_format: u32,
    pub site_id: String,
    /// OOBE vertical (`game_club`, `retail`, `retail_sco`, `smart_home`).
    /// Missing on older indexes. Ingest must round-trip this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub packages: Vec<CatalogEntry>,
}

impl HubCatalog {
    pub fn validate(&self) -> Result<(), PkgError> {
        if self.plna_store_format != 1 {
            return Err(PkgError::Denied("plna_store_format must be 1"));
        }
        if self.site_id.is_empty() {
            return Err(PkgError::Denied("site_id required"));
        }
        if let Some(domain) = &self.domain {
            if !domain_ok(domain) {
                return Err(PkgError::Denied("catalog domain invalid"));
            }
        }
        for p in &self.packages {
            if p.id.is_empty() || p.version.is_empty() || p.path.is_empty() {
                return Err(PkgError::Denied("catalog entry incomplete"));
            }
            if p.sha256_sqfs.len() != 64
                || !p
                    .sha256_sqfs
                    .chars()
                    .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
            {
                return Err(PkgError::Denied("catalog sha256_sqfs invalid"));
            }
        }
        Ok(())
    }
}

fn domain_ok(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub fn package_dir_name(id: &str, version: &str) -> String {
    format!("{id}-{version}.plna")
}

pub fn hub_pkg_path(hub_store: &Path, id: &str, version: &str) -> PathBuf {
    hub_store.join("pkgs").join(package_dir_name(id, version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_validate_ok() {
        let m = PackageManifest {
            plna_format: 1,
            package: "com.plna.demo.hello".into(),
            version: "1.0.0".into(),
            version_code: 1,
            min_security_epoch: 0,
            runtime: Runtime::Native,
            entry: "bin/app".into(),
            content_hash: format!("sha512:{}", "a".repeat(128)),
            publisher: "devopstem".into(),
            abi: Some(Abi::X86_64),
            min_plna: None,
            permissions: vec![],
        };
        m.validate().unwrap();
        assert!(m.matches_host_abi(Abi::X86_64));
        assert!(!m.matches_host_abi(Abi::Aarch64));
    }

    #[test]
    fn host_abi_gate() {
        let host = host_abi().expect("x86_64 or aarch64");
        assert!(matches!(host, Abi::X86_64 | Abi::Aarch64));
        let foreign = if host == Abi::X86_64 {
            Abi::Aarch64
        } else {
            Abi::X86_64
        };
        let mut m = PackageManifest {
            plna_format: 1,
            package: "com.plna.demo.hello".into(),
            version: "1.0.0".into(),
            version_code: 1,
            min_security_epoch: 0,
            runtime: Runtime::Native,
            entry: "bin/app".into(),
            content_hash: format!("sha512:{}", "a".repeat(128)),
            publisher: "devopstem".into(),
            abi: Some(foreign),
            min_plna: None,
            permissions: vec![],
        };
        assert!(!m.matches_host_abi(host));
        m.abi = Some(Abi::Any);
        assert!(m.matches_host_abi(host));
        m.abi = None;
        assert!(m.matches_host_abi(host));
    }

    #[test]
    fn reject_bad_hash() {
        let m = PackageManifest {
            plna_format: 1,
            package: "com.x.y".into(),
            version: "1".into(),
            version_code: 1,
            min_security_epoch: 0,
            runtime: Runtime::Art,
            entry: "x".into(),
            content_hash: "sha256:aa".into(),
            publisher: "p".into(),
            abi: None,
            min_plna: None,
            permissions: vec![],
        };
        assert!(m.validate().is_err());
    }

    #[test]
    fn hub_catalog_domain_optional() {
        let raw = r#"{"plna_store_format":1,"site_id":"neon","packages":[]}"#;
        let cat: HubCatalog = serde_json::from_str(raw).unwrap();
        assert!(cat.domain.is_none());
        cat.validate().unwrap();

        let with = r#"{"plna_store_format":1,"site_id":"neon","domain":"game_club","packages":[]}"#;
        let cat: HubCatalog = serde_json::from_str(with).unwrap();
        assert_eq!(cat.domain.as_deref(), Some("game_club"));
        cat.validate().unwrap();

        let bad = HubCatalog {
            plna_store_format: 1,
            site_id: "neon".into(),
            domain: Some("../etc".into()),
            packages: vec![],
        };
        assert!(bad.validate().is_err());
    }
}
