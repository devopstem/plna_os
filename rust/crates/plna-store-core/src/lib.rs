//! PLNA Store core — fail-closed verify / fetch / install.
#![forbid(unsafe_code)]

use plna_crypto::{
    load_private_key_raw, load_public_key_raw, sign_detached_file, verify_content_sha512,
    verify_detached_file, CryptoError,
};
use plna_net::{HubEndpoint, HubOnlyTransport, NetError, NetdHttpGetHub, Transport};
use plna_pkg::{
    hub_pkg_path, host_abi, Abi, HubCatalog, PackageDir, PackageManifest, PkgError,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{0}")]
    Crypto(#[from] CryptoError),
    #[error("{0}")]
    Pkg(#[from] PkgError),
    #[error("{0}")]
    Net(#[from] NetError),
    #[error("DENIED: I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("DENIED: {0}")]
    Denied(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreMode {
    Hub,
    Terminal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreConfig {
    pub mode: StoreMode,
    pub sysroot: PathBuf,
    pub hub_store: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_endpoint: Option<HubEndpoint>,
    /// Directory of `{publisher}.pub` raw 32-byte keys.
    pub publisher_trust: PathBuf,
    /// Path to C++ `packaged` binary (install TCB).
    #[serde(default = "default_packaged")]
    pub packaged_bin: PathBuf,
}

fn default_packaged() -> PathBuf {
    PathBuf::from("packaged")
}

impl StoreConfig {
    pub fn for_sysroot(mode: StoreMode, sysroot: impl Into<PathBuf>) -> Self {
        let sysroot = sysroot.into();
        Self {
            mode,
            hub_store: sysroot.join("data/hub-store"),
            publisher_trust: sysroot.join("plna/keys/publishers"),
            hub_endpoint: None,
            packaged_bin: default_packaged(),
            sysroot,
        }
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.sysroot.join("data/system/store-staging")
    }

    /// Create staging with mode 0700; reject escapes. Quarantine until verify.
    pub fn ensure_staging_quarantine(&self) -> Result<PathBuf, StoreError> {
        let dir = self.staging_dir();
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let canon = fs::canonicalize(&dir).unwrap_or(dir.clone());
        Ok(canon)
    }

    /// Path must resolve under staging (fail closed).
    pub fn assert_under_staging(&self, path: &Path) -> Result<PathBuf, StoreError> {
        let staging = self.ensure_staging_quarantine()?;
        let canon = fs::canonicalize(path).map_err(|_| {
            StoreError::Denied("staging path missing".into())
        })?;
        if !canon.starts_with(&staging) {
            return Err(StoreError::Denied(
                "path escapes store-staging quarantine".into(),
            ));
        }
        Ok(canon)
    }

    pub fn publisher_pub(&self, publisher: &str) -> Result<PathBuf, StoreError> {
        if publisher.is_empty()
            || publisher.contains('/')
            || publisher.contains("..")
            || publisher.contains('\\')
        {
            return Err(StoreError::Denied("invalid publisher id".into()));
        }
        Ok(self.publisher_trust.join(format!("{publisher}.pub")))
    }
}

/// Verify Ed25519 on manifest + content and SHA-512 content_hash. Fail closed.
pub fn verify_package_signature(
    package_path: &Path,
    pub_key: &Path,
) -> Result<PackageManifest, StoreError> {
    let dir = PackageDir::from_root(package_path)?;
    let manifest = dir.load_manifest()?;
    let key = load_public_key_raw(pub_key)?;
    verify_detached_file(&dir.manifest_path, &key)?;
    verify_detached_file(&dir.content_path, &key)?;
    verify_content_sha512(&dir.content_path, &manifest.content_hash)?;
    Ok(manifest)
}

/// Fetch package directory from enrolled hub into staging. Terminal-safe.
pub fn fetch_from_hub(
    cfg: &StoreConfig,
    package_id: &str,
    version: &str,
) -> Result<PathBuf, StoreError> {
    if cfg.mode != StoreMode::Terminal {
        return Err(StoreError::Denied(
            "fetch_from_hub only in Terminal mode".into(),
        ));
    }
    let ep = cfg
        .hub_endpoint
        .as_ref()
        .ok_or_else(|| StoreError::Denied("hub_endpoint required".into()))?;
    ep.validate()?;

    if !component_ok(package_id) || !component_ok(version) {
        return Err(StoreError::Denied("package id/version denied".into()));
    }

    let transport = HubOnlyTransport {
        endpoint: ep.clone(),
        inner: NetdHttpGetHub::from_sysroot(&cfg.sysroot),
    };
    let url = ep.package_bundle_url(package_id, version)?;
    let bytes = transport.get_bytes(&url)?;

    let staging = cfg.ensure_staging_quarantine()?;
    let name = plna_pkg::package_dir_name(package_id, version);
    if !basename_ok(&name) {
        return Err(StoreError::Denied("staging name denied".into()));
    }
    let dest = staging.join(&name);
    if dest.parent() != Some(staging.as_path()) {
        return Err(StoreError::Denied(
            "staging path escapes quarantine".into(),
        ));
    }
    replace_staging_dir(&dest)?;
    if let Err(e) = unpack_plna1_dir(&bytes, &dest) {
        let _ = remove_staging_dir(&dest);
        return Err(e);
    }
    lock_staging_readonly(&dest)?;
    cfg.assert_under_staging(&dest)
}

/// Pinned `abi` must match this host before `packaged` is spawned.
fn enforce_host_abi(manifest: &PackageManifest) -> Result<(), StoreError> {
    let Some(abi) = manifest.abi else {
        return Ok(());
    };
    if abi == Abi::Any {
        return Ok(());
    }
    let host = host_abi()
        .map_err(|_| StoreError::Denied("ABI mismatch: host ABI unknown".into()))?;
    if abi != host {
        return Err(StoreError::Denied("ABI mismatch".into()));
    }
    Ok(())
}

/// Sign hub `index.json` with site/hub private seed → `index.json.sig`.
pub fn sign_hub_catalog_index(
    index_path: &Path,
    site_priv32: &Path,
) -> Result<(), StoreError> {
    let seed = load_private_key_raw(site_priv32)?;
    // Validate JSON shape before signing.
    let raw = fs::read_to_string(index_path)?;
    let cat: HubCatalog = serde_json::from_str(&raw)
        .map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
    cat.validate()?;
    sign_detached_file(index_path, &seed)?;
    Ok(())
}

/// Verify hub catalog index against site public key. Fail closed.
pub fn verify_hub_catalog_index(
    index_path: &Path,
    site_pub32: &Path,
) -> Result<HubCatalog, StoreError> {
    let key = load_public_key_raw(site_pub32)?;
    verify_detached_file(index_path, &key)?;
    let raw = fs::read_to_string(index_path)?;
    let cat: HubCatalog = serde_json::from_str(&raw)
        .map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
    cat.validate()?;
    Ok(cat)
}

/// Mark staging tree files read-only after fetch (quarantine until install).
pub fn lock_staging_readonly(staging_pkg: &Path) -> Result<(), StoreError> {
    if !staging_pkg.is_dir() {
        return Err(StoreError::Denied("staging package dir missing".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for ent in fs::read_dir(staging_pkg)? {
            let ent = ent?;
            let meta = ent.metadata()?;
            if meta.is_file() {
                fs::set_permissions(ent.path(), fs::Permissions::from_mode(0o400))?;
            }
        }
        fs::set_permissions(staging_pkg, fs::Permissions::from_mode(0o500))?;
    }
    Ok(())
}

/// Install a verified package directory via C++ `packaged` (TCB).
pub fn install_package(cfg: &StoreConfig, package_dir: &Path) -> Result<(), StoreError> {
    // Terminal installs from quarantine only.
    if cfg.mode == StoreMode::Terminal {
        let _ = cfg.assert_under_staging(package_dir)?;
    }
    let dir = PackageDir::from_root(package_dir)?;
    let manifest = dir.load_manifest()?;
    // ADR-013: deny ABI mismatch before packaged mutates the sysroot.
    enforce_host_abi(&manifest)?;
    let pub_path = cfg.publisher_pub(&manifest.publisher)?;
    if !pub_path.is_file() {
        return Err(StoreError::Denied(format!(
            "publisher key missing: {}",
            pub_path.display()
        )));
    }
    // Re-verify before mutating install state.
    verify_package_signature(package_dir, &pub_path)?;

    let status = Command::new(&cfg.packaged_bin)
        .arg("install")
        .arg(package_dir)
        .arg("--pubkey")
        .arg(&pub_path)
        .arg("--root")
        .arg(&cfg.sysroot)
        .status()
        .map_err(|e| StoreError::Denied(format!("packaged spawn failed: {e}")))?;

    if !status.success() {
        return Err(StoreError::Denied(format!(
            "packaged install failed (exit {:?})",
            status.code()
        )));
    }
    Ok(())
}

/// Hub helper: resolve local package under hub-store layout.
pub fn hub_local_package(
    cfg: &StoreConfig,
    package_id: &str,
    version: &str,
) -> Result<PathBuf, StoreError> {
    if cfg.mode != StoreMode::Hub {
        return Err(StoreError::Denied("hub_local_package only in Hub mode".into()));
    }
    let path = hub_pkg_path(&cfg.hub_store, package_id, version);
    if !path.is_dir() {
        return Err(StoreError::Denied(format!(
            "package not in hub-store: {}",
            path.display()
        )));
    }
    Ok(path)
}

pub fn ensure_hub_layout(cfg: &StoreConfig) -> Result<(), StoreError> {
    if cfg.mode != StoreMode::Hub {
        return Err(StoreError::Denied("ensure_hub_layout only in Hub mode".into()));
    }
    fs::create_dir_all(cfg.hub_store.join("pkgs"))?;
    fs::create_dir_all(cfg.hub_store.join("publishers"))?;
    Ok(())
}

fn component_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || s.starts_with('.') || s.contains("..") {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn basename_ok(name: &str) -> bool {
    if name.is_empty() || name.len() > 300 || name == "." || name == ".." || name.contains("..") {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let p = Path::new(name);
    !p.is_absolute() && p.components().count() == 1
}

fn allowed_bundle_file(name: &str) -> bool {
    matches!(
        name,
        "manifest.json" | "manifest.json.sig" | "content.sqfs" | "content.sqfs.sig"
    )
}

/// On-wire package bundle (ADR-013 hub LAN). Std-only framing, not ustar.
///
/// ```text
/// magic:    b"PLNA1" (5 bytes)
/// repeated:
///   path_len: u32 big-endian (1..=255)
///   path:     UTF-8 basename (no separator, no "..", not absolute)
///   file_len: u32 big-endian
///   bytes:    file contents
/// ```
///
/// Allowed names: `manifest.json`, `manifest.json.sig`, `content.sqfs`,
/// `content.sqfs.sig`. Fail closed on anything else.
pub const PLNA1_MAGIC: &[u8] = b"PLNA1";
const MAX_BUNDLE_BYTES: usize = 4 * 1024 * 1024 - 1;

pub fn pack_plna1_dir(dir: &Path) -> Result<Vec<u8>, StoreError> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(StoreError::Denied("package dir denied".into()));
    }
    let mut names = Vec::new();
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let ft = ent.file_type()?;
        if ft.is_symlink() || !ft.is_file() {
            return Err(StoreError::Denied("package entry denied".into()));
        }
        let name = ent
            .file_name()
            .into_string()
            .map_err(|_| StoreError::Denied("package name denied".into()))?;
        if !allowed_bundle_file(&name) || !basename_ok(&name) {
            return Err(StoreError::Denied("package entry denied".into()));
        }
        names.push(name);
    }
    names.sort();
    if !names.iter().any(|n| n == "manifest.json") || !names.iter().any(|n| n == "content.sqfs")
    {
        return Err(StoreError::Denied(
            "manifest.json and content.sqfs required".into(),
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(PLNA1_MAGIC);
    for name in &names {
        let bytes = read_regular_nofollow(&dir.join(name), MAX_BUNDLE_BYTES)?;
        if name.len() > 255 {
            return Err(StoreError::Denied("package name denied".into()));
        }
        let path_len = u32::try_from(name.len()).map_err(|_| StoreError::Denied("bundle".into()))?;
        let file_len =
            u32::try_from(bytes.len()).map_err(|_| StoreError::Denied("bundle too large".into()))?;
        out.extend_from_slice(&path_len.to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&file_len.to_be_bytes());
        out.extend_from_slice(&bytes);
        if out.len() > MAX_BUNDLE_BYTES {
            return Err(StoreError::Denied("bundle too large".into()));
        }
    }
    Ok(out)
}

/// Unpack a PLNA1 bundle into `dest` (must already exist and be empty). Fail closed.
pub fn unpack_plna1_dir(bytes: &[u8], dest: &Path) -> Result<(), StoreError> {
    let Some(rest) = bytes.strip_prefix(PLNA1_MAGIC) else {
        return Err(StoreError::Denied("bundle magic denied".into()));
    };
    let dest_meta = fs::symlink_metadata(dest)?;
    if !dest_meta.is_dir() || dest_meta.file_type().is_symlink() {
        return Err(StoreError::Denied("staging dir denied".into()));
    }
    let dest_canon = fs::canonicalize(dest)?;
    let mut i = 0usize;
    let mut seen: Vec<&str> = Vec::new();
    let mut count = 0usize;
    while i < rest.len() {
        if count >= 4 {
            return Err(StoreError::Denied("bundle too many files".into()));
        }
        if i + 4 > rest.len() {
            return Err(StoreError::Denied("bundle truncated".into()));
        }
        let mut lenb = [0u8; 4];
        lenb.copy_from_slice(&rest[i..i + 4]);
        let path_len = u32::from_be_bytes(lenb) as usize;
        i += 4;
        if path_len == 0 || path_len > 255 || i + path_len > rest.len() {
            return Err(StoreError::Denied("bundle path denied".into()));
        }
        let name = std::str::from_utf8(&rest[i..i + path_len])
            .map_err(|_| StoreError::Denied("bundle path denied".into()))?;
        i += path_len;
        if !allowed_bundle_file(name) || !basename_ok(name) || seen.contains(&name) {
            return Err(StoreError::Denied("bundle path denied".into()));
        }
        if i + 4 > rest.len() {
            return Err(StoreError::Denied("bundle truncated".into()));
        }
        lenb.copy_from_slice(&rest[i..i + 4]);
        let file_len = u32::from_be_bytes(lenb) as usize;
        i += 4;
        if file_len > MAX_BUNDLE_BYTES || i + file_len > rest.len() {
            return Err(StoreError::Denied("bundle truncated".into()));
        }
        let data = &rest[i..i + file_len];
        i += file_len;
        let out_path = dest_canon.join(name);
        if out_path.parent() != Some(dest_canon.as_path()) || !out_path.starts_with(&dest_canon) {
            return Err(StoreError::Denied("bundle path escapes staging".into()));
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut f = opts
            .open(&out_path)
            .map_err(|_| StoreError::Denied("bundle write denied".into()))?;
        f.write_all(data)?;
        seen.push(name);
        count += 1;
    }
    if !seen.contains(&"manifest.json") || !seen.contains(&"content.sqfs") {
        return Err(StoreError::Denied(
            "manifest.json and content.sqfs required".into(),
        ));
    }
    Ok(())
}

fn read_regular_nofollow(path: &Path, max: usize) -> Result<Vec<u8>, StoreError> {
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err(StoreError::Denied("package entry denied".into()));
    }
    if meta.len() as usize > max {
        return Err(StoreError::Denied("package file too large".into()));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux O_NOFOLLOW — do not follow a swapped-in symlink.
        opts.custom_flags(0x20000);
    }
    let mut f = opts.open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(StoreError::Denied("package file too large".into()));
    }
    Ok(buf)
}

fn make_staging_mutable(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        for ent in fs::read_dir(dir)? {
            let ent = ent?;
            let ft = ent.file_type()?;
            if ft.is_symlink() {
                return Err(StoreError::Denied("staging symlink denied".into()));
            }
            if ft.is_file() {
                fs::set_permissions(ent.path(), fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(())
}

fn replace_staging_dir(dest: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(StoreError::Denied("staging target denied".into()));
            }
            make_staging_mutable(dest)?;
            fs::remove_dir_all(dest)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    fs::create_dir_all(dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dest, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn remove_staging_dir(dest: &Path) -> Result<(), StoreError> {
    if dest.symlink_metadata().is_ok() {
        let _ = make_staging_mutable(dest);
        fs::remove_dir_all(dest)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use plna_crypto::sha512_hex;
    use plna_pkg::{Abi, Runtime};

    fn sign_file(sk: &SigningKey, path: &Path) {
        let msg = fs::read(path).unwrap();
        let sig = sk.sign(&msg);
        let name = path.file_name().unwrap().to_str().unwrap();
        fs::write(path.with_file_name(format!("{name}.sig")), sig.to_bytes()).unwrap();
    }

    #[test]
    fn verify_fail_closed_on_bad_sig() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let vk = sk.verifying_key();
        let dir = std::env::temp_dir().join("plna-store-verify");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let content = b"sqfs-bytes";
        let hash = format!("sha512:{}", sha512_hex(content));
        let manifest = PackageManifest {
            plna_format: 1,
            package: "com.plna.t".into(),
            version: "1.0.0".into(),
            version_code: 1,
            runtime: Runtime::Native,
            entry: "bin/t".into(),
            content_hash: hash,
            publisher: "devopstem".into(),
            abi: Some(Abi::Any),
            min_plna: None,
            permissions: vec![],
        };
        fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        fs::write(dir.join("content.sqfs"), content).unwrap();
        sign_file(&sk, &dir.join("manifest.json"));
        sign_file(&sk, &dir.join("content.sqfs"));
        let pub_path = dir.join("devopstem.pub");
        fs::write(&pub_path, vk.as_bytes()).unwrap();

        verify_package_signature(&dir, &pub_path).expect("good sig");

        // Tamper content without resigning.
        fs::write(dir.join("content.sqfs"), b"tampered").unwrap();
        assert!(verify_package_signature(&dir, &pub_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_fetch_requires_endpoint() {
        let cfg = StoreConfig::for_sysroot(StoreMode::Terminal, "/tmp/plna-term");
        let err = fetch_from_hub(&cfg, "com.x.y", "1.0.0").unwrap_err();
        assert!(err.to_string().contains("hub_endpoint"));
    }

    #[test]
    fn install_denies_foreign_abi_before_spawn() {
        let host = host_abi().expect("x86_64 or aarch64");
        let foreign = if host == Abi::X86_64 {
            Abi::Aarch64
        } else {
            Abi::X86_64
        };
        let root = std::env::temp_dir().join(format!("plna-store-abi-deny-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let pkg = root.join("pkg");
        fs::create_dir_all(&pkg).unwrap();
        let mut manifest = PackageManifest {
            plna_format: 1,
            package: "com.plna.t".into(),
            version: "1.0.0".into(),
            version_code: 1,
            runtime: Runtime::Native,
            entry: "bin/t".into(),
            content_hash: format!("sha512:{}", "ab".repeat(64)),
            publisher: "devopstem".into(),
            abi: Some(foreign),
            min_plna: None,
            permissions: vec![],
        };
        let write_manifest = |m: &PackageManifest| {
            fs::write(pkg.join("manifest.json"), serde_json::to_vec_pretty(m).unwrap()).unwrap();
        };
        write_manifest(&manifest);
        fs::write(pkg.join("content.sqfs"), b"sqfs").unwrap();

        // Hub mode: ABI gate without staging quarantine.
        let mut cfg = StoreConfig::for_sysroot(StoreMode::Hub, root.join("sysroot"));
        cfg.packaged_bin = PathBuf::from("/this/must/not/run/packaged");

        let denied = install_package(&cfg, &pkg).unwrap_err();
        let denied_msg = denied.to_string();
        assert!(denied_msg.contains("ABI mismatch"), "{denied_msg}");
        assert!(!cfg.sysroot.exists());

        manifest.abi = Some(Abi::Any);
        write_manifest(&manifest);
        let portable = install_package(&cfg, &pkg).unwrap_err();
        let portable_msg = portable.to_string();
        assert!(
            portable_msg.contains("publisher key missing"),
            "{portable_msg}"
        );
        assert!(!portable_msg.contains("packaged spawn"));
        assert!(!cfg.sysroot.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn terminal_install_requires_staging() {
        let root = std::env::temp_dir().join(format!("plna-stage-esc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let outside = root.join("outside-pkg");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("manifest.json"), "{}").unwrap();
        fs::write(outside.join("content.sqfs"), b"x").unwrap();
        let cfg = StoreConfig::for_sysroot(StoreMode::Terminal, root.join("sys"));
        let err = install_package(&cfg, &outside).unwrap_err().to_string();
        assert!(
            err.contains("staging") || err.contains("quarantine") || err.contains("missing"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hub_catalog_sign_verify_roundtrip() {
        let dir = std::env::temp_dir().join(format!("plna-idx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let vk = sk.verifying_key();
        let priv_path = dir.join("site.priv");
        let pub_path = dir.join("site.pub");
        fs::write(&priv_path, sk.to_bytes()).unwrap();
        fs::write(&pub_path, vk.as_bytes()).unwrap();
        let index = dir.join("index.json");
        let cat = HubCatalog {
            plna_store_format: 1,
            site_id: "neon".into(),
            packages: vec![],
        };
        fs::write(&index, serde_json::to_string(&cat).unwrap()).unwrap();
        sign_hub_catalog_index(&index, &priv_path).unwrap();
        verify_hub_catalog_index(&index, &pub_path).unwrap();
        // Tamper
        fs::write(&index, serde_json::to_string(&HubCatalog {
            plna_store_format: 1,
            site_id: "evil".into(),
            packages: vec![],
        }).unwrap()).unwrap();
        assert!(verify_hub_catalog_index(&index, &pub_path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_fetch_rejects_traversal_id() {
        let mut cfg = StoreConfig::for_sysroot(
            StoreMode::Terminal,
            std::env::temp_dir().join("plna-no-fetch-trav"),
        );
        cfg.hub_endpoint = Some(plna_net::HubEndpoint {
            id: "neon".into(),
            host: None,
            ipv4: Some(std::net::Ipv4Addr::new(192, 168, 1, 10)),
            port: 8743,
        });
        let err = fetch_from_hub(&cfg, "..", "1.0.0").unwrap_err();
        assert!(err.to_string().contains("DENIED"), "{err}");
        let err = fetch_from_hub(&cfg, "com.plna.x", "../1").unwrap_err();
        assert!(err.to_string().contains("DENIED"), "{err}");
    }

    #[test]
    fn plna1_roundtrip_and_rejects_traversal() {
        let root = std::env::temp_dir().join(format!("plna1-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("manifest.json"), b"{\"m\":1}").unwrap();
        fs::write(src.join("content.sqfs"), b"sqfs-bytes").unwrap();
        fs::write(src.join("manifest.json.sig"), vec![9u8; 64]).unwrap();
        let packed = pack_plna1_dir(&src).unwrap();
        assert!(packed.starts_with(b"PLNA1"));

        let dest = root.join("dest");
        fs::create_dir_all(&dest).unwrap();
        unpack_plna1_dir(&packed, &dest).unwrap();
        assert_eq!(fs::read(dest.join("content.sqfs")).unwrap(), b"sqfs-bytes");
        assert_eq!(fs::read(dest.join("manifest.json.sig")).unwrap(), vec![9u8; 64]);

        fs::write(src.join("evil.sh"), b"nope").unwrap();
        assert!(pack_plna1_dir(&src).is_err());

        let mut evil = b"PLNA1".to_vec();
        let name = b"../x";
        evil.extend_from_slice(&(name.len() as u32).to_be_bytes());
        evil.extend_from_slice(name);
        evil.extend_from_slice(&1u32.to_be_bytes());
        evil.push(b'Z');
        let jail = root.join("jail");
        fs::create_dir_all(&jail).unwrap();
        assert!(unpack_plna1_dir(&evil, &jail).is_err());
        assert!(!jail.join("x").exists());
        assert!(!root.join("x").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
