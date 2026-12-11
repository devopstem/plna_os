//! PLNA Store core — fail-closed verify / fetch / install.
#![forbid(unsafe_code)]

use plna_crypto::{
    ct_eq, load_private_key_raw, load_public_key_raw, public_key_from_seed, sign_detached_file,
    verify_content_sha512, verify_detached_file, verify_ed25519, CryptoError,
};
use plna_net::{HubEndpoint, HubOnlyTransport, NetError, NetdHttpGetHub, Transport};
use plna_pkg::{
    host_abi, hub_pkg_path, package_dir_name, Abi, CatalogEntry, HubCatalog, PackageDir,
    PackageManifest, PkgError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
        let canon = fs::canonicalize(path)
            .map_err(|_| StoreError::Denied("staging path missing".into()))?;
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
        return Err(StoreError::Denied("staging path escapes quarantine".into()));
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
    let host =
        host_abi().map_err(|_| StoreError::Denied("ABI mismatch: host ABI unknown".into()))?;
    if abi != host {
        return Err(StoreError::Denied("ABI mismatch".into()));
    }
    Ok(())
}

/// Numbered Store package gates (Hub ingest + Terminal install). Fail closed.
pub const STORE_GATE_COUNT: u8 = 7;

/// Successful multi-step verify (ADR-013). Step names are stable literals.
#[derive(Debug, Clone)]
pub struct StoreGatePass {
    pub steps: Vec<&'static str>,
    pub manifest: PackageManifest,
}

/// Known capability strings apps may declare. Unknown → DENIED (deny-by-default).
const KNOWN_STORE_PERMISSIONS: &[&str] = &[
    "plna.permission.NOTIFY",
    "plna.permission.SYSTEM_ALERT",
    "plna.permission.DATA_READ",
    "plna.permission.DATA_WRITE",
    "plna.permission.DATA_EXPORT",
    "plna.permission.SESSION_READ",
    "plna.permission.SESSION_WRITE",
    "plna.permission.NETWORK",
    "plna.permission.NETWORK_ADMIN",
    "plna.permission.BLUETOOTH_SCAN",
    "plna.permission.BLUETOOTH_ADVERTISE",
    "plna.permission.LOCATION",
    "plna.permission.CAMERA",
    "plna.permission.CAMERA_SCAN",
    "plna.permission.AUDIO_PLAY",
    "plna.permission.AUDIO_RECORD",
    "plna.permission.IOT_CONTROL",
    "plna.permission.IOT_MQTT",
    "plna.permission.GPIO_CONTROL",
    "plna.permission.USB_PERIPHERAL",
    "plna.permission.VOICE_LISTEN",
    "plna.permission.VOICE_RAW",
    "plna.permission.POWER_READ",
    "plna.permission.POWER_HINT",
    "plna.permission.KIOSK_EXIT",
    "plna.permission.STORE_READ",
    "plna.permission.STORE_WRITE",
    "plna.permission.SYSTEM_UPDATE",
];

fn gate_err(step: u8, name: &'static str, why: &str) -> StoreError {
    StoreError::Denied(format!(
        "store gate {step}/{STORE_GATE_COUNT} ({name}): {why}"
    ))
}

fn package_id_ok(id: &str) -> bool {
    // schemas/manifest.schema.json: ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$
    if !component_ok(id) || id.len() > 128 {
        return false;
    }
    let mut parts = id.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let mut n = 0usize;
    for part in std::iter::once(first).chain(parts) {
        n += 1;
        if part.is_empty()
            || !part.as_bytes()[0].is_ascii_lowercase()
            || !part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return false;
        }
    }
    n >= 2
}

fn entry_path_ok(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > 256 {
        return false;
    }
    if entry.starts_with('/')
        || entry.contains('\0')
        || entry.contains('\\')
        || entry.contains("..")
    {
        return false;
    }
    let p = Path::new(entry);
    if p.is_absolute() {
        return false;
    }
    let mut parts = 0usize;
    for c in p.components() {
        match c {
            std::path::Component::Normal(s) => {
                let Some(t) = s.to_str() else {
                    return false;
                };
                if t.is_empty() || t == "." || t == ".." || !basename_ok(t) {
                    return false;
                }
                parts += 1;
            }
            _ => return false,
        }
    }
    parts >= 1
}

fn permissions_ok(perms: &[String]) -> Result<(), &'static str> {
    let mut seen = Vec::with_capacity(perms.len());
    for p in perms {
        if seen.iter().any(|x| x == p) {
            return Err("duplicate permission");
        }
        if !KNOWN_STORE_PERMISSIONS.iter().any(|k| k == p) {
            return Err("unknown permission");
        }
        seen.push(p.clone());
    }
    Ok(())
}

/// Multi-step package verify before Hub catalog write or `packaged install`.
///
/// Gates (fail closed, numbered):
/// 1. layout — exactly the four signed members; no symlinks/extras
/// 2. manifest — schema validate + package/version/publisher/entry shape
/// 3. permissions — deny-by-default allowlist (`plna.permission.*`)
/// 4. abi — host ABI match (or `any`)
/// 5. publisher — trust key present (32-byte regular file)
/// 6. crypto — Ed25519 detached sigs + SHA-512 `content_hash`
/// 7. integrity — non-empty squashfs payload
pub fn verify_store_package_gates(
    package_path: &Path,
    publisher_pub: &Path,
) -> Result<StoreGatePass, StoreError> {
    let mut steps: Vec<&'static str> = Vec::with_capacity(STORE_GATE_COUNT as usize);

    // 1 — layout (+ size cap before any read — OOM fail closed)
    let src = real_dir(package_path).map_err(|_| gate_err(1, "layout", "package root denied"))?;
    let staged_names =
        list_package_members(&src).map_err(|_| gate_err(1, "layout", "members denied"))?;
    let expect = [
        "content.sqfs",
        "content.sqfs.sig",
        "manifest.json",
        "manifest.json.sig",
    ];
    if staged_names.len() != expect.len()
        || staged_names
            .iter()
            .zip(expect.iter())
            .any(|(got, want)| got != want)
    {
        return Err(gate_err(1, "layout", "need four signed members"));
    }
    let mut total = 0u64;
    for name in &expect {
        let meta = fs::symlink_metadata(src.join(name))
            .map_err(|_| gate_err(1, "layout", "member missing"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(gate_err(1, "layout", "member denied"));
        }
        if meta.len() > MAX_BUNDLE_BYTES as u64 {
            return Err(gate_err(1, "layout", "member too large"));
        }
        total = total.saturating_add(meta.len());
        if total > MAX_BUNDLE_BYTES as u64 {
            return Err(gate_err(1, "layout", "package too large"));
        }
    }
    steps.push("layout");

    // 2 — manifest (O_NOFOLLOW + size-capped read)
    let manifest_bytes = read_regular_nofollow(&src.join("manifest.json"), MAX_BUNDLE_BYTES)
        .map_err(|_| gate_err(2, "manifest", "manifest read denied"))?;
    let manifest: PackageManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|_| gate_err(2, "manifest", "manifest JSON denied"))?;
    manifest
        .validate()
        .map_err(|e| gate_err(2, "manifest", &e.to_string().replace("DENIED: ", "")))?;
    if !package_id_ok(&manifest.package) {
        return Err(gate_err(2, "manifest", "package id denied"));
    }
    if !component_ok(&manifest.version) {
        return Err(gate_err(2, "manifest", "version denied"));
    }
    if !publisher_ok(&manifest.publisher) {
        return Err(gate_err(2, "manifest", "publisher id denied"));
    }
    if !entry_path_ok(&manifest.entry) {
        return Err(gate_err(2, "manifest", "entry path denied"));
    }
    steps.push("manifest");

    // 3 — permissions
    if let Err(why) = permissions_ok(&manifest.permissions) {
        return Err(gate_err(3, "permissions", why));
    }
    steps.push("permissions");

    // 4 — abi
    enforce_host_abi(&manifest).map_err(|e| {
        let msg = e.to_string();
        let why = msg.strip_prefix("DENIED: ").unwrap_or(msg.as_str());
        gate_err(4, "abi", why)
    })?;
    steps.push("abi");

    // 5 — publisher trust
    read_key32_nofollow(publisher_pub, "publisher key")
        .map_err(|_| gate_err(5, "publisher", "trust key denied"))?;
    steps.push("publisher");

    // 6 — crypto (size-capped reads; no symlink follow)
    let key = load_public_key_raw(publisher_pub)
        .map_err(|_| gate_err(6, "crypto", "publisher key denied"))?;
    let man = read_regular_nofollow(&src.join("manifest.json"), MAX_BUNDLE_BYTES)
        .map_err(|_| gate_err(6, "crypto", "manifest read denied"))?;
    let man_sig = read_regular_nofollow(&src.join("manifest.json.sig"), 64)
        .map_err(|_| gate_err(6, "crypto", "manifest sig denied"))?;
    verify_ed25519(&man, &man_sig, &key)
        .map_err(|_| gate_err(6, "crypto", "manifest signature invalid"))?;
    let content = read_regular_nofollow(&src.join("content.sqfs"), MAX_BUNDLE_BYTES)
        .map_err(|_| gate_err(6, "crypto", "content read denied"))?;
    let content_sig = read_regular_nofollow(&src.join("content.sqfs.sig"), 64)
        .map_err(|_| gate_err(6, "crypto", "content sig denied"))?;
    verify_ed25519(&content, &content_sig, &key)
        .map_err(|_| gate_err(6, "crypto", "content signature invalid"))?;
    let expect_hash = format!("sha512:{}", ::plna_crypto::sha512_hex(&content));
    if expect_hash != manifest.content_hash {
        return Err(gate_err(6, "crypto", "content hash mismatch"));
    }
    steps.push("crypto");

    // 7 — integrity (payload present; hash already checked in crypto)
    if content.is_empty() {
        return Err(gate_err(7, "integrity", "content empty or not a file"));
    }
    steps.push("integrity");

    Ok(StoreGatePass { steps, manifest })
}

/// Sign hub `index.json` with site/hub private seed → `index.json.sig`.
pub fn sign_hub_catalog_index(index_path: &Path, site_priv32: &Path) -> Result<(), StoreError> {
    let seed = load_private_key_raw(site_priv32)?;
    // Validate JSON shape before signing.
    let raw = fs::read_to_string(index_path)?;
    let cat: HubCatalog =
        serde_json::from_str(&raw).map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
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
    let cat: HubCatalog =
        serde_json::from_str(&raw).map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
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
    let pub_path = cfg.publisher_pub(&manifest.publisher)?;
    // Full Store gates before packaged mutates the sysroot.
    let _ = verify_store_package_gates(package_dir, &pub_path)?;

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
        return Err(StoreError::Denied(
            "hub_local_package only in Hub mode".into(),
        ));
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
        return Err(StoreError::Denied(
            "ensure_hub_layout only in Hub mode".into(),
        ));
    }
    fs::create_dir_all(cfg.hub_store.join("pkgs"))?;
    fs::create_dir_all(cfg.hub_store.join("publishers"))?;
    Ok(())
}

const MAX_INDEX_BYTES: usize = 1024 * 1024;
const MAX_SEED_JSON_BYTES: usize = 256 * 1024;

/// Lowercase hex SHA-256 of a regular file. Symlinks and non-files are denied.
pub fn sha256_file_hex(path: &Path) -> Result<String, StoreError> {
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err(StoreError::Denied("hash path denied".into()));
    }
    if meta.len() > MAX_BUNDLE_BYTES as u64 {
        return Err(StoreError::Denied("package file too large".into()));
    }
    let mut f = open_nofollow(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_BUNDLE_BYTES as u64 {
            return Err(StoreError::Denied("package file too large".into()));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Load `{hub_store}/index.json`. Fail closed on symlink, missing file, or a bad entry.
/// Does not check the detached signature — callers that resign must verify first.
pub fn load_hub_catalog(hub_store: &Path) -> Result<HubCatalog, StoreError> {
    let hub = real_dir(hub_store)?;
    let index = hub.join("index.json");
    if index.parent() != Some(hub.as_path()) {
        return Err(StoreError::Denied("index path denied".into()));
    }
    match fs::symlink_metadata(&index) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(StoreError::Denied("index.json denied".into()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::Denied("index.json missing".into()));
        }
        Err(e) => return Err(e.into()),
    }
    let raw = read_regular_nofollow(&index, MAX_INDEX_BYTES)?;
    if raw.is_empty() {
        return Err(StoreError::Denied("index.json empty".into()));
    }
    let cat: HubCatalog =
        serde_json::from_slice(&raw).map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
    cat.validate()?;
    for entry in &cat.packages {
        catalog_entry_ok(entry)?;
    }
    Ok(cat)
}

/// Atomically replace `index.json` and sign `index.json.sig`. Hub mode only.
/// `catalog.domain` is written as given (`None` omits the field).
pub fn write_and_sign_hub_catalog(
    cfg: &StoreConfig,
    catalog: &HubCatalog,
    site_priv32_path: &Path,
) -> Result<(), StoreError> {
    if cfg.mode != StoreMode::Hub {
        return Err(StoreError::Denied(
            "write_and_sign_hub_catalog only in Hub mode".into(),
        ));
    }
    catalog.validate()?;
    for entry in &catalog.packages {
        catalog_entry_ok(entry)?;
    }
    let _ = read_key32_nofollow(site_priv32_path, "site private key")?;
    ensure_hub_layout(cfg)?;
    let hub = real_dir(&cfg.hub_store)?;
    write_index_atomic(&hub, catalog)?;
    let index = hub.join("index.json");
    deny_if_symlink(&hub.join("index.json.sig"))?;
    sign_hub_catalog_index(&index, site_priv32_path)?;
    Ok(())
}

fn remove_scratch(scratch: &Path) {
    let _ = fs::remove_file(scratch);
}

fn abort_ingest_stage(tmp: &Path, scratch: &Path) {
    remove_tree(tmp);
    remove_scratch(scratch);
}

/// Hub-only ingest of a `.plna` directory into `pkgs/<id>-<ver>.plna`.
///
/// Runs Store gates (layout → manifest → permissions → abi → publisher →
/// crypto → integrity), copies the four package members via a temp directory
/// and rename, mirrors `publisher.pub` into `publishers/`, upserts the
/// catalog entry, and re-signs `index.json`. An existing `domain` on the
/// catalog is preserved.
pub fn ingest_local(
    cfg: &StoreConfig,
    src_plna_dir: &Path,
    site_priv32_path: &Path,
) -> Result<CatalogEntry, StoreError> {
    if cfg.mode != StoreMode::Hub {
        return Err(StoreError::Denied("ingest_local only in Hub mode".into()));
    }
    let _seed = read_key32_nofollow(site_priv32_path, "site private key")?;
    let src = real_dir(src_plna_dir)?;
    // Size-capped peek for publisher id only (full gates run next).
    let peek_bytes = read_regular_nofollow(&src.join("manifest.json"), MAX_BUNDLE_BYTES)?;
    let peek: PackageManifest = serde_json::from_slice(&peek_bytes)
        .map_err(|e| StoreError::Denied(format!("manifest JSON: {e}")))?;
    if !publisher_ok(&peek.publisher) {
        return Err(StoreError::Denied("invalid publisher id".into()));
    }
    let trust_pub = cfg.publisher_pub(&peek.publisher)?;
    let key = read_key32_nofollow(&trust_pub, "publisher key")?;
    ensure_hub_layout(cfg)?;
    let hub = real_dir(&cfg.hub_store)?;
    let publishers = real_dir(&hub.join("publishers"))?;
    let pkgs = real_dir(&hub.join("pkgs"))?;
    // Site signature must already verify. Do this before any package write.
    let mut cat = load_verified_hub_catalog(&hub, site_priv32_path)?;

    let scratch_name = format!(".verify-{}", urandom_hex(8)?);
    if !basename_ok(&scratch_name) {
        return Err(StoreError::Denied("publisher scratch denied".into()));
    }
    let scratch = publishers.join(&scratch_name);
    if scratch.parent() != Some(publishers.as_path()) {
        return Err(StoreError::Denied("publisher scratch denied".into()));
    }
    write_new_nofollow(&scratch, &key, 0o600)?;
    let pass = match verify_store_package_gates(&src, &scratch) {
        Ok(p) => p,
        Err(e) => {
            remove_scratch(&scratch);
            return Err(e);
        }
    };

    let pkg_name = package_dir_name(&pass.manifest.package, &pass.manifest.version);
    if !basename_ok(&pkg_name) {
        remove_scratch(&scratch);
        return Err(StoreError::Denied("package name denied".into()));
    }
    let dest = pkgs.join(&pkg_name);
    if dest.parent() != Some(pkgs.as_path()) {
        remove_scratch(&scratch);
        return Err(StoreError::Denied("hub package path denied".into()));
    }
    if src == dest || dest.starts_with(&src) || src.starts_with(&dest) {
        remove_scratch(&scratch);
        return Err(StoreError::Denied("ingest source denied".into()));
    }

    let tmp_name = format!(".ingest-{}", urandom_hex(8)?);
    if !basename_ok(&tmp_name) || tmp_name.ends_with(".plna") {
        remove_scratch(&scratch);
        return Err(StoreError::Denied("ingest temp name denied".into()));
    }
    let tmp = pkgs.join(&tmp_name);
    if tmp.parent() != Some(pkgs.as_path()) {
        remove_scratch(&scratch);
        return Err(StoreError::Denied("ingest temp path denied".into()));
    }
    if let Err(e) = fs::create_dir(&tmp) {
        remove_scratch(&scratch);
        return Err(e.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)) {
            abort_ingest_stage(&tmp, &scratch);
            return Err(e.into());
        }
    }
    let tmp = match fs::canonicalize(&tmp) {
        Ok(p) if p.starts_with(&pkgs) => p,
        _ => {
            abort_ingest_stage(&tmp, &scratch);
            return Err(StoreError::Denied("ingest temp path denied".into()));
        }
    };
    if let Err(e) = copy_allowed_package(&src, &tmp) {
        abort_ingest_stage(&tmp, &scratch);
        return Err(e);
    }
    // Re-run all Store gates on the staged copy; catalog uses *this* manifest.
    let staged = match verify_store_package_gates(&tmp, &scratch) {
        Ok(p) => p,
        Err(e) => {
            abort_ingest_stage(&tmp, &scratch);
            return Err(e);
        }
    };
    if staged.manifest.package != pass.manifest.package
        || staged.manifest.version != pass.manifest.version
        || staged.manifest.publisher != pass.manifest.publisher
        || staged.manifest.content_hash != pass.manifest.content_hash
    {
        abort_ingest_stage(&tmp, &scratch);
        return Err(StoreError::Denied(
            "store gate: staged package does not match source".into(),
        ));
    }
    let manifest = staged.manifest;
    let sqfs_hash = match sha256_file_hex(&tmp.join("content.sqfs")) {
        Ok(h) => h,
        Err(e) => {
            abort_ingest_stage(&tmp, &scratch);
            return Err(e);
        }
    };
    if let Err(e) = mirror_publisher(&publishers, &manifest.publisher, &key) {
        abort_ingest_stage(&tmp, &scratch);
        return Err(e);
    }
    remove_scratch(&scratch);

    let entry = CatalogEntry {
        id: manifest.package.clone(),
        version: manifest.version.clone(),
        abi: manifest.abi.unwrap_or(Abi::Any),
        sha256_sqfs: sqfs_hash,
        publisher: manifest.publisher.clone(),
        path: format!("pkgs/{pkg_name}"),
    };
    if let Err(e) = catalog_entry_ok(&entry) {
        remove_tree(&tmp);
        return Err(e);
    }
    cat.packages
        .retain(|e| !(e.id == entry.id && e.version == entry.version));
    cat.packages.push(entry.clone());

    let backup = match swap_in_package(&tmp, &dest) {
        Ok(b) => b,
        Err(e) => {
            remove_tree(&tmp);
            return Err(e);
        }
    };
    if let Err(e) = write_and_sign_hub_catalog(cfg, &cat, site_priv32_path) {
        rollback_package(&dest, backup.as_deref());
        return Err(e);
    }
    if let Some(old) = backup {
        remove_tree(&old);
    }
    Ok(entry)
}

/// Ingest packages listed by `domain_seed.json` and `wishlist.json`, then
/// install them through `packaged`.
///
/// A `hub_packages` entry with `required: true` (the default when the flag
/// is omitted) must exist under `seed_packages_dir` or the call is denied
/// before the catalog is modified. Wishlist `wanted` entries and
/// `store_packages` are ingested and installed (`install=true`). A missing
/// extra is denied before the catalog is modified. When
/// `required_only_install` is set, optional hub packages (`required: false`)
/// are ingested and not installed. Wishlist and store extras are still
/// installed.
pub fn seed_wishlist_ingest_and_install(
    cfg: &StoreConfig,
    site_priv32_path: &Path,
    seed_packages_dir: &Path,
    required_only_install: bool,
) -> Result<(), StoreError> {
    if cfg.mode != StoreMode::Hub {
        return Err(StoreError::Denied(
            "seed_wishlist_ingest_and_install only in Hub mode".into(),
        ));
    }
    ensure_hub_layout(cfg)?;
    let hub = real_dir(&cfg.hub_store)?;
    let catalog = load_verified_hub_catalog(&hub, site_priv32_path)?;
    let seed_path = cfg.sysroot.join("data/system/domain_seed.json");
    let seed = read_json_file(&seed_path, MAX_SEED_JSON_BYTES, "domain_seed.json")?;
    let seed_obj = seed
        .as_object()
        .ok_or_else(|| StoreError::Denied("domain_seed.json denied".into()))?;
    match seed_obj
        .get("plna_domain_seed_format")
        .and_then(|v| v.as_u64())
    {
        Some(1) => {}
        _ => return Err(StoreError::Denied("domain_seed.json denied".into())),
    }
    let seed_domain = json_domain(seed_obj.get("domain"))?;
    match (&catalog.domain, &seed_domain) {
        (Some(have), Some(want)) if have == want => {}
        (None, _) => {}
        _ => return Err(StoreError::Denied("catalog domain mismatch".into())),
    }

    let wish_path = hub.join("wishlist.json");
    let wish = read_optional_json(&wish_path, MAX_SEED_JSON_BYTES, "wishlist.json")?;
    let wanted_from_wish = if let Some(wish) = wish.as_ref() {
        let obj = wish
            .as_object()
            .ok_or_else(|| StoreError::Denied("wishlist.json denied".into()))?;
        match obj
            .get("plna_store_wishlist_format")
            .and_then(|v| v.as_u64())
        {
            Some(1) => {}
            _ => return Err(StoreError::Denied("wishlist.json denied".into())),
        }
        match obj.get("site_id").and_then(|v| v.as_str()) {
            Some(site) if site == catalog.site_id => {}
            _ => return Err(StoreError::Denied("wishlist site_id denied".into())),
        }
        if let Some(domain) = json_domain(obj.get("domain"))? {
            if let Some(have) = &catalog.domain {
                if &domain != have {
                    return Err(StoreError::Denied("catalog domain mismatch".into()));
                }
            }
        }
        let wanted = obj
            .get("wanted")
            .ok_or_else(|| StoreError::Denied("wishlist.json denied".into()))?;
        Some(require_array(wanted, "wishlist wanted")?)
    } else {
        None
    };

    let hub_packages = seed_obj
        .get("hub_packages")
        .ok_or_else(|| StoreError::Denied("hub_packages denied".into()))?;
    let hub_packages = require_array(hub_packages, "hub_packages")?;

    let mut jobs: Vec<SeedJob> = Vec::new();
    for item in hub_packages {
        let (id, version, required) = parse_pkg_ref(item, true)?;
        let install = if required_only_install {
            required
        } else {
            true
        };
        push_job(&mut jobs, id, version, install, required, required);
    }
    let mut extra: Vec<(String, String)> = Vec::new();
    if let Some(wanted) = wanted_from_wish {
        for item in wanted {
            let (id, version, _) = parse_pkg_ref(item, false)?;
            extra.push((id, version));
        }
    }
    if let Some(store_packages) = seed_obj.get("store_packages") {
        for item in require_array(store_packages, "store_packages")? {
            let (id, version, _) = parse_pkg_ref(item, false)?;
            extra.push((id, version));
        }
    }
    for (id, version) in extra {
        // Auto-install ingested wishlist / store packages. Missing blobs
        // fail closed (`must_exist`) before the catalog is rewritten.
        push_job(&mut jobs, id, version, true, true, false);
    }

    let seed_root = real_dir(seed_packages_dir)?;
    let mut planned: Vec<PlannedSeed> = Vec::new();
    for job in jobs {
        match resolve_seed_pkg(&seed_root, &job.id, &job.version)? {
            Some(path) => {
                preflight_seed_pkg(cfg, &path, &job.id, &job.version)?;
                planned.push(PlannedSeed { job, path });
            }
            None if job.must_exist => {
                let why = if job.hub_required {
                    "required hub package missing"
                } else {
                    "wishlist package missing"
                };
                return Err(StoreError::Denied(format!(
                    "{why}: {} {}",
                    job.id, job.version
                )));
            }
            None => {}
        }
    }

    for item in &planned {
        let entry = ingest_local(cfg, &item.path, site_priv32_path)?;
        if entry.id != item.job.id || entry.version != item.job.version {
            return Err(StoreError::Denied(
                "seed manifest does not match wishlist".into(),
            ));
        }
    }
    for item in &planned {
        if !item.job.install {
            continue;
        }
        let pkg = hub_local_package(cfg, &item.job.id, &item.job.version)?;
        install_package(cfg, &pkg)?;
    }
    Ok(())
}

struct SeedJob {
    id: String,
    version: String,
    install: bool,
    must_exist: bool,
    /// `hub_packages` entry with required=true (default when the flag is omitted).
    hub_required: bool,
}

struct PlannedSeed {
    job: SeedJob,
    path: PathBuf,
}

fn push_job(
    jobs: &mut Vec<SeedJob>,
    id: String,
    version: String,
    install: bool,
    must_exist: bool,
    hub_required: bool,
) {
    if let Some(existing) = jobs.iter_mut().find(|j| j.id == id && j.version == version) {
        existing.install |= install;
        existing.must_exist |= must_exist;
        existing.hub_required |= hub_required;
        return;
    }
    jobs.push(SeedJob {
        id,
        version,
        install,
        must_exist,
        hub_required,
    });
}

fn publisher_ok(publisher: &str) -> bool {
    component_ok(publisher)
}

fn domain_label_ok(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn catalog_entry_ok(entry: &CatalogEntry) -> Result<(), StoreError> {
    if !component_ok(&entry.id) || !component_ok(&entry.version) || !publisher_ok(&entry.publisher)
    {
        return Err(StoreError::Denied("catalog entry denied".into()));
    }
    let expect = format!("pkgs/{}", package_dir_name(&entry.id, &entry.version));
    if entry.path != expect
        || entry.path.contains("..")
        || entry.path.contains('\\')
        || entry.path.contains('\0')
    {
        return Err(StoreError::Denied("catalog path denied".into()));
    }
    Ok(())
}

fn real_dir(path: &Path) -> Result<PathBuf, StoreError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| StoreError::Denied(format!("directory missing: {}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StoreError::Denied("directory symlink denied".into()));
    }
    Ok(fs::canonicalize(path)?)
}

fn deny_if_symlink(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(StoreError::Denied("symlink denied".into()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn open_nofollow_raw(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000);
    }
    opts.open(path)
}

fn open_nofollow(path: &Path) -> Result<fs::File, StoreError> {
    Ok(open_nofollow_raw(path)?)
}

/// Bounded read without following symlinks (Linux `O_NOFOLLOW`). Callers enforce
/// symlink / type policy when needed.
pub fn read_file_nofollow(path: &Path, max: usize) -> std::io::Result<Vec<u8>> {
    let mut f = open_nofollow_raw(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "too large",
        ));
    }
    Ok(buf)
}

fn read_key32_nofollow(path: &Path, what: &str) -> Result<[u8; 32], StoreError> {
    let meta =
        fs::symlink_metadata(path).map_err(|_| StoreError::Denied(format!("{what} missing")))?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || meta.len() != 32 {
        return Err(StoreError::Denied(format!("{what} denied")));
    }
    let mut f = open_nofollow(path)?;
    let mut buf = [0u8; 32];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_new_nofollow(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
    deny_if_symlink(path)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(StoreError::Denied("refusing to clobber".into()));
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
        #[cfg(target_os = "linux")]
        {
            opts.custom_flags(0x20000);
        }
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

fn urandom_hex(nbytes: usize) -> Result<String, StoreError> {
    if nbytes == 0 || nbytes > 32 {
        return Err(StoreError::Denied("entropy denied".into()));
    }
    let mut buf = vec![0u8; nbytes];
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|_| StoreError::Denied("entropy unavailable".into()))?;
    f.read_exact(&mut buf)
        .map_err(|_| StoreError::Denied("entropy unavailable".into()))?;
    Ok(hex::encode(buf))
}

fn write_index_atomic(hub: &Path, catalog: &HubCatalog) -> Result<(), StoreError> {
    let mut bytes = serde_json::to_vec_pretty(catalog)
        .map_err(|e| StoreError::Denied(format!("index.json: {e}")))?;
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(StoreError::Denied("index.json too large".into()));
    }
    bytes.push(b'\n');
    let tmp_name = format!(".index.json.tmp-{}", urandom_hex(8)?);
    if !basename_ok(&tmp_name) {
        return Err(StoreError::Denied("index temp name denied".into()));
    }
    let tmp = hub.join(&tmp_name);
    let index = hub.join("index.json");
    if tmp.parent() != Some(hub) || index.parent() != Some(hub) {
        return Err(StoreError::Denied("index path denied".into()));
    }
    deny_if_symlink(&index)?;
    deny_if_symlink(&tmp)?;
    if let Err(e) = write_new_nofollow(&tmp, &bytes, 0o644) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, &index) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn load_verified_hub_catalog(hub_store: &Path, site_priv: &Path) -> Result<HubCatalog, StoreError> {
    let seed = read_key32_nofollow(site_priv, "site private key")?;
    let pub_key = public_key_from_seed(&seed);
    let hub = real_dir(hub_store)?;
    let index = hub.join("index.json");
    let sig = hub.join("index.json.sig");
    match fs::symlink_metadata(&index) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(StoreError::Denied("index.json denied".into()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::Denied("index.json missing".into()));
        }
        Err(e) => return Err(e.into()),
    }
    match fs::symlink_metadata(&sig) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != 64 => {
            return Err(StoreError::Denied("index.json.sig denied".into()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::Denied("index.json.sig missing".into()));
        }
        Err(e) => return Err(e.into()),
    }
    verify_detached_file(&index, &pub_key)?;
    load_hub_catalog(&hub)
}

fn list_package_members(src: &Path) -> Result<Vec<String>, StoreError> {
    let mut names = Vec::new();
    for ent in fs::read_dir(src)? {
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
    Ok(names)
}

fn copy_allowed_package(src: &Path, dest: &Path) -> Result<(), StoreError> {
    let names = [
        "content.sqfs",
        "content.sqfs.sig",
        "manifest.json",
        "manifest.json.sig",
    ];
    let mut total = 0usize;
    for name in names {
        let from = src.join(name);
        let out = dest.join(name);
        if from.parent() != Some(src) || out.parent() != Some(dest) {
            return Err(StoreError::Denied("package path denied".into()));
        }
        let bytes = read_regular_nofollow(&from, MAX_BUNDLE_BYTES)?;
        total = total.saturating_add(bytes.len());
        if total > MAX_BUNDLE_BYTES {
            return Err(StoreError::Denied("package file too large".into()));
        }
        write_new_nofollow(&out, &bytes, 0o644)?;
    }
    Ok(())
}

fn mirror_publisher(publishers: &Path, publisher: &str, key: &[u8; 32]) -> Result<(), StoreError> {
    if !publisher_ok(publisher) {
        return Err(StoreError::Denied("invalid publisher id".into()));
    }
    let name = format!("{publisher}.pub");
    if !basename_ok(&name) {
        return Err(StoreError::Denied("publisher mirror denied".into()));
    }
    let dest = publishers.join(&name);
    if dest.parent() != Some(publishers) {
        return Err(StoreError::Denied("publisher mirror denied".into()));
    }
    deny_if_symlink(&dest)?;
    match fs::symlink_metadata(&dest) {
        Ok(meta) if meta.is_file() => {
            let existing = read_key32_nofollow(&dest, "publisher mirror")?;
            if !ct_eq(&existing, key) {
                return Err(StoreError::Denied("publisher key mismatch".into()));
            }
            Ok(())
        }
        Ok(_) => Err(StoreError::Denied("publisher mirror denied".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let tmp_name = format!(".pub-{}", urandom_hex(8)?);
            if !basename_ok(&tmp_name) {
                return Err(StoreError::Denied("publisher mirror denied".into()));
            }
            let tmp = publishers.join(&tmp_name);
            if tmp.parent() != Some(publishers) {
                return Err(StoreError::Denied("publisher mirror denied".into()));
            }
            if let Err(e) = write_new_nofollow(&tmp, key, 0o644) {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
            if let Err(e) = fs::rename(&tmp, &dest) {
                let _ = fs::remove_file(&tmp);
                return Err(e.into());
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn swap_in_package(tmp: &Path, dest: &Path) -> Result<Option<PathBuf>, StoreError> {
    deny_if_symlink(dest)?;
    let parent = dest
        .parent()
        .ok_or_else(|| StoreError::Denied("hub package path denied".into()))?;
    let backup = match fs::symlink_metadata(dest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(StoreError::Denied("hub package path denied".into()));
        }
        Ok(_) => {
            let bname = format!(".old-{}", urandom_hex(8)?);
            if !basename_ok(&bname) {
                return Err(StoreError::Denied("ingest temp name denied".into()));
            }
            let backup = parent.join(&bname);
            if backup.parent() != Some(parent) {
                return Err(StoreError::Denied("ingest temp path denied".into()));
            }
            fs::rename(dest, &backup)?;
            Some(backup)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = fs::rename(tmp, dest) {
        if let Some(old) = &backup {
            let _ = fs::rename(old, dest);
        }
        return Err(e.into());
    }
    Ok(backup)
}

fn rollback_package(dest: &Path, backup: Option<&Path>) {
    remove_tree(dest);
    if let Some(old) = backup {
        let _ = fs::rename(old, dest);
    }
}

fn remove_tree(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {}
        Ok(meta) if meta.is_dir() => {
            let _ = make_staging_mutable(path);
            let _ = fs::remove_dir_all(path);
        }
        Ok(meta) if meta.is_file() => {
            let _ = fs::remove_file(path);
        }
        _ => {}
    }
}

fn read_json_file(path: &Path, max: usize, what: &str) -> Result<serde_json::Value, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(StoreError::Denied(format!("{what} denied")));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(StoreError::Denied(format!("{what} missing")));
        }
        Err(e) => return Err(e.into()),
    }
    let bytes = read_regular_nofollow(path, max)?;
    serde_json::from_slice(&bytes).map_err(|_| StoreError::Denied(format!("{what} denied")))
}

fn read_optional_json(
    path: &Path,
    max: usize,
    what: &str,
) -> Result<Option<serde_json::Value>, StoreError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            Err(StoreError::Denied(format!("{what} denied")))
        }
        Ok(_) => Ok(Some(read_json_file(path, max, what)?)),
        Err(e) => Err(e.into()),
    }
}

fn json_domain(v: Option<&serde_json::Value>) -> Result<Option<String>, StoreError> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            if !domain_label_ok(s) {
                return Err(StoreError::Denied("domain denied".into()));
            }
            Ok(Some(s.clone()))
        }
        Some(_) => Err(StoreError::Denied("domain denied".into())),
    }
}

fn require_array<'a>(
    v: &'a serde_json::Value,
    what: &str,
) -> Result<&'a Vec<serde_json::Value>, StoreError> {
    v.as_array()
        .ok_or_else(|| StoreError::Denied(format!("{what} denied")))
}

fn parse_pkg_ref(
    v: &serde_json::Value,
    default_required: bool,
) -> Result<(String, String, bool), StoreError> {
    let obj = v
        .as_object()
        .ok_or_else(|| StoreError::Denied("package ref denied".into()))?;
    let id = obj
        .get("id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| StoreError::Denied("package id denied".into()))?;
    let version = obj
        .get("version")
        .and_then(|x| x.as_str())
        .ok_or_else(|| StoreError::Denied("package version denied".into()))?;
    if !component_ok(id) || !component_ok(version) {
        return Err(StoreError::Denied("package id/version denied".into()));
    }
    let required = match obj.get("required") {
        None => default_required,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(StoreError::Denied("package required flag denied".into()));
        }
    };
    Ok((id.to_string(), version.to_string(), required))
}

fn resolve_seed_pkg(
    seed_root: &Path,
    id: &str,
    version: &str,
) -> Result<Option<PathBuf>, StoreError> {
    let name = package_dir_name(id, version);
    if !basename_ok(&name) {
        return Err(StoreError::Denied("package name denied".into()));
    }
    let cand = seed_root.join(&name);
    if cand.parent() != Some(seed_root) {
        return Err(StoreError::Denied("seed path denied".into()));
    }
    match fs::symlink_metadata(&cand) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            Err(StoreError::Denied("seed package denied".into()))
        }
        Ok(_) => {
            let canon = fs::canonicalize(&cand)?;
            if !canon.starts_with(seed_root) {
                return Err(StoreError::Denied("seed path escapes".into()));
            }
            Ok(Some(canon))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn preflight_seed_pkg(
    cfg: &StoreConfig,
    path: &Path,
    id: &str,
    version: &str,
) -> Result<(), StoreError> {
    let dir = PackageDir::from_root(path)?;
    let peek = dir.load_manifest()?;
    if peek.package != id || peek.version != version {
        return Err(StoreError::Denied(
            "seed manifest does not match wishlist".into(),
        ));
    }
    if !publisher_ok(&peek.publisher) {
        return Err(StoreError::Denied("invalid publisher id".into()));
    }
    let pub_path = cfg.publisher_pub(&peek.publisher)?;
    let pass = verify_store_package_gates(path, &pub_path)?;
    if pass.manifest.package != id || pass.manifest.version != version {
        return Err(StoreError::Denied(
            "seed manifest does not match wishlist".into(),
        ));
    }
    Ok(())
}

/// Package id, version, publisher segment (no path separators).
pub fn component_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || s.starts_with('.') || s.contains("..") {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

/// Single path component basename (hub files, bundle names).
pub fn basename_ok(name: &str) -> bool {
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
    if !names.iter().any(|n| n == "manifest.json") || !names.iter().any(|n| n == "content.sqfs") {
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
        let path_len =
            u32::try_from(name.len()).map_err(|_| StoreError::Denied("bundle".into()))?;
        let file_len = u32::try_from(bytes.len())
            .map_err(|_| StoreError::Denied("bundle too large".into()))?;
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
    read_file_nofollow(path, max).map_err(StoreError::Io)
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
            min_security_epoch: 0,
            runtime: Runtime::Native,
            entry: "bin/t".into(),
            content_hash: hash,
            publisher: "devopstem".into(),
            abi: Some(Abi::Any),
            min_plna: None,
            permissions: vec![],
        };
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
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
        fs::create_dir_all(&root).unwrap();
        let publisher = SigningKey::from_bytes(&[12u8; 32]);
        let pkg = root.join("pkg.plna");
        write_pkg(&pkg, &publisher, "com.plna.t", "1.0.0", foreign);

        let mut cfg = StoreConfig::for_sysroot(StoreMode::Hub, root.join("sysroot"));
        cfg.packaged_bin = PathBuf::from("/this/must/not/run/packaged");
        trust_publisher(&cfg, publisher.verifying_key().as_bytes());

        let denied = install_package(&cfg, &pkg).unwrap_err();
        let denied_msg = denied.to_string();
        assert!(denied_msg.contains("ABI mismatch"), "{denied_msg}");
        assert!(denied_msg.contains("store gate 4/7"), "{denied_msg}");
        assert!(!Path::new("/this/must/not/run/packaged").exists());

        write_pkg(&pkg, &publisher, "com.plna.t", "1.0.0", Abi::Any);
        let mut bare = cfg.clone();
        bare.publisher_trust = root.join("empty-pubs");
        fs::create_dir_all(&bare.publisher_trust).unwrap();
        let portable = install_package(&bare, &pkg).unwrap_err();
        let portable_msg = portable.to_string();
        assert!(
            portable_msg.contains("publisher") || portable_msg.contains("trust key"),
            "{portable_msg}"
        );
        assert!(!portable_msg.contains("packaged spawn"));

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
            domain: None,
            packages: vec![],
        };
        fs::write(&index, serde_json::to_string(&cat).unwrap()).unwrap();
        sign_hub_catalog_index(&index, &priv_path).unwrap();
        verify_hub_catalog_index(&index, &pub_path).unwrap();
        // Tamper
        fs::write(
            &index,
            serde_json::to_string(&HubCatalog {
                plna_store_format: 1,
                site_id: "evil".into(),
                domain: None,
                packages: vec![],
            })
            .unwrap(),
        )
        .unwrap();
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
        assert_eq!(
            fs::read(dest.join("manifest.json.sig")).unwrap(),
            vec![9u8; 64]
        );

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

    fn write_pkg(dir: &Path, sk: &SigningKey, id: &str, version: &str, abi: Abi) {
        fs::create_dir_all(dir).unwrap();
        let content = format!("sqfs-{id}-{version}").into_bytes();
        fs::write(dir.join("content.sqfs"), &content).unwrap();
        let manifest = PackageManifest {
            plna_format: 1,
            package: id.into(),
            version: version.into(),
            version_code: 1,
            min_security_epoch: 0,
            runtime: Runtime::Native,
            entry: "bin/app".into(),
            content_hash: format!("sha512:{}", sha512_hex(&content)),
            publisher: "devopstem".into(),
            abi: Some(abi),
            min_plna: None,
            permissions: vec![],
        };
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        sign_file(sk, &dir.join("manifest.json"));
        sign_file(sk, &dir.join("content.sqfs"));
    }

    fn trust_publisher(cfg: &StoreConfig, raw: &[u8]) {
        let path = cfg.publisher_pub("devopstem").unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, raw).unwrap();
    }

    fn init_hub(root: &Path, domain: Option<&str>) -> (StoreConfig, PathBuf, SigningKey) {
        let site = SigningKey::from_bytes(&[11u8; 32]);
        let publisher = SigningKey::from_bytes(&[12u8; 32]);
        let mut cfg = StoreConfig::for_sysroot(StoreMode::Hub, root.join("sys"));
        cfg.packaged_bin = PathBuf::from("/this/must/not/run/packaged");
        ensure_hub_layout(&cfg).unwrap();
        trust_publisher(&cfg, publisher.verifying_key().as_bytes());
        let priv_path = root.join("site.priv");
        fs::write(&priv_path, site.to_bytes()).unwrap();
        let cat = HubCatalog {
            plna_store_format: 1,
            site_id: "neon".into(),
            domain: domain.map(str::to_string),
            packages: vec![],
        };
        write_and_sign_hub_catalog(&cfg, &cat, &priv_path).unwrap();
        (cfg, priv_path, publisher)
    }

    #[test]
    fn sha256_file_hex_lowercase_and_denies_symlink() {
        let dir = std::env::temp_dir().join(format!("plna-sha256-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("abc");
        fs::write(&file, b"abc").unwrap();
        assert_eq!(
            sha256_file_hex(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link = dir.join("link");
            symlink(&file, &link).unwrap();
            let err = sha256_file_hex(&link).unwrap_err().to_string();
            assert!(err.contains("DENIED"), "{err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ingest_preserves_domain_and_upserts() {
        let root = std::env::temp_dir().join(format!("plna-ingest-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (cfg, priv_path, publisher) = init_hub(&root, Some("game_club"));
        let src = root.join("src.plna");
        write_pkg(
            &src,
            &publisher,
            "com.plna.hub.dashboard",
            "0.1.0",
            Abi::Any,
        );
        let entry = ingest_local(&cfg, &src, &priv_path).unwrap();
        assert_eq!(entry.id, "com.plna.hub.dashboard");
        assert_eq!(entry.version, "0.1.0");
        assert_eq!(entry.path, "pkgs/com.plna.hub.dashboard-0.1.0.plna");
        assert_eq!(entry.sha256_sqfs.len(), 64);

        let stored = hub_pkg_path(&cfg.hub_store, "com.plna.hub.dashboard", "0.1.0");
        assert!(stored.join("content.sqfs").is_file());
        assert!(stored.join("content.sqfs.sig").is_file());
        assert!(stored.join("manifest.json").is_file());
        assert!(stored.join("manifest.json.sig").is_file());
        assert_eq!(
            sha256_file_hex(&stored.join("content.sqfs")).unwrap(),
            entry.sha256_sqfs
        );
        let mirrored = fs::read(cfg.hub_store.join("publishers/devopstem.pub")).unwrap();
        assert_eq!(mirrored, publisher.verifying_key().as_bytes());

        let site_pub = root.join("site.pub");
        let seed = fs::read(&priv_path).unwrap();
        let mut seed32 = [0u8; 32];
        seed32.copy_from_slice(&seed);
        fs::write(&site_pub, plna_crypto::public_key_from_seed(&seed32)).unwrap();
        let cat = verify_hub_catalog_index(&cfg.hub_store.join("index.json"), &site_pub).unwrap();
        assert_eq!(cat.domain.as_deref(), Some("game_club"));
        assert_eq!(cat.site_id, "neon");
        assert_eq!(cat.packages.len(), 1);
        assert_eq!(cat.packages[0].id, entry.id);

        let again = ingest_local(&cfg, &src, &priv_path).unwrap();
        let cat = load_hub_catalog(&cfg.hub_store).unwrap();
        assert_eq!(cat.packages.len(), 1);
        assert_eq!(again.sha256_sqfs, entry.sha256_sqfs);
        assert_eq!(cat.domain.as_deref(), Some("game_club"));
        for ent in fs::read_dir(cfg.hub_store.join("pkgs")).unwrap() {
            let name = ent.unwrap().file_name().into_string().unwrap();
            assert!(!name.starts_with('.'), "{name}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ingest_fail_closed() {
        let root = std::env::temp_dir().join(format!("plna-ingest-deny-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (cfg, priv_path, publisher) = init_hub(&root, Some("game_club"));
        let src = root.join("src.plna");
        write_pkg(
            &src,
            &publisher,
            "com.plna.hub.dashboard",
            "0.1.0",
            Abi::Any,
        );

        let mut term = cfg.clone();
        term.mode = StoreMode::Terminal;
        let err = ingest_local(&term, &src, &priv_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Hub mode"), "{err}");

        fs::write(src.join("evil.sh"), b"nope").unwrap();
        let err = ingest_local(&cfg, &src, &priv_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DENIED"), "{err}");
        let _ = fs::remove_file(src.join("evil.sh"));
        assert!(!hub_pkg_path(&cfg.hub_store, "com.plna.hub.dashboard", "0.1.0").exists());

        let bytes = fs::read(src.join("content.sqfs")).unwrap();
        let mut tampered = bytes.clone();
        tampered[0] ^= 0xff;
        fs::write(src.join("content.sqfs"), &tampered).unwrap();
        let err = ingest_local(&cfg, &src, &priv_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DENIED"), "{err}");
        fs::write(src.join("content.sqfs"), &bytes).unwrap();
        assert!(!hub_pkg_path(&cfg.hub_store, "com.plna.hub.dashboard", "0.1.0").exists());

        let host = host_abi().unwrap();
        let foreign = if host == Abi::X86_64 {
            Abi::Aarch64
        } else {
            Abi::X86_64
        };
        let foreign_dir = root.join("foreign.plna");
        write_pkg(
            &foreign_dir,
            &publisher,
            "com.plna.hub.dashboard",
            "0.1.0",
            foreign,
        );
        let err = ingest_local(&cfg, &foreign_dir, &priv_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("ABI mismatch"), "{err}");

        let other = SigningKey::from_bytes(&[9u8; 32]);
        let other_priv = root.join("other.priv");
        fs::write(&other_priv, other.to_bytes()).unwrap();
        let err = ingest_local(&cfg, &src, &other_priv)
            .unwrap_err()
            .to_string();
        assert!(err.contains("DENIED"), "{err}");
        assert!(!cfg.hub_store.join("publishers/devopstem.pub").exists());
        assert!(!hub_pkg_path(&cfg.hub_store, "com.plna.hub.dashboard", "0.1.0").exists());

        let bare = StoreConfig::for_sysroot(StoreMode::Hub, root.join("bare"));
        ensure_hub_layout(&bare).unwrap();
        trust_publisher(&bare, publisher.verifying_key().as_bytes());
        let err = ingest_local(&bare, &src, &priv_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("index.json"), "{err}");

        let bad_index = cfg.hub_store.join("index.json");
        fs::write(
            &bad_index,
            r#"{"plna_store_format":1,"site_id":"neon","domain":"game_club","packages":[{"id":"com.plna.x","version":"1.0.0","abi":"any","sha256_sqfs":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","publisher":"devopstem","path":"../x"}]}"#,
        )
        .unwrap();
        let err = load_hub_catalog(&cfg.hub_store).unwrap_err().to_string();
        assert!(err.contains("DENIED"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn store_gates_multi_step_fail_closed() {
        let root = std::env::temp_dir().join(format!("plna-gates-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (cfg, _priv, publisher) = init_hub(&root, Some("retail"));
        let src = root.join("app.plna");
        write_pkg(&src, &publisher, "com.plna.club.room", "0.1.0", Abi::Any);
        let pub_path = cfg.publisher_pub("devopstem").unwrap();

        let pass = verify_store_package_gates(&src, &pub_path).unwrap();
        assert_eq!(pass.steps.len(), STORE_GATE_COUNT as usize);
        assert_eq!(
            pass.steps,
            vec![
                "layout",
                "manifest",
                "permissions",
                "abi",
                "publisher",
                "crypto",
                "integrity",
            ]
        );

        fs::write(src.join("evil.sh"), b"nope").unwrap();
        let err = verify_store_package_gates(&src, &pub_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("store gate 1/7 (layout)"), "{err}");
        let _ = fs::remove_file(src.join("evil.sh"));

        let raw = fs::read_to_string(src.join("manifest.json")).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v["permissions"] = serde_json::json!(["plna.permission.ROOT_SHELL"]);
        fs::write(src.join("manifest.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        sign_file(&publisher, &src.join("manifest.json"));
        let err = verify_store_package_gates(&src, &pub_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("store gate 3/7 (permissions)"), "{err}");
        assert!(err.contains("unknown permission"), "{err}");

        v["permissions"] = serde_json::json!(["plna.permission.NOTIFY"]);
        v["entry"] = serde_json::json!("../escape");
        fs::write(src.join("manifest.json"), serde_json::to_vec(&v).unwrap()).unwrap();
        sign_file(&publisher, &src.join("manifest.json"));
        let err = verify_store_package_gates(&src, &pub_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("store gate 2/7 (manifest)"), "{err}");
        assert!(err.contains("entry path"), "{err}");

        write_pkg(&src, &publisher, "com.plna.club.room", "0.1.0", Abi::Any);
        let bytes = fs::read(src.join("content.sqfs")).unwrap();
        let mut tampered = bytes.clone();
        tampered[0] ^= 0xff;
        fs::write(src.join("content.sqfs"), &tampered).unwrap();
        let err = verify_store_package_gates(&src, &pub_path)
            .unwrap_err()
            .to_string();
        assert!(err.contains("store gate 6/7 (crypto)"), "{err}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn seed_denies_missing_required_before_write() {
        let root = std::env::temp_dir().join(format!("plna-seed-miss-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (cfg, priv_path, _) = init_hub(&root, Some("game_club"));
        let before = fs::read(cfg.hub_store.join("index.json")).unwrap();
        let cell = cfg.sysroot.join("data/system");
        fs::create_dir_all(&cell).unwrap();
        fs::write(
            cell.join("domain_seed.json"),
            serde_json::to_vec(&serde_json::json!({
                "plna_domain_seed_format": 1,
                "domain": "game_club",
                "hub_packages": [
                    {"id": "com.plna.hub.dashboard", "version": "0.1.0"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let seed_dir = root.join("seed");
        fs::create_dir_all(&seed_dir).unwrap();
        let err = seed_wishlist_ingest_and_install(&cfg, &priv_path, &seed_dir, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("required"), "{err}");
        assert!(err.contains("com.plna.hub.dashboard"), "{err}");
        assert_eq!(fs::read(cfg.hub_store.join("index.json")).unwrap(), before);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn seed_installs_required_hub_and_wishlist_extras() {
        let root = std::env::temp_dir().join(format!("plna-seed-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let (mut cfg, priv_path, publisher) = init_hub(&root, Some("game_club"));
        let log = root.join("packaged.log");
        let script = root.join("packaged");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$2\" >> {}\nexit 0\n",
                log.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();
        }
        cfg.packaged_bin = script;

        let seed_dir = root.join("seed");
        write_pkg(
            &seed_dir.join("com.plna.hub.dashboard-0.1.0.plna"),
            &publisher,
            "com.plna.hub.dashboard",
            "0.1.0",
            Abi::Any,
        );
        write_pkg(
            &seed_dir.join("com.plna.hub.extra-0.1.0.plna"),
            &publisher,
            "com.plna.hub.extra",
            "0.1.0",
            Abi::Any,
        );
        write_pkg(
            &seed_dir.join("com.plna.club.room-0.1.0.plna"),
            &publisher,
            "com.plna.club.room",
            "0.1.0",
            Abi::Any,
        );
        let cell = cfg.sysroot.join("data/system");
        fs::create_dir_all(&cell).unwrap();
        fs::write(
            cell.join("domain_seed.json"),
            serde_json::to_vec(&serde_json::json!({
                "plna_domain_seed_format": 1,
                "domain": "game_club",
                "hub_packages": [
                    {"id": "com.plna.hub.dashboard", "version": "0.1.0", "required": true},
                    {"id": "com.plna.hub.extra", "version": "0.1.0", "required": false}
                ],
                "store_packages": [
                    {"id": "com.plna.club.room", "version": "0.1.0"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(
            cfg.hub_store.join("wishlist.json"),
            serde_json::to_vec(&serde_json::json!({
                "plna_store_wishlist_format": 1,
                "site_id": "neon",
                "domain": "game_club",
                "wanted": [
                    {"id": "com.plna.hub.dashboard", "version": "0.1.0"},
                    {"id": "com.plna.club.room", "version": "0.1.0"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        seed_wishlist_ingest_and_install(&cfg, &priv_path, &seed_dir, true).unwrap();
        let cat = load_hub_catalog(&cfg.hub_store).unwrap();
        assert_eq!(cat.domain.as_deref(), Some("game_club"));
        let ids: Vec<_> = cat.packages.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.contains(&"com.plna.hub.dashboard"), "{ids:?}");
        assert!(ids.contains(&"com.plna.hub.extra"), "{ids:?}");
        assert!(ids.contains(&"com.plna.club.room"), "{ids:?}");
        let installed = fs::read_to_string(&log).unwrap();
        assert!(
            installed.contains("com.plna.hub.dashboard-0.1.0.plna"),
            "{installed}"
        );
        assert!(installed.contains("com.plna.club.room"), "{installed}");
        assert!(!installed.contains("com.plna.hub.extra"), "{installed}");

        let mismatch = cfg.sysroot.join("data/system/domain_seed.json");
        fs::write(
            &mismatch,
            serde_json::to_vec(&serde_json::json!({
                "plna_domain_seed_format": 1,
                "domain": "retail",
                "hub_packages": []
            }))
            .unwrap(),
        )
        .unwrap();
        let err = seed_wishlist_ingest_and_install(&cfg, &priv_path, &seed_dir, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("domain"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }
}
