//! Fail-closed Unix broker for `plna.service.stored/v1`.
//!
//! Listens on `{sysroot}/run/plna-ipc/stored.sock` (broker tree). Apps never
//! connect here; ipcd forwards a gateway HMAC after peer allowlist.
//! Security by devopstem.
#![forbid(unsafe_code)]

use crate::peer::accept_broker_peer;
use plna_net::{
    ipc_secret_or_default, read_frame, verify_backend_gateway, write_frame, MAX_FRAME,
};
use plna_pkg::{package_dir_name, PackageDir};
use plna_store_core::{
    fetch_from_hub, hub_local_package, ingest_local, install_package, load_hub_catalog,
    verify_hub_catalog_index, verify_store_package_gates, StoreConfig, StoreError, StoreMode,
};
use serde_json::{json, Value};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const GATEWAY_DENY: &str = "DENIED: backend gateway (call via ipcd)";

pub fn stored_sock(sysroot: &Path) -> PathBuf {
    sysroot.join("run").join("plna-ipc").join("stored.sock")
}

/// Create `run/plna-ipc`, drop a stale socket, bind, and chmod `0600`.
/// Refuses a symlink parent or a socket path that does not stay under
/// `{sysroot}/run/plna-ipc`.
pub fn bind_broker_socket(sysroot: &Path) -> Result<UnixListener, String> {
    let run = sysroot.join("run");
    let dir = run.join("plna-ipc");
    let sock = dir.join("stored.sock");
    refuse_symlink(&run)?;
    refuse_symlink(&dir)?;
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if !meta.is_dir() {
            return Err("DENIED: sock parent".into());
        }
    }
    fs::create_dir_all(&dir).map_err(|e| format!("DENIED: ipc dir: {e}"))?;
    refuse_symlink(&run)?;
    refuse_symlink(&dir)?;
    let meta = fs::symlink_metadata(&dir).map_err(|e| format!("DENIED: ipc dir: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("DENIED: sock parent symlink".into());
    }
    let canon_dir = fs::canonicalize(&dir).map_err(|e| format!("DENIED: ipc dir: {e}"))?;
    let canon_root = fs::canonicalize(sysroot).map_err(|_| "DENIED: sysroot".to_string())?;
    let expect = canon_root.join("run").join("plna-ipc");
    if canon_dir != expect
        || canon_dir.file_name().and_then(|n| n.to_str()) != Some("plna-ipc")
        || canon_dir.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) != Some("run")
    {
        return Err("DENIED: sock parent escape".into());
    }
    match fs::symlink_metadata(&sock) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("DENIED: socket path symlink".into());
        }
        Ok(meta) if meta.file_type().is_socket() || meta.is_file() => {
            fs::remove_file(&sock).map_err(|e| format!("DENIED: stale socket: {e}"))?;
        }
        Ok(_) => return Err("DENIED: socket path".into()),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("DENIED: socket path: {e}")),
    }
    let listener = UnixListener::bind(&sock).map_err(|e| format!("DENIED: ipc bind: {e}"))?;
    if let Err(e) = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600)) {
        drop(listener);
        let _ = fs::remove_file(&sock);
        return Err(format!("DENIED: ipc chmod: {e}"));
    }
    Ok(listener)
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err("DENIED: sock parent symlink".into()),
        Ok(_) | Err(_) => Ok(()),
    }
}

/// Accept loop. Returns only when the listener fails.
pub fn serve_listener(listener: UnixListener, cfg: &StoreConfig) -> Result<(), String> {
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if !accept_broker_peer(&stream) {
                    let _ = write_deny_peer(&mut stream);
                    continue;
                }
                let _ = serve_one(&mut stream, cfg);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("DENIED: ipc accept: {e}")),
        }
    }
}

fn write_deny_peer(stream: &mut UnixStream) -> Result<(), String> {
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "id": "",
        "error": "DENIED: peer not ipcd",
    }))
    .map_err(|e| e.to_string())?;
    write_frame(stream, &body).map_err(|e| e.to_string())
}

pub fn serve_one(stream: &mut UnixStream, cfg: &StoreConfig) -> Result<(), String> {
    let timeout = Duration::from_secs(8);
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let raw = read_frame(stream, MAX_FRAME).map_err(|e| e.to_string())?;
    let resp = dispatch(cfg, &raw);
    write_frame(stream, &resp).map_err(|e| e.to_string())
}

/// Handle one backend JSON payload. Gateway is checked before any method.
pub fn dispatch(cfg: &StoreConfig, raw: &[u8]) -> Vec<u8> {
    let v: Value = match serde_json::from_slice::<Value>(raw) {
        Ok(v) if v.is_object() => v,
        _ => return deny("", "DENIED: bad backend request"),
    };
    let id = match v.get("id") {
        None => String::new(),
        Some(x) => match x.as_str() {
            Some(s) if s.len() <= 256 && !s.contains('\0') && !s.contains('\n') => s.to_string(),
            _ => return deny("", "DENIED: bad backend request"),
        },
    };
    if let Some(ver) = v.get("v") {
        if ver.as_u64() != Some(1) {
            return deny(&id, "DENIED: bad backend request");
        }
    }
    let package = match v.get("package").and_then(|x| x.as_str()) {
        Some(s) if !s.is_empty() && s.len() <= 256 && !s.contains('\0') && !s.contains('\n') => s,
        _ => return deny(&id, "DENIED: bad backend request"),
    };
    let method = match v.get("method").and_then(|x| x.as_str()) {
        Some(s)
            if !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_') =>
        {
            s
        }
        _ => return deny(&id, "DENIED: bad backend request"),
    };
    let gateway = match v.get("gateway") {
        None => "",
        Some(x) => match x.as_str() {
            Some(s) => s,
            None => return deny(&id, "DENIED: bad backend request"),
        },
    };
    let body = match v.get("body") {
        None => json!({}),
        Some(b) if b.is_object() => b.clone(),
        Some(_) => return deny(&id, "DENIED: bad backend request"),
    };
    let secret = ipc_secret_or_default(std::env::var("PLNA_IPC_SECRET").ok().as_deref());
    if !verify_backend_gateway(&id, package, method, gateway, &secret) {
        return deny(&id, GATEWAY_DENY);
    }
    match handle(cfg, method, &body) {
        Ok(body) => ok_body(&id, body),
        Err(e) => deny(&id, &as_denied(e)),
    }
}

fn handle(cfg: &StoreConfig, method: &str, body: &Value) -> Result<Value, String> {
    match (cfg.mode, method) {
        (_, "status") => status(cfg),
        (_, "catalog_list") => catalog_list(cfg),
        (_, "verify_local") => verify_local_method(cfg, body),
        (StoreMode::Hub, "ingest_local" | "publish") => ingest_method(cfg, body),
        (StoreMode::Hub, "install") => install_hub(cfg, body),
        (StoreMode::Terminal, "fetch_hub") => fetch_hub(cfg, body),
        (StoreMode::Terminal, "install") => install_terminal(cfg, body),
        (_, "sync_remote") => Err("DENIED: sync_remote not implemented".into()),
        (StoreMode::Hub, "fetch_hub") => Err("DENIED: fetch_hub denied in hub mode".into()),
        (StoreMode::Terminal, "ingest_local") => {
            Err("DENIED: ingest_local denied in terminal mode".into())
        }
        (StoreMode::Terminal, "publish") => Err("DENIED: publish denied in terminal mode".into()),
        _ => Err("DENIED: unknown method".into()),
    }
}

fn status(cfg: &StoreConfig) -> Result<Value, String> {
    let mode = match cfg.mode {
        StoreMode::Hub => "hub",
        StoreMode::Terminal => "terminal",
    };
    let (site_id, packages) = match try_catalog(cfg) {
        Ok(Some(cat)) => (
            Some(cat.site_id),
            serde_json::to_value(&cat.packages).unwrap_or_else(|_| json!([])),
        ),
        Ok(None) | Err(_) => (None, json!([])),
    };
    let mut body = json!({
        "mode": mode,
        "hub_store": cfg.hub_store.display().to_string(),
        "packages": packages,
        "ready": true,
    });
    if let Some(site) = site_id {
        body["site_id"] = json!(site);
    }
    Ok(body)
}

fn catalog_list(cfg: &StoreConfig) -> Result<Value, String> {
    match try_catalog(cfg)? {
        Some(cat) => Ok(json!({
            "site_id": cat.site_id,
            "packages": cat.packages,
            "ready": true,
        })),
        None => Ok(json!({
            "packages": [],
            "ready": true,
        })),
    }
}

fn try_catalog(cfg: &StoreConfig) -> Result<Option<plna_pkg::HubCatalog>, String> {
    match cfg.mode {
        StoreMode::Hub => verified_hub_catalog(cfg).map(Some),
        StoreMode::Terminal => terminal_cache(cfg),
    }
}

fn verified_hub_catalog(cfg: &StoreConfig) -> Result<plna_pkg::HubCatalog, String> {
    let cat = load_hub_catalog(&cfg.hub_store).map_err(|e| e.to_string())?;
    let pub_path = anchored(cfg, &["data", "hub", "keys", "site-hub.pub"])
        .map_err(|_| "DENIED: site catalog key".to_string())?;
    let meta =
        fs::symlink_metadata(&pub_path).map_err(|_| "DENIED: site catalog key".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != 32 {
        return Err("DENIED: site catalog key".into());
    }
    verify_hub_catalog_index(&cfg.hub_store.join("index.json"), &pub_path)
        .map_err(|e| e.to_string())?;
    Ok(cat)
}

fn terminal_cache(cfg: &StoreConfig) -> Result<Option<plna_pkg::HubCatalog>, String> {
    match load_hub_catalog(&cfg.hub_store) {
        Ok(cat) => {
            // Catalog present → signature required (fail closed).
            verify_terminal_sig(cfg)?;
            Ok(Some(cat))
        }
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("index.json missing") || msg.contains("directory missing") {
                Ok(None)
            } else {
                Err(msg)
            }
        }
    }
}

fn verify_terminal_sig(cfg: &StoreConfig) -> Result<(), String> {
    // Prefer enroll hub pub on terminals; fall back to site-hub.pub.
    let candidates = [
        cfg.sysroot
            .join("data")
            .join("system")
            .join("enroll.hub.pub"),
        cfg.sysroot
            .join("data")
            .join("hub")
            .join("keys")
            .join("site-hub.pub"),
    ];
    for pub_path in &candidates {
        match fs::symlink_metadata(pub_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() && meta.len() == 32 => {
                return verify_hub_catalog_index(&cfg.hub_store.join("index.json"), pub_path)
                    .map(|_| ())
                    .map_err(|e| e.to_string());
            }
            Ok(_) => return Err("DENIED: site catalog key".into()),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("DENIED: site catalog key: {e}")),
        }
    }
    Err("DENIED: site catalog key missing".into())
}

fn verify_local_method(cfg: &StoreConfig, body: &Value) -> Result<Value, String> {
    let path = body
        .get("path")
        .and_then(|x| x.as_str())
        .ok_or("DENIED: verify path")?;
    let src = absolute_plna_dir(path)?;
    // Jail: hub pkgs, seed tree, or Terminal staging only (no arbitrary /tmp).
    if !verify_path_allowed(cfg, &src) {
        return Err("DENIED: verify path".into());
    }
    let pass = verify_jailed_package(cfg, &src)?;
    Ok(json!({
        "ok": true,
        "gates": pass.steps,
        "gate_count": pass.steps.len(),
        "package": pass.manifest.package,
        "version": pass.manifest.version,
        "publisher": pass.manifest.publisher,
        "abi": pass.manifest.abi,
    }))
}

fn verify_path_allowed(cfg: &StoreConfig, src: &Path) -> bool {
    let roots = [
        cfg.hub_store.join("pkgs"),
        cfg.sysroot.join("plna").join("seed-packages"),
        cfg.staging_dir(),
    ];
    for root in &roots {
        let Ok(meta) = fs::symlink_metadata(root) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canon_root) = fs::canonicalize(root) else {
            continue;
        };
        if src.starts_with(&canon_root) {
            return true;
        }
    }
    false
}

fn verify_jailed_package(
    cfg: &StoreConfig,
    src: &Path,
) -> Result<plna_store_core::StoreGatePass, String> {
    // Peek publisher with PackageDir only after jail; gates enforce size + nofollow.
    let dir = PackageDir::from_root(src).map_err(|e| as_denied(e.to_string()))?;
    // Cap peek: reject oversized manifest before load_manifest.
    let meta = fs::symlink_metadata(&dir.manifest_path)
        .map_err(|_| "DENIED: verify path".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 * 1024 {
        return Err("DENIED: verify path".into());
    }
    let peek = dir.load_manifest().map_err(|e| as_denied(e.to_string()))?;
    let pub_path = cfg.publisher_pub(&peek.publisher).map_err(store_err)?;
    verify_store_package_gates(src, &pub_path).map_err(store_err)
}

fn ingest_method(cfg: &StoreConfig, body: &Value) -> Result<Value, String> {
    let path = body
        .get("path")
        .and_then(|x| x.as_str())
        .ok_or("DENIED: ingest path")?;
    let src = absolute_plna_dir(path)?;
    let seed = anchored(cfg, &["data", "hub", "keys", "site-hub.seed"])
        .map_err(|_| "DENIED: site private key".to_string())?;
    let meta = fs::symlink_metadata(&seed).map_err(|_| "DENIED: site private key".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != 32 {
        return Err("DENIED: site private key".into());
    }
    let entry = ingest_local(cfg, &src, &seed).map_err(store_err)?;
    Ok(serde_json::to_value(&entry).unwrap_or_else(|_| {
        json!({
            "id": entry.id,
            "version": entry.version,
        })
    }))
}

fn install_hub(cfg: &StoreConfig, body: &Value) -> Result<Value, String> {
    let (id, version) = id_version(body)?;
    let pkg = hub_local_package(cfg, id, version).map_err(store_err)?;
    install_package(cfg, &pkg).map_err(store_err)?;
    Ok(json!({"id": id, "version": version, "installed": true}))
}

fn install_terminal(cfg: &StoreConfig, body: &Value) -> Result<Value, String> {
    let (id, version) = id_version(body)?;
    let name = package_dir_name(id, version);
    if !basename_ok(&name) {
        return Err("DENIED: package id/version denied".into());
    }
    let dest = cfg.staging_dir().join(&name);
    if dest.parent() != Some(cfg.staging_dir().as_path()) {
        return Err("DENIED: path escape".into());
    }
    // `install_package` calls `assert_under_staging` in Terminal mode.
    install_package(cfg, &dest).map_err(store_err)?;
    Ok(json!({"id": id, "version": version, "installed": true}))
}

fn fetch_hub(cfg: &StoreConfig, body: &Value) -> Result<Value, String> {
    let (id, version) = id_version(body)?;
    let staged = fetch_from_hub(cfg, id, version).map_err(store_err)?;
    Ok(json!({
        "id": id,
        "version": version,
        "staged": staged.display().to_string(),
    }))
}

fn id_version(body: &Value) -> Result<(&str, &str), String> {
    let id = body.get("id").and_then(|x| x.as_str()).unwrap_or("");
    let version = body.get("version").and_then(|x| x.as_str()).unwrap_or("");
    if !ident_ok(id) || !ident_ok(version) {
        return Err("DENIED: package id/version denied".into());
    }
    Ok((id, version))
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains("..")
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
}

fn basename_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 300
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && Path::new(name).components().count() == 1
}

/// Absolute `.plna` directory. `..`, non-absolute paths, and any symlink
/// component are denied before the catalog is touched.
fn absolute_plna_dir(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.len() > 4096 || raw.contains('\0') || raw.contains('\\') {
        return Err("DENIED: ingest path".into());
    }
    let path = Path::new(raw);
    if !path.is_absolute() {
        return Err("DENIED: ingest path".into());
    }
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(os) => {
                let s = os.to_str().ok_or("DENIED: ingest path")?;
                if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\0') {
                    return Err("DENIED: path escape".into());
                }
            }
            _ => return Err("DENIED: path escape".into()),
        }
    }
    let mut lexical = PathBuf::new();
    for c in path.components() {
        lexical.push(c);
        match fs::symlink_metadata(&lexical) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("DENIED: symlink denied".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err("DENIED: ingest path missing".into());
            }
            Err(e) => return Err(format!("DENIED: ingest path: {e}")),
        }
    }
    let meta = fs::symlink_metadata(&lexical).map_err(|e| format!("DENIED: ingest path: {e}"))?;
    if !meta.is_dir() {
        return Err("DENIED: ingest path".into());
    }
    let name = lexical
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if !name.ends_with(".plna") || name.contains("..") {
        return Err("DENIED: ingest path".into());
    }
    let canon = fs::canonicalize(&lexical).map_err(|_| "DENIED: path escape".to_string())?;
    if canon != lexical {
        return Err("DENIED: path escape".into());
    }
    Ok(lexical)
}

/// Walk `sysroot/rel...` without following symlinks.
fn anchored(cfg: &StoreConfig, rel: &[&str]) -> Result<PathBuf, String> {
    let root_meta = fs::symlink_metadata(&cfg.sysroot).map_err(|_| "DENIED: sysroot".to_string())?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err("DENIED: sysroot symlink".into());
    }
    let mut acc = cfg.sysroot.clone();
    for c in rel {
        if c.is_empty() || *c == "." || *c == ".." || c.contains('/') || c.contains('\0') {
            return Err("DENIED: path escape".into());
        }
        acc.push(c);
        match fs::symlink_metadata(&acc) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err("DENIED: symlink denied".into());
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err("DENIED: path missing".into());
            }
            Err(e) => return Err(format!("DENIED: {e}")),
        }
    }
    let canon = fs::canonicalize(&acc).map_err(|_| "DENIED: path escape".to_string())?;
    let root = fs::canonicalize(&cfg.sysroot).map_err(|_| "DENIED: sysroot".to_string())?;
    if !canon.starts_with(&root) {
        return Err("DENIED: path escape".into());
    }
    Ok(canon)
}

fn store_err(e: StoreError) -> String {
    as_denied(e.to_string())
}

fn as_denied(msg: String) -> String {
    if msg.contains("DENIED") {
        msg
    } else {
        format!("DENIED: {msg}")
    }
}

fn ok_body(id: &str, body: Value) -> Vec<u8> {
    respond(id, true, None, body)
}

fn deny(id: &str, error: &str) -> Vec<u8> {
    respond(id, false, Some(error), json!({}))
}

fn respond(id: &str, ok: bool, error: Option<&str>, body: Value) -> Vec<u8> {
    let body = if body.is_object() { body } else { json!({}) };
    let v = json!({
        "v": 1,
        "id": id,
        "ok": ok,
        "error": error,
        "body": body,
    });
    serde_json::to_vec(&v).unwrap_or_else(|_| {
        br#"{"v":1,"id":"","ok":false,"error":"DENIED: response","body":{}}"#.to_vec()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plna_net::mint_backend_gateway;
    use std::os::unix::fs::symlink;
    use std::thread;

    fn secret() -> String {
        ipc_secret_or_default(std::env::var("PLNA_IPC_SECRET").ok().as_deref())
    }

    fn temp_root(label: &str) -> PathBuf {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "plna-stored-ipc-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn backend(method: &str, body: Value) -> Vec<u8> {
        let id = format!("req-{method}");
        let package = "com.plna.shell";
        let gateway = mint_backend_gateway(&id, package, method, &secret()).unwrap();
        serde_json::to_vec(&json!({
            "v": 1,
            "id": id,
            "package": package,
            "method": method,
            "gateway": gateway,
            "body": body,
        }))
        .unwrap()
    }

    fn parsed(raw: &[u8]) -> Value {
        serde_json::from_slice(raw).unwrap()
    }

    #[test]
    fn gateway_reject() {
        let cfg = StoreConfig::for_sysroot(StoreMode::Hub, "/no/such/plna-stored-gw");
        let mut req = serde_json::from_slice::<Value>(&backend("status", json!({}))).unwrap();
        req["gateway"] = json!("00112233445566778899aabbccddeeff".repeat(4));
        let raw = serde_json::to_vec(&req).unwrap();
        let resp = parsed(&dispatch(&cfg, &raw));
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], GATEWAY_DENY);
        assert_eq!(resp["id"], "req-status");
        assert!(resp["body"].is_object());

        req["gateway"] = json!("");
        let resp = parsed(&dispatch(&cfg, &serde_json::to_vec(&req).unwrap()));
        assert_eq!(resp["error"], GATEWAY_DENY);
    }

    #[test]
    fn unknown_method_denied() {
        let cfg = StoreConfig::for_sysroot(StoreMode::Hub, "/no/such/plna-stored-method");
        let resp = parsed(&dispatch(&cfg, &backend("not_a_method", json!({}))));
        assert_eq!(resp["ok"], false);
        assert_eq!(resp["error"], "DENIED: unknown method");
        assert_eq!(resp["v"], 1);

        let sync = parsed(&dispatch(&cfg, &backend("sync_remote", json!({}))));
        assert_eq!(sync["ok"], false);
        assert!(
            sync["error"].as_str().unwrap_or("").contains("DENIED"),
            "{sync}"
        );
        let fetch = parsed(&dispatch(&cfg, &backend("fetch_hub", json!({"id":"a.b","version":"1"}))));
        assert_eq!(fetch["ok"], false);
        assert!(
            fetch["error"]
                .as_str()
                .unwrap_or("")
                .contains("hub mode"),
            "{fetch}"
        );
    }

    #[test]
    fn hub_ingest_local_path_escape_denied() {
        let root = temp_root("escape");
        let cfg = StoreConfig::for_sysroot(StoreMode::Hub, &root);
        for path in [
            "/tmp/plna/../../etc",
            "relative/pkg.plna",
            "/tmp/pkg.plna/../../etc/passwd",
        ] {
            let resp = parsed(&dispatch(
                &cfg,
                &backend("ingest_local", json!({"path": path})),
            ));
            assert_eq!(resp["ok"], false, "{path} -> {resp}");
            let err = resp["error"].as_str().unwrap_or("");
            assert!(err.contains("DENIED"), "{path} -> {err}");
            assert!(
                err.contains("escape") || err.contains("path"),
                "{path} -> {err}"
            );
        }

        let real = root.join("real.plna");
        fs::create_dir(&real).unwrap();
        let link = root.join("link.plna");
        symlink(&real, &link).unwrap();
        let resp = parsed(&dispatch(
            &cfg,
            &backend(
                "publish",
                json!({"path": link.display().to_string()}),
            ),
        ));
        assert_eq!(resp["ok"], false, "{resp}");
        assert!(
            resp["error"].as_str().unwrap_or("").contains("symlink"),
            "{resp}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unix_status_roundtrip_mints_gateway() {
        let root = temp_root("round");
        let cfg = StoreConfig::for_sysroot(StoreMode::Hub, &root);
        let listener = bind_broker_socket(&cfg.sysroot).unwrap();
        let sock = stored_sock(&cfg.sysroot);
        assert!(sock.ends_with("run/plna-ipc/stored.sock"), "{}", sock.display());
        assert!(
            !sock.to_string_lossy().contains("plna-app-ipc"),
            "{}",
            sock.display()
        );
        let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let cfg2 = cfg.clone();
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            serve_one(&mut conn, &cfg2).unwrap();
        });

        let mut client = UnixStream::connect(&sock).unwrap();
        let timeout = Duration::from_secs(5);
        client.set_read_timeout(Some(timeout)).unwrap();
        client.set_write_timeout(Some(timeout)).unwrap();
        let id = "req-status-ipc";
        let package = "com.plna.shell";
        let method = "status";
        let gateway = mint_backend_gateway(id, package, method, &secret()).unwrap();
        let req = serde_json::to_vec(&json!({
            "v": 1,
            "id": id,
            "package": package,
            "method": method,
            "gateway": gateway,
            "body": {},
        }))
        .unwrap();
        write_frame(&mut client, &req).unwrap();
        let raw = read_frame(&mut client, MAX_FRAME).unwrap();
        let resp = parsed(&raw);
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(resp["id"], id);
        assert!(resp["error"].is_null(), "{resp}");
        assert_eq!(resp["body"]["mode"], "hub");
        assert_eq!(resp["body"]["ready"], true);
        assert!(resp["body"]["packages"].is_array());
        server.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sock_parent_symlink_denied() {
        let root = temp_root("sym");
        let outside = root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(root.join("run")).unwrap();
        symlink(&outside, root.join("run/plna-ipc")).unwrap();
        let err = bind_broker_socket(&root).unwrap_err();
        assert!(err.contains("symlink") || err.contains("DENIED"), "{err}");
        assert!(!outside.join("stored.sock").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
