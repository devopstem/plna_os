//! Hub-mode LAN HTTPS (ADR-013). Terminal mode must not call this.
//!
//! `GET /v1/catalog` returns `{hub_store}/index.json`.
//! `GET /v1/catalog.sig` returns `index.json.sig` as `application/octet-stream`.
//! `GET /v1/site_epoch` returns `{sysroot}/data/hub/site_enroll_epoch.json` (signed Hub epoch).
//! `GET /v1/hub_rotate` returns `{sysroot}/data/hub/hub_key_rotate.json` (old-key LAN announce).
//! `GET /v1/pkgs/{id}/{version}/bundle` returns a PLNA1 bundle of
//! `{hub_store}/pkgs/{id}-{version}.plna/` (see `plna_store_core::pack_plna1_dir`):
//!
//! ```text
//! magic b"PLNA1" then repeated u32be path_len | path | u32be file_len | bytes
//! ```
//!
//! Path jail: reject `..`, `%` encoding, absolute segments, and symlink escapes.
//! TLS is rustls. No hyper/reqwest. No telemetry.
//!
//! On first Hub start, if both `{hub_store}/tls/hub.crt` and `hub.key` are
//! missing, a self-signed pair is generated (rcgen). Terminals do **not**
//! trust that certificate anonymously. Later enroll apply copies `hub.crt`
//! to the terminal as `{sysroot}/data/system/hub.tls.crt`, or the signed
//! enroll hub object carries `tls_pin_sha256` (SHA-256 hex of the cert DER).
//! This broker does not copy the cert onto terminals.

use plna_store_core::{component_ok, pack_plna1_dir, read_file_nofollow};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const TLS_DNS_NAME: &str = "plna-hub";

const MAX_SERVE: u64 = 4 * 1024 * 1024 - 1;
const MAX_HEAD: usize = 8192;

pub(crate) struct HubReply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

enum Kind<'a> {
    RootFile {
        name: &'static str,
        content_type: &'static str,
    },
    SiteEpoch,
    HubRotate,
    Bundle {
        id: &'a str,
        version: &'a str,
    },
}

fn path_bytes_ok(path: &str) -> bool {
    if path.is_empty() || path.len() > 512 || !path.starts_with('/') {
        return false;
    }
    if path.contains('\0')
        || path.contains('\\')
        || path.contains("..")
        || path.contains('%')
        || path.contains('?')
        || path.contains('#')
        || path.contains("//")
        || path.contains(':')
    {
        return false;
    }
    true
}

fn classify(path: &str) -> Option<Kind<'_>> {
    if !path_bytes_ok(path) {
        return None;
    }
    if path == "/v1/catalog" {
        return Some(Kind::RootFile {
            name: "index.json",
            content_type: "application/json",
        });
    }
    if path == "/v1/catalog.sig" {
        return Some(Kind::RootFile {
            name: "index.json.sig",
            content_type: "application/octet-stream",
        });
    }
    if path == "/v1/site_epoch" {
        return Some(Kind::SiteEpoch);
    }
    if path == "/v1/hub_rotate" {
        return Some(Kind::HubRotate);
    }
    let rest = path.strip_prefix("/v1/pkgs/")?;
    let mut it = rest.split('/');
    let id = it.next()?;
    let ver = it.next()?;
    let tail = it.next()?;
    if it.next().is_some() || tail != "bundle" || !component_ok(id) || !component_ok(ver) {
        return None;
    }
    Some(Kind::Bundle { id, version: ver })
}

fn denied(status: u16) -> HubReply {
    HubReply {
        status,
        content_type: "text/plain; charset=utf-8",
        body: b"DENIED\n".to_vec(),
    }
}

fn ok(content_type: &'static str, body: Vec<u8>) -> HubReply {
    HubReply {
        status: 200,
        content_type,
        body,
    }
}

fn canonical_root(hub_store: &Path) -> Option<PathBuf> {
    fs::canonicalize(hub_store).ok()
}

fn read_root_file(root: &Path, name: &str) -> Option<Vec<u8>> {
    if !component_ok(name) {
        return None;
    }
    let path = root.join(name);
    if path.parent() != Some(root) {
        return None;
    }
    let meta = fs::symlink_metadata(&path).ok()?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || meta.len() > MAX_SERVE {
        return None;
    }
    read_file_nofollow(&path, MAX_SERVE as usize).ok()
}

/// Signed Hub trust docs live under `{sysroot}/data/hub/`, not hub_store.
fn read_hub_data_json(sysroot: &Path, name: &str) -> Option<Vec<u8>> {
    let hub = sysroot.join("data").join("hub");
    let hub_meta = fs::symlink_metadata(&hub).ok()?;
    if hub_meta.file_type().is_symlink() || !hub_meta.is_dir() {
        return None;
    }
    let hub_canon = fs::canonicalize(&hub).ok()?;
    let root_canon = fs::canonicalize(sysroot).ok()?;
    if !hub_canon.starts_with(&root_canon) {
        return None;
    }
    read_root_file(&hub_canon, name)
}

/// Package directory must be a real child of `{root}/pkgs`, never a symlink.
fn bundle_dir(root: &Path, id: &str, version: &str) -> Option<PathBuf> {
    if !component_ok(id) || !component_ok(version) {
        return None;
    }
    let name = format!("{id}-{version}.plna");
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return None;
    }
    let pkgs = root.join("pkgs");
    let pkgs_meta = fs::symlink_metadata(&pkgs).ok()?;
    if pkgs_meta.file_type().is_symlink() || !pkgs_meta.is_dir() {
        return None;
    }
    let pkgs_canon = fs::canonicalize(&pkgs).ok()?;
    if pkgs_canon != root.join("pkgs") || !pkgs_canon.starts_with(root) {
        return None;
    }
    let dir = pkgs.join(&name);
    if dir.parent() != Some(pkgs.as_path()) {
        return None;
    }
    let meta = fs::symlink_metadata(&dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    let canon = fs::canonicalize(&dir).ok()?;
    if !canon.starts_with(&pkgs_canon) || canon == pkgs_canon {
        return None;
    }
    if canon.file_name().and_then(|s| s.to_str()) != Some(name.as_str()) {
        return None;
    }
    Some(canon)
}

pub(crate) fn hub_reply(hub_store: &Path, sysroot: &Path, method: &str, path: &str) -> HubReply {
    if method != "GET" {
        return denied(405);
    }
    let Some(kind) = classify(path) else {
        return denied(404);
    };
    let Some(root) = canonical_root(hub_store) else {
        return denied(404);
    };
    match kind {
        Kind::RootFile { name, content_type } => match read_root_file(&root, name) {
            Some(body) => ok(content_type, body),
            None => denied(404),
        },
        Kind::SiteEpoch => match read_hub_data_json(sysroot, "site_enroll_epoch.json") {
            Some(body) => ok("application/json", body),
            None => denied(404),
        },
        Kind::HubRotate => match read_hub_data_json(sysroot, "hub_key_rotate.json") {
            Some(body) => ok("application/json", body),
            None => denied(404),
        },
        Kind::Bundle { id, version } => {
            let Some(dir) = bundle_dir(&root, id, version) else {
                return denied(404);
            };
            match pack_plna1_dir(&dir) {
                Ok(body) if body.len() as u64 <= MAX_SERVE => ok("application/octet-stream", body),
                _ => denied(404),
            }
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    }
}

fn write_reply(stream: &mut impl Write, reply: &HubReply) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        reply.status,
        reason(reply.status),
        reply.content_type,
        reply.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&reply.body)?;
    stream.flush()?;
    Ok(())
}

fn read_head(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= MAX_HEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "headers too large",
            ));
        }
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated headers",
        ));
    }
    Ok(buf)
}

fn parse_request_line(head: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(head).ok()?;
    let line = text.lines().next()?.trim();
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    let ver = parts.next()?;
    if parts.next().is_some() || !ver.starts_with("HTTP/1.") {
        return None;
    }
    if method.is_empty() || path.is_empty() {
        return None;
    }
    Some((method.to_string(), path.to_string()))
}

fn header_value(head: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    let want = name.to_ascii_lowercase();
    for line in text.lines().skip(1) {
        if line.trim().is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if k.trim().to_ascii_lowercase() == want {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Site LAN token at `{hub_store}/site.token` (0600). Required for all GETs.
pub fn ensure_site_token(hub_store: &Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let path = hub_store.join("site.token");
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("DENIED: site.token symlink".into());
        }
    }
    if regular_file(&path) {
        let meta = fs::metadata(&path).map_err(|e| format!("DENIED: site.token: {e}"))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            let meta2 = fs::metadata(&path).map_err(|e| format!("DENIED: site.token: {e}"))?;
            if meta2.permissions().mode() & 0o077 != 0 {
                return Err("DENIED: site.token mode must be 0600".into());
            }
        }
        let raw = read_file_nofollow(&path, 256).map_err(|e| format!("DENIED: site.token: {e}"))?;
        let tok = String::from_utf8(raw)
            .map_err(|_| "DENIED: site.token".to_string())?
            .trim()
            .to_string();
        if tok.len() < 16 {
            return Err("DENIED: site.token weak".into());
        }
        return Ok(tok);
    }
    let mut buf = [0u8; 32];
    getrandom_fill(&mut buf)?;
    let tok = hex::encode(buf);
    write_mode_nofollow_excl(&path, &format!("{tok}\n"), 0o600)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(tok)
}

fn getrandom_fill(buf: &mut [u8]) -> Result<(), String> {
    use std::fs::File;
    use std::io::Read;
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| format!("DENIED: urandom: {e}"))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn authorize_hub(head: &[u8], hub_store: &Path) -> Result<(), String> {
    let expect = ensure_site_token(hub_store)?;
    let got = header_value(head, "x-plna-hub-token")
        .or_else(|| {
            header_value(head, "authorization").and_then(|v| {
                let v = v.trim();
                v.strip_prefix("Bearer ")
                    .or_else(|| v.strip_prefix("bearer "))
                    .map(|s| s.trim().to_string())
            })
        })
        .unwrap_or_default();
    if !constant_time_eq(&got, &expect) {
        return Err("DENIED: hub token".into());
    }
    Ok(())
}

fn handle_client(
    stream: &mut (impl Read + Write),
    hub_store: &Path,
    sysroot: &Path,
) -> std::io::Result<()> {
    let head = read_head(stream)?;
    if authorize_hub(&head, hub_store).is_err() {
        return write_reply(stream, &denied(401));
    }
    let reply = match parse_request_line(&head) {
        Some((method, path)) => hub_reply(hub_store, sysroot, &method, &path),
        None => denied(400),
    };
    write_reply(stream, &reply)
}

#[allow(deprecated)] // ring provider: no PQ; aws-lc is not the LAN pin.
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut body = String::new();
    let mut i = 0;
    while i < der.len() {
        let b0 = der[i];
        let b1 = if i + 1 < der.len() { der[i + 1] } else { 0 };
        let b2 = if i + 2 < der.len() { der[i + 2] } else { 0 };
        let n = der.len() - i;
        body.push(ALPHA[(b0 >> 2) as usize] as char);
        body.push(ALPHA[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if n == 1 {
            body.push('=');
            body.push('=');
        } else if n == 2 {
            body.push(ALPHA[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            body.push('=');
        } else {
            body.push(ALPHA[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
            body.push(ALPHA[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).expect("pem is ascii"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Create-only write; never follows symlinks (O_NOFOLLOW|O_EXCL).
fn write_mode_nofollow_excl(path: &Path, data: &str, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    if path.exists() || fs::symlink_metadata(path).is_ok() {
        return Err("DENIED: hub tls path exists".into());
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(0x20000) // O_NOFOLLOW
        .open(path)
        .map_err(|e| format!("DENIED: hub tls write: {e}"))?;
    f.write_all(data.as_bytes())
        .map_err(|e| format!("DENIED: hub tls write: {e}"))?;
    Ok(())
}

/// Create `{hub_store}/tls/hub.crt` + `hub.key` when both are absent.
///
/// A partial pair is DENIED (do not rotate one side of a pin). When both
/// exist they are kept. Terminal trust is a later enroll/apply copy of
/// `hub.crt` to `{sysroot}/data/system/hub.tls.crt`, or `hub.tls_pin_sha256`
/// over the certificate DER. This function does not copy the cert.
pub fn ensure_hub_tls(hub_store: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = hub_store.join("tls");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err("DENIED: hub tls dir".into());
        }
        Ok(_) => {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Err(_) => {
            fs::create_dir_all(&dir).map_err(|e| format!("DENIED: hub tls dir: {e}"))?;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
    }
    let crt = dir.join("hub.crt");
    let key = dir.join("hub.key");
    // Symlink plant → DENIED (do not generate through a link).
    for p in [&crt, &key] {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err("DENIED: hub tls symlink".into());
            }
        }
    }
    let have_crt = regular_file(&crt);
    let have_key = regular_file(&key);
    if have_crt && have_key {
        let key_meta = fs::metadata(&key).map_err(|e| format!("DENIED: hub.key: {e}"))?;
        let key_mode = key_meta.permissions().mode() & 0o777;
        if key_mode & 0o077 != 0 {
            let _ = fs::set_permissions(&key, fs::Permissions::from_mode(0o600));
            let key_meta2 = fs::metadata(&key).map_err(|e| format!("DENIED: hub.key: {e}"))?;
            if key_meta2.permissions().mode() & 0o077 != 0 {
                return Err("DENIED: hub.key mode must be 0600".into());
            }
        }
        return Ok(());
    }
    if have_crt || have_key {
        return Err("DENIED: hub tls material incomplete".into());
    }
    let kp = KeyPair::generate().map_err(|e| format!("DENIED: hub tls keygen: {e}"))?;
    let mut params = CertificateParams::new(vec![TLS_DNS_NAME.to_string()])
        .map_err(|e| format!("DENIED: hub tls params: {e}"))?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, TLS_DNS_NAME);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params
        .self_signed(&kp)
        .map_err(|e| format!("DENIED: hub tls cert: {e}"))?;
    write_mode_nofollow_excl(&key, &pem_encode("PRIVATE KEY", kp.serialized_der()), 0o600)?;
    write_mode_nofollow_excl(&crt, &pem_encode("CERTIFICATE", cert.der()), 0o644)?;
    Ok(())
}

fn load_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut rd = std::io::Cursor::new(pem);
    let mut out = Vec::new();
    for item in rustls_pemfile::certs(&mut rd) {
        out.push(item.map_err(|e| format!("DENIED: hub tls cert: {e}"))?);
    }
    if out.is_empty() {
        return Err("DENIED: hub tls cert empty".into());
    }
    Ok(out)
}

fn load_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, String> {
    let mut rd = std::io::Cursor::new(pem);
    rustls_pemfile::private_key(&mut rd)
        .map_err(|e| format!("DENIED: hub tls key: {e}"))?
        .ok_or_else(|| "DENIED: hub tls key missing".to_string())
}

pub(crate) fn hub_tls_config(hub_store: &Path) -> Result<Arc<ServerConfig>, String> {
    ensure_hub_tls(hub_store)?;
    let dir = hub_store.join("tls");
    let cert_pem = read_file_nofollow(&dir.join("hub.crt"), 64 * 1024)
        .map_err(|e| format!("DENIED: hub tls cert: {e}"))?;
    let key_pem = read_file_nofollow(&dir.join("hub.key"), 64 * 1024)
        .map_err(|e| format!("DENIED: hub tls key: {e}"))?;
    let certs = load_certs(&cert_pem)?;
    let key = load_key(&key_pem)?;
    let cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("DENIED: hub tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("DENIED: hub tls: {e}"))?;
    Ok(Arc::new(cfg))
}

fn complete_hub_tls(
    tcp: &mut TcpStream,
    cfg: &Arc<ServerConfig>,
    hub_store: &Path,
    sysroot: &Path,
) -> std::io::Result<()> {
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
    let mut conn =
        ServerConnection::new(Arc::clone(cfg)).map_err(|e| std::io::Error::other(e.to_string()))?;
    let io_result = {
        let mut stream = rustls::Stream::new(&mut conn, &mut *tcp);
        handle_client(&mut stream, hub_store, sysroot)
    };
    conn.send_close_notify();
    let _ = conn.complete_io(tcp);
    io_result
}

/// Bind hub listener. Default callers pass loopback (fail closed).
/// Pass `0.0.0.0` only with an explicit site token (always required on GETs).
pub fn bind_hub_listener_on(host: Ipv4Addr, port: u16) -> Result<TcpListener, String> {
    if port == 0 {
        return Err("DENIED: listen port invalid".into());
    }
    let addr = SocketAddr::from((host, port));
    TcpListener::bind(addr).map_err(|e| format!("DENIED: bind {addr}: {e}"))
}

/// HTTPS accept loop until the listener closes. Missing TLS material is DENIED.
pub fn serve_hub_listener(
    listener: TcpListener,
    hub_store: &Path,
    sysroot: &Path,
) -> Result<(), String> {
    ensure_site_token(hub_store)?;
    let cfg = hub_tls_config(hub_store)?;
    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = complete_hub_tls(&mut stream, &cfg, hub_store, sysroot);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "plna-hub-http-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("pkgs")).unwrap();
        dir
    }

    #[test]
    fn hub_path_jail_rejects_traversal() {
        let hub = scratch();
        let outside = hub
            .parent()
            .unwrap()
            .join(format!("plna-outside-secret-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("manifest.json"), b"TOP-SECRET-MANIFEST").unwrap();
        fs::write(outside.join("content.sqfs"), b"TOP-SECRET-SQFS").unwrap();

        let escapes = [
            "/v1/pkgs/../../etc/passwd/1/bundle",
            "/v1/pkgs/../outside/1.0.0/bundle",
            "/v1/pkgs/foo/../../../etc/1/bundle",
            "/v1/catalog/../../index.json",
            "/etc/passwd",
            "/v1/pkgs/%2e%2e/1.0.0/bundle",
            "/v1/pkgs//1.0.0/bundle",
            "/v1/pkgs/foo/1.0.0/bundle/../../index.json",
            "v1/catalog",
            "/v1/pkgs/.. /1/bundle",
        ];
        for path in escapes {
            let reply = hub_reply(&hub, &hub, "GET", path);
            assert_eq!(reply.status, 404, "{path}");
            assert_eq!(reply.body, b"DENIED\n", "{path}");
            assert!(
                !reply.body.windows(10).any(|w| w == b"TOP-SECRET"),
                "{path}"
            );
        }

        // Symlink package dir pointing outside the store.
        symlink(&outside, hub.join("pkgs").join("evil-1.0.0.plna")).unwrap();
        let reply = hub_reply(&hub, &hub, "GET", "/v1/pkgs/evil/1.0.0/bundle");
        assert_eq!(reply.status, 404);
        assert!(!reply.body.windows(10).any(|w| w == b"TOP-SECRET"));

        // Non-GET is 405 even for a jail path.
        assert_eq!(
            hub_reply(&hub, &hub, "POST", "/v1/pkgs/../x/1/bundle").status,
            405
        );
        assert_eq!(hub_reply(&hub, &hub, "PUT", "/v1/catalog").status, 405);

        // In-store package is served; a sibling secret file is not.
        let pkg = hub.join("pkgs").join("com.plna.demo-1.0.0.plna");
        fs::create_dir_all(&pkg).unwrap();
        fs::write(pkg.join("manifest.json"), b"{\"m\":1}").unwrap();
        fs::write(pkg.join("content.sqfs"), b"sqfs-bytes").unwrap();
        fs::write(hub.join("pkgs").join("secret"), b"TOP-SECRET").unwrap();
        fs::write(hub.join("index.json"), b"{\"site\":\"neon\"}").unwrap();
        fs::write(hub.join("index.json.sig"), vec![3u8; 64]).unwrap();

        let cat = hub_reply(&hub, &hub, "GET", "/v1/catalog");
        assert_eq!(cat.status, 200);
        assert_eq!(cat.content_type, "application/json");
        assert_eq!(cat.body, b"{\"site\":\"neon\"}");

        let sig = hub_reply(&hub, &hub, "GET", "/v1/catalog.sig");
        assert_eq!(sig.status, 200);
        assert_eq!(sig.content_type, "application/octet-stream");
        assert_eq!(sig.body, vec![3u8; 64]);

        let bundle = hub_reply(&hub, &hub, "GET", "/v1/pkgs/com.plna.demo/1.0.0/bundle");
        assert_eq!(
            bundle.status,
            200,
            "{}",
            String::from_utf8_lossy(&bundle.body)
        );
        assert!(bundle.body.starts_with(b"PLNA1"));
        assert!(!bundle.body.windows(10).any(|w| w == b"TOP-SECRET"));
        let resolved = bundle_dir(&hub, "com.plna.demo", "1.0.0").unwrap();
        let pkgs = fs::canonicalize(hub.join("pkgs")).unwrap();
        assert!(resolved.starts_with(&pkgs));
        assert_eq!(
            resolved.file_name().and_then(|s| s.to_str()),
            Some("com.plna.demo-1.0.0.plna")
        );

        // Unexpected file inside the package dir fails closed (not streamed).
        fs::write(pkg.join("note.txt"), b"TOP-SECRET").unwrap();
        let leaked = hub_reply(&hub, &hub, "GET", "/v1/pkgs/com.plna.demo/1.0.0/bundle");
        assert_eq!(leaked.status, 404);
        assert!(!leaked.body.windows(10).any(|w| w == b"TOP-SECRET"));

        // Symlink catalog file is not followed.
        let _ = fs::remove_file(hub.join("index.json"));
        symlink(outside.join("manifest.json"), hub.join("index.json")).unwrap();
        let followed = hub_reply(&hub, &hub, "GET", "/v1/catalog");
        assert_eq!(followed.status, 404);
        assert!(!followed.body.windows(10).any(|w| w == b"TOP-SECRET"));

        let _ = fs::remove_dir_all(&hub);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn hub_site_epoch_serves_signed_json_under_sysroot() {
        let hub = scratch();
        let sys = scratch();
        let hub_data = sys.join("data").join("hub");
        fs::create_dir_all(&hub_data).unwrap();
        let body = br#"{"plna_site_epoch_format":1,"epoch":7,"sig":"dGVzdA=="}"#;
        fs::write(hub_data.join("site_enroll_epoch.json"), body).unwrap();

        let ok = hub_reply(&hub, &sys, "GET", "/v1/site_epoch");
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));
        assert_eq!(ok.content_type, "application/json");
        assert_eq!(ok.body, body);

        // Missing file → 404, not an empty 200.
        let _ = fs::remove_file(hub_data.join("site_enroll_epoch.json"));
        assert_eq!(hub_reply(&hub, &sys, "GET", "/v1/site_epoch").status, 404);

        // Symlink plant under data/hub is not followed.
        let outside = sys
            .parent()
            .unwrap()
            .join(format!("plna-epoch-leak-{}", std::process::id()));
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("site_enroll_epoch.json"), b"TOP-SECRET-EPOCH").unwrap();
        symlink(
            outside.join("site_enroll_epoch.json"),
            hub_data.join("site_enroll_epoch.json"),
        )
        .unwrap();
        let leaked = hub_reply(&hub, &sys, "GET", "/v1/site_epoch");
        assert_eq!(leaked.status, 404);
        assert!(!leaked.body.windows(15).any(|w| w == b"TOP-SECRET-EPOCH"));

        assert_eq!(hub_reply(&hub, &sys, "POST", "/v1/site_epoch").status, 405);

        // Hub rotate announce (Step 2) — same jail as site_epoch.
        assert_eq!(hub_reply(&hub, &sys, "GET", "/v1/hub_rotate").status, 404);
        let rotate = br#"{"plna_hub_rotate_format":1,"epoch":8,"new_hub_pub":"ab"}"#;
        fs::write(hub_data.join("hub_key_rotate.json"), rotate).unwrap();
        let rot = hub_reply(&hub, &sys, "GET", "/v1/hub_rotate");
        assert_eq!(rot.status, 200);
        assert_eq!(rot.body, rotate);

        let _ = fs::remove_dir_all(&hub);
        let _ = fs::remove_dir_all(&sys);
        let _ = fs::remove_dir_all(&outside);
    }

    fn der_pin(cert_pem: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut rd = std::io::Cursor::new(cert_pem);
        let ders = rustls_pemfile::certs(&mut rd)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(ders.len(), 1);
        hex::encode(Sha256::digest(&ders[0]))
    }

    #[test]
    fn hub_tls_generates_cert_and_pin() {
        let hub = scratch();
        fs::write(hub.join("index.json"), b"{\"ok\":1}").unwrap();

        let partial = hub.join("tls");
        fs::create_dir_all(&partial).unwrap();
        fs::write(partial.join("hub.key"), b"partial").unwrap();
        let err = ensure_hub_tls(&hub).unwrap_err();
        assert!(err.contains("incomplete"), "{err}");
        let _ = fs::remove_dir_all(&partial);

        ensure_hub_tls(&hub).unwrap();
        let crt = fs::read(hub.join("tls/hub.crt")).unwrap();
        let key = fs::read(hub.join("tls/hub.key")).unwrap();
        assert!(crt
            .windows(b"BEGIN CERTIFICATE".len())
            .any(|w| w == b"BEGIN CERTIFICATE"));
        assert!(key
            .windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY"));
        let pin = der_pin(&crt);
        assert_eq!(pin.len(), 64);
        assert!(pin.chars().all(|c| c.is_ascii_hexdigit()));
        // Second start must not rotate a cert a terminal may already pin.
        ensure_hub_tls(&hub).unwrap();
        assert_eq!(pin, der_pin(&fs::read(hub.join("tls/hub.crt")).unwrap()));

        let cfg = hub_tls_config(&hub).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_thr = hub.clone();
        let thr = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            complete_hub_tls(&mut tcp, &cfg, &hub_thr, &hub_thr).unwrap();
        });

        let mut rd = std::io::Cursor::new(crt);
        let der = rustls_pemfile::certs(&mut rd).next().unwrap().unwrap();
        use sha2::Digest;
        assert_eq!(hex::encode(sha2::Sha256::digest(&der)), pin);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der).unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let name = rustls::pki_types::ServerName::try_from("plna-hub".to_string()).unwrap();
        let mut conn = rustls::ClientConnection::new(Arc::new(client_cfg), name).unwrap();
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        let tok = ensure_site_token(&hub).unwrap();
        let req = format!(
            "GET /v1/catalog HTTP/1.1\r\nHost: plna-hub\r\nX-Plna-Hub-Token: {tok}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => resp.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("{e}"),
            }
            if resp.windows(7).any(|w| w == b"{\"ok\":1}") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&resp);
        assert!(text.contains("200"), "{text}");
        assert!(text.contains("{\"ok\":1}"), "{text}");
        thr.join().unwrap();
        let _ = fs::remove_dir_all(&hub);
    }
}
