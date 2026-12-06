//! Network transport for PLNA Store.
//!
//! Zero Trust: this crate does **not** open Internet sockets (`TcpStream` /
//! `UdpSocket`). Terminal fetch talks only to netd's Unix socket
//! `{sysroot}/run/plna-ipc/netd.sock` (`http_get_hub`). Hub LAN bind lives in
//! the `plna-stored` broker, not here.
#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha512;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("DENIED: {0}")]
    Denied(&'static str),
    #[error("DENIED: transport: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubEndpoint {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    pub port: u16,
}

impl HubEndpoint {
    pub fn validate(&self) -> Result<(), NetError> {
        if self.id.is_empty() {
            return Err(NetError::Denied("hub.id required"));
        }
        if self.port == 0 {
            return Err(NetError::Denied("hub.port invalid"));
        }
        if self.host.is_none() && self.ipv4.is_none() {
            return Err(NetError::Denied("hub.host or hub.ipv4 required"));
        }
        Ok(())
    }

    /// Authority string for mediated GET (host preferred when set).
    pub fn authority(&self) -> Result<String, NetError> {
        self.validate()?;
        if let Some(h) = &self.host {
            if h.is_empty() {
                return Err(NetError::Denied("hub.host empty"));
            }
            return Ok(format!("{h}:{}", self.port));
        }
        let ip = self.ipv4.ok_or(NetError::Denied("hub.ipv4 missing"))?;
        Ok(format!("{ip}:{}", self.port))
    }

    pub fn catalog_url(&self) -> Result<String, NetError> {
        Ok(format!("http://{}/v1/catalog", self.authority()?))
    }

    pub fn package_bundle_url(&self, package_id: &str, version: &str) -> Result<String, NetError> {
        if package_id.is_empty() || version.is_empty() {
            return Err(NetError::Denied("package_id/version required"));
        }
        if package_id.contains('/') || version.contains('/') {
            return Err(NetError::Denied("path injection denied"));
        }
        Ok(format!(
            "http://{}/v1/pkgs/{package_id}/{version}/bundle",
            self.authority()?
        ))
    }
}

/// Mediated HTTP-ish transport. Implementations talk to netd / stored IPC —
/// never raw `TcpStream` from UI or Terminal code.
pub trait Transport {
    fn get_bytes(&self, url: &str) -> Result<Vec<u8>, NetError>;
}

/// Terminal transport: only URLs targeting the enrolled hub endpoint.
pub struct HubOnlyTransport<T: Transport> {
    pub endpoint: HubEndpoint,
    pub inner: T,
}

impl<T: Transport> Transport for HubOnlyTransport<T> {
    fn get_bytes(&self, url: &str) -> Result<Vec<u8>, NetError> {
        self.endpoint.validate()?;
        let auth = self.endpoint.authority()?;
        let prefix = format!("http://{auth}/");
        if !url.starts_with(&prefix) {
            return Err(NetError::Denied("URL not enrolled hub (terminal_hub_only)"));
        }
        self.inner.get_bytes(url)
    }
}

/// Placeholder for callers that must fail closed until a transport is chosen.
#[derive(Debug, Default)]
pub struct UnimplementedTransport;

impl Transport for UnimplementedTransport {
    fn get_bytes(&self, _url: &str) -> Result<Vec<u8>, NetError> {
        Err(NetError::Denied(
            "netd http_get_hub not wired yet (ADR-013 follow-up)",
        ))
    }
}

/// C++ `DefaultIpcSecret` when `PLNA_IPC_SECRET` is unset or empty.
pub const DEFAULT_IPC_SECRET: &str = "plna-dev-secret";

/// Broker package stamped into the gateway MAC. netd checks the MAC, not this name.
pub const STORED_BROKER_PACKAGE: &str = "com.plna.stored";

/// `from_env`: `None` or `Some("")` → [`DEFAULT_IPC_SECRET`] (matches C++).
pub fn ipc_secret_or_default(from_env: Option<&str>) -> String {
    match from_env {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => DEFAULT_IPC_SECRET.to_string(),
    }
}

/// Matches C++ `ScaffoldIpcSecretAllowed` / `DemoModeExact`:
/// scaffold secret is demo-only (`PLNA_DEMO=1`).
pub fn scaffold_ipc_secret_allowed(secret: &str) -> bool {
    if secret != DEFAULT_IPC_SECRET {
        return true;
    }
    matches!(std::env::var("PLNA_DEMO").ok().as_deref(), Some("1"))
}

fn current_ipc_secret() -> String {
    let env = std::env::var("PLNA_IPC_SECRET").ok();
    ipc_secret_or_default(env.as_deref())
}

/// HMAC-SHA512 hex of `plna-gw|{id}|{package}|{method}`.
///
/// Matches `plna::ipc::MintBackendGateway` in `libs/plna_ipc/src/capability.cpp`
/// (`HmacSha512Hex(secret, material)` — key is the secret).
pub fn mint_backend_gateway(
    id: &str,
    package: &str,
    method: &str,
    secret: &str,
) -> Result<String, NetError> {
    let material = format!("plna-gw|{id}|{package}|{method}");
    hmac_sha512_hex(secret.as_bytes(), material.as_bytes())
}

/// Constant-time check of a broker gateway MAC.
///
/// Matches `plna::ipc::VerifyBackendGateway`: empty or wrong-length input
/// fails, and a same-length digest is compared without early exit.
pub fn verify_backend_gateway(
    id: &str,
    package: &str,
    method: &str,
    gateway: &str,
    secret: &str,
) -> bool {
    if gateway.len() != 128 || !gateway.bytes().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(expect) = mint_backend_gateway(id, package, method, secret) else {
        return false;
    };
    ct_eq(expect.as_bytes(), gateway.as_bytes())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hmac_sha512_hex(key: &[u8], data: &[u8]) -> Result<String, NetError> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).map_err(|_| NetError::Denied("hmac key"))?;
    mac.update(data);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Length-prefixed frame: `[u32 big-endian length][payload]` (`plna::ipc::WriteFrame`).
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Matches netd `http_get_hub` cap (`kMax`).
const HUB_MAX_BYTES: u32 = 4 * 1024 * 1024;

pub fn write_frame(stream: &mut impl Write, payload: &[u8]) -> Result<(), NetError> {
    if payload.is_empty() || payload.len() > u32::MAX as usize {
        return Err(NetError::Denied("frame length denied"));
    }
    let len = (payload.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .map_err(|e| NetError::Transport(format!("frame write: {e}")))?;
    stream
        .write_all(payload)
        .map_err(|e| NetError::Transport(format!("frame write: {e}")))?;
    stream
        .flush()
        .map_err(|e| NetError::Transport(format!("frame write: {e}")))?;
    Ok(())
}

pub fn read_frame(stream: &mut impl Read, max_bytes: usize) -> Result<Vec<u8>, NetError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| NetError::Transport(format!("frame header: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(NetError::Denied("frame length denied"));
    }
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| NetError::Transport(format!("frame body: {e}")))?;
    Ok(payload)
}

/// Terminal → netd `http_get_hub`. Connects to the Unix socket only.
/// The URL host is not dialed; netd connects to the enrolled hub.
#[derive(Debug, Clone)]
pub struct NetdHttpGetHub {
    sysroot: PathBuf,
    max_bytes: u32,
}

impl NetdHttpGetHub {
    pub fn from_sysroot(sysroot: impl Into<PathBuf>) -> Self {
        Self {
            sysroot: sysroot.into(),
            max_bytes: HUB_MAX_BYTES,
        }
    }

    pub fn sock_path(&self) -> PathBuf {
        self.sysroot.join("run/plna-ipc/netd.sock")
    }

    fn exchange(&self, path: &str) -> Result<Vec<u8>, NetError> {
        let id = request_id();
        let secret = current_ipc_secret();
        let gateway = mint_backend_gateway(&id, STORED_BROKER_PACKAGE, "http_get_hub", &secret)?;
        let req = serde_json::json!({
            "v": 1,
            "id": id,
            "package": STORED_BROKER_PACKAGE,
            "method": "http_get_hub",
            "gateway": gateway,
            "body": {
                "path": path,
                "max_bytes": self.max_bytes,
            }
        });
        let payload = serde_json::to_vec(&req)
            .map_err(|e| NetError::Transport(format!("request json: {e}")))?;

        let sock = self.sock_path();
        let mut stream = std::os::unix::net::UnixStream::connect(&sock)
            .map_err(|e| NetError::Transport(format!("netd socket {}: {e}", sock.display())))?;
        let timeout = Duration::from_secs(8);
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|e| NetError::Transport(format!("netd socket: {e}")))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|e| NetError::Transport(format!("netd socket: {e}")))?;
        write_frame(&mut stream, &payload)?;
        let raw = read_frame(&mut stream, MAX_FRAME)?;
        decode_http_get_hub(&raw, &id)
    }
}

impl Transport for NetdHttpGetHub {
    fn get_bytes(&self, url: &str) -> Result<Vec<u8>, NetError> {
        let path = hub_request_path(url)?;
        self.exchange(&path)
    }
}

fn request_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("stored-{nanos:x}")
}

/// Path only. Rejects traversal, userinfo, and non-`/v1/` routes before any connect.
fn hub_request_path(url: &str) -> Result<String, NetError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or(NetError::Denied("only http hub URLs"))?;
    if rest.contains('@') {
        return Err(NetError::Denied("userinfo denied"));
    }
    let Some((auth, path_rest)) = rest.split_once('/') else {
        return Err(NetError::Denied("hub path required"));
    };
    if auth.is_empty() || auth.contains(' ') || auth.contains('\\') {
        return Err(NetError::Denied("hub authority denied"));
    }
    if path_rest.is_empty()
        || path_rest.contains('?')
        || path_rest.contains('#')
        || path_rest.contains('\\')
        || path_rest.contains('\0')
        || path_rest.contains("..")
        || path_rest.contains('%')
        || path_rest.contains("//")
    {
        return Err(NetError::Denied("hub path denied"));
    }
    let path = format!("/{path_rest}");
    if !path.starts_with("/v1/") {
        return Err(NetError::Denied("hub path denied"));
    }
    Ok(path)
}

fn decode_http_get_hub(raw: &[u8], expect_id: &str) -> Result<Vec<u8>, NetError> {
    let v: Value = serde_json::from_slice(raw)
        .map_err(|e| NetError::Transport(format!("response json: {e}")))?;
    let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
    if id != expect_id {
        return Err(NetError::Denied("response id mismatch"));
    }
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        let err = v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("netd denied");
        return Err(NetError::Transport(err.to_string()));
    }
    let body = v
        .get("body")
        .filter(|b| b.is_object())
        .ok_or(NetError::Denied("response body missing"))?;
    let status = body.get("status").and_then(|x| x.as_u64()).unwrap_or(0);
    if status != 200 {
        return Err(NetError::Transport(format!("hub http status {status}")));
    }
    if body.get("truncated").and_then(|x| x.as_bool()) == Some(true) {
        return Err(NetError::Denied("hub body truncated"));
    }
    let b64 = body
        .get("body_b64")
        .and_then(|x| x.as_str())
        .ok_or(NetError::Denied("body_b64 missing"))?;
    decode_b64(b64)
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Standard base64 (C++ `Base64Encode`). No extra crate.
fn decode_b64(input: &str) -> Result<Vec<u8>, NetError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(NetError::Transport("body_b64 length".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' {
                if i < 2 {
                    return Err(NetError::Transport("body_b64 pad".into()));
                }
                pad += 1;
                vals[i] = 0;
            } else if pad > 0 {
                return Err(NetError::Transport("body_b64 pad".into()));
            } else {
                vals[i] = b64_val(c).ok_or(NetError::Transport("body_b64".into()))?;
            }
        }
        if pad > 2 {
            return Err(NetError::Transport("body_b64 pad".into()));
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(feature = "hub_internet")]
pub mod internet {
    use super::{NetError, Transport};

    /// Hub-only: mediated public fetch via netd `http_get` (not for Terminal builds).
    #[derive(Debug, Default)]
    pub struct InternetViaNetd;

    impl Transport for InternetViaNetd {
        fn get_bytes(&self, _url: &str) -> Result<Vec<u8>, NetError> {
            Err(NetError::Denied(
                "netd http_get sync not wired yet (ADR-013 follow-up)",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::thread;

    #[test]
    fn hub_only_rejects_foreign_url() {
        let ep = HubEndpoint {
            id: "neon".into(),
            host: None,
            ipv4: Some(Ipv4Addr::new(192, 168, 1, 10)),
            port: 8743,
        };
        let t = HubOnlyTransport {
            endpoint: ep,
            inner: UnimplementedTransport,
        };
        assert!(t
            .get_bytes("http://evil.example/v1/catalog")
            .unwrap_err()
            .to_string()
            .contains("enrolled hub"));
    }

    #[test]
    fn path_injection_denied() {
        let ep = HubEndpoint {
            id: "neon".into(),
            host: Some("hub.local".into()),
            ipv4: None,
            port: 8743,
        };
        assert!(ep.package_bundle_url("../x", "1").is_err());
    }

    #[test]
    fn ipc_secret_matches_cpp_default() {
        assert_eq!(ipc_secret_or_default(None), "plna-dev-secret");
        assert_eq!(ipc_secret_or_default(Some("")), "plna-dev-secret");
        assert_eq!(ipc_secret_or_default(Some("site-secret")), "site-secret");
    }

    #[test]
    fn scaffold_secret_denied_without_demo() {
        // Do not rely on ambient PLNA_DEMO from the parent process.
        std::env::remove_var("PLNA_DEMO");
        assert!(!scaffold_ipc_secret_allowed(DEFAULT_IPC_SECRET));
        assert!(scaffold_ipc_secret_allowed("production-secret"));
        std::env::set_var("PLNA_DEMO", "1");
        assert!(scaffold_ipc_secret_allowed(DEFAULT_IPC_SECRET));
        std::env::remove_var("PLNA_DEMO");
    }

    #[test]
    fn gateway_mint_matches_known_vector() {
        // RFC 4231 HMAC-SHA-512 test case 1 (OpenSSL / C++ HmacSha512Hex).
        let rfc = hmac_sha512_hex(&[0x0bu8; 20], b"Hi There").unwrap();
        assert_eq!(
            rfc,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );

        // preimage plna-gw|req1|com.plna.stored|http_get_hub key plna-dev-secret
        let mac = mint_backend_gateway(
            "req1",
            "com.plna.stored",
            "http_get_hub",
            "plna-dev-secret",
        )
        .unwrap();
        assert_eq!(
            mac,
            "bf5e7960d7bc29b30bec9f9a26006acc9e92d7e454ffc6a1ec615f27fdc8733c5a5eaafd7e05f8d43cee31cb858a4b0081c3b3f57aa26342bb6b1aa858b99925"
        );
        assert!(verify_backend_gateway(
            "req1",
            "com.plna.stored",
            "http_get_hub",
            &mac,
            "plna-dev-secret",
        ));
        assert!(!verify_backend_gateway(
            "req1",
            "com.plna.stored",
            "status",
            &mac,
            "plna-dev-secret",
        ));
        assert!(!verify_backend_gateway(
            "req1",
            "com.plna.stored",
            "http_get_hub",
            &mac,
            "other-secret",
        ));
        assert!(!verify_backend_gateway(
            "req1",
            "com.plna.stored",
            "http_get_hub",
            "",
            "plna-dev-secret",
        ));
    }

    #[test]
    fn http_get_hub_rejects_escape_before_connect() {
        let t = NetdHttpGetHub::from_sysroot("/no/such/plna-sysroot-escape");
        for url in [
            "https://192.168.1.10/v1/catalog",
            "http://user:pass@192.168.1.10/v1/catalog",
            "http://192.168.1.10:8743/v1/pkgs/../../etc/passwd",
            "http://192.168.1.10:8743/etc/passwd",
        ] {
            let err = t.get_bytes(url).unwrap_err();
            assert!(err.to_string().contains("DENIED"), "{url} -> {err}");
        }
    }

    #[test]
    fn http_get_hub_unix_frame_roundtrip() {
        let dir = std::env::temp_dir().join(format!("plna-netd-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_dir = dir.join("run/plna-ipc");
        std::fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("netd.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let secret = current_ipc_secret();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let raw = read_frame(&mut conn, MAX_FRAME).unwrap();
            let v: Value = serde_json::from_slice(&raw).unwrap();
            let id = v["id"].as_str().unwrap().to_string();
            let package = v["package"].as_str().unwrap();
            let method = v["method"].as_str().unwrap();
            let gateway = v["gateway"].as_str().unwrap();
            let expect = mint_backend_gateway(&id, package, method, &secret).unwrap();
            assert_eq!(gateway, expect);
            assert_eq!(method, "http_get_hub");
            assert_eq!(v["body"]["path"], "/v1/catalog");
            assert!(v["body"]["max_bytes"].as_u64().unwrap() > 0);
            let resp = serde_json::json!({
                "v": 1,
                "id": id,
                "ok": true,
                "error": null,
                "body": {
                    "status": 200,
                    "truncated": false,
                    "body_b64": "aGVsbG8=",
                    "bytes": 5
                }
            });
            let payload = serde_json::to_vec(&resp).unwrap();
            write_frame(&mut conn, &payload).unwrap();
        });

        let t = NetdHttpGetHub::from_sysroot(&dir);
        let bytes = t
            .get_bytes("http://192.168.1.10:8743/v1/catalog")
            .expect("mediated get");
        assert_eq!(bytes, b"hello");
        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_netd_socket_fails_closed() {
        let t = NetdHttpGetHub::from_sysroot("/no/such/plna-sysroot-missing");
        let err = t
            .get_bytes("http://192.168.1.10:8743/v1/catalog")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("DENIED"), "{msg}");
        assert!(msg.contains("netd socket"), "{msg}");
    }

    #[test]
    fn body_b64_rejects_padding() {
        assert!(decode_b64("aGVsbG8").is_err());
        assert_eq!(decode_b64("aGVsbG8=").unwrap(), b"hello");
    }
}
