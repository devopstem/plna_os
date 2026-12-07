//! Broker peer gate matching C++ `plna::ipc::AcceptBrokerPeer`.
//!
//! Only same-UID peers whose `/proc/<pid>/exe` canonical path is an allowlisted
//! `ipcd` or `plna-shell` binary. `PLNA_ALLOW_BROKER_DIRECT=1` is demo/CI only.
//!
//! `SO_PEERCRED` requires a libc FFI; this is the only `unsafe` in plna-stored.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

/// True when the connected peer is an allowlisted broker hop.
pub fn accept_broker_peer(stream: &UnixStream) -> bool {
    if std::env::var("PLNA_ALLOW_BROKER_DIRECT")
        .ok()
        .as_deref()
        == Some("1")
    {
        return true;
    }
    let Some((pid, uid)) = peer_cred(stream) else {
        return false;
    };
    if uid != unsafe { libc::getuid() } {
        return false;
    }
    let Some(exe) = read_exe(pid) else {
        return false;
    };
    exe_is_allowlisted(&exe, "ipcd", "PLNA_IPCD_BIN")
        || exe_is_allowlisted(&exe, "plna-shell", "PLNA_SHELL_BIN")
}

fn peer_cred(stream: &UnixStream) -> Option<(libc::pid_t, libc::uid_t)> {
    let fd = stream.as_raw_fd();
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || cred.pid <= 0 {
        return None;
    }
    Some((cred.pid, cred.uid))
}

fn read_exe(pid: libc::pid_t) -> Option<PathBuf> {
    let link = format!("/proc/{pid}/exe");
    let target = std::fs::read_link(&link).ok()?;
    let s = target.to_string_lossy();
    if s.contains(" (deleted)") || !s.starts_with('/') {
        return None;
    }
    std::fs::canonicalize(&target).ok()
}

fn exe_is_allowlisted(exe: &Path, want_base: &str, env_override: &str) -> bool {
    let Some(name) = exe.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name != want_base {
        return false;
    }
    let mut allowed: Vec<PathBuf> = Vec::new();
    if let Ok(e) = std::env::var(env_override) {
        if !e.is_empty() {
            allowed.push(PathBuf::from(e));
        }
    }
    if let Ok(root) = std::env::var("PLNA_ROOT") {
        let root = PathBuf::from(root);
        allowed.push(root.join("bin").join(want_base));
        allowed.push(root.join("system").join(want_base).join(want_base));
    }
    if let Ok(me) = std::fs::read_link("/proc/self/exe") {
        if let Some(parent) = me.parent() {
            // build: .../system/plna-stored/plna-stored → .../system/<want>/<want>
            if let Some(sys) = parent.parent() {
                allowed.push(sys.join(want_base).join(want_base));
            }
            // installed siblings: .../bin/plna-stored → .../bin/<want>
            allowed.push(parent.join(want_base));
        }
    }
    for cand in allowed {
        if cand.as_os_str().is_empty() {
            continue;
        }
        let Ok(ac) = std::fs::canonicalize(&cand) else {
            continue;
        };
        if ac == exe {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_bypass_exact_one() {
        std::env::remove_var("PLNA_ALLOW_BROKER_DIRECT");
        // Without a live peer, peer_cred fails → deny.
        // Bypass only when env is exactly "1".
        std::env::set_var("PLNA_ALLOW_BROKER_DIRECT", "1");
        // accept_broker_peer needs a stream; bypass short-circuits before cred.
        // Use a pair so AsRawFd is valid even if unused.
        let (a, _b) = UnixStream::pair().unwrap();
        assert!(accept_broker_peer(&a));
        std::env::set_var("PLNA_ALLOW_BROKER_DIRECT", "yes");
        assert!(!accept_broker_peer(&a));
        std::env::remove_var("PLNA_ALLOW_BROKER_DIRECT");
    }
}
