//! plna-stored — system store broker (ADR-013).
//! Hub mode binds the LAN catalog and `{root}/run/plna-ipc/stored.sock`.
//! Terminal mode listens only on that broker socket (no LAN bind).
// Unsafe is confined to `peer` (SO_PEERCRED). Other modules stay safe.
#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod peer;

mod hub_http;
mod ipc;

use plna_net::{
    ipc_secret_or_default, scaffold_ipc_secret_allowed, HubEndpoint,
};
use plna_store_core::{
    ensure_hub_layout, ingest_local, seed_wishlist_ingest_and_install, StoreConfig, StoreMode,
};
use std::env;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;

fn usage() {
    eprintln!(
        "plna-stored — PLNA Store broker (ADR-013)\n\
         Security by devopstem.\n\n\
         Usage:\n\
           plna-stored --mode hub|terminal --root <sysroot> [options]\n\n\
         Options:\n\
           --hub-store <dir>     Hub package root (default: <root>/data/hub-store)\n\
           --hub-id <id>         Enrolled hub id (terminal)\n\
           --hub-ipv4 <addr>     Hub IPv4 allowlist (terminal)\n\
           --hub-host <name>     Hub hostname (terminal)\n\
           --hub-port <port>     Hub store port (default 8743)\n\
           --listen-port <port>  Hub LAN bind port (default: --hub-port)\n\
           --packaged <bin>      Path to packaged (install TCB)\n\
           --once ingest|seed    Hub catalog action, then exit (no LAN bind)\n\
           --package <dir>       .plna directory (--once ingest)\n\
           --site-priv <file>    32-byte site seed (--once)\n\
           --seed-packages <dir> Signed package dirs (--once seed)\n\n\
         Fail closed. No telemetry. Terminal has no Internet client.\n\
         --once ingest|seed updates the hub catalog and exits. It does not\n\
         bind the LAN listener, the Unix broker, mint site.token, or\n\
         generate TLS.\n\
         Unix IPC (broker tree, not plna-app-ipc):\n\
           {{root}}/run/plna-ipc/stored.sock  mode 0600\n\
           Frame [u32 BE length][JSON]. Gateway HMAC-SHA512 required\n\
           (PLNA_IPC_SECRET required in production; plna-dev-secret only with\n\
           PLNA_DEMO=1). Unknown methods denied.\n\
         Hub: LAN HTTPS on this thread, IPC accept loop on a side thread.\n\
         Terminal: IPC only. Stays up after ready. No LAN bind.\n\
         Hub listens on 127.0.0.1 by default (use --listen-addr) with TLS;\n\
         GETs require X-Plna-Hub-Token matching hub_store/site.token.\n\
         First start writes {{hub-store}}/tls/hub.crt and hub.key if missing.\n\
         Terminals trust that cert only after enroll apply copies it to\n\
         data/system/hub.tls.crt, or via enroll hub.tls_pin_sha256. This\n\
         broker does not copy the certificate."
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OnceCmd {
    Ingest,
    Seed,
}

#[derive(Debug)]
struct Parsed {
    cfg: StoreConfig,
    listen_port: u16,
    listen_addr: Ipv4Addr,
    once: Option<OnceCmd>,
    package: Option<PathBuf>,
    site_priv: Option<PathBuf>,
    seed_packages: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut mode: Option<StoreMode> = None;
    let mut root = PathBuf::from("sysroot");
    let mut hub_store: Option<PathBuf> = None;
    let mut hub_id: Option<String> = None;
    let mut hub_ipv4: Option<Ipv4Addr> = None;
    let mut hub_host: Option<String> = None;
    let mut hub_port: u16 = 8743;
    let mut listen_port: Option<u16> = None;
    let mut listen_addr = Ipv4Addr::LOCALHOST;
    let mut packaged = PathBuf::from("packaged");
    let mut once: Option<OnceCmd> = None;
    let mut package: Option<PathBuf> = None;
    let mut site_priv: Option<PathBuf> = None;
    let mut seed_packages: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                i += 1;
                let m = args.get(i).ok_or("missing --mode value")?;
                mode = Some(match m.as_str() {
                    "hub" => StoreMode::Hub,
                    "terminal" => StoreMode::Terminal,
                    _ => return Err("mode must be hub|terminal".into()),
                });
            }
            "--root" => {
                i += 1;
                root = PathBuf::from(args.get(i).ok_or("missing --root")?);
            }
            "--hub-store" => {
                i += 1;
                hub_store = Some(PathBuf::from(args.get(i).ok_or("missing --hub-store")?));
            }
            "--hub-id" => {
                i += 1;
                hub_id = Some(args.get(i).ok_or("missing --hub-id")?.clone());
            }
            "--hub-ipv4" => {
                i += 1;
                let s = args.get(i).ok_or("missing --hub-ipv4")?;
                hub_ipv4 = Some(s.parse().map_err(|_| "bad --hub-ipv4")?);
            }
            "--hub-host" => {
                i += 1;
                hub_host = Some(args.get(i).ok_or("missing --hub-host")?.clone());
            }
            "--hub-port" => {
                i += 1;
                hub_port = args
                    .get(i)
                    .ok_or("missing --hub-port")?
                    .parse()
                    .map_err(|_| "bad --hub-port")?;
            }
            "--listen-port" => {
                i += 1;
                listen_port = Some(
                    args.get(i)
                        .ok_or("missing --listen-port")?
                        .parse()
                        .map_err(|_| "bad --listen-port")?,
                );
            }
            "--listen-addr" => {
                i += 1;
                let s = args.get(i).ok_or("missing --listen-addr")?;
                listen_addr = s.parse().map_err(|_| "bad --listen-addr")?;
            }
            "--packaged" => {
                i += 1;
                packaged = PathBuf::from(args.get(i).ok_or("missing --packaged")?);
            }
            "--once" => {
                if once.is_some() {
                    return Err("duplicate --once".into());
                }
                i += 1;
                let verb = args.get(i).ok_or("missing --once verb")?;
                once = Some(match verb.as_str() {
                    "ingest" => OnceCmd::Ingest,
                    "seed" => OnceCmd::Seed,
                    _ => return Err("--once must be ingest|seed".into()),
                });
            }
            "--package" => {
                if package.is_some() {
                    return Err("duplicate --package".into());
                }
                i += 1;
                package = Some(PathBuf::from(args.get(i).ok_or("missing --package")?));
            }
            "--site-priv" => {
                if site_priv.is_some() {
                    return Err("duplicate --site-priv".into());
                }
                i += 1;
                site_priv = Some(PathBuf::from(args.get(i).ok_or("missing --site-priv")?));
            }
            "--seed-packages" => {
                if seed_packages.is_some() {
                    return Err("duplicate --seed-packages".into());
                }
                i += 1;
                seed_packages = Some(PathBuf::from(
                    args.get(i).ok_or("missing --seed-packages")?,
                ));
            }
            "-h" | "--help" => {
                usage();
                return Err(String::new());
            }
            other => return Err(format!("unknown arg: {other}")),
        }
        i += 1;
    }

    let mode = mode.ok_or("--mode required")?;
    let mut cfg = StoreConfig::for_sysroot(mode, root);
    if let Some(hs) = hub_store {
        cfg.hub_store = hs;
    }
    cfg.packaged_bin = packaged;

    if mode == StoreMode::Terminal {
        // Prefer CLI; else load OOBE-written data/system/store_terminal.json.
        if hub_id.is_none() {
            let path = cfg.sysroot.join("data/system/store_terminal.json");
            if let Ok(raw) = std::fs::read_to_string(&path) {
                if let Ok(j) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(hub) = j.get("hub") {
                        if hub_id.is_none() {
                            hub_id = hub
                                .get("id")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                        }
                        if hub_host.is_none() {
                            hub_host = hub
                                .get("host")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                        }
                        if hub_ipv4.is_none() {
                            hub_ipv4 = hub
                                .get("ipv4")
                                .and_then(|v| v.as_str())
                                .and_then(|s| s.parse().ok());
                        }
                        if let Some(p) = hub.get("port").and_then(|v| v.as_u64()) {
                            if (1..=65535).contains(&p) {
                                hub_port = p as u16;
                            }
                        }
                    }
                }
            }
        }
        let id = hub_id.ok_or(
            "terminal requires --hub-id or data/system/store_terminal.json",
        )?;
        let ep = HubEndpoint {
            id,
            host: hub_host,
            ipv4: hub_ipv4,
            port: hub_port,
        };
        ep.validate().map_err(|e| e.to_string())?;
        cfg.hub_endpoint = Some(ep);
    }

    let listen_port = listen_port.unwrap_or(hub_port);
    if listen_port == 0 {
        return Err("listen port invalid".into());
    }

    match once {
        Some(OnceCmd::Ingest) => {
            if package.is_none() || site_priv.is_none() {
                return Err("--once ingest requires --package and --site-priv".into());
            }
            if seed_packages.is_some() {
                return Err("--seed-packages is not valid with --once ingest".into());
            }
        }
        Some(OnceCmd::Seed) => {
            if seed_packages.is_none() || site_priv.is_none() {
                return Err("--once seed requires --seed-packages and --site-priv".into());
            }
            if package.is_some() {
                return Err("--package is not valid with --once seed".into());
            }
        }
        None => {
            if package.is_some() || site_priv.is_some() || seed_packages.is_some() {
                return Err("--package/--site-priv/--seed-packages require --once".into());
            }
        }
    }

    Ok(Parsed {
        cfg,
        listen_port,
        listen_addr,
        once,
        package,
        site_priv,
        seed_packages,
    })
}

fn run_once(
    cfg: &StoreConfig,
    once: OnceCmd,
    package: Option<PathBuf>,
    site_priv: Option<PathBuf>,
    seed_packages: Option<PathBuf>,
) -> ExitCode {
    if cfg.mode != StoreMode::Hub {
        eprintln!("DENIED: --once requires --mode hub");
        return ExitCode::from(2);
    }
    let Some(site_priv) = site_priv else {
        eprintln!("DENIED: --site-priv required");
        return ExitCode::from(2);
    };
    if let Err(e) = ensure_hub_layout(cfg) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    match once {
        OnceCmd::Ingest => {
            let Some(package) = package else {
                eprintln!("DENIED: --package required");
                return ExitCode::from(2);
            };
            match ingest_local(cfg, &package, &site_priv) {
                Ok(entry) => {
                    println!(
                        "plna-stored mode=hub once=ingest root={} hub_store={} id={} version={} status=ok",
                        cfg.sysroot.display(),
                        cfg.hub_store.display(),
                        entry.id,
                        entry.version
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        OnceCmd::Seed => {
            let Some(seed_packages) = seed_packages else {
                eprintln!("DENIED: --seed-packages required");
                return ExitCode::from(2);
            };
            match seed_wishlist_ingest_and_install(cfg, &site_priv, &seed_packages, false) {
                Ok(()) => {
                    println!(
                        "plna-stored mode=hub once=seed root={} hub_store={} status=ok",
                        cfg.sysroot.display(),
                        cfg.hub_store.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let Parsed {
        cfg,
        listen_port,
        listen_addr,
        once,
        package,
        site_priv,
        seed_packages,
    } = match parse_args(&args) {
        Ok(c) => c,
        Err(e) if e.is_empty() => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("DENIED: {e}");
            usage();
            return ExitCode::from(2);
        }
    };

    if let Some(once) = once {
        return run_once(&cfg, once, package, site_priv, seed_packages);
    }

    let boot_secret = ipc_secret_or_default(env::var("PLNA_IPC_SECRET").ok().as_deref());
    if !scaffold_ipc_secret_allowed(&boot_secret) {
        eprintln!(
            "plna-stored: DENIED default plna-dev-secret \
             (set PLNA_IPC_SECRET, or PLNA_DEMO=1 for scaffold)"
        );
        return ExitCode::from(2);
    }

    match cfg.mode {
        StoreMode::Hub => {
            if let Err(e) = ensure_hub_layout(&cfg) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            let ipc_listener = match ipc::bind_broker_socket(&cfg.sysroot) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let ipc_sock = ipc::stored_sock(&cfg.sysroot);
            // Self-signed hub cert. Terminal trust is a later copy/pin, not here.
            if let Err(e) = hub_http::ensure_hub_tls(&cfg.hub_store) {
                eprintln!("{e}");
                let _ = std::fs::remove_file(&ipc_sock);
                return ExitCode::FAILURE;
            }
            if let Err(e) = hub_http::ensure_site_token(&cfg.hub_store) {
                eprintln!("{e}");
                let _ = std::fs::remove_file(&ipc_sock);
                return ExitCode::FAILURE;
            }
            let listener = match hub_http::bind_hub_listener_on(listen_addr, listen_port) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    let _ = std::fs::remove_file(&ipc_sock);
                    return ExitCode::FAILURE;
                }
            };
            let ipc_cfg = cfg.clone();
            if thread::Builder::new()
                .name("plna-stored-ipc".into())
                .spawn(move || {
                    if let Err(e) = ipc::serve_listener(ipc_listener, &ipc_cfg) {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                })
                .is_err()
            {
                eprintln!("DENIED: ipc thread");
                let _ = std::fs::remove_file(&ipc_sock);
                return ExitCode::FAILURE;
            }
            println!(
                "plna-stored mode=hub root={} hub_store={} listen={}:{} ipc={} tls=hub.crt token=site.token status=ready",
                cfg.sysroot.display(),
                cfg.hub_store.display(),
                listen_addr,
                listen_port,
                ipc_sock.display()
            );
            if let Err(e) = hub_http::serve_hub_listener(listener, &cfg.hub_store) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        StoreMode::Terminal => {
            let ipc_listener = match ipc::bind_broker_socket(&cfg.sysroot) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let ep = cfg.hub_endpoint.as_ref().expect("checked");
            println!(
                "plna-stored mode=terminal root={} hub={} ipc={} status=ready (fetch via netd http_get_hub)",
                cfg.sysroot.display(),
                ep.authority().unwrap_or_else(|_| "?".into()),
                ipc::stored_sock(&cfg.sysroot).display()
            );
            if let Err(e) = ipc::serve_listener(ipc_listener, &cfg) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn once_ingest_parses() {
        let parsed = parse_args(&args(&[
            "--mode",
            "hub",
            "--root",
            "/tmp/plna-root",
            "--once",
            "ingest",
            "--package",
            "/tmp/pkg.plna",
            "--site-priv",
            "/tmp/site.priv",
        ]))
        .unwrap();
        assert_eq!(parsed.once, Some(OnceCmd::Ingest));
        assert_eq!(parsed.cfg.mode, StoreMode::Hub);
        assert!(parsed.package.is_some());
        assert!(parsed.site_priv.is_some());
    }

    #[test]
    fn once_seed_rejects_package_flag() {
        let err = parse_args(&args(&[
            "--mode",
            "hub",
            "--root",
            "/tmp/plna-root",
            "--once",
            "seed",
            "--seed-packages",
            "/tmp/seed",
            "--site-priv",
            "/tmp/site.priv",
            "--package",
            "/tmp/pkg",
        ]))
        .unwrap_err();
        assert!(err.contains("not valid"), "{err}");
    }

    #[test]
    fn once_verb_must_be_ingest_or_seed() {
        let err = parse_args(&args(&[
            "--mode",
            "hub",
            "--root",
            "/tmp/plna-root",
            "--once",
            "publish",
        ]))
        .unwrap_err();
        assert!(err.contains("ingest|seed"), "{err}");
    }
}
