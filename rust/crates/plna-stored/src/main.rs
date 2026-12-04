//! plna-stored — system store broker (ADR-013).
//! Hub mode binds the LAN catalog. Terminal mode does not open sockets.
#![forbid(unsafe_code)]

mod hub_http;

use plna_net::HubEndpoint;
use plna_store_core::{ensure_hub_layout, StoreConfig, StoreMode};
use std::env;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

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
           --packaged <bin>      Path to packaged (install TCB)\n\n\
         Fail closed. No telemetry. Terminal has no Internet client.\n\
         Hub listens on 127.0.0.1 by default (use --listen-addr) with TLS;\n\
         GETs require X-Plna-Hub-Token matching hub_store/site.token.\n\
         First start writes {{hub-store}}/tls/hub.crt and hub.key if missing.\n\
         Terminals trust that cert only after enroll apply copies it to\n\
         data/system/hub.tls.crt, or via enroll hub.tls_pin_sha256. This\n\
         broker does not copy the certificate."
    );
}

struct Parsed {
    cfg: StoreConfig,
    listen_port: u16,
    listen_addr: Ipv4Addr,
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

    Ok(Parsed {
        cfg,
        listen_port,
        listen_addr,
    })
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
    } = match parse_args(&args) {
        Ok(c) => c,
        Err(e) if e.is_empty() => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("DENIED: {e}");
            usage();
            return ExitCode::from(2);
        }
    };

    match cfg.mode {
        StoreMode::Hub => {
            if let Err(e) = ensure_hub_layout(&cfg) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            // Self-signed hub cert. Terminal trust is a later copy/pin, not here.
            if let Err(e) = hub_http::ensure_hub_tls(&cfg.hub_store) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = hub_http::ensure_site_token(&cfg.hub_store) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
            let listener = match hub_http::bind_hub_listener_on(listen_addr, listen_port) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            println!(
                "plna-stored mode=hub root={} hub_store={} listen={}:{} tls=hub.crt token=site.token status=ready",
                cfg.sysroot.display(),
                cfg.hub_store.display(),
                listen_addr,
                listen_port
            );
            if let Err(e) = hub_http::serve_hub_listener(listener, &cfg.hub_store) {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        }
        StoreMode::Terminal => {
            let ep = cfg.hub_endpoint.as_ref().expect("checked");
            println!(
                "plna-stored mode=terminal root={} hub={} status=ready (fetch via netd http_get_hub)",
                cfg.sysroot.display(),
                ep.authority().unwrap_or_else(|_| "?".into())
            );
        }
    }
    ExitCode::SUCCESS
}
