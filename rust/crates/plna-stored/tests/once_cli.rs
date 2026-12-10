//! `--once` exits without binding the hub LAN listener.
use ed25519_dalek::{Signer, SigningKey};
use plna_store_core::sign_hub_catalog_index;
use sha2::{Digest, Sha512};
use std::fs;
use std::path::Path;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_plna-stored")
}

fn sha512_hex(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}

fn sign_file(sk: &SigningKey, path: &Path) {
    let msg = fs::read(path).unwrap();
    let sig = sk.sign(&msg);
    let name = path.file_name().unwrap().to_str().unwrap();
    fs::write(path.with_file_name(format!("{name}.sig")), sig.to_bytes()).unwrap();
}

fn write_pkg(dir: &Path, sk: &SigningKey) {
    fs::create_dir_all(dir).unwrap();
    let content = b"sqfs-bytes";
    fs::write(dir.join("content.sqfs"), content).unwrap();
    let manifest = serde_json::json!({
        "plna_format": 1,
        "package": "com.plna.hub.dashboard",
        "version": "0.1.0",
        "version_code": 1,
        "runtime": "native",
        "entry": "bin/app",
        "content_hash": format!("sha512:{}", sha512_hex(content)),
        "publisher": "devopstem",
        "abi": "any"
    });
    fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    sign_file(sk, &dir.join("manifest.json"));
    sign_file(sk, &dir.join("content.sqfs"));
}

fn assert_no_listen(stdout: &str, stderr: &str) {
    assert!(!stdout.contains("listen="), "{stdout}");
    assert!(!stderr.contains("listen="), "{stderr}");
}

#[test]
fn once_ingest_exits_without_lan_bind() {
    let root = std::env::temp_dir().join(format!("plna-cli-ingest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let publisher = SigningKey::from_bytes(&[12u8; 32]);
    let site = SigningKey::from_bytes(&[11u8; 32]);
    let sys = root.join("sys");
    let trust = sys.join("plna/keys/publishers");
    fs::create_dir_all(&trust).unwrap();
    fs::write(
        trust.join("devopstem.pub"),
        publisher.verifying_key().as_bytes(),
    )
    .unwrap();
    let priv_path = root.join("site.priv");
    fs::write(&priv_path, site.to_bytes()).unwrap();
    let hub = sys.join("data/hub-store");
    fs::create_dir_all(hub.join("pkgs")).unwrap();
    let index = hub.join("index.json");
    fs::write(
        &index,
        "{\n  \"plna_store_format\": 1,\n  \"site_id\": \"neon\",\n  \"domain\": \"game_club\",\n  \"packages\": []\n}\n",
    )
    .unwrap();
    sign_hub_catalog_index(&index, &priv_path).unwrap();
    let pkg = root.join("dashboard.plna");
    write_pkg(&pkg, &publisher);

    let out = Command::new(bin())
        .args([
            "--mode",
            "hub",
            "--root",
            sys.to_str().unwrap(),
            "--packaged",
            "/bin/false",
            "--once",
            "ingest",
            "--package",
            pkg.to_str().unwrap(),
            "--site-priv",
            priv_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout={stdout} stderr={stderr}");
    assert_no_listen(&stdout, &stderr);
    assert!(stdout.contains("once=ingest"), "{stdout}");
    assert!(stdout.contains("com.plna.hub.dashboard"), "{stdout}");
    let catalog = fs::read_to_string(hub.join("index.json")).unwrap();
    assert!(catalog.contains("game_club"), "{catalog}");
    assert!(catalog.contains("com.plna.hub.dashboard"), "{catalog}");
    assert!(hub
        .join("pkgs/com.plna.hub.dashboard-0.1.0.plna/content.sqfs")
        .is_file());
    assert!(hub.join("publishers/devopstem.pub").is_file());
    assert!(!hub.join("site.token").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn once_seed_missing_required_exits_without_lan_bind() {
    let root = std::env::temp_dir().join(format!("plna-cli-seed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let site = SigningKey::from_bytes(&[11u8; 32]);
    let sys = root.join("sys");
    let priv_path = root.join("site.priv");
    fs::write(&priv_path, site.to_bytes()).unwrap();
    let hub = sys.join("data/hub-store");
    fs::create_dir_all(hub.join("pkgs")).unwrap();
    let index = hub.join("index.json");
    fs::write(
        &index,
        "{\"plna_store_format\":1,\"site_id\":\"neon\",\"domain\":\"game_club\",\"packages\":[]}\n",
    )
    .unwrap();
    sign_hub_catalog_index(&index, &priv_path).unwrap();
    let cell = sys.join("data/system");
    fs::create_dir_all(&cell).unwrap();
    fs::write(
        cell.join("domain_seed.json"),
        serde_json::to_vec(&serde_json::json!({
            "plna_domain_seed_format": 1,
            "domain": "game_club",
            "hub_packages": [
                {"id": "com.plna.hub.dashboard", "version": "0.1.0", "required": true}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let seed = root.join("seed");
    fs::create_dir_all(&seed).unwrap();

    let out = Command::new(bin())
        .args([
            "--mode",
            "hub",
            "--root",
            sys.to_str().unwrap(),
            "--once",
            "seed",
            "--seed-packages",
            seed.to_str().unwrap(),
            "--site-priv",
            priv_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout}");
    assert_no_listen(&stdout, &stderr);
    assert!(stderr.contains("required"), "{stderr}");
    assert!(!hub.join("site.token").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn once_on_terminal_does_not_bind() {
    let root = std::env::temp_dir().join(format!("plna-cli-term-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let sys = root.join("sys");
    fs::create_dir_all(&sys).unwrap();
    let out = Command::new(bin())
        .args([
            "--mode",
            "terminal",
            "--root",
            sys.to_str().unwrap(),
            "--hub-id",
            "neon",
            "--hub-ipv4",
            "192.168.1.10",
            "--once",
            "ingest",
            "--package",
            root.join("missing").to_str().unwrap(),
            "--site-priv",
            root.join("missing.priv").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout} {stderr}");
    assert_no_listen(&stdout, &stderr);
    assert!(stderr.contains("DENIED"), "{stderr}");
    let _ = fs::remove_dir_all(&root);
}
