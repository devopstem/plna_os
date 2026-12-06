#!/usr/bin/env python3
"""Terminal 2 — Hub store / claim: seed packages + e2e claim path.

Security by devopstem. Fail closed. Pair with hub_store_check_term1.py.
Does NOT set PLNA_ALLOW_EMPTY_HUB_SEED — production path only.

hub-dashboard (Enroll | Store) is built and smoke-tested in term1
(test_hub_dashboard_store). The app calls ipcd only. The stored.sock probe
below is this harness talking to the broker, not the dashboard.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(os.environ.get("BUILD_DIR", ROOT / "build"))


def run(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None,
        check: bool = True) -> subprocess.CompletedProcess:
    print(f"\n$ {' '.join(cmd)}")
    r = subprocess.run(cmd, cwd=cwd or ROOT, env=env, text=True,
                       capture_output=True)
    if r.stdout:
        print(r.stdout.rstrip())
    if r.stderr:
        print(r.stderr.rstrip(), file=sys.stderr)
    if check and r.returncode != 0:
        raise SystemExit(f"DENIED: command failed ({r.returncode}): {' '.join(cmd)}")
    return r


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit(f"FAIL: {msg}")


def write_board(sysroot: Path) -> None:
    board = sysroot / "plna" / "board.json"
    board.parent.mkdir(parents=True, exist_ok=True)
    board.write_text(
        '{"board":"generic-pc-hub","profile":"site.hub"}\n', encoding="utf-8"
    )


def claim_with_seed(sysroot: Path, seed: Path, packaged: Path) -> None:
    """Claim via --seed-hub-home + --seed-packages (PLNA_DEMO=1 gate only).

    Empty-seed escape is NOT set when --seed-packages is provided.
    After claim plna-shell may enter TTY/Wayland HUD — we bound runtime and
    treat on-disk enroll + packages as success.
    """
    env = os.environ.copy()
    env["PLNA_DEMO"] = "1"
    env.pop("PLNA_ALLOW_EMPTY_HUB_SEED", None)
    # Avoid nested compositor; HUD is still possible via TTY path.
    env.pop("WAYLAND_DISPLAY", None)
    env.pop("DISPLAY", None)
    shell = BUILD / "system" / "plna-shell" / "plna-shell"
    cmd = [
        str(shell),
        "--seed-hub-home",
        "--root",
        str(sysroot),
        "--packaged",
        str(packaged),
        "--seed-packages",
        str(seed),
    ]
    print(f"\n$ {' '.join(cmd)}  (timeout 25s)")
    try:
        r = subprocess.run(
            cmd, cwd=ROOT, env=env, text=True, capture_output=True, timeout=25
        )
        out = (r.stderr or "") + "\n" + (r.stdout or "")
        if out.strip():
            print(out.rstrip())
    except subprocess.TimeoutExpired as e:
        out = ""
        if e.stdout:
            out += e.stdout if isinstance(e.stdout, str) else e.stdout.decode()
        if e.stderr:
            out += e.stderr if isinstance(e.stderr, str) else e.stderr.decode()
        if out.strip():
            print(out.rstrip())
        print("(HUD timed out — checking claim artifacts)")

    enroll = sysroot / "data" / "system" / "enroll.json"
    dash = sysroot / "data" / "system" / "packages" / "com.plna.hub.dashboard.json"
    if not enroll.is_file():
        raise SystemExit("DENIED: claim did not write enroll.json")
    if not dash.is_file():
        raise SystemExit("DENIED: claim did not install hub dashboard")


def main() -> int:
    print("=== Hub store check — TERMINAL 2 (seed + e2e claim) ===")
    print(f"root={ROOT}")
    print(f"build={BUILD}")

    shell = BUILD / "system" / "plna-shell" / "plna-shell"
    packaged = BUILD / "system" / "packaged" / "packaged"
    mkplna = BUILD / "tools" / "mkplna" / "mkplna"
    for p in (shell, packaged, mkplna):
        require(p.is_file(), f"missing {p} — run hub_store_check_term1.py first")

    # Build factory seed packages (dashboard, club.room, planogram).
    run([str(ROOT / "scripts" / "seed_hub_packages.sh")])
    seed_out = BUILD / "seed-packages"
    require(seed_out.is_dir(), "seed-packages dir missing after script")
    require(
        (seed_out / "com.plna.hub.dashboard-0.1.0.plna" / "manifest.json").is_file(),
        "dashboard .plna missing",
    )
    require(
        (seed_out / "com.plna.club.room-0.1.0.plna" / "manifest.json").is_file(),
        "club.room .plna missing",
    )
    pub = seed_out / "devopstem.pub"
    require(pub.is_file() and pub.stat().st_size == 32, "devopstem.pub")

    with tempfile.TemporaryDirectory(prefix="plna-hub-e2e-") as tmp:
        tmp_path = Path(tmp)

        # --- A) missing seed → DENIED (no empty escape) ---
        no_seed = tmp_path / "no-seed"
        no_seed.mkdir()
        write_board(no_seed)
        (no_seed / "data" / "system").mkdir(parents=True)
        (no_seed / "plna" / "keys" / "publishers").mkdir(parents=True)
        shutil.copy2(pub, no_seed / "plna" / "keys" / "publishers" / "devopstem.pub")
        env = os.environ.copy()
        env["PLNA_DEMO"] = "1"
        env.pop("PLNA_ALLOW_EMPTY_HUB_SEED", None)
        # Force production deny: claim with empty seed_packages_dir would set
        # ALLOW in --seed-hub-home. Call Apply path by providing a missing dir.
        missing = no_seed / "missing-seed-packages"
        r = run(
            [
                str(shell),
                "--seed-hub-home",
                "--root",
                str(no_seed),
                "--packaged",
                str(packaged),
                "--seed-packages",
                str(missing),
            ],
            env=env,
            check=False,
        )
        require(r.returncode != 0, "missing seed must fail closed")
        blob = ((r.stderr or "") + (r.stdout or "")).lower()
        require(
            "seed" in blob or "denied" in blob,
            f"expected seed DENIED, got: {blob[:400]}",
        )
        print("OK: missing seed-packages denied")

        # --- B) full seed → claim + install ---
        sysroot = tmp_path / "sys"
        sysroot.mkdir()
        write_board(sysroot)
        (sysroot / "data" / "system").mkdir(parents=True)
        pub_dir = sysroot / "plna" / "keys" / "publishers"
        pub_dir.mkdir(parents=True)
        shutil.copy2(pub, pub_dir / "devopstem.pub")
        seeded = sysroot / "plna" / "seed-packages"
        shutil.copytree(seed_out, seeded)
        # Never leave publisher.priv on the image.
        for bad in seeded.rglob("*.priv"):
            raise SystemExit(f"DENIED: private key in seed tree: {bad}")

        claim_with_seed(sysroot, seeded, packaged)
        print("OK: claim with seed succeeded")

        store = sysroot / "data" / "hub-store"
        idx = json.loads((store / "index.json").read_text(encoding="utf-8"))
        require(idx.get("plna_store_format") == 1, "catalog format")
        ids = {p["id"] for p in idx.get("packages", [])}
        require("com.plna.hub.dashboard" in ids, "catalog missing dashboard")
        require("com.plna.club.room" in ids, "catalog missing club.room")
        require((store / "index.json.sig").is_file(), "catalog sig")
        require((store / "pkgs" / "com.plna.hub.dashboard-0.1.0.plna" /
                 "content.sqfs").is_file(), "pkgs dashboard")
        require((store / "wishlist.json").is_file(), "wishlist")

        tok = store / "site.token"
        require(tok.is_file(), "site.token")
        mode = tok.stat().st_mode & 0o777
        require(mode == 0o600, f"site.token mode {oct(mode)} want 0o600")

        reg = sysroot / "data" / "system" / "packages" / "com.plna.hub.dashboard.json"
        room_reg = sysroot / "data" / "system" / "packages" / "com.plna.club.room.json"
        require(reg.is_file(), "dashboard not installed via packaged")
        require(room_reg.is_file(), "club.room store package not installed on hub")
        require(
            (sysroot / "apps" / "com.plna.hub.dashboard" / "rootfs").is_dir(),
            "dashboard rootfs",
        )
        require(
            (sysroot / "apps" / "com.plna.club.room" / "rootfs").is_dir(),
            "club.room rootfs",
        )

        wish = json.loads((store / "wishlist.json").read_text(encoding="utf-8"))
        wanted = {w["id"] for w in wish.get("wanted", [])}
        print(f"catalog packages: {sorted(ids)}")
        print(f"wishlist wanted:  {sorted(wanted)}")
        print(f"site.token mode:  {oct(mode)}")
        print(f"installed:        {reg.name}, {room_reg.name}")

        # --- C) Rust --once seed is idempotent / no LAN bind ---
        stored = ROOT / "rust" / "target" / "debug" / "plna-stored"
        if not stored.is_file():
            run(
                ["cargo", "build", "-p", "plna-stored", "--offline"],
                cwd=ROOT / "rust",
            )
        site_priv = sysroot / "data" / "hub" / "keys" / "site-hub.seed"
        require(site_priv.is_file(), "site-hub.seed")
        run(
            [
                str(stored),
                "--mode",
                "hub",
                "--root",
                str(sysroot),
                "--packaged",
                str(packaged),
                "--once",
                "seed",
                "--seed-packages",
                str(seeded),
                "--site-priv",
                str(site_priv),
            ]
        )
        print("OK: plna-stored --once seed")

        # --- D) Unix IPC status via minted gateway (fail closed without it) ---
        import hashlib
        import hmac
        import socket
        import struct

        sock_path = sysroot / "run" / "plna-ipc" / "stored.sock"
        # Start broker IPC+LAN briefly in background for status probe.
        proc = subprocess.Popen(
            [
                str(stored),
                "--mode",
                "hub",
                "--root",
                str(sysroot),
                "--packaged",
                str(packaged),
                "--listen-addr",
                "127.0.0.1",
                "--listen-port",
                "18743",
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        import time

        for _ in range(80):
            if sock_path.exists():
                break
            if proc.poll() is not None:
                err = (proc.stderr.read() if proc.stderr else "") or ""
                out = (proc.stdout.read() if proc.stdout else "") or ""
                raise SystemExit(
                    f"DENIED: plna-stored exited before sock\n{out}\n{err}"
                )
            time.sleep(0.1)
        require(sock_path.exists(), "stored.sock missing")

        def frame_exchange(payload: bytes) -> dict:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(str(sock_path))
            s.sendall(struct.pack(">I", len(payload)) + payload)
            hdr = s.recv(4)
            require(len(hdr) == 4, "ipc frame header")
            (n,) = struct.unpack(">I", hdr)
            require(0 < n <= 8 * 1024 * 1024, "ipc frame length")
            body = b""
            while len(body) < n:
                chunk = s.recv(n - len(body))
                require(chunk, "ipc frame truncated")
                body += chunk
            s.close()
            return json.loads(body.decode())

        secret = os.environ.get("PLNA_IPC_SECRET") or "plna-dev-secret"
        rid = "term2-status-1"
        pkg = "com.plna.check"
        method = "status"
        material = f"plna-gw|{rid}|{pkg}|{method}".encode()
        gw = hmac.new(secret.encode(), material, hashlib.sha512).hexdigest()
        bad = frame_exchange(
            json.dumps(
                {
                    "v": 1,
                    "id": rid,
                    "package": pkg,
                    "method": method,
                    "gateway": "00" * 64,
                    "body": {},
                }
            ).encode()
        )
        require(bad.get("ok") is False, "bad gateway must deny")
        require("gateway" in (bad.get("error") or "").lower(), "gateway error text")
        good = frame_exchange(
            json.dumps(
                {
                    "v": 1,
                    "id": rid,
                    "package": pkg,
                    "method": method,
                    "gateway": gw,
                    "body": {},
                }
            ).encode()
        )
        require(good.get("ok") is True, f"status denied: {good}")
        require(good.get("body", {}).get("mode") == "hub", "status mode")
        print("OK: stored.sock IPC status (gateway deny + allow)")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    print("\n=== TERMINAL 2 OK ===")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nDENIED: interrupted", file=sys.stderr)
        raise SystemExit(130)
