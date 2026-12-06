#!/usr/bin/env python3
"""Terminal 1 — Hub store / claim: build + automated tests.

Security by devopstem. Fail closed. Run from repo root or any cwd.
Pair with: scripts/hub_store_check_term2.py (other terminal).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(os.environ.get("BUILD_DIR", ROOT / "build"))


def run(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None) -> None:
    print(f"\n$ {' '.join(cmd)}")
    r = subprocess.run(cmd, cwd=cwd or ROOT, env=env)
    if r.returncode != 0:
        raise SystemExit(f"DENIED: command failed ({r.returncode}): {' '.join(cmd)}")


def main() -> int:
    print("=== Hub store check — TERMINAL 1 (build + unit tests) ===")
    print(f"root={ROOT}")
    print(f"build={BUILD}")

    if not (BUILD / "CMakeCache.txt").is_file():
        run(
            [
                "cmake",
                "-S",
                str(ROOT),
                "-B",
                str(BUILD),
                "-G",
                "Ninja",
                "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
            ]
        )

    targets = [
        "plna-shell",
        "ipcd",
        "packaged",
        "mkplna",
        "plna-enroll",
        "hub-dashboard",
        "plna-spawn",
        "test_hub_claim",
        "test_hub_claim_seed",
        "test_enroll_apps",
        "test_ipc",
        "test_harden",
        "test_hub_dashboard_store",
        "test_recovery_qr",
        "test_hub_recovery_e2e",
    ]
    run(["cmake", "--build", str(BUILD), f"-j{os.cpu_count() or 2}", "--target", *targets])

    tests = BUILD / "tests"
    mkplna = str(BUILD / "tools" / "mkplna" / "mkplna")
    packaged = str(BUILD / "system" / "packaged" / "packaged")
    enroll = str(BUILD / "tools" / "plna-enroll" / "plna-enroll")

    for name in (
        "test_ipc",
        "test_harden",
        "test_hub_claim",
        "test_recovery_qr",
        "test_hub_recovery_e2e",
    ):
        run([str(tests / name)], cwd=BUILD)

    env = os.environ.copy()
    env["PLNA_MKPLNA_BIN"] = mkplna
    env["PLNA_PACKAGED_BIN"] = packaged
    run([str(tests / "test_hub_claim_seed")], cwd=BUILD, env=env)

    env["PLNA_ENROLL_BIN"] = enroll
    run([str(tests / "test_enroll_apps")], cwd=BUILD, env=env)

    dash = BUILD / "apps" / "hub_dashboard" / "hub-dashboard"
    env["PLNA_HUB_DASHBOARD_BIN"] = str(dash)
    run([str(tests / "test_hub_dashboard_store")], cwd=BUILD, env=env)

    run(
        ["cargo", "test", "-p", "plna-store-core", "-p", "plna-stored", "--offline"],
        cwd=ROOT / "rust",
    )

    print("\n=== TERMINAL 1 OK ===")
    print("hub-dashboard store UI is built. Headless smoke (ipcd only, no stored.sock):")
    print(f"  {dash} --store-list --root <sysroot>")
    print("  # missing PLNA_CAP_TOKEN → DENIED, no catalog")
    print("  # with a token: --store-list | --store-install <id> <ver> | --store-ingest <abs .plna>")
    print("Next: in another terminal run:")
    print(f"  {ROOT / 'scripts' / 'hub_store_check_term2.py'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nDENIED: interrupted", file=sys.stderr)
        raise SystemExit(130)
