#!/usr/bin/env python3
"""Validate ADR-012 platform catalogs (fail closed). Security by devopstem."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"

DENY = ("apt", "shell", "root", "exec", "bash")


def load(name: str) -> dict:
    path = SCHEMAS / name
    if not path.is_file():
        raise SystemExit(f"FAIL: missing {path}")
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def main() -> int:
    commands = load("commands.catalog.json")
    intents = load("intents.catalog.json")
    roles = load("device_roles.catalog.json")
    enroll = load("enroll.schema.json")
    caps = load("capabilities.catalog.json")

    cmd_ids = {c["id"] for c in commands["commands"]}
    if len(cmd_ids) != len(commands["commands"]):
        raise SystemExit("FAIL: duplicate command ids")

    for c in commands["commands"]:
        cid = c["id"]
        if not cid.startswith("plna.cmd."):
            raise SystemExit(f"FAIL: command id must use plna.cmd.*: {cid}")
        low = cid.lower()
        for bad in DENY:
            if bad in low.split("."):
                raise SystemExit(f"FAIL: forbidden token in command {cid}")

    intent_ids = {i["id"] for i in intents["intents"]}
    if len(intent_ids) != len(intents["intents"]):
        raise SystemExit("FAIL: duplicate intent ids")

    for i in intents["intents"]:
        iid = i["id"]
        if not iid.startswith("plna.intent."):
            raise SystemExit(f"FAIL: intent id must use plna.intent.*: {iid}")
        low = iid.lower()
        for bad in DENY:
            if bad in low:
                raise SystemExit(f"FAIL: forbidden substring in intent {iid}")
        cmd = i.get("command")
        if cmd is not None and cmd not in cmd_ids:
            raise SystemExit(f"FAIL: intent {iid} references unknown command {cmd}")

    role_ids = {r["id"] for r in roles["roles"]}
    if len(role_ids) != len(roles["roles"]):
        raise SystemExit("FAIL: duplicate role ids")

    for r in roles["roles"]:
        for tc in r.get("typical_commands", []):
            if tc not in cmd_ids:
                raise SystemExit(
                    f"FAIL: role {r['id']} typical_commands unknown: {tc}"
                )

    if enroll.get("properties", {}).get("plna_enroll_format", {}).get("const") != 1:
        raise SystemExit("FAIL: enroll.schema plna_enroll_format must be const 1")

    # Domains: capabilities catalog should remain a superset starter set
    if "domains" not in caps:
        raise SystemExit("FAIL: capabilities.catalog missing domains")

    products = SCHEMAS / "products.schema.json"
    if not products.is_file():
        raise SystemExit("FAIL: missing products.schema.json")

    # C++ builtin tables must list every catalog id (ADR-012, fail closed).
    cmd_cpp = (ROOT / "libs/plna_catalog/src/commands.cpp").read_text(
        encoding="utf-8"
    )
    missing_cmd = sorted(cid for cid in cmd_ids if f'"{cid}"' not in cmd_cpp)
    if missing_cmd:
        raise SystemExit(
            "FAIL: commands.cpp missing catalog ids: " + ", ".join(missing_cmd)
        )

    intent_cpp = (ROOT / "libs/plna_catalog/src/intents.cpp").read_text(
        encoding="utf-8"
    )
    missing_intent = sorted(
        iid for iid in intent_ids if f'"{iid}"' not in intent_cpp
    )
    if missing_intent:
        raise SystemExit(
            "FAIL: intents.cpp missing catalog ids: "
            + ", ".join(missing_intent)
        )

    # Actuator intents must reference a known command.
    for i in intents["intents"]:
        cmd = i.get("command")
        if cmd is not None and cmd not in cmd_ids:
            raise SystemExit(
                f"FAIL: intent {i['id']} command not in commands catalog"
            )
        if cmd is not None and f'"{cmd}"' not in intent_cpp:
            raise SystemExit(
                f"FAIL: intents.cpp missing command mapping for {i['id']}"
            )

    role_cpp = (ROOT / "libs/plna_catalog/src/enroll.cpp").read_text(
        encoding="utf-8"
    )
    role_ids = {r["id"] for r in roles["roles"]}
    missing_roles = sorted(rid for rid in role_ids if f'"{rid}"' not in role_cpp)
    if missing_roles:
        raise SystemExit(
            "FAIL: enroll.cpp missing role ids: " + ", ".join(missing_roles)
        )

    print("OK: platform catalogs (commands/intents/roles/enroll) consistent")
    print(
        f"  commands={len(cmd_ids)} intents={len(intent_ids)} "
        f"roles={len(role_ids)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
