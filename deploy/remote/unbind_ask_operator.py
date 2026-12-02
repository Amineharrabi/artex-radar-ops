#!/usr/bin/env python3
"""Hard-remove the ask_operator tool from every agent's callable set.

ask_operator is a DB-bound tool (seeded to ["worker","pentest"]). A prompt that
says "never call it" is only advisory; unbinding it (agents=[]) removes the tool
from assembly so the model literally cannot pause a run to ask the operator to
run a command. Reversible: POST /api/tools/ask_operator/reset restores the
["worker","pentest"] binding.

Run from ~/glue with the glue venv (.env present).
"""
from __future__ import annotations

import json

from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

KEY = "ask_operator"


def main() -> int:
    c = Config.load(".env")
    a = ArtexClient(c.artex_base_url, c.artex_username, c.artex_password)
    tok = a.login()
    hdr = {"Authorization": f"Bearer {tok}"}

    r = a._get("/api/tools")
    r.raise_for_status()
    tools = r.json().get("tools") or []
    cur = next((t for t in tools if t.get("key") == KEY or t.get("name") == KEY), None)
    if cur is None:
        print(f"{KEY}: not found in /api/tools"); return 1
    before = cur.get("agents")
    print(f"{KEY}: current agents = {before!r}, enabled = {cur.get('enabled')}")

    body = {
        "description": cur.get("description") or "",
        "schema": cur.get("schema") or {},
        "agents": [],            # <- unbind from all agents
        "enabled": cur.get("enabled", True),
    }
    pr = a._c.put(f"{a.base_url}/api/tools/{KEY}", headers=hdr, json=body)
    print(f"{KEY}: PUT {pr.status_code} {pr.text[:200]}")
    if pr.status_code >= 400:
        return 1

    # verify
    r2 = a._get("/api/tools")
    r2.raise_for_status()
    now = next((t for t in r2.json().get("tools", [])
                if t.get("key") == KEY or t.get("name") == KEY), {})
    print(f"{KEY}: agents now = {now.get('agents')!r}  (expect [])")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
