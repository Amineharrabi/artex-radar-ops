#!/usr/bin/env python3
"""Make ARTEX skills visible to the hunting agents.

Root cause of "the swarm only ever used api-recon": ARTEX seeds skill
visibility from db/db.go `builtinSkillVisibility`, which binds ONLY
`api-recon` to {pentest, worker}. Every other shipped skill ships INVISIBLE
(no `agent_skill_visibility` row with enabled=true), so it never appears in the
agent's system-prompt skill index and the model cannot invoke it.

This script turns chosen skills on (or off) per agent via
`POST /api/visibility/skill/toggle` {agent_id, skill_name, visible}. Reversible:
re-run with --off, or ARTEX reseeds nothing it didn't seed, so toggling off
leaves an explicit enabled=false row.

Run from ~/glue with the glue venv (.env present):
    .venv/bin/python set_skills.py                 # enable the default web/API set
    .venv/bin/python set_skills.py --list          # show current visibility only
    .venv/bin/python set_skills.py --off bbot-recon playwright-cli
    .venv/bin/python set_skills.py --agents worker,pentest api-security codeaudit

NOTE ON TOOLCHAIN: a skill only helps if the tool it drives exists in the
per-task worker image (artex-worker:local, built from Dockerfile.worker). That
image is lean (curl, nmap, jq, python3, git, nc, dnsutils). Skills that need a
binary NOT in that image will fail at runtime until the toolkit is baked in
(see deploy-artex.sh step 3b). Known dependencies:
  api-recon              curl + baked wordlists ...... OK in lean image
  api-security           curl/jq (+ httpx/nuclei nicer) ... mostly OK
  codeaudit              grep/python/git ............. OK
  third-party-code-review   pure guidance ............ OK (always safe)
  bbot-recon             needs `bbot` ................ NOT in lean image
  playwright-cli         needs node/npx + playwright . NOT in lean image
  rea / ghidra           need host MCP / sidecar ..... report-and-stop if unset
  patch-diff / edr-bypass-re   lab/builds/Windows VM . not for live web hunting
  scopesentry            needs ScopeSentry MCP ....... off unless deployed
"""
from __future__ import annotations

import sys

from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

# Default set: skills useful for live black-box web/API hunting. All of these now
# have their tooling present in the worker image (artex-worker:local is re-based on
# artex:local — full toolkit + node/playwright + bbot). Left OFF deliberately:
# rea/ghidra (need host MCP / sidecar, not configured), patch-diff + edr-bypass-re
# (lab/Windows-VM work, not live web hunting), scopesentry (needs ScopeSentry MCP).
DEFAULT_SKILLS = [
    "api-security",            # the hunting counterpart of api-recon (BOLA/IDOR/JWT/GraphQL)
    "bbot-recon",              # breadth recon: subdomains, takeover surface, param mining
    "codeaudit",               # white-box review of fetched source / JS bundles
    "third-party-code-review", # mandatory gate before running any downloaded code
    "playwright-cli",          # browser automation for JS-heavy apps / auth flows
]
DEFAULT_AGENTS = ["worker", "pentest"]


def agent_ids(a: ArtexClient) -> dict[str, int]:
    r = a._get("/api/agents")
    r.raise_for_status()
    data = r.json()
    items = data if isinstance(data, list) else (data.get("agents") or data.get("items") or [])
    out: dict[str, int] = {}
    for it in items:
        key = it.get("key") or it.get("name")
        aid = it.get("id")
        if key is not None and aid is not None:
            out[str(key)] = int(aid)
    return out


def current_visibility(a: ArtexClient, key: str) -> list[str]:
    r = a._get(f"/api/agents/{key}/visibility")
    if r.status_code >= 400:
        # fall back to the generic agent GET which embeds visibility
        r = a._get(f"/api/agents/{key}")
        if r.status_code >= 400:
            return []
        v = r.json().get("visibility") or {}
        return list(v.get("skill") or [])
    return list(r.json().get("skill") or [])


def main(argv: list[str]) -> int:
    off = "--off" in argv
    list_only = "--list" in argv
    argv = [x for x in argv if x not in ("--off", "--list")]

    agents = DEFAULT_AGENTS
    if "--agents" in argv:
        i = argv.index("--agents")
        agents = [x.strip() for x in argv[i + 1].split(",") if x.strip()]
        del argv[i:i + 2]

    skills = argv or DEFAULT_SKILLS

    c = Config.load(".env")
    a = ArtexClient(c.artex_base_url, c.artex_username, c.artex_password)
    tok = a.login()
    hdr = {"Authorization": f"Bearer {tok}"}
    ids = agent_ids(a)

    for key in agents:
        if key not in ids:
            print(f"{key:9s}: no such agent (have: {', '.join(ids)})")
            continue
        print(f"{key:9s}: currently visible = {current_visibility(a, key) or '[]'}")

    if list_only:
        return 0

    visible = not off
    for key in agents:
        if key not in ids:
            continue
        for skill in skills:
            body = {"agent_id": str(ids[key]), "skill_name": skill, "visible": visible}
            r = a._c.post(f"{a.base_url}/api/visibility/skill/toggle", headers=hdr, json=body)
            print(f"{key:9s} {('+' if visible else '-')}{skill}: {r.status_code} {r.text[:80]}")

    print()
    for key in agents:
        if key in ids:
            print(f"{key:9s}: now visible = {current_visibility(a, key) or '[]'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
