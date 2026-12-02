#!/usr/bin/env python3
"""Append a standing 'rules of engagement - traffic identification' rule to the
ARTEX worker/pentest prompts, so the X-Bug-Bounty / UA-handle instruction in each
task goal is reinforced as a hard rule. Idempotent; reversible via prompt/reset.
Run from ~/glue with the glue venv.
"""
from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

MARKER = "Rules of engagement - traffic identification:"
SECTION = (
    "\n\n" + MARKER + "\n"
    "- Many bug-bounty programs REQUIRE you to tag your traffic so you are not "
    "blocked and your findings stay valid. If the task goal specifies an "
    "identification header (e.g. Bugcrowd's `X-Bug-Bounty: <handle>`) or a "
    "User-Agent handle, you MUST include it on EVERY request you send to the "
    "target: every curl (-H), every http tool, every fetch, every request-making "
    "tool. Never send a single target request without it.\n"
    "- If the goal gives no identifier, keep the configured User-Agent as-is; do "
    "not strip or override it. This is a rule of engagement, not optional."
)


def main() -> int:
    c = Config.load(".env")
    a = ArtexClient(c.artex_base_url, c.artex_username, c.artex_password)
    tok = a.login()
    hdr = {"Authorization": f"Bearer {tok}"}
    for key in ("worker", "pentest"):
        d = a._get(f"/api/agents/{key}").json()
        t = d.get("prompt")
        if not isinstance(t, str):
            print(f"{key}: no prompt string; skip"); continue
        if MARKER in t:
            print(f"{key}: already has the RoE rule"); continue
        if "{{" in t:
            print(f"{key}: template has variables - abort"); continue
        r = a._c.put(f"{a.base_url}/api/agents/{key}/prompt", headers=hdr,
                     json={"template": t + SECTION, "note": "RoE traffic-identification rule"})
        ok = r.status_code < 400
        v = a._get(f"/api/agents/{key}").json().get("prompt", "") if ok else ""
        print(f"{key}: PUT {r.status_code}; rule present = {MARKER in v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
