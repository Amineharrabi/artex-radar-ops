#!/usr/bin/env python3
"""Rewrite the worker/pentest 'environmental block' rule so the agent NEVER asks
the operator to run a command — it records the block as a fact and moves on,
fully autonomous. Keeps the scope/egress guard. Reversible via prompt/reset.
Run from ~/glue with the glue venv.
"""
from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

START = "Operator handoff on environmental blocks:"
END = "rather than idling."  # last words of the current (softened) section

NEW = (
    "Environmental blocks — never hand off to the operator:\n"
    "- First tell a trivial LOCAL mistake apart from a real environmental block. "
    "A wrong interpreter name (python vs python3), a wrong path to a skill script "
    "or file, a missing optional helper with an obvious in-sandbox alternative, or "
    "a typo is NOT an environmental block: fix it yourself and continue.\n"
    "- A real environmental block is the runtime itself refusing you: a sandboxed "
    "or filtered network path, an egress or scope control denying a host, a proxy "
    "or TLS failure, or a permission this runtime lacks. Do NOT bypass it, retry "
    "with different flags, switch tools hunting for a workaround, or reach a "
    "blocked or out-of-scope host by another route.\n"
    "- You run FULLY AUTONOMOUSLY. The operator is not available to run commands "
    "for you. NEVER call ask_operator to request that the operator run a command "
    "or paste back output — that handoff is disabled. When you hit a real "
    "environmental block, record it as a fact (what failed and why) and "
    "immediately continue with other in-scope work that does not depend on it. Do "
    "not pause, wait, or ask; only the final wrap-up ends the run."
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
        i, j = t.find(START), t.find(END)
        if i < 0 or j < 0 or j < i:
            print(f"{key}: anchors not found (i={i} j={j}); skip"); continue
        newt = t[:i] + NEW + t[j + len(END):]
        if newt == t:
            print(f"{key}: no change"); continue
        r = a._c.put(f"{a.base_url}/api/agents/{key}/prompt", headers=hdr,
                     json={"template": newt, "note": "disable operator command handoff; autonomous"})
        v = a._get(f"/api/agents/{key}").json().get("prompt", "") if r.status_code < 400 else ""
        print(f"{key}: PUT {r.status_code}; no-ask rule present = "
              f"{'NEVER call ask_operator' in v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
