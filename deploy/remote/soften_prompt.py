#!/usr/bin/env python3
"""Surgically soften ARTEX's worker/pentest 'environmental block' handoff rule.

Keeps the scope/egress guard hard (never bypass the wall, never reach blocked or
out-of-scope hosts another way), but lets the agent self-correct trivial LOCAL
mistakes (python vs python3, wrong path) and makes ask_operator a true last
resort. Reversible: POST /api/agents/{key}/prompt/reset restores the default.

Run from ~/glue with the glue venv (.env present).
"""
from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

START = "Operator handoff on environmental blocks:"
END = "Wait for the reply instead of burning turns."

NEW = (
    "Operator handoff on environmental blocks:\n"
    "- First tell a trivial LOCAL mistake apart from a real environmental block. "
    "A wrong interpreter name (python vs python3), a wrong path to a skill script "
    "or file, a missing optional helper that has an obvious in-sandbox alternative, "
    "or a plain typo is NOT an environmental block: fix it yourself and continue. "
    "You may correct and re-run such a command once.\n"
    "- A real environmental block is the runtime itself refusing you: a sandboxed "
    "or filtered network path, an egress or scope control denying a host, a proxy "
    "or TLS interception you cannot fix, or a permission this runtime lacks. These "
    "are NOT errors to work around. Never retry them with different flags, never "
    "switch tools hunting for a bypass, never fall through to an equivalent "
    "command, and never try to reach a blocked or out-of-scope host by another "
    "route. Record the block as a fact and move on to in-scope work that does not "
    "depend on it.\n"
    "- Treat ask_operator as a last resort, not a reflex. Use it only when you are "
    "genuinely blocked on something ONLY the operator can supply (a captcha, an OTP "
    "or 2FA code, a decision, or an action that cannot run in this sandbox) and no "
    "other in-scope work remains. When you do ask, give the exact single command "
    "for them to run and what to paste back, one command and never batched, then "
    "keep doing other in-scope work rather than idling."
)


def main() -> int:
    c = Config.load(".env")
    a = ArtexClient(c.artex_base_url, c.artex_username, c.artex_password)
    token = a.login()
    hdr = {"Authorization": f"Bearer {token}"}
    for key in ("worker", "pentest"):
        d = a._get(f"/api/agents/{key}").json()
        t = d.get("prompt")
        if not isinstance(t, str):
            print(f"{key}: no prompt string; skipping"); continue
        if "{{" in t:
            print(f"{key}: template has variables — aborting to avoid corruption"); continue
        i, j = t.find(START), t.find(END)
        if i < 0 or j < 0 or j < i:
            print(f"{key}: anchors not found (i={i} j={j}); skipping"); continue
        newt = t[:i] + NEW + t[j + len(END):]
        if newt == t:
            print(f"{key}: already up to date"); continue
        r = a._c.put(f"{a.base_url}/api/agents/{key}/prompt", headers=hdr,
                     json={"template": newt, "note": "soften env-handoff for autonomy; scope guard kept"})
        if r.status_code >= 400:
            print(f"{key}: PUT failed {r.status_code}: {r.text[:200]}"); continue
        v = a._get(f"/api/agents/{key}").json().get("prompt", "")
        print(f"{key}: updated (PUT {r.status_code}); self-correct clause present = "
              f"{'fix it yourself and continue' in v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
