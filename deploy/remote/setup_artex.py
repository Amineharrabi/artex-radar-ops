#!/usr/bin/env python3
"""Initialize ARTEX admin + create/activate the Kimi LLM profile, over a tunnel.

Run against a local SSH port-forward to the ARTEX box so the Kimi key never
touches that box's shell/argv/files. Secrets come from the environment:
    ARTEX_BASE    (default http://127.0.0.1:18787)
    SETUP_TOKEN   first-run setup token from the server console
    KIMI_API_KEY  Kimi Code Console key
    KIMI_MODEL    (default k3.1-pro)
    KIMI_BASE_URL (default https://api.kimi.ai/coding/)
Prints the generated admin password and the profile id. Never prints the key.
"""
import os
import secrets
import sys
import time

import httpx

BASE = os.environ.get("ARTEX_BASE", "http://127.0.0.1:18787").rstrip("/")
TOKEN = os.environ.get("SETUP_TOKEN", "")
KIMI_KEY = os.environ.get("KIMI_API_KEY", "")
MODEL = os.environ.get("KIMI_MODEL", "k3.1-pro")
KIMI_BASE = os.environ.get("KIMI_BASE_URL", "https://api.kimi.ai/coding/")


def wait_up(c: httpx.Client) -> None:
    for _ in range(30):
        try:
            c.get(f"{BASE}/api/health", timeout=3)
            return
        except Exception:
            time.sleep(1)
    raise SystemExit(f"could not reach ARTEX at {BASE} (tunnel up?)")


def main() -> int:
    if not KIMI_KEY:
        return _die("KIMI_API_KEY not set")
    with httpx.Client(timeout=30) as c:
        wait_up(c)
        st = c.get(f"{BASE}/api/auth/status").json()
        # 1. admin password
        if not st.get("initialized"):
            if not TOKEN:
                return _die("ARTEX not initialized and SETUP_TOKEN not set")
            pw = secrets.token_urlsafe(18)
            r = c.post(f"{BASE}/api/auth/init",
                       json={"password": pw, "setup_token": TOKEN})
            if r.status_code >= 400:
                return _die(f"auth/init failed {r.status_code}: {r.text[:200]}")
            jwt = r.json()["token"]
            print(f"ADMIN_PASSWORD={pw}")
        else:
            print("ADMIN_PASSWORD=(already initialized; not changed)")
            adm = os.environ.get("ARTEX_PASSWORD")
            if not adm:
                return _die("already initialized; set ARTEX_PASSWORD to continue")
            jwt = c.post(f"{BASE}/api/auth/login",
                         json={"username": "ARTEX", "password": adm}).json()["token"]
        h = {"Authorization": f"Bearer {jwt}"}

        # 2. find or create the kimi profile
        profs = c.get(f"{BASE}/api/llm/profiles", headers=h).json()
        profs = profs if isinstance(profs, list) else profs.get("items", [])
        pid = next((p["id"] for p in profs
                    if str(p.get("name", "")).lower() == "kimi"), None)
        if pid is None:
            body = {
                "name": "kimi", "format": "anthropic", "base_url": KIMI_BASE,
                "model": MODEL, "api_key": KIMI_KEY, "thinking_type": "enabled",
                "reasoning_effort": "high", "context_window_k": 256,
                "max_tokens": 32000, "streaming": True,
            }
            r = c.post(f"{BASE}/api/llm/profiles", headers=h, json=body)
            if r.status_code >= 400:
                return _die(f"create profile failed {r.status_code}: {r.text[:200]}")
            pid = r.json().get("id")
            if pid is None:
                profs = c.get(f"{BASE}/api/llm/profiles", headers=h).json()
                profs = profs if isinstance(profs, list) else profs.get("items", [])
                pid = next((p["id"] for p in profs
                            if str(p.get("name", "")).lower() == "kimi"), None)
            print(f"PROFILE_CREATED id={pid} model={MODEL}")
        else:
            print(f"PROFILE_EXISTS id={pid}")

        # 3. activate it as the default
        c.post(f"{BASE}/api/llm/profiles/active", headers=h, json={"id": int(pid)})
        print(f"PROFILE_ACTIVE id={pid}")

        # 4. connection test (exercises the key against the Kimi endpoint)
        r = c.post(f"{BASE}/api/llm/test", headers=h, json={})
        ok = r.status_code < 400
        snippet = r.text[:300].replace(KIMI_KEY, "***") if KIMI_KEY else r.text[:300]
        print(f"CONNECTION_TEST status={r.status_code} ok={ok} body={snippet}")
        return 0 if ok else 3


def _die(msg: str) -> int:
    print(f"SETUP-ERROR: {msg}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
