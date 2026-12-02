#!/usr/bin/env python3
"""Audit every ARTEX agent prompt for operator-handoff language, and show which
ones still invite ask_operator. Also lists recent tasks with their created time
so we can tell whether a given run predates a prompt edit.

Run from ~/glue with the glue venv (.env present).
"""
from __future__ import annotations

import datetime as dt

from artex_radar_glue.config import Config
from artex_radar_glue.artex_client import ArtexClient

CANDIDATE_KEYS = ("worker", "pentest", "planner", "intent", "orchestrator",
                  "supervisor", "triage", "recon", "scope", "lead")


def main() -> int:
    c = Config.load(".env")
    a = ArtexClient(c.artex_base_url, c.artex_username, c.artex_password)
    a.login()

    # 1) Try to list all agents; fall back to probing known keys.
    keys = []
    try:
        r = a._get("/api/agents")
        if r.status_code < 400:
            data = r.json()
            items = data if isinstance(data, list) else (
                data.get("agents") or data.get("items") or [])
            for it in items:
                k = it.get("key") or it.get("name") or it.get("id")
                if k:
                    keys.append(str(k))
    except Exception as e:
        print(f"list /api/agents failed: {e}")
    if not keys:
        keys = list(CANDIDATE_KEYS)
    seen = set()
    keys = [k for k in keys if not (k in seen or seen.add(k))]

    print("== AGENT PROMPTS ==")
    for key in keys:
        r = a._get(f"/api/agents/{key}")
        if r.status_code >= 400:
            print(f"  {key:14s} : (no such agent, {r.status_code})")
            continue
        t = r.json().get("prompt")
        if not isinstance(t, str):
            print(f"  {key:14s} : (no prompt string)")
            continue
        asks = t.count("ask_operator")
        never = "NEVER call ask_operator" in t
        guard = ("out-of-scope" in t) or ("bypass" in t)
        handoff = "Operator handoff" in t
        print(f"  {key:14s} : ask_operator x{asks} | never-ask={never} "
              f"| handoff-section={handoff} | scope-guard={guard}")

    # 2) Recent tasks + created time.
    print("\n== RECENT TASKS ==")
    for path in ("/api/tasks", "/api/tasks?limit=20"):
        r = a._get(path)
        if r.status_code < 400:
            data = r.json()
            tasks = data if isinstance(data, list) else (
                data.get("tasks") or data.get("items") or [])
            now = dt.datetime.now(dt.timezone.utc)
            print(f"(from {path}, now={now.isoformat()})")
            for t in tasks[:20]:
                tid = t.get("id")
                name = (t.get("name") or "")[:40]
                st = t.get("state") or t.get("status")
                created = (t.get("created_at") or t.get("createdAt")
                           or t.get("created"))
                print(f"  #{tid}  {st:16s}  {created}  {name}")
            break
    else:
        print("could not list tasks")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
