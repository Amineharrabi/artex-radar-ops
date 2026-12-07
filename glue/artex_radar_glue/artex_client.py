"""Client for the ARTEX HTTP API.

Verified against the ARTEX repo (server/server.go, server/auth.go, db/config.go):
  - Auth: HS256 JWT in `Authorization: Bearer <token>`.
      POST /api/auth/login   {username:"ARTEX", password}         -> {token}
      POST /api/auth/init     {password, setup_token}             -> {token}  (first run)
      GET  /api/auth/status                                       -> {initialized}
  - LLM profiles:
      GET  /api/llm/profiles                                      -> [ {id,name,...} ]
      POST /api/llm/profiles  {name,format,base_url,model,api_key,thinking_type,...}
  - Tasks:
      POST /api/tasks  {description, goal(>=80 & contains URL), llm_profile_ids,
                        llm_rotate, target_gate, name}            -> task DTO {id,...}
      POST /api/tasks/{id}/scope  {kind, value, reason}   (source=manual, approved)
      GET  /api/tasks/{id}, GET /api/exploration/findings?task={id}, GET /api/report
"""
from __future__ import annotations

import time
from typing import Any, Optional

import httpx

from .targeting import build_goal, scope_kind_for


class ArtexError(RuntimeError):
    pass


class ArtexClient:
    def __init__(self, base_url: str, username: str, password: str, *,
                 timeout: int = 30, verify: bool = True):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self._c = httpx.Client(timeout=timeout, verify=verify, follow_redirects=False)
        self._token: Optional[str] = None
        self._token_at: float = 0.0

    def close(self) -> None:
        self._c.close()

    def __enter__(self) -> "ArtexClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- auth ---
    def status(self) -> dict[str, Any]:
        r = self._c.get(f"{self.base_url}/api/auth/status")
        r.raise_for_status()
        return r.json()

    def init_admin(self, password: str, setup_token: str) -> str:
        r = self._c.post(f"{self.base_url}/api/auth/init",
                         json={"password": password, "setup_token": setup_token})
        if r.status_code == 403:
            raise ArtexError("ARTEX already initialized (a password is already set)")
        r.raise_for_status()
        self._token = r.json()["token"]
        self._token_at = time.time()
        return self._token

    def login(self) -> str:
        # JWT TTL is 7 days; refresh if older than ~6 days.
        if self._token and (time.time() - self._token_at) < 6 * 24 * 3600:
            return self._token
        r = self._c.post(f"{self.base_url}/api/auth/login",
                         json={"username": self.username, "password": self.password})
        if r.status_code == 401:
            raise ArtexError("ARTEX login failed (401) — check username/password")
        r.raise_for_status()
        self._token = r.json()["token"]
        self._token_at = time.time()
        return self._token

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.login()}"}

    def _get(self, path: str, **kw: Any) -> httpx.Response:
        return self._c.get(f"{self.base_url}{path}", headers=self._auth_headers(), **kw)

    def _post(self, path: str, json: Any) -> httpx.Response:
        return self._c.post(f"{self.base_url}{path}", headers=self._auth_headers(), json=json)

    # --- LLM profiles ---
    def list_profiles(self) -> list[dict[str, Any]]:
        r = self._get("/api/llm/profiles")
        r.raise_for_status()
        data = r.json()
        if isinstance(data, list):
            return data
        # ARTEX returns {"profiles": [...]}; tolerate {"items": [...]} too.
        return data.get("profiles") or data.get("items") or []

    def find_profile_id(self, name: str) -> Optional[int]:
        for p in self.list_profiles():
            if str(p.get("name", "")).lower() == name.lower():
                return int(p["id"])
        return None

    def create_kimi_profile(self, *, name: str, base_url: str, model: str,
                            api_key: str, thinking_type: str, reasoning_effort: str,
                            context_window_k: int, max_tokens: int) -> int:
        """Create (or update) a Kimi Code Anthropic-compatible LLM profile.

        base_url is used verbatim by ARTEX's anthropic provider, which appends
        /v1/messages — so pass e.g. https://api.kimi.ai/coding/.
        thinking_type='enabled' is REQUIRED for k3.1-pro (it 400s otherwise).
        """
        payload = {
            "name": name,
            "format": "anthropic",
            "base_url": base_url,
            "model": model,
            "api_key": api_key,
            "thinking_type": thinking_type,
            "reasoning_effort": reasoning_effort,
            "context_window_k": context_window_k,
            "max_tokens": max_tokens,
            "streaming": True,
        }
        r = self._post("/api/llm/profiles", payload)
        if r.status_code >= 400:
            raise ArtexError(f"create profile failed ({r.status_code}): {r.text[:300]}")
        body = r.json()
        pid = body.get("id")
        if pid is None:
            # Some builds return the list/no id; fall back to a name lookup.
            found = self.find_profile_id(name)
            if found is None:
                raise ArtexError("profile created but id could not be resolved")
            return found
        return int(pid)

    def test_llm(self) -> dict[str, Any]:
        """Connection test against the active/legacy LLM config (POST /api/llm/test)."""
        r = self._post("/api/llm/test", {})
        r.raise_for_status()
        return r.json()

    # --- tasks ---
    def create_task(self, hit: dict[str, Any], *, goal: Optional[str] = None,
                    goal_template: Optional[str] = None,
                    llm_profile_ids: list[int], llm_rotate: bool = False,
                    target_gate: bool = True, timeout_seconds: int = 0,
                    credentials: Optional[list[dict[str, Any]]] = None,
                    name: str = "") -> dict[str, Any]:
        if goal is None:
            goal = build_goal(hit, goal_template or "")
        payload: dict[str, Any] = {
            "name": name or f"radar:{hit.get('host','')}",
            "description": f"Auto-created from Bounty Radar hit {hit.get('id','')}",
            "goal": goal,
            "llm_rotate": llm_rotate,
            "target_gate": target_gate,
        }
        if llm_profile_ids:
            payload["llm_profile_ids"] = llm_profile_ids
        if timeout_seconds and timeout_seconds > 0:
            payload["timeout_seconds"] = timeout_seconds
        # Authenticated hunting: test accounts declared at creation. An empty
        # password tells ARTEX the agent self-registers and records it back.
        if credentials:
            payload["credentials"] = credentials
        r = self._post("/api/tasks", payload)
        if r.status_code == 400:
            raise ArtexError(f"ARTEX rejected the task (400): {r.text[:300]}")
        if r.status_code >= 400:
            raise ArtexError(f"create task failed ({r.status_code}): {r.text[:300]}")
        return r.json()

    def add_scope(self, task_id: str, hit: dict[str, Any], *, reason: str) -> dict[str, Any]:
        kind, value = scope_kind_for(hit)
        return self.add_scope_rows(task_id, [(kind, value)], reason=reason)[0]

    def add_scope_rows(self, task_id: str, rows: list[tuple[str, str]], *,
                       reason: str) -> list[dict[str, Any]]:
        """Add one or more operator-approved scope rows to a task."""
        added = []
        for kind, value in rows:
            r = self._post(f"/api/tasks/{task_id}/scope",
                           {"kind": kind, "value": value, "reason": reason})
            if r.status_code >= 400:
                raise ArtexError(
                    f"add scope {kind}:{value} failed ({r.status_code}): {r.text[:200]}")
            added.append({"kind": kind, "value": value, "response": _safe_json(r)})
        return added

    def update_task_llm(self, task_id: str, llm_profile_ids: list[int],
                        llm_rotate: bool = False) -> dict[str, Any]:
        r = self._c.put(f"{self.base_url}/api/tasks/{task_id}/llm",
                        headers=self._auth_headers(),
                        json={"llm_profile_ids": llm_profile_ids, "llm_rotate": llm_rotate})
        r.raise_for_status()
        return r.json()

    def get_task(self, task_id: str) -> dict[str, Any]:
        r = self._get(f"/api/tasks/{task_id}")
        r.raise_for_status()
        return r.json()

    def list_tasks(self) -> list[dict[str, Any]]:
        r = self._get("/api/tasks")
        r.raise_for_status()
        data = r.json()
        if isinstance(data, list):
            return data
        return data.get("tasks") or data.get("items") or []

    # Statuses that do NOT consume a run slot / sandbox (terminal or idle).
    _INACTIVE_STATUSES = frozenset({
        "paused", "timeout", "done", "failed", "rejected",
        "cancelled", "canceled", "error", "stopped", "",
    })

    def active_task_count(self) -> int:
        """Tasks currently executing (consuming a run slot + a Docker sandbox)."""
        return sum(1 for t in self.list_tasks()
                   if str(t.get("status", "")).lower() not in self._INACTIVE_STATUSES)

    def get_findings(self, task_id: str) -> Any:
        r = self._get("/api/exploration/findings", params={"task": task_id})
        r.raise_for_status()
        return r.json()


def _safe_json(r: httpx.Response) -> Any:
    try:
        return r.json()
    except Exception:
        return r.text[:200]
