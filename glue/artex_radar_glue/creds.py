"""Authenticated-hunting credential backbone.

An experienced hacker tests the *authenticated* surface — the part behind the
login that public recon never reaches, where access-control bugs (IDOR/BOLA,
privilege escalation, tenant isolation) actually live. This module gives the
autonomous swarm the same starting point:

  * a per-program credential store (a gitignored JSON file, chmod 600) holding
    the test accounts you were issued for a program, and
  * a builder that turns a Radar hit into the ARTEX task `credentials` list,
    topping up with *self-registration stubs* so a task always has >=2 accounts
    to pivot between — fully autonomous, no human in the loop.

ARTEX credential shape (server/server.go taskCredentialReq):
    {"domain", "username", "password", "note"}
A NON-EMPTY username is mandatory (ARTEX rejects an empty one with 400). An
EMPTY password means "agent generates": the agent registers that account on the
target and records the real credentials back via save_task_credential. So a
self-registration stub carries a *suggested* username + empty password.

Secrets never touch the repo: the store file is gitignored and written 0600,
and ARTEX encrypts the passwords at rest and masks them in logs/chat.
"""
from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path
from typing import Any, Callable, Optional

from .targeting import normalize_host

# store modes, per program
MODE_PROVIDED = "provided"        # use only the accounts you entered
MODE_SELF_REGISTER = "self_register"  # agent registers everything itself
MODE_BOTH = "both"                # use provided accounts AND top up by self-register
_MODES = (MODE_PROVIDED, MODE_SELF_REGISTER, MODE_BOTH)


def _dotted_gmail(base: str, index: int) -> str:
    """A Gmail dot-trick variant of base@gmail.com, distinct per index.

    Gmail ignores dots in the local part, so a.bcd@gmail.com, ab.cd@gmail.com …
    all deliver to abcd@gmail.com but look like different addresses to a signup
    flow — unique accounts from ONE mailbox, and (unlike plus-addressing) rarely
    rejected. `index` is a bitmask over the gaps between characters; index 0 is
    the plain address. Falls back to the plain address once variants run out.
    """
    base = re.sub(r"[^a-z0-9]", "", base.lower())
    gaps = max(0, len(base) - 1)
    if gaps == 0 or index <= 0 or index >= (1 << gaps):
        local = base
    else:
        out = [base[0]]
        for i in range(1, len(base)):
            if index & (1 << (i - 1)):
                out.append(".")
            out.append(base[i])
        local = "".join(out)
    return f"{local}@gmail.com"


def _gen_username(cfg: Any, index: int, token: str) -> str:
    """A suggested email for a self-registration stub, plus-addressing-free.

    Two strategies (GLUE_AUTH_EMAIL_STRATEGY):
      catchall (default): radar-<token>@<domain> — arbitrary local parts on a
        catch-all domain (e.g. a Zoho/Fastmail catch-all you poll via one IMAP
        mailbox). Unlimited unique addresses, no '+' that a signup might reject.
      gmail-dots: dot-trick variants of GLUE_AUTH_EMAIL_BASE@gmail.com — unique
        accounts from a single plain Gmail, also no '+'.
    With neither a domain nor a gmail base, fall back to a bare handle (ARTEX
    only needs the field non-empty).
    """
    strategy = (getattr(cfg, "auth_email_strategy", "catchall") or "catchall").lower()
    base = (getattr(cfg, "auth_email_base", "") or "").strip()
    if strategy == "gmail-dots" and base:
        return _dotted_gmail(base, index)
    dom = (getattr(cfg, "auth_email_domain", "") or "").strip().lstrip("@")
    return f"radar-{token}@{dom}" if dom else f"radar-{token}"


class CredentialStore:
    """Per-program test accounts, persisted as a 0600 JSON file.

    Shape:
        {"programs": {"<program_id>": {"mode": "both",
                       "accounts": [{"domain","username","password","note"}]}}}
    `mode` is optional per program (defaults are resolved against config).
    """

    def __init__(self, path: str | os.PathLike[str], data: Optional[dict] = None):
        self.path = Path(path)
        self.data: dict[str, Any] = data or {"programs": {}}
        self.data.setdefault("programs", {})

    # --- load / save ---------------------------------------------------------
    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> "CredentialStore":
        p = Path(path)
        if not p.is_file():
            return cls(p)
        try:
            raw = json.loads(p.read_text(encoding="utf-8") or "{}")
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        return cls(p, raw)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=2, sort_keys=True), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass  # best-effort on platforms without POSIX perms (e.g. Windows dev)
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # --- queries -------------------------------------------------------------
    def _prog(self, program_id: str) -> dict[str, Any]:
        return self.data.get("programs", {}).get(str(program_id), {}) or {}

    def accounts_for(self, program_id: str) -> list[dict[str, str]]:
        """The provided accounts for a program (usable ones only: username set)."""
        out: list[dict[str, str]] = []
        for a in self._prog(program_id).get("accounts", []) or []:
            if not isinstance(a, dict):
                continue
            user = str(a.get("username", "")).strip()
            if not user:  # ARTEX rejects empty username; skip unusable rows
                continue
            out.append({
                "domain": str(a.get("domain", "")).strip(),
                "username": user,
                "password": str(a.get("password", "")),
                "note": str(a.get("note", "")).strip(),
            })
        return out

    def mode_for(self, program_id: str, *, default: str) -> str:
        """Resolve a program's mode: explicit > 'both' if it has accounts > default."""
        prog = self._prog(program_id)
        m = str(prog.get("mode", "")).strip().lower()
        if m in _MODES:
            return m
        if prog.get("accounts"):
            return MODE_BOTH
        return default

    # --- mutations (for the `glue creds` CLI) --------------------------------
    def add_account(self, program_id: str, *, domain: str, username: str,
                    password: str = "", note: str = "") -> None:
        prog = self.data["programs"].setdefault(str(program_id), {})
        accts = prog.setdefault("accounts", [])
        accts.append({"domain": domain.strip(), "username": username.strip(),
                      "password": password, "note": note.strip()})

    def set_mode(self, program_id: str, mode: str) -> None:
        mode = mode.strip().lower()
        if mode not in _MODES:
            raise ValueError(f"mode must be one of {', '.join(_MODES)}")
        self.data["programs"].setdefault(str(program_id), {})["mode"] = mode

    def remove_program(self, program_id: str) -> bool:
        return self.data.get("programs", {}).pop(str(program_id), None) is not None

    def remove_account(self, program_id: str, username: str) -> bool:
        prog = self._prog(program_id)
        accts = prog.get("accounts", [])
        kept = [a for a in accts if str(a.get("username", "")).strip() != username.strip()]
        if len(kept) == len(accts):
            return False
        self.data["programs"][str(program_id)]["accounts"] = kept
        return True

    def programs(self) -> list[str]:
        return sorted(self.data.get("programs", {}).keys())


def _default_mode(cfg: Any) -> str:
    """Program with no store entry at all: self-register (autonomous) if allowed."""
    return MODE_SELF_REGISTER if getattr(cfg, "auth_self_register", True) else MODE_PROVIDED


def build_credentials(cfg: Any, store: Optional[CredentialStore], hit: dict[str, Any],
                      *, token_fn: Callable[[], str] = lambda: secrets.token_hex(3)
                      ) -> list[dict[str, str]]:
    """Build the ARTEX task `credentials` list for a hit.

    Returns provided accounts (from the store) plus self-registration stubs, up
    to cfg.auth_accounts total, so authenticated access-control testing always
    has >=2 identities to pivot between. Pure given the store contents and
    token_fn (which tests pin for determinism). Empty list disables auth.
    """
    if not getattr(cfg, "auth_enabled", True):
        return []
    program_id = str(hit.get("program_id") or "")
    host = normalize_host(str(hit.get("host", "")))
    want_total = max(1, int(getattr(cfg, "auth_accounts", 2) or 1))

    provided = store.accounts_for(program_id) if store is not None else []
    mode = store.mode_for(program_id, default=_default_mode(cfg)) if store is not None \
        else _default_mode(cfg)

    creds: list[dict[str, str]] = []
    if mode in (MODE_PROVIDED, MODE_BOTH):
        for a in provided:
            creds.append({
                "domain": a["domain"] or host,
                "username": a["username"],
                "password": a["password"],
                "note": a["note"] or "provided test account",
            })

    may_self_register = getattr(cfg, "auth_self_register", True) and \
        mode in (MODE_SELF_REGISTER, MODE_BOTH)
    if may_self_register:
        # Self-registration domain: reuse a provided account's host if we have
        # one, else the hit's host (the app's entry point).
        reg_domain = (provided[0]["domain"] if provided and provided[0].get("domain")
                      else host)
        need = max(0, want_total - len(creds))
        for i in range(need):
            creds.append({
                "domain": reg_domain,
                "username": _gen_username(cfg, i, token_fn()),
                "password": "",  # empty => agent self-registers and records it back
                "note": "self-register: create this account on the target's signup flow; "
                        "if it emails a verification link/code, retrieve it with "
                        "check_registration_email for this exact address, then save the "
                        "working login with save_task_credential",
            })
    return creds


def auth_directive(creds: list[dict[str, str]], *, program_url: str = "",
                   policy_check: bool = True) -> str:
    """Goal-text suffix telling the agent to actually use the credentials.

    Appended to the dispatch goal (like compliance_suffix). ARTEX already
    surfaces credentials every planner round, but the agent still has to be told
    to (a) check the program policy for issued credentials before registering,
    (b) log in, and (c) grind the access-control matrix across accounts — that is
    where the authenticated bugs are.
    """
    if not creds:
        return ""
    provided = [c for c in creds if c.get("password")]
    selfreg = [c for c in creds if not c.get("password")]
    parts = [" AUTHENTICATED TESTING (mandatory — do not skip the logged-in surface):"]
    if provided:
        parts.append(
            f" You have {len(provided)} ready test account(s) for this target "
            f"(call list_task_credentials — the passwords are already loaded). Log in "
            f"and hunt the authenticated application, not just the public pages.")
    if selfreg:
        if policy_check:
            where = f" (check the program policy/brief{f' at {program_url}' if program_url else ''})"
            parts.append(
                f" Before registering, confirm whether the program ITSELF issues test "
                f"credentials or has a 'credentials on request' process{where}; if it "
                f"does, prefer those over self-registration and record them with "
                f"save_task_credential.")
        parts.append(
            f" Otherwise self-register {len(selfreg)} account(s): go through the target's "
            f"signup flow using the exact email address in each empty-password entry. If "
            f"the signup sends a verification email, call check_registration_email with "
            f"that address to fetch the confirmation link or code and complete "
            f"verification; then record each working login with save_task_credential so "
            f"later rounds reuse it instead of re-registering.")
    parts.append(
        " With two or more accounts, systematically work the broken-access-control "
        "matrix: IDOR/BOLA on every object reference, horizontal escalation (reach "
        "account B's data while logged in as account A), vertical escalation (hit "
        "admin/privileged endpoints as an ordinary user), tenant/workspace isolation, "
        "and session/auth flaws (token or cookie reuse across accounts, JWT handling, "
        "password-reset abuse, forced browsing to privileged routes). Capture a minimal "
        "cross-account proof for each access-control finding.")
    return "".join(parts)
