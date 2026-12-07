"""Lightweight, RoE-tagged, scope-pinned HTTP probe of a candidate host.

This is the ONE place the glue contacts a target before dispatch, and it is kept
deliberately small: a GET to the root plus a short well-known-paths list, short
timeouts, redirects that never leave the host, and the researcher identity on
every request (same rules of engagement as the ARTEX hunt). It is NOT a scanner —
no fuzzing, no authentication, no payloads. Its only job is to tell a real
application (login / API / admin / exposed files) apart from a parked page or a
dead host, so EV scoring (ev.py) can decide whether a host is worth an expensive
autonomous hunt.

RoE discipline: if no identity handle is configured for the host's platform, the
probe is SKIPPED (returns None) rather than sending untagged traffic — the same
rule auto-approve applies to dispatch. A skipped host simply gets no EV signal.
"""
from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

# Each path is a single GET. Short on purpose (~10 requests/host); override with
# GLUE_EV_PATHS. The root ("/") is always probed first, separately.
DEFAULT_PATHS = [
    "/robots.txt",
    "/.well-known/security.txt",
    "/api",
    "/graphql",
    "/openapi.json",
    "/swagger.json",
    "/admin",
    "/actuator/health",
    "/.git/HEAD",
    "/.env",
]

_LOGIN_RE = re.compile(
    r'type=["\']?password|name=["\']?password|sign[\s_-]*in|log[\s_-]*in|'
    r'/login|/signin|/sign-in|/auth\b|oauth|/sso\b|single sign',
    re.I,
)
_API_HINT_RE = re.compile(r'/api/|/graphql|/v\d+/|application/json|"openapi"|swagger', re.I)

# substring (in headers or body) -> tech label. Tilted toward stacks with a rich
# known-CVE / misconfig history, which is what makes a host worth deep hunting.
_TECH_HINTS = {
    "wp-content": "wordpress", "wordpress": "wordpress", "drupal": "drupal",
    "joomla": "joomla", "x-drupal": "drupal", "jira": "jira",
    "confluence": "confluence", "atlassian": "atlassian", "gitlab": "gitlab",
    "jenkins": "jenkins", "x-jenkins": "jenkins", "grafana": "grafana",
    "kibana": "kibana", "elasticsearch": "elasticsearch", "django": "django",
    "laravel": "laravel", "x-powered-by: express": "express", "next.js": "nextjs",
    "tomcat": "tomcat", "jboss": "jboss", "weblogic": "weblogic",
    "phpmyadmin": "phpmyadmin", "sharepoint": "sharepoint", "citrix": "citrix",
    "fortinet": "fortinet", "fortigate": "fortinet", "coldfusion": "coldfusion",
    "spring": "spring", "struts": "struts", "rails": "rails",
}
_WAF_HINTS = ("cloudflare", "akamai", "incapsula", "imperva", "sucuri",
              "awselb", "barracuda", "f5 big-ip", "x-sucuri")

# How much body to read per response for analysis. Enough to fingerprint and spot
# a login form or an exposed secret; never a full download.
_BODY_SNIFF = 24_000
_INTERESTING = {200, 201, 204, 301, 302, 401, 403, 405, 500}


def identity_headers(cfg: Any, platform: str) -> Optional[dict[str, str]]:
    """RoE identity for probe requests, or None if this platform can't be tagged.

    Mirrors dispatcher.compliance_suffix: Bugcrowd needs an X-Bug-Bounty header,
    HackerOne wants the handle in the UA, others use the generic researcher handle.
    Returns None when no handle is configured, so the caller skips the probe.
    """
    p = (platform or "").lower()
    handle = ""
    headers: dict[str, str] = {}
    if p == "bugcrowd" and getattr(cfg, "bugcrowd_handle", ""):
        handle = cfg.bugcrowd_handle
        headers["X-Bug-Bounty"] = handle
    elif p == "hackerone" and getattr(cfg, "hackerone_handle", ""):
        handle = cfg.hackerone_handle
    elif getattr(cfg, "researcher_handle", ""):
        handle = cfg.researcher_handle
    if not handle:
        return None
    headers["User-Agent"] = f"{handle} (bug-bounty recon; passive surface check)"
    headers["Accept"] = "*/*"
    return headers


def _blank_signals(host: str) -> dict[str, Any]:
    return {
        "host": host, "reachable": False, "scheme": None, "status": None,
        "title": "", "server": "", "powered_by": "", "redirected_offhost": False,
        "has_login": False, "has_api": False, "has_admin": False,
        "tech": [], "waf": False, "exposed": [], "paths_seen": [], "error": "",
    }


def _title(body: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else ""


def _detect_tech(blob: str, out: list[str]) -> None:
    low = blob.lower()
    for needle, label in _TECH_HINTS.items():
        if needle in low and label not in out:
            out.append(label)


def _get(client: httpx.Client, url: str, headers: dict[str, str]) -> Optional[httpx.Response]:
    try:
        return client.get(url, headers=headers)
    except Exception:
        return None


def probe_host(host: str, *, identity: dict[str, str], paths: Optional[list[str]] = None,
               timeout: float = 6.0, transport: Optional[httpx.BaseTransport] = None) -> dict[str, Any]:
    """Probe one host and return a structured signals dict (never raises).

    `identity` is the RoE header set from identity_headers(); callers that got
    None from it must not call this (RoE: no untagged traffic). `transport` is a
    test hook (httpx.MockTransport); production leaves it None.
    """
    sig = _blank_signals(host)
    paths = paths if paths is not None else DEFAULT_PATHS
    limits = httpx.Limits(max_connections=4, max_keepalive_connections=2)
    with httpx.Client(timeout=timeout, follow_redirects=False, verify=False,
                      limits=limits, transport=transport) as client:
        # --- root: try https, then http. Detect an off-host redirect (= parked). ---
        root = None
        for scheme in ("https", "http"):
            r = _get(client, f"{scheme}://{host}/", identity)
            if r is not None:
                sig["scheme"] = scheme
                root = r
                break
        if root is None:
            sig["error"] = "unreachable"
            return sig
        sig["reachable"] = True
        # one on-host redirect hop; an off-host Location means a parked/marketing redirect
        hops = 0
        while root.is_redirect and hops < 3:
            loc = root.headers.get("location", "")
            dest_host = (urlsplit(loc).hostname or host).lower()
            if dest_host and dest_host != host.lower():
                sig["redirected_offhost"] = True
                break
            nxt = _get(client, httpx.URL(root.url).join(loc).__str__(), identity)
            if nxt is None:
                break
            root = nxt
            hops += 1
        sig["status"] = root.status_code
        sig["server"] = root.headers.get("server", "")[:80]
        sig["powered_by"] = root.headers.get("x-powered-by", "")[:80]
        hdr_blob = "\n".join(f"{k}: {v}" for k, v in root.headers.items())
        if any(w in hdr_blob.lower() for w in _WAF_HINTS):
            sig["waf"] = True
        body = ""
        try:
            body = root.text[:_BODY_SNIFF]
        except Exception:
            body = ""
        sig["title"] = _title(body)
        _detect_tech(hdr_blob + "\n" + body, sig["tech"])
        if _LOGIN_RE.search(body) or _LOGIN_RE.search(hdr_blob):
            sig["has_login"] = True
        if _API_HINT_RE.search(body):
            sig["has_api"] = True

        # --- short well-known-paths sweep ---
        for path in paths:
            r = _get(client, f"{sig['scheme']}://{host}{path}", identity)
            if r is None:
                continue
            st = r.status_code
            if st not in _INTERESTING:
                continue
            try:
                snippet = r.text[:4000]
            except Exception:
                snippet = ""
            ctype = r.headers.get("content-type", "").lower()
            sig["paths_seen"].append(f"{path}={st}")
            _classify_path(path, st, ctype, snippet, sig)
    # de-dup exposed/tech
    sig["exposed"] = sorted(set(sig["exposed"]))
    sig["tech"] = sorted(set(sig["tech"]))
    return sig


def _classify_path(path: str, status: int, ctype: str, body: str, sig: dict[str, Any]) -> None:
    """Fold one path response into the signals. Conservative: only count a thing
    as present/exposed on a confident signal, to limit soft-404 false positives."""
    p = path.lower()
    is_html = "html" in ctype or body.lstrip().lower().startswith("<!doctype html")
    if p == "/.git/head":
        if status == 200 and body.lstrip().lower().startswith("ref:"):
            sig["exposed"].append(".git")
    elif p == "/.env":
        if status == 200 and not is_html and re.search(r"^[A-Z0-9_]+=", body, re.M):
            sig["exposed"].append(".env")
    elif p in ("/openapi.json", "/swagger.json"):
        if status == 200 and ("json" in ctype or '"openapi"' in body or '"swagger"' in body):
            sig["exposed"].append("api-spec")
            sig["has_api"] = True
    elif p == "/graphql":
        if status in (200, 400, 401, 403, 405) and not is_html:
            sig["has_api"] = True
    elif p == "/api":
        if status in (200, 401, 403, 405) and ("json" in ctype or not is_html):
            sig["has_api"] = True
    elif p == "/admin":
        if status in (200, 301, 302, 401, 403):
            sig["has_admin"] = True
    elif p == "/actuator/health":
        if status == 200 and "json" in ctype:
            sig["exposed"].append("spring-actuator")
    elif p == "/.well-known/security.txt":
        if status == 200:
            sig["exposed"].append("security.txt")
    elif p == "/robots.txt":
        if status == 200 and re.search(r"(?i)disallow:\s*/\w", body):
            # robots that reveals admin/api paths is a mild surface hint
            if re.search(r"(?i)disallow:.*(admin|api|internal|private|dashboard)", body):
                sig["has_admin"] = sig["has_admin"] or ("admin" in body.lower())
