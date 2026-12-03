"""Pure helpers for turning a Radar hit into an ARTEX goal + scope row.

Kept dependency-free and side-effect-free so they are trivially unit-tested.
"""
from __future__ import annotations

import ipaddress
from typing import Any

# ARTEX scope kinds accepted by POST /api/tasks/{id}/scope
# (db/task_scope.go addScopeInternal switch): company, root_domain, subdomain,
# ip, cidr, icp, keyword.
SCOPE_ROOT_DOMAIN = "root_domain"
SCOPE_SUBDOMAIN = "subdomain"
SCOPE_IP = "ip"
SCOPE_CIDR = "cidr"

GOAL_MIN_LEN = 80  # server/goal_gate.go goalMinLen


def normalize_host(host: str) -> str:
    """Strip scheme, path, port, and a leading wildcard label from a host."""
    h = host.strip()
    if "://" in h:
        h = h.split("://", 1)[1]
    # Preserve CIDR notation — the mask is not a URL path.
    if is_cidr(h):
        return str(ipaddress.ip_network(h, strict=False)).lower()
    h = h.split("/", 1)[0]
    if h.startswith("*."):
        h = h[2:]
    # strip a :port for hostnames (but not for bracketed IPv6)
    if h.count(":") == 1 and not h.startswith("["):
        h = h.split(":", 1)[0]
    return h.strip().rstrip(".").lower()


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def scope_kind_for(hit: dict[str, Any]) -> tuple[str, str]:
    """Return (kind, value) for the tightest operator scope row.

    - IP / CIDR -> ip / cidr
    - wildcard_namespace hit -> root_domain (the namespace root)
    - a normal host -> subdomain (pins exactly that FQDN, the narrowest option)
    """
    host = normalize_host(str(hit.get("host", "")))
    if is_cidr(host):
        return SCOPE_CIDR, host
    if is_ip(host):
        return SCOPE_IP, host
    if str(hit.get("type", "")) == "wildcard_namespace":
        return SCOPE_ROOT_DOMAIN, host
    return SCOPE_SUBDOMAIN, host


def target_url(hit: dict[str, Any]) -> str:
    """A concrete URL to embed in the goal so the goal gate's URL check passes."""
    host = normalize_host(str(hit.get("host", "")))
    if is_ip(host) or is_cidr(host):
        # CIDR can't be a URL authority; use the network address.
        if is_cidr(host):
            host = str(ipaddress.ip_network(host, strict=False).network_address)
        return f"http://{host}/"
    return f"https://{host}/"


def _rule_to_row(kind: str, pattern: str) -> tuple[str, str] | None:
    """Map a Radar scope rule (kind exact/suffix/glob, pattern) to an ARTEX scope row.

    suffix/glob -> root_domain (the whole root + subdomains are in scope);
    exact -> subdomain (only that host); IP/CIDR -> ip/cidr.
    """
    p = (pattern or "").strip().lower()
    if not p:
        return None
    if p.startswith("*."):
        p = p[2:]
    if is_cidr(p):
        return (SCOPE_CIDR, p)
    if is_ip(p):
        return (SCOPE_IP, p)
    if (kind or "").lower() == "exact":
        return (SCOPE_SUBDOMAIN, p)
    return (SCOPE_ROOT_DOMAIN, p)


def root_scope_row(hit: dict[str, Any]) -> tuple[str, str]:
    """Scope row for 'root' mode: the in-scope rule the host matched under
    (hit.matched_rule), falling back to the single host if absent."""
    mr = hit.get("matched_rule") or {}
    return _rule_to_row(mr.get("kind", ""), mr.get("pattern", "")) or scope_kind_for(hit)


def program_scope_rows(rules_in: list) -> list[tuple[str, str]]:
    """Scope rows for 'program' mode: every in-scope rule, de-duplicated."""
    out: list[tuple[str, str]] = []
    seen = set()
    for r in rules_in or []:
        row = _rule_to_row(r.get("kind", ""), r.get("pattern", ""))
        if row and row not in seen:
            seen.add(row)
            out.append(row)
    return out


def scope_summary(rows: list[tuple[str, str]]) -> str:
    """Human display of scope rows: root_domain -> *.x, others -> value."""
    parts = [f"*.{v}" if k == SCOPE_ROOT_DOMAIN else v for k, v in rows]
    return ", ".join(parts)


SCOPED_GOAL = (
    "Authorized offensive bug-bounty engagement on program {program}. You are a "
    "senior exploitation specialist, not an auditor — hunt for HIGH and CRITICAL "
    "impact vulnerabilities and prove them with a working proof of concept. Your "
    "entry point is {url}, but it is a starting point, not your boundary: pivot "
    "aggressively across the in-scope assets ({scope}) and chain issues across hosts "
    "wherever it leads to greater impact. "
    "PRIORITIZE your effort on high-severity classes: authentication and "
    "authorization bypass, broken access control, IDOR/BOLA, SSRF, remote code and "
    "command/code injection, SQL/NoSQL injection, SSTI, insecure deserialization, "
    "account takeover, exposed secrets/credentials/tokens/API keys, exposed "
    "admin/internal interfaces, sensitive data exposure, and business-logic abuse — "
    "favour real demonstrable impact over breadth. "
    "DO NOT burn budget on low-severity hygiene: skip TLS/SSL version and cipher "
    "checks, certificate expiry or hostname mismatches, missing or weak security "
    "headers (HSTS/CSP/X-Frame-Options), cookie flags, clickjacking, banner or "
    "version disclosure, verbose errors, rate-limiting, and open redirects with no "
    "real impact — note any such observation in one line at most, never deep-dive or "
    "re-check it, and move on. "
    "Be ruthless and efficient: go straight for the highest-value attack surface "
    "(APIs, auth flows, admin and dashboard panels, file upload, payment, object "
    "references); do not exhaustively enumerate every subdomain or run broad "
    "port/transport matrices. Chase a promising lead all the way to a working "
    "exploit instead of sampling many shallow checks. "
    "Stay strictly within scope — you must NOT send any request to a host outside "
    "this scope{excl}. For every real finding, capture a minimal reproducible proof "
    "of impact, then keep hunting until your high-value leads are genuinely exhausted."
)


def build_scoped_goal(hit: dict[str, Any], program: str,
                      rows: list[tuple[str, str]], exclusions: list[str]) -> str:
    """Goal for root/program mode: entry host + chain-within-scope + exclusions."""
    scope = scope_summary(rows) or normalize_host(str(hit.get("host", "")))
    excl = ""
    ex = [e for e in (exclusions or []) if e][:25]
    if ex:
        excl = ("; the following are explicitly OUT of scope and must never be "
                "touched: " + ", ".join(ex))
        if len(exclusions) > 25:
            excl += f", and {len(exclusions) - 25} more"
    goal = SCOPED_GOAL.format(program=program, url=target_url(hit), scope=scope, excl=excl)
    if len(goal) < GOAL_MIN_LEN:  # defensive; should never trigger
        goal += f" Restrict all activity to {target_url(hit)} and the listed scope only."
    return goal


def excl_under_root(pattern: str, root: str) -> bool:
    """True if an exclusion pattern falls under a scoped root domain."""
    p = (pattern or "").strip().lower().lstrip("*.")
    return bool(p) and (p == root or p.endswith("." + root))


def build_goal(hit: dict[str, Any], template: str) -> str:
    """Render the goal and guarantee it satisfies ARTEX's goal gate.

    The gate requires length >= 80 AND a URL/host/IP/path in the text. The
    template already embeds {url}; we pad defensively if a short template was
    supplied so a valid request is never rejected as too short.
    """
    program = str(hit.get("program_name") or hit.get("program_id") or "unknown program")
    url = target_url(hit)
    goal = template.format(url=url, program=program, host=normalize_host(str(hit.get("host", ""))))
    if len(goal) < GOAL_MIN_LEN:
        pad = (
            f" Restrict all activity to {url} only; record minimal evidence and "
            f"then stop without touching any other asset."
        )
        goal = (goal + pad)
    return goal
