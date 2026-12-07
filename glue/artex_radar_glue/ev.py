"""Deterministic expected-value scoring from a recon.probe_host() signals dict.

No LLM, no network — pure function of the probe signals. The score (0-100) and
its reasons answer one question: is this host worth spending an expensive
autonomous hunt on? A real app with a login, an API, an admin surface, or exposed
secrets scores high; a parked page, an off-host redirect, or a dead host scores
low. The reasons mirror Radar's score_reasons so `glue show` can explain WHY.

EV is a budgeting signal, not a finding. It is intentionally generous about
"interesting" and conservative about "dead", so a cautious MIN_EV gate drops the
obviously-worthless hosts without starving genuine targets.
"""
from __future__ import annotations

from typing import Any

# weight, reason-label. Tuned so a login OR an API alone clears a sensible gate
# (~35-40), exposed secrets dominate, and a parked/dead host lands near zero.
_EXPOSED_WEIGHTS = {
    ".git": (35, "exposed .git repository"),
    ".env": (35, "exposed .env file"),
    "spring-actuator": (25, "exposed Spring actuator"),
    "api-spec": (15, "public OpenAPI/Swagger spec"),
    "security.txt": (3, "security.txt present"),
}


def score_ev(sig: dict[str, Any]) -> tuple[int, list[str]]:
    """Return (ev_score 0-100, reasons[])."""
    reasons: list[str] = []

    if sig.get("error") == "unreachable" or not sig.get("reachable"):
        return 0, ["unreachable (no HTTP response)"]

    status = sig.get("status") or 0
    if sig.get("redirected_offhost"):
        # the host itself serves nothing — it bounces to another site
        return 5, ["redirects off-host (parked/marketing); little own surface"]

    score = 0
    # Alive and app-like. 2xx/401/403 means something is actually served here.
    if status in (200, 201, 204) or status in (401, 403):
        score += 10
        reasons.append(f"serves content (HTTP {status})")
    elif status in (301, 302, 303, 307, 308):
        score += 4
        reasons.append(f"on-host redirect (HTTP {status})")
    elif status >= 500:
        score += 6
        reasons.append(f"server error surface (HTTP {status})")
    else:
        score += 2
        reasons.append(f"responds (HTTP {status})")

    if sig.get("has_login"):
        score += 25
        reasons.append("authentication surface (login/SSO) — authed testing possible")
    if sig.get("has_api"):
        score += 25
        reasons.append("API surface (REST/GraphQL/spec)")
    if sig.get("has_admin"):
        score += 20
        reasons.append("admin/management surface")

    for tag in sig.get("exposed", []):
        w, label = _EXPOSED_WEIGHTS.get(tag, (10, f"exposed: {tag}"))
        score += w
        reasons.append(label)

    tech = sig.get("tech") or []
    if tech:
        score += min(15, 5 * len(tech))
        reasons.append("fingerprinted stack: " + ", ".join(tech[:6]))

    title = (sig.get("title") or "").lower()
    if any(k in title for k in ("admin", "dashboard", "internal", "staging",
                                "api", "login", "portal", "console", "panel")):
        score += 5
        reasons.append(f"title signals an app surface: {sig['title'][:48]!r}")

    if sig.get("waf"):
        score -= 5
        reasons.append("WAF/CDN in front (harder, slower) -5")

    score = max(0, min(100, score))
    if not reasons:
        reasons.append("no strong signals")
    return score, reasons
