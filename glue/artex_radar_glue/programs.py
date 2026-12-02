"""Program-economics helpers: tell a paying program from a VDP ("free bounty").

Radar's program DTO (GET /api/v1/programs/{id}) carries `offers_bounty` (bool)
and `max_bounty` (int|null). A Vulnerability Disclosure Program pays nothing —
`offers_bounty=false`, `max_bounty=null` — and we don't do charity work, so those
are dropped at ingest (cfg.require_paid). The classification is a PURE function of
the DTO so it is trivially unit-tested; the caching HTTP wrapper lives on
RadarClient.

Policy on uncertainty (fail-OPEN to paid): if the DTO is empty/unfetchable or
carries neither field, we KEEP it — better to queue a maybe-paid host than to
silently drop a real paying program on a transient fetch error. Only a program we
can POSITIVELY read as non-paying is treated as free.
"""
from __future__ import annotations

from typing import Any


def _positive_number(v: Any) -> bool:
    try:
        return v is not None and float(v) > 0
    except (TypeError, ValueError):
        return False


def program_is_paid(program: dict[str, Any] | None) -> bool:
    """True if the program pays money (or we can't prove it doesn't)."""
    if not program:
        return True  # unknown -> fail open (don't silently drop a paying program)
    if _positive_number(program.get("max_bounty")):
        return True
    ob = program.get("offers_bounty")
    if ob is None:
        return True  # field absent -> unknown -> keep
    return bool(ob)


def program_is_free(program: dict[str, Any] | None) -> bool:
    """True only when the program is POSITIVELY a no-bounty VDP."""
    return not program_is_paid(program)
