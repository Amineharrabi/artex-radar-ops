"""Client for Bounty Radar's hunter API (poll mode) + webhook signature check.

Integration decision: we POLL `GET /api/v1/hits`, we do not receive webhooks.
Radar's outbound webhooks are per-watchlist and SSRF-blocked against private
destinations, which would force relaxing that protection for a cloud-internal
consumer. Polling with an X-API-Key needs no inbound endpoint and no SSRF
exception. The human gate means push latency is irrelevant.

Verified against bounty-radar-full:
  - GET /api/v1/hits   header X-API-Key: br_<prefix>_<secret>
    query: min_score, platform, program_id, novelty, since (ISO-8601), q,
           type, cursor, limit (<=200)
    returns {items: [...], next_cursor: str|None, limit: int}
  - POST /api/v1/hunters  -> {api_key: "br_..."} (returned once)
  - Signature (generic webhook): X-BountyRadar-Signature: sha256=HMAC-SHA256(secret, body)
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

import httpx


class RadarError(RuntimeError):
    pass


class RadarClient:
    def __init__(self, base_url: str, api_key: str, *, timeout: int = 30,
                 verify: bool = True):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._c = httpx.Client(
            timeout=timeout, verify=verify, follow_redirects=False,
            headers={"X-API-Key": api_key, "Accept": "application/json"},
        )

    def close(self) -> None:
        self._c.close()

    def __enter__(self) -> "RadarClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def health(self) -> dict[str, Any]:
        r = self._c.get(f"{self.base_url}/api/v1/health")
        r.raise_for_status()
        return r.json()

    def iter_hits(
        self,
        *,
        min_score: Optional[int] = None,
        novelty: Optional[str] = None,
        platforms: Optional[list[str]] = None,
        program_ids: Optional[list[str]] = None,
        since: Optional[float] = None,
        limit: int = 200,
        max_pages: int = 50,
    ) -> Iterator[dict[str, Any]]:
        """Yield hit objects newest-first, following cursor pagination.

        `since` is an epoch float (we convert to the ISO-8601 the API expects).
        Radar applies one platform/program_id value per request, so when several
        are configured we query each and merge; de-dup is the store's job.
        """
        plat_variants = platforms or [None]
        prog_variants = program_ids or [None]
        since_iso = None
        if since:
            since_iso = datetime.fromtimestamp(since, tz=timezone.utc).isoformat()

        for platform in plat_variants:
            for program_id in prog_variants:
                cursor: Optional[str] = None
                for _ in range(max_pages):
                    params: dict[str, Any] = {"limit": min(limit, 200)}
                    if min_score is not None:
                        params["min_score"] = min_score
                    if novelty:
                        params["novelty"] = novelty
                    if platform:
                        params["platform"] = platform
                    if program_id:
                        params["program_id"] = program_id
                    if since_iso:
                        params["since"] = since_iso
                    if cursor:
                        params["cursor"] = cursor
                    try:
                        r = self._c.get(f"{self.base_url}/api/v1/hits", params=params)
                    except httpx.HTTPError as e:
                        raise RadarError(f"radar request failed: {e}") from e
                    if r.status_code == 401:
                        raise RadarError("radar rejected the API key (401)")
                    if r.status_code == 429:
                        retry = r.headers.get("Retry-After", "?")
                        raise RadarError(f"radar rate limit (429); retry after {retry}s")
                    r.raise_for_status()
                    body = r.json()
                    items = body.get("items", [])
                    for it in items:
                        yield it
                    cursor = body.get("next_cursor")
                    if not cursor or not items:
                        break

    def get_program(self, program_id: str) -> dict[str, Any]:
        """GET /api/v1/programs/{pid} -> program with rules_in / rules_out lists."""
        r = self._c.get(f"{self.base_url}/api/v1/programs/{program_id}")
        r.raise_for_status()
        return r.json()

    def program_is_paid(self, program_id: str) -> bool:
        """Cached: does this program pay a bounty? VDP/no-bounty -> False.

        Caches the decision per program_id for the client's lifetime (a daemon
        reuses one client across polls, so a program is fetched once, not per hit).
        Fails OPEN to paid on any fetch error — never silently drop on a blip.
        A poller restart refreshes the cache if a program later starts paying.
        """
        from .programs import program_is_paid as _is_paid
        cache = getattr(self, "_paid_cache", None)
        if cache is None:
            cache = self._paid_cache = {}
        if program_id not in cache:
            try:
                cache[program_id] = _is_paid(self.get_program(program_id))
            except Exception:
                return True  # transient error -> treat as paid, don't cache
        return cache[program_id]

    def register_hunter(self, name: str, email: str = "") -> dict[str, Any]:
        """POST /api/v1/hunters — returns the key ONCE. Operator-run helper.

        The API model is HunterIn{handle, email?} with extra='forbid', so the
        field is `handle` and a blank email must be omitted (it is pattern-checked).
        """
        payload: dict[str, Any] = {"handle": name}
        if email:
            payload["email"] = email
        r = self._c.post(f"{self.base_url}/api/v1/hunters", json=payload)
        r.raise_for_status()
        return r.json()


def verify_webhook_signature(secret: str, raw_body: bytes, header_value: str) -> bool:
    """Constant-time check of X-BountyRadar-Signature (generic format).

    Provided for completeness / an optional webhook receiver; the poller does
    not use it. Header form: 'sha256=<hex>'.
    """
    if not header_value or "=" not in header_value:
        return False
    algo, _, sig = header_value.partition("=")
    if algo != "sha256":
        return False
    expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig.strip())
