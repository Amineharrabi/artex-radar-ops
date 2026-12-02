"""Poller: pull new in-scope hosts from Radar into the local pending queue.

Never contacts ARTEX. Its only job is discovery -> queue. Everything that can
touch a target happens later, behind the operator's `approve`.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from .config import Config
from .noise import is_noise
from .radar_client import RadarClient
from .resolve import resolve_many
from .store import Store, to_epoch

_WATERMARK_KEY = "radar_watermark_detected_at"
_OVERLAP_SECONDS = 300  # re-scan a 5-min window; store dedups by hit id
_DEFAULT_BACKFILL_HOURS = 48  # first run only; matches Radar's novelty window


@dataclass
class PollResult:
    scanned: int
    new: int
    watermark: float
    resolved: dict = field(default_factory=dict)
    dropped_noise: int = 0


def resolve_pending(cfg: Config, store: Store) -> dict[str, int]:
    """(Re)resolve pending hosts that need it; record status per item.

    Returns a count per status for this pass. Never rejects — a host that does
    not resolve is just flagged and re-checked until it ages out of the window.
    """
    if not cfg.resolve_enabled:
        return {}
    cutoff = time.time() - cfg.resolve_recheck_hours * 3600
    items = store.items_needing_resolution(cutoff, limit=cfg.resolve_batch)
    if not items:
        return {}
    host_to_ids: dict[str, list[str]] = {}
    for hit_id, host, _hit_type in items:
        host_to_ids.setdefault(host, []).append(hit_id)
    results = resolve_many(host_to_ids.keys(), timeout=cfg.resolve_timeout,
                           workers=cfg.resolve_workers)
    counts: dict[str, int] = {}
    for host, (status, ips) in results.items():
        for hit_id in host_to_ids.get(host, []):
            store.set_resolution(hit_id, status, ips)
            counts[status] = counts.get(status, 0) + 1
    return counts


def _backfill_hours() -> float:
    try:
        return float(os.environ.get("GLUE_RADAR_BACKFILL_HOURS", "") or _DEFAULT_BACKFILL_HOURS)
    except ValueError:
        return _DEFAULT_BACKFILL_HOURS


def poll_once(cfg: Config, store: Store, radar: RadarClient) -> PollResult:
    wm_raw = store.get_state(_WATERMARK_KEY)
    if wm_raw is None:
        since = time.time() - _backfill_hours() * 3600
    else:
        since = max(0.0, float(wm_raw) - _OVERLAP_SECONDS)

    scanned = 0
    new = 0
    dropped = 0
    max_seen = float(wm_raw) if wm_raw else 0.0
    for hit in radar.iter_hits(
        min_score=cfg.radar_min_score,
        novelty=cfg.radar_novelty or None,
        platforms=cfg.radar_platforms or None,
        program_ids=cfg.radar_program_ids or None,
        since=since,
        limit=cfg.radar_page_limit,
    ):
        scanned += 1
        detected = to_epoch(hit.get("detected_at"))
        max_seen = max(max_seen, detected)
        if cfg.drop_noise and is_noise(hit.get("host", ""), cfg.noise_extra_patterns):
            dropped += 1
            continue
        if store.upsert_hit(hit):
            new += 1

    if max_seen > 0:
        store.set_state(_WATERMARK_KEY, repr(max_seen))
    resolved = {}
    try:
        resolved = resolve_pending(cfg, store)
    except Exception:
        pass
    return PollResult(scanned=scanned, new=new, watermark=max_seen,
                      resolved=resolved, dropped_noise=dropped)


def run_forever(cfg: Config, store: Store, radar: RadarClient, *, log=print) -> None:
    log(f"[poller] polling {cfg.radar_base_url} every {cfg.radar_poll_interval}s "
        f"(min_score={cfg.radar_min_score}, novelty={cfg.radar_novelty or 'any'})")
    while True:
        try:
            res = poll_once(cfg, store, radar)
            if res.new or res.resolved or res.dropped_noise:
                parts = []
                if res.new:
                    parts.append(f"+{res.new} new (scanned {res.scanned})")
                if res.dropped_noise:
                    parts.append(f"dropped {res.dropped_noise} noise")
                if res.resolved:
                    parts.append("resolved " + ", ".join(
                        f"{k}={v}" for k, v in sorted(res.resolved.items())))
                log("[poller] " + "; ".join(parts))
        except Exception as e:  # keep the daemon alive across transient errors
            log(f"[poller] error: {e}")
        time.sleep(cfg.radar_poll_interval)
