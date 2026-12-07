"""Poller: pull new in-scope hosts from Radar into the local pending queue.

Its core job is discovery -> queue; everything that can touch a target happens
later, behind the operator's `approve`. The ONE exception is opt-in auto-approve
(cfg.auto_approve, OFF by default): when enabled, run_forever runs an unattended
dispatch pass after each poll (see dispatcher.auto_approve_pending). With the flag
off the poller never contacts ARTEX.
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from .artex_client import ArtexClient
from .config import Config
from .dispatcher import auto_approve_pending
from .ev import score_ev
from .noise import is_noise
from .radar_client import RadarClient
from .recon import identity_headers, probe_host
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
    dropped_free: int = 0
    ev: dict = field(default_factory=dict)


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


def ev_pending(cfg: Config, store: Store) -> dict[str, int]:
    """Probe publicly-resolvable pending hosts and record an EV score per item.

    This is the one glue stage that contacts a target (a few RoE-tagged GETs). It
    only touches hosts that already resolve public, skips any whose platform has no
    RoE identity (no untagged traffic), and never raises per host. Returns a small
    summary: {"scored": N, "skipped": M, "high": H} where high = EV>=50.
    """
    if not cfg.ev_enabled:
        return {}
    items = store.items_needing_ev(max_attempts=cfg.ev_max_attempts, limit=cfg.ev_batch)
    if not items:
        return {}
    paths = cfg.ev_paths or None
    scored = skipped = high = 0
    for hit_id, host, platform in items:
        identity = identity_headers(cfg, platform)
        if identity is None:  # RoE: never send untagged traffic to a target
            store.bump_ev_attempt(hit_id)
            skipped += 1
            continue
        try:
            sig = probe_host(host, identity=identity, paths=paths, timeout=cfg.ev_timeout)
            score, reasons = score_ev(sig)
            store.set_ev(hit_id, score, reasons, sig)
            scored += 1
            if score >= 50:
                high += 1
        except Exception:
            store.bump_ev_attempt(hit_id)
    out = {"scored": scored}
    if skipped:
        out["skipped"] = skipped
    if high:
        out["high"] = high
    return out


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
    dropped_free = 0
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
        # No charity work: drop hits from VDP / no-bounty programs at ingest so
        # they never enter the queue (cached per program_id, fails open to paid).
        pid = hit.get("program_id")
        if cfg.require_paid and pid and not radar.program_is_paid(str(pid)):
            dropped_free += 1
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
    ev = {}
    try:
        ev = ev_pending(cfg, store)
    except Exception:
        pass
    return PollResult(scanned=scanned, new=new, watermark=max_seen,
                      resolved=resolved, dropped_noise=dropped, dropped_free=dropped_free,
                      ev=ev)


def _auto_approve_pass(cfg: Config, store: Store, radar: RadarClient, log) -> None:
    """One unattended dispatch pass (opt-in). A fresh ARTEX client per pass keeps
    the JWT valid over a long-running daemon; any error is logged, never fatal."""
    cfg.require_artex()
    with ArtexClient(cfg.artex_base_url, cfg.artex_username, cfg.artex_password,
                     timeout=cfg.http_timeout, verify=cfg.artex_verify_tls) as a:
        done = auto_approve_pending(cfg, store, a, radar, log=log)
    if done:
        log(f"[poller] auto-approved + dispatched {len(done)} host(s)")


def run_forever(cfg: Config, store: Store, radar: RadarClient, *, log=print) -> None:
    auto = " auto-approve=ON" if cfg.auto_approve else ""
    log(f"[poller] polling {cfg.radar_base_url} every {cfg.radar_poll_interval}s "
        f"(min_score={cfg.radar_min_score}, novelty={cfg.radar_novelty or 'any'}){auto}")
    if cfg.auto_approve:
        log(f"[poller] auto-approve: public-only={cfg.auto_approve_require_public}, "
            f"min_score={cfg.auto_approve_min_score}, roe_required={cfg.auto_approve_require_roe}, "
            f"max/poll={cfg.auto_approve_max_per_poll}, "
            f"scope={cfg.auto_approve_scope or cfg.scope_mode}, "
            f"programs={cfg.auto_approve_programs or 'ALL'}")
    while True:
        try:
            res = poll_once(cfg, store, radar)
            if res.new or res.resolved or res.dropped_noise or res.dropped_free or res.ev:
                parts = []
                if res.new:
                    parts.append(f"+{res.new} new (scanned {res.scanned})")
                if res.dropped_noise:
                    parts.append(f"dropped {res.dropped_noise} noise")
                if res.dropped_free:
                    parts.append(f"dropped {res.dropped_free} free/VDP")
                if res.resolved:
                    parts.append("resolved " + ", ".join(
                        f"{k}={v}" for k, v in sorted(res.resolved.items())))
                if res.ev:
                    parts.append("ev " + ", ".join(
                        f"{k}={v}" for k, v in sorted(res.ev.items())))
                log("[poller] " + "; ".join(parts))
            if cfg.auto_approve:
                _auto_approve_pass(cfg, store, radar, log)
        except Exception as e:  # keep the daemon alive across transient errors
            log(f"[poller] error: {e}")
        time.sleep(cfg.radar_poll_interval)
