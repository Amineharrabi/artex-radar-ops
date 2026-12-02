"""Unit tests for the auto-approve gate (offline, no network).

`auto_approve_ok` is the pure predicate that decides whether a pending item may
be dispatched unattended; the RoE and I/O steps live in `auto_approve_pending`.
"""
from artex_radar_glue.config import Config
from artex_radar_glue.dispatcher import auto_approve_ok
from artex_radar_glue.store import STATUS_PENDING, PendingItem


def _cfg(**kw) -> Config:
    c = Config.load(env_file=None)
    c.auto_approve = True
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def _item(**kw) -> PendingItem:
    base = dict(
        hit_id="a" * 32, host="api.example.com", hit_type="host",
        program_id="hackerone:example", program_name="Example", program_url="",
        platform="hackerone", score=50, novelty="new", detected_at=1.0,
        cert_domains=[], status=STATUS_PENDING, artex_task_id=None, note=None,
        decided_by=None, created_at=1.0, decided_at=None, dispatched_at=None,
        resolve_status="public", resolve_ips=["1.2.3.4"], resolve_checked_at=1.0,
        resolve_attempts=1,
    )
    base.update(kw)
    return PendingItem(**base)


def test_public_in_scope_item_passes():
    assert auto_approve_ok(_cfg(), _item()) is True


def test_non_public_blocked_when_required():
    assert auto_approve_ok(_cfg(), _item(resolve_status="private")) is False
    assert auto_approve_ok(_cfg(), _item(resolve_status="unresolved")) is False
    assert auto_approve_ok(_cfg(), _item(resolve_status=None)) is False


def test_non_public_allowed_when_not_required():
    cfg = _cfg(auto_approve_require_public=False)
    assert auto_approve_ok(cfg, _item(resolve_status="unresolved")) is True


def test_score_floor():
    cfg = _cfg(auto_approve_min_score=50)
    assert auto_approve_ok(cfg, _item(score=50)) is True
    assert auto_approve_ok(cfg, _item(score=49)) is False


def test_only_pending_items():
    for st in ("approved", "dispatched", "rejected", "failed"):
        assert auto_approve_ok(_cfg(), _item(status=st)) is False


def test_program_allowlist():
    cfg = _cfg(auto_approve_programs=["hackerone:allowed"])
    assert auto_approve_ok(cfg, _item(program_id="hackerone:allowed")) is True
    assert auto_approve_ok(cfg, _item(program_id="hackerone:example")) is False


def test_empty_allowlist_permits_any_program():
    cfg = _cfg(auto_approve_programs=[])
    assert auto_approve_ok(cfg, _item(program_id="hackerone:anything")) is True
