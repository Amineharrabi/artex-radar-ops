"""Unit tests for EV scoring (pure) and the EV auto-approve gate (offline)."""
from artex_radar_glue.config import Config
from artex_radar_glue.dispatcher import auto_approve_ok
from artex_radar_glue.ev import score_ev
from artex_radar_glue.store import STATUS_PENDING, PendingItem


def _sig(**kw):
    base = dict(host="h", reachable=True, scheme="https", status=200, title="",
                server="", powered_by="", redirected_offhost=False,
                has_login=False, has_api=False, has_admin=False, tech=[],
                waf=False, exposed=[], paths_seen=[], error="")
    base.update(kw)
    return base


def test_unreachable_scores_zero():
    s, reasons = score_ev(_sig(reachable=False, error="unreachable"))
    assert s == 0 and "unreachable" in reasons[0].lower()


def test_offhost_redirect_is_low():
    s, _ = score_ev(_sig(redirected_offhost=True))
    assert s <= 10


def test_login_surface_is_high():
    s, reasons = score_ev(_sig(has_login=True))
    assert s >= 35
    assert any("auth" in r.lower() or "login" in r.lower() for r in reasons)


def test_api_surface_is_high():
    s, _ = score_ev(_sig(has_api=True))
    assert s >= 35


def test_exposed_git_dominates():
    s, reasons = score_ev(_sig(exposed=[".git"]))
    assert s >= 40
    assert any(".git" in r for r in reasons)


def test_parked_200_is_low():
    s, _ = score_ev(_sig(status=200))  # alive but nothing interesting
    assert s <= 15


def test_rich_app_clamps_at_100():
    s, _ = score_ev(_sig(has_login=True, has_api=True, has_admin=True,
                         exposed=[".git", ".env"], tech=["gitlab", "nginx"]))
    assert s == 100


def test_waf_penalty_applies():
    base, _ = score_ev(_sig(has_api=True))
    waffed, _ = score_ev(_sig(has_api=True, waf=True))
    assert waffed == base - 5


# --- the EV auto-approve gate -------------------------------------------------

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


def test_ev_gate_off_by_default_ignores_ev():
    # min_ev=0 -> gate disabled; even an unprobed item passes
    assert auto_approve_ok(_cfg(), _item(ev_score=None)) is True
    assert auto_approve_ok(_cfg(), _item(ev_score=0)) is True


def test_ev_gate_blocks_low_and_unprobed():
    cfg = _cfg(auto_approve_min_ev=40)
    assert auto_approve_ok(cfg, _item(ev_score=10)) is False   # below floor
    assert auto_approve_ok(cfg, _item(ev_score=None)) is False  # not probed -> wait
    assert auto_approve_ok(cfg, _item(ev_score=40)) is True     # at floor
    assert auto_approve_ok(cfg, _item(ev_score=80)) is True
