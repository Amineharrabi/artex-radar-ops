from artex_radar_glue.store import (STATUS_DISPATCHED, STATUS_PENDING,
                                    STATUS_REJECTED, Store, to_epoch)


def test_to_epoch_handles_float_and_iso():
    assert to_epoch(1763000000.5) == 1763000000.5
    assert to_epoch("1763000000.5") == 1763000000.5
    # ISO-8601 (REST /hits form) -> a positive epoch, not a crash
    assert to_epoch("2026-12-02T02:15:02.357000+00:00") > 1_700_000_000
    assert to_epoch("2026-12-02T02:15:02Z") > 1_700_000_000
    assert to_epoch(None) == 0.0
    assert to_epoch("") == 0.0
    assert to_epoch("garbage") == 0.0


def _hit(hit_id="a1b2c3d4e5", host="api.acme.com", score=72):
    return {
        "id": hit_id, "host": host, "type": "host",
        "program_id": "hackerone:acme", "program_name": "Acme",
        "program_url": "https://hackerone.com/acme", "platform": "hackerone",
        "score": score, "novelty": "new", "detected_at": 1_700_000_000.5,
        "cert_domains": [host, "www." + host],
    }


def test_upsert_is_idempotent(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        assert s.upsert_hit(_hit()) is True
        assert s.upsert_hit(_hit()) is False  # same id -> not re-inserted
        assert len(s.list(status=STATUS_PENDING)) == 1
    finally:
        s.close()


def test_decision_not_clobbered_by_repoll(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit(_hit())
        s.set_status("a1b2c3d4e5", STATUS_REJECTED, note="out of scope")
        # a later poll re-sees the same hit; must not revert it to pending
        assert s.upsert_hit(_hit()) is False
        assert s.get("a1b2c3d4e5").status == STATUS_REJECTED
    finally:
        s.close()


def test_find_by_short_prefix(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit(_hit())
        assert s.find("a1b2c3d4").hit_id == "a1b2c3d4e5"
    finally:
        s.close()


def test_status_and_task_id(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit(_hit())
        s.set_status("a1b2c3d4e5", STATUS_DISPATCHED, task_id="4242",
                     decided_by="amine")
        it = s.get("a1b2c3d4e5")
        assert it.status == STATUS_DISPATCHED
        assert it.artex_task_id == "4242"
        assert it.decided_by == "amine"
        assert it.dispatched_at is not None
    finally:
        s.close()


def test_resolution_tracking_and_recheck(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit(_hit())
        # never-checked -> needs resolution
        assert len(s.items_needing_resolution(recheck_cutoff=0)) == 1
        s.set_resolution("a1b2c3d4e5", "unresolved", [])
        it = s.get("a1b2c3d4e5")
        assert it.resolve_status == "unresolved"
        assert it.resolve_attempts == 1
        # still not public and inside window -> still re-checked
        assert len(s.items_needing_resolution(recheck_cutoff=0)) == 1
        # becomes public -> settled, no longer re-checked
        s.set_resolution("a1b2c3d4e5", "public", ["93.184.216.34"])
        assert s.get("a1b2c3d4e5").resolve_status == "public"
        assert len(s.items_needing_resolution(recheck_cutoff=0)) == 0
    finally:
        s.close()


def test_delete_and_prune(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit(_hit("aaa1", "a.com"))
        s.upsert_hit(_hit("bbb2", "b.com"))
        s.upsert_hit(_hit("ccc3", "c.com"))
        s.set_status("bbb2", STATUS_DISPATCHED, task_id="9")
        s.set_status("ccc3", STATUS_REJECTED)
        # single delete
        assert s.delete("aaa1") is True
        assert s.get("aaa1") is None
        # prune decided (dispatched+rejected) keeps pending
        removed = s.delete_by_status([STATUS_DISPATCHED, STATUS_REJECTED])
        assert removed == 2
        assert s.counts() == {}  # nothing left (all 3 gone)
    finally:
        s.close()


def test_list_sort_date_vs_score(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        s.upsert_hit({**_hit("oldhigh", "a.com", 90), "detected_at": 1000.0})
        s.upsert_hit({**_hit("newlow", "b.com", 30), "detected_at": 2000.0})
        assert [i.hit_id for i in s.list(sort="date")][0] == "newlow"    # newest first
        assert [i.hit_id for i in s.list(sort="score")][0] == "oldhigh"  # highest first
    finally:
        s.close()


def test_watermark_roundtrip(tmp_path):
    s = Store(str(tmp_path / "t.db"))
    try:
        assert s.get_state("wm") is None
        s.set_state("wm", "1700000000.5")
        assert s.get_state("wm") == "1700000000.5"
    finally:
        s.close()
