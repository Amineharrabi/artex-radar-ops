"""Integration test: dispatch() attaches credentials and the auth directive."""
from artex_radar_glue.config import Config
from artex_radar_glue.creds import CredentialStore
from artex_radar_glue.dispatcher import ScopePlan, dispatch
from artex_radar_glue.store import STATUS_DISPATCHED, Store
from artex_radar_glue.targeting import SCOPE_SUBDOMAIN


def _cfg(**kw) -> Config:
    c = Config.load(env_file=None)
    for k, v in kw.items():
        setattr(c, k, v)
    return c


class FakeArtex:
    """Captures what dispatch() sends to create_task / add_scope_rows."""
    def __init__(self):
        self.created = None
        self.scoped = None

    def find_profile_id(self, name):
        return 1  # a resolved profile; skip the kimi-key creation path

    def create_task(self, hit, **kw):
        self.created = kw
        return {"id": "4242"}

    def add_scope_rows(self, task_id, rows, *, reason):
        self.scoped = (task_id, rows, reason)
        return [{"kind": k, "value": v} for k, v in rows]


def _hit():
    return {"id": "h1", "host": "app.example.com", "type": "host",
            "program_id": "hackerone:example", "program_name": "Example",
            "platform": "hackerone", "score": 60, "novelty": "new",
            "detected_at": 1_700_000_000.0, "cert_domains": ["app.example.com"]}


def _seeded_store(tmp_path) -> Store:
    s = Store(str(tmp_path / "t.db"))
    s.upsert_hit(_hit())
    return s


def test_dispatch_attaches_self_register_creds(tmp_path):
    store = _seeded_store(tmp_path)
    try:
        cfg = _cfg(auth_enabled=True, auth_self_register=True, auth_accounts=2)
        artex = FakeArtex()
        item = store.get("h1")
        plan = ScopePlan("host", [(SCOPE_SUBDOMAIN, "app.example.com")], [],
                         "Authorized assessment of https://app.example.com/ " + "x" * 80)
        res = dispatch(cfg, store, artex, item, plan)
        assert res.task_id == "4242"
        creds = artex.created["credentials"]
        assert len(creds) == 2 and all(c["password"] == "" for c in creds)
        assert "AUTHENTICATED TESTING" in artex.created["goal"]
        assert store.get("h1").status == STATUS_DISPATCHED
    finally:
        store.close()


def test_dispatch_uses_provided_accounts(tmp_path):
    store = _seeded_store(tmp_path)
    try:
        cred_path = tmp_path / "credentials.json"
        cs = CredentialStore.load(cred_path)
        cs.add_account("hackerone:example", domain="app.example.com",
                       username="issued@test", password="pw", note="issued")
        cs.set_mode("hackerone:example", "provided")
        cs.save()
        cfg = _cfg(auth_enabled=True, auth_store_path=str(cred_path))
        artex = FakeArtex()
        plan = ScopePlan("host", [(SCOPE_SUBDOMAIN, "app.example.com")], [],
                         "Authorized assessment of https://app.example.com/ " + "x" * 80)
        dispatch(cfg, store, artex, store.get("h1"), plan)
        creds = artex.created["credentials"]
        assert [c["username"] for c in creds] == ["issued@test"]
        assert creds[0]["password"] == "pw"
    finally:
        store.close()


def test_dispatch_no_creds_when_auth_disabled(tmp_path):
    store = _seeded_store(tmp_path)
    try:
        cfg = _cfg(auth_enabled=False)
        artex = FakeArtex()
        plan = ScopePlan("host", [(SCOPE_SUBDOMAIN, "app.example.com")], [],
                         "Authorized assessment of https://app.example.com/ " + "x" * 80)
        dispatch(cfg, store, artex, store.get("h1"), plan)
        # no credentials key sent, and no auth directive appended
        assert "credentials" not in artex.created or not artex.created.get("credentials")
        assert "AUTHENTICATED TESTING" not in artex.created["goal"]
    finally:
        store.close()
