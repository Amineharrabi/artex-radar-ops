"""Unit tests for authenticated-hunting credentials: store, builder, directive."""
import itertools

from artex_radar_glue.config import Config
from artex_radar_glue.creds import (CredentialStore, auth_directive,
                                     build_credentials)


def _cfg(**kw) -> Config:
    c = Config.load(env_file=None)
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def _tokens(*vals):
    it = iter(vals)
    return lambda: next(it)


def _hit(**kw):
    base = dict(program_id="hackerone:example", host="app.example.com")
    base.update(kw)
    return base


# --- store round-trip --------------------------------------------------------

def test_store_add_list_and_persist(tmp_path):
    path = tmp_path / "credentials.json"
    cs = CredentialStore.load(path)
    cs.add_account("h1:acme", domain="app.acme.com", username="a@test",
                   password="pw", note="account A")
    cs.save()
    # file is 0600 on POSIX; at least it must reload identically
    again = CredentialStore.load(path)
    accts = again.accounts_for("h1:acme")
    assert len(accts) == 1
    assert accts[0]["username"] == "a@test"
    assert accts[0]["password"] == "pw"


def test_store_skips_accounts_without_username(tmp_path):
    cs = CredentialStore(tmp_path / "c.json")
    cs.add_account("p", domain="d", username="", password="x")  # unusable
    assert cs.accounts_for("p") == []


def test_mode_defaults_to_both_when_accounts_present(tmp_path):
    cs = CredentialStore(tmp_path / "c.json")
    cs.add_account("p", domain="d", username="u", password="pw")
    assert cs.mode_for("p", default="self_register") == "both"
    cs.set_mode("p", "provided")
    assert cs.mode_for("p", default="self_register") == "provided"


# --- builder -----------------------------------------------------------------

def test_build_self_registers_when_no_accounts():
    cfg = _cfg(auth_accounts=2, auth_self_register=True)
    creds = build_credentials(cfg, None, _hit(), token_fn=_tokens("aaa", "bbb"))
    assert len(creds) == 2
    assert all(c["password"] == "" for c in creds)             # self-register stubs
    assert all(c["domain"] == "app.example.com" for c in creds)
    assert {c["username"] for c in creds} == {"radar-aaa", "radar-bbb"}


def test_build_email_domain_makes_aliases():
    cfg = _cfg(auth_accounts=1, auth_email_domain="mailbox.test")
    creds = build_credentials(cfg, None, _hit(), token_fn=_tokens("zzz"))
    assert creds[0]["username"] == "radar-zzz@mailbox.test"


def test_build_both_tops_up_provided_to_target(tmp_path):
    cs = CredentialStore(tmp_path / "c.json")
    cs.add_account("hackerone:example", domain="app.example.com",
                   username="real@test", password="secret", note="issued")
    cfg = _cfg(auth_accounts=2, auth_self_register=True)
    creds = build_credentials(cfg, cs, _hit(), token_fn=_tokens("ccc"))
    assert len(creds) == 2
    provided = [c for c in creds if c["password"]]
    stubs = [c for c in creds if not c["password"]]
    assert provided[0]["username"] == "real@test"
    assert len(stubs) == 1 and stubs[0]["username"] == "radar-ccc"


def test_build_provided_mode_never_self_registers(tmp_path):
    cs = CredentialStore(tmp_path / "c.json")
    cs.add_account("hackerone:example", domain="app.example.com",
                   username="real@test", password="secret")
    cs.set_mode("hackerone:example", "provided")
    cfg = _cfg(auth_accounts=5, auth_self_register=True)
    creds = build_credentials(cfg, cs, _hit())
    assert len(creds) == 1 and creds[0]["password"] == "secret"


def test_build_disabled_returns_empty():
    creds = build_credentials(_cfg(auth_enabled=False), None, _hit())
    assert creds == []


def test_build_self_register_stub_reuses_provided_domain(tmp_path):
    cs = CredentialStore(tmp_path / "c.json")
    cs.add_account("hackerone:example", domain="portal.example.com",
                   username="u@test", password="pw")
    cfg = _cfg(auth_accounts=2, auth_self_register=True)
    creds = build_credentials(cfg, cs, _hit(), token_fn=_tokens("ddd"))
    stub = [c for c in creds if not c["password"]][0]
    assert stub["domain"] == "portal.example.com"  # not the hit host


# --- directive ---------------------------------------------------------------

def test_directive_empty_for_no_creds():
    assert auth_directive([]) == ""


def test_directive_mentions_provided_and_self_register():
    creds = [
        {"domain": "d", "username": "u", "password": "pw", "note": ""},
        {"domain": "d", "username": "radar-x", "password": "", "note": ""},
    ]
    d = auth_directive(creds, program_url="https://hackerone.com/acme")
    assert "list_task_credentials" in d
    assert "save_task_credential" in d       # self-register path recorded back
    assert "access-control" in d.lower() or "access control" in d.lower()
    assert "escalation" in d.lower()
    # Q2: policy-first + the program url, and the email-verification tool
    assert "https://hackerone.com/acme" in d
    assert "check_registration_email" in d


def test_directive_policy_check_can_be_disabled():
    creds = [{"domain": "d", "username": "radar-x", "password": "", "note": ""}]
    d = auth_directive(creds, program_url="https://x/y", policy_check=False)
    assert "program policy" not in d.lower()
    assert "check_registration_email" in d  # verification clause still present


# --- email-address strategies ------------------------------------------------

def test_gmail_dots_are_unique_and_plus_free():
    cfg = _cfg(auth_accounts=3, auth_email_strategy="gmail-dots",
               auth_email_base="radarbot")
    creds = build_credentials(cfg, None, _hit())
    addrs = [c["username"] for c in creds]
    assert len(set(addrs)) == 3                       # distinct
    assert all(a.endswith("@gmail.com") for a in addrs)
    assert all("+" not in a for a in addrs)           # no plus-addressing
    # all collapse to the same mailbox when dots are removed
    assert {a.split("@")[0].replace(".", "") for a in addrs} == {"radarbot"}


def test_catchall_is_default_strategy():
    cfg = _cfg(auth_accounts=1, auth_email_domain="box.test")
    creds = build_credentials(cfg, None, _hit(), token_fn=_tokens("aa"))
    assert creds[0]["username"] == "radar-aa@box.test"
