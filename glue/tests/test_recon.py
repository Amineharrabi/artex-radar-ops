"""Unit tests for recon: RoE identity, path classification, and a mocked probe."""
import httpx

from artex_radar_glue.config import Config
from artex_radar_glue.recon import identity_headers, probe_host


def _cfg(**kw) -> Config:
    c = Config.load(env_file=None)
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def test_identity_bugcrowd_header_and_ua():
    h = identity_headers(_cfg(bugcrowd_handle="hrissa"), "bugcrowd")
    assert h["X-Bug-Bounty"] == "hrissa"
    assert "hrissa" in h["User-Agent"]


def test_identity_hackerone_ua_only():
    h = identity_headers(_cfg(hackerone_handle="hrissa"), "hackerone")
    assert "X-Bug-Bounty" not in h
    assert "hrissa" in h["User-Agent"]


def test_identity_none_without_handle():
    # no handle for this platform and no generic researcher handle -> skip probe
    assert identity_headers(_cfg(), "hackerone") is None


def test_identity_generic_fallback():
    h = identity_headers(_cfg(researcher_handle="amine"), "yeswehack")
    assert "amine" in h["User-Agent"]


def _router(responses):
    """Build a MockTransport that answers by URL path."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path or "/"
        status, headers, body = responses.get(path, (404, {}, ""))
        return httpx.Response(status, headers=headers, text=body)
    return httpx.MockTransport(handler)


def test_probe_detects_login_api_and_exposed_git():
    responses = {
        "/": (200, {"content-type": "text/html", "x-powered-by": "Express"},
              "<html><head><title>Login - Acme</title></head>"
              "<body><form><input type=\"password\"></form>"
              "<link href=\"/wp-content/themes/x.css\"></body></html>"),
        "/api": (401, {"content-type": "application/json"}, '{"error":"unauthorized"}'),
        "/.git/HEAD": (200, {"content-type": "text/plain"}, "ref: refs/heads/main\n"),
        "/robots.txt": (200, {"content-type": "text/plain"}, "User-agent: *\nDisallow: /admin\n"),
    }
    sig = probe_host("acme.test", identity={"User-Agent": "x"},
                     paths=["/api", "/.git/HEAD", "/robots.txt"],
                     transport=_router(responses))
    assert sig["reachable"] is True
    assert sig["status"] == 200
    assert sig["has_login"] is True
    assert sig["has_api"] is True
    assert ".git" in sig["exposed"]
    # tracked CVE-rich stacks are detected; generic servers (nginx/apache) are not
    assert "wordpress" in sig["tech"]
    assert "express" in sig["tech"]
    assert "Login" in sig["title"]


def test_probe_offhost_redirect_flagged():
    responses = {"/": (302, {"location": "https://marketing.other.com/"}, "")}
    sig = probe_host("parked.test", identity={"User-Agent": "x"}, paths=[],
                     transport=_router(responses))
    assert sig["reachable"] is True
    assert sig["redirected_offhost"] is True


def test_probe_unreachable_is_graceful():
    def boom(request):
        raise httpx.ConnectError("no route")
    sig = probe_host("dead.test", identity={"User-Agent": "x"}, paths=[],
                     transport=httpx.MockTransport(boom))
    assert sig["reachable"] is False
    assert sig["error"] == "unreachable"


def test_probe_soft404_does_not_flag_api():
    # an app that returns 200 HTML for everything should NOT be read as having an API
    responses = {
        "/": (200, {"content-type": "text/html"}, "<html><body>home</body></html>"),
        "/api": (200, {"content-type": "text/html"}, "<html><body>not found</body></html>"),
    }
    sig = probe_host("spa.test", identity={"User-Agent": "x"}, paths=["/api"],
                     transport=_router(responses))
    assert sig["has_api"] is False
