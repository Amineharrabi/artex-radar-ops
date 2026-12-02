from artex_radar_glue.config import Config
from artex_radar_glue.dispatcher import compliance_suffix


def _cfg(**kw) -> Config:
    c = Config.load(env_file=None)
    c.bugcrowd_handle = c.hackerone_handle = c.researcher_handle = ""
    for k, v in kw.items():
        setattr(c, k, v)
    return c


def test_bugcrowd_header():
    s = compliance_suffix(_cfg(bugcrowd_handle="amine"), {"platform": "bugcrowd"})
    assert "X-Bug-Bounty: amine" in s
    assert "every request" in s.lower()


def test_hackerone_ua():
    s = compliance_suffix(_cfg(hackerone_handle="amine_h1"), {"platform": "hackerone"})
    assert "amine_h1" in s and "User-Agent" in s


def test_no_handle_no_suffix():
    assert compliance_suffix(_cfg(), {"platform": "bugcrowd"}) == ""


def test_generic_fallback_for_other_platforms():
    s = compliance_suffix(_cfg(researcher_handle="amine"), {"platform": "intigriti"})
    assert "amine" in s
