from artex_radar_glue.config import Config, _strip_env_value


def test_strip_env_value_inline_comment():
    # The bug: a trailing comment became part of the value, turning a truthy
    # flag into a non-truthy string and silently disabling it.
    assert _strip_env_value("true          # no charity work") == "true"
    assert _strip_env_value("true\t# tab-prefixed comment") == "true"
    assert _strip_env_value("true") == "true"
    # A '#' with no preceding whitespace is part of the value (URLs, keys).
    assert _strip_env_value("http://h/p#frag") == "http://h/p#frag"
    assert _strip_env_value("br_abc#def") == "br_abc#def"
    # Quoted values keep everything inside the quotes, '#' included.
    assert _strip_env_value('"sekret#1 # not a comment"') == "sekret#1 # not a comment"
    assert _strip_env_value("'val'") == "val"


def test_dotenv_inline_comment_keeps_flag_truthy(tmp_path):
    env = tmp_path / ".env"
    env.write_text(
        "GLUE_REQUIRE_PAID=true          # no charity work\n"
        "GLUE_RADAR_BASE_URL=https://radar.test/\n",
        encoding="utf-8",
    )
    import os
    for k in ("GLUE_REQUIRE_PAID", "GLUE_RADAR_BASE_URL"):
        os.environ.pop(k, None)
    try:
        cfg = Config.load(env_file=str(env))
        assert cfg.require_paid is True
        assert cfg.radar_base_url == "https://radar.test"
    finally:
        for k in ("GLUE_REQUIRE_PAID", "GLUE_RADAR_BASE_URL"):
            os.environ.pop(k, None)


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("GLUE_RADAR_BASE_URL", "https://radar.test/")
    monkeypatch.setenv("GLUE_RADAR_MIN_SCORE", "55")
    monkeypatch.setenv("GLUE_RADAR_PLATFORMS", "hackerone, bugcrowd")
    monkeypatch.setenv("GLUE_KIMI_THINKING_TYPE", "enabled")
    cfg = Config.load(env_file=None)
    assert cfg.radar_base_url == "https://radar.test"   # trailing slash stripped
    assert cfg.radar_min_score == 55
    assert cfg.radar_platforms == ["hackerone", "bugcrowd"]
    assert cfg.kimi_thinking_type == "enabled"


def test_defaults_overseas_endpoint():
    cfg = Config.load(env_file=None)
    assert cfg.kimi_base_url == "https://api.kimi.ai/coding/"
    assert cfg.kimi_model == "k3.1-pro"
    assert cfg.artex_username == "ARTEX"


def test_require_radar_raises_when_missing(monkeypatch):
    monkeypatch.delenv("GLUE_RADAR_BASE_URL", raising=False)
    monkeypatch.delenv("GLUE_RADAR_API_KEY", raising=False)
    cfg = Config.load(env_file=None)
    cfg.radar_base_url = ""
    cfg.radar_api_key = ""
    try:
        cfg.require_radar()
        assert False, "expected SystemExit"
    except SystemExit:
        pass
