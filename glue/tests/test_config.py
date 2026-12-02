from artex_radar_glue.config import Config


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
