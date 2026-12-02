from artex_radar_glue.targeting import (GOAL_MIN_LEN, build_goal, is_cidr,
                                        is_ip, normalize_host, scope_kind_for,
                                        target_url)


def test_normalize_host_strips_scheme_path_wildcard_port():
    assert normalize_host("https://API.Acme.com:443/login") == "api.acme.com"
    assert normalize_host("*.acme.com") == "acme.com"
    assert normalize_host("acme.com.") == "acme.com"


def test_scope_kind_host_is_subdomain():
    kind, value = scope_kind_for({"host": "api.acme.com", "type": "host"})
    assert kind == "subdomain"
    assert value == "api.acme.com"


def test_scope_kind_wildcard_is_root_domain():
    kind, value = scope_kind_for({"host": "acme.com", "type": "wildcard_namespace"})
    assert kind == "root_domain"
    assert value == "acme.com"


def test_scope_kind_ip_and_cidr():
    assert scope_kind_for({"host": "203.0.113.7", "type": "host"}) == ("ip", "203.0.113.7")
    assert scope_kind_for({"host": "203.0.113.0/24", "type": "host"}) == ("cidr", "203.0.113.0/24")


def test_is_ip_cidr():
    assert is_ip("203.0.113.7")
    assert not is_ip("acme.com")
    assert is_cidr("10.0.0.0/8")
    assert not is_cidr("10.0.0.1")


def test_target_url_scheme():
    assert target_url({"host": "api.acme.com"}) == "https://api.acme.com/"
    assert target_url({"host": "203.0.113.7"}) == "http://203.0.113.7/"
    # CIDR collapses to the network address, still a usable URL authority
    assert target_url({"host": "203.0.113.0/24"}) == "http://203.0.113.0/"


def test_build_goal_satisfies_gate():
    hit = {"host": "api.acme.com", "type": "host", "program_name": "Acme BBP"}
    tmpl = "Assess {url} for program {program}."
    goal = build_goal(hit, tmpl)
    assert len(goal) >= GOAL_MIN_LEN
    assert "https://api.acme.com/" in goal


def test_build_goal_pads_short_template():
    # A deliberately tiny template must still be padded past the gate minimum.
    hit = {"host": "x.io", "type": "host"}
    goal = build_goal(hit, "{url}")
    assert len(goal) >= GOAL_MIN_LEN
    assert "https://x.io/" in goal
