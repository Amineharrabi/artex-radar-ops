from artex_radar_glue.resolve import (STATUS_PRIVATE, STATUS_PUBLIC,
                                      STATUS_UNRESOLVED, _classify_ips,
                                      _ip_is_public, looks_internal,
                                      resolve_host)


def test_ip_is_public():
    assert _ip_is_public("8.8.8.8")
    assert not _ip_is_public("10.0.0.1")
    assert not _ip_is_public("192.168.1.5")
    assert not _ip_is_public("127.0.0.1")
    assert not _ip_is_public("169.254.1.1")
    assert not _ip_is_public("::1")
    assert not _ip_is_public("not-an-ip")


def test_classify_ips():
    assert _classify_ips([]) == STATUS_UNRESOLVED
    assert _classify_ips(["10.0.0.1"]) == STATUS_PRIVATE
    assert _classify_ips(["10.0.0.1", "8.8.8.8"]) == STATUS_PUBLIC  # any public wins


def test_resolve_ip_and_cidr_offline():
    # IP / CIDR hosts are classified without any DNS lookup.
    assert resolve_host("8.8.8.8") == (STATUS_PUBLIC, ["8.8.8.8"])
    assert resolve_host("10.1.2.3")[0] == STATUS_PRIVATE
    assert resolve_host("10.0.0.0/24")[0] == STATUS_PRIVATE
    assert resolve_host("8.8.8.0/24")[0] == STATUS_PUBLIC


def test_looks_internal():
    assert looks_internal("agentgateway.misc.internal.api.openai.org")
    assert looks_internal("host.corp.example.com")
    assert not looks_internal("api.acme.com")
    assert not looks_internal("semantic-layer.dev-tim.dev.dbt.com")
