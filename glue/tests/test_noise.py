from artex_radar_glue.noise import is_noise


def test_uuid_tenant_host_is_noise():
    assert is_noise("ae910d82-12fb-4cec-ad91-75a162a49b72.unifi-hosting.ui.com")


def test_ec2_instance_hosts_are_noise():
    assert is_noise("ipv4-i-0d4135b230d25d419-use002-dev.vocga.nflxvideo.net")
    assert is_noise("ipv6-i-082dd4015243a1298-use002-dev.vocga.nflxvideo.net")
    assert is_noise("ipv6-only-i-08bc57d0739a2a008-use002-dev.vocga.nflxvideo.net")


def test_real_hosts_are_not_noise():
    assert not is_noise("data-staging.shopify.io")
    assert not is_noise("semantic-layer.dev-tim.dev.dbt.com")
    assert not is_noise("www-elastic-co-pr-4096.app.elstc.co")
    assert not is_noise("api.acme.com")
    assert not is_noise("ipv6echo.trip.com")            # named endpoint, not an instance id
    assert not is_noise("admin.example.com")


def test_extra_patterns():
    assert is_noise("preview-x.pages.dev", extra_patterns=[r"\.pages\.dev$"])
    assert not is_noise("app.pages.dev", extra_patterns=[r"[("])  # bad regex ignored
