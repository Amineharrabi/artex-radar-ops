import hashlib
import hmac

from artex_radar_glue.radar_client import verify_webhook_signature


def test_signature_valid_and_invalid():
    secret = "s3cr3t"
    body = b'{"event":"hit","data":{"host":"x"}}'
    good = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_webhook_signature(secret, body, good) is True
    assert verify_webhook_signature(secret, body, "sha256=deadbeef") is False
    assert verify_webhook_signature(secret, body, "") is False
    assert verify_webhook_signature(secret, body, "md5=abc") is False
    # tamper with the body -> fails
    assert verify_webhook_signature(secret, body + b"x", good) is False
