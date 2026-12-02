"""Detect per-tenant / per-instance hosts that are CT noise, not real targets.

These are hostnames minted automatically per customer or per cloud instance — a
certificate is issued for each, so they flood the CT firehose, but none is a
named app/API/admin surface worth a pentest task, and many are someone else's
live instance (out of scope to touch). Two confirmed classes:

  - UUID tenant subdomains:  <uuid>.unifi-hosting.ui.com
  - EC2-style instance hosts: ipv4-i-0d4135b230d25d419-...nflxvideo.net

Extensible via GLUE_NOISE_PATTERNS (comma-separated regexes).
"""
from __future__ import annotations

import re
from typing import Iterable

from .targeting import normalize_host

# A hostname label that is a UUID (8-4-4-4-12 hex), as the leftmost or any label.
_UUID = re.compile(
    r"(?:^|\.)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\.|$)")
# An AWS EC2 instance id embedded in a label: i-<8+ hex> (e.g. ipv4-i-0d4135b...).
_EC2 = re.compile(r"(?:^|[.\-])i-[0-9a-f]{8,}(?:[.\-]|$)")

_BUILTIN = (_UUID, _EC2)


def is_noise(host: str, extra_patterns: Iterable[str] = ()) -> bool:
    h = normalize_host(str(host or ""))
    if not h:
        return False
    for rx in _BUILTIN:
        if rx.search(h):
            return True
    for pat in extra_patterns:
        try:
            if re.search(pat, h):
                return True
        except re.error:
            continue
    return False
