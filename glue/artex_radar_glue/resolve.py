"""DNS resolution + classification for queued hosts.

A failed resolve is a signal, not a verdict (see the project rationale): a fresh
host can get its cert before DNS is wired, so unresolved hosts are re-checked for
a window rather than discarded. Classification:
    public      resolves to at least one public IP  -> testable now
    private     resolves only to private/reserved IPs -> not externally reachable
    unresolved  NXDOMAIN / no records / lookup failed -> hold + re-check
"""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

from .targeting import is_cidr, is_ip, normalize_host

STATUS_PUBLIC = "public"
STATUS_PRIVATE = "private"
STATUS_UNRESOLVED = "unresolved"


def _ip_is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local
                or a.is_reserved or a.is_multicast or a.is_unspecified)


def _classify_ips(ips: list[str]) -> str:
    if not ips:
        return STATUS_UNRESOLVED
    return STATUS_PUBLIC if any(_ip_is_public(ip) for ip in ips) else STATUS_PRIVATE


def resolve_host(host: str) -> tuple[str, list[str]]:
    """Resolve one host to (status, ips). May block on the system resolver.

    IP and CIDR hosts are classified directly without a DNS lookup.
    """
    h = normalize_host(host)
    if is_cidr(h):
        net = ipaddress.ip_network(h, strict=False)
        return (_classify_ips([str(net.network_address)]), [h])
    if is_ip(h):
        return (_classify_ips([h]), [h])
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
        ips = sorted({i[4][0] for i in infos})
    except socket.gaierror:
        return (STATUS_UNRESOLVED, [])
    except Exception:
        return (STATUS_UNRESOLVED, [])
    return (_classify_ips(ips), ips)


def resolve_many(hosts: Iterable[str], *, timeout: float = 5.0,
                 workers: int = 12) -> dict[str, tuple[str, list[str]]]:
    """Resolve many hosts concurrently. A per-host timeout bounds slow lookups;
    a host that times out this round is reported unresolved (and re-checked later).
    """
    hosts = list(dict.fromkeys(hosts))  # de-dup, preserve order
    out: dict[str, tuple[str, list[str]]] = {}
    if not hosts:
        return out
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(hosts)))) as ex:
        futs = {ex.submit(resolve_host, h): h for h in hosts}
        for fut in as_completed(futs):
            h = futs[fut]
            try:
                out[h] = fut.result(timeout=timeout)
            except Exception:
                out[h] = (STATUS_UNRESOLVED, [])
    # Any host whose future never completed in time.
    for h in hosts:
        out.setdefault(h, (STATUS_UNRESOLVED, []))
    return out


# Advisory only: names that look like internal infrastructure. Not used to
# auto-reject (the operator decides), just to hint in the UI.
_INTERNAL_MARKERS = ("internal", "corp", "intranet", "mgmt", "vpn", "localhost")


def looks_internal(host: str) -> bool:
    labels = normalize_host(host).split(".")
    return any(m in labels for m in _INTERNAL_MARKERS)
