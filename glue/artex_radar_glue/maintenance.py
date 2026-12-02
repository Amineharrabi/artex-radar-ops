"""Reclaim leaked ARTEX task sandboxes (Docker networks + containers).

ARTEX creates a per-task Docker network plus worker/proxy containers, but does
NOT tear them down when a task reaches a terminal state or is paused. They keep
running, so networks accumulate until Docker's address pool is exhausted ("all
predefined address pools have been fully subnetted") — after which NEW tasks can
no longer create a sandbox and get paused ~30s into creation.

Until ARTEX cleans up its own sandboxes (the proper upstream fix, in
sandbox/docker.go), this reaper removes the network + containers of any task that
is not actively running. It is safe: a paused task's sandbox is recreated by
ARTEX on resume. Run it on the ARTEX host (it shells out to `docker`), typically
on a short cron, and via `glue reap`.
"""
from __future__ import annotations

import subprocess
from typing import Callable, Iterable

from .artex_client import ArtexClient
from .config import Config

TASK_NET_PREFIX = "artex-task-"

# Statuses whose sandbox is safe to reclaim (terminal or idle). A task that is
# NOT in a recognised reapable state (running/created/unknown) is protected.
REAPABLE_STATUSES = frozenset({
    "paused", "timeout", "done", "failed", "rejected",
    "cancelled", "canceled", "error", "stopped",
})


def sandbox_nets_to_reap(task_nets: Iterable[str], reapable_ids: set[str],
                         prefix: str = TASK_NET_PREFIX) -> list[str]:
    """Pure: which task networks to reap, given the reapable task-id set."""
    out = []
    for n in task_nets:
        if n.startswith(prefix) and n[len(prefix):] in reapable_ids:
            out.append(n)
    return out


def _sh(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()


def reap_sandboxes(cfg: Config, *, dry_run: bool = False,
                   log: Callable[..., None] = lambda *_a: None) -> list[str]:
    """Remove the Docker sandbox (network + containers) of every non-running task.

    A network whose task id ARTEX no longer knows (404) is treated as orphaned and
    reaped. Returns the networks reaped (or that would be, under dry_run).
    """
    nets = [n for n in _sh(["docker", "network", "ls", "--format", "{{.Name}}"]).split()
            if n.startswith(TASK_NET_PREFIX)]
    if not nets:
        return []
    with ArtexClient(cfg.artex_base_url, cfg.artex_username, cfg.artex_password,
                     timeout=cfg.http_timeout, verify=cfg.artex_verify_tls) as a:
        a.login()
        known = {str(t.get("id")): str(t.get("status", "")).lower() for t in a.list_tasks()}
    reapable_ids = set()
    for n in nets:
        tid = n[len(TASK_NET_PREFIX):]
        st = known.get(tid)
        if st is None or st in REAPABLE_STATUSES:  # unknown (404) or terminal/idle
            reapable_ids.add(tid)
    targets = sandbox_nets_to_reap(nets, reapable_ids)
    reaped: list[str] = []
    for net in targets:
        if dry_run:
            log(f"[reap:DRY] would remove {net}")
            reaped.append(net)
            continue
        for c in _sh(["docker", "network", "inspect", net, "--format",
                      "{{range .Containers}}{{.Name}} {{end}}"]).split():
            subprocess.run(["docker", "rm", "-f", c], capture_output=True)
        r = subprocess.run(["docker", "network", "rm", net], capture_output=True, text=True)
        if r.returncode == 0:
            reaped.append(net)
            log(f"[reap] removed {net}")
        else:
            log(f"[reap] FAILED {net}: {r.stderr.strip()[:80]}")
    return reaped
