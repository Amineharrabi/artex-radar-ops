"""Unit tests for the sandbox reaper + capacity-gate pure helpers (offline).

The I/O parts (docker shell-outs, ARTEX query) are not exercised here; what is
pinned is the decision logic: which networks are reapable, and how the in-flight
cap throttles per-poll dispatch.
"""
from artex_radar_glue.dispatcher import inflight_cap
from artex_radar_glue.maintenance import (REAPABLE_STATUSES, TASK_NET_PREFIX,
                                          sandbox_nets_to_reap)


# --- sandbox_nets_to_reap -------------------------------------------------- #
def test_reaps_only_matching_prefix_and_reapable_id():
    nets = ["artex-task-1", "artex-task-2", "bridge", "host", "my-task-3"]
    reapable = {"1", "2", "3"}
    assert sandbox_nets_to_reap(nets, reapable) == ["artex-task-1", "artex-task-2"]


def test_running_task_network_is_protected():
    nets = ["artex-task-1", "artex-task-2"]
    reapable = {"2"}  # task 1 is running -> not in the reapable set
    assert sandbox_nets_to_reap(nets, reapable) == ["artex-task-2"]


def test_no_reapable_ids_reaps_nothing():
    assert sandbox_nets_to_reap(["artex-task-1", "artex-task-2"], set()) == []


def test_empty_network_list():
    assert sandbox_nets_to_reap([], {"1", "2"}) == []


def test_custom_prefix():
    nets = ["x-9", "artex-task-9"]
    assert sandbox_nets_to_reap(nets, {"9"}, prefix="x-") == ["x-9"]


def test_prefix_constant_and_statuses():
    assert TASK_NET_PREFIX == "artex-task-"
    # terminal + idle states are reapable; a running task's are not
    for s in ("paused", "done", "failed", "timeout", "stopped", "canceled"):
        assert s in REAPABLE_STATUSES
    assert "running" not in REAPABLE_STATUSES
    assert "created" not in REAPABLE_STATUSES


# --- inflight_cap (capacity gate) ----------------------------------------- #
def test_inflight_cap_uncapped_returns_per_poll():
    assert inflight_cap(0, 99, 3) == 3          # max_inflight<=0 disables the gate


def test_inflight_cap_headroom_limits_batch():
    assert inflight_cap(4, 0, 3) == 3           # 4 free, but per-poll caps at 3
    assert inflight_cap(4, 2, 3) == 2           # only 2 slots free
    assert inflight_cap(4, 3, 3) == 1


def test_inflight_cap_at_or_over_capacity_returns_zero():
    assert inflight_cap(4, 4, 3) == 0
    assert inflight_cap(4, 7, 3) == 0           # never negative
