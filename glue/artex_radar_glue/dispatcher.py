"""Dispatcher: turn an APPROVED pending item into a scoped ARTEX task.

Scope breadth is chosen per task (cfg.scope_mode, overridable at approve):
    host    - pin only the discovered host (tightest, cheapest).
    root    - the in-scope root the host matched under (hit.matched_rule); covers
              cross-subdomain bugs. Default.
    program - the program's full in-scope set from Radar; covers SSRF / cross-
              property chains. Exclusions are honored in the goal text.

Called only after the operator confirms (policy reviewed, automation permitted).
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Optional

from .artex_client import ArtexClient
from .config import Config
from .creds import CredentialStore, auth_directive, build_credentials
from .radar_client import RadarClient
from .store import (STATUS_APPROVED, STATUS_DISPATCHED, STATUS_FAILED,
                    STATUS_PENDING, PendingItem, Store)
from .targeting import (build_goal, build_scoped_goal, excl_under_root,
                        program_scope_rows, root_scope_row, scope_kind_for,
                        scope_summary)


@dataclass
class ScopePlan:
    mode: str
    rows: list[tuple[str, str]]
    exclusions: list[str]
    goal: str

    @property
    def summary(self) -> str:
        return scope_summary(self.rows)


@dataclass
class DispatchResult:
    task_id: str
    plan: ScopePlan


def compliance_suffix(cfg: Config, hit: dict) -> str:
    """Rules-of-engagement traffic-tagging instruction, by platform.

    Bugcrowd REQUIRES an X-Bug-Bounty header or it blocks you and invalidates
    submissions; HackerOne wants the handle in the UA. The agent reads this from
    the goal and adds it to every request (ARTEX has no way to force an arbitrary
    header on HTTPS at the proxy, so it must be an explicit, mandatory instruction).
    """
    platform = str(hit.get("platform", "")).lower()
    if platform == "bugcrowd" and cfg.bugcrowd_handle:
        h = cfg.bugcrowd_handle
        return (f" RULES OF ENGAGEMENT (mandatory): add the HTTP header "
                f"'X-Bug-Bounty: {h}' to EVERY request you send to the target — every "
                f"curl (-H 'X-Bug-Bounty: {h}'), every http tool, every fetch. Untagged "
                f"traffic is blocked and invalidates submissions; never send a target "
                f"request without this header.")
    if platform == "hackerone" and cfg.hackerone_handle:
        return (f" RULES OF ENGAGEMENT (mandatory): identify all target traffic as yours "
                f"— include your handle '{cfg.hackerone_handle}' in the User-Agent on every "
                f"request, plus any program-required identification header.")
    if cfg.researcher_handle:
        return (f" RULES OF ENGAGEMENT: identify all target traffic with your handle "
                f"'{cfg.researcher_handle}' (User-Agent and any required header) on every "
                f"request.")
    return ""


def plan_scope(cfg: Config, hit: dict, mode: str,
               radar: Optional[RadarClient] = None) -> ScopePlan:
    """Resolve the scope rows, exclusions and goal for a hit under `mode`.

    For root/program a RadarClient is used to fetch the program's rules (for the
    exclusion list and, in program mode, the full in-scope set). If it can't be
    fetched, we degrade gracefully to the host's matched root.
    """
    program = str(hit.get("program_name") or hit.get("program_id") or "unknown program")
    if mode == "host":
        goal = build_goal(hit, cfg.goal_template) + compliance_suffix(cfg, hit)
        return ScopePlan("host", [scope_kind_for(hit)], [], goal)

    rules_in: list = []
    rules_out: list = []
    if radar is not None and hit.get("program_id"):
        try:
            prog = radar.get_program(str(hit["program_id"]))
            rules_in = prog.get("rules_in") or []
            rules_out = prog.get("rules_out") or []
        except Exception:
            rules_in, rules_out = [], []

    if mode == "program":
        rows = program_scope_rows(rules_in) or [root_scope_row(hit)]
        exclusions = [str(r.get("pattern", "")) for r in rules_out if r.get("pattern")]
    else:  # root (default)
        rows = [root_scope_row(hit)]
        root_val = rows[0][1]
        exclusions = [str(r["pattern"]) for r in rules_out
                      if r.get("pattern") and excl_under_root(str(r["pattern"]), root_val)]

    goal = build_scoped_goal(hit, program, rows, exclusions) + compliance_suffix(cfg, hit)
    return ScopePlan(mode, rows, exclusions, goal)


def resolve_profile_ids(cfg: Config, artex: ArtexClient) -> list[int]:
    """Which ARTEX LLM profile(s) to attach: explicit ids > profile by name >
    create from the Kimi key > [] (ARTEX default profile)."""
    if cfg.llm_profile_ids:
        return [int(x) for x in cfg.llm_profile_ids]
    if cfg.llm_profile_name:
        pid = artex.find_profile_id(cfg.llm_profile_name)
        if pid is not None:
            return [pid]
        if cfg.kimi_api_key:
            return [artex.create_kimi_profile(
                name=cfg.llm_profile_name, base_url=cfg.kimi_base_url,
                model=cfg.kimi_model, api_key=cfg.kimi_api_key,
                thinking_type=cfg.kimi_thinking_type,
                reasoning_effort=cfg.kimi_reasoning_effort,
                context_window_k=cfg.kimi_context_window_k,
                max_tokens=cfg.kimi_max_tokens)]
    return []


def load_cred_store(cfg: Config) -> Optional[CredentialStore]:
    """The authenticated-hunting credential store, or None when auth is off."""
    if not cfg.auth_enabled:
        return None
    return CredentialStore.load(cfg.auth_store_path)


def dispatch(cfg: Config, store: Store, artex: ArtexClient, item: PendingItem,
             plan: ScopePlan, *, decided_by: str = "operator",
             cred_store: Optional[CredentialStore] = None) -> DispatchResult:
    hit = _hit_from_item(store, item)
    profile_ids = resolve_profile_ids(cfg, artex)
    # Authenticated hunting: attach test accounts (provided + self-register stubs)
    # and tell the agent, in the goal, to actually work the logged-in surface.
    if cred_store is None:
        cred_store = load_cred_store(cfg)
    credentials = build_credentials(cfg, cred_store, hit)
    goal = plan.goal + auth_directive(
        credentials, program_url=str(hit.get("program_url") or ""),
        policy_check=cfg.auth_policy_check)
    try:
        task = artex.create_task(hit, goal=goal, llm_profile_ids=profile_ids,
                                 llm_rotate=False, target_gate=cfg.target_gate,
                                 timeout_seconds=cfg.task_timeout_seconds,
                                 credentials=credentials)
        task_id = str(task.get("id"))
        if not task_id or task_id == "None":
            raise RuntimeError(f"ARTEX returned no task id: {json.dumps(task)[:200]}")
        artex.add_scope_rows(
            task_id, plan.rows,
            reason=f"radar hit {item.hit_id} ({plan.mode} scope); operator-approved")
    except Exception as e:
        store.set_status(item.hit_id, STATUS_FAILED, note=str(e)[:500],
                         decided_by=decided_by)
        raise
    store.set_status(item.hit_id, STATUS_DISPATCHED, task_id=task_id,
                     decided_by=decided_by)
    return DispatchResult(task_id=task_id, plan=plan)


def inflight_cap(max_inflight: int, active: int, max_per_poll: int) -> int:
    """How many to dispatch this pass given an in-flight cap (0 = uncapped).

    Keeps the number of concurrently-running ARTEX tasks (each holds a Docker
    sandbox) at or below max_inflight so one box's address pool is never flooded.
    """
    if max_inflight <= 0:
        return max_per_poll
    return max(0, min(max_per_poll, max_inflight - active))


def auto_approve_ok(cfg: Config, item: PendingItem) -> bool:
    """Non-RoE gate for unattended dispatch (pure, no I/O). All must hold.

    The RoE check needs the raw hit, so it is applied separately in
    `auto_approve_pending`; this predicate is what the unit tests pin.
    """
    if item.status != STATUS_PENDING:
        return False
    if cfg.auto_approve_require_public and item.resolve_status != "public":
        return False
    if item.score < cfg.auto_approve_min_score:
        return False
    # Expected-value gate: when a floor is set, only dispatch hosts a cheap recon
    # probe found worthwhile. A not-yet-probed host (ev_score is None) waits — it is
    # probed on the next poll — rather than being dispatched blind.
    if cfg.auto_approve_min_ev > 0:
        if item.ev_score is None or item.ev_score < cfg.auto_approve_min_ev:
            return False
    if cfg.auto_approve_programs and item.program_id not in cfg.auto_approve_programs:
        return False
    return True


def auto_approve_pending(cfg: Config, store: Store, artex: ArtexClient,
                         radar: Optional[RadarClient] = None, *,
                         log=lambda *_a: None) -> list[DispatchResult]:
    """Dispatch the newest qualifying pending items with NO human gate.

    Returns the DispatchResults actually created. Honors the per-poll cap, the
    RoE requirement (skip platforms whose traffic cannot be tagged) and dry_run
    (log only). Each dispatch failure is isolated — the item is marked 'failed'
    inside dispatch() and the loop continues, so one bad host never stalls the
    rest, and a 'failed' item is never retried automatically (operator inspects).
    """
    if not cfg.auto_approve:
        return []
    # Capacity gate: never keep more than max_inflight ARTEX tasks running at once
    # (each holds a Docker sandbox; a single box's address pool is finite). The
    # backlog waits safely in the pending queue, not as paused ARTEX tasks.
    cap = cfg.auto_approve_max_per_poll
    if cfg.auto_approve_max_inflight > 0:
        try:
            active = artex.active_task_count()
        except Exception as e:  # can't read capacity -> don't dispatch blind
            log(f"[auto] capacity check failed ({str(e)[:80]}); skipping this pass")
            return []
        cap = inflight_cap(cfg.auto_approve_max_inflight, active, cfg.auto_approve_max_per_poll)
        if cap <= 0:
            log(f"[auto] at capacity ({active}/{cfg.auto_approve_max_inflight} in flight); none dispatched")
            return []
    mode = cfg.auto_approve_scope or cfg.scope_mode
    picked: list[PendingItem] = []
    # Newest first (matches the queue's default sort); cap the batch.
    for it in store.list(status=STATUS_PENDING, limit=1_000_000, sort="date"):
        if not auto_approve_ok(cfg, it):
            continue
        if cfg.auto_approve_require_roe and not compliance_suffix(cfg, _hit_from_item(store, it)):
            continue
        # Defense in depth: never dispatch a VDP/no-bounty program, even if one
        # slipped into the queue before the ingest filter (prune clears those).
        if (cfg.require_paid and radar is not None and it.program_id
                and not radar.program_is_paid(it.program_id)):
            continue
        picked.append(it)
        if len(picked) >= cap:
            break

    if cfg.dry_run:
        for it in picked:
            log(f"[auto:DRY] would dispatch {it.host} (score {it.score}, {it.platform})")
        return []

    results: list[DispatchResult] = []
    cred_store = load_cred_store(cfg)  # load once; reused for every dispatch this pass
    for it in picked:
        try:
            hit = _hit_from_item(store, it)
            plan = plan_scope(cfg, hit, mode, radar=radar)
            store.set_status(it.hit_id, STATUS_APPROVED, decided_by="auto")
            res = dispatch(cfg, store, artex, it, plan, decided_by="auto",
                           cred_store=cred_store)
            results.append(res)
            log(f"[auto] {it.host} -> ARTEX task {res.task_id} [{plan.mode}] {plan.summary}")
        except Exception as e:  # isolate: dispatch() already marked it 'failed'
            log(f"[auto] FAILED {it.host}: {str(e)[:160]}")
    return results


def _hit_from_item(store: Store, item: PendingItem) -> dict:
    row = store.conn.execute(
        "SELECT raw FROM pending WHERE hit_id=?", (item.hit_id,)
    ).fetchone()
    if row and row["raw"]:
        try:
            return json.loads(row["raw"])
        except Exception:
            pass
    return {
        "id": item.hit_id, "host": item.host, "type": item.hit_type,
        "program_id": item.program_id, "program_name": item.program_name,
        "program_url": item.program_url, "platform": item.platform,
        "score": item.score, "novelty": item.novelty,
    }
