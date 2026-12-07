"""Command-line interface - the operator's control surface and approval gate.

    glue doctor                 check Radar + ARTEX connectivity
    glue radar-register --name  create a Radar hunter API key (printed once)
    glue artex-setup [--test]   create/verify the Kimi LLM profile in ARTEX
    glue poll [--once]          pull new in-scope hosts into the pending queue
    glue list [--status S]      show queued items (default: pending)
    glue show <id>              full detail for one item (optional; approve shows it too)
    glue approve <id> [--yes]   review inline + y/N, then dispatch to ARTEX (--yes skips the prompt)
    glue auto-approve [--limit] dispatch qualifying PUBLIC candidates now, no prompt (see GLUE_AUTO_APPROVE_*)
    glue reap [--dry-run]       reclaim leaked Docker sandboxes of non-running ARTEX tasks
    glue reject <id> [--note]   decline a host
    glue status <id>            ARTEX task status + findings for a dispatched item
    glue creds <list|add|...>   manage authenticated-hunting test accounts
    glue delete <id>            remove one item from the queue
    glue prune [--noise|--free] remove decided items; --noise drops queued noise; --free drops VDP/no-bounty programs
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from typing import Optional

from .artex_client import ArtexClient
from .config import Config
from .creds import CredentialStore, build_credentials
from .dispatcher import (_hit_from_item, auto_approve_pending, compliance_suffix,
                         dispatch, plan_scope, resolve_profile_ids)
from .maintenance import reap_sandboxes
from .noise import is_noise
from .poller import ev_pending, poll_once, resolve_pending, run_forever
from .radar_client import RadarClient
from .resolve import looks_internal
from .store import (STATUS_APPROVED, STATUS_DISPATCHED, STATUS_FAILED,
                    STATUS_PENDING, STATUS_REJECTED, PendingItem, Store)
from .targeting import build_goal, scope_kind_for

_DNS_TAG = {"public": "pub ", "private": "priv", "unresolved": "dns?"}


def _dns_tag(it: PendingItem) -> str:
    return _DNS_TAG.get(it.resolve_status or "", " -  ")


def _ts(epoch: float) -> str:
    if not epoch:
        return "-"
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _ts_short(epoch: float) -> str:
    if not epoch:
        return "  --  "
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%m-%d %H:%M")


def _short(hit_id: str) -> str:
    return hit_id[:8]


def _open_store(cfg: Config) -> Store:
    return Store(cfg.db_path)


def _radar(cfg: Config) -> RadarClient:
    cfg.require_radar()
    return RadarClient(cfg.radar_base_url, cfg.radar_api_key,
                       timeout=cfg.http_timeout)


def _artex(cfg: Config) -> ArtexClient:
    cfg.require_artex()
    return ArtexClient(cfg.artex_base_url, cfg.artex_username, cfg.artex_password,
                       timeout=cfg.http_timeout, verify=cfg.artex_verify_tls)


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
def cmd_doctor(cfg: Config, args: argparse.Namespace) -> int:
    ok = True
    print("== Bounty Radar ==")
    try:
        with _radar(cfg) as r:
            h = r.health()
            print(f"  OK  {cfg.radar_base_url}  {json.dumps(h)[:120]}")
    except SystemExit as e:
        print(f"  config: {e}"); ok = False
    except Exception as e:
        print(f"  FAIL {cfg.radar_base_url}: {e}"); ok = False

    print("== ARTEX ==")
    try:
        with _artex(cfg) as a:
            st = a.status()
            print(f"  status: {json.dumps(st)}")
            a.login()
            print("  OK  authenticated")
            pid = a.find_profile_id(cfg.llm_profile_name)
            if pid is not None:
                print(f"  LLM profile '{cfg.llm_profile_name}' -> id {pid}")
            else:
                print(f"  LLM profile '{cfg.llm_profile_name}' NOT found "
                      f"(run `glue artex-setup`)")
    except SystemExit as e:
        print(f"  config: {e}"); ok = False
    except Exception as e:
        print(f"  FAIL {cfg.artex_base_url}: {e}"); ok = False
    return 0 if ok else 1


def cmd_radar_register(cfg: Config, args: argparse.Namespace) -> int:
    # Registration is a public endpoint and is how you OBTAIN the key, so unlike
    # every other radar command it must not require GLUE_RADAR_API_KEY.
    if not cfg.radar_base_url:
        raise SystemExit("missing required config: GLUE_RADAR_BASE_URL")
    with RadarClient(cfg.radar_base_url, cfg.radar_api_key or "pending",
                     timeout=cfg.http_timeout) as r:
        out = r.register_hunter(args.name, args.email or "")
    key = out.get("api_key") or out.get("key") or ""
    print(json.dumps(out, indent=2))
    if key:
        print("\nSet this in your glue .env (it is shown only once):")
        print(f"  GLUE_RADAR_API_KEY={key}")
    return 0


def cmd_artex_setup(cfg: Config, args: argparse.Namespace) -> int:
    with _artex(cfg) as a:
        if args.init:
            if not cfg.artex_setup_token:
                print("GLUE_ARTEX_SETUP_TOKEN is required for --init "
                      "(ARTEX prints it to stderr on first start).", file=sys.stderr)
                return 2
            a.init_admin(cfg.artex_password, cfg.artex_setup_token)
            print("ARTEX admin initialized; password set.")
        ids = resolve_profile_ids(cfg, a)
        if not ids:
            print("No LLM profile resolved. Set GLUE_KIMI_API_KEY to create the "
                  f"'{cfg.llm_profile_name}' profile, or GLUE_LLM_PROFILE_IDS.",
                  file=sys.stderr)
            return 2
        print(f"Kimi profile ready: name='{cfg.llm_profile_name}' id(s)={ids}")
        print(f"  base_url={cfg.kimi_base_url}  model={cfg.kimi_model}  "
              f"thinking={cfg.kimi_thinking_type}  effort={cfg.kimi_reasoning_effort}")
        if args.test:
            try:
                res = a.test_llm()
                print(f"  connection test: {json.dumps(res)[:200]}")
            except Exception as e:
                print(f"  connection test failed: {e}", file=sys.stderr)
                return 1
    return 0


def cmd_poll(cfg: Config, args: argparse.Namespace) -> int:
    # The poller runs as a daemon whose stdout goes to journald; line-buffer it so
    # [poller]/[auto] lines appear live instead of sitting in a block buffer.
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except Exception:
        pass
    store = _open_store(cfg)
    try:
        with _radar(cfg) as r:
            if args.once:
                res = poll_once(cfg, store, r)
                rc = ", ".join(f"{k}={v}" for k, v in sorted(res.resolved.items())) or "none"
                print(f"scanned={res.scanned} new={res.new} "
                      f"dropped_noise={res.dropped_noise} dropped_free={res.dropped_free} "
                      f"resolved=[{rc}] watermark={_ts(res.watermark)}")
            else:
                run_forever(cfg, store, r)
    finally:
        store.close()
    return 0


def _print_item_row(it: PendingItem) -> None:
    flag = {STATUS_PENDING: " ", STATUS_APPROVED: "+", STATUS_REJECTED: "x",
            "dispatched": "*", "failed": "!"}.get(it.status, "?")
    task = f" task={it.artex_task_id}" if it.artex_task_id else ""
    ev = f"ev={it.ev_score:>3}" if it.ev_score is not None else "ev= - "
    print(f"{flag} {_short(it.hit_id)}  {_ts_short(it.detected_at)}  score={it.score:>3}  "
          f"{ev}  {_dns_tag(it)}  {it.status:<10} {it.platform:<9} {it.host}{task}")


def cmd_list(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        status = None if args.all else (args.status or STATUS_PENDING)
        items = store.list(status=status, limit=args.limit, sort=args.sort)
        if getattr(args, "resolvable", False):
            items = [it for it in items if it.resolve_status == "public"]
        if not items:
            print(f"(no items{'' if args.all else f' with status={status}'})")
            return 0
        for it in items:
            _print_item_row(it)
        c = store.counts()
        print("\ncounts: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    finally:
        store.close()
    return 0


def cmd_show(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        it = store.find(args.id)
        if not it:
            print(f"no item matching '{args.id}'", file=sys.stderr); return 2
        hit = _hit_from_item(store, it)
        print(f"hit_id      {it.hit_id}")
        print(f"host        {it.host}   (type={it.hit_type or 'host'})")
        print(f"program     {it.program_name or it.program_id}  [{it.platform}]")
        print(f"POLICY URL  {it.program_url or '(none)'}   <-- review BEFORE approving")
        print(f"score       {it.score}   novelty={it.novelty}")
        print(f"detected    {_ts(it.detected_at)}")
        rs = it.resolve_status
        ips = ", ".join(it.resolve_ips or [])
        if rs == "public":
            print(f"resolves    PUBLIC -> {ips}   (testable now)")
        elif rs == "private":
            print(f"resolves    private IP only ({ips}) — not externally reachable")
        elif rs == "unresolved":
            print(f"resolves    NO — NXDOMAIN after {it.resolve_attempts} check(s); "
                  f"held and re-checked (a fresh host may go live later)")
        else:
            print("resolves    (not checked yet — run `glue resolve`)")
        if looks_internal(it.host):
            print("            note: name looks internal (internal/corp/mgmt/vpn) — "
                  "often non-public")
        if it.ev_score is not None:
            print(f"EV          {it.ev_score}/100   (hunt-worthiness from a tagged recon probe)")
            for reason in (it.ev_reasons or []):
                print(f"            - {reason}")
            seen = (it.ev_signals or {}).get("paths_seen") or []
            if seen:
                print(f"            paths: {', '.join(seen[:12])}")
        elif it.resolve_status == "public":
            print("EV          (not probed yet — run `glue ev`)")
        print(f"status      {it.status}" + (f"   artex_task={it.artex_task_id}" if it.artex_task_id else ""))
        if it.cert_domains:
            print(f"cert SANs   {', '.join(it.cert_domains[:8])}"
                  + (" ..." if len(it.cert_domains) > 8 else ""))
        if it.note:
            print(f"note        {it.note}")
        plan = plan_scope(cfg, hit, cfg.scope_mode, radar=None)
        print(f"\nscope mode  {plan.mode}")
        print(f"if approved -> ARTEX scope: {plan.summary}")
        print(f"            -> goal: {plan.goal[:200]}...")
        if cfg.scope_mode != "host":
            print("            (exact exclusions + full program set resolved at approve)")
    finally:
        store.close()
    return 0


def cmd_approve(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        it = store.find(args.id)
        if not it:
            print(f"no item matching '{args.id}'", file=sys.stderr); return 2
        if it.status not in (STATUS_PENDING, "failed"):
            print(f"item {_short(it.hit_id)} is '{it.status}', not approvable.",
                  file=sys.stderr)
            return 2

        # Resolve the scope plan (root/program consult Radar for the real rules).
        mode = args.scope or cfg.scope_mode
        hit = _hit_from_item(store, it)
        radar = None
        try:
            if mode != "host":
                cfg.require_radar()
                radar = RadarClient(cfg.radar_base_url, cfg.radar_api_key,
                                    timeout=cfg.http_timeout)
            plan = plan_scope(cfg, hit, mode, radar=radar)
        finally:
            if radar is not None:
                radar.close()

        # One-step gate: show everything needed to decide, then a single y/N.
        rs = it.resolve_status or "unchecked"
        ipinfo = (" -> " + ", ".join((it.resolve_ips or [])[:4])) if it.resolve_ips else ""
        unreachable = rs in ("private", "unresolved")
        print("=" * 70)
        print(f"APPROVE -> ARTEX   {it.host}   (score {it.score}, {it.platform})")
        print(f"  program : {it.program_name or it.program_id}")
        print(f"  POLICY  : {it.program_url or '(none on record)'}   "
              f"<- confirm in-scope + automation allowed")
        print(f"  DNS     : {rs}{ipinfo}"
              + ("   (ARTEX likely cannot reach it)" if unreachable else ""))
        print(f"  SCOPE   : [{plan.mode}] {plan.summary}   "
              "(ARTEX may act on ANY asset here)")
        if plan.exclusions:
            ex = ", ".join(plan.exclusions[:6]) + (" ..." if len(plan.exclusions) > 6 else "")
            print(f"  exclude : {ex}")
        if not compliance_suffix(cfg, hit):
            print(f"  ! RoE   : no identity handle set for '{it.platform}' — traffic "
                  f"will NOT be tagged; you may be blocked and submissions voided")
        print(f"  goal    : {plan.goal[:150]}...")
        print("=" * 70)
        if cfg.dry_run:
            print("DRY_RUN set: not dispatching.")
            return 0
        if not args.yes:
            prompt = "Approve and dispatch? [y/N]: "
            if unreachable:
                prompt = f"Host looks {rs} — approve anyway? [y/N]: "
            if input(prompt).strip().lower() not in ("y", "yes"):
                print("aborted.")
                return 1

        store.set_status(it.hit_id, STATUS_APPROVED, decided_by=args.by)
        with _artex(cfg) as a:
            res = dispatch(cfg, store, a, it, plan, decided_by=args.by)
        print(f"dispatched -> ARTEX task {res.task_id}  "
              f"scope[{res.plan.mode}]: {res.plan.summary}")
        print(f"track with:  glue status {_short(it.hit_id)}")
    finally:
        store.close()
    return 0


def cmd_auto_approve(cfg: Config, args: argparse.Namespace) -> int:
    # Explicit invocation: run a pass even if the daemon flag is off.
    cfg.auto_approve = True
    if args.limit is not None:
        cfg.auto_approve_max_per_poll = args.limit
    if args.scope:
        cfg.auto_approve_scope = args.scope
    store = _open_store(cfg)
    try:
        mode = cfg.auto_approve_scope or cfg.scope_mode
        radar = None
        if mode != "host":
            cfg.require_radar()
            radar = RadarClient(cfg.radar_base_url, cfg.radar_api_key,
                                timeout=cfg.http_timeout)
        try:
            with _artex(cfg) as a:
                results = auto_approve_pending(cfg, store, a, radar, log=print)
        finally:
            if radar is not None:
                radar.close()
        if cfg.dry_run:
            return 0  # auto_approve_pending already logged the would-dispatch list
        if not results:
            print(f"no qualifying candidates (need: pending, "
                  f"{'public DNS, ' if cfg.auto_approve_require_public else ''}"
                  f"score>={cfg.auto_approve_min_score}"
                  + (", RoE-taggable platform" if cfg.auto_approve_require_roe else "")
                  + (f", program in {cfg.auto_approve_programs}" if cfg.auto_approve_programs else "")
                  + ").")
        else:
            print(f"auto-approved + dispatched {len(results)} host(s):")
            for r in results:
                print(f"  task {r.task_id}  [{r.plan.mode}] {r.plan.summary}")
            print("track with:  glue status <id>")
    finally:
        store.close()
    return 0


def cmd_reap(cfg: Config, args: argparse.Namespace) -> int:
    """Reclaim leaked Docker sandboxes of non-running ARTEX tasks.

    ARTEX never tears its task sandboxes down, so their networks accumulate until
    the Docker address pool is exhausted and NEW tasks can't get a sandbox (they
    pause ~30s in). Run this on the ARTEX host (it shells out to `docker`), by
    cron; `--dry-run` lists what it would remove without touching anything.
    """
    cfg.require_artex()
    reaped = reap_sandboxes(cfg, dry_run=args.dry_run, log=print)
    verb = "would reap" if args.dry_run else "reaped"
    if not reaped:
        print("no leaked sandboxes to reclaim (all task networks belong to running tasks)")
    else:
        print(f"{verb} {len(reaped)} sandbox network(s)")
    return 0


def cmd_reject(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        it = store.find(args.id)
        if not it:
            print(f"no item matching '{args.id}'", file=sys.stderr); return 2
        store.set_status(it.hit_id, STATUS_REJECTED, note=args.note, decided_by=args.by)
        print(f"rejected {_short(it.hit_id)} ({it.host})")
    finally:
        store.close()
    return 0


def cmd_status(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        it = store.find(args.id)
        if not it:
            print(f"no item matching '{args.id}'", file=sys.stderr); return 2
        if not it.artex_task_id:
            print(f"item {_short(it.hit_id)} has no ARTEX task "
                  f"(status={it.status}).")
            return 0
        with _artex(cfg) as a:
            task = a.get_task(it.artex_task_id)
            print(f"task {it.artex_task_id}: "
                  f"status={task.get('status')} phase={task.get('phase','')}")
            if args.findings:
                f = a.get_findings(it.artex_task_id)
                items = f if isinstance(f, list) else f.get("items", [])
                print(f"findings: {len(items)}")
                for fi in items[: args.limit]:
                    print(f"  [{fi.get('severity','?')}] {fi.get('title', fi.get('name',''))}")
    finally:
        store.close()
    return 0


# --------------------------------------------------------------------------- #
def cmd_resolve(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        counts = resolve_pending(cfg, store)
        if counts:
            print("resolved: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        else:
            print("nothing needed resolving")
    finally:
        store.close()
    return 0


def cmd_ev(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        counts = ev_pending(cfg, store)
        if counts:
            print("ev: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        else:
            print("nothing needed an EV probe "
                  "(only publicly-resolvable, un-probed pending hosts are probed)")
    finally:
        store.close()
    return 0


def cmd_creds(cfg: Config, args: argparse.Namespace) -> int:
    """Manage the authenticated-hunting credential store (per-program accounts)."""
    cs = CredentialStore.load(cfg.auth_store_path)
    action = args.creds_cmd
    if action == "list":
        progs = cs.programs()
        if not progs:
            print(f"no stored credentials ({cfg.auth_store_path})")
            return 0
        for pid in progs:
            accts = cs.accounts_for(pid)
            mode = cs.mode_for(pid, default="(default)")
            print(f"{pid}  [mode={mode}]  {len(accts)} account(s)")
            for a in accts:
                pw = "******" if a["password"] else "(self-register)"
                print(f"    - {a['username']} @ {a['domain'] or '*'}  {pw}"
                      + (f"  # {a['note']}" if a["note"] else ""))
        return 0
    if action == "add":
        cs.add_account(args.program, domain=args.domain, username=args.user,
                       password=args.password or "", note=args.note or "")
        cs.save()
        print(f"added account '{args.user}' to {args.program}")
        return 0
    if action == "mode":
        cs.set_mode(args.program, args.mode)
        cs.save()
        print(f"{args.program} mode = {args.mode}")
        return 0
    if action == "rm":
        ok = (cs.remove_account(args.program, args.user) if args.user
              else cs.remove_program(args.program))
        cs.save()
        print("removed" if ok else "nothing matched")
        return 0 if ok else 1
    if action == "build":  # preview the ARTEX credentials list for a host
        hit = {"program_id": args.program, "host": args.host or "app.example.com"}
        creds = build_credentials(cfg, cs, hit)
        print(json.dumps(creds, indent=2))
        return 0
    return 1


def cmd_delete(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        it = store.find(args.id)
        if not it:
            print(f"no item matching '{args.id}'", file=sys.stderr); return 2
        store.delete(it.hit_id)
        print(f"deleted {_short(it.hit_id)} ({it.host})")
    finally:
        store.close()
    return 0


def cmd_prune(cfg: Config, args: argparse.Namespace) -> int:
    store = _open_store(cfg)
    try:
        if getattr(args, "free", False):
            pend = store.list(status=STATUS_PENDING, limit=1000000)
            # Classify each distinct program once (cached in the client).
            cfg.require_radar()
            targets: list[PendingItem] = []
            with _radar(cfg) as r:
                for it in pend:
                    if it.program_id and not r.program_is_paid(it.program_id):
                        targets.append(it)
            if not targets:
                print("no free/VDP (no-bounty) programs in the pending queue"); return 0
            progs = sorted({it.program_name or it.program_id for it in targets})
            if not args.yes:
                print(f"will delete {len(targets)} pending host(s) from "
                      f"{len(progs)} no-bounty program(s):")
                for name in progs[:8]:
                    print(f"   - {name}")
                if len(progs) > 8:
                    print(f"   ... and {len(progs) - 8} more programs")
                if input("proceed? [y/N]: ").strip().lower() not in ("y", "yes"):
                    print("aborted."); return 1
            for it in targets:
                store.delete(it.hit_id)
            rem = ", ".join(f"{k}={v}" for k, v in sorted(store.counts().items())) or "empty"
            print(f"pruned {len(targets)} free/VDP item(s). remaining: {rem}")
            return 0
        if getattr(args, "noise", False):
            pend = store.list(status=STATUS_PENDING, limit=1000000)
            targets = [it for it in pend
                       if is_noise(it.host, cfg.noise_extra_patterns)]
            if not targets:
                print("no per-tenant/instance noise in the pending queue"); return 0
            if not args.yes:
                print(f"will delete {len(targets)} pending noise host(s):")
                for it in targets[:5]:
                    print(f"   - {it.host}")
                if len(targets) > 5:
                    print(f"   ... and {len(targets) - 5} more")
                if input("proceed? [y/N]: ").strip().lower() not in ("y", "yes"):
                    print("aborted."); return 1
            for it in targets:
                store.delete(it.hit_id)
            rem = ", ".join(f"{k}={v}" for k, v in sorted(store.counts().items())) or "empty"
            print(f"pruned {len(targets)} noise item(s). remaining: {rem}")
            return 0
        if args.status:
            statuses = [s.strip() for s in args.status.split(",") if s.strip()]
        else:
            statuses = [STATUS_DISPATCHED, STATUS_REJECTED, STATUS_FAILED]
        counts = store.counts()
        n = sum(counts.get(s, 0) for s in statuses)
        if n == 0:
            print(f"nothing to prune (statuses: {', '.join(statuses)})"); return 0
        if not args.yes:
            print(f"will delete {n} item(s) with status in [{', '.join(statuses)}]; "
                  f"pending items are kept.")
            print("(ARTEX tasks already created are NOT affected — this only clears "
                  "the glue queue.)")
            if input("proceed? [y/N]: ").strip().lower() not in ("y", "yes"):
                print("aborted."); return 1
        removed = store.delete_by_status(statuses)
        rem = ", ".join(f"{k}={v}" for k, v in sorted(store.counts().items())) or "empty"
        print(f"pruned {removed} item(s). remaining: {rem}")
    finally:
        store.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="glue", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--env", default=".env", help="path to .env (default: .env)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="check Radar + ARTEX connectivity")

    pr = sub.add_parser("radar-register", help="create a Radar hunter API key")
    pr.add_argument("--name", required=True)
    pr.add_argument("--email", default="")

    pa = sub.add_parser("artex-setup", help="create/verify the Kimi LLM profile")
    pa.add_argument("--init", action="store_true",
                    help="first-run admin init using GLUE_ARTEX_SETUP_TOKEN")
    pa.add_argument("--test", action="store_true", help="run an LLM connection test")

    pp = sub.add_parser("poll", help="pull new hosts into the pending queue")
    pp.add_argument("--once", action="store_true", help="poll once and exit")

    pl = sub.add_parser("list", help="list queued items")
    pl.add_argument("--status", default=None)
    pl.add_argument("--all", action="store_true")
    pl.add_argument("--resolvable", action="store_true",
                    help="only hosts that resolve to a public IP")
    pl.add_argument("--sort", choices=["date", "score"], default="date",
                    help="order by newest detection (default) or by score")
    pl.add_argument("--limit", type=int, default=100)

    sub.add_parser("resolve", help="run a DNS resolve / re-check pass now")
    sub.add_parser("ev", help="run a tagged recon probe + EV scoring pass now")

    ps = sub.add_parser("show", help="detail for one item")
    ps.add_argument("id")

    pap = sub.add_parser("approve",
                         help="review inline + y/N confirm, then dispatch to ARTEX")
    pap.add_argument("id")
    pap.add_argument("--scope", choices=["host", "root", "program"], default=None,
                     help="override the default scope breadth for this task")
    pap.add_argument("--yes", action="store_true", help="skip the interactive confirm")
    pap.add_argument("--by", default="operator")

    pau = sub.add_parser("auto-approve",
                         help="dispatch qualifying PUBLIC candidates now, no prompt")
    pau.add_argument("--limit", type=int, default=None,
                     help="max to dispatch this pass (overrides GLUE_AUTO_APPROVE_MAX_PER_POLL)")
    pau.add_argument("--scope", choices=["host", "root", "program"], default=None,
                     help="scope breadth for the dispatched tasks (default: GLUE_SCOPE_MODE)")

    prp = sub.add_parser("reap",
                         help="reclaim leaked Docker sandboxes of non-running ARTEX tasks")
    prp.add_argument("--dry-run", action="store_true",
                     help="list what would be removed without touching anything")

    prj = sub.add_parser("reject", help="decline a host")
    prj.add_argument("id")
    prj.add_argument("--note", default="")
    prj.add_argument("--by", default="operator")

    pst = sub.add_parser("status", help="ARTEX task status for a dispatched item")
    pst.add_argument("id")
    pst.add_argument("--findings", action="store_true")
    pst.add_argument("--limit", type=int, default=20)

    pc = sub.add_parser("creds", help="manage authenticated-hunting test accounts")
    csub = pc.add_subparsers(dest="creds_cmd", required=True)
    csub.add_parser("list", help="list stored accounts per program")
    pca = csub.add_parser("add", help="add a test account for a program")
    pca.add_argument("program")
    pca.add_argument("--domain", default="", help="host the account applies to (default: the hit's host)")
    pca.add_argument("--user", required=True, help="username / email")
    pca.add_argument("--password", default="", help="password (omit => agent self-registers)")
    pca.add_argument("--note", default="")
    pcm = csub.add_parser("mode", help="set a program's mode")
    pcm.add_argument("program")
    pcm.add_argument("mode", choices=["provided", "self_register", "both"])
    pcr = csub.add_parser("rm", help="remove an account (--user) or a whole program")
    pcr.add_argument("program")
    pcr.add_argument("--user", default="", help="remove just this account; omit to drop the program")
    pcb = csub.add_parser("build", help="preview the ARTEX credentials list for a program/host")
    pcb.add_argument("program")
    pcb.add_argument("--host", default="", help="host to build for (default: app.example.com)")

    pdl = sub.add_parser("delete", help="remove one item from the queue")
    pdl.add_argument("id")

    ppr = sub.add_parser("prune",
                         help="remove decided items (dispatched/rejected/failed); keeps pending")
    ppr.add_argument("--status", default=None,
                     help="comma list of statuses to delete (default: dispatched,rejected,failed)")
    ppr.add_argument("--noise", action="store_true",
                     help="instead, delete PENDING per-tenant/instance noise hosts")
    ppr.add_argument("--free", action="store_true",
                     help="instead, delete PENDING hosts from VDP / no-bounty programs")
    ppr.add_argument("--yes", action="store_true", help="skip the confirm prompt")
    return p


_DISPATCH = {
    "doctor": cmd_doctor, "radar-register": cmd_radar_register,
    "artex-setup": cmd_artex_setup, "poll": cmd_poll, "list": cmd_list,
    "show": cmd_show, "approve": cmd_approve, "auto-approve": cmd_auto_approve,
    "reap": cmd_reap, "reject": cmd_reject,
    "status": cmd_status, "resolve": cmd_resolve, "ev": cmd_ev,
    "creds": cmd_creds, "delete": cmd_delete, "prune": cmd_prune,
}


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = Config.load(args.env)
    try:
        return _DISPATCH[args.cmd](cfg, args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
