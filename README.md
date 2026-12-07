# artex-radar-ops

A bridge from [Bounty Radar](https://github.com/Amineharrabi/bounty-radar-full)
(continuous CT-log recon) to [ARTEX](https://github.com/BaaRai/ARTEX) (autonomous
pentest agent), with Terraform to host Radar on **Exoscale** and scripts to run
ARTEX on a **Kimi Code** subscription.

Radar discovers in-scope hosts 24/7 → the **glue** poller pulls them into a local
queue, filtering noise and resolving DNS → the operator approves a host from a CLI
→ the glue dispatches an ARTEX task that an autonomous agent (Kimi `k3.1-pro`)
runs behind a fail-closed egress wall.

> **This README is the operational source of truth and is kept current.** If you
> are resuming in a fresh session, read the **Live deployment** and **Autonomy
> configuration** sections first — they describe the system as it is actually
> running, not just as originally designed.

```
  Exoscale VM (DE-FRA-1)                Ubuntu box (home LAN)
  ┌─────────────────────┐              ┌────────────────────────────────────────┐
  │ Bounty Radar         │   HTTPS      │  glue poller ──► pending queue (SQLite) │
  │ certstream→Kafka→    │◄───poll──────│    (noise filter + DNS resolve)         │
  │ Mongo/Redis, :8000   │  X-API-Key   │                  │                      │
  └─────────────────────┘              │     operator ── glue approve ◄──────────┤
    194.182.171.221                    │                  │                      │
    discovery, 24/7                    │     dispatch ──► ARTEX :8787 (loopback)  │
                                       │                  k3.1-pro via Kimi       │
                                       │                  egress wall + sandbox   │
                                       └────────────────────────────────────────┘
                                         192.168.1.15  (user: amine)
```

**Why this topology:** ARTEX is the component that actually touches targets, so it
stays on a host you control; Exoscale runs only the always-on discovery node. The
glue lives *next to ARTEX* and polls Radar remotely, so ARTEX is never exposed to
the internet except toward approved targets.

---

## Live deployment (current state)

| Component | Where | Address | How to reach / manage |
|---|---|---|---|
| **Bounty Radar** | Exoscale VM, zone DE-FRA-1, Ubuntu 26.04 | API `http://194.182.171.221:8000` (bound loopback; `:8000` opened in the Exoscale SG only to the glue host's IP) | `ssh ubuntu@194.182.171.221` with `deploy/remote/id_ed25519`. Stack = docker compose (`br-kafka`/`br-redis`/`br-mongo`/`br-certstream`) + systemd unit `bounty-radar` running `scripts/run_all.py`. `ADMIN_TOKEN` in `/opt/bounty-radar/.env`. |
| **ARTEX** | Ubuntu box `192.168.1.15` (user `amine`), `~/artex`, docker compose | `http://127.0.0.1:8787` (loopback only) | `ssh amine@192.168.1.15` with the same deploy key. `docker compose ps` → `artex`, `artex-runner`, `postgres`. Admin user is `ARTEX`; password in `~/glue/.env`. **Full ARTEX Go source is on the box at `~/artex`.** |
| **The glue** | Ubuntu box, `~/glue` (venv `.venv`) | talks to Radar `:8000` + ARTEX `:8787` | `cd ~/glue && .venv/bin/python -m artex_radar_glue <cmd>`. Queue DB at `~/glue/glue.db`. Config in `~/glue/.env`. |
| **glue poller** | Ubuntu box, systemd | — | `systemctl status artex-radar-glue-poller` (currently **active**). Polls `/api/v1/hits` every 300s, min score 40, novelty `new`, drops noise, resolves DNS. |
| **Kimi LLM profile** | inside ARTEX (DB) | — | profile `kimi`, id **1**, model `k3.1-pro`, `thinking_type=enabled`, endpoint `https://api.kimi.ai/coding/`. |

**Reaching these from the Windows dev box (`D:\Projects\artex-radar-ops`):** both
VMs are driven over SSH via `deploy/remote/rexec.py` (paramiko). SFTP is flaky on
the home box, so push files with base64-over-exec, not `rexec.py put`. The private
key `deploy/remote/id_ed25519` is **gitignored**. Example:

```bash
cd deploy/remote
export RHOST=192.168.1.15 RUSER=amine RKEY="$PWD/id_ed25519"
python rexec.py run "cd ~/glue && .venv/bin/python -m artex_radar_glue list"
# push a script when SFTP fails:
B64=$(base64 -w0 some_script.py); python rexec.py run "echo $B64 | base64 -d > ~/glue/some_script.py"
```
`paramiko` is the only non-stdlib dep for rexec; `pip install paramiko` into any venv.

---

## Operating it day to day

On the Ubuntu box, from `~/glue` (the `glue` entry point = `python -m artex_radar_glue`):

```bash
glue list                 # queued in-scope hosts, NEWEST FIRST (sorted by detection date)
glue list --resolvable    # only hosts that currently resolve to a public IP (likely live)
glue show <id>            # host, program, POLICY URL, derived scope + goal, DNS state
#   ↑ open the policy URL. Confirm the host is in LIVE scope AND the program
#     PERMITS automated testing. Radar cannot tell you this.
glue approve <id>         # the GATE (one-step y/N); adds scope + dispatches to ARTEX
glue auto-approve [--limit N] [--scope ...]   # dispatch qualifying PUBLIC candidates now, NO prompt
glue status <id> --findings   # ARTEX task status + findings
glue reject <id> --note "out of scope"
glue resolve              # run a DNS resolve / re-check pass now
glue ev                   # run a tagged recon probe + EV (expected-value) scoring pass now
glue creds list           # authenticated-hunting test accounts (also: add / mode / rm / build)
glue delete <id>          # drop one item from the queue (e.g. after approving)
glue prune                # drop decided (dispatched+rejected) items
glue prune --noise        # drop queued noise (CI/preview/UUID/EC2-id hosts)
glue prune --free         # drop queued hosts from VDP / no-bounty programs (no charity work)
glue reap [--dry-run]     # reclaim leaked Docker sandboxes of non-running ARTEX tasks (cron'd every 10m)
```

- **Sorting is by date, not score** (`store.list(sort="date")` is the default;
  `sort="score"` still exists). The newest CT discoveries surface first.
- **DNS classification** (`glue show`): `pub` = resolves to a routable public IP
  (worth testing), `priv` = resolves only to private/internal space (usually a
  dev/staging host you can't reach), `dns?` = does not resolve yet (ephemeral CI
  preview, or not live). `--resolvable` filters to `pub`.
- **Noise filter** drops hosts that are almost never legit targets: per-build CI
  previews, UUID-named hosts, `i-<hex>` EC2 instance IDs. See `glue/artex_radar_glue/noise.py`.
- **Paid-only filter (`GLUE_REQUIRE_PAID=true`, default ON).** Hits from VDP /
  no-bounty programs are dropped at ingest so they never enter the queue — no
  charity work. The signal is the Radar program DTO's `offers_bounty` /
  `max_bounty` (a program is *free* only when positively `offers_bounty=false`
  with no positive `max_bounty`; unknown/unfetchable fails **open** to paid).
  Classification is cached per `program_id` on the Radar client (fetched once, not
  per hit); a poller restart refreshes it if a program later starts paying. The
  gate is also enforced in auto-approve, and `glue prune --free` purges any free
  items already queued (it's also **cron'd every 10 min** on the box as a safety
  net, since ingest fails *open* on a program-fetch blip). See
  `glue/artex_radar_glue/programs.py`. Set `GLUE_REQUIRE_PAID=false` to test free
  programs too.

### Expected-value (EV) budgeting

Kimi quota is the real constraint, so the glue takes a **cheap look before it
spends an expensive hunt**. After DNS resolve, the poller probes each
publicly-resolvable pending host with a few **RoE-tagged, scope-pinned** HTTP GETs
(`recon.py`: root + a short well-known-paths list — `/api`, `/graphql`, `/admin`,
`/.git/HEAD`, `/.env`, swagger, actuator) and scores how worthwhile a hunt is
0–100 (`ev.py`: login/API/admin surfaces and exposed secrets score high; a parked
page, off-host redirect or dead host scores near zero). It is **quota-free** (no
Kimi, local `httpx`), and the reasons are shown in `glue show`.

- **This is the one glue stage that contacts a target before dispatch.** It is
  deliberately small (≈10 requests/host, short timeouts, redirects that never leave
  the host, no fuzzing/auth/payloads) and carries the researcher identity on every
  request — the **same RoE as the hunt**. A host whose platform has no identity
  handle set is **skipped**, never probed (no untagged traffic), exactly as
  auto-approve skips it for dispatch.
- **Advisory by default.** The score is recorded on every item but does **not**
  gate dispatch until `GLUE_AUTO_APPROVE_MIN_EV > 0`. Watch real scores
  (`glue list`, `glue show <id>`) first, then set a floor (e.g. `35`) to stop
  spending hunts on parked/empty hosts. A not-yet-probed host waits (it is probed
  next poll) rather than dispatching blind.
- Knobs: `GLUE_EV_ENABLED` (default on), `GLUE_EV_TIMEOUT` (6s), `GLUE_EV_BATCH`
  (40 hosts/poll), `GLUE_EV_MAX_ATTEMPTS` (2), `GLUE_EV_PATHS` (override the path
  list), and the gate `GLUE_AUTO_APPROVE_MIN_EV` (0 = off). On-demand pass:
  `glue ev`.

### Authenticated hunting (test accounts + self-registration)

An experienced hacker tests the surface **behind the login** — where the real
access-control bugs (IDOR/BOLA, privilege escalation, tenant isolation) live.
The glue gives the swarm the same starting point: at dispatch it attaches test
accounts to the ARTEX task (`credentials`) and the goal tells the agent to log
in and grind the access-control matrix across ≥2 identities.

- **Fully autonomous by default.** A program with no stored accounts gets
  `GLUE_AUTH_ACCOUNTS` (default 2) **self-registration stubs**: a suggested
  username with an *empty password*, which ARTEX reads as "agent generates" — the
  agent registers the account on the target's signup flow and records the real
  login back with `save_task_credential` so later rounds reuse it. Two accounts
  means the agent can test cross-account access (account B's data as account A,
  admin endpoints as a normal user). ARTEX requires a non-empty username, so
  stubs carry a generated handle (or an email alias when `GLUE_AUTH_EMAIL_DOMAIN`
  is set).
- **Program-provided credentials come first.** Before self-registering, the goal
  tells the agent to check the program's policy/brief (the `program_url` is
  embedded) for issued test credentials or a "credentials on request" process and
  prefer those — Radar doesn't store policy text, so this is decided by the agent
  at recon, not the glue. Toggle the clause with `GLUE_AUTH_POLICY_CHECK` (default on).
- **Email verification is handled.** For signup flows that email a confirmation
  link/code, the agent calls ARTEX's host-side `check_registration_email` tool
  (see below) to read the mail and finish verifying — the per-task sandbox can't
  reach IMAP, but the ARTEX server can. Generated addresses are **plus-free** so
  signups don't reject them, via one of two strategies (`GLUE_AUTH_EMAIL_STRATEGY`):
  - `catchall` (default): `radar-<rand>@<GLUE_AUTH_EMAIL_DOMAIN>` — arbitrary
    local parts on a catch-all domain, one IMAP mailbox catches them all.
  - `gmail-dots`: dot-trick variants of `GLUE_AUTH_EMAIL_BASE@gmail.com`
    (`r.adarbot@`, `ra.darbot@` …) — unique accounts from one plain Gmail.
- **Issued accounts** (where a program gave you real credentials) go in a
  per-program store — a **gitignored, `chmod 600` `credentials.json`** (passwords
  never touch the repo; ARTEX also encrypts them at rest and masks them in
  logs/chat). Manage it with `glue creds`:
  ```bash
  glue creds add hackerone:acme --domain app.acme.com --user you@alias.test --password 'PW'
  glue creds mode hackerone:acme both    # provided | self_register | both
  glue creds build hackerone:acme        # preview the credentials list a dispatch would send
  ```
  With accounts stored, mode defaults to `both` (use them *and* top up by
  self-registering to reach `GLUE_AUTH_ACCOUNTS`); set `provided` to use only
  what you entered.
- Glue knobs: `GLUE_AUTH_ENABLED` (default on), `GLUE_AUTH_SELF_REGISTER` (on),
  `GLUE_AUTH_ACCOUNTS` (2), `GLUE_AUTH_EMAIL_STRATEGY` (`catchall`|`gmail-dots`),
  `GLUE_AUTH_EMAIL_DOMAIN` / `GLUE_AUTH_EMAIL_BASE`, `GLUE_AUTH_POLICY_CHECK` (on),
  `GLUE_AUTH_STORE_PATH` (`credentials.json`). See `glue/artex_radar_glue/creds.py`.
- **The registration mailbox (ARTEX side).** `check_registration_email` reads the
  one shared mailbox host-side; configure it in `~/artex/.env` (forwarded to the
  panel container by `docker-compose.yml`), then restart the panel. Use a
  **dedicated** mailbox + **app-password**, never a personal account — the
  password is captured at startup and scrubbed from every sandbox child process.
  ```ini
  ARTEX_REG_IMAP_HOST=imap.zoho.com        # or imap.gmail.com, imap.fastmail.com
  ARTEX_REG_IMAP_USERNAME=hunt@yourdomain.com
  ARTEX_REG_IMAP_PASSWORD=<app-password>
  # optional: ARTEX_REG_IMAP_PORT (993), ARTEX_REG_IMAP_TLS (true),
  #           ARTEX_REG_IMAP_MAILBOX (INBOX), ARTEX_REG_IMAP_INSECURE (false)
  ```
  For the `catchall` strategy, point `GLUE_AUTH_EMAIL_DOMAIN` at a domain whose
  catch-all delivers into this mailbox (Zoho/Fastmail support this on one
  mailbox). Unset = the tool reports "not configured" and self-registration still
  works on flows that need no email confirmation. ARTEX source for this lives in
  `regmail/` (minimal IMAP reader) + `agent/tools_regmail.go` + `server/regmail.go`.

---

## Autonomy configuration (what was tuned, and why)

The goal is a **maximally autonomous** agent that explores freely within scope and
**never pauses to ask the operator to run a command**. Changes made on the live
ARTEX box (all reversible):

1. **`ask_operator` tool unbound (the real autonomy fix).** `ask_operator` is a
   DB-bound *tool*, seeded to `["worker","pentest"]` — so a prompt saying "never
   call it" is only advisory and the model can still pause a run with it (it did:
   the 12/02 Elastic trace). Fix: `PUT /api/tools/ask_operator {agents:[]}` removes
   it from every agent's callable set, so the model **cannot** pause to ask you to
   run a command. Script: `deploy/remote/unbind_ask_operator.py`. Reverse with
   `POST /api/tools/ask_operator/reset` (restores `["worker","pentest"]`). This
   also removes captcha/OTP/2FA asks — intended for autonomous unauth recon.
2. **Worker/pentest prompts rewritten** so an environmental block → *record a fact
   and continue with other in-scope work*, never hand off. The scope/egress guard
   is kept **hard** (never bypass the wall, never reach a blocked/out-of-scope host
   another way). Script: `deploy/remote/no_operator_asks.py`; reset with
   `POST /api/agents/{key}/prompt/reset`. (`soften_prompt.py` is the earlier,
   milder version — superseded.)
3. **Timeouts raised.** Tasks were settling to `terminal state=timeout` from the
   per-agent **wall-clock `run_seconds`** (default 1200s=20min), NOT from the token
   budget or quota. Raised worker/pentest/planner to `run_seconds=3600,
   max_turns=30` via `PUT /api/agents/{key}/config`. The glue also sets a task
   `timeout_seconds=7200` so "extend task" works (an unbounded `timeout_seconds=0`
   task cannot be extended).
4. **Budgets raised** in `~/artex/.env`: intent 4M tokens / 30 turns, task 20M /
   150. ARTEX counts InputTokens+OutputTokens, and InputTokens includes the cached
   context re-sent each turn (~120k with the recon skill), so a worker spends
   ~120k/turn before doing anything. Changing budgets needs `docker compose up -d`.
5. **Redundant first-touch gate off:** `GLUE_TARGET_GATE=false` — the glue already
   gates and scopes, so ARTEX's own target gate is off.
6. **`python`→`python3` symlink** baked into `artex-worker:local` (the base image
   only ships `python3`, unprivileged uid 10001).
7. **Skills baked into the worker image.** ARTEX's runner binds only `/workspace`
   and `/audit` into worker containers, not `/app/skills` — so api-recon's scripts
   and wordlists were missing where the agent's shell runs. `deploy/remote/deploy-artex.sh`
   now bakes `COPY skills /app/skills` into `artex-worker:local` (step 3b).
8. **Traffic capture OFF.** Turning ARTEX traffic capture ON points the worker's
   `CURL_CA_BUNDLE` at the MITM proxy CA, which is never provisioned into the
   worker → all HTTPS fails with `curl 77` / status 000. Keep it off
   (`PUT /api/settings {traffic_capture:false}`) until the CA is baked into the
   worker (same "worker missing files" class — a good upstream task, see
   `docs/HANDOFF-traffic-identification.md`).

### Auto-approve (glue-side, opt-in — removes the human approval gate)

`GLUE_AUTO_APPROVE=true` makes the **poller** dispatch good candidates with no
`glue approve` step: after each poll it auto-approves the newest pending items that
clear the gates below and sends them to ARTEX (`decided_by=auto`). **Enabled on the
live box 2026-12-02** (`~/glue/.env`), currently acting on hackerone hosts (the only
platform with an identity handle set). Toggle off by setting `GLUE_AUTO_APPROVE=false`
and restarting the poller. Gates (all `GLUE_AUTO_APPROVE_*`, defaults shown):

| Knob | Default | Meaning |
|---|---|---|
| `GLUE_AUTO_APPROVE` | `false` | master switch |
| `..._REQUIRE_PUBLIC` | `true` | only resolvable (public DNS) hosts — the "good candidate" filter |
| `..._MIN_SCORE` | `40` | score floor (= the queue's own min, so "resolvable" is the real filter) |
| `..._REQUIRE_ROE` | `true` | skip platforms with no identity handle (never fire untagged traffic) |
| `..._MAX_PER_POLL` | `3` | throttle: max dispatches per 300s poll (drains the backlog gradually, caps quota/ARTEX load) |
| `..._MAX_INFLIGHT` | `4` | **capacity gate**: never let more than N ARTEX tasks run at once (each holds a Docker sandbox; a box's address pool is finite). `0` = uncapped. Backlog waits in the pending queue, not as paused tasks. |
| `..._SCOPE` | `GLUE_SCOPE_MODE` | scope breadth (`host`/`root`/`program`) for auto tasks |
| `..._PROGRAMS` | `` (all) | comma allowlist of `program_id`s — pin auto-approve to programs you've vetted |
| `..._MIN_EV` | `0` | **EV floor** (0 = gate off; the probe still records EV). Only dispatch hosts a cheap tagged recon probe scored `>=` this (see Expected-value budgeting) |

`glue auto-approve [--limit N] [--scope ...]` runs one pass on demand (handy to drain
the backlog or test); `GLUE_DRY_RUN=true glue auto-approve` lists what *would* go
without dispatching.

**The safety trade-off (by design):** auto-approve removes the one human check Radar
can't do for you — *does this program permit automated testing?* Scope-pinning, the
RoE identity tag and ARTEX's egress wall still apply, but the policy read does not.
Mitigate by vetting programs and pinning `GLUE_AUTO_APPROVE_PROGRAMS`, or keep the
rate low and watch `glue list --status dispatched`. Restarting the poller is a
password-sudo action on the home box; since the service runs as `amine` with
`Restart=always`, `pkill -TERM -f 'radar_glue poll'` (no sudo) forces a config reload.

**One operator-pause path remains by design:** ARTEX's engine still halts a run if
it detects a tight poll-loop / sweep-loop (anti-infinite-loop safety; it records a
`gate_constant` fact for a planner pivot). That is not a "run this command" ask and
is left on as a budget protector. It can be neutralized in `server/engine.go` if a
task ever stalls on it.

`deploy/remote/agents_audit.py` dumps every agent's prompt state (ask_operator
count, never-ask flag, scope-guard flag) and recent tasks with timestamps — run it
first when diagnosing autonomy/handoff behavior.

### Sandbox leak + the reaper (why tasks paused ~30s into creation)

**Symptom:** every new ARTEX task gets auto-paused ~30s after creation; `glue list
--status dispatched` keeps growing but nothing makes progress.

**Root cause (ARTEX-side):** ARTEX creates a per-task Docker network (`artex-task-N`)
plus worker/proxy containers, but **never tears them down** when a task reaches a
terminal state (`done`/`timeout`/`failed`) or is paused. The networks accumulate
until Docker's default address pool (~31 `/24`s) is **fully subnetted** — after which
every *new* task fails `network create` ("all predefined address pools have been
fully subnetted") and the orchestrator pauses it ~30s in. It is **not** a Kafka or a
goal/scope problem; check `docker network ls | grep -c artex-task-` vs
`docker network ls -q | wc -l`.

**Two durable glue-side mitigations (both live 2026-12-02):**
1. **Capacity gate** (`GLUE_AUTO_APPROVE_MAX_INFLIGHT=4`): the poller reads
   `active_task_count()` before each auto-approve pass and dispatches only up to the
   free headroom, so it never floods one box past N concurrent sandboxes. The backlog
   waits safely in the pending queue.
2. **Reaper** (`glue reap [--dry-run]`, `glue/artex_radar_glue/maintenance.py`): removes
   the network + containers of any task ARTEX no longer reports as **running**
   (terminal, paused, or a 404 orphan). Safe — a paused task's sandbox is recreated by
   ARTEX on resume. **Runs on `amine`'s crontab every 10 min** (`*/10 * * * * cd
   $HOME/glue && .venv/bin/python -m artex_radar_glue reap >> $HOME/glue/reap.log 2>&1`);
   no sudo needed (it only touches `docker`, and `amine` is in the `docker` group).

The proper upstream fix is ARTEX tearing down its own sandbox on a task reaching a
terminal/paused state (in `sandbox/docker.go`) — until then the reaper reclaims them.

---

## Redeploy / admin runbook

All deploy tooling is in `deploy/remote/` and runs from the Windows box over SSH:

| Script | Purpose |
|---|---|
| `rexec.py` | paramiko remote exec/put/probe. Connection via env (`RHOST/RUSER/RKEY/RPASS/RPORT`, `RSUDO` for sudo-over-stdin). |
| `deploy-radar.sh` | (re)deploy Radar to the Exoscale VM. Ships a **tarball of the local working copy via scp** (the GitHub repo is private → a VM can't `git clone` it). Skips the clone if `/opt/bounty-radar/docker-compose.yml` exists. |
| `deploy-artex.sh` | (re)deploy/rebuild ARTEX on the Ubuntu box; step 3b bakes skills into `artex-worker:local`. |
| `setup_artex.py` | create/verify the Kimi LLM profile + initial config. |
| `no_operator_asks.py`, `unbind_ask_operator.py`, `soften_prompt.py`, `append_roe.py`, `agents_audit.py` | one-off ARTEX config edits (see Autonomy section). |

**Gotchas that bit and will bite again:**
- **Private repo → no clone on a fresh VM** (`could not read Username`). Deploy
  ships a tarball via scp instead.
- **Default python on the VMs is 3.14**, but Radar's pyproject requires `<3.14`.
  Deploy uses **`uv` to fetch CPython 3.13** for the app venv.
- **Radar disk fills from the Kafka cert firehose.** The 10 GB disk filled in ~2h
  once (Redis then refused writes). VM was resized to ~48 GB; retention is capped
  in `/opt/bounty-radar/docker-compose.override.yml` (Kafka 12h/5GB, Redis save on).
- **SFTP is flaky on the home box** — push files with base64-over-exec.
- **Kafka topics vanish on reboot → the whole live feed dies silently.** Kafka has
  no explicit `KAFKA_LOG_DIRS`, so it writes to the image default `/tmp/kafka-logs`
  (ephemeral) while the persistent `kafka-data` volume at `/var/lib/kafka/data` sits
  empty and unused. Auto-create is off and `kafka-init` is a one-shot (`restart:
  "no"`) that does **not** re-run on reboot — so after a restart/recreate the
  `ct.certs`/`hits`/`hits.candidates`/`scope.changes` topics are gone, the ingestor
  loops on `ERROR Topic ct.certs not found in cluster metadata`, and `certs_per_minute`
  reads **0** while hits still trickle from the certspotter/crtsh verification path
  (so it looks "mostly alive"). **Symptom check:** `GET /api/v1/stats` → `certs_per_minute:0`,
  and `kafka-topics.sh --list` shows only `__consumer_offsets`. **Immediate fix:**
  `docker compose up kafka-init` (idempotent) to recreate the topics; ingestion
  resumes within seconds. **Durable fix (applied):** `bounty-radar.service` now has
  `ExecStartPre=... docker compose run --rm -T kafka-init`, so topics are always
  (re)created before the pipeline starts. **Still open:** point `KAFKA_LOG_DIRS` at
  `/var/lib/kafka/data` so the mounted volume is actually used and topics+data
  survive a container recreate (needs a one-time kafka recreate + re-init).

---

## Repository layout

```
glue/                     the Radar→(gate)→ARTEX glue (Python, httpx + stdlib sqlite3)
  artex_radar_glue/
    config.py             all GLUE_* env knobs
    store.py              SQLite pending queue (date-sorted default) + resolve tracking
    radar_client.py       Radar REST client (iter_hits, register_hunter, get_program)
    artex_client.py       ARTEX client (JWT login, Kimi profile, create_task, scope)
    targeting.py          host → scope kind/value + goal text
    dispatcher.py         plan_scope + dispatch + RoE compliance suffix
    poller.py             poll_once: noise-drop + DNS resolve → queue
    resolve.py            pub/priv/unresolved DNS classification
    recon.py              cheap RoE-tagged, scope-pinned HTTP probe (pre-dispatch)
    ev.py                 deterministic expected-value scoring from probe signals
    creds.py              authenticated-hunting: per-program account store + credentials builder
    noise.py              is_noise (CI/preview/UUID/EC2-id)
    cli.py                the `glue` CLI
  tests/                  unit tests (offline)
artex/
  .env.kimi.example       ARTEX env additions (budgets, pacing, sandbox, egress)
  create_kimi_profile.sh  create+activate the Kimi profile
deploy/
  exoscale/               Terraform for the Radar node (+ cloud-init)
  remote/                 SSH deploy + ARTEX-config tooling (see runbook); id_ed25519 gitignored
  systemd/                artex-radar-glue-poller.service
docs/
  per-engagement-runbook.md          per-engagement checklist
  HANDOFF-traffic-identification.md   task: native X-Bug-Bounty header injection in ARTEX
```

---

## RoE / traffic identification

Bug-bounty programs require identifying your traffic (a handle in the UA or an
`X-Bug-Bounty` header). Current state: `GLUE_HACKERONE_HANDLE=hrissa` injects the
HackerOne handle via UA; the dispatcher's `compliance_suffix` adds the right
identity per platform. Bugcrowd's `X-Bug-Bounty: <handle>` header needs
`GLUE_BUGCROWD_HANDLE` set (still empty — pending a Bugcrowd account). Native,
reliable header injection inside ARTEX is a separate task: see
`docs/HANDOFF-traffic-identification.md` (the recording proxy at `:8788` is the
MITM injection point; the egress-proxy is CONNECT-only and can't MITM HTTPS).

---

## Corrections to the original setup guide (verified against both repos)

| Topic | Guide said | Reality |
|---|---|---|
| Kimi base URL | `api.kimi.com/coding/` | that's mainland-China; overseas is **`api.kimi.ai/coding/`** |
| Kimi model | `k3` | flagship is **`k3.1-pro`**; a bad id silently falls back to "K2.8 without thinking" |
| Thinking | "keep it on" | `k3.1-pro` **400s** if thinking is off, and ARTEX's env LLM path can't enable it → you **must** use an ARTEX **LLM profile** |
| ARTEX task target | pass a host | `POST /api/tasks` has **no target field**; host goes in `goal` (≥80 chars, must contain a URL) |
| ARTEX scope | set at create | manual scope is a separate `POST /api/tasks/{id}/scope` |
| ARTEX auth | API key | **JWT bearer** via `POST /api/auth/login` (username `ARTEX`) |
| Radar → glue | "new-host webhook" | no global webhook; **poll `/api/v1/hits`** with `X-API-Key` |
| Radar "automation allowed" | assumed | **no such field** — the operator reads the program policy |

---

## Safety model

- **Discovery and testing are separate processes on separate hosts.** The poller
  only writes to a local queue.
- **Approval is explicit.** `glue approve` dispatches only after the operator
  confirms; it prints the program policy URL. Radar cannot tell you whether a
  program permits automated testing — you check the policy.
- **Scope is pinned twice:** the glue adds an operator-approved ARTEX scope row for
  exactly the one host, and ARTEX's egress wall + required sandbox are the real
  containment. The agent is autonomous *within* that wall, never through it.
- **One host per task.** The goal restricts activity to the single asset.

## Caveats

- **Quota, not money, is the limit.** Autonomous ARTEX on a coding-plan
  subscription drains a weekly quota — but in practice it's generous: 7 tasks over
  ~6h used ~2% of the weekly Vivace quota.
- **Verify every finding by hand** before it goes near a report; submit manually,
  in your own words, per the program's format.
- **The egress wall has gaps** (IPv4-only, CDN-shared IPs). Strong, not a guarantee.
- **Re-confirm the Kimi endpoints** in the Console before a real run — they move.

See `docs/per-engagement-runbook.md` for the per-engagement checklist.
