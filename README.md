# artex-radar-ops

A **human-gated** bridge from [Bounty Radar](https://github.com/Amineharrabi/bounty-radar-full)
(continuous recon) to [ARTEX](https://github.com/BaaRai/ARTEX) (autonomous pentest
agent), with Terraform to host Radar on **Exoscale** and scripts to run ARTEX on
a **Kimi Code** subscription.

The design rule, straight from the ARTEX+Kimi guide this implements: **a human
decision always sits between "a new host appeared" and "a tool touches it."**
Nothing here auto-wires discovery to testing.

```
  Exoscale VM                         Your own Linux box
  ┌────────────────────┐              ┌───────────────────────────────────────┐
  │ Bounty Radar        │   HTTPS      │  glue poller ──► pending queue (SQLite)│
  │ (certstream→Kafka→  │◄────poll─────│                      │                 │
  │  Mongo, /api/v1)    │  X-API-Key   │          operator ── glue approve ◄────┤
  └────────────────────┘              │                      │                 │
     discovery, 24/7                  │          dispatch ──► ARTEX (loopback)  │
                                      │                       k3.1-pro via Kimi │
                                      │                       egress-guard wall │
                                      └───────────────────────────────────────┘
```

**Why this topology:** ARTEX binds to loopback and is the component that actually
touches targets, so it stays on a host you control; Exoscale runs only the
always-on discovery node. The glue lives *next to ARTEX* and polls Radar
remotely, so ARTEX is never exposed to the internet except toward approved
targets.

---

## Repository layout

```
glue/                     the Radar→(gate)→ARTEX glue service (Python, httpx)
  artex_radar_glue/       package: config, store, radar_client, artex_client,
                          targeting, poller, dispatcher, cli
  tests/                  unit tests (17, all offline)
  .env.example
artex/                    point ARTEX at Kimi + per-engagement egress lists
  .env.kimi.example       ARTEX env additions (budgets, pacing, sandbox, egress)
  create_kimi_profile.sh  create+activate the Kimi LLM profile (the real driver)
  egress-guard-lists/     scope-domains.txt / scope-cidrs.txt templates
deploy/
  exoscale/               Terraform for the Radar node (+ cloud-init)
  systemd/                unit for the glue poller
docs/
  per-engagement-runbook.md
```

---

## Corrections to the original setup guide (verified against both repos)

These were checked against the actual ARTEX and Radar source, and the official
Kimi docs. They matter.

| Topic | Guide said | Reality | Where it's handled |
|---|---|---|---|
| Kimi base URL | `api.kimi.com/coding/` | That's **mainland-China**. Overseas is **`api.kimi.ai/coding/`** | defaults in glue + `.env.kimi` |
| Kimi model | `k3` | Current flagship is **`k3.1-pro`**; a mistyped id silently falls back to "K2.8 without thinking" | `GLUE_KIMI_MODEL` |
| Thinking | "keep it on" | `k3.1-pro` **400s** if thinking is off — and ARTEX's **env LLM path can't enable thinking** | profile w/ `thinking_type=enabled` |
| ARTEX LLM via env | implied sufficient | For k3.1-pro you **must** use an ARTEX **LLM profile** (only it has `thinking_type`) | `create_kimi_profile.sh`, `glue artex-setup` |
| ARTEX task target | pass a host/target | `POST /api/tasks` has **no target field**; host goes in `goal` (≥80 chars, must contain a URL) | `targeting.build_goal` |
| ARTEX scope | set at create | manual scope is a **separate** `POST /api/tasks/{id}/scope` (`source=manual`, approved) | `artex_client.add_scope` |
| ARTEX auth | API key | **JWT bearer** via `POST /api/auth/login` (username must be `ARTEX`) | `artex_client` |
| Radar → glue | "new-host webhook" | No global webhook env; webhooks are per-watchlist + SSRF-blocked. **Poll `/api/v1/hits`** with `X-API-Key` instead | `radar_client`, poll mode |
| Radar "automation allowed" | assumed available | **No such field exists** in Radar — the operator must read the program policy | the approval gate |

---

## Quick start

### Prerequisites
- An **Exoscale** account + an IAM API key/secret (for Terraform).
- A host you control for ARTEX: **Linux** (the egress-guard firewall is Linux-only), Docker, ~8 GB+ RAM, not co-located with Radar.
- An **active Kimi Code subscription** and a key from the **Code Console**
  (`https://www.kimi.com/code/console`) — *not* a `platform.moonshot.ai` key.
- Python 3.10+ on the ARTEX box for the glue.
- `terraform` ≥ 1.5 locally (the HCL here was written but not machine-validated in this environment — run `terraform validate` before `apply`).

> I can't provision your Exoscale account, enter your Exoscale/Kimi/ARTEX
> credentials, or create accounts — those steps are yours. Everything below is
> ready to run; the secrets are blanks you fill.

### A — Host Radar on Exoscale
```bash
cd deploy/exoscale
cp terraform.tfvars.example terraform.tfvars   # fill in ssh key, allowed_cidrs, admin token
export TF_VAR_exoscale_api_key=...  TF_VAR_exoscale_api_secret=...
terraform init
terraform validate
terraform apply
```
Outputs give you the instance IP and the `radar_api_url`. If you set
`radar_domain`, point its DNS A record at the IP first so Caddy can get a cert.
Cloud-init brings up the Kafka/Redis/Mongo/certstream infra and the Radar
pipeline under systemd. Lock `allowed_cidrs` to your own IP — it is not allowed
to be `0.0.0.0/0`.

### B — Point ARTEX at Kimi (on your box)
1. Install ARTEX per its repo (`docker compose up -d --build`, grab the setup
   token from `docker compose logs`, set the admin password at `/setup`).
2. Append `artex/.env.kimi.example` values to ARTEX's `.env` (budgets, `quiet`
   pacing with an identifying UA, `ARTEX_SANDBOX=required`, loopback bind).
3. Create the Kimi **profile** (this is what actually runs k3.1-pro with thinking):
   ```bash
   ARTEX_PASSWORD=... KIMI_API_KEY=... ./artex/create_kimi_profile.sh
   ```
   or, once the glue is configured, `python -m artex_radar_glue artex-setup --test`.
4. Turn on the network wall (per engagement): fill `egress-guard/lists/*` with
   **only** the program's in-scope assets, start in `EGRESS_MODE=monitor`,
   review `egress-guard/report.sh`, then switch to `enforce`.

### C — Install the glue (on your box, next to ARTEX)
```bash
cd glue
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install .
cp .env.example .env            # fill GLUE_RADAR_BASE_URL, GLUE_KIMI_API_KEY, GLUE_ARTEX_PASSWORD
glue radar-register --name <you>   # creates a Radar hunter key (shown once) -> GLUE_RADAR_API_KEY
glue doctor                        # verifies Radar + ARTEX connectivity
```
Run the poller continuously with `deploy/systemd/artex-radar-glue-poller.service`.

### D — Daily flow
```bash
glue list                 # new in-scope hosts waiting (highest score first)
glue show <id>            # host, program, POLICY URL, derived scope + goal
#   ↑ open the policy URL. Confirm the host is in LIVE scope AND the program
#     PERMITS automated testing. Radar cannot tell you this.
glue approve <id>         # the GATE — type the host to confirm; dispatches to ARTEX
glue status <id> --findings   # ARTEX task status + findings
glue reject <id> --note "out of scope"
```

---

## The safety model

- **Discovery and testing are separate processes on separate hosts.** The poller
  only ever writes to a local queue.
- **Approval is explicit and interactive.** `glue approve` prints the program
  policy URL and makes you retype the host before anything runs (`--yes` exists
  for scripting but defaults off). `GLUE_DRY_RUN=true` walks the flow without
  creating a task.
- **Scope is pinned twice:** the glue adds an operator-approved ARTEX scope row
  for exactly the one host, and ARTEX's **egress-guard** (fail-closed iptables
  allowlist) is the real network containment. Keep both on.
- **One host per task.** The goal text restricts activity to the single asset and
  asks ARTEX not to pivot; `target_gate` is on by default.

## Caveats (do not skip)
- **Quota, not money, is the limit.** Autonomous ARTEX on a coding-plan
  subscription drains a weekly quota fast; run few, high-value hosts first. The
  budgets in `.env.kimi` are starting points.
- **Coding plan, non-coding workload.** The Kimi subscription is sold for coding
  assistants; heavy autonomous pentest use may be throttled or flagged. Nothing
  here changes that.
- **The egress-guard has gaps** (IPv4-only, CDN-shared IPs, exfil via allowed
  hosts). Strong wall, not a guarantee.
- **Verify every finding by hand** before it goes near a report. Submit manually,
  in your own words, per the program's format.
- **Re-confirm the Kimi endpoints** in the Console before a real run — they move.

See `docs/per-engagement-runbook.md` for the per-engagement checklist.
