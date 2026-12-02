# Per-engagement runbook

Run this for **each program** you point ARTEX at. The whole point is that steps
2–4 cannot be skipped by automation.

## 0. Prereqs (once)
- [ ] Radar node up on Exoscale (`terraform apply` in `deploy/exoscale`).
- [ ] ARTEX up on your box, Kimi profile created (`create_kimi_profile.sh`), `glue doctor` green.
- [ ] Glue poller running (`artex-radar-glue-poller.service`).

## 1. Confirm the program allows automated testing
- [ ] Open the program's policy page. Confirm it **permits automated/scanner
      testing** (many don't). If unsure, do not proceed — Radar cannot tell you this.
- [ ] Note the written in-scope assets and any rate/UA requirements.

## 2. Arm the network wall (ARTEX box)
- [ ] Put **only** the program's in-scope domains in `egress-guard/lists/scope-domains.txt`
      and CIDRs in `scope-cidrs.txt`. Nothing else.
- [ ] Start the egress overlay in **monitor**:
      `EGRESS_MODE=monitor docker compose -f docker-compose.yml -f docker-compose.egress.yml up -d`
- [ ] Review `sudo egress-guard/report.sh` — confirm it would allow only in-scope names.
- [ ] Switch to **enforce**: set `EGRESS_MODE=enforce` and restart the egress-guard.

## 3. Pacing & budgets
- [ ] `ARTEX_NOISE_PROFILE=quiet` and an identifying `ARTEX_TARGET_USER_AGENT`
      (match the program's UA requirement).
- [ ] Budgets at the `.env.kimi` starting values; watch Kimi Console quota after run 1.

## 4. Pick a host and approve it (the gate)
- [ ] `glue list` — review the queue, highest Radar score first.
- [ ] `glue show <id>` — open the **POLICY URL**, confirm the host is in **live**
      scope and automation is permitted.
- [ ] `glue approve <id>` — retype the host to confirm. This creates one ARTEX
      task, scoped (operator-approved) to that single host, Kimi-backed.

## 5. Run, watch, verify
- [ ] `glue status <id> --findings` to follow the task.
- [ ] **Verify every finding by hand.** Autonomous output is noisy and duplicate-heavy.
- [ ] Reject the rest: `glue reject <id> --note "..."`.

## 6. Submit
- [ ] Write the report yourself, in your own words, per the program's format.
      Never paste raw autonomous output.

## Teardown / between engagements
- [ ] Clear the egress-guard scope lists (or replace with the next program's).
- [ ] `terraform destroy` the Radar node if you don't need continuous discovery
      (or leave it running — it's the cheap, always-on part).
