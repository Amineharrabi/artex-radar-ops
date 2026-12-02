# Handoff: native target-traffic identification (X-Bug-Bounty) for ARTEX

**For:** an agent upstreaming this into the ARTEX repo (`github.com/BaaRai/ARTEX`).
**Why:** bug-bounty programs require you to tag outbound traffic (e.g. Bugcrowd:
`X-Bug-Bounty: <handle>` on **every** request). Untagged traffic gets blocked and
**invalidates submissions**. ARTEX has no way to guarantee this today.

## What exists in ARTEX now (verified)
- Egress only sets the **User-Agent**, nothing else:
  - `egress/egress.go` — `Profile` struct (~L37) has `UserAgent string` (~L48) and
    only that; `RoundTrip` (~L474) does `req.Header.Set("User-Agent", ua)` when the
    request has none. This transport is used by ARTEX's **own** HTTP tools
    (WebFetch, http custom tools, enrich probe) — **not** agent `curl`.
- Agent `curl`/Bash traffic goes through the per-task egress proxy
  `cmd/artex-egress-proxy` (HTTP CONNECT :3128 / SOCKS5 :1080). It **tunnels**
  HTTPS via CONNECT, so it **cannot** inject a header into encrypted traffic.
- The recording proxy (`:8788`) MITM-decrypts when traffic capture is on — the one
  place HTTPS requests are in cleartext and could be rewritten.
- Intercept rules (`server/intercept.go`) only do `allow|deny|ask` — no header edit.
- Per-agent config `PUT /api/agents/{key}/config` carries `run_seconds`/`max_turns`;
  the LLM profile has a `user_agent` (for LLM calls, not targets).

**Conclusion:** no native arbitrary-header injection on target traffic exists.

## Current workaround (in this repo, `artex-radar-glue`) — instruction-based only
The glue injects a per-platform rule into each task **goal**
(`dispatcher.compliance_suffix`) and a standing rule in the worker/pentest
**prompts**, telling the agent to add `X-Bug-Bounty: <handle>` (Bugcrowd) or the
UA handle (HackerOne) to every request. It works because the agent mostly uses
`curl -H`, but it is **not enforced** — a forgotten request goes untagged.

## What to build in ARTEX (the proper fix)
Make identification **enforced**, configurable, and per-task:

1. **Egress `Profile.Headers`** — add `Headers map[string]string` beside
   `UserAgent` in `egress/egress.go`. Populate from a new env
   `ARTEX_TARGET_HEADERS` (newline/`;`-separated `Name: value`) in the profile
   loader, and set each (if absent) in `RoundTrip`. This covers ARTEX's own HTTP
   tools.
2. **Recording-proxy injection** — in the MITM/recording path (`:8788`), inject
   the same header set on every decrypted target request. This is what covers
   agent `curl` over the CONNECT tunnel (the only HTTPS-cleartext point). Gate on
   "identity headers configured", independent of whether capture is being stored.
3. **Per-task override** — add an `identity_headers` field to the task
   (`createTaskReq` / tasks table), set at creation, so different programs get
   different headers (Bugcrowd `X-Bug-Bounty`, others as needed). Falls back to the
   global `ARTEX_TARGET_HEADERS`.
4. **UI/setting + validation** — reuse the `ValidateUserAgent` style (reject
   control chars / overlong) so a bad value can't break every request.

### Acceptance
- Approve a Bugcrowd task; every request ARTEX sends to the target (WebFetch,
  http tools, **and** agent `curl`) carries `X-Bug-Bounty: <handle>`, verifiable in
  the recording proxy's captured requests.
- Empty config = unchanged behavior.

### Files to touch
`egress/egress.go`, the recording-proxy handler, `server/` task-create +
tasks schema, `.env.example`. Keep it opt-in and per-platform-agnostic.
