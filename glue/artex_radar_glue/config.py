"""Configuration, loaded from environment (and an optional .env file).

No third-party settings library — a tiny .env parser keeps the dependency
surface to just httpx. All knobs are prefixed so they can live alongside the
ARTEX and Radar env without collision.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(path: str | os.PathLike[str]) -> None:
    """Minimal .env loader: KEY=VALUE lines, # comments, optional quotes.

    Does not override variables already present in the real environment.
    """
    p = Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = _strip_env_value(val.strip())
        if key and key not in os.environ:
            os.environ[key] = val


def _strip_env_value(val: str) -> str:
    """Normalize a raw .env value: quotes and (unquoted) inline comments.

    A quoted value keeps everything inside the quotes verbatim, so a '#' in a
    secret or URL survives. An unquoted value is truncated at the first '#'
    that follows whitespace -- i.e. `true   # note` -> `true`, while
    `http://h#frag` and `br_ab#cd` (no space before '#') are left intact.
    Without this, a trailing comment became part of the value and silently
    turned a flag like GLUE_REQUIRE_PAID=true into a non-truthy string.
    """
    if val[:1] in ('"', "'"):
        q = val[0]
        end = val.find(q, 1)
        if end != -1:
            return val[1:end]
        return val[1:]
    for i, ch in enumerate(val):
        if ch == "#" and i > 0 and val[i - 1] in " \t":
            val = val[:i]
            break
    return val.strip()


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def _list(name: str) -> list[str]:
    v = os.environ.get(name, "").strip()
    if not v:
        return []
    return [x.strip() for x in v.split(",") if x.strip()]


# Goal text sent to ARTEX. MUST be >= 80 chars AND contain a URL/host so the
# server-side goal gate (server/goal_gate.go, goalMinLen=80) accepts it.
DEFAULT_GOAL_TEMPLATE = (
    "Authorized bug-bounty assessment of the single in-scope asset {url} "
    "(program: {program}). Enumerate the host thoroughly and hunt the full range "
    "of web/API weakness classes. Validate and report EVERY genuinely valid, "
    "reproducible issue at any severity — from informational and misconfiguration "
    "(headers, CORS, cookie flags, open redirect, info/version disclosure) up to "
    "critical (access control, injection, SSRF, RCE, auth bypass, account takeover). "
    "Capture concise proof for each, invest most effort where impact is highest, and "
    "stop when the asset is exhausted. Stay strictly within this one asset and do not "
    "pivot to any other host."
)


@dataclass
class Config:
    # --- Bounty Radar (remote, on Exoscale) ---
    radar_base_url: str = ""
    radar_api_key: str = ""
    radar_min_score: int = 40
    radar_novelty: str = "new"          # new | unverified | "" (any)
    radar_platforms: list[str] = field(default_factory=list)
    radar_program_ids: list[str] = field(default_factory=list)
    radar_poll_interval: int = 300      # seconds
    radar_page_limit: int = 200
    drop_noise: bool = True             # skip per-tenant/instance CT noise at poll time
    noise_extra_patterns: list[str] = field(default_factory=list)
    require_paid: bool = True           # drop hits from VDP / no-bounty programs at ingest (no charity work)

    # --- Researcher identity (rules of engagement — tag your traffic) ---
    # Bugcrowd REQUIRES  X-Bug-Bounty: <handle>  on every request or it blocks you
    # and invalidates submissions. HackerOne wants your handle in the UA.
    bugcrowd_handle: str = ""
    hackerone_handle: str = ""
    researcher_handle: str = ""        # generic fallback for other platforms

    # --- ARTEX (local, loopback) ---
    artex_base_url: str = "http://127.0.0.1:8787"
    artex_username: str = "ARTEX"       # ARTEX requires this exact username
    artex_password: str = ""
    artex_setup_token: str = ""         # first-run only (printed to ARTEX stderr)
    artex_verify_tls: bool = True

    # --- Kimi LLM profile inside ARTEX ---
    llm_profile_name: str = "kimi"
    llm_profile_ids: list[str] = field(default_factory=list)  # override; else resolve by name
    kimi_api_key: str = ""              # Kimi Code Console key (used only to create the profile)
    kimi_base_url: str = "https://api.kimi.ai/coding/"        # overseas endpoint
    kimi_model: str = "k3.1-pro"
    kimi_thinking_type: str = "enabled"  # k3.1-pro REQUIRES thinking on (400 otherwise)
    kimi_reasoning_effort: str = "high"
    kimi_context_window_k: int = 256
    kimi_max_tokens: int = 32000

    # --- glue behaviour ---
    db_path: str = "glue.db"
    goal_template: str = DEFAULT_GOAL_TEMPLATE
    scope_mode: str = "root"            # host | root | program (default scope breadth)
    # Per-task wall-clock cap (seconds). >0 makes the task bounded AND extendable
    # in the ARTEX UI ("Extend by 15m" needs a non-zero timeout). 0 = unbounded
    # (not extendable). Generous by default since quota is not the constraint.
    task_timeout_seconds: int = 7200    # 2h
    # The glue already does the human approval + scoping, so ARTEX's own first-touch
    # gate is redundant friction — off by default. The per-task sandbox + egress
    # proxy still contain the agent regardless.
    target_gate: bool = False
    dry_run: bool = False
    http_timeout: int = 30

    # --- auto-approve (optional: dispatch good candidates WITHOUT the manual gate) ---
    # OFF by default. When on, the poller auto-approves + dispatches pending items
    # that resolve to a public IP and clear the gates below, with NO human policy
    # review. Radar cannot tell you whether a program permits automated testing, so
    # only enable this for programs you have confirmed allow it (optionally pin that
    # set with auto_approve_programs). Scope-pinning, the RoE tag and ARTEX's egress
    # wall still apply; the human policy check does not. All reversible via the flag.
    auto_approve: bool = False
    auto_approve_min_score: int = 40          # score floor (default = queue min_score)
    auto_approve_require_public: bool = True  # only resolvable (public DNS) hosts
    auto_approve_require_roe: bool = True      # skip platforms with no identity handle set
    auto_approve_max_per_poll: int = 3         # throttle: max dispatches per poll cycle
    auto_approve_max_inflight: int = 4         # cap concurrent ARTEX tasks (0 = uncapped); don't flood a single box
    auto_approve_scope: str = ""               # "" = use scope_mode; else host|root|program
    auto_approve_programs: list[str] = field(default_factory=list)  # allowlist; empty = all
    auto_approve_min_ev: int = 0               # EV floor for auto-dispatch (0 = gate OFF; probe still records EV)

    # --- expected-value probe (cheap, RoE-tagged recon before an expensive hunt) ---
    # The poller probes publicly-resolvable pending hosts with a few tagged GETs and
    # scores how worthwhile a hunt is (recon.py + ev.py). Quota-free (no Kimi). The
    # score is advisory until GLUE_AUTO_APPROVE_MIN_EV > 0 turns it into a gate.
    ev_enabled: bool = True
    ev_timeout: int = 6                        # per-request timeout (s)
    ev_batch: int = 40                         # max hosts probed per poll
    ev_max_attempts: int = 2                   # give up probing after this many tries
    ev_paths: list[str] = field(default_factory=list)  # override the well-known path list

    # --- authenticated hunting (test accounts + self-registration) ---
    # Give the swarm what an experienced hacker has: a logged-in session. Test
    # accounts for a program are kept in a gitignored 0600 JSON store (see
    # creds.py / `glue creds`); at dispatch they are attached to the ARTEX task
    # and the goal tells the agent to work the authenticated access-control
    # matrix. With no stored accounts, self-registration stubs make the flow
    # fully autonomous (empty password => the agent registers + records it).
    auth_enabled: bool = True
    auth_self_register: bool = True            # top up to auth_accounts by self-registering
    auth_accounts: int = 2                     # identities per task (>=2 enables access-control pivots)
    auth_email_domain: str = ""               # catch-all domain for generated signup addresses (blank = bare handle)
    auth_email_strategy: str = "catchall"      # catchall (domain, arbitrary local part) | gmail-dots
    auth_email_base: str = ""                 # gmail-dots: the plain Gmail local part to vary with dots
    auth_policy_check: bool = True             # tell the agent to check the program policy for issued creds first
    auth_store_path: str = "credentials.json"  # per-program account store (gitignored, chmod 600)

    # --- DNS resolve check (flag + re-check; never auto-reject) ---
    resolve_enabled: bool = True
    resolve_recheck_hours: float = 24.0   # keep re-checking unresolved items this long
    resolve_timeout: int = 5              # per-host DNS timeout (s)
    resolve_workers: int = 12             # concurrency for a resolve pass
    resolve_batch: int = 300              # max hosts resolved per poll

    @classmethod
    def load(cls, env_file: str | None = ".env") -> "Config":
        if env_file:
            _load_dotenv(env_file)
        c = cls()
        c.radar_base_url = os.environ.get("GLUE_RADAR_BASE_URL", c.radar_base_url).rstrip("/")
        c.radar_api_key = os.environ.get("GLUE_RADAR_API_KEY", c.radar_api_key)
        c.radar_min_score = _int("GLUE_RADAR_MIN_SCORE", c.radar_min_score)
        c.radar_novelty = os.environ.get("GLUE_RADAR_NOVELTY", c.radar_novelty)
        c.radar_platforms = _list("GLUE_RADAR_PLATFORMS") or c.radar_platforms
        c.radar_program_ids = _list("GLUE_RADAR_PROGRAM_IDS") or c.radar_program_ids
        c.radar_poll_interval = _int("GLUE_RADAR_POLL_INTERVAL", c.radar_poll_interval)
        c.radar_page_limit = _int("GLUE_RADAR_PAGE_LIMIT", c.radar_page_limit)
        c.drop_noise = _bool("GLUE_DROP_NOISE", c.drop_noise)
        c.noise_extra_patterns = _list("GLUE_NOISE_PATTERNS") or c.noise_extra_patterns
        c.require_paid = _bool("GLUE_REQUIRE_PAID", c.require_paid)

        c.bugcrowd_handle = os.environ.get("GLUE_BUGCROWD_HANDLE", c.bugcrowd_handle)
        c.hackerone_handle = os.environ.get("GLUE_HACKERONE_HANDLE", c.hackerone_handle)
        c.researcher_handle = os.environ.get("GLUE_RESEARCHER_HANDLE", c.researcher_handle)
        c.artex_base_url = os.environ.get("GLUE_ARTEX_BASE_URL", c.artex_base_url).rstrip("/")
        c.artex_username = os.environ.get("GLUE_ARTEX_USERNAME", c.artex_username)
        c.artex_password = os.environ.get("GLUE_ARTEX_PASSWORD", c.artex_password)
        c.artex_setup_token = os.environ.get("GLUE_ARTEX_SETUP_TOKEN", c.artex_setup_token)
        c.artex_verify_tls = _bool("GLUE_ARTEX_VERIFY_TLS", c.artex_verify_tls)

        c.llm_profile_name = os.environ.get("GLUE_LLM_PROFILE_NAME", c.llm_profile_name)
        c.llm_profile_ids = _list("GLUE_LLM_PROFILE_IDS") or c.llm_profile_ids
        c.kimi_api_key = os.environ.get("GLUE_KIMI_API_KEY", c.kimi_api_key)
        c.kimi_base_url = os.environ.get("GLUE_KIMI_BASE_URL", c.kimi_base_url)
        c.kimi_model = os.environ.get("GLUE_KIMI_MODEL", c.kimi_model)
        c.kimi_thinking_type = os.environ.get("GLUE_KIMI_THINKING_TYPE", c.kimi_thinking_type)
        c.kimi_reasoning_effort = os.environ.get("GLUE_KIMI_REASONING_EFFORT", c.kimi_reasoning_effort)
        c.kimi_context_window_k = _int("GLUE_KIMI_CONTEXT_WINDOW_K", c.kimi_context_window_k)
        c.kimi_max_tokens = _int("GLUE_KIMI_MAX_TOKENS", c.kimi_max_tokens)

        c.db_path = os.environ.get("GLUE_DB_PATH", c.db_path)
        c.goal_template = os.environ.get("GLUE_GOAL_TEMPLATE", c.goal_template)
        mode = os.environ.get("GLUE_SCOPE_MODE", c.scope_mode).strip().lower()
        c.scope_mode = mode if mode in ("host", "root", "program") else "root"
        c.target_gate = _bool("GLUE_TARGET_GATE", c.target_gate)
        c.task_timeout_seconds = _int("GLUE_TASK_TIMEOUT_SECONDS", c.task_timeout_seconds)
        c.dry_run = _bool("GLUE_DRY_RUN", c.dry_run)
        c.http_timeout = _int("GLUE_HTTP_TIMEOUT", c.http_timeout)

        c.auto_approve = _bool("GLUE_AUTO_APPROVE", c.auto_approve)
        c.auto_approve_min_score = _int("GLUE_AUTO_APPROVE_MIN_SCORE", c.auto_approve_min_score)
        c.auto_approve_require_public = _bool("GLUE_AUTO_APPROVE_REQUIRE_PUBLIC", c.auto_approve_require_public)
        c.auto_approve_require_roe = _bool("GLUE_AUTO_APPROVE_REQUIRE_ROE", c.auto_approve_require_roe)
        c.auto_approve_max_per_poll = _int("GLUE_AUTO_APPROVE_MAX_PER_POLL", c.auto_approve_max_per_poll)
        c.auto_approve_max_inflight = _int("GLUE_AUTO_APPROVE_MAX_INFLIGHT", c.auto_approve_max_inflight)
        ascope = os.environ.get("GLUE_AUTO_APPROVE_SCOPE", c.auto_approve_scope).strip().lower()
        c.auto_approve_scope = ascope if ascope in ("host", "root", "program") else ""
        c.auto_approve_programs = _list("GLUE_AUTO_APPROVE_PROGRAMS") or c.auto_approve_programs
        c.auto_approve_min_ev = _int("GLUE_AUTO_APPROVE_MIN_EV", c.auto_approve_min_ev)

        c.ev_enabled = _bool("GLUE_EV_ENABLED", c.ev_enabled)
        c.ev_timeout = _int("GLUE_EV_TIMEOUT", c.ev_timeout)
        c.ev_batch = _int("GLUE_EV_BATCH", c.ev_batch)
        c.ev_max_attempts = _int("GLUE_EV_MAX_ATTEMPTS", c.ev_max_attempts)
        c.ev_paths = _list("GLUE_EV_PATHS") or c.ev_paths

        c.auth_enabled = _bool("GLUE_AUTH_ENABLED", c.auth_enabled)
        c.auth_self_register = _bool("GLUE_AUTH_SELF_REGISTER", c.auth_self_register)
        c.auth_accounts = _int("GLUE_AUTH_ACCOUNTS", c.auth_accounts)
        c.auth_email_domain = os.environ.get("GLUE_AUTH_EMAIL_DOMAIN", c.auth_email_domain)
        strat = os.environ.get("GLUE_AUTH_EMAIL_STRATEGY", c.auth_email_strategy).strip().lower()
        c.auth_email_strategy = strat if strat in ("catchall", "gmail-dots") else "catchall"
        c.auth_email_base = os.environ.get("GLUE_AUTH_EMAIL_BASE", c.auth_email_base)
        c.auth_policy_check = _bool("GLUE_AUTH_POLICY_CHECK", c.auth_policy_check)
        c.auth_store_path = os.environ.get("GLUE_AUTH_STORE_PATH", c.auth_store_path)

        c.resolve_enabled = _bool("GLUE_RESOLVE_ENABLED", c.resolve_enabled)
        try:
            c.resolve_recheck_hours = float(
                os.environ.get("GLUE_RESOLVE_RECHECK_HOURS", "") or c.resolve_recheck_hours)
        except ValueError:
            pass
        c.resolve_timeout = _int("GLUE_RESOLVE_TIMEOUT", c.resolve_timeout)
        c.resolve_workers = _int("GLUE_RESOLVE_WORKERS", c.resolve_workers)
        c.resolve_batch = _int("GLUE_RESOLVE_BATCH", c.resolve_batch)
        return c

    def require_radar(self) -> None:
        missing = [n for n, v in (("GLUE_RADAR_BASE_URL", self.radar_base_url),
                                   ("GLUE_RADAR_API_KEY", self.radar_api_key)) if not v]
        if missing:
            raise SystemExit(f"missing required config: {', '.join(missing)}")

    def require_artex(self) -> None:
        if not self.artex_base_url:
            raise SystemExit("missing required config: GLUE_ARTEX_BASE_URL")
        if not self.artex_password:
            raise SystemExit("missing required config: GLUE_ARTEX_PASSWORD")
