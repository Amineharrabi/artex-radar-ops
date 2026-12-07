#!/usr/bin/env bash
# Deploy ARTEX via docker compose on the operator's Ubuntu box (runs as the
# docker-group user, no sudo). Mirrors install.sh's all-Docker path non-interactively.
# Logs to /tmp/artex-deploy.log. LLM is left blank here; the Kimi profile is
# created over the API afterward (needs the Kimi Console key).
set -uo pipefail
LOG=/tmp/artex-deploy.log
exec > >(tee -a "$LOG") 2>&1
echo "=================================================================="
echo "[artex] start $(date -u +%FT%TZ)"
fail() { echo "[artex] FAILED at: $*"; echo "ARTEX-FAILED"; exit 1; }

APPDIR="$HOME/artex"
REPO="${ARTEX_REPO:-https://github.com/BaaRai/ARTEX.git}"
rand() { openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | xxd -p | tr -d '\n'; }

echo "[artex] 1/5 clone"
if [ ! -f "$APPDIR/docker-compose.yml" ]; then
  git clone --depth 1 "$REPO" "$APPDIR" || fail "git clone"
fi
cd "$APPDIR" || fail "cd appdir"

echo "[artex] 2/5 .env"
if [ ! -f .env ]; then
  cp .env.example .env
  set_env() { local k="$1" v="$2"; if grep -q "^$k=" .env; then sed -i "s|^$k=.*|$k=$v|" .env; else printf '%s=%s\n' "$k" "$v" >> .env; fi; }
  set_env POSTGRES_PASSWORD "$(rand)"
  set_env ARTEX_RUNNER_TOKEN "$(rand)"
  set_env ARTEX_BIND_ADDR 127.0.0.1
  set_env ARTEX_SANDBOX required
  set_env ARTEX_NOISE_PROFILE quiet
  set_env ARTEX_TARGET_USER_AGENT "amine (bugbounty)"
  # Budget counts InputTokens (incl. cached context, ~120k/turn) + OutputTokens,
  # so turns are the real cap and tokens sit just above as a runaway guard.
  set_env ARTEX_TASK_BUDGET_TOKENS 8000000
  set_env ARTEX_TASK_BUDGET_TURNS 60
  set_env ARTEX_INTENT_BUDGET_TOKENS 2000000
  set_env ARTEX_INTENT_BUDGET_TURNS 15
  # LLM left blank; Kimi profile is created via the API after startup.
  echo "[artex]   .env written (POSTGRES_PASSWORD + ARTEX_RUNNER_TOKEN generated)"
fi

echo "[artex] 3/5 build worker + egress-proxy images (build-only profile)"
docker compose --profile build-only build artex-worker artex-egress-proxy || fail "build worker/egress-proxy"

# The lean worker (Dockerfile.worker) ships only curl/nmap/jq/python3/git, and the
# runner binds only /workspace + /audit into worker containers (sandbox/docker.go),
# NOT /app/skills or the recon toolkit — so every skill past api-recon had no tools
# to run and the agent was stuck with curl. We pin this lean build only to source
# the exec-wrap binary; the real worker is re-based on artex:local below (step 4b),
# which already carries the full toolkit (nuclei/httpx/subfinder/katana/ffuf/dalfox/
# sqlmap/bbot/node/playwright), the nuclei templates, and all /app/skills.
echo "[artex] 3b/5 pin lean worker as exec-wrap source"
docker tag artex-worker:local artex-worker:lean-base || fail "tag lean-base"

echo "[artex] 4/5 build + start panel/postgres/runner"
docker compose up -d --build || fail "compose up"

# Re-base the per-task worker on artex:local so the agent's Bash has the full
# hunting toolkit + every skill, with the worker hardening (uid 10001, /workspace,
# no setuid) and the exec-wrap re-applied on top. Overwrites artex-worker:local.
echo "[artex] 4b/5 bake fat worker (artex:local + exec-wrap) → artex-worker:local"
rm -rf /tmp/fatw && mkdir -p /tmp/fatw
cat > /tmp/fatw/Dockerfile <<'FATEOF'
FROM artex-worker:lean-base AS leanworker
FROM artex:local
USER root
RUN set -eux; \
    usermod -s /bin/bash artex-exec || true; \
    mkdir -p /workspace /home/exec; \
    chown -R 10001:10001 /workspace /home/exec /app/skills 2>/dev/null || true; \
    find / -xdev -perm /6000 -type f -exec chmod a-s {} + 2>/dev/null || true
COPY --from=leanworker /usr/local/bin/artex-exec-wrap /usr/local/bin/artex-exec-wrap
RUN chmod 0755 /usr/local/bin/artex-exec-wrap
USER 10001:10001
WORKDIR /workspace
ENV HOME=/home/exec LANG=C.UTF-8 TERM=xterm
CMD ["sleep", "infinity"]
FATEOF
(cd /tmp/fatw && docker build -t artex-worker:local .) || fail "bake fat worker"
# New tasks pick up the re-tagged image; restart the runner so it resolves it fresh.
docker compose restart artex-runner || fail "restart runner"

echo "[artex]   waiting for panel /api/health ..."
HEALTHY=0
for i in $(seq 1 72); do
  if curl -fsS -m 4 http://127.0.0.1:8787/api/health 2>/dev/null | grep -q '"ok":true'; then
    HEALTHY=1; echo "[artex]   panel healthy after ${i}x5s"; break
  fi
  sleep 5
done
[ "$HEALTHY" = 1 ] || { docker compose ps; docker compose logs --tail=40 artex; fail "panel not healthy"; }

echo "[artex] 5/5 status"
docker compose ps
echo "----- SETUP TOKEN -----"
docker compose logs artex 2>&1 | grep -i "setup token" | tail -1 || echo "(no setup-token line found; may already be initialized)"
echo "-----------------------"
echo "[artex] done $(date -u +%FT%TZ)"
echo "ARTEX-DONE"
