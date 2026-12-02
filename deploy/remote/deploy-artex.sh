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

# The runner binds only /workspace and /audit into worker containers (sandbox/
# docker.go), NOT /app/skills — so skill scripts/wordlists (api-recon etc.) are
# missing in the worker and recon falls back to a tiny hand-written list. Bake the
# skills into the worker image so they are present where the agent's Bash runs.
echo "[artex] 3b/5 bake skills into the worker image"
rm -rf /tmp/wb && mkdir -p /tmp/wb && cp -r "$APPDIR/skills" /tmp/wb/skills
printf 'FROM artex-worker:local\nUSER root\nCOPY skills /app/skills\nRUN chown -R 10001:10001 /app/skills 2>/dev/null || true\nUSER 10001:10001\n' > /tmp/wb/Dockerfile
(cd /tmp/wb && docker build -t artex-worker:local .) || fail "bake skills into worker"

echo "[artex] 4/5 build + start panel/postgres/runner"
docker compose up -d --build || fail "compose up"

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
