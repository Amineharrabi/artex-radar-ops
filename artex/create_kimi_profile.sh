#!/usr/bin/env bash
# Create (and activate) a Kimi Code LLM profile inside ARTEX via its API.
#
# This is the AUTHORITATIVE way to point ARTEX at Kimi's k3.1-pro, because the
# env-based LLM path (ARTEX_LLM_*) cannot set thinking_type, and k3.1-pro returns
# HTTP 400 unless thinking is enabled. A profile can.
#
# Requires: bash, curl, python3 (all standard on the ARTEX host).
# Usage:
#   ARTEX_BASE_URL=http://127.0.0.1:8787 \
#   ARTEX_USERNAME=ARTEX ARTEX_PASSWORD=... \
#   KIMI_API_KEY=... [KIMI_MODEL=k3.1-pro] [KIMI_BASE_URL=https://api.kimi.ai/coding/] \
#   ./create_kimi_profile.sh
set -euo pipefail

ARTEX_BASE_URL="${ARTEX_BASE_URL:-http://127.0.0.1:8787}"
ARTEX_USERNAME="${ARTEX_USERNAME:-ARTEX}"
PROFILE_NAME="${KIMI_PROFILE_NAME:-kimi}"
KIMI_BASE_URL="${KIMI_BASE_URL:-https://api.kimi.ai/coding/}"   # overseas endpoint
KIMI_MODEL="${KIMI_MODEL:-k3.1-pro}"
KIMI_THINKING="${KIMI_THINKING:-enabled}"      # k3.1-pro REQUIRES this
KIMI_EFFORT="${KIMI_EFFORT:-high}"
KIMI_CTX_K="${KIMI_CTX_K:-256}"
KIMI_MAX_TOKENS="${KIMI_MAX_TOKENS:-32000}"
ACTIVATE="${ACTIVATE:-1}"                        # make it the default/active profile

: "${ARTEX_PASSWORD:?set ARTEX_PASSWORD}"
: "${KIMI_API_KEY:?set KIMI_API_KEY (Kimi Code *Console* key, not platform.moonshot.ai)}"

jqget() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get(sys.argv[1],""))' "$1"; }

echo "[*] logging in to ARTEX at ${ARTEX_BASE_URL}"
TOKEN=$(curl -fsS -X POST "${ARTEX_BASE_URL}/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d "$(python3 -c 'import json,os;print(json.dumps({"username":os.environ["ARTEX_USERNAME"],"password":os.environ["ARTEX_PASSWORD"]}))')" \
  | jqget token)
[ -n "$TOKEN" ] || { echo "login failed (no token)"; exit 1; }

echo "[*] creating profile '${PROFILE_NAME}' (model=${KIMI_MODEL}, thinking=${KIMI_THINKING})"
PAYLOAD=$(KIMI_API_KEY="$KIMI_API_KEY" PROFILE_NAME="$PROFILE_NAME" KIMI_BASE_URL="$KIMI_BASE_URL" \
  KIMI_MODEL="$KIMI_MODEL" KIMI_THINKING="$KIMI_THINKING" KIMI_EFFORT="$KIMI_EFFORT" \
  KIMI_CTX_K="$KIMI_CTX_K" KIMI_MAX_TOKENS="$KIMI_MAX_TOKENS" python3 - <<'PY'
import json, os
print(json.dumps({
    "name": os.environ["PROFILE_NAME"],
    "format": "anthropic",
    "base_url": os.environ["KIMI_BASE_URL"],
    "model": os.environ["KIMI_MODEL"],
    "api_key": os.environ["KIMI_API_KEY"],
    "thinking_type": os.environ["KIMI_THINKING"],
    "reasoning_effort": os.environ["KIMI_EFFORT"],
    "context_window_k": int(os.environ["KIMI_CTX_K"]),
    "max_tokens": int(os.environ["KIMI_MAX_TOKENS"]),
    "streaming": True,
}))
PY
)
RESP=$(curl -fsS -X POST "${ARTEX_BASE_URL}/api/llm/profiles" \
  -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' \
  -d "$PAYLOAD")
PID=$(printf '%s' "$RESP" | jqget id)

if [ -z "$PID" ]; then
  # Fall back to resolving the id by name from the profile list.
  PID=$(curl -fsS "${ARTEX_BASE_URL}/api/llm/profiles" -H "Authorization: Bearer ${TOKEN}" \
    | PROFILE_NAME="$PROFILE_NAME" python3 -c 'import sys,json,os; n=os.environ["PROFILE_NAME"];
items=json.load(sys.stdin);
items=items if isinstance(items,list) else items.get("items",[]);
print(next((str(p["id"]) for p in items if str(p.get("name","")).lower()==n.lower()),""))')
fi
[ -n "$PID" ] || { echo "could not resolve profile id; response was: $RESP"; exit 1; }
echo "[*] profile id = ${PID}"

if [ "$ACTIVATE" = "1" ]; then
  echo "[*] activating profile ${PID} as the default LLM"
  curl -fsS -X POST "${ARTEX_BASE_URL}/api/llm/profiles/active" \
    -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' \
    -d "{\"id\": ${PID}}" >/dev/null
fi

echo "[*] connection test"
curl -fsS -X POST "${ARTEX_BASE_URL}/api/llm/test" \
  -H "Authorization: Bearer ${TOKEN}" -H 'Content-Type: application/json' -d '{}' || \
  echo "(connection test endpoint returned an error; verify in System -> LLM)"
echo
echo "[done] Kimi profile '${PROFILE_NAME}' id=${PID} ready."
echo "       Reference it from tasks via llm_profile_ids=[${PID}] (the glue resolves it by name)."
