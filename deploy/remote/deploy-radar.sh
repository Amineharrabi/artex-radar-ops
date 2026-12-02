#!/usr/bin/env bash
# Idempotent Bounty Radar bootstrap for a fresh Ubuntu box.
# Runs as the 'ubuntu' user with passwordless sudo. Logs to /var/log/radar-deploy.log.
# Python note: this box's default python is 3.14, but Radar requires <3.14, so we
# use `uv` to fetch a standalone CPython 3.13 for the app venv.
set -uo pipefail
exec > >(sudo tee -a /var/log/radar-deploy.log) 2>&1
echo "=================================================================="
echo "[deploy] start $(date -u +%FT%TZ)"

fail() { echo "[deploy] FAILED at: $*"; echo "DEPLOY-FAILED"; exit 1; }

APPDIR=/opt/bounty-radar
REPO_URL="${REPO_URL:-https://github.com/Amineharrabi/bounty-radar-full.git}"
REPO_REF="${REPO_REF:-main}"
PUBIP="$(curl -s --max-time 5 http://169.254.169.254/latest/meta-data/public-ipv4 || curl -s ifconfig.me || echo 127.0.0.1)"
PUBLIC_BASE="${PUBLIC_BASE:-http://$PUBIP:8000}"
USER_AGENT="${USER_AGENT:-BountyRadar (bugbounty recon)}"

echo "[deploy] 1/8 swap (2G)"
if ! sudo swapon --show | grep -q /swapfile; then
  sudo fallocate -l 2G /swapfile 2>/dev/null || sudo dd if=/dev/zero of=/swapfile bs=1M count=2048
  sudo chmod 600 /swapfile && sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi
sudo sysctl -w vm.swappiness=20 >/dev/null || true

echo "[deploy] 2/8 base packages"
export DEBIAN_FRONTEND=noninteractive
sudo apt-get install -y -qq git curl ca-certificates ufw openssl xxd >/dev/null || fail "apt install"

echo "[deploy] 3/8 docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sudo sh || fail "docker install"
fi
sudo systemctl enable --now docker || fail "docker start"
sudo usermod -aG docker ubuntu || true

echo "[deploy] 4/8 fetch Radar ($REPO_REF)"
if [ ! -f "$APPDIR/docker-compose.yml" ]; then
  sudo rm -rf "$APPDIR"
  sudo git clone --branch "$REPO_REF" --depth 1 "$REPO_URL" "$APPDIR" || fail "git clone"
fi
sudo chown -R ubuntu:ubuntu "$APPDIR"
cd "$APPDIR" || fail "cd appdir"

echo "[deploy] 5/8 .env"
if [ ! -f .env ]; then
  ADMIN_TOKEN="$(openssl rand -hex 24 2>/dev/null || head -c 24 /dev/urandom | xxd -p | tr -d '\n')"
  cat > .env <<EOF
KAFKA_BOOTSTRAP=localhost:9092
REDIS_URL=redis://localhost:6379/0
MONGO_URL=mongodb://localhost:27017
MONGO_DB=bountyradar
CERTSTREAM_URL=ws://localhost:8080/
ADMIN_TOKEN=$ADMIN_TOKEN
USER_AGENT=$USER_AGENT
PUBLIC_BASE_URL=$PUBLIC_BASE
ALLOW_PRIVATE_WEBHOOKS=false
EOF
  chmod 600 .env
fi

echo "[deploy] 6/8 infra (kafka/redis/mongo/certstream)"
sudo docker compose up -d || fail "compose up"
echo "[deploy]   waiting for kafka topic init..."
sleep 25

echo "[deploy] 7/8 app venv via uv (CPython 3.13)"
if ! command -v uv >/dev/null && [ ! -x "$HOME/.local/bin/uv" ]; then
  curl -LsSf https://astral.sh/uv/install.sh | sh || fail "uv install"
fi
UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
"$UV" python install 3.13 || fail "uv python 3.13"
"$UV" venv --python 3.13 "$APPDIR/.venv" || fail "uv venv"
"$UV" pip install --python "$APPDIR/.venv/bin/python" "$APPDIR" || fail "uv pip install"

echo "[deploy] 8/8 systemd pipeline + firewall"
sudo tee /etc/systemd/system/bounty-radar.service >/dev/null <<EOF
[Unit]
Description=Bounty Radar pipeline (run_all.py)
After=docker.service network-online.target
Requires=docker.service
[Service]
Type=simple
User=ubuntu
Group=ubuntu
WorkingDirectory=$APPDIR
TimeoutStartSec=300
# kafka-init is a one-shot that does NOT re-run on reboot, and Kafka's default log
# dir (/tmp/kafka-logs) is ephemeral, so topics can vanish across a reboot/recreate
# and the ingestor then dies with "Topic ct.certs not found". Recreate them before
# the pipeline starts; --if-not-exists makes this idempotent (no-op if they exist).
ExecStartPre=/usr/bin/sudo /usr/bin/docker compose run --rm -T kafka-init
ExecStart=$APPDIR/.venv/bin/python $APPDIR/scripts/run_all.py
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now bounty-radar.service || fail "systemd start"

sudo ufw --force reset >/dev/null 2>&1 || true
sudo ufw default deny incoming >/dev/null
sudo ufw default allow outgoing >/dev/null
sudo ufw allow 22/tcp >/dev/null
sudo ufw allow 8000/tcp >/dev/null
sudo ufw --force enable >/dev/null

echo "[deploy] done $(date -u +%FT%TZ)"
echo "ADMIN_TOKEN=$(grep ADMIN_TOKEN "$APPDIR/.env" | cut -d= -f2)"
echo "PUBLIC_BASE_URL=$PUBLIC_BASE"
echo "DEPLOY-DONE"
