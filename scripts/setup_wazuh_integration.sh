#!/usr/bin/env bash
# Install the SOC triage custom integration into the local Wazuh Manager.
# Run as root: sudo bash scripts/setup_wazuh_integration.sh
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_ENV="$PROJECT_DIR/.env"
INTEGRATION_SRC="$PROJECT_DIR/scripts/wazuh_custom_integration.py"

WAZUH_DIR="/var/ossec"
INTEGRATION_DIR="$WAZUH_DIR/integrations"
INTEGRATION_TARGET="$INTEGRATION_DIR/custom-soc-triage"
OSSEC_CONF="$WAZUH_DIR/etc/ossec.conf"
MANAGER_ENV_DIR="/etc/wazuh-manager"
MANAGER_ENV="$MANAGER_ENV_DIR/soc-triage.env"
DROPIN_DIR="/etc/systemd/system/wazuh-manager.service.d"
DROPIN="$DROPIN_DIR/soc-triage.conf"
HOOK_URL="http://127.0.0.1:8765/webhook/wazuh"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

if [[ ! -f "$PROJECT_ENV" ]]; then
  echo "Missing $PROJECT_ENV" >&2
  exit 1
fi

SECRET="$(grep -E '^WAZUH_WEBHOOK_SECRET=' "$PROJECT_ENV" | head -1 | cut -d= -f2-)"
if [[ ${#SECRET} -lt 32 ]]; then
  echo "WAZUH_WEBHOOK_SECRET is missing or shorter than 32 bytes in $PROJECT_ENV" >&2
  exit 1
fi

if [[ ! -f "$INTEGRATION_SRC" ]]; then
  echo "Missing $INTEGRATION_SRC" >&2
  exit 1
fi

echo "[1/5] Installing integration script"
install -o root -g wazuh -m 0750 "$INTEGRATION_SRC" "$INTEGRATION_TARGET"

echo "[2/5] Writing Manager environment file"
install -d -o root -g root -m 0755 "$MANAGER_ENV_DIR"
umask 077
printf 'SOC_TRIAGE_WEBHOOK_SECRET=%s\nSOC_TRIAGE_WEBHOOK_URL=%s\n' "$SECRET" "$HOOK_URL" > "$MANAGER_ENV"
chown root:root "$MANAGER_ENV"
chmod 600 "$MANAGER_ENV"

echo "[3/5] Adding systemd drop-in (EnvironmentFile)"
install -d -o root -g root -m 0755 "$DROPIN_DIR"
cat > "$DROPIN" <<EOF
[Service]
EnvironmentFile=$MANAGER_ENV
EOF
chmod 644 "$DROPIN"

echo "[4/5] Registering integration in ossec.conf"
BACKUP="$OSSEC_CONF.bak.$(date +%Y%m%d%H%M%S)"
cp -a "$OSSEC_CONF" "$BACKUP"
echo "Backup: $BACKUP"

if grep -q 'custom-soc-triage' "$OSSEC_CONF"; then
  echo "Integration block already present; leaving ossec.conf unchanged"
else
  python3 - "$OSSEC_CONF" "$HOOK_URL" <<'PY'
import sys

path, hook_url = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as handle:
    content = handle.read()
if "custom-soc-triage" in content:
    raise SystemExit(0)
block = (
    "  <integration>\n"
    "    <name>custom-soc-triage</name>\n"
    f"    <hook_url>{hook_url}</hook_url>\n"
    "    <level>7</level>\n"
    "    <alert_format>json</alert_format>\n"
    "  </integration>\n"
)
marker = "</ossec_config>"
index = content.rfind(marker)
if index == -1:
    raise SystemExit("ossec.conf has no </ossec_config> closing tag")
with open(path, "w", encoding="utf-8") as handle:
    handle.write(content[:index] + block + content[index:])
PY
fi

echo "[5/6] Installing webhook receiver service"
RECEIVER_SERVICE="/etc/systemd/system/soc-triage-webhook.service"
cat > "$RECEIVER_SERVICE" <<EOF
[Unit]
Description=SOC AI Triage Wazuh webhook receiver
After=network.target

[Service]
Type=simple
User=dm
WorkingDirectory=$PROJECT_DIR
ExecStart=$PROJECT_DIR/.venv/bin/python $PROJECT_DIR/scripts/run_wazuh_webhook.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$RECEIVER_SERVICE"
systemctl daemon-reload
systemctl enable soc-triage-webhook.service
systemctl restart soc-triage-webhook.service
if systemctl is-active --quiet soc-triage-webhook.service; then
  echo "soc-triage-webhook service is running"
else
  echo "soc-triage-webhook service failed; check: journalctl -u soc-triage-webhook -n 50" >&2
  exit 1
fi

echo "[6/6] Validating configuration and restarting wazuh-manager"
if ! "$WAZUH_DIR/bin/wazuh-analysisd" -t; then
  echo "Configuration test failed; restoring $BACKUP" >&2
  cp -a "$BACKUP" "$OSSEC_CONF"
  exit 1
fi

systemctl daemon-reload
systemctl restart wazuh-manager

if systemctl is-active --quiet wazuh-manager; then
  echo "wazuh-manager restarted successfully"
else
  echo "wazuh-manager is not active; check: journalctl -u wazuh-manager -n 50" >&2
  exit 1
fi
