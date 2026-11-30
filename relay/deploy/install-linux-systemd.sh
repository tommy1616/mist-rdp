#!/usr/bin/env bash
set -euo pipefail

UDP_PORT="${1:-7701}"
WEB_PORT="${2:-7702}"
BIN_PATH="${BIN_PATH:-/usr/local/bin/mist-relay}"
DATA_DIR="${DATA_DIR:-/var/lib/mist-relay}"
SERVICE_NAME="mist-relay"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "請使用 root 或 sudo 執行此腳本，例如：sudo bash $0 ${UDP_PORT} ${WEB_PORT}"
  exit 1
fi

if ! [[ "$UDP_PORT" =~ ^[0-9]+$ ]] || (( UDP_PORT < 1 || UDP_PORT > 65535 )); then
  echo "無效的 UDP 連接埠: $UDP_PORT"
  exit 1
fi
if ! [[ "$WEB_PORT" =~ ^[0-9]+$ ]] || (( WEB_PORT < 1 || WEB_PORT > 65535 )); then
  echo "無效的管理介面連接埠: $WEB_PORT"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/mist-relay" ]]; then
  install -m 0755 "${SCRIPT_DIR}/mist-relay" "$BIN_PATH"
elif [[ ! -x "$BIN_PATH" ]]; then
  echo "找不到 mist-relay 執行檔，請先將 mist-relay 放在同目錄或 /usr/local/bin/mist-relay"
  exit 1
fi

if ! id -u mistrelay >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin mistrelay || true
fi

mkdir -p "$DATA_DIR"
chown -R mistrelay:mistrelay "$DATA_DIR" || true
chmod 0700 "$DATA_DIR"

cat >/etc/systemd/system/${SERVICE_NAME}.service <<EOF
[Unit]
Description=MistRelay — MistStream UDP Relay Server & Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=mistrelay
Group=mistrelay
ExecStart=${BIN_PATH} --headless --port ${UDP_PORT} --web-bind 127.0.0.1 --web-port ${WEB_PORT} --data-dir ${DATA_DIR}
Restart=always
RestartSec=2
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
ProtectKernelTunables=true
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "${SERVICE_NAME}"
systemctl --no-pager --lines=10 status "${SERVICE_NAME}" || true

echo ""
echo "============================================================"
echo " MistRelay 已部署完成並常駐運行！"
echo " - UDP 中繼連接埠 : ${UDP_PORT} (記得防火牆放行 UDP ${UDP_PORT})"
echo " - 本機管理介面   : http://127.0.0.1:${WEB_PORT}"
echo " - 從自己電腦打開管理頁："
echo "     ssh -L ${WEB_PORT}:127.0.0.1:${WEB_PORT} $(whoami)@你的VPS_IP"
echo "     然後在瀏覽器開 http://127.0.0.1:${WEB_PORT}"
echo "============================================================"
