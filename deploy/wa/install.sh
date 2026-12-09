#!/usr/bin/env bash
# Pasang gateway WhatsApp untuk INDESO di VPS yang sama (sekali saja; aman dijalankan ulang):
#
#   sudo bash /opt/indeso/deploy/wa/install.sh
#
# - Program: GOWA (go-whatsapp-web-multidevice, open source, MIT) versi terkunci + diperiksa sha256.
# - Jalan sebagai layanan systemd "indeso-wa" (user indeso-wa) HANYA di 127.0.0.1:3000 — tidak dibuka ke internet.
# - Sesi WhatsApp tersimpan di /var/lib/indeso-wa (folder ini = "login" nomor WA; jangan dihapus/disalin ke orang lain).
# - Sandi API & kunci webhook dibuat acak, disimpan di /etc/indeso/wa.env (gateway) dan /etc/indeso/indeso.env (INDESO).
# Setelah selesai: dashboard INDESO → WhatsApp → Sambungan & pengaturan → sambungkan nomor WA admin.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Jalankan dengan sudo."; exit 1; }

VERSI=9.10.0
SHA256=ea48c0f58a089af51dfc22d8589e7dc490a2e3fc92f812640ff776dea5ca30cd
ZIP="whatsapp_${VERSI}_linux_amd64.zip"
URL="https://github.com/aldinokemal/go-whatsapp-web-multidevice/releases/download/v${VERSI}/${ZIP}"
OPT=/opt/indeso-wa
DATA=/var/lib/indeso-wa
ETC=/etc/indeso
ENV_WA="$ETC/wa.env"
ENV_INDESO="$ETC/indeso.env"

[ "$(uname -m)" = "x86_64" ] || { echo "Skrip ini untuk VPS x86_64 (amd64). Arsitektur: $(uname -m)."; exit 1; }
[ -f "$ENV_INDESO" ] || { echo "$ENV_INDESO tidak ada. Pasang INDESO dulu (deploy/indeso/install.sh)."; exit 1; }
command -v unzip >/dev/null && command -v openssl >/dev/null || { apt-get update -y; apt-get install -y unzip openssl curl; }

echo "== Program GOWA v${VERSI}"
id indeso-wa >/dev/null 2>&1 || useradd --system --home "$DATA" --shell /usr/sbin/nologin --user-group indeso-wa
mkdir -p "$OPT" "$DATA"
chown indeso-wa:indeso-wa "$DATA"; chmod 700 "$DATA"
if [ ! -x "$OPT/gowa-$VERSI" ]; then
  TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
  curl -fsSL -o "$TMP/$ZIP" "$URL"
  echo "$SHA256  $TMP/$ZIP" | sha256sum -c - >/dev/null || { echo "Checksum berkas unduhan TIDAK cocok. Dibatalkan."; exit 1; }
  unzip -q -o "$TMP/$ZIP" linux-amd64 -d "$TMP"
  install -m 755 "$TMP/linux-amd64" "$OPT/gowa-$VERSI"
fi
ln -sfn "$OPT/gowa-$VERSI" "$OPT/gowa"

echo "== Konfigurasi"
if [ ! -f "$ENV_WA" ]; then
  SANDI=$(openssl rand -hex 24)
  RAHASIA=$(openssl rand -hex 32)
  ( umask 077; : > "$ENV_WA" )
  cat > "$ENV_WA" <<EOF
APP_PORT=3000
APP_HOST=127.0.0.1
APP_OS=INDESO
APP_BASIC_AUTH=indeso:${SANDI}
APP_UI_ENABLED=false
APP_UI_AUTO_UPDATE=false
MCP_ENABLED=false
TZ=Asia/Jakarta
WHATSAPP_WEBHOOK=http://127.0.0.1:8000/api/wa/webhook
WHATSAPP_WEBHOOK_SECRET=${RAHASIA}
WHATSAPP_WEBHOOK_EVENTS=message,device.logged_out,device.temporary_ban,device.reachout_timelock
WHATSAPP_WEBHOOK_IGNORE_JIDS=@g.us
WHATSAPP_AUTO_MARK_READ=false
WHATSAPP_AUTO_DOWNLOAD_MEDIA=false
WHATSAPP_ACCOUNT_VALIDATION=true
WHATSAPP_PRESENCE_ON_CONNECT=unavailable
EOF
  chown root:indeso-wa "$ENV_WA"; chmod 640 "$ENV_WA"
  # Sisi INDESO: alamat gateway + sandi API + kunci webhook (baris WA_ lama diganti).
  sed -i '/^WA_GATEWAY_URL=/d;/^WA_GATEWAY_AUTH=/d;/^WA_WEBHOOK_SECRET=/d' "$ENV_INDESO"
  printf 'WA_GATEWAY_URL=http://127.0.0.1:3000\nWA_GATEWAY_AUTH=indeso:%s\nWA_WEBHOOK_SECRET=%s\n' "$SANDI" "$RAHASIA" >> "$ENV_INDESO"
  echo "Sandi API & kunci webhook baru dibuat (tidak ditampilkan)."
else
  echo "$ENV_WA sudah ada, dipakai apa adanya."
fi

echo "== Layanan systemd indeso-wa"
cat > /etc/systemd/system/indeso-wa.service <<EOF
[Unit]
Description=Gateway WhatsApp INDESO (GOWA)
After=network-online.target
Wants=network-online.target

[Service]
User=indeso-wa
Group=indeso-wa
WorkingDirectory=${DATA}
EnvironmentFile=${ENV_WA}
ExecStart=${OPT}/gowa rest
Restart=always
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${DATA}

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now indeso-wa
systemctl restart indeso-wa

for _ in $(seq 30); do
  sleep 2
  curl -fsS -o /dev/null http://127.0.0.1:3000/health && break
done
if ! curl -fsS -o /dev/null http://127.0.0.1:3000/health; then
  echo "GAGAL: gateway tidak menyala. Kirim log ini ke pengembang:"; journalctl -u indeso-wa -n 40 --no-pager; exit 1
fi
echo "Gateway WA menyala di 127.0.0.1:3000 (versi ${VERSI})."

echo "== Restart INDESO (membaca alamat gateway)"
systemctl restart indeso
for _ in $(seq 30); do
  sleep 2
  curl -fsS -o /dev/null http://127.0.0.1:8000/healthz && break
done
curl -fsS -o /dev/null http://127.0.0.1:8000/healthz && echo "INDESO sehat." || echo "PERHATIAN: cek sudo journalctl -u indeso -n 80"
echo
echo "SELESAI. Buka dashboard INDESO → WhatsApp → Sambungan & pengaturan → sambungkan nomor WA admin."
