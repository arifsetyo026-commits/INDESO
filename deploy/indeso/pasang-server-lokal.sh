#!/usr/bin/env bash
# Pasang GenieACS + INDESO di server kantor (mis. mini PC HP t630) sebagai pengganti VPS. Panduan: docs/server-lokal.md
#
#   cd ~/INDESO && sudo bash deploy/indeso/pasang-server-lokal.sh
#
# - Server memakai alamat terowongan yang SAMA dengan VPS lama (10.99.0.1), jadi URL ACS di ONU, isian .env
#   (MIKROTIK_HOST=10.99.0.2) dan aturan firewall MikroTik tidak perlu diubah.
# - Kunci WireGuard MikroTik tidak diganti: cukup peer wg-acs diarahkan ke server ini (satu perintah, dicetak di akhir).
# - Server tidak tidur, zona waktu WIB. INDESO belum dinyalakan sampai data dipulihkan (impor-data.sh).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Jalankan dengan sudo."; exit 1; }
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
PPPOE_SUBNET="${PPPOE_SUBNET:-172.20.52.0/24}"
LAN_SUBNET="${LAN_SUBNET:-192.168.50.0/24}"
WG_PORT="${WG_PORT:-51820}"

IP_SERVER=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") {print $(i + 1); exit}}')
[ -n "$IP_SERVER" ] || { echo "Server belum punya jalur internet. Periksa kabel LAN dan pengaturan IP (docs/server-lokal.md)."; exit 1; }
curl -fsS -m 10 -o /dev/null https://github.com || { echo "Server belum bisa membuka internet (cek DNS/gateway)."; exit 1; }
echo "IP server di jaringan kantor: ${IP_SERVER}"
grep -qw avx /proc/cpuinfo || echo "PERINGATAN: CPU tanpa AVX — MongoDB 8 tidak akan jalan di server ini."

MT_PUB="${MT_PUB:-}"
if [ -z "$MT_PUB" ]; then
  echo
  echo "Di Terminal MikroTik jalankan (hanya membaca, public key boleh ditampilkan):"
  echo '  :put [/interface wireguard get [find name="wg-acs"] public-key]'
  read -rp "Tempel hasilnya di sini: " MT_PUB
fi
MT_PUB=$(echo "$MT_PUB" | tr -d '[:space:]"')

echo "== Server: zona waktu WIB, tidak pernah tidur"
timedatectl set-timezone Asia/Jakarta
systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null
mkdir -p /etc/systemd/logind.conf.d
# Untuk laptop: menutup layar tidak membuat server tidur (berlaku setelah reboot).
printf '[Login]\nHandleLidSwitch=ignore\nHandleLidSwitchExternalPower=ignore\nHandleLidSwitchDocked=ignore\n' \
  > /etc/systemd/logind.conf.d/indeso-server.conf

echo "== GenieACS + terowongan WireGuard"
PPPOE_SUBNET="$PPPOE_SUBNET" LAN_SUBNET="$LAN_SUBNET" MT_PUB="$MT_PUB" ENDPOINT="$IP_SERVER" WG_PORT="$WG_PORT" \
  bash "$REPO/deploy/genieacs/install.sh"

echo "== INDESO"
MODE=lokal bash "$REPO/deploy/indeso/install.sh"

SERVER_PUB=$(wg pubkey < /etc/wireguard/vps.key)
cat <<SELESAI

==================================================================
 Server siap. Lanjutkan sesuai docs/server-lokal.md:

 1. MikroTik (Safe Mode) — arahkan terowongan ke server ini:

/interface wireguard peers set [find interface=wg-acs] public-key="${SERVER_PUB}" endpoint-address=${IP_SERVER} endpoint-port=${WG_PORT}

    Uji di server:  ping -c 3 10.99.0.2

 2. Pulihkan data dari backup Telegram (berkas billing-TANGGAL.db):
    sudo bash /opt/indeso/deploy/indeso/impor-data.sh /media/usb/billing-TANGGAL.db
 3. Lengkapi pengaturan:  sudo nano /etc/indeso/indeso.env   lalu  sudo systemctl restart indeso
 4. Akses dari internet:  sudo bash /opt/indeso/deploy/indeso/pasang-cloudflare.sh
==================================================================
SELESAI
