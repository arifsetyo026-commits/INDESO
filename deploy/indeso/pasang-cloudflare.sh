#!/usr/bin/env bash
# Buka dashboard & portal INDESO ke internet lewat Cloudflare Tunnel — tanpa IP publik, tanpa buka port di router.
# Panduan (membuat tunnel & mengambil token di dashboard Cloudflare): docs/server-lokal.md
#
#   sudo bash /opt/indeso/deploy/indeso/pasang-cloudflare.sh
#
# Token diketik/ditempel di sini dan TIDAK tampil di layar. Jangan kirim token ke chat mana pun.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Jalankan dengan sudo."; exit 1; }

if ! command -v cloudflared >/dev/null; then
  echo "== Memasang cloudflared"
  mkdir -p --mode=0755 /usr/share/keyrings
  if curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /usr/share/keyrings/cloudflare-main.gpg \
     && echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
          > /etc/apt/sources.list.d/cloudflared.list \
     && apt-get update -y && apt-get install -y cloudflared; then
    :
  else
    echo "Repo Cloudflare gagal, memakai paket dari GitHub."
    rm -f /etc/apt/sources.list.d/cloudflared.list
    ARSITEKTUR=$(dpkg --print-architecture)
    DEB=$(mktemp --suffix=.deb)
    curl -fsSL -o "$DEB" "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${ARSITEKTUR}.deb"
    apt-get install -y "$DEB"; rm -f "$DEB"
  fi
fi
cloudflared --version

echo
echo "Tempel token tunnel dari dashboard Cloudflare (teks panjang setelah 'cloudflared service install')."
read -rsp "Token (tidak tampil di layar): " TOKEN; echo
TOKEN=$(echo "$TOKEN" | tr -d '[:space:]')
TOKEN="${TOKEN##*install}"     # bila yang ditempel seluruh perintah, ambil tokennya saja
[ ${#TOKEN} -gt 50 ] || { echo "Token terlalu pendek, ulangi."; exit 1; }

systemctl stop cloudflared 2>/dev/null || true
cloudflared service uninstall >/dev/null 2>&1 || true
cloudflared service install "$TOKEN"
unset TOKEN
# Berkas layanan memuat token: hanya root yang boleh membaca.
[ -f /etc/systemd/system/cloudflared.service ] && chmod 600 /etc/systemd/system/cloudflared.service
systemctl daemon-reload
systemctl enable --now cloudflared
sleep 5
if systemctl is-active --quiet cloudflared; then
  echo "Tunnel tersambung."
else
  echo "Tunnel belum jalan:"; journalctl -u cloudflared -n 20 --no-pager; exit 1
fi
cat <<'SELESAI'

Di dashboard Cloudflare, tab "Public Hostname" tunnel ini, isi:
  Subdomain : indeso          Domain : domain Anda
  Type      : HTTP            URL    : 127.0.0.1:8000
(tulis 127.0.0.1, BUKAN localhost — INDESO hanya mendengarkan IPv4)
Lalu buka https://indeso.<domain-anda> di HP.
SELESAI
