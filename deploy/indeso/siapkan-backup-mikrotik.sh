#!/usr/bin/env bash
# Siapkan kunci SSH agar INDESO bisa membackup config MikroTik (cukup sekali). Lihat docs/backup.md.
#   sudo bash /opt/indeso/deploy/indeso/siapkan-backup-mikrotik.sh       # buat kunci + petunjuk langkah berikutnya
#   sudo bash /opt/indeso/deploy/indeso/siapkan-backup-mikrotik.sh uji   # coba export (isi config tidak ditampilkan)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Jalankan dengan sudo."; exit 1; }
DATA="${INDESO_DATA_DIR:-/var/lib/indeso}"
ENVF="${INDESO_ENV:-/etc/indeso/indeso.env}"
KUNCI="$DATA/.ssh/mikrotik-backup"
HOST=$(grep -E '^MIKROTIK_HOST=' "$ENVF" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d "\"' ")
HOST="${HOST:-10.99.0.2}"
PENGGUNA="$(grep -E '^BACKUP_MIKROTIK_USER=' "$ENVF" 2>/dev/null | tail -1 | cut -d= -f2- | tr -d "\"' ")"
PENGGUNA="${PENGGUNA:-indeso-backup}"

if [ "${1:-}" = "uji" ]; then
  [ -f "$KUNCI" ] || { echo "Kunci belum ada. Jalankan dulu tanpa 'uji'."; exit 1; }
  HASIL=$(mktemp); trap 'rm -f "$HASIL"' EXIT
  if sudo -u indeso ssh -i "$KUNCI" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 \
       -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$KUNCI.known_hosts" \
       -o PubkeyAcceptedAlgorithms=+ssh-rsa "$PENGGUNA@$HOST" "/export terse" > "$HASIL"; then
    echo "✅ Export berhasil: $(wc -l < "$HASIL") baris."
    head -1 "$HASIL"
    if grep -qiE '\b(password|private-key|secret|passphrase|authentication-key|wpa2?-pre-shared-key)=' "$HASIL"; then
      echo "⚠️  Export memuat baris rahasia. Pastikan grup user $PENGGUNA hanya 'ssh,read' (tanpa sensitive)."
    else
      echo "✅ Tidak ada password/kunci di export."
    fi
  else
    echo "❌ Gagal. Cek: user $PENGGUNA sudah dibuat di MikroTik (backup-user.rsc), dan /ip service ssh mengizinkan 10.99.0.1."
    exit 1
  fi
  exit 0
fi

install -d -m 700 -o indeso -g indeso "$DATA/.ssh"
if [ -f "$KUNCI" ]; then
  echo "Kunci sudah ada: $KUNCI (tidak dibuat ulang)."
else
  sudo -u indeso ssh-keygen -q -t rsa -b 3072 -N "" -C "indeso-backup@$(hostname)" -f "$KUNCI"
  echo "Kunci dibuat: $KUNCI"
fi
install -m 644 "$KUNCI.pub" /tmp/indeso-backup.pub
cat <<PETUNJUK

Langkah berikutnya (kunci di atas adalah kunci PUBLIK, aman dikirim):
  1. scp /tmp/indeso-backup.pub /opt/indeso/deploy/mikrotik/backup-user.rsc INDESO@$HOST:
  2. Di MikroTik (Safe Mode):  /import file-name=backup-user.rsc
  3. Uji dari VPS:            sudo bash $0 uji
Setelah itu INDESO membackup config MikroTik otomatis tiap hari (bersama backup database).
PETUNJUK
