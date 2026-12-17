# Backup INDESO, GenieACS, dan config MikroTik

Semua backup dibuat otomatis **setiap hari setelah jam 02.00** di VPS, folder `/var/lib/indeso/backup`.

| Berkas | Isi | Disimpan di VPS | Dikirim ke Telegram owner |
|---|---|---|---|
| `billing-TANGGAL.db` | pelanggan, tagihan, keuangan, akun | 14 hari | tiap hari (senyap), Minggu berbunyi |
| `riwayat-TANGGAL.db` | catatan ONU, event, redaman & trafik | 3 hari | tidak (terlalu besar) |
| `mikrotik-TANGGAL.rsc` | config MikroTik (`/export terse`), **tanpa password/kunci** | 30 hari | saat config **berubah**, dan tiap Minggu |
| `acs-TANGGAL.archive.gz` | GenieACS lengkap (daftar ONU, parameter, tugas) | 7 hari | tidak (berisi password WiFi pelanggan) |
| `acs-pengaturan-TANGGAL.archive.gz` | GenieACS presets, provisions, virtual parameters | 7 hari | tiap Minggu |

Gagal membackup MikroTik atau GenieACS tidak menggagalkan backup database. Owner mendapat pesan **"⚠️ Backup
perangkat"** di Telegram berisi penyebabnya.

## Menyiapkan backup config MikroTik (sekali saja)

INDESO masuk ke MikroTik lewat SSH memakai **kunci**, sebagai user `indeso-backup` yang **hanya bisa membaca**
(policy `ssh,read`) dan hanya dari VPS (10.99.0.1). Passwordnya acak dan tidak pernah ditampilkan.

1. Di VPS:
   ```
   sudo bash /opt/indeso/deploy/indeso/siapkan-backup-mikrotik.sh
   ```
2. Kirim kunci publik dan berkas user ke MikroTik (perintahnya dicetak oleh langkah 1):
   ```
   scp /tmp/indeso-backup.pub /opt/indeso/deploy/mikrotik/backup-user.rsc INDESO@10.99.0.2:
   ```
3. Di MikroTik, dalam Safe Mode:
   ```
   /import file-name=backup-user.rsc
   ```
4. Uji dari VPS (isi config tidak ditampilkan, hanya jumlah baris dan pemeriksaan bebas password):
   ```
   sudo bash /opt/indeso/deploy/indeso/siapkan-backup-mikrotik.sh uji
   ```

Batalkan: di MikroTik `/user remove [find name="indeso-backup"]` lalu `/user group remove [find name="indeso-backup"]`.

Backup GenieACS tidak perlu disiapkan: INDESO memakai `mongodump` (sudah terpasang bersama MongoDB) ke MongoDB
di VPS yang sama.

## Memulihkan

### Config MikroTik
Export ini **tidak berisi password** (PPPoE secret, WireGuard private key, password user, dsb.). Setelah dipulihkan,
password-password itu harus diisi ulang dari catatan aman.

- **Melihat apa yang berubah:** bandingkan dua berkas, mis. `diff mikrotik-2026-12-14.rsc mikrotik-2026-12-15.rsc`.
- **Router pengganti / setelah reset:** jangan langsung `/import` seluruh berkas ke router yang masih berisi config
  lain (hasilnya dobel). Pada router kosong (`/system reset-configuration no-defaults=yes`), kirim berkasnya lalu
  `/import file-name=mikrotik-TANGGAL.rsc`. Periksa nama interface sesuai port fisik router baru sebelum import.
- **Satu bagian saja:** salin baris bagian yang diperlukan (mis. `/ip firewall nat`) dan jalankan dalam Safe Mode.

### GenieACS
Layanan GenieACS dihentikan dulu, lalu:
```
sudo systemctl stop genieacs-cwmp genieacs-nbi genieacs-fs genieacs-ui
mongorestore --gzip --archive=/var/lib/indeso/backup/acs-TANGGAL.archive.gz --drop
sudo systemctl start genieacs-cwmp genieacs-nbi genieacs-fs genieacs-ui
```
Hanya pengaturan (presets/provisions/virtual parameters): pakai `acs-pengaturan-TANGGAL.archive.gz` dengan perintah
yang sama. Bila semua backup GenieACS hilang, pasang ulang `deploy/genieacs/install.sh` (provision INDESO ada di
repo); ONU akan lapor ulang sendiri dan dikenali dari username PPPoE-nya.
