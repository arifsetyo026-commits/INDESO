# Server INDESO di kantor (pengganti VPS)

Dipakai bila VPS mati lama (mis. penyedia VPS lumpuh) atau ingin berhenti menyewa VPS. Contoh perangkat: mini PC
**HP t630** (AMD GX-420GI, ada AVX, RAM 4 GB, SSD), listrik ±10–15 W.

Hasil akhirnya sama dengan VPS:
- GenieACS + INDESO jalan di server kantor, memakai alamat terowongan yang **sama** (10.99.0.1). URL ACS di ONU,
  `MIKROTIK_HOST=10.99.0.2` dan aturan firewall MikroTik **tidak berubah**.
- Dashboard & portal pelanggan dibuka dari internet lewat **Cloudflare Tunnel** (gratis, tanpa IP publik, tanpa
  membuka port di MikroTik). Butuh **domain sendiri** yang DNS-nya dikelola Cloudflare (mis. `.my.id`, ±Rp15–25 ribu/tahun).

> **INDESO hanya boleh jalan di satu tempat.** Bila VPS lama hidup lagi, matikan layanannya di sana
> (`sudo systemctl disable --now indeso`) sebelum/segera setelah server kantor menyala, supaya tagihan, isolir,
> dan pesan Telegram tidak dobel.

## 1. Siapkan perangkat
- BIOS HP t630 (tekan **F10** saat menyala): *Advanced → Power-On Options → After Power Loss: **Power On***, supaya
  server menyala sendiri setelah listrik padam. Pasang di **UPS**.
- Sambungkan ke port MikroTik yang disiapkan untuk server (perintah MikroTik disiapkan setelah config dibaca;
  jaringan server dimasukkan ke `INTERNAL-INDESO` supaya pelanggan PPPoE tidak bisa menjangkaunya).

## 2. Install Ubuntu Server 24.04
1. Buat flashdisk installer dengan **Rufus** (HP t630: *Partition scheme* **GPT**, *Target* **UEFI**).
2. Saat instalasi:
   - **Network:** *Edit IPv4 → Manual*. Isi subnet, alamat server, gateway (alamat MikroTik di port itu), DNS `1.1.1.1,8.8.8.8`.
   - **Storage:** *Use an entire disk*, **hilangkan centang "Set up this disk as an LVM group"** (kalau tidak,
     Ubuntu hanya memakai sebagian SSD).
   - **SSH:** centang **Install OpenSSH server**.
3. Setelah selesai dan reboot, login lalu:
   ```bash
   git clone https://github.com/arifsetyo026-commits/INDESO.git ~/INDESO
   cd ~/INDESO && sudo bash deploy/indeso/pasang-server-lokal.sh
   ```
   Skrip menanyakan **public key** wg-acs MikroTik (bukan rahasia). Ambil di Terminal MikroTik:
   ```
   :put [/interface wireguard get [find name="wg-acs"] public-key]
   ```

## 3. Arahkan terowongan MikroTik ke server
Skrip mencetak satu perintah (kunci MikroTik tidak diganti, hanya peer-nya). Jalankan di MikroTik dalam **Safe Mode**:
```
/interface wireguard peers set [find interface=wg-acs] public-key="<dari skrip>" endpoint-address=<ip-server> endpoint-port=51820
```
Uji di server: `ping -c 3 10.99.0.2` harus membalas.

## 4. Pulihkan data
1. Unduh backup **`billing-TANGGAL.db`** terbaru dari chat Telegram owner (dan ZIP nota bila ada), salin ke flashdisk.
2. Colok flashdisk ke server:
   ```bash
   lsblk                                   # cari flashdisk, mis. sdb1
   sudo mkdir -p /media/usb && sudo mount /dev/sdb1 /media/usb
   sudo bash /opt/indeso/deploy/indeso/impor-data.sh /media/usb/billing-TANGGAL.db
   ```
3. Isi pengaturan yang tidak ikut backup (password MikroTik, OLT, token Telegram, dsb.):
   ```bash
   sudo nano /etc/indeso/indeso.env
   sudo systemctl restart indeso
   ```
   Token bot: @BotFather → `/mybots` → pilih bot → *API Token*. Simpan salinan isi berkas ini di pengelola sandi.
4. GenieACS mulai kosong: ONU lapor ulang sendiri dan dikenali dari username PPPoE-nya. Bila dulu memakai
   username/password connection request tertentu (sama dengan ACS username/password di OLT/ONU), samakan lagi:
   `sudo CR_USER=<user> CR_PASS=<sandi> MT_PUB=<public key> ENDPOINT=<ip-server> WG_PORT=51820 PPPOE_SUBNET=172.20.52.0/24 LAN_SUBNET=192.168.50.0/24 bash ~/INDESO/deploy/genieacs/install.sh`
   (ketik di server, jangan dikirim ke chat).

## 5. Buka dari internet (Cloudflare Tunnel)
1. Daftar di cloudflare.com, tambahkan domain Anda, ganti nameserver domain di tempat membeli domain sesuai petunjuk Cloudflare.
2. Cloudflare dashboard → **Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared**, beri nama `indeso`.
   Salin perintah `cloudflared service install <token>` yang ditampilkan (**jangan kirim ke chat**).
3. Di server:
   ```bash
   sudo bash /opt/indeso/deploy/indeso/pasang-cloudflare.sh
   ```
   Tempel token (tidak tampil di layar).
4. Kembali ke dashboard Cloudflare → tab **Public Hostname** → *Add*: subdomain `indeso`, domain Anda,
   Type **HTTP**, URL **`127.0.0.1:8000`** (bukan `localhost`).
5. Buka `https://indeso.<domain-anda>`. Beri tahu pelanggan alamat portal yang baru.

## Perawatan
Sama dengan VPS (`docs/vps-indeso.md` bagian Perawatan): `cek.sh`, `update.sh`, log `journalctl -u indeso -f`.
Status tunnel: `systemctl status cloudflared`.
