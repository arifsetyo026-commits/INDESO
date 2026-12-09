# WhatsApp Admin INDESO

Nomor WhatsApp khusus admin yang tersambung ke INDESO. Lewat nomor ini INDESO bisa:

- mengirim kabar **tagihan baru**, **pengingat jatuh tempo** (bawaan H-3, hari H, H+3, H+7, lalu tiap 7 hari),
  **terima kasih saat lunas**, dan **kabar tiket gangguan selesai**;
- **membalas otomatis** pesan pelanggan: `TAGIHAN`, `LAPOR <keterangan>` (langsung jadi tiket), `MENU`, `BERHENTI` /
  `MULAI`;
- meneruskan pesan lain ke grup Telegram, supaya admin bisa membalasnya dari **dashboard → WhatsApp**.

Pengingat manual lewat tombol WA di Penagihan tetap bisa dipakai seperti biasa.

## Cara kerja

```
HP nomor admin  ⇄  WhatsApp  ⇄  GOWA (gateway, 127.0.0.1:3000)  ⇄  INDESO (127.0.0.1:8000)
                                 /var/lib/indeso-wa = sesi login       antrean anti-blokir, balas otomatis
```

- Gateway: [GOWA (go-whatsapp-web-multidevice)](https://github.com/aldinokemal/go-whatsapp-web-multidevice), open
  source. Versinya dikunci di `deploy/wa/install.sh` dan berkas unduhannya diperiksa sha256.
- Nomor admin tersambung sebagai **perangkat tertaut**, sama seperti WhatsApp Web. HP-nya tetap bisa dipakai chat biasa.
- Gateway hanya mendengar di 127.0.0.1. Pesan masuk dikirim ke INDESO lewat webhook bertanda tangan HMAC.
  Webhook yang datang lewat nginx (dari internet) ditolak.

## Pasang (sekali)

1. Siapkan **nomor baru khusus INDESO**: kartu SIM baru dan aplikasi **WhatsApp Business** di HP sendiri. Isi nama
   usaha, foto profil, alamat, dan jam buka.
2. **Matangkan nomornya 1–2 minggu** sebelum dipakai INDESO: chat biasa dengan beberapa orang, simpan beberapa kontak,
   gabung grup keluarga/RT.
3. Pasang gateway di VPS:
   ```
   sudo bash /opt/indeso/deploy/wa/install.sh
   ```
4. Buka **dashboard → WhatsApp → Sambungan & pengaturan**. Isi nomor admin, tekan **Minta kode tautan**, lalu di HP:
   WhatsApp → ⋮ → Perangkat tertaut → Tautkan perangkat → **Tautkan dengan nomor telepon**, dan masukkan kodenya.
   Bisa juga lewat **Pakai QR**.
5. **Umumkan nomor ini ke pelanggan** lewat nomor admin lama, grup, atau kertas di kwitansi: "Simpan nomor ini dan
   kirim *MENU*". Setiap pelanggan yang chat otomatis tercatat sebagai *pernah chat*.
6. Nyalakan **Kirim pesan otomatis**. Isi *Alamat Portal Pelanggan* bila ingin tautan bayar ikut di pesan.

## Pengaman anti-blokir

WhatsApp memblokir nomor yang terlihat seperti spam. Penyebab yang mereka laporkan antara lain: pesan ke orang yang
tidak menyimpan nomor kita (kode 101), banyak yang memblokir (102), dan pesan sama ke banyak orang (104).
INDESO menjaganya dengan aturan berikut:

| Pengaman | Isi |
|---|---|
| Hanya ke yang pernah chat | Bawaan **ya**. Pesan otomatis hanya ke pelanggan yang pernah mengirim pesan ke nomor ini. Pelanggan lain tetap diingatkan manual lewat Penagihan. |
| Pemanasan nomor | Batas pesan otomatis per hari: minggu 1 = 20, minggu 2 = 40, minggu 3–4 = 80, sesudahnya batas harian (bawaan 150, maks. 300). |
| Batas per jam | Paling banyak 1/6 dari batas harian per jam. |
| Jeda acak | 40–120 detik antarpesan, istirahat 5–10 menit tiap 10 pesan, indikator "mengetik" sebelum kirim. |
| Jam kirim | Bawaan 08–20. Di luar jam itu hanya balasan untuk pelanggan yang chat duluan. |
| Tidak mengganggu | Maksimal 1 pesan tagihan/pengingat per pelanggan per 2 hari. Pengingat dilewati bila admin baru mengingatkan manual (jeda di Pengaturan). Pengingat dibatalkan bila tagihan sudah lunas saat akan dikirim. |
| Isi berbeda | Template wajib memuat `{nama}`, dan rincian, ID, serta jumlah memang berbeda tiap orang. |
| Nomor dicek | Nomor yang tidak terdaftar di WhatsApp dilewati. Pesan otomatis pertama ke tiap nomor diberi catatan *Balas BERHENTI…*, dan BERHENTI selalu dihormati. |
| Rem darurat | Bila WhatsApp mengirim tanda bahaya (larangan sementara, batas chat baru, keluar paksa), pesan otomatis langsung ditahan dan owner dikabari Telegram. Pemanasan diulang dari awal. Penahanan dari WhatsApp tidak bisa dilepas lebih awal. Bila gagal kirim 5 kali beruntun, pengiriman ditahan 30 menit. |

### Aturan untuk admin

- **Jangan** menautkan nomor ini ke WhatsApp Web atau aplikasi lain. Cukup HP-nya dan INDESO.
- **Jangan** pakai nomor ini untuk broadcast promosi atau grup besar.
- Matikan **Hanya ke yang pernah chat** paling cepat setelah 4 minggu tanpa masalah, dan setelah sebagian besar
  pelanggan menyimpan nomornya.
- Bila ada kabar "dilarang sementara": **tunggu**. Jangan login ulang dan jangan ganti nomor.

## Perintah untuk pelanggan

| Pesan | Balasan |
|---|---|
| `MENU` | Daftar perintah |
| `TAGIHAN` / `CEK` | Rincian tagihan belum dibayar dan cara bayar (khusus nomor yang terdaftar di data pelanggan) |
| `LAPOR internet mati sejak pagi` | Tiket baru (jenis masalah ditebak dari kata kunci) dan nomor tiket. Bila sudah ada tiket terbuka, keterangannya ditambahkan ke tiket itu. |
| `BERHENTI` / `MULAI` | Mematikan / menyalakan pesan otomatis untuk nomor itu |
| Pesan lain | Diteruskan ke grup Telegram, lalu dibalas sekali "pesan diterima" (paling sering tiap 12 jam) |

Nomor pelanggan dicocokkan dengan kolom **No. HP** di data pelanggan, jadi pastikan nomornya benar. Bila satu nomor
dipakai beberapa sambungan, pelanggan diminta menyebut ID pelanggan saat `LAPOR`.

## Pemeliharaan

- Log gateway: `sudo journalctl -u indeso-wa -n 80`
- Restart gateway: `sudo systemctl restart indeso-wa`
- Ganti versi gateway: ubah `VERSI` dan `SHA256` di `deploy/wa/install.sh` (ambil dari `checksums.txt` rilis), lalu
  jalankan ulang skripnya. Sesi login tetap tersimpan.
- Sandi API dan kunci webhook ada di `/etc/indeso/wa.env` dan `/etc/indeso/indeso.env` (hanya root). Untuk
  menggantinya: hapus `/etc/indeso/wa.env`, lalu jalankan ulang skrip.
