# INDESO — Monitoring & Manajemen Pelanggan Internet Desa

Sistem manajemen pelanggan untuk ISP kecil (tier 3) berbasis FastAPI, dirancang
berjalan 24/7 di Termux (Android) atau server Linux kecil.

## Fitur

- **Monitoring** — pelanggan PPPoE aktif dan bandwidth dari MikroTik (RouterOS API),
  redaman/kesehatan ONU dari OLT C-Data (SNMP). ONU dicocokkan ke pelanggan lewat MAC.
- **Alert Telegram** — redaman kritis, pelanggan putus lebih dari 10 menit, gangguan
  massal, laporan harian. Perintah bot: `/cek nama`, `/masalah`, `/boncos`, `/putus`, `/tiket`.
- **Alert & Event** — *Aktif*: masalah yang sedang terjadi (MikroTik/OLT tidak terjangkau,
  redaman kritis, hardware ONT, pelanggan putus, CPU/memori router tinggi, login gagal ke
  MikroTik). *Riwayat*: log MikroTik (error/critical/warning, login gagal, link down/up,
  perubahan konfigurasi, PPPoE connect/disconnect, reboot) dan event OLT (dying-gasp/LOS
  per ONU, ONU offline/online, perubahan redaman, ONU baru), bisa difilter per sumber,
  tingkat, dan waktu. Disimpan 90 hari. Event kritis MikroTik (login gagal, reboot) dan
  OLT/MikroTik tidak terjangkau diteruskan ke Telegram (maks. sekali per 30 menit per jenis).
- **Tiket gangguan** — keluhan pelanggan (atau gangguan umum/jaringan) dicatat sebagai
  tiket: jenis masalah, keterangan, prioritas, teknisi (akun admin/owner). Detail tiket
  menampilkan kondisi pelanggan saat itu (PPPoE online/offline, redaman ONU, isolir,
  tunggakan), riwayat penanganan, dan tiket sebelumnya. Status: Baru → Dikerjakan →
  Selesai (wajib isi solusi) / Dibatalkan, bisa dibuka lagi. Satu pelanggan hanya boleh
  punya satu tiket terbuka. Tiket baru, penugasan, dan penyelesaian dikabarkan ke grup
  Telegram; tiket yang belum selesai lebih dari 24 jam (diatur di Pengaturan) diingatkan,
  dan masuk laporan harian. Mitra bisa melapor gangguan untuk pelanggannya dan memantau
  statusnya.
- **Diagnosa & ONU** — untuk pelanggan yang lapor lemot/gangguan: trafik langsung vs batas
  paket, tes ping dari MikroTik, redaman ONU + tren 3 hari, putus-sambung, isolir/tunggakan,
  dan kesimpulan otomatis penyebab yang paling mungkin. Dengan server **GenieACS (TR-069)**
  di VPS: lihat perangkat di rumah pelanggan, ganti nama/password WiFi, dan reboot ONU dari
  pusat (tercatat di log). Setup VPS: `deploy/genieacs/install.sh`, panduan `docs/genieacs.md`.
- **Jalan di VPS** — INDESO bisa dipindah dari HP ke VPS (HTTPS, bisa dibuka dari mana saja):
  `deploy/indeso/install.sh` + `deploy/indeso/impor-data.sh`, panduan `docs/vps-indeso.md`.
- **Data pelanggan & paket** — kelola paket, impor pelanggan dari PPP secret MikroTik,
  nama/alamat/no. HP, pelanggan gratis, status Aktif/Berhenti (yang berhenti tidak
  ditagih, tidak diisolir otomatis, tidak dipantau putusnya). Saat ditandai Berhenti,
  secret PPPoE-nya otomatis dinonaktifkan di MikroTik (tidak dihapus) dan sesinya
  diputus; saat diaktifkan lagi, secret diaktifkan kembali. Bila MikroTik tak terjangkau,
  dicoba ulang otomatis tiap siklus.
- **Log aktivitas** — setiap pelunasan, isolir, perubahan pelanggan/paket tercatat
  beserta akun pelakunya (menu Pengaturan). Buat akun terpisah untuk
  tiap petugas di Pengaturan → Pengguna.
- **Voucher promo pelanggan** — admin/owner membuka *Ubah Data Pelanggan* → bagian **Voucher promo**, memilih
  Rp25.000 atau Rp50.000 (+ catatan, mis. "promo ajak tetangga"), lalu *Berikan voucher*. Voucher langsung memotong
  tagihan belum bayar yang paling lama; bila belum ada tagihan, otomatis dipakai saat tagihan berikutnya dibuat. Satu
  voucher memotong satu tagihan secara utuh (tagihan yang jumlahnya tidak melebihi nominal voucher atau yang bukti
  bayarnya sedang diperiksa dilewati). Voucher bisa dibatalkan selama tagihannya belum lunas (potongan dikembalikan),
  tetap memotong walau tagihan dihitung ulang karena paket/diskon diganti, dan kembali tersedia bila tagihannya dihapus.
  Pelanggan melihat voucher & potongannya di portal. Semua pemberian/pembatalan tercatat di log aktivitas.
- **Billing** — tagihan bulanan otomatis (dibuat di hari terakhir bulan), tandai lunas,
  pengingat WhatsApp, rekap belum bayar ke Telegram.
- **Keuangan** — catat pengeluaran (perangkat, bandwidth, gaji, jasa, listrik, sewa, dll.)
  dan pemasukan lain (biaya pasang, penjualan perangkat, setoran modal); pembayaran
  tagihan pelanggan masuk otomatis dari Billing. Ringkasan per bulan: pendapatan,
  pengeluaran, laba, saldo kas, piutang, insentif mitra, tren 6 bulan, per kategori,
  ekspor CSV. Tab **Sejak awal**: total pendapatan, pengeluaran, laba, modal, prive, saldo kas
  sekarang, bulan terbaik/terendah, grafik dan tabel per bulan (laba kumulatif, saldo kas)
  dan per tahun, pengeluaran per kategori sejak data pertama. **Pembelian kredit (utang)**: sekali bayar atau **cicilan bulanan** (mis. PayLater:
  tenor, nominal cicilan, jadwal otomatis tiap bulan; selisih dengan harga barang dicatat
  sebagai beban "Bunga & biaya cicilan"); biaya dihitung pada tanggal beli, kas berkurang
  saat uang muka/cicilan dibayar; sisa utang, jatuh tempo, dan pengingat Telegram 3 hari
  sebelum jatuh tempo. **Foto nota** (JPG/PNG/WEBP/PDF, foto otomatis diperkecil) per
  transaksi dan per utang, disimpan di folder `nota/`; pengeluaran ≥ Rp 100.000 tanpa nota
  ditandai di ringkasan dan laporan bulanan. **Insentif mitra**: rekap per bulan
  (terhitung, dibayar, sisa), pembayaran dicatat dari tab Insentif dan terikat ke bulan
  insentifnya (insentif Oktober yang dibayar November tetap tercatat untuk Oktober), bukti
  transfer bisa dilampirkan; mitra melihat status pembayarannya. Transaksi tidak bisa dihapus, hanya dibatalkan dengan alasan; admin hanya
  bisa mengubah catatannya sendiri dalam 24 jam, owner bisa semuanya.
- **Laporan keuangan standar (SAK EMKM)** — tab *Laporan keuangan* menyajikan laba rugi,
  arus kas (metode langsung: operasi, investasi, pendanaan), posisi keuangan (neraca) yang
  diperiksa keseimbangannya, dan daftar aset tetap, per bulan atau per tahun; bisa dicetak/PDF.
  Pembelian OLT, router, ONU, kabel fiber, dan alat kerja dicatat dengan kategori **Aset: …**
  sehingga tidak langsung menjadi beban, melainkan disusutkan garis lurus mulai bulan
  pembelian (perangkat & peralatan 4 tahun, kabel & instalasi 8 tahun, sesuai kelompok
  harta pajak). Owner bisa **mengosongkan seluruh catatan kas** untuk dicatat ulang dari awal
  (tab Sejak awal; wajib ketik konfirmasi + password). Database disalin dulu ke folder
  backup (`billing-sebelum-kosongkan-*.db`); pembayaran tagihan pelanggan tidak tersentuh.
- **Pengendalian keuangan (SOP)** — setiap transaksi kas bernomor bukti berurutan
  (`BKM-YYMM-0001` uang masuk, `BKK-YYMM-0001` uang keluar). Pelunasan tagihan mencatat
  tanggal uang diterima, metode (tunai/transfer/QRIS), dan petugasnya; tanggal pelunasan
  lama tidak pernah tertimpa, dan pembatalan pelunasan wajib beralasan. **Tutup buku**
  bulanan oleh owner mengunci bulan itu (tidak bisa catat/ubah/hapus transaksi, pelunasan,
  utang, pembayaran, insentif, atau nota bertanggal bulan itu) sampai owner membukanya
  kembali dengan alasan. Bunga cicilan dibebankan per bulan sesuai jadwal (akrual). Tab
  Sejak awal menampilkan **neraca** (kas = utang + modal − prive + laba ditahan) yang
  diperiksa keseimbangannya, plus peringatan bila saldo kas tercatat negatif. Hapus
  permanen menyimpan salinan lengkap data di log aktivitas; penghapusan tagihan saat
  pelanggan jadi gratis/berhenti dicatat beserta nominalnya.
- **Laporan keuangan bulanan ke Telegram owner** — tiap tanggal 1 (jam diatur, menyusul
  s/d tanggal 7 bila server mati) ke grup internal owner dan/atau chat pribadi owner: pemasukan & pengeluaran sebulan dirinci per kategori (vs bulan lalu), laba bersih, kas,
  tagihan & 5 penunggak terbesar, utang, insentif mitra, pelanggan, ringkasan gangguan,
  plus berkas CSV. Kirim `/laporan` atau `/laporan 2026-09` dari chat owner kapan saja.
  Chat ID tujuan hanya bisa diubah owner (Pengaturan → Sistem). Untuk grup: tambahkan bot
  ke grup, kirim `/id` di grup itu (ID diawali minus). Bila Telegram meng-upgrade grup jadi
  supergroup, chat ID baru dipakai otomatis.
- **Isolir otomatis** — pelanggan yang lewat jatuh tempo dipindah ke profil PPP
  `ISOLIR`, dibuka lagi otomatis begitu tagihannya ditandai lunas.
- **Akun mitra** — akun berperan mitra yang hanya bisa membuka halaman mitra:
  daftar pelanggan dan status bayarnya, ubah nama/alamat/no. HP, dan rekap insentif
  (pelanggan dengan tagihan lunas bulan itu, ditambah pelanggan gratis yang dicentang
  "Gratis, tetap dihitung insentif mitra", × tarif per pelanggan, default Rp 10.000). Pelanggan yang tidak dicentang "Tampilkan ke mitra" (mis. akun server)
  tidak terlihat dan tidak dihitung. Semua API lain ditolak untuk akun mitra.
- **ID pelanggan & lokasi** — setiap pelanggan otomatis mendapat ID `463376-L-NNNN` (463376 = "INDESO" di
  tombol HP, L = kode lokasi, NNNN = nomor urut per lokasi, urut tanggal pasang). ID tidak berubah walau username
  atau nomor HP diganti; pindah lokasi memberi nomor baru. Lokasi dikelola di **Pelanggan → Lokasi**. ID tampil di
  data pelanggan, pesan WA (`{id}`), halaman mitra, portal, dan semua ekspor.
- **Lokasi hanya penagihan** — lokasi baru (mis. wilayah yang jaringannya belum tersambung ke INDESO) hanya
  untuk penagihan & data pelanggan: tagihan, pengingat, portal, dan komisi mitra berjalan, tetapi isolir otomatis,
  sinkron secret, dan pantauan putus tidak menyentuh MikroTik utama. Yang menunggak dikabarkan sekali sehari lewat
  Telegram untuk diisolir manual di MikroTik lokasinya. Pelanggan baru dicatat lewat **Pelanggan → Tambah
  pelanggan** (data saja; akun PPPoE, biaya pasang, dan pemakaian barang dikerjakan manual).
- **Hotspot voucher** — WiFi terbuka, login voucher (total waktu pakai) yang dijual warung/reseller lewat login
  khusus: tombol **Jual** menampilkan QR login langsung (WiFi terbuka, tanpa sandi). Titip stok, setoran ke kas, kartu QR
  siap cetak, dan skrip MikroTik (v6/v7) untuk lokasi yang belum tersambung. Lihat `docs/hotspot.md`.
- **Kas wilayah & setoran ke Pusat** — uang masuk tiap wilayah (tagihan pelanggan wilayah itu + transaksi berlabel
  kas wilayah, mis. setoran voucher hotspot) dipegang **admin wilayah**-nya (ditunjuk owner di **Pelanggan → Lokasi**;
  W1 = Pusat/owner, W2 = admin W2). Setelah tutup buku, seluruh saldonya wajib disetor ke Pusat: **tidak otomatis**, admin wilayah
  mencatat setoran + foto bukti, owner (CFO) menerima/menolak di **Keuangan → Kas Wilayah**. Pengingat Telegram tiap
  3 hari selama masih ada yang wajib disetor. Setoran hanya memindahkan uang antar-kas, tidak mengubah laba.
- **Mitra & komisi per lokasi** — akun mitra diikat ke satu lokasi (Pengaturan → Pengguna) dan hanya melihat
  pelanggan, tiket, Excel, dan komisi lokasinya. Komisi dihitung, dikunci (juga otomatis saat tutup buku), dan
  dibayar per lokasi di **Keuangan → Komisi Mitra**; laporan keuangan memakai jumlah semua lokasi.
- **Portal pelanggan** (`/portal`) — pelanggan mendaftar sendiri dengan nomor HP yang tercatat
  di data pelanggan, lalu admin menyetujui di **Pelanggan → Akun portal**. Pelanggan melihat tagihan &
  riwayat bayar, status internet, WiFi (nama & jumlah perangkat; bisa ganti nama/sandi, maks. 5× per jam), dan
  bisa lapor gangguan (masuk Tiket). Sandi WiFi tidak pernah ditampilkan. Akun, sesi, dan cookie portal terpisah
  dari akun staf, jadi sesi pelanggan tidak bisa membuka API staf.
- **Kesehatan jaringan** — skor per pelanggan (redaman, kestabilan sinyal, reconnect,
  ketersediaan) beserta saran untuk teknisi.
- **Backup harian** `billing.db` ke folder `backup/`. Tiap minggu dikirim ke Telegram
  (ke tujuan laporan owner bila diisi, karena berisi data keuangan) **beserta ZIP nota baru**
  sejak backup terakhir, dipecah per ±45 MB. Tiap ZIP memuat `daftar-nota.csv` (pasangan
  berkas ↔ transaksi). Owner bisa mengirim arsip lengkap semua nota dari Pengaturan → Sistem.

## Instalasi

```bash
# Termux: pkg install python net-snmp
# Debian/Ubuntu: apt install python3-pip snmp
pip install -r requirements.txt
cp .env.example .env      # lalu isi password MikroTik, token Telegram, password dashboard
uvicorn main:app --host 0.0.0.0 --port 8000
```

Buka `http://<ip-server>:8000`. Pada instalasi baru, halaman login meminta Anda membuat
**akun admin pertama**. Akun lain ditambahkan dari **Pengaturan → Pengguna**.

## Keamanan

- Semua halaman dan API wajib login. Sesi disimpan sebagai cookie `HttpOnly` +
  `SameSite=Strict`; berakhir setelah 12 jam tidak dipakai atau 7 hari sejak login.
- Password di-hash PBKDF2-SHA256 (200.000 iterasi); token sesi hanya disimpan hash-nya.
- Peran **owner** (akses penuh, langsung disuguhi ringkasan keuangan saat login),
  **admin** (operasional) dan **mitra** (hanya halaman mitra), dibatasi di server.
  Peran owner hanya bisa diberikan/dicabut oleh owner, dan akun owner hanya bisa diubah
  oleh owner. Akun pertama pada instalasi baru otomatis menjadi owner.
- 5 kali gagal login per IP (atau 10 per username) dalam 15 menit → dikunci 15 menit.
- Menonaktifkan akun, mengubah peran, atau reset password langsung mengeluarkan sesinya.
- Request pengubah data dari situs lain ditolak (cek Origin), ditambah header keamanan
  (CSP, X-Frame-Options, nosniff).
- Login, logout, login gagal, dan semua perubahan akun tercatat di **Log aktivitas**.

Saran operasional:
- Memulihkan nota: ekstrak semua ZIP backup nota ke folder `nota/` di samping `main.py`
  (struktur folder per bulan di dalam ZIP sudah sama), lalu pulihkan `billing.db` dari backup.
- `chmod 600 .env` — berkas ini berisi password MikroTik dan token Telegram.
- Koneksi masih HTTP. Untuk akses dari luar jaringan lokal, pasang HTTPS (mis. Cloudflare
  Tunnel atau reverse proxy); cookie otomatis bertanda `Secure` bila diakses lewat HTTPS.
  Jangan buka port 8000 langsung ke internet.
- Lupa password admin satu-satunya: hentikan server, lalu
  `sqlite3 billing.db "DELETE FROM akun; DELETE FROM sesi;"` dan buat admin baru dari
  halaman login (data pelanggan & tagihan tidak terhapus).

## Persiapan data awal

1. Menu **Pelanggan → Kelola paket**: tambahkan paket (nama, kecepatan, harga).
2. Menu **Pelanggan → Impor dari MikroTik**: pelanggan diambil dari PPP secret. Paket
   dicocokkan dari nama profil PPP (mis. profil `paket-10mbps` ↔ paket 10 Mbps).
   Pelanggan yang secret-nya sudah tidak ada di MikroTik ikut dilaporkan supaya bisa
   ditandai Berhenti.
3. Lengkapi alamat, no. HP, dan paket tiap pelanggan (filter **Belum lengkap**).

## Isolir

Buat profil PPP bernama `ISOLIR` di MikroTik (cek dengan `GET /api/isolir-cek`).
Untuk uji coba tanpa benar-benar memutus pelanggan, ubah `ISOLIR_MODE` di `main.py`
menjadi `"simulasi"`. Isolir otomatis ditahan bila jumlah pelanggan menunggak melebihi
`ISOLIR_MAKS_SEKALI`.

## Tes otomatis

`tests/test_fitur.py` menguji semua fitur (login & keamanan, pelanggan, billing, isolir,
mitra & insentif, keuangan, utang, nota, laporan & backup Telegram, alert & event,
otomasi) dengan MikroTik, OLT, dan Telegram tiruan di folder sementara — data asli
tidak tersentuh. Jalankan setelah setiap perubahan kode:

```bash
pip install -r requirements-dev.txt
python -m pytest -q tests/
```

## Konfigurasi lain

Tanggal jatuh tempo, mode isolir (aktif/simulasi), toleransi, jam otomasi, dan
nominal insentif mitra bisa diubah dari **Pengaturan → Sistem** dan langsung berlaku.
Pengaturan lain (ambang redaman, interval, dll.) ada di dict `CONFIG` di `main.py`.
