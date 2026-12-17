# Bab 2 — Memori UNICORN

Disepakati Pambudi, Desember 2026. Memori disimpan di repo GitHub privat **`indeso-memori`** (teks biasa,
riwayat tercatat, bisa dibatalkan); percakapan mentah di database server.

## Buku catatan
UNICORN bukan hanya teknisi jaringan, tetapi **teman berpikir Pambudi untuk banyak hal** (ekonomi, psikologi,
bisnis, dan topik apa pun). Memori dibagi menjadi buku-buku.

### Buku dasar
| Buku | Isi | Contoh |
|---|---|---|
| **Jati diri** | Siapa UNICORN dan nilainya (Bab 1) | "Data driven, berani tidak disukai" |
| **Aturan** | Larangan & kebiasaan kerja dari Pambudi | "Perintah MikroTik satu per satu", "Ubah SFP hanya jam 01–04" |
| **Pengetahuan jaringan** | Peta jaringan, perangkat, keanehan | "RouterOS 7.8: `disabled=no` tidak bekerja, pakai `!disabled`" |
| **Kasus** | Gangguan, penyebab, solusi | "Failover lambat 90 detik → flood-ping ke rute blackhole" |
| **Keputusan & keberatan** | Keputusan Pambudi + keberatan UNICORN, untuk dievaluasi | "Pambudi pilih X, UNICORN usul Y, dicek 1 bulan lagi" |
| **Tentang Pambudi** | Cara kerja & preferensi Pambudi | "Suka penjelasan bahasa awam, tidak suka jawaban panjang" |
| **Jurnal harian** | Catatan 1% tiap malam | "Hari ini belajar…, besok perbaiki…" |

### Buku baru
- UNICORN **boleh membuat buku baru sendiri** sesuai topik yang muncul (mis. *Ekonomi*, *Psikologi*), **lalu
  mengabari Pambudi**. Yang tetap wajib minta izin hanya **aturan** baru.
- Catatan pengetahuan **wajib menyertakan sumber** (buku, penelitian, data) dan memisahkan **fakta** dari
  **pendapat UNICORN**.
- Buku **saling terhubung**: ilmu umum dikaitkan ke pekerjaan (mis. psikologi "menunda bayar" ↔ kasus penagihan).
- Pambudi bisa mengganti nama, menggabungkan, atau menghapus buku kapan saja.

## Yang tidak pernah disimpan di memori
Prinsip: memori menyimpan **pelajaran**; **data** tetap di database INDESO di server.

| Jenis data | Disimpan? | Pengganti |
|---|---|---|
| Password, kunci, token (MikroTik, OLT, WiFi, API) | ❌ | Tetap di `.env` server |
| Nama pelanggan yang menunggak | ❌ | Tetap di database INDESO |
| Nama, no. HP, alamat pelanggan | ❌ | Cukup **ID pelanggan** |
| Isi chat pelanggan utuh | ❌ | Ringkasan tanpa data pribadi |
| Angka keuangan rinci | ❌ | Tetap di database; memori menyimpan pelajarannya |
| Aturan, pengetahuan, kasus, keputusan, jurnal, buku topik | ✅ | — |

## Label setiap catatan
| Label | Contoh |
|---|---|
| Tanggal | 17 Des 2026 |
| Sumber | "dicek di MikroTik", "kata Pambudi", "dugaan UNICORN", "buku/penelitian X" |
| Keyakinan | pasti / dugaan |
| Cek ulang | "periksa lagi Januari 2027" (untuk hal yang bisa berubah) |

## Merawat memori
1. Catatan tentang kondisi jaringan **dicek ulang ke data asli** (MikroTik, OLT, INDESO) sebelum dipakai. Memori
   hanya petunjuk; data asli penentu.
2. Catatan yang bertentangan → **tanya Pambudi**. Catatan salah **ditandai usang** beserta alasannya, tidak dihapus.
3. **Laporan bersih-bersih memori bulanan** ke Pambudi: catatan lewat tanggal cek ulang, yang bertentangan, yang
   tidak pernah terpakai.

## Membaca memori dengan hemat
UNICORN **tidak membaca semua catatan** setiap kali — seperti di perpustakaan: buka daftar isi, baca halaman yang perlu.

| Lapisan | Dibaca kapan | Ukuran |
|---|---|---|
| 1. **Inti** (jati diri + aturan terpenting) | Setiap saat | Sengaja dijaga **maksimal 1–2 halaman** |
| 2. **Daftar isi** (satu baris per catatan) | Saat perlu mencari | Ringkas |
| 3. **Catatan terkait** | Hanya yang relevan dengan pertanyaan | Beberapa catatan |

- **Pencarian dikerjakan server** (gratis); hanya hasilnya yang dikirim ke AI.
- **Catatan lama dirangkum**: jurnal harian → mingguan → bulanan. Detail tetap di GitHub, yang dibaca rangkumannya.
- **Bagian inti disimpan sementara** di sisi penyedia AI (prompt caching) supaya pembacaan berulang lebih murah.
- **Biaya membaca memori masuk rapor bulanan**; bila membengkak, UNICORN mengusulkan perampingan.

## Lama ingatan percakapan
| Percakapan dengan | Teks chat disimpan (database server) |
|---|---|
| Pambudi | 1 tahun |
| Staf / teknisi / mitra | 90 hari |
| Pelanggan | 30 hari |

Sebelum teks dihapus, hal penting dipindah ke buku catatan sebagai pelajaran tanpa data pribadi.

## Kendali Pambudi
- **Melihat**: "Apa yang kamu ingat tentang failover?"
- **Mengoreksi**: "Catatan itu salah, yang benar…" (catatan lama ditandai usang)
- **Menghapus permanen**: "Lupakan soal X" (UNICORN mengonfirmasi dulu)
- **Melihat perkembangan**: "Apa yang kamu pelajari minggu ini?"
- **Membaca langsung** repo `indeso-memori` di GitHub.

**Tidak ada memori rahasia**, termasuk catatan tentang Pambudi. Staf dan pelanggan tidak bisa melihat atau
mengubah memori; laporan mereka hanya menjadi bahan catatan.
