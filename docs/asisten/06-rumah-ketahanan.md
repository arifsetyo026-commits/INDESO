# Bab 6 — Rumah & ketahanan

Disepakati Pambudi, Desember 2026.

## Rumah
**Mulai di VPS yang sama dengan INDESO** (hemat, sederhana). Kelak pindah ke **VPS sendiri di penyedia berbeda**
setelah UNICORN terbukti berguna dan biayanya masuk akal. Dengan rumah terpisah keduanya saling menjaga: UNICORN
memantau INDESO dari luar dan membantu memulihkannya saat mati; INDESO mengabari bila UNICORN diam. Pindah mudah
karena memori ada di GitHub (`indeso-memori`).

## Biaya
| Aturan | Isi |
|---|---|
| Batas awal | **Rp50 ribu/bulan**; belajar mandiri 30% (±Rp15 ribu) |
| Berhemat | Otak **hemat** untuk hampir semua pekerjaan; otak **terkuat** hanya untuk diagnosa sulit atau atas permintaan Pambudi; belajar ringkas; pengembangan kode atas permintaan dengan perkiraan biaya dulu |
| Peringatan | Kabar ke Pambudi saat pemakaian mencapai **80%** |
| Bila batas habis | Dihentikan berurutan: belajar mandiri → diskusi panjang → pekerjaan rutin. **Peringatan penting tetap jalan** (otak hemat) |
| Laporan | Biaya per jenis pekerjaan & cara menghemat, di rapor bulanan |
| Menaikkan batas | Hanya Pambudi, dengan PIN |
| Lapis kedua | Batas belanja juga dipasang di konsol penyedia AI, supaya tagihan tidak bisa melewati batas walau UNICORN error |

Catatan jujur UNICORN: Rp50 ribu cukup ketat; belajar akan pelan dan satu fitur kode besar bisa menghabiskan
sebagian besar jatah bulan itu. Setelah sebulan, rapor menunjukkan apakah cukup dan kemampuan apa yang tertahan;
angka diputuskan ulang bersama berdasarkan data.

## Bertahan saat ada yang rusak
| Kejadian | Yang terjadi |
|---|---|
| VPS mati | Memori aman di GitHub. Riwayat percakapan dibackup harian ke Telegram Pambudi bersama backup INDESO. Server baru: pasang, tarik memori, UNICORN kembali utuh. |
| Layanan AI gangguan | UNICORN membalas "Otak saya sedang tidak bisa dihubungi, coba lagi nanti". Peringatan penting tetap terkirim apa adanya (dikerjakan INDESO), tanpa analisis. |
| GitHub tidak bisa diakses | Memori jalan dari salinan di server; perubahan dikirim saat GitHub pulih. |
| UNICORN macet / error | Dinyalakan ulang otomatis; gagal 3 kali → Pambudi dikabari lewat bot INDESO. |
| Batas biaya habis | Lihat aturan biaya; peringatan penting tetap jalan. |
