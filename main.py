"""
INDESO (Internet Desa) — monitoring jaringan, pelanggan, penagihan, dan keuangan ISP desa.
FastAPI + routeros-api (MikroTik) + snmpwalk/telnet (OLT C-Data) + GenieACS (TR-069) + Telegram.
Berjalan 24/7 di VPS sebagai layanan systemd `indeso` (lihat deploy/indeso/install.sh dan docs/vps-indeso.md).

Bila ada masalah, mulai dari:  sudo bash /opt/indeso/deploy/indeso/cek.sh
Rencana perbaikan kode: docs/rencana-perbaikan.md

Jalankan manual (pengembangan):
    uvicorn main:app --host 0.0.0.0 --port 8000

CATATAN OID (hasil investigasi manual + validasi silang ke web GUI OLT):
- OLT-RX (daya optik yang OLT terima dari ONU — indikator utama kondisi fiber
  pelanggan, dipakai untuk alert): 17409.2.3.3.6.1.2.<snmp_index>
- ONU-RX/TX/bias/voltage/temperature (parameter DOM sisi ONU):
  17409.2.8.4.4.1.<field>.<snmp_index>.<idx2>.<idx3>
  field: 4=RX 5=TX 6=bias 7=voltage 8=temperature
- Lokasi (PON/ONU ID): 17409.2.8.4.1.1.2   | Vendor: .5   | Model: .6
- Firmware: 17409.2.8.4.2.1.2   | Last event: .103   | Event time: .102
- MAC address per ONU: 17409.2.3.2.4.2.1.4.6.<b1>.<b2>.<b3>.<b4>.<b5>.<b6>.1
  = Gauge32: <snmp_index>  (dipetakan terbalik: value -> snmp_index, key -> MAC)
- Semua nilai optik/numerik di-scale x100 (dibagi 100 untuk dapat dBm/V/°C asli)

Script TIDAK butuh OLT_ONU_COUNT manual — daftar ONU di-auto-discover dari OLT
setiap siklus (walk ke subtree lokasi), otomatis ikut kalau ada ONU baru
ditambah/dicabut tanpa perlu edit config.

MAC address ONU dicocokkan ke caller-id PPPoE active MikroTik, jadi dashboard
bisa langsung tunjukin "ONU ini dipakai pelanggan siapa" tanpa perlu tabel
mapping manual.
"""

import asyncio
import contextlib
import csv
import functools
import io
import ipaddress
import hashlib
import json
import math
import logging
import os
import secrets
import shutil
import sys
import re
import sqlite3
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from html import escape as _esc

import requests
from dotenv import load_dotenv

load_dotenv()
import routeros_api
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.middleware.gzip import GZipMiddleware
from pydantic import BaseModel

# Fungsi murni yang sudah dipisah per topik (lihat folder indeso/).
from indeso.qris import (  # noqa: E402,F401
    _crc16_qris,
    _tlv,
    _baca_qris,
    _qris_bernominal,
)
from indeso.keamanan import (  # noqa: E402,F401
    _PBKDF2_ITERASI,
    _hash_password,
    _cek_password,
    _hash_token,
)
from indeso.onu import (  # noqa: E402,F401
    _parse_pon_onu,
    _tanpa_kutip,
    _to_scaled_float,
    _decode_serial,
    _mac_int,
    _IGD,
    _zte,
    _query_pppoe,
    _POLA_SN_GPON,
    _sn_gpon,
    _query_sn,
    _MEREK_SN,
    _merek,
    _onu_lama,
    _model_onu,
)
from indeso.format import (  # noqa: E402,F401
    _UPTIME_RE,
    _RATE_TOKEN_RE,
    parse_uptime_to_seconds,
    _parse_rate_token_to_mbps,
    _parse_rate_limit,
    _ringkas_limit,
    _angka_stok,
    _periode_valid,
    _tgl_indo,
    _tanggal_valid,
    _bulan_ke,
    _geser_periode,
    _tambah_bulan,
    _angka_qty,
    _teks_qty,
    _persen_ubah,
    _sekarang_str,
    _durasi_teks,
    _teks_menit,
    _teks_durasi,
    _hp_baku,
    _rp_publik,
    _BLN_PANJANG,
    _rp,
    _nama_periode,
    _waktu_iso,
    _ms,
    _ya,
)

# ============================================================
# 1. KONFIGURASI — SESUAIKAN DENGAN JARINGAN ANDA
# ============================================================
# Rahasia (password, token) dan alamat perangkat dibaca dari berkas .env
# (lihat .env.example). Nilai lain cukup diubah langsung di bawah.

# Semua berkas dirujuk dari folder main.py, bukan folder tempat perintah dijalankan,
# supaya aman bila uvicorn dijalankan dari folder lain (mis. skrip autostart Termux).
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _env(nama: str, default: str) -> str:
    """Baris kosong di .env (mis. OLT_SNMP_COMMUNITY=) dianggap belum diisi, bukan string kosong."""
    return os.environ.get(nama, "").strip() or default


def _env_wajib(nama: str) -> str:
    nilai = os.environ.get(nama, "").strip()
    if not nilai:
        sys.exit(f"Variabel {nama} belum diisi. Salin .env.example menjadi .env lalu lengkapi isinya.")
    return nilai


CONFIG = {
    # --- MikroTik RouterOS API ---
    "MIKROTIK_HOST": _env("MIKROTIK_HOST", "192.168.50.1"),
    "MIKROTIK_PORT": int(_env("MIKROTIK_PORT", "8728")),
    "MIKROTIK_USER": _env("MIKROTIK_USER", "INDESO"),
    "MIKROTIK_PASSWORD": _env_wajib("MIKROTIK_PASSWORD"),
    "MIKROTIK_USE_SSL": False,

    # --- OLT C-Data via SNMP ---
    "OLT_HOST": _env("OLT_HOST", "192.168.2.100"),   # subnet Wilayah 2, tervalidasi lewat snmpwalk manual
    "OLT_SNMP_PORT": int(_env("OLT_SNMP_PORT", "161")),
    "OLT_SNMP_COMMUNITY": _env("OLT_SNMP_COMMUNITY", "public"),
    "OLT_SNMP_VERSION": "2c",      # dipakai langsung sebagai flag -v snmpwalk

    # --- OID (tervalidasi manual via snmpwalk + cross-check web GUI OLT) ---
    "OID_LOCATION": "1.3.6.1.4.1.17409.2.8.4.1.1.2",
    "OID_VENDOR": "1.3.6.1.4.1.17409.2.8.4.1.1.5",
    "OID_MODEL": "1.3.6.1.4.1.17409.2.8.4.1.1.6",
    "OID_SN_HEX": "1.3.6.1.4.1.17409.2.8.4.1.1.3",
    "OID_EVENT_TIME": "1.3.6.1.4.1.17409.2.8.4.1.1.102",
    "OID_EVENT": "1.3.6.1.4.1.17409.2.8.4.1.1.103",
    "OID_FIRMWARE": "1.3.6.1.4.1.17409.2.8.4.2.1.2",
    "OID_OLT_RX": "1.3.6.1.4.1.17409.2.3.3.6.1.2",     # redaman OLT<-ONU, metrik utama alert
    "OID_ONU_OPTICAL": "1.3.6.1.4.1.17409.2.8.4.4.1",  # field 4=RX 5=TX 6=bias 7=volt 8=temp
    "OID_MAC_TABLE": "1.3.6.1.4.1.17409.2.3.2.4.2.1.4.6",

    # --- Threshold Alert (berlaku untuk OLT-RX, bukan ONU-RX) ---
    "RX_POWER_CRITICAL_DBM": -27.0,
    "RX_POWER_WARNING_DBM": -23.0,

    # --- Threshold Hardware Health (voltage/bias/temperature) ---
    # Ini TIDAK memicu notifikasi Telegram — cuma menandai status di data
    # sebagai "PERLU_CEK", buat ditampilkan (mis. warna merah) kalau nanti
    # ada dashboard visual. Kalau ada satu yang keluar dari rentang ini,
    # indikasi hardware ONT mulai bermasalah, bukan soal redaman fiber.
    "VOLTAGE_MIN_V": 3.0,
    "VOLTAGE_MAX_V": 3.6,
    "BIAS_MAX_MA": 50.0,
    "TEMP_MAX_C": 70.0,

    # --- Telegram Bot ---
    "TELEGRAM_BOT_TOKEN": _env_wajib("TELEGRAM_BOT_TOKEN"),
    "TELEGRAM_CHAT_ID": _env_wajib("TELEGRAM_CHAT_ID"),
    "TELEGRAM_ENABLED": True,
    "TELEGRAM_POLL_INTERVAL_SECONDS": 3,   # seberapa sering cek perintah masuk
    # Chat pribadi owner untuk laporan keuangan (pisahkan dari grup operasional).
    # Bisa beberapa, dipisah koma. Bisa juga diubah owner dari Pengaturan -> Sistem.
    "TELEGRAM_OWNER_CHAT_ID": os.environ.get("TELEGRAM_OWNER_CHAT_ID", "").strip(),
    "LAPORAN_BULANAN_AKTIF": "ya",
    "LAPORAN_BULANAN_JAM": 8,          # tanggal 1, setelah jam ini, laporan bulan lalu dikirim

    # --- Login. Akun dikelola dari menu Pengaturan (tersimpan di billing.db).
    # Isian akun di .env (DASHBOARD_*, MITRA_USERS) hanya diimpor SEKALI saat
    # tabel akun masih kosong, untuk peralihan dari versi lama. ---
    "SESI_IDLE_JAM": 12,       # sesi berakhir bila tidak dipakai selama ini
    "SESI_MAKS_HARI": 7,       # dan paling lama sekian hari sejak login
    "DASHBOARD_USER": _env("DASHBOARD_USER", "admin"),
    "DASHBOARD_PASSWORD": os.environ.get("DASHBOARD_PASSWORD", ""),
    "DASHBOARD_USERS": os.environ.get("DASHBOARD_USERS", ""),
    "MITRA_USERS": os.environ.get("MITRA_USERS", ""),
    "MITRA_INSENTIF_PER_PELANGGAN": int(_env("MITRA_INSENTIF_PER_PELANGGAN", "10000")),

    # --- History Database (SQLite) ---
    # Folder data (database, backup, nota). Default: folder main.py; bisa diganti
    # lewat INDESO_DATA_DIR (dipakai juga oleh tes otomatis agar data asli tak tersentuh).
    "HISTORY_DB_PATH": os.path.join(_env("INDESO_DATA_DIR", BASE_DIR), "isp_history.db"),
    "BILLING_DB_PATH": os.path.join(_env("INDESO_DATA_DIR", BASE_DIR), "billing.db"),
    "JATUH_TEMPO_TANGGAL": 5,
    "TAGIHAN_JAM": 8,                       # otomasi tagihan baru jalan setelah jam ini
    "TAGIHAN_PENGINGAT_HARI": [3, 5, 10],   # tanggal kirim daftar belum bayar ke Telegram
    "ISOLIR_MODE": "aktif",            # "aktif" = isolir sungguhan, "simulasi" = hanya kirim daftar ke Telegram
    "ISOLIR_PROFILE": "ISOLIR",
    "ISOLIR_JAM": 8,                   # isolir dijalankan setelah jam ini
    "ISOLIR_TOLERANSI_HARI": 0,        # 0 = isolir mulai sehari setelah jatuh tempo, 2 = beri keringanan 2 hari
    "ISOLIR_MAKS_SEKALI": 8,           # batas bawah: lebih dari ini DAN lebih dari ISOLIR_MAKS_PERSEN -> isolir ditahan
    "ISOLIR_MAKS_PERSEN": 30,          # isolir ditahan bila kandidat > persen ini dari pelanggan berbayar aktif (pengaman)
    "BACKUP_FOLDER": "backup",          # folder backup, di samping main.py
    "NOTA_FOLDER": "nota",              # foto/PDF nota transaksi, di samping main.py
    "NOTA_MAKS_MB": 5,
    "NOTA_MAKS_PER_ITEM": 6,
    "NOTA_WAJIB_DI_ATAS": 100_000,      # pengeluaran >= ini tanpa nota ditandai di laporan
    "BACKUP_JAM": 2,                    # backup dibuat setelah jam ini tiap hari
    "BACKUP_SIMPAN": 14,                # jumlah backup harian yang disimpan
    "BACKUP_RIWAYAT_SIMPAN": 3,         # salinan isp_history.db yang disimpan di VPS (0 = tidak dibackup)
    "BACKUP_KIRIM_TELEGRAM": True,      # kirim berkas backup ke Telegram (ke tujuan laporan owner bila diisi)
    "BACKUP_NOTA_TELEGRAM": True,       # backup mingguan ikut mengirim nota baru (ZIP)
    "BACKUP_NOTA_MAKS_MB": 45,          # batas per ZIP (batas Telegram 50 MB per berkas)
    # Backup config MikroTik: "/export terse" lewat SSH dengan kunci (user baca-saja, lihat docs/backup.md).
    # Tanpa berkas kunci -> dilewati diam-diam.
    "BACKUP_MIKROTIK_USER": _env("BACKUP_MIKROTIK_USER", "indeso-backup"),
    "BACKUP_MIKROTIK_SSH_PORT": int(_env("BACKUP_MIKROTIK_SSH_PORT", "22")),
    "BACKUP_MIKROTIK_SIMPAN": 30,       # export MikroTik yang disimpan di VPS
    # Backup GenieACS (MongoDB di VPS yang sama) memakai mongodump. Penuh: hanya di VPS. Pengaturan
    # (presets/provisions/virtual parameters): ikut dikirim mingguan ke Telegram.
    "BACKUP_ACS_MONGO": _env("BACKUP_ACS_MONGO", "mongodb://127.0.0.1:27017/genieacs"),
    "BACKUP_ACS_SIMPAN": 7,             # dump GenieACS penuh yang disimpan di VPS (0 = tidak dibackup)
    "NAMA_USAHA": _env("NAMA_USAHA", "Internet Desa"),   # dipakai di kwitansi & pesan WA
    # Pesan WA ke pelanggan (bisa diubah di Pengaturan). Penanda {..} diisi otomatis.
    "INFO_BAYAR": "Pembayaran dapat dilakukan langsung ke admin atau lewat QRIS.",
    # Profil usaha di halaman publik (beranda, syarat & ketentuan, privasi, pengembalian dana) — dibutuhkan
    # untuk verifikasi payment gateway. Diisi owner di Pengaturan.
    "USAHA_DESKRIPSI": "Layanan internet rumah berlangganan bulanan untuk warga desa, dipasang dan dirawat oleh tim lokal.",
    "USAHA_PEMILIK": "",
    "USAHA_ALAMAT": "",
    "USAHA_AREA": "",
    "USAHA_WA": "",
    "PORTAL_PENGUMUMAN": "",          # pengumuman di portal pelanggan (mis. jadwal pemeliharaan); kosong = tidak ada
    "PORTAL_PENGUMUMAN_SAMPAI": "",   # "YYYY-MM-DD HH:MM": pengumuman hilang sendiri setelah waktu ini; kosong = terus
    "USAHA_EMAIL": "",
    "USAHA_JAM": "Setiap hari 08.00–20.00 WIB",
    "QRIS_NOMINAL": "ya",               # ya = QR di portal berisi nominal tagihan; tidak = QRIS toko asli, nominal diketik
    "TEMPLATE_PENGINGAT": ("Yth. Bapak/Ibu {nama} (ID pelanggan {id}),\n\nKami informasikan tagihan internet {usaha} yang belum terbayar:\n"
                           "{rincian}\n*Total: {total}*\n\n{cara_bayar}\nBila sudah membayar, mohon abaikan pesan ini.\n\n"
                           "Terima kasih."),
    "PENGINGAT_JEDA_HARI": 3,           # pengingat massal melewati pelanggan yang baru diingatkan
    "KOMISI_MULAI": "",                 # YYYY-MM: komisi mitra dihitung mulai bulan ini (kosong = sejak data pertama)
    "BAGI_HASIL_MULAI": "2027-01",      # YYYY-MM: bagi hasil laba bersih wilayah berlaku mulai buku bulan ini
    "BAGI_HASIL_ADMIN_PERSEN": 40,      # bagian admin wilayah dari laba bersih (sisanya untuk Pusat)
    "KAS_CADANGAN_BULAN": 3,            # kesehatan finansial: kas cadangan ideal = N bulan beban operasional
    "ONU_SANDI_ADMIN": "",              # password admin web ONU yang dipasang tombol "Amankan ONU" (rahasia)
    "BACKUP_HARI_KIRIM": 6,             # hari pengiriman mingguan: 0=Senin ... 6=Minggu
    # Database (kecil) dikirim ke Telegram TIAP HARI tanpa bunyi notifikasi, supaya bila VPS
    # rusak data yang hilang paling lama 1 hari. Nota (besar) tetap mingguan.
    "BACKUP_KIRIM_HARIAN": _env("BACKUP_KIRIM_HARIAN", "1") != "0",
    "HISTORY_INTERVAL_SECONDS": 300,   # simpan snapshot tiap 5 menit, bukan tiap 30 detik
    "HISTORY_RETENTION_DAYS": 30,      # data lebih lama dari ini dibuang otomatis
    "EVENT_RETENTION_DAYS": 90,        # riwayat Alert & Event disimpan sekian hari
    "EVENT_TELEGRAM_KRITIS": True,     # teruskan event kritis MikroTik (login gagal, reboot) ke Telegram
    "MIKROTIK_CPU_PERINGATAN": 90,     # CPU MikroTik >= ini (%) -> peringatan

    # --- Deteksi "boncos" / kandidat upgrade paket ---
    # Kalau MikroTik melaporkan rate-limit pelanggan, itu dipakai sebagai acuan
    # (rasio pemakaian terhadap limit). Kalau tidak ada info rate-limit,
    # fallback ke angka absolut BONCOS_DEFAULT_MBPS.
    "BONCOS_RATIO_THRESHOLD": 0.85,
    "BONCOS_DEFAULT_MBPS": 8.0,
    "BONCOS_MIN_SAMPLES": 10,           # minimal jumlah data sebelum dianggap valid, bukan kebetulan sesaat
    "BONCOS_LOOKBACK_DAYS": 7,

    # --- Deteksi pelanggan sering putus-nyambung ---
    # Dihitung dari sesi PPPoE baru (uptime pendek) di snapshot tiap 5 menit. Satu sesi yang
    # terekam di dua snapshot dihitung sekali. Sambung ulang beruntun di antara dua snapshot
    # terhitung satu, jadi angkanya batas bawah.
    "SHORT_UPTIME_THRESHOLD_SECONDS": 600,
    "SHORT_UPTIME_MIN_COUNT": 5,      # sambung ulang (bukan jumlah snapshot) per PUTUS_LOOKBACK_DAYS
    "PUTUS_LOOKBACK_DAYS": 1,

    # --- Laporan Harian ---
    "DAILY_REPORT_ENABLED": True,
    "DAILY_REPORT_HOUR": 7,     # jam kirim (waktu HP/server, 24 jam)
    "DAILY_REPORT_MINUTE": 0,

    # --- Interval ---
    "POLL_INTERVAL_SECONDS": 300,     # daftar semua pelanggan; Diagnosa satu pelanggan selalu dibaca langsung
    "ALERT_COOLDOWN_MINUTES": 720,   # 12 jam: satu alert per ONU, lalu diam sampai 12 jam kemudian
    "PUTUS_TUNGGU_MENIT": 10,         # tunggu sekian menit sebelum kirim peringatan putus
    "PUTUS_MASSAL_MIN": 5,
    # --- Pantau internet pusat (MikroTik -> ISP) ---
    "UPSTREAM_AKTIF": True,
    "UPSTREAM_PANTAU": "tidak",              # "ya" = ukur otomatis tiap UPSTREAM_INTERVAL_DETIK; "tidak" = saat halaman dibuka
    "UPSTREAM_TUJUAN": "8.8.8.8,1.1.1.1",   # tujuan ping internet; gateway ISP ditambah otomatis
    # File uji speedtest dari ONU (TR-143 DownloadDiagnostics, HTTP). Kosong = file di GenieACS FS
    # (http://<host ACS_ONU_URL>:7567/indeso-uji-20MB.bin), lihat docs/genieacs.md.
    "SPEEDTEST_URL": "",
    "UPSTREAM_WAN": "",                      # interface WAN; kosong = deteksi dari default route
    "UPSTREAM_TRAFIK_IF": "",                # interface ke OLT untuk trafik total pelanggan; kosong = interface server PPPoE
    "UPSTREAM_KAPASITAS_MBPS": 0,            # download langganan ISP; 0 = alert bandwidth mati
    "UPSTREAM_INTERVAL_DETIK": 120,
    "UPSTREAM_LOSS_PERSEN": 20,              # packet loss ke semua tujuan internet >= ini = bermasalah
    "UPSTREAM_LATENSI_MS": 200,              # rata-rata latensi internet >= ini = lambat
    "UPSTREAM_PENUH_PERSEN": 90,             # pemakaian WAN >= ini dari kapasitas = penuh
    # --- Laporan bandwidth WAN (bahan negosiasi tagihan bandwidth ISP induk) — indeso/bandwidth.py ---
    "BW_PANTAU": "ya",                       # catat counter WAN tiap 5 menit
    # --- Alert link port turun-naik & PPPoE turun mendadak (tiap 30 detik) — indeso/link.py ---
    "LINK_ALERT": "ya",
    "PPPOE_TURUN_MIN": 5,                    # PPPoE aktif turun minimal sekian (dan 30%) dalam 3 menit = alert
    "BW_JAM_PADAT": "19-23",                 # jam padat (jam akhir tidak termasuk)
    "BW_IF": "",                             # interface pengukuran bandwidth; kosong = jalur ke OLT (server PPPoE)
    "PUTUS_SENYAP_MALAM": "21-06",    # jam (mulai-selesai) listrik ONU mati tidak dikabarkan per pelanggan; kosong = mati
    "TIKET_PENGINGAT_JAM": 24,        # tiket belum selesai sekian jam -> pengingat ke grup Telegram (0 = mati)            # sekian pelanggan putus bersamaan = satu pesan gangguan massal
    "ALERT_OFFLINE_LANGSUNG": False,  # False = matikan peringatan 'ONU OFFLINE' langsung yang lama
    "SNMP_TIMEOUT_SECONDS": 15,
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("isp-dashboard")


class _SamarkanRahasia(logging.Filter):
    """Pesan error library HTTP menyertakan URL lengkap Telegram (.../bot<TOKEN>/...).
    Token & password disamarkan sebelum ditulis ke log supaya tidak bocor."""
    def filter(self, record):
        pesan = record.getMessage()
        bersih = _samarkan(pesan)
        if bersih != pesan:
            record.msg, record.args = bersih, ()
        return True


def _samarkan(teks: str) -> str:
    for rahasia in (CONFIG.get("TELEGRAM_BOT_TOKEN"), CONFIG.get("MIKROTIK_PASSWORD"), CONFIG.get("GENIEACS_PASS"),
                    CONFIG.get("OLT_TELNET_PASS"), CONFIG.get("ACS_ONU_PASS"), CONFIG.get("ONU_SANDI_ADMIN")):
        if rahasia:
            teks = teks.replace(f"bot{rahasia}", "bot***")
            if len(rahasia) >= 6:
                teks = teks.replace(rahasia, "***")
    # Keluaran OLT menampilkan password apa adanya (show ont info: "PPPOE password : X", show ont tr069:
    # "Acs user password : X"); bisa ikut ke pesan galat telnet.
    teks = re.sub(r"(?i)(password\s*:\s*)\S+", r"\1***", teks)
    return re.sub(r"bot\d+:[A-Za-z0-9_-]{20,}", "bot***", teks)


logger.addFilter(_SamarkanRahasia())
for _nama in ("uvicorn", "uvicorn.error", "uvicorn.access"):
    logging.getLogger(_nama).addFilter(_SamarkanRahasia())


# ============================================================
# 2. MODELS
# ============================================================

class PPPoEUser(BaseModel):
    username: str
    ip_address: str
    uptime: str
    uptime_seconds: Optional[int] = None
    caller_id: Optional[str] = None  # MAC, dipakai untuk cross-reference ke ONU
    service: Optional[str] = None
    rx_mbps: Optional[float] = None        # kecepatan sesaat, hasil monitor-traffic
    tx_mbps: Optional[float] = None
    rx_rata_mbps: Optional[float] = None   # rata-rata 5 menit terakhir dari counter byte interface PPPoE
    tx_rata_mbps: Optional[float] = None
    rate_limit_raw: Optional[str] = None   # mis. "5M/10M", apa adanya dari MikroTik
    rate_limit_mbps: Optional[float] = None  # angka terbesar dari rate_limit_raw, buat perbandingan
    nama: Optional[str] = None
    paket: Optional[str] = None
    kecepatan_paket: Optional[float] = None

class ONUStatus(BaseModel):
    pon: str                       # "0/0/1"
    onu_id: int                    # nomor ONU dalam PON tsb (sesuai web GUI)
    snmp_index: int                # index SNMP internal, untuk debug
    vendor: Optional[str] = None
    model: Optional[str] = None
    firmware: Optional[str] = None
    serial_number: Optional[str] = None
    mac_address: Optional[str] = None
    pppoe_username: Optional[str] = None   # hasil cross-reference MAC -> PPPoE active
    olt_rx_dbm: Optional[float]            # redaman diterima OLT dari ONU ini
    onu_rx_dbm: Optional[float] = None     # redaman diterima ONU dari OLT
    onu_tx_dbm: Optional[float] = None
    bias_current_ma: Optional[float] = None
    voltage_v: Optional[float] = None
    temperature_c: Optional[float] = None
    hardware_status: str = "OK"            # "OK" atau "PERLU_CEK" — tidak memicu alert
    hardware_notes: list[str] = []
    last_event: Optional[str] = None
    last_event_time: Optional[str] = None
    online: bool
    status: str                    # "OK", "WARNING", "CRITICAL", "UNKNOWN" — dari redaman ONU/OLT, INI yang memicu alert


class DashboardData(BaseModel):
    timestamp: str
    mikrotik_online: bool
    mikrotik_error: Optional[str] = None
    olt_online: bool
    pppoe_active_count: int
    pppoe_users: list[PPPoEUser]
    onu_list: list[ONUStatus]
    onu_total: int
    onu_online_count: int
    onu_critical_count: int
    onu_warning_count: int
    # Ringkasan pelanggan untuk kartu menu utama (diisi /api/status): online = sesi PPPoE pelanggan terdaftar
    pelanggan_online: Optional[int] = None      # pelanggan PPPoE terdaftar yang sedang online
    pelanggan_pppoe: Optional[int] = None       # pelanggan aktif PPPoE di lokasi yang dipantau
    pelanggan_ap: Optional[int] = None          # pelanggan aktif lewat akses point (tidak ada di MikroTik)
    pelanggan_lain: Optional[int] = None        # pelanggan aktif di lokasi yang MikroTik-nya belum tersambung
    sesi_tak_terdaftar: Optional[int] = None    # sesi PPPoE online yang bukan pelanggan terdaftar (server, uji)


# ============================================================
# 3. FETCHER — MIKROTIK (routeros-api)
# ============================================================

# Bandwidth & batas paket semua pelanggan cukup dibaca sekali per catatan riwayat (5 menit), bukan tiap
# putaran pemantauan. Di antara itu nilai terakhir dipakai ulang. Diagnosa membaca satu pelanggan langsung.
_trafik = {"terakhir": 0.0, "bw": {}, "limit": {}, "rata": {}}
# Counter byte interface <pppoe-NAMA> per pelanggan: (lokasi, nama) -> (monotonic, rx_byte, tx_byte). Selisih antar
# pembacaan 5 menit = RATA-RATA Mbps yang sebenarnya + volume (MB). monitor-traffic hanya sampel 1 detik: untuk
# pelanggan yang streaming/unduh sesekali, sampel itu bisa jatuh tepat saat diam (0) atau saat lonjakan.
_ctr_pppoe: dict = {}


def _hitung_counter_pppoe(lokasi: int, rows: list, uptime: dict, mono: float) -> tuple[dict, list]:
    """rows: /interface (pppoe-in). Kembalikan ({nama: (unduh_mbps, unggah_mbps)}, [(nama, unduh_mb, unggah_mb)]).
    Sesi yang tersambung ulang (counter mundur / uptime lebih pendek dari jeda) atau jeda tak wajar dilewati."""
    rata, volume = {}, []
    for r in rows:
        n = str(r.get("name") or "")
        if not (n.startswith("<pppoe-") and n.endswith(">")):
            continue
        nama = n[len("<pppoe-"):-1]
        try:
            rx, tx = int(r.get("rx-byte") or 0), int(r.get("tx-byte") or 0)
        except (TypeError, ValueError):
            continue
        k = (lokasi, nama)
        lama = _ctr_pppoe.get(k)
        _ctr_pppoe[k] = (mono, rx, tx)
        if not lama:
            continue
        detik = mono - lama[0]
        up = uptime.get(nama)
        if detik < 60 or detik > 1800 or rx < lama[1] or tx < lama[2] or (up is not None and up < detik):
            continue
        # Sisi server PPPoE: tx router = unduh pelanggan, rx router = unggah pelanggan.
        un, ug = (tx - lama[2]) * 8 / detik / 1e6, (rx - lama[1]) * 8 / detik / 1e6
        rata[nama] = (round(un, 2), round(ug, 2))
        volume.append((nama, round((tx - lama[2]) / 1e6, 2), round((rx - lama[1]) / 1e6, 2)))
    aktif = {str(r.get("name") or "") for r in rows}
    for k in [k for k in _ctr_pppoe if k[0] == lokasi and f"<pppoe-{k[1]}>" not in aktif]:
        del _ctr_pppoe[k]                                    # sesi sudah tidak ada
    return rata, volume


def _simpan_kuota(volume: list, sekarang: Optional[datetime] = None) -> None:
    """Tambahkan volume (MB) ke ember per jam per pelanggan (tabel usage_kuota, disimpan 400 hari)."""
    if not volume:
        return
    sekarang = sekarang or datetime.now()
    jam = sekarang.strftime("%Y-%m-%dT%H:00")
    with db("riwayat", polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS usage_kuota (jam TEXT NOT NULL, username TEXT NOT NULL, "
                     "unduh_mb REAL NOT NULL DEFAULT 0, unggah_mb REAL NOT NULL DEFAULT 0, PRIMARY KEY (jam, username))")
        conn.executemany("INSERT INTO usage_kuota (jam, username, unduh_mb, unggah_mb) VALUES (?,?,?,?) "
                         "ON CONFLICT(jam, username) DO UPDATE SET unduh_mb = unduh_mb + excluded.unduh_mb, "
                         "unggah_mb = unggah_mb + excluded.unggah_mb", [(jam, n, u, g) for n, u, g in volume])
        conn.execute("DELETE FROM usage_kuota WHERE jam < ?", ((sekarang - timedelta(days=400)).strftime("%Y-%m-%dT%H:00"),))
        conn.commit()


def _mt_lokasi(lokasi: int):
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute("SELECT kode, nama, mt_host, mt_port, mt_user, mt_sandi FROM lokasi WHERE kode = ?",
                            (lokasi,)).fetchone()
    except sqlite3.OperationalError:
        return None
    finally:
        conn.close()


def _pool(lokasi: int):
    # Lokasi 1 dipanggil tanpa argumen (kompatibel dengan pemanggil & tiruan lama).
    return _mikrotik_pool() if lokasi == 1 else _mikrotik_pool(lokasi)


def _lokasi_mt_lain() -> list[int]:
    """Lokasi selain 1 yang MikroTik-nya dipantau INDESO (jaringan = 1 dan alamat MikroTik diisi)."""
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    try:
        return [r[0] for r in conn.execute("SELECT kode FROM lokasi WHERE kode != 1 AND jaringan = 1 "
                                            "AND COALESCE(mt_host, '') != '' ORDER BY kode")]
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


def _lokasi_pengguna(daftar) -> dict:
    """{username: kode lokasi}; yang tidak dikenal dianggap lokasi 1."""
    daftar = list(daftar)
    if not daftar:
        return {}
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    try:
        hasil = {}
        for i in range(0, len(daftar), 500):
            bagian = daftar[i:i + 500]
            hasil.update(conn.execute(f"SELECT username, lokasi FROM pelanggan WHERE username IN ({','.join('?' * len(bagian))})",
                                      bagian).fetchall())
    except sqlite3.OperationalError:
        hasil = {}
    finally:
        conn.close()
    return {u: int(hasil.get(u) or 1) for u in daftar}


# Status MikroTik lokasi lain: {kode: {"ok", "pesan", "sejak", "gagal", "dikabari"}}. Pelanggan lokasi yang
# MikroTik-nya tak terbaca tidak dianggap putus (datanya tidak bisa dipercaya), dan owner dikabari sekali.
_mt_status: dict[int, dict] = {}
_MT_GAGAL_KABAR = 3      # putaran gagal berturut-turut sebelum dikabarkan


def _catat_status_mt(lokasi: int, err: Optional[str]) -> None:
    s = _mt_status.setdefault(lokasi, {"ok": True, "pesan": None, "sejak": None, "gagal": 0, "dikabari": False})
    sekarang = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    r = _mt_lokasi(lokasi)
    nama = (r["nama"] if r else None) or f"Lokasi {lokasi}"
    if err is None:
        if s["dikabari"]:
            send_telegram_message(f"✅ <b>MikroTik {_esc(nama)} terhubung lagi</b>\nPemantauan pelanggan lokasi ini jalan lagi.")
        if not s["ok"] or s["sejak"] is None:
            s["sejak"] = sekarang
        s.update(ok=True, pesan=None, gagal=0, dikabari=False)
        return
    if s["ok"]:
        s["sejak"] = sekarang
    s.update(ok=False, pesan=err[:200], gagal=s["gagal"] + 1)
    if s["gagal"] >= _MT_GAGAL_KABAR and not s["dikabari"]:
        s["dikabari"] = True
        send_telegram_message(f"⚠️ <b>MikroTik {_esc(nama)} tidak terjangkau</b> sejak {s['sejak'][11:16]}\n"
                              f"{_esc(err[:150])}\nPelanggan lokasi ini tidak dianggap putus selama MikroTik-nya "
                              "tak terbaca. Cek listrik/internet lokasi dan terowongan ke VPS.")


def _lokasi_tak_terbaca() -> set:
    return {k for k, s in _mt_status.items() if not s["ok"]}


def fetch_pppoe_active(dengan_trafik: bool = True, nama: Optional[str] = None) -> tuple[list[PPPoEUser], Optional[str]]:
    """Sesi PPPoE semua MikroTik yang dipantau: lokasi 1 (utama) + lokasi lain yang MikroTik-nya diatur.
    Error yang dikembalikan hanya error MikroTik utama (perilaku lama); MikroTik lokasi lain yang gagal dicatat di
    _mt_status, sehingga pelanggannya tidak dianggap putus. nama: satu pelanggan, dibaca dari MikroTik lokasinya."""
    if nama:
        lok = _lokasi_pengguna([nama]).get(nama, 1)
        users, err, bw, limit = _pppoe_active_satu(lok, True, nama)
        _trafik["bw"].update(bw)
        _trafik["limit"].update(limit)
        return users, err
    _trafik["volume"] = []
    users, err, bw, limit = _pppoe_active_satu(1, dengan_trafik, None)
    bw, limit = dict(bw), dict(limit)
    for lok in _lokasi_mt_lain():
        u2, e2, bw2, limit2 = _pppoe_active_satu(lok, dengan_trafik, None)
        _catat_status_mt(lok, e2)
        users += u2
        bw.update(bw2)
        limit.update(limit2)
    if dengan_trafik:
        _trafik.update(terakhir=time.monotonic(), bw=bw, limit=limit)
        try:
            _simpan_kuota(_trafik.pop("volume", []))
        except Exception as e:
            logger.warning(f"Gagal simpan kuota pelanggan: {e}")
    return users, err


def _pppoe_active_satu(lokasi: int, dengan_trafik: bool, nama: Optional[str]) -> tuple:
    """(users, error, bw, limit) satu MikroTik. Ambil daftar PPPoE active dari MikroTik via RouterOS API, sekalian
    bandwidth sesaat (monitor-traffic, satu kali panggil buat semua interface
    biar hemat) dan rate-limit tiap pelanggan kalau tersedia.
    dengan_trafik=False: bandwidth & batas paket memakai nilai terakhir (tanpa monitor-traffic/queue).
    nama: hanya satu pelanggan (Diagnosa), selalu dengan bandwidth langsung.
    Return (daftar_user, pesan_error). error None jika sukses — dipakai
    untuk status mikrotik_online yang akurat, bukan ditebak dari isi list."""
    connection = None
    try:
        connection = _pool(lokasi)
        api = connection.get_api()
        active = api.get_resource("/ppp/active")
        active_list = active.get(name=nama) if nama else active.get()
        if nama:
            dengan_trafik = True

        # Bandwidth sesaat — panggil monitor-traffic SEKALI untuk semua interface
        # PPPoE sekaligus (bukan satu-satu per user, biar nggak lambat/berat).
        # Kalau ini gagal, bandwidth cuma jadi None — data PPPoE inti tetap utuh.
        bw_by_username: dict[str, tuple[Optional[float], Optional[float]]] = {} if dengan_trafik else _trafik["bw"]
        iface_names = [f"<pppoe-{item.get('name')}>" for item in active_list if item.get("name")]
        if iface_names and dengan_trafik:
            try:
                traffic = api.get_resource("/interface").call(
                    "monitor-traffic", {"interface": ",".join(iface_names), "once": ""}
                )
                for row in traffic:
                    name = (row.get("name") or "").strip("<>")
                    if name.startswith("pppoe-"):
                        username = name[len("pppoe-"):]
                        rx_bps = row.get("tx-bits-per-second")
                        tx_bps = row.get("rx-bits-per-second")
                        rx_mbps = round(int(rx_bps) / 1_000_000, 2) if rx_bps else 0.0
                        tx_mbps = round(int(tx_bps) / 1_000_000, 2) if tx_bps else 0.0
                        bw_by_username[username] = (rx_mbps, tx_mbps)
            except Exception as e:
                logger.warning(f"Gagal ambil bandwidth (monitor-traffic): {e}")
        if dengan_trafik and not nama:
            try:
                rows = api.get_resource("/interface").get(type="pppoe-in")
                uptime = {i.get("name"): parse_uptime_to_seconds(i.get("uptime", "-")) for i in active_list}
                rata, volume = _hitung_counter_pppoe(lokasi, rows, uptime, time.monotonic())
                _trafik["rata"].update(rata)
                _trafik.setdefault("volume", []).extend(volume)
            except Exception as e:
                logger.warning(f"Gagal baca counter PPPoE: {e}")

        # /ppp/active tidak membawa rate-limit — batas paket yang benar-benar
        # berlaku ada di antrean dinamis "<pppoe-NAMA>" (max-limit).
        limit_by_username: dict[str, str] = {} if dengan_trafik else _trafik["limit"]
        if dengan_trafik:
            try:
                antrean = api.get_resource("/queue/simple")
                for q in (antrean.get(name=f"<pppoe-{nama}>") if nama else antrean.get()):
                    nq = q.get("name") or ""
                    if nq.startswith("<pppoe-") and nq.endswith(">") and q.get("max-limit"):
                        limit_by_username[nq[len("<pppoe-"):-1]] = _ringkas_limit(q["max-limit"])
            except Exception as e:
                logger.warning(f"Gagal ambil antrean (queue simple): {e}")

        users = []
        for item in active_list:
            username = item.get("name", "-")
            rx_mbps, tx_mbps = bw_by_username.get(username, (None, None))
            rx_rata, tx_rata = _trafik["rata"].get(username, (None, None))
            rate_raw, rate_mbps = _parse_rate_limit(item.get("rate-limit") or limit_by_username.get(username))
            uptime = item.get("uptime", "-")
            users.append(
                PPPoEUser(
                    username=username,
                    ip_address=item.get("address", "-"),
                    uptime=uptime,
                    uptime_seconds=parse_uptime_to_seconds(uptime),
                    caller_id=item.get("caller-id", "-"),
                    service=item.get("service", "pppoe"),
                    rx_mbps=rx_mbps,
                    tx_mbps=tx_mbps,
                    rx_rata_mbps=rx_rata,
                    tx_rata_mbps=tx_rata,
                    rate_limit_raw=rate_raw,
                    rate_limit_mbps=rate_mbps,
                )
            )
        return users, None, (bw_by_username if dengan_trafik else {}), (limit_by_username if dengan_trafik else {})
    except Exception as e:
        err = f"[{type(e).__name__}] {e}"
        logger.error(f"Gagal konek MikroTik{'' if lokasi == 1 else f' lokasi {lokasi}'}: {err}")
        return [], err, {}, {}
    finally:
        if connection:
            try:
                connection.disconnect()
            except Exception:
                pass


# ============================================================
# 4. FETCHER — OLT C-Data (via binary snmpwalk, bukan pysnmp)
# ============================================================

_SNMP_LINE_RE = re.compile(r"^\.?([\d.]+)\s*=\s*(\S+):\s*(.*)$")


async def snmp_walk(base_oid: str) -> dict[str, tuple[str, str]]:
    """Jalankan `snmpwalk` di base_oid, return {suffix_oid: (tipe, nilai_mentah)}.
    Gagal total (device down / binary tidak ada) -> dict kosong + log warning,
    TIDAK melempar exception ke pemanggil — ini yang bikin fetch tahan banting."""
    cmd = [
        "snmpwalk",
        f"-v{CONFIG['OLT_SNMP_VERSION']}",
        "-c", CONFIG["OLT_SNMP_COMMUNITY"],
        "-O", "n",
        "-r", "1",
        "-t", "3",
        f"{CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']}",
        base_oid,
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=CONFIG["SNMP_TIMEOUT_SECONDS"]
        )
    except FileNotFoundError:
        logger.error("Binary 'snmpwalk' tidak ditemukan — pastikan net-snmp terpasang (pkg install net-snmp).")
        return {}
    except asyncio.TimeoutError:
        logger.warning(f"SNMP walk timeout untuk OID {base_oid}")
        return {}
    except Exception as e:
        logger.error(f"SNMP walk gagal ({base_oid}): {e}")
        return {}

    if not stdout and stderr:
        logger.warning(f"snmpwalk tidak ada output untuk {base_oid}: {stderr.decode(errors='ignore')[:200]}")
        return {}

    result: dict[str, tuple[str, str]] = {}
    for line in stdout.decode(errors="ignore").splitlines():
        m = _SNMP_LINE_RE.match(line.strip())
        if not m:
            continue
        oid, vtype, value = m.groups()
        prefix = base_oid + "."
        suffix = oid[len(prefix):] if oid.startswith(prefix) else oid
        result[suffix] = (vtype, value.strip())
    return result


def _nama_pelanggan(username: Optional[str]) -> str:
    """'Nama (username)' untuk pesan Telegram; username saja bila nama belum diisi."""
    if not username:
        return "pelanggan belum terpetakan"
    try:
        with db() as conn:
            r = conn.execute("SELECT nama FROM pelanggan WHERE username=?", (username,)).fetchone()
    except sqlite3.Error:
        r = None
    nama = r[0] if r and r[0] else None
    return f"{_esc(nama)} ({_esc(username)})" if nama and nama != username else _esc(username)


# Semua MAC yang terlihat OLT di belakang tiap ONU (satu ONU bisa punya beberapa: tiap WAN PPPoE ONU punya MAC sendiri).
# Dipakai detektor "satu ONU, dua sesi PPPoE": caller-id sesi PPPoE di MikroTik -> ONU asalnya.
_MAC_ONU: dict[str, tuple[int, int]] = {}


def _catat_mac_onu(mac_table: dict, location_map: dict) -> None:
    lokasi = {}
    for idx, (_, loc_raw) in location_map.items():
        x = _parse_pon_onu(loc_raw)
        if x:
            lokasi[str(idx)] = x
    peta = {}
    for suffix, (_, idx) in mac_table.items():
        parts = suffix.split(".")
        if len(parts) < 6:
            continue
        try:
            mac = ":".join(f"{int(b):02X}" for b in parts[:6])
        except ValueError:
            continue
        if str(idx) in lokasi:
            peta[mac] = lokasi[str(idx)]
    if peta:
        _MAC_ONU.clear()
        _MAC_ONU.update(peta)


def _build_mac_by_index(mac_table: dict[str, tuple[str, str]]) -> dict[str, str]:
    """OID ini kebalik: suffix-nya adalah byte-byte MAC (desimal), value-nya
    snmp_index si ONU. Kita balik jadi {snmp_index: "AA:BB:CC:DD:EE:FF"}."""
    mac_by_index: dict[str, str] = {}
    for suffix, (_, snmp_index_val) in mac_table.items():
        parts = suffix.split(".")
        if len(parts) != 7 or parts[6] != "1":
            continue
        try:
            mac_hex = ":".join(f"{int(b):02X}" for b in parts[:6])
        except ValueError:
            continue
        mac_by_index[snmp_index_val] = mac_hex
    return mac_by_index


def classify_rx_power(rx: Optional[float]) -> str:
    if rx is None:
        return "UNKNOWN"
    if rx <= CONFIG["RX_POWER_CRITICAL_DBM"]:
        return "CRITICAL"
    if rx <= CONFIG["RX_POWER_WARNING_DBM"]:
        return "WARNING"
    return "OK"


_SEVERITY_ORDER = {"OK": 0, "UNKNOWN": 0, "WARNING": 1, "CRITICAL": 2}


def combine_status(olt_rx: Optional[float], onu_rx: Optional[float]) -> str:
    """Status akhir yang memicu alert — diambil dari yang paling parah antara
    redaman OLT (OLT<-ONU) dan redaman ONU (ONU<-OLT). ONU offline (olt_rx
    None) selalu UNKNOWN terlepas dari onu_rx."""
    if olt_rx is None:
        return "UNKNOWN"
    olt_status = classify_rx_power(olt_rx)
    onu_status = classify_rx_power(onu_rx) if onu_rx is not None else "OK"
    return olt_status if _SEVERITY_ORDER[olt_status] >= _SEVERITY_ORDER[onu_status] else onu_status


def classify_hardware(bias: Optional[float], voltage: Optional[float], temperature: Optional[float]) -> tuple[str, list[str]]:
    """Tidak memicu alert Telegram — cuma penanda 'PERLU_CEK' buat ditampilkan
    (mis. warna merah) kalau nanti ada dashboard visual."""
    notes: list[str] = []
    if voltage is not None and not (CONFIG["VOLTAGE_MIN_V"] <= voltage <= CONFIG["VOLTAGE_MAX_V"]):
        notes.append(f"Voltage {voltage}V di luar rentang normal ({CONFIG['VOLTAGE_MIN_V']}-{CONFIG['VOLTAGE_MAX_V']}V)")
    if bias is not None and bias > CONFIG["BIAS_MAX_MA"]:
        notes.append(f"Bias current {bias}mA tinggi (>{CONFIG['BIAS_MAX_MA']}mA) — indikasi laser ONT mulai degradasi")
    if temperature is not None and temperature > CONFIG["TEMP_MAX_C"]:
        notes.append(f"Suhu {temperature}°C tinggi (>{CONFIG['TEMP_MAX_C']}°C)")
    return ("PERLU_CEK" if notes else "OK"), notes


async def fetch_all_onu() -> list[ONUStatus]:
    """Auto-discover semua ONU terdaftar di OLT lalu ambil semua data pendukung.
    Setiap sub-fetch dibungkus supaya kegagalan satu jenis data (mis. firmware
    tidak terbaca) tidak menghapus data lain yang berhasil (mis. redaman) untuk
    ONU yang sama."""

    location_map = await snmp_walk(CONFIG["OID_LOCATION"])
    if not location_map:
        logger.warning("Tidak ada data lokasi ONU dari OLT — OLT mungkin down atau SNMP tidak terjangkau.")
        return []

    vendor_map, model_map, fw_map, sn_map, event_map, event_time_map, olt_rx_map, optical_map, mac_table = await asyncio.gather(
        snmp_walk(CONFIG["OID_VENDOR"]),
        snmp_walk(CONFIG["OID_MODEL"]),
        snmp_walk(CONFIG["OID_FIRMWARE"]),
        snmp_walk(CONFIG["OID_SN_HEX"]),
        snmp_walk(CONFIG["OID_EVENT"]),
        snmp_walk(CONFIG["OID_EVENT_TIME"]),
        snmp_walk(CONFIG["OID_OLT_RX"]),
        snmp_walk(CONFIG["OID_ONU_OPTICAL"]),
        snmp_walk(CONFIG["OID_MAC_TABLE"]),
    )
    mac_by_index = _build_mac_by_index(mac_table)
    _catat_mac_onu(mac_table, location_map)

    results: list[ONUStatus] = []
    for snmp_index_str, (_, loc_raw) in location_map.items():
        try:
            snmp_index = int(snmp_index_str)
        except ValueError:
            continue

        parsed = _parse_pon_onu(loc_raw)
        if parsed is None:
            logger.warning(f"Lokasi tak terparsing untuk snmp_index {snmp_index}: {loc_raw!r}")
            continue
        pon, onu_id = parsed

        onu_rx = onu_tx = bias = voltage = temperature = None
        for suffix, (_, val) in optical_map.items():
            parts = suffix.split(".")
            if len(parts) != 4 or parts[1] != snmp_index_str:
                continue
            if parts[0] == "4":
                onu_rx = _to_scaled_float(val)
            elif parts[0] == "5":
                onu_tx = _to_scaled_float(val)
            elif parts[0] == "6":
                bias = _to_scaled_float(val)
            elif parts[0] == "7":
                voltage = _to_scaled_float(val)
            elif parts[0] == "8":
                temperature = _to_scaled_float(val)

        olt_rx = _to_scaled_float(olt_rx_map.get(snmp_index_str, (None, None))[1])
        mac_addr = mac_by_index.get(snmp_index_str)

        # OLT-RX 0.0 dBm secara fisik mustahil untuk penerimaan optik nyata (selalu negatif), dan ONU-RX
        # -40 dBm adalah batas bawah alat ukur: keduanya berarti OLT TIDAK punya bacaan dari ONU (ONU mati,
        # baru menyala, atau slot "hantu" sisa ONU yang dicabut). Bukan redaman kritis: ditandai UNKNOWN /
        # offline supaya tidak memicu alert "Redaman Kritis" palsu (mis. zidni 1/17 saat baru menyala).
        if onu_rx is not None and onu_rx <= -40.0:
            onu_rx = None
        tanpa_bacaan = olt_rx == 0.0
        is_ghost_slot = mac_addr is None and tanpa_bacaan

        online = olt_rx is not None and not tanpa_bacaan
        hw_status, hw_notes = classify_hardware(bias, voltage, temperature)
        final_status = "UNKNOWN" if tanpa_bacaan else combine_status(olt_rx, onu_rx)

        results.append(
            ONUStatus(
                pon=pon,
                onu_id=onu_id,
                snmp_index=snmp_index,
                vendor=_tanpa_kutip(vendor_map.get(snmp_index_str, (None, None))[1]),
                model=_tanpa_kutip(model_map.get(snmp_index_str, (None, None))[1]),
                firmware=_tanpa_kutip(fw_map.get(snmp_index_str, (None, None))[1]),
                serial_number=_decode_serial(sn_map.get(snmp_index_str, (None, None))[1]),
                mac_address=mac_addr,
                olt_rx_dbm=None if tanpa_bacaan else olt_rx,
                onu_rx_dbm=None if tanpa_bacaan else onu_rx,
                onu_tx_dbm=None if is_ghost_slot else onu_tx,
                bias_current_ma=bias,
                voltage_v=voltage,
                temperature_c=temperature,
                hardware_status=hw_status,
                hardware_notes=hw_notes,
                last_event=event_map.get(snmp_index_str, (None, None))[1],
                last_event_time=event_time_map.get(snmp_index_str, (None, None))[1],
                online=online,
                status=final_status,
            )
        )

    results.sort(key=lambda o: (o.pon, o.onu_id))
    _koreksi_jam_olt(results)
    return results


# --- Baca satu ONU langsung (Diagnosa) ----------------------------------------
# Data pemantauan rutin bisa berumur sampai satu siklus (POLL_INTERVAL_SECONDS). Saat Diagnosa dibuka, ONU
# pelanggan itu dibaca ulang langsung lewat SNMP: hanya beberapa OID kecil, ±0,1–1 detik, tanpa telnet
# (sesi telnet OLT terbatas dan dipakai untuk perintah).

def _snmp_jalankan(args: list[str]) -> str:
    """Jalankan snmpget/snmpwalk (sinkron, untuk endpoint biasa). Kosong bila gagal."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=6)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        logger.warning(f"SNMP langsung gagal ({args[0]}): {e}")
        return ""
    return r.stdout.decode(errors="ignore")


def _snmp_baris(teks: str) -> dict[str, str]:
    hasil = {}
    for line in teks.splitlines():
        m = _SNMP_LINE_RE.match(line.strip())
        if m:
            hasil[m.group(1).lstrip(".")] = m.group(3).strip()
    return hasil


def baca_onu_langsung(o: ONUStatus) -> Optional[dict]:
    """Bacaan terbaru satu ONU dari OLT (redaman, status, suhu, tegangan). None bila OLT tidak menjawab."""
    dasar = ["-v" + str(CONFIG["OLT_SNMP_VERSION"]), "-c", CONFIG["OLT_SNMP_COMMUNITY"], "-O", "n", "-r", "1", "-t", "2",
             f"{CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']}"]
    idx = str(o.snmp_index)
    oid_rx = f"{CONFIG['OID_OLT_RX']}.{idx}"
    get = _snmp_baris(_snmp_jalankan(["snmpget", *dasar, oid_rx]))
    if oid_rx not in get:
        return None
    optik: dict[str, Optional[float]] = {}
    for kode, nama in (("4", "onu_rx"), ("5", "onu_tx"), ("6", "bias"), ("7", "volt"), ("8", "suhu")):
        baris = _snmp_baris(_snmp_jalankan(["snmpwalk", *dasar, f"{CONFIG['OID_ONU_OPTICAL']}.{kode}.{idx}"]))
        optik[nama] = _to_scaled_float(next(iter(baris.values()), None))
    olt_rx = _to_scaled_float(get[oid_rx])
    onu_rx = optik["onu_rx"] if optik["onu_rx"] is None or optik["onu_rx"] > -40.0 else None
    tanpa_bacaan = olt_rx == 0.0                       # sama dengan aturan di fetch_all_onu
    hw_status, hw_notes = classify_hardware(optik["bias"], optik["volt"], optik["suhu"])
    return {"olt_rx_dbm": None if tanpa_bacaan else olt_rx, "onu_rx_dbm": None if tanpa_bacaan else onu_rx,
            "onu_tx_dbm": optik["onu_tx"], "bias_current_ma": optik["bias"], "voltage_v": optik["volt"],
            "temperature_c": optik["suhu"], "hardware_status": hw_status, "hardware_notes": hw_notes,
            "online": olt_rx is not None and not tanpa_bacaan,
            "status": "UNKNOWN" if tanpa_bacaan else combine_status(olt_rx, onu_rx)}


# --- Koreksi jam OLT ---------------------------------------------------------
# Waktu event (dying-gasp, LOS) berasal dari jam internal OLT. Kalau jam OLT tidak
# sinkron, waktu itu meleset (mis. dying-gasp "15:23" untuk putus pukul 12:59).
# Selisihnya diperkirakan dari ONU yang baru saja offline dengan event baru:
# event itu pasti terjadi dalam satu siklus terakhir, jadi waktu OLT - waktu server
# = selisih jam OLT.
_FMT_WAKTU = "%Y-%m-%d %H:%M:%S"
_jam_olt_lalu: dict = {}           # (pon, onu) -> (online, waktu event mentah)
_jam_olt_sampel: list = []         # selisih detik, maks 9 sampel terakhir
_jam_olt_geser = timedelta(0)


def _parse_waktu_olt(teks):
    try:
        return datetime.strptime((teks or "").strip().strip('"').strip(), _FMT_WAKTU)
    except ValueError:
        return None


def _koreksi_jam_olt(onu_list: list[ONUStatus], sekarang: Optional[datetime] = None) -> None:
    global _jam_olt_geser
    sekarang = sekarang or datetime.now()
    terbaru = None
    for o in onu_list:
        key = (o.pon, o.onu_id)
        w = _parse_waktu_olt(o.last_event_time)
        lalu = _jam_olt_lalu.get(key)
        if w is not None:
            if lalu is not None and lalu[0] and not o.online and lalu[1] != o.last_event_time:
                selisih = (w - sekarang).total_seconds()
                if abs(selisih) < 86400:
                    _jam_olt_sampel.append(selisih)
                    del _jam_olt_sampel[:-9]
            terbaru = w if terbaru is None or w > terbaru else terbaru
        _jam_olt_lalu[key] = (o.online, o.last_event_time)

    if _jam_olt_sampel:
        urut = sorted(_jam_olt_sampel)
        geser = urut[len(urut) // 2]
    elif terbaru is not None and terbaru > sekarang + timedelta(minutes=5):
        geser = (terbaru - sekarang).total_seconds()   # event "di masa depan": jam OLT pasti maju
    else:
        geser = _jam_olt_geser.total_seconds()
    baru = timedelta(seconds=round(geser / 60) * 60) if abs(geser) >= 180 else timedelta(0)
    if abs((baru - _jam_olt_geser).total_seconds()) >= 180:
        logger.warning(f"Jam OLT selisih {int(baru.total_seconds() // 60)} menit dari server; waktu event OLT dikoreksi.")
    _jam_olt_geser = baru

    if _jam_olt_geser:
        for o in onu_list:
            w = _parse_waktu_olt(o.last_event_time)
            if w is not None:
                o.last_event_time = (w - _jam_olt_geser).strftime(_FMT_WAKTU)


def _attach_pppoe_username(onu_list: list[ONUStatus], pppoe_users: list[PPPoEUser]) -> None:
    """Cocokkan ONU <-> pelanggan aktif lewat MAC address (caller-id di PPPoE)."""
    by_mac = {u.caller_id.upper(): u.username for u in pppoe_users if u.caller_id and u.caller_id != "-"}
    for onu in onu_list:
        if onu.mac_address:
            onu.pppoe_username = by_mac.get(onu.mac_address.upper())


# ============================================================
# 5. TELEGRAM ALERT
# ============================================================

_last_alert_sent: dict[tuple[str, int], datetime] = {}
_previous_online: dict[tuple[str, int], bool] = {}


def _chat_pindah(r) -> Optional[str]:
    """Grup yang di-upgrade jadi supergroup mendapat chat ID baru; Telegram
    memberitahunya lewat parameters.migrate_to_chat_id."""
    try:
        baru = (r.json().get("parameters") or {}).get("migrate_to_chat_id")
        return str(baru) if baru else None
    except Exception:
        return None


def _ganti_chat_owner(lama: str, baru: str) -> None:
    daftar = [baru if c == lama else c for c in _chat_owner()]
    CONFIG["TELEGRAM_OWNER_CHAT_ID"] = ",".join(daftar)
    with db(polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        conn.execute("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES ('TELEGRAM_OWNER_CHAT_ID', ?)",
                     (CONFIG["TELEGRAM_OWNER_CHAT_ID"],))
        conn.commit()
    logger.warning(f"Grup owner {lama} di-upgrade jadi supergroup, chat ID diganti otomatis ke {baru}.")
    catat_aktivitas("sistem", "pengaturan_ubah", f"Chat ID grup owner {lama} → {baru} (grup di-upgrade Telegram)")


def kirim_telegram_ke(chat_id: str, text: str) -> bool:
    """Kirim ke chat tertentu dan kembalikan apakah Telegram menerimanya."""
    if not CONFIG["TELEGRAM_ENABLED"]:
        return False
    try:
        for _ in range(2):
            r = requests.post(
                f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendMessage",
                data={"chat_id": chat_id, "text": text, "parse_mode": "HTML"}, timeout=10,
            )
            baru = None if r.ok else _chat_pindah(r)
            if not baru:
                break
            if chat_id in _chat_owner():
                _ganti_chat_owner(chat_id, baru)
            chat_id = baru
        if not r.ok:
            logger.error(f"Telegram menolak pesan ke {chat_id}: {r.text[:200]}")
        return r.ok
    except Exception as e:
        logger.error(f"Gagal kirim Telegram ke {chat_id}: {e}")
        return False


def send_telegram_message(text: str, senyap: bool = False) -> None:
    if not CONFIG["TELEGRAM_ENABLED"]:
        return
    url = f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendMessage"
    data = {"chat_id": CONFIG["TELEGRAM_CHAT_ID"], "text": text, "parse_mode": "HTML"}
    if senyap:
        data["disable_notification"] = "true"
    try:
        requests.post(url, data=data, timeout=5)
    except Exception as e:
        logger.error(f"Gagal kirim Telegram: {e}")


def _cooldown_ok(key: tuple[str, int], now: datetime) -> bool:
    last_sent = _last_alert_sent.get(key)
    cooldown = timedelta(minutes=CONFIG["ALERT_COOLDOWN_MINUTES"])
    return not last_sent or (now - last_sent) >= cooldown


def check_and_send_onu_alerts(onu_list: list[ONUStatus]) -> None:
    """Dua kondisi alert: (1) redaman OLT-RX kritis, (2) ONU tadinya online
    tiba-tiba offline (indikasi fiber putus / ONT mati/dicabut)."""
    now = datetime.now()
    seen_keys: set[tuple[str, int]] = set()

    for onu in onu_list:
        key = (onu.pon, onu.onu_id)
        seen_keys.add(key)
        was_online = _previous_online.get(key)
        siapa = _nama_pelanggan(onu.pppoe_username)

        if CONFIG["ALERT_OFFLINE_LANGSUNG"] and was_online is True and not onu.online:
            if _cooldown_ok(key, now):
                send_telegram_message(
                    f"⚠️ <b>ONU OFFLINE</b>\n"
                    f"{siapa}\n"
                    f"PON {onu.pon} · ONU {onu.onu_id} · {_esc(onu.model or '-')}\n"
                    f"Kejadian terakhir: {_esc(_tanpa_kutip(onu.last_event) or '-')} ({_esc(_tanpa_kutip(onu.last_event_time) or '-')})\n"
                    f"SN <code>{onu.serial_number or '-'}</code> · pukul {now.strftime('%H:%M')}"
                )
                _last_alert_sent[key] = now
                logger.warning(f"Alert OFFLINE terkirim untuk PON {onu.pon} ONU {onu.onu_id}")

        elif onu.status == "CRITICAL" and onu.online:
            if _cooldown_ok(key, now):
                send_telegram_message(
                    f"🔴 <b>Redaman Kritis</b>\n"
                    f"{siapa}\n"
                    f"PON {onu.pon} · ONU {onu.onu_id} · {_esc(onu.model or '-')}\n"
                    f"Redaman: OLT-RX <b>{onu.olt_rx_dbm} dBm</b> · ONU-RX <b>{onu.onu_rx_dbm if onu.onu_rx_dbm is not None else '-'} dBm</b> "
                    f"(batas {CONFIG['RX_POWER_CRITICAL_DBM']} dBm)\n"
                    f"Cek konektor/kabel drop, sambungan di ODP, atau kabel tertekuk.\n"
                    f"SN <code>{onu.serial_number or '-'}</code> · pukul {now.strftime('%H:%M')}"
                )
                _last_alert_sent[key] = now
                logger.warning(f"Alert CRITICAL terkirim untuk PON {onu.pon} ONU {onu.onu_id} ({onu.olt_rx_dbm} dBm)")

        _previous_online[key] = onu.online

    for stale_key in set(_previous_online) - seen_keys:
        _previous_online.pop(stale_key, None)


# ============================================================
# 6. BACKGROUND MONITOR LOOP
# ============================================================

_latest_data: Optional[DashboardData] = None


def _build_dashboard(pppoe_users: list[PPPoEUser], mikrotik_error: Optional[str], onu_list: list[ONUStatus]) -> DashboardData:
    return DashboardData(
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        mikrotik_online=mikrotik_error is None,
        mikrotik_error=mikrotik_error,
        olt_online=len(onu_list) > 0,
        pppoe_active_count=len(pppoe_users),
        pppoe_users=pppoe_users,
        onu_list=onu_list,
        onu_total=len(onu_list),
        onu_online_count=sum(1 for o in onu_list if o.online),
        onu_critical_count=sum(1 for o in onu_list if o.status == "CRITICAL"),
        onu_warning_count=sum(1 for o in onu_list if o.status == "WARNING"),
    )


# ============================================================
# 6a. ALERT & EVENT — log MikroTik, event OLT/ONU, kondisi perangkat
# ============================================================
# Event disimpan di isp_history.db tabel "event". Tingkat: kritis / peringatan / info.
# kunci_dedup UNIQUE supaya log yang sama tidak tersimpan dua kali walau
# dibaca ulang tiap siklus.

_BULAN_ROS = {b: i for i, b in enumerate(
    ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def init_event_db() -> None:
    with db("riwayat", polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS event (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                waktu TEXT NOT NULL,
                sumber TEXT NOT NULL,
                tingkat TEXT NOT NULL,
                kategori TEXT NOT NULL,
                judul TEXT NOT NULL,
                detail TEXT,
                pelanggan TEXT,
                kunci_dedup TEXT UNIQUE
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_event_waktu ON event(waktu)")
        conn.commit()


def simpan_event(daftar: list[dict]) -> list[dict]:
    """Simpan event; kembalikan yang benar-benar baru (belum pernah tersimpan)."""
    if not daftar:
        return []
    baru = []
    with db("riwayat", polos=True) as conn:
        for e in daftar:
            kunci = e.get("kunci") or hashlib.sha1(
                f"{e['waktu']}|{e['sumber']}|{e['judul']}|{e.get('detail', '')}".encode()).hexdigest()
            cur = conn.execute(
                "INSERT OR IGNORE INTO event (waktu, sumber, tingkat, kategori, judul, detail, pelanggan, kunci_dedup) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (e["waktu"], e["sumber"], e["tingkat"], e["kategori"], e["judul"][:200],
                 (e.get("detail") or "")[:1000], e.get("pelanggan"), kunci),
            )
            if cur.rowcount:
                baru.append(e)
        conn.commit()
    return baru


def _ev(sumber, tingkat, kategori, judul, detail="", pelanggan=None, waktu=None, kunci=None) -> dict:
    return {"waktu": waktu or datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "sumber": sumber,
            "tingkat": tingkat, "kategori": kategori, "judul": judul, "detail": detail,
            "pelanggan": pelanggan, "kunci": kunci}


def _waktu_log_ros(teks: str, sekarang: datetime) -> Optional[datetime]:
    """Format waktu log RouterOS: 'HH:MM:SS' (hari ini), 'mon/dd HH:MM:SS' (tahun ini),
    'mon/dd/yyyy HH:MM:SS', 'yyyy-mm-dd HH:MM:SS' atau 'mm-dd HH:MM:SS' (v7)."""
    teks = (teks or "").strip()
    try:
        if re.fullmatch(r"\d{1,2}:\d{2}:\d{2}", teks):
            t = datetime.combine(sekarang.date(), datetime.strptime(teks, "%H:%M:%S").time())
            return t - timedelta(days=1) if t > sekarang + timedelta(minutes=5) else t
        m = re.fullmatch(r"([a-z]{3})/(\d{1,2})(?:/(\d{4}))? (\d{1,2}:\d{2}:\d{2})", teks.lower())
        if m:
            bln, tgl, thn, jam = m.groups()
            t = datetime.strptime(f"{thn or sekarang.year}-{_BULAN_ROS[bln]}-{tgl} {jam}", "%Y-%m-%d %H:%M:%S")
            if not thn and t > sekarang + timedelta(days=1):
                t = t.replace(year=t.year - 1)
            return t
        if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{1,2}:\d{2}:\d{2}", teks):
            return datetime.strptime(teks, "%Y-%m-%d %H:%M:%S")
        m = re.fullmatch(r"(\d{2})-(\d{2}) (\d{1,2}:\d{2}:\d{2})", teks)
        if m:
            t = datetime.strptime(f"{sekarang.year}-{m.group(1)}-{m.group(2)} {m.group(3)}", "%Y-%m-%d %H:%M:%S")
            return t.replace(year=t.year - 1) if t > sekarang + timedelta(days=1) else t
    except (ValueError, KeyError):
        return None
    return None


def _klasifikasi_log_ros(topics: str, pesan: str) -> Optional[tuple[str, str, str]]:
    """(tingkat, kategori, judul) atau None bila log tidak perlu disimpan (mis. dhcp info)."""
    t = set((topics or "").split(","))
    p = (pesan or "").lower()
    if "login failure" in p:
        return "kritis", "keamanan", "Login gagal ke MikroTik"
    if "critical" in t:
        return "kritis", "router", "Log critical MikroTik"
    if "link down" in p:
        return "peringatan", "interface", "Interface link down"
    if "error" in t:
        return "peringatan", "router", "Log error MikroTik"
    if "warning" in t:
        return "peringatan", "router", "Log warning MikroTik"
    if "link up" in p:
        return "info", "interface", "Interface link up"
    if "account" in t or "logged in" in p or "logged out" in p:
        return "info", "akses", "Akses ke MikroTik"
    if "reboot" in p or "router was rebooted" in p:
        return "kritis", "router", "Router reboot"
    if "changed by" in p or "added by" in p or "removed by" in p:
        return "info", "konfigurasi", "Konfigurasi MikroTik diubah"
    if "pppoe" in t or "ppp" in t:
        if "disconnected" in p or "terminating" in p:
            return "info", "pppoe", "PPPoE terputus"
        if "connected" in p or "authenticated" in p:
            return "info", "pppoe", "PPPoE tersambung"
        return None
    return None


_PPPOE_USER_RE = re.compile(r"<pppoe-([^>]+)>|^([^\s:]+): (?:connected|disconnected|authenticated|terminating)")
_mikrotik_pertama = True        # pembacaan log pertama tidak dikirim ke Telegram (isi buffer lama)
_mikrotik_uptime_lalu: Optional[int] = None
_mikrotik_resource: dict = {}   # kondisi terakhir router untuk alert aktif


def fetch_mikrotik_event() -> list[dict]:
    """Baca /log dan /system/resource dari MikroTik, ubah menjadi event."""
    global _mikrotik_uptime_lalu, _mikrotik_resource
    sekarang = datetime.now()
    hasil = []
    pool = _mikrotik_pool()
    try:
        api = pool.get_api()
        log = api.get_resource("/log").get()
        res = (api.get_resource("/system/resource").get() or [{}])[0]
    finally:
        pool.disconnect()

    for row in log:
        kelas = _klasifikasi_log_ros(row.get("topics", ""), row.get("message", ""))
        if not kelas:
            continue
        waktu = _waktu_log_ros(row.get("time", ""), sekarang)
        if waktu is None:
            continue
        tingkat, kategori, judul = kelas
        pesan = row.get("message", "")
        m = _PPPOE_USER_RE.search(pesan)
        hasil.append(_ev("mikrotik", tingkat, kategori, judul, f"{pesan} [{row.get('topics', '')}]",
                         pelanggan=(m.group(1) or m.group(2)) if m and kategori == "pppoe" else None,
                         waktu=waktu.strftime("%Y-%m-%d %H:%M:%S")))

    # Kondisi router: CPU, memori, reboot
    try:
        cpu = int(res.get("cpu-load", 0))
        mem_free, mem_total = int(res.get("free-memory", 0)), int(res.get("total-memory", 0))
        uptime = parse_uptime_to_seconds(res.get("uptime", ""))
    except (TypeError, ValueError):
        cpu, mem_free, mem_total, uptime = 0, 0, 0, None
    mem_persen = round(100 - mem_free * 100 / mem_total, 1) if mem_total else None
    lalu = _mikrotik_resource
    _mikrotik_resource = {"cpu": cpu, "memori_persen": mem_persen, "uptime": res.get("uptime"),
                          "versi": res.get("version"), "board": res.get("board-name"), "waktu": sekarang}
    if cpu >= CONFIG["MIKROTIK_CPU_PERINGATAN"] and lalu.get("cpu", 0) < CONFIG["MIKROTIK_CPU_PERINGATAN"]:
        hasil.append(_ev("mikrotik", "peringatan", "router", "CPU MikroTik tinggi", f"CPU {cpu}%"))
    elif cpu < CONFIG["MIKROTIK_CPU_PERINGATAN"] - 10 and lalu.get("cpu", 0) >= CONFIG["MIKROTIK_CPU_PERINGATAN"]:
        hasil.append(_ev("mikrotik", "info", "router", "CPU MikroTik normal kembali", f"CPU {cpu}%"))
    if mem_persen is not None and mem_persen >= 90 and (lalu.get("memori_persen") or 0) < 90:
        hasil.append(_ev("mikrotik", "peringatan", "router", "Memori MikroTik hampir penuh", f"Terpakai {mem_persen}%"))
    if uptime is not None and _mikrotik_uptime_lalu is not None and uptime < _mikrotik_uptime_lalu:
        hasil.append(_ev("mikrotik", "kritis", "router", "MikroTik reboot terdeteksi",
                         f"Uptime kembali ke {res.get('uptime')}"))
    if uptime is not None:
        _mikrotik_uptime_lalu = uptime
    return hasil


def _db(v) -> str:
    return "-" if v is None else f"{v}"


# Kondisi terakhir tiap ONU, untuk mendeteksi perubahan antar siklus
_onu_kondisi: dict[tuple[str, int], dict] = {}
_olt_pertama = True
_mikrotik_online_lalu: Optional[bool] = None
# OLT kadang telat menjawab SNMP satu siklus (sibuk saat telnet/save, paket UDP hilang di terowongan) lalu pulih sendiri.
# Supaya tidak ada peringatan palsu, "OLT tidak merespons" baru dibuat setelah _OLT_GAGAL_BERUNTUN siklus berturut-turut
# tanpa jawaban; saat pulih setelah peringatan itu, kabar "OLT merespons kembali" (dengan lama gangguan) ikut dikirim.
_OLT_GAGAL_BERUNTUN = 2
_olt_gagal = 0                              # siklus berturut-turut tanpa jawaban SNMP
_olt_mati_sejak: Optional[datetime] = None  # siklus pertama yang gagal
_olt_dikabarkan = False                     # peringatan "OLT tidak merespons" sudah dibuat


def deteksi_event_perangkat(onu_list: list[ONUStatus], mikrotik_error: Optional[str]) -> list[dict]:
    """Bandingkan kondisi sekarang dengan siklus sebelumnya -> event perubahan."""
    global _olt_pertama, _mikrotik_online_lalu, _olt_gagal, _olt_mati_sejak, _olt_dikabarkan
    hasil = []
    olt_online = len(onu_list) > 0
    alamat_olt, sekarang = f"{CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']}", datetime.now()
    if olt_online:
        if _olt_dikabarkan and _olt_mati_sejak:
            menit = max(1, round((sekarang - _olt_mati_sejak).total_seconds() / 60))
            e = _ev("olt", "info", "olt", "OLT merespons kembali",
                    f"{alamat_olt} · tidak menjawab ±{menit} menit (sejak {_olt_mati_sejak.strftime('%H:%M')})")
            e["kabarkan"] = True     # pasangan peringatan yang sudah terkirim: ikut dikabarkan ke Telegram
            hasil.append(e)
        _olt_gagal, _olt_mati_sejak, _olt_dikabarkan = 0, None, False
    else:
        _olt_gagal += 1
        _olt_mati_sejak = _olt_mati_sejak or sekarang
        if _olt_gagal >= _OLT_GAGAL_BERUNTUN and not _olt_dikabarkan:
            hasil.append(_ev("olt", "kritis", "olt", "OLT tidak merespons SNMP",
                             f"{alamat_olt} · tidak menjawab {_olt_gagal} siklus berturut-turut sejak "
                             f"{_olt_mati_sejak.strftime('%H:%M')}. Cek listrik OLT, kabel/SFP ke MikroTik, dan "
                             "terowongan VPS–MikroTik."))
            _olt_dikabarkan = True
    mik_online = mikrotik_error is None
    if _mikrotik_online_lalu is not None and mik_online != _mikrotik_online_lalu:
        hasil.append(_ev("sistem", "kritis" if not mik_online else "info", "mikrotik",
                         "API MikroTik tidak terhubung" if not mik_online else "API MikroTik terhubung kembali",
                         mikrotik_error or f"{CONFIG['MIKROTIK_HOST']}:{CONFIG['MIKROTIK_PORT']}"))
    _mikrotik_online_lalu = mik_online
    if not olt_online:
        return hasil      # data ONU kosong karena OLT tak terbaca, jangan anggap semua ONU hilang

    for o in onu_list:
        key = (o.pon, o.onu_id)
        lokasi = f"PON {o.pon} / ONU {o.onu_id}"
        lama = _onu_kondisi.get(key)
        # ONU yang offline tidak punya PPPoE aktif: pakai pelanggan terakhir yang diketahui
        siapa = o.pppoe_username or (lama or {}).get("pelanggan")
        ev_waktu = (o.last_event_time or "").strip().strip('"')
        ev_teks = (o.last_event or "").strip().strip('"')
        # Event bawaan OLT (dying-gasp, LOS, dll.) beserta waktunya
        if ev_teks and ev_teks != "--" and re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", ev_waktu):
            low = ev_teks.lower()
            tingkat = "kritis" if "los" in low else ("peringatan" if "dying" in low or "power" in low else "info")
            hasil.append(_ev("olt", tingkat, "onu", f"Event OLT: {ev_teks}", lokasi, pelanggan=siapa,
                             waktu=ev_waktu, kunci=f"olt|{o.pon}|{o.onu_id}|{ev_waktu}|{ev_teks}"))
        if lama is not None:
            if lama["online"] and not o.online:
                hasil.append(_ev("olt", "peringatan", "onu", "ONU offline",
                                 f"{lokasi}" + (f" · event terakhir: {ev_teks}" if ev_teks and ev_teks != "--" else ""),
                                 pelanggan=siapa))
            elif not lama["online"] and o.online:
                hasil.append(_ev("olt", "info", "onu", "ONU online kembali", lokasi, pelanggan=siapa))
            if o.online and lama["online"] and o.status != lama["status"] and o.status in ("OK", "WARNING", "CRITICAL"):
                judul = {"CRITICAL": "Redaman kritis", "WARNING": "Redaman mendekati batas",
                         "OK": "Redaman normal kembali"}[o.status]
                hasil.append(_ev("olt", {"CRITICAL": "kritis", "WARNING": "peringatan", "OK": "info"}[o.status],
                                 "redaman", judul, f"{lokasi} · OLT-RX {_db(o.olt_rx_dbm)} / ONU-RX {_db(o.onu_rx_dbm)} dBm",
                                 pelanggan=siapa))
            if o.online and o.hardware_status == "PERLU_CEK" and lama["hardware"] != "PERLU_CEK":
                hasil.append(_ev("olt", "peringatan", "hardware", "Hardware ONT perlu dicek",
                                 f"{lokasi} · " + "; ".join(o.hardware_notes), pelanggan=siapa))
        elif not _olt_pertama:
            hasil.append(_ev("olt", "info", "onu", "ONU baru terdeteksi",
                             f"{lokasi} · {o.model or '-'} · SN {o.serial_number or '-'}", pelanggan=siapa))
        _onu_kondisi[key] = {"online": o.online, "status": o.status, "hardware": o.hardware_status,
                             "pelanggan": siapa}
    _olt_pertama = False
    return hasil


_event_telegram_terakhir: dict[str, datetime] = {}


def kirim_event_penting(baru: list[dict], dari_log_awal: bool = False) -> None:
    """Event kritis dari log MikroTik (mis. login gagal, reboot) diteruskan ke Telegram,
    maksimal sekali per 30 menit per jenis. Event ONU/redaman sudah punya alert sendiri."""
    if dari_log_awal or not CONFIG["EVENT_TELEGRAM_KRITIS"]:
        return
    sekarang = datetime.now()
    for e in baru:
        diteruskan = e["sumber"] in ("mikrotik", "sistem") or e["kategori"] == "olt"
        if not diteruskan or (e["tingkat"] != "kritis" and not e.get("kabarkan")):
            continue
        try:
            if sekarang - datetime.strptime(e["waktu"], "%Y-%m-%d %H:%M:%S") > timedelta(minutes=15):
                continue    # log lama yang baru terbaca, tidak perlu dikabarkan
        except ValueError:
            pass
        jenis = e["judul"]
        # Status OLT sudah disaring di deteksi_event_perangkat (peringatan sekali per gangguan + kabar pulih), jadi
        # tidak dibatasi 30 menit; supaya kabar pulih selalu punya pasangan peringatannya.
        if e["kategori"] != "olt" and sekarang - _event_telegram_terakhir.get(jenis, datetime.min) < timedelta(minutes=30):
            continue
        _event_telegram_terakhir[jenis] = sekarang
        ikon = "✅" if e["tingkat"] != "kritis" else "🚨"
        send_telegram_message(f"{ikon} <b>{_esc(e['judul'])}</b>\n{_esc(e['detail'] or '')}\nWaktu: {e['waktu'][11:16]}")


def proses_event(onu_list: list[ONUStatus], mikrotik_error: Optional[str]) -> None:
    """Dipanggil tiap siklus pemantauan."""
    global _mikrotik_pertama
    event = deteksi_event_perangkat(onu_list, mikrotik_error)
    kirim_event_penting(simpan_event(event))
    if mikrotik_error is None:
        try:
            ev_mik = fetch_mikrotik_event()
        except Exception as e:
            logger.warning(f"Gagal baca log MikroTik: {e}")
            return
        kirim_event_penting(simpan_event(ev_mik), dari_log_awal=_mikrotik_pertama)
        _mikrotik_pertama = False


async def background_monitor_loop():
    """Setiap tahap dibungkus try/except sendiri supaya satu sumber data gagal
    (mis. MikroTik down) tidak menghentikan pengambilan data lain (OLT tetap
    terus dipantau, dan sebaliknya)."""
    global _latest_data
    while True:
        pppoe_users: list[PPPoEUser] = []
        mikrotik_error: Optional[str] = None
        onu_list: list[ONUStatus] = []

        try:
            trafik = time.monotonic() - _trafik["terakhir"] >= CONFIG["HISTORY_INTERVAL_SECONDS"] - 5
            pppoe_users, mikrotik_error = await asyncio.to_thread(fetch_pppoe_active, trafik)
        except Exception as e:
            mikrotik_error = f"[{type(e).__name__}] {e}"
            logger.error(f"Error tak terduga saat fetch MikroTik: {mikrotik_error}")

        try:
            onu_list = await fetch_all_onu()
        except Exception as e:
            logger.error(f"Error tak terduga saat fetch OLT: {e}")

        try:
            _attach_pppoe_username(onu_list, pppoe_users)
        except Exception as e:
            logger.error(f"Error saat cross-reference MAC->PPPoE: {e}")

        # Tahap-tahap di bawah memanggil Telegram/MikroTik/SQLite secara blocking,
        # jadi dijalankan di thread supaya API dashboard tetap responsif.
        try:
            await asyncio.to_thread(check_and_send_onu_alerts, onu_list)
        except Exception as e:
            logger.error(f"Error saat proses alert: {e}")
        try:
            await asyncio.to_thread(proses_event, onu_list, mikrotik_error)
        except Exception as e:
            logger.error(f"Error saat proses event: {e}")
        try:
            await asyncio.to_thread(proses_putus_pelanggan, pppoe_users, mikrotik_error, onu_list)
        except Exception as e:
            logger.error(f"Error saat proses putus pelanggan: {e}")
        try:
            await asyncio.to_thread(proses_pppoe_ganda, pppoe_users, mikrotik_error, onu_list)
        except Exception as e:
            logger.error(f"Error saat cek sesi PPPoE ganda: {e}")
        try:
            await asyncio.to_thread(catat_onu_baru, onu_list, None, not mikrotik_error)
        except Exception as e:
            logger.error(f"Error saat deteksi ONU baru: {e}")
        try:
            await asyncio.to_thread(proses_lengkapi_tagihan)
        except Exception as e:
            logger.error(f"Error saat melengkapi tagihan: {e}")
        try:
            await asyncio.to_thread(proses_tagihan_harian)
        except Exception as e:
            logger.error(f"Error saat proses tagihan harian: {e}")
        try:
            if mikrotik_error is None:
                await asyncio.to_thread(proses_sinkron_secret)
        except Exception as e:
            logger.error(f"Error saat sinkron secret PPPoE: {e}")
        try:
            await asyncio.to_thread(proses_isolir)
        except Exception as e:
            logger.error(f"Error saat proses isolir: {e}")
        try:
            await asyncio.to_thread(proses_laporan_bulanan)
        except Exception as e:
            logger.error(f"Error saat laporan bulanan: {e}")
        try:
            await asyncio.to_thread(proses_pengingat_utang)
        except Exception as e:
            logger.error(f"Error saat pengingat liabilitas: {e}")
        try:
            await asyncio.to_thread(proses_pengingat_setoran)
        except Exception as e:
            logger.error(f"Error saat pengingat setoran wilayah: {e}")
        try:
            await asyncio.to_thread(proses_pengingat_tiket)
        except Exception as e:
            logger.error(f"Error saat pengingat tiket: {e}")
        try:
            await asyncio.to_thread(proses_backup_harian)
        except Exception as e:
            logger.error(f"Error saat proses backup harian: {e}")
        try:
            await asyncio.to_thread(proses_bersih_harian)
        except Exception as e:
            logger.error(f"Error saat bersih riwayat lama: {e}")
        try:
            await asyncio.to_thread(proses_cek_acs)
        except Exception as e:
            logger.error(f"Error saat cek GenieACS: {e}")
        try:
            await asyncio.to_thread(proses_bersih_tugas_tertahan)
        except Exception as e:
            logger.error(f"Error saat bersih perintah ACS tersisa: {e}")

        # Dibungkus juga: bila ini error tanpa try, seluruh loop (isolir, tagihan, backup) berhenti diam-diam.
        try:
            _latest_data = _build_dashboard(pppoe_users, mikrotik_error, onu_list)
        except Exception as e:
            logger.exception(f"Error saat menyusun data dashboard: {e}")
        _tandai_putaran()

        await asyncio.sleep(CONFIG["POLL_INTERVAL_SECONDS"])


# --- Detak loop untuk /healthz, bersih riwayat harian, dan pantauan GenieACS ---
_putaran = {"terakhir": time.monotonic(), "mulai": time.monotonic(), "jumlah": 0}
_bersih_hari: Optional[str] = None
_acs_cek = {"terakhir": 0.0, "gagal": 0, "dilaporkan": False}


def _tandai_putaran() -> None:
    _putaran["terakhir"] = time.monotonic()
    _putaran["jumlah"] += 1


def proses_bersih_harian() -> None:
    """Hapus riwayat lewat masa simpan sekali sehari, terlepas dari laporan harian
    (dulu hanya ikut laporan harian, jadi tidak jalan bila laporan dimatikan)."""
    global _bersih_hari
    hari = datetime.now().strftime("%Y-%m-%d")
    if _bersih_hari != hari:
        cleanup_old_history()
        _bersih_hari = hari


_bersih_tugas = {"terakhir": None}


def proses_bersih_tugas_tertahan(umur_menit: int = 3) -> int:
    """Kebijakan tanpa antre: INDESO tidak pernah meninggalkan perintah di GenieACS (berhasil, atau gagal lalu
    dihapus). Sisa perintah yang tetap ada lebih dari umur_menit (dari web GenieACS, versi INDESO lama, atau INDESO
    berhenti di tengah perintah) dihapus beserta catatan fault-nya, supaya tidak jalan belakangan tanpa ditunggui
    dan tidak menahan perintah berikutnya (ONU 'sibuk diagnosa', 9002 Internal error)."""
    if not CONFIG.get("GENIEACS_URL") or (
            _bersih_tugas["terakhir"] is not None and time.monotonic() - _bersih_tugas["terakhir"] < 240):
        return 0
    _bersih_tugas["terakhir"] = time.monotonic()
    from urllib.parse import quote
    batas = (datetime.utcnow() - timedelta(minutes=umur_menit)).isoformat()
    try:
        r = _acs("GET", "/tasks/", params={"projection": "_id,device,name,timestamp"}, timeout=15)
    except HTTPException:
        return 0
    jenis: dict = {}
    for t in (r.json() if r.ok else []):
        if str(t.get("timestamp") or "")[:19] > batas[:19]:
            continue
        tid, dev = str(t.get("_id")), str(t.get("device") or "")
        try:
            _acs("DELETE", f"/tasks/{tid}")
            if dev:
                _acs("DELETE", f"/faults/{quote(dev + ':task_' + tid, safe='')}")
            jenis[str(t.get("name"))] = jenis.get(str(t.get("name")), 0) + 1
        except HTTPException:
            pass
    n = sum(jenis.values())
    if n:
        logger.warning(f"{n} perintah tersisa > {umur_menit} menit dihapus dari GenieACS: {jenis}")
    return n


def proses_cek_acs() -> None:
    """Cek GenieACS tiap 5 menit. Lapor ke Telegram setelah 3 kali gagal berturut-turut
    (±15 menit) dan sekali lagi saat pulih, supaya gangguan sesaat tidak berisik."""
    if not CONFIG.get("GENIEACS_URL") or time.monotonic() - _acs_cek["terakhir"] < 300:
        return
    _acs_cek["terakhir"] = time.monotonic()
    auth = (CONFIG["GENIEACS_USER"], CONFIG["GENIEACS_PASS"]) if CONFIG.get("GENIEACS_USER") else None
    try:
        ok = requests.get(CONFIG["GENIEACS_URL"] + "/devices/?projection=_id&limit=1", auth=auth, timeout=8).ok
    except requests.RequestException:
        ok = False
    if ok:
        if _acs_cek["dilaporkan"]:
            send_telegram_message("✅ <b>Server ACS (GenieACS) pulih</b> — fitur ONU (WiFi, ping, reboot) bisa dipakai lagi.")
        _acs_cek.update(gagal=0, dilaporkan=False)
        return
    _acs_cek["gagal"] += 1
    if _acs_cek["gagal"] >= 3 and not _acs_cek["dilaporkan"]:
        send_telegram_message("⚠️ <b>Server ACS (GenieACS) tidak merespons</b> ±15 menit.\n"
                              "Fitur ONU (ganti WiFi, ping, reboot) tidak bisa dipakai. Cek di VPS:\n"
                              "<code>sudo systemctl status genieacs-cwmp genieacs-nbi mongod</code>")
        _acs_cek["dilaporkan"] = True


# ============================================================
# 6b. HISTORY DATABASE (SQLite) — bandwidth & redaman
# ============================================================
# Kenapa SQLite: satu file, tidak perlu server database terpisah, cukup
# ringan buat 24/7 di Termux. Ditulis tiap HISTORY_INTERVAL_SECONDS (bukan
# tiap siklus 30 detik) supaya ukuran file tidak membengkak cepat.

def init_history_db() -> None:
    with db("riwayat", polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS onu_history (
                ts TEXT NOT NULL,
                pon TEXT NOT NULL,
                onu_id INTEGER NOT NULL,
                pppoe_username TEXT,
                olt_rx_dbm REAL,
                onu_rx_dbm REAL,
                status TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS usage_history (
                ts TEXT NOT NULL,
                username TEXT NOT NULL,
                rx_mbps REAL,
                tx_mbps REAL,
                rate_limit_mbps REAL,
                uptime_seconds INTEGER
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS upstream_history (
                ts TEXT NOT NULL,
                jenis TEXT NOT NULL,
                tujuan TEXT NOT NULL,
                rata_ms REAL,
                maks_ms REAL,
                hilang_persen INTEGER
            )
        """)
        for kolom in ("rx_rata_mbps", "tx_rata_mbps"):   # rata-rata 5 menit dari counter (data lama: kosong)
            try:
                conn.execute(f"ALTER TABLE usage_history ADD COLUMN {kolom} REAL")
            except sqlite3.OperationalError:
                pass
        conn.execute("CREATE TABLE IF NOT EXISTS upstream_trafik (ts TEXT NOT NULL, rx_mbps REAL, tx_mbps REAL)")
        try:   # sisi pengukuran: 'pelanggan' (jalur ke OLT) atau 'wan'; data lama tanpa sisi = dari satu WAN
            conn.execute("ALTER TABLE upstream_trafik ADD COLUMN sisi TEXT")
        except sqlite3.OperationalError:
            pass
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ping_onu (
                ts TEXT NOT NULL, username TEXT, acs_id TEXT, model TEXT, cara TEXT,
                status TEXT NOT NULL, pesan TEXT, rata_ms REAL, hilang_persen INTEGER
            )
        """)
        # Cara ping untuk satu model ONU yang jelas menolak kolom Interface, disimpan supaya tidak hilang
        # saat INDESO dinyalakan ulang. (ping_cara lama tidak dipakai: isinya hasil salah tebak, karena
        # penolakan sebenarnya disebabkan tipe data, bukan kolom Interface.)
        conn.execute("CREATE TABLE IF NOT EXISTS ping_cara2 (model TEXT PRIMARY KEY, cara TEXT NOT NULL, waktu TEXT)")
        # Setiap perintah ke ONU: langsung dijalankan (connection request berhasil) atau antre sampai
        # ONU lapor rutin. Banyak 'antre' pada ONU yang online = ketukan ACS ke ONU bermasalah.
        conn.execute("CREATE TABLE IF NOT EXISTS acs_tugas (ts TEXT NOT NULL, acs_id TEXT, nama TEXT, "
                     "langsung INTEGER, alasan TEXT)")
        # Speedtest dari ONU (TR-143 DownloadDiagnostics): kecepatan unduh sebenarnya sampai rumah pelanggan.
        conn.execute("CREATE TABLE IF NOT EXISTS speedtest_onu (ts TEXT NOT NULL, username TEXT, model TEXT, url TEXT, "
                     "status TEXT NOT NULL, mbps REAL, bytes INTEGER, detik REAL, paket_mbps REAL, pakai_mbps REAL, pesan TEXT)")
        # tetap_mbps: kecepatan download TETAP dari rate-limit profil PPP (paket "15 Mbps" bisa 10M tetap + burst 15M).
        if "tetap_mbps" not in [r[1] for r in conn.execute("PRAGMA table_info(speedtest_onu)").fetchall()]:
            conn.execute("ALTER TABLE speedtest_onu ADD COLUMN tetap_mbps REAL")
        # ONU yang pertama kali terlihat di OLT (OLT memakai authmode auto: ONU baru langsung terdaftar).
        # status: awal = sudah ada saat fitur ini pertama jalan (tidak ditampilkan), baru, selesai, abaikan.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS onu_baru (
                sn TEXT PRIMARY KEY, pertama TEXT NOT NULL, terakhir TEXT, pon TEXT, onu_id INTEGER,
                vendor TEXT, model TEXT, status TEXT NOT NULL DEFAULT 'baru', untuk TEXT,
                tr069 TEXT, wifi TEXT, selesai TEXT, oleh TEXT
            )
        """)
        # wifi_ssid: nama WiFi 2,4 GHz yang dikirim, untuk memastikan ONU benar-benar memancarkannya (dari laporan ACS).
        kolom_ob = [r[1] for r in conn.execute("PRAGMA table_info(onu_baru)").fetchall()]
        if "wifi_ssid" not in kolom_ob:
            conn.execute("ALTER TABLE onu_baru ADD COLUMN wifi_ssid TEXT")
        # pengguna: akun PPPoE terakhir yang terlihat lewat ONU ini, untuk mengenali pelanggan yang ganti ONU.
        if "pengguna" not in kolom_ob:
            conn.execute("ALTER TABLE onu_baru ADD COLUMN pengguna TEXT")
        # online_terakhir: terakhir terlihat online (mengenali ONU yang lama mati lalu menyala lagi).
        # bekas_dari: akun yang dulu memakai ONU ini, sudah dilepas (ONU bekas dipasang di pelanggan lain,
        # pelanggan berhenti/dihapus). calon_bekas: sejak kapan ONU itu menyala tanpa PPPoE setelah lama mati.
        for k in ("online_terakhir", "bekas_dari", "calon_bekas"):
            if k not in kolom_ob:
                conn.execute(f"ALTER TABLE onu_baru ADD COLUMN {k} TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_upstream_ts ON upstream_history(ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_upstream_trafik_ts ON upstream_trafik(ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_onu_hist_ts ON onu_history(ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_usage_hist_ts_user ON usage_history(ts, username)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_onu_hist_onu ON onu_history(pon, onu_id, ts)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_onu_hist_user ON onu_history(pppoe_username, ts)")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.commit()

def init_billing_db() -> None:
    with db(polos=True) as conn:
        # WAL: pembaca tidak menunggu penulis, jadi simpan pembayaran tidak gagal
        # "database is locked" saat monitor/backup sedang jalan. Tersimpan permanen di file.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS paket (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama TEXT NOT NULL UNIQUE,
                kecepatan_mbps REAL NOT NULL,
                harga INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS pelanggan (
                username TEXT PRIMARY KEY,
                nama TEXT NOT NULL,
                alamat TEXT,
                no_hp TEXT,
                paket_id INTEGER REFERENCES paket(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tagihan (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL REFERENCES pelanggan(username),
                periode TEXT NOT NULL,
                jumlah INTEGER NOT NULL,
                jatuh_tempo TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'belum',
                tgl_bayar TEXT,
                UNIQUE (username, periode)
            )
        """)
        conn.execute("CREATE TABLE IF NOT EXISTS pengingat (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, "
                     "waktu TEXT NOT NULL, oleh TEXT, total INTEGER, bulan INTEGER)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_pengingat_user ON pengingat(username, waktu)")
        kolom = [r[1] for r in conn.execute("PRAGMA table_info(pelanggan)").fetchall()]
        if "gratis" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN gratis INTEGER NOT NULL DEFAULT 0")
        # status: 'aktif' atau 'berhenti'. Pelanggan berhenti tidak ditagih,
        # tidak diisolir otomatis, dan tidak dipantau putus-sambungnya.
        if "status" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN status TEXT NOT NULL DEFAULT 'aktif'")
        if "berhenti_sejak" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN berhenti_sejak TEXT")
        # tampil_mitra = 0: disembunyikan dari akun mitra dan tidak dihitung insentif
        # (mis. akun server/kantor). Saat kolom dibuat, pelanggan gratis disembunyikan.
        if "tampil_mitra" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN tampil_mitra INTEGER NOT NULL DEFAULT 1")
            conn.execute("UPDATE pelanggan SET tampil_mitra = 0 WHERE gratis = 1")
        # insentif_gratis = 1: pelanggan gratis yang tetap dihitung insentif mitra
        # tiap bulan walau tidak punya tagihan.
        if "insentif_gratis" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN insentif_gratis INTEGER NOT NULL DEFAULT 0")
        # Sinkron status secret PPPoE di MikroTik saat pelanggan berhenti/aktif lagi.
        # secret_target: 'nonaktif' / 'aktif' bila belum berhasil diterapkan (dicoba ulang otomatis).
        # secret_nonaktif: 1 bila secret sudah dinonaktifkan oleh sistem ini.
        if "secret_target" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN secret_target TEXT")
        if "secret_nonaktif" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN secret_nonaktif INTEGER NOT NULL DEFAULT 0")
        # ID perangkat di GenieACS (TR-069), diisi otomatis saat ONU pertama kali ditemukan.
        if "acs_id" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN acs_id TEXT")
        # Pasang baru & prorata: tanggal mulai berlangganan, potongan tetap per bulan (Rp).
        if "tgl_pasang" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN tgl_pasang TEXT")
        # koneksi: 'pppoe' (akun PPPoE di MikroTik, dipantau & diisolir otomatis) atau 'ap' (lewat akses point tanpa
        # secret PPPoE: hanya penagihan; isolir dikabarkan untuk dikerjakan manual).
        if "koneksi" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN koneksi TEXT NOT NULL DEFAULT 'pppoe'")
        if "diskon" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN diskon INTEGER NOT NULL DEFAULT 0")
        # ID pelanggan 463376-L-NNNN ("INDESO" di tombol HP, kode lokasi, nomor urut per lokasi).
        # jaringan = 1: MikroTik lokasi ini dipantau & dikendalikan INDESO (isolir, sinkron secret, pantauan putus).
        # jaringan = 0: hanya penagihan & data pelanggan (wilayah yang jaringannya belum tersambung ke INDESO).
        conn.execute("CREATE TABLE IF NOT EXISTS lokasi (kode INTEGER PRIMARY KEY, nama TEXT NOT NULL, "
                     "jaringan INTEGER NOT NULL DEFAULT 0)")
        if "jaringan" not in [r[1] for r in conn.execute("PRAGMA table_info(lokasi)").fetchall()]:
            conn.execute("ALTER TABLE lokasi ADD COLUMN jaringan INTEGER NOT NULL DEFAULT 0")
            conn.execute("UPDATE lokasi SET jaringan = 1 WHERE kode = 1")
        conn.execute("INSERT OR IGNORE INTO lokasi (kode, nama, jaringan) VALUES (1, 'Lokasi 1', 1)")
        kol_lok = [r[1] for r in conn.execute("PRAGMA table_info(lokasi)").fetchall()]
        for kol in ("hs_ssid", "hs_dns", "pj_kas", "mt_host", "mt_user", "mt_sandi"):
            if kol not in kol_lok:
                conn.execute(f"ALTER TABLE lokasi ADD COLUMN {kol} TEXT")
        # MikroTik lokasi selain 1 (mis. W2 lewat terowongan VPS): API RouterOS di mt_host:mt_port.
        # Lokasi 1 tetap memakai MIKROTIK_HOST dkk. dari lingkungan (.env).
        if "mt_port" not in kol_lok:
            conn.execute("ALTER TABLE lokasi ADD COLUMN mt_port INTEGER")
        # isolir_otomatis = 0: pelanggan lokasi ini tidak diisolir otomatis saat menunggak (owner yang memutuskan).
        # Pemantauan, isolir manual, dan buka isolir otomatis saat lunas tetap berjalan.
        if "isolir_otomatis" not in kol_lok:
            conn.execute("ALTER TABLE lokasi ADD COLUMN isolir_otomatis INTEGER NOT NULL DEFAULT 1")
        if "lokasi" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN lokasi INTEGER NOT NULL DEFAULT 1")
        if "no_urut" not in kolom:
            conn.execute("ALTER TABLE pelanggan ADD COLUMN no_urut INTEGER")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_pelanggan_id ON pelanggan(lokasi, no_urut)")
        _nomori_pelanggan(conn)
        # Pelunasan: metode (untuk rekonsiliasi kas vs bank), siapa & kapan mencatat.
        kol_tg = [r[1] for r in conn.execute("PRAGMA table_info(tagihan)").fetchall()]
        for kol in ("metode_bayar", "lunas_oleh", "lunas_pada", "catatan"):
            if kol not in kol_tg:
                conn.execute(f"ALTER TABLE tagihan ADD COLUMN {kol} TEXT")
        # Lokasi (kas wilayah) yang menerima pembayaran, dicatat saat lunas: pelanggan yang kemudian pindah lokasi
        # tidak memindahkan uang yang sudah diterima wilayah lamanya. NULL (data lama) = lokasi pelanggan sekarang.
        if "lokasi_kas" not in kol_tg:
            conn.execute("ALTER TABLE tagihan ADD COLUMN lokasi_kas INTEGER")
        # Siapa yang memegang uangnya: 'pusat' (QRIS/transfer ke rekening Pusat, atau dibayar di Pusat) atau 'wilayah'
        # (diterima admin wilayah). Pendapatannya tetap milik lokasi_kas; ini hanya menentukan uang fisiknya di mana
        # (wajib setor admin wilayah hanya dari uang yang ia pegang). NULL (data lama) = dipegang wilayah.
        if "uang_di" not in kol_tg:
            conn.execute("ALTER TABLE tagihan ADD COLUMN uang_di TEXT")
        # Data lama: lokasi_kas = 0 artinya dibayar ke QRIS Pusat -> pendapatan tetap milik lokasi pelanggan.
        conn.execute("UPDATE tagihan SET uang_di = 'pusat', lokasi_kas = (SELECT COALESCE(p.lokasi, 1) FROM pelanggan p "
                     "WHERE p.username = tagihan.username) WHERE lokasi_kas = 0")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS aktivitas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                waktu TEXT NOT NULL,
                oleh TEXT NOT NULL,
                aksi TEXT NOT NULL,
                detail TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_aktivitas_waktu ON aktivitas(waktu)")
        conn.commit()

# ID pelanggan: 463376 = "INDESO" di tombol HP (I=4 N=6 D=3 E=3 S=7 O=6), lalu kode lokasi dan nomor urut 4 angka
# per lokasi. Nomor diberikan sekali (urut tanggal pasang) dan tidak berubah walau username/no. HP diganti.
_AWALAN_ID = "463376"
# Bentuk SQL-nya untuk tabel pelanggan beralias p.
_SQL_ID = f"('{_AWALAN_ID}-' || p.lokasi || '-' || substr('0000' || p.no_urut, -4))"
# Pelanggan yang jaringannya dikendalikan INDESO: lokasi dengan jaringan = 1 DAN tersambung lewat PPPoE (pelanggan akses
# point tidak punya secret di MikroTik). Dipakai untuk isolir otomatis, sinkron secret, dan pantauan putus. Tabel alias p.
_SQL_DIPANTAU = ("(p.lokasi IN (SELECT kode FROM lokasi WHERE jaringan = 1) "
                 "AND COALESCE(p.koneksi, 'pppoe') = 'pppoe')")
_KONEKSI = {"pppoe": "PPPoE", "ap": "Akses point"}


def _dipantau(conn, username: str) -> bool:
    return conn.execute(f"SELECT 1 FROM pelanggan p WHERE p.username = ? AND {_SQL_DIPANTAU}", (username,)).fetchone() is not None


def _id_pelanggan(lokasi, no_urut) -> Optional[str]:
    return f"{_AWALAN_ID}-{lokasi}-{int(no_urut):04d}" if no_urut else None


def _nomori_pelanggan(conn) -> None:
    """Beri nomor urut ke pelanggan yang belum punya, per lokasi, urut tanggal pasang (lalu urutan dicatat)."""
    for r in conn.execute("SELECT username, lokasi FROM pelanggan WHERE no_urut IS NULL "
                          "ORDER BY COALESCE(tgl_pasang, '9999'), rowid").fetchall():
        n = conn.execute("SELECT COALESCE(MAX(no_urut), 0) + 1 FROM pelanggan WHERE lokasi = ?", (r[1],)).fetchone()[0]
        conn.execute("UPDATE pelanggan SET no_urut = ? WHERE username = ?", (n, r[0]))


def log_history_snapshot(dashboard: DashboardData) -> None:
    """Simpan satu snapshot ke SQLite. Dipanggil dari thread terpisah
    (blocking I/O), tidak boleh menahan event loop utama."""
    now_iso = datetime.now().isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        conn.executemany(
            "INSERT INTO onu_history (ts, pon, onu_id, pppoe_username, olt_rx_dbm, onu_rx_dbm, status) VALUES (?,?,?,?,?,?,?)",
            [
                (now_iso, o.pon, o.onu_id, o.pppoe_username, o.olt_rx_dbm, o.onu_rx_dbm, o.status)
                for o in dashboard.onu_list
            ],
        )
        conn.executemany(
            "INSERT INTO usage_history (ts, username, rx_mbps, tx_mbps, rate_limit_mbps, uptime_seconds, rx_rata_mbps, "
            "tx_rata_mbps) VALUES (?,?,?,?,?,?,?,?)",
            [
                (now_iso, u.username, u.rx_mbps, u.tx_mbps, u.rate_limit_mbps, u.uptime_seconds, u.rx_rata_mbps,
                 u.tx_rata_mbps)
                for u in dashboard.pppoe_users
            ],
        )
        conn.commit()


def cleanup_old_history() -> None:
    try:  # rekap ketersediaan internet harian disimpan permanen sebelum pantauan mentahnya dibuang
        from indeso.kepatuhan import rekap_ketersediaan
        rekap_ketersediaan()
    except Exception as e:
        logger.warning(f"Rekap ketersediaan gagal: {e}")
    cutoff = (datetime.now() - timedelta(days=CONFIG["HISTORY_RETENTION_DAYS"])).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        conn.execute("DELETE FROM onu_history WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM usage_history WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM upstream_history WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM upstream_trafik WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM ping_onu WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM acs_tugas WHERE ts < ?", (cutoff,))
        batas_event = (datetime.now() - timedelta(days=CONFIG["EVENT_RETENTION_DAYS"])).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("DELETE FROM event WHERE waktu < ?", (batas_event,))
        conn.commit()


async def history_logger_loop():
    """Loop independen — cukup baca _latest_data yang sudah ada (hasil
    background_monitor_loop), TIDAK fetch ulang ke SNMP/MikroTik sendiri,
    biar beban ke OLT/MikroTik tidak dobel."""
    await asyncio.sleep(10)  # kasih waktu siklus pertama selesai dulu
    while True:
        try:
            if _latest_data is not None:
                await asyncio.to_thread(log_history_snapshot, _latest_data)
        except Exception as e:
            logger.error(f"Gagal simpan history: {e}")
        await asyncio.sleep(CONFIG["HISTORY_INTERVAL_SECONDS"])


# ============================================================
# 6c. DETEKSI KANDIDAT UPGRADE ("boncos") & SERING PUTUS
# ============================================================

def get_boncos_candidates() -> list[dict]:
    """Pelanggan yang pemakaiannya konsisten mendekati/menyentuh rate-limit
    paket mereka selama BONCOS_LOOKBACK_DAYS terakhir — kandidat ditawari
    upgrade. Kalau rate-limit tidak diketahui, dibandingkan ke
    BONCOS_DEFAULT_MBPS sebagai fallback (ditandai di hasil)."""
    since = (datetime.now() - timedelta(days=CONFIG["BONCOS_LOOKBACK_DAYS"])).isoformat(timespec="seconds")
    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT username,
                   AVG(COALESCE(MAX(rx_rata_mbps, tx_rata_mbps), MAX(rx_mbps, tx_mbps))) AS avg_usage,
                   MAX(MAX(COALESCE(rx_mbps, 0), COALESCE(tx_mbps, 0),
                           COALESCE(rx_rata_mbps, 0), COALESCE(tx_rata_mbps, 0))) AS peak_usage,
                   AVG(rate_limit_mbps) AS rate_limit_mbps,
                   COUNT(*) AS sample_count
            FROM usage_history
            WHERE ts >= ? AND (rx_mbps IS NOT NULL OR rx_rata_mbps IS NOT NULL)
            GROUP BY username
            """,
            (since,),
        ).fetchall()
    finally:
        conn.close()

    results = []
    for r in rows:
        if r["sample_count"] < CONFIG["BONCOS_MIN_SAMPLES"]:
            continue
        limit = r["rate_limit_mbps"] or CONFIG["BONCOS_DEFAULT_MBPS"]
        limit_is_fallback = r["rate_limit_mbps"] is None
        ratio = (r["avg_usage"] or 0) / limit if limit else 0
        if ratio >= CONFIG["BONCOS_RATIO_THRESHOLD"]:
            results.append({
                "username": r["username"],
                "avg_usage_mbps": round(r["avg_usage"] or 0, 2),
                "peak_usage_mbps": round(r["peak_usage"] or 0, 2),
                "limit_mbps": round(limit, 2),
                "limit_is_fallback": limit_is_fallback,
                "ratio": round(ratio, 2),
                "sample_count": r["sample_count"],
            })
    results.sort(key=lambda x: x["ratio"], reverse=True)
    return results


def _hitung_sambung_ulang(rows) -> dict:
    """Jumlah sambung ulang per pelanggan dari baris (username, ts, uptime) yang uptime-nya pendek.
    Satu sesi bisa terekam di beberapa snapshot (uptime 2 menit, lalu 7 menit), jadi yang dihitung
    adalah waktu mulai sesinya (ts - uptime), bukan jumlah snapshot."""
    sesi: dict = {}
    for u, ts, up in rows:
        try:
            mulai = datetime.fromisoformat(ts) - timedelta(seconds=int(up))
        except (TypeError, ValueError):
            continue
        daftar = sesi.setdefault(u, [])
        if not any(abs((mulai - m).total_seconds()) <= 90 for m in daftar):
            daftar.append(mulai)
    return {u: len(d) for u, d in sesi.items()}


def get_frequent_disconnect_candidates() -> list[dict]:
    """Pelanggan yang PPPoE-nya tersambung ulang berkali-kali (sesi baru) dalam PUTUS_LOOKBACK_DAYS.
    Masih batas bawah: sambung ulang beruntun di antara dua snapshot terhitung satu."""
    since = (datetime.now() - timedelta(days=CONFIG["PUTUS_LOOKBACK_DAYS"])).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        rows = conn.execute(
            "SELECT username, ts, uptime_seconds FROM usage_history "
            "WHERE ts >= ? AND uptime_seconds IS NOT NULL AND uptime_seconds < ?",
            (since, CONFIG["SHORT_UPTIME_THRESHOLD_SECONDS"]),
        ).fetchall()
    jumlah = _hitung_sambung_ulang(rows)
    hasil = [{"username": u, "short_uptime_count": n} for u, n in jumlah.items()
             if n >= CONFIG["SHORT_UPTIME_MIN_COUNT"]]
    return sorted(hasil, key=lambda x: -x["short_uptime_count"])


def _build_daily_report_text() -> str:
    lines = ["📋 <b>Laporan Harian</b>", f"({datetime.now().strftime('%Y-%m-%d %H:%M')})", ""]

    if _latest_data is not None:
        lines.append(f"Pelanggan aktif: {_latest_data.pppoe_active_count}")
        lines.append(f"ONU online: {_latest_data.onu_online_count}/{_latest_data.onu_total}")
        lines.append(f"⚠️ Warning: {_latest_data.onu_warning_count} | 🔴 Critical: {_latest_data.onu_critical_count}")
    else:
        lines.append("(data monitoring belum tersedia)")

    try:
        boncos = get_boncos_candidates()
        if boncos:
            lines.append("")
            lines.append(f"📈 <b>Kandidat upgrade ({len(boncos)})</b> — pemakaian mendekati limit:")
            for b in boncos[:5]:
                tanda = " (perkiraan, limit tidak terbaca)" if b["limit_is_fallback"] else ""
                lines.append(f"• {_nama_pelanggan(b['username'])}: rata² {b['avg_usage_mbps']} / limit {b['limit_mbps']} Mbps ({int(b['ratio']*100)}%){tanda}")
    except Exception as e:
        logger.error(f"Gagal hitung kandidat boncos untuk laporan: {e}")

    try:
        with db() as conn:
            terbuka = _tiket_terbuka(conn)
        if terbuka:
            tanpa = sum(1 for t in terbuka if not t["teknisi"])
            lines.append("")
            lines.append(f"🛠 <b>Tiket gangguan terbuka: {len(terbuka)}</b>" + (f" ({tanpa} belum ada teknisi)" if tanpa else ""))
            for t in terbuka[:5]:
                lines.append(f"- #T{t['id']} {_esc(t['nama'] or t['username'] or 'umum')}: {_esc(t['kategori'])}, {_durasi_teks(t['dibuat_pada'])}")
    except Exception as e:
        logger.error(f"Gagal hitung tiket untuk laporan: {e}")

    try:
        malam = _ringkasan_listrik_malam()
        if malam:
            lines.append("")
            lines.extend(malam)
    except Exception as e:
        logger.error(f"Gagal hitung listrik ONU mati malam untuk laporan: {e}")

    try:
        putus = get_frequent_disconnect_candidates()
        if putus:
            lines.append("")
            lines.append(f"🔁 <b>Sering sambung ulang ({len(putus)})</b> — tiap kali internet terhenti beberapa detik:")
            for p in putus[:5]:
                lines.append(f"• {_nama_pelanggan(p['username'])}: {p['short_uptime_count']}x sambung ulang")
    except Exception as e:
        logger.error(f"Gagal hitung kandidat putus untuk laporan: {e}")

    return "\n".join(lines)


_last_report_date: Optional[str] = None


def _laporan_sudah_terkirim(hari: str) -> bool:
    """Dicatat di otomasi_log supaya laporan tidak terkirim ulang saat program dinyalakan ulang."""
    with db(polos=True) as conn:
        return conn.execute(
            "SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='laporan'", (hari,)
        ).fetchone() is not None


def _tandai_laporan_terkirim(hari: str) -> None:
    with db(polos=True) as conn:
        conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?, 'laporan')", (hari,))
        conn.commit()


async def daily_report_loop():
    global _last_report_date
    if not CONFIG["DAILY_REPORT_ENABLED"]:
        return
    while True:
        now = datetime.now()
        today_str = now.strftime("%Y-%m-%d")
        if _last_report_date != today_str:
            try:
                if await asyncio.to_thread(_laporan_sudah_terkirim, today_str):
                    _last_report_date = today_str
            except Exception as e:
                logger.error(f"Gagal cek log laporan harian: {e}")
        # Pakai ">=" bukan "==": sleep 60 detik bisa saja melompati menit tepatnya.
        if (
            (now.hour, now.minute) >= (CONFIG["DAILY_REPORT_HOUR"], CONFIG["DAILY_REPORT_MINUTE"])
            and _last_report_date != today_str
        ):
            try:
                text = await asyncio.to_thread(_build_daily_report_text)
                await asyncio.to_thread(cleanup_old_history)
                # Tandai terkirim hanya bila Telegram benar-benar menerima; kalau gagal
                # dicoba lagi menit berikutnya (sebelumnya laporan hilang diam-diam).
                if await asyncio.to_thread(kirim_telegram_ke, str(CONFIG["TELEGRAM_CHAT_ID"]), text):
                    await asyncio.to_thread(_tandai_laporan_terkirim, today_str)
                    _listrik_malam.clear()
                    _last_report_date = today_str
                    logger.info("Laporan harian terkirim.")
            except Exception as e:
                logger.error(f"Gagal kirim laporan harian: {e}")
        await asyncio.sleep(60)


# ============================================================
# 6d. TELEGRAM COMMAND LISTENER — "/cek", "/masalah", "/boncos", "/putus"
# ============================================================

_telegram_offset: Optional[int] = None
_telegram_first_poll = True   # supaya backlog pesan lama tidak diproses ulang saat restart


def find_onu_by_name(query: str) -> list[ONUStatus]:
    """Cari ONU berdasarkan nama pelanggan PPPoE (substring, case-insensitive)."""
    if _latest_data is None:
        return []
    q = query.strip().lower()
    return [o for o in _latest_data.onu_list if o.pppoe_username and q in o.pppoe_username.lower()]


def _format_onu_report(onu: ONUStatus) -> str:
    status_icon = {"OK": "✅", "WARNING": "🟡", "CRITICAL": "🔴", "UNKNOWN": "⚫"}.get(onu.status, "❓")
    pppoe = None
    if _latest_data is not None:
        pppoe = next((u for u in _latest_data.pppoe_users if u.username == onu.pppoe_username), None)

    teks_status = {"OK": "Normal", "WARNING": "Redaman perlu dipantau", "CRITICAL": "Redaman kritis",
                   "UNKNOWN": "Belum ada bacaan"}.get(onu.status, onu.status)
    lines = [
        f"👤 <b>{_nama_pelanggan(onu.pppoe_username) if onu.pppoe_username else '(tanpa PPPoE aktif)'}</b>",
        f"PON {onu.pon} · ONU {onu.onu_id} · {'🟢 online' if onu.online else '🔴 offline'}",
        f"{status_icon} {teks_status}: OLT-RX {onu.olt_rx_dbm if onu.olt_rx_dbm is not None else '-'} dBm · "
        f"ONU-RX {onu.onu_rx_dbm if onu.onu_rx_dbm is not None else '-'} dBm",
        f"{_esc(onu.model or '-')} · SN <code>{_esc(onu.serial_number or '-')}</code>",
    ]
    if onu.hardware_status != "OK":
        lines.append(f"⚠️ Hardware: {_esc('; '.join(onu.hardware_notes))}")
    if pppoe:
        lines.append(f"IP {pppoe.ip_address} · tersambung {_esc(pppoe.uptime)}")
        if pppoe.rx_mbps is not None:
            lines.append(f"Pemakaian sekarang: unduh {pppoe.rx_mbps} / unggah {pppoe.tx_mbps} Mbps"
                         + (f" (paket {_esc(pppoe.rate_limit_raw)})" if pppoe.rate_limit_raw else ""))
        elif pppoe.rate_limit_raw:
            lines.append(f"Paket: {_esc(pppoe.rate_limit_raw)}")
    return "\n".join(lines)


def _format_masalah_list() -> str:
    if _latest_data is None:
        return "Data belum tersedia."
    bermasalah = [o for o in _latest_data.onu_list if o.status in ("WARNING", "CRITICAL")]
    if not bermasalah:
        return "✅ Semua ONU normal, tidak ada redaman yang perlu dipantau atau kritis saat ini."
    bermasalah.sort(key=lambda o: (o.status != "CRITICAL", o.olt_rx_dbm or 0))
    lines = [f"📋 <b>{len(bermasalah)} ONU bermasalah:</b>"]
    for o in bermasalah:
        icon = "🔴" if o.status == "CRITICAL" else "🟡"
        nama = _nama_pelanggan(o.pppoe_username) if o.pppoe_username else f"PON {o.pon} ONU {o.onu_id}"
        lines.append(f"{icon} {nama}: OLT-RX {o.olt_rx_dbm} / ONU-RX {o.onu_rx_dbm if o.onu_rx_dbm is not None else '-'} dBm")
    return "\n".join(lines)


def _format_boncos_list() -> str:
    candidates = get_boncos_candidates()
    if not candidates:
        return f"Tidak ada kandidat upgrade dalam {CONFIG['BONCOS_LOOKBACK_DAYS']} hari terakhir (belum ada yang konsisten mendekati limit)."
    lines = [f"📈 <b>{len(candidates)} kandidat upgrade</b> (pemakaian ≥{int(CONFIG['BONCOS_RATIO_THRESHOLD']*100)}% dari limit, {CONFIG['BONCOS_LOOKBACK_DAYS']} hari terakhir):"]
    for b in candidates[:15]:
        tanda = " ⚠️(limit tidak terbaca, dibanding default)" if b["limit_is_fallback"] else ""
        lines.append(f"• {_nama_pelanggan(b['username'])}: rata² {b['avg_usage_mbps']} Mbps / limit {b['limit_mbps']} Mbps ({int(b['ratio']*100)}%){tanda}")
    return "\n".join(lines)


def _format_putus_list() -> str:
    candidates = get_frequent_disconnect_candidates()
    if not candidates:
        return (f"Tidak ada pelanggan yang tersambung ulang {CONFIG['SHORT_UPTIME_MIN_COUNT']}x atau lebih "
                f"dalam {CONFIG['PUTUS_LOOKBACK_DAYS']} hari terakhir.")
    lines = [
        f"🔁 <b>{len(candidates)} pelanggan sering sambung ulang</b> ({CONFIG['PUTUS_LOOKBACK_DAYS']} hari terakhir):",
    ]
    for p in candidates[:15]:
        lines.append(f"• {_nama_pelanggan(p['username'])}: {p['short_uptime_count']}x sambung ulang")
    lines.append("\n<i>Sambung ulang = internet terhenti beberapa detik (ONU restart / PPPoE dial ulang). "
                 "Sering tidak terasa pelanggan, tapi tanda ONU, adaptor, atau kabel mulai bermasalah.</i>")
    return "\n".join(lines)


_HELP_TEXT = (
    "Perintah yang tersedia:\n"
    "<code>/cek nama</code> — detail satu pelanggan\n"
    "<code>/masalah</code> — daftar ONU WARNING/CRITICAL saat ini\n"
    "<code>/boncos</code> — kandidat upgrade paket\n"
    "<code>/putus</code> — pelanggan yang sering putus-nyambung\n"
    "<code>/tiket</code> — tiket gangguan yang belum selesai\n"
    "<code>/id</code> — tampilkan chat ID (untuk chat owner)\n"
    "<code>/laporan</code> — laporan keuangan bulan lalu (hanya di chat owner)\n"
    "<code>/help</code> — tampilkan pesan ini"
)


def _handle_telegram_command(text: str) -> None:
    text = (text or "").strip()
    if not text.startswith("/"):
        return

    command, _, rest = text.partition(" ")
    command = command.lower().split("@")[0]     # "/cek@NamaBot" di grup

    if command in ("/help", "/start"):
        send_telegram_message(_HELP_TEXT)
        return

    if command == "/masalah":
        send_telegram_message(_format_masalah_list())
        return

    if command == "/boncos":
        send_telegram_message(_format_boncos_list())
        return

    if command == "/putus":
        send_telegram_message(_format_putus_list())
        return

    if command == "/tiket":
        send_telegram_message(_format_tiket_list())
        return

    if command == "/cek":
        query = rest.strip()
        if not query:
            send_telegram_message("Format: <code>/cek nama pelanggan</code>\nContoh: <code>/cek NUR AS</code>")
            return
        if _latest_data is None:
            send_telegram_message("Data belum tersedia, coba lagi beberapa saat.")
            return
        matches = find_onu_by_name(query)
        if not matches:
            send_telegram_message(f"Tidak ditemukan pelanggan dengan nama mengandung '{_esc(query)}'.")
            return
        if len(matches) > 1:
            daftar = "\n".join(f"- {_esc(m.pppoe_username)} (PON {m.pon} ONU {m.onu_id})" for m in matches)
            send_telegram_message(f"Ditemukan {len(matches)} pelanggan cocok, sebutkan lebih spesifik:\n{daftar}")
            return
        send_telegram_message(_format_onu_report(matches[0]))
        return

    send_telegram_message(f"Perintah '{_esc(command)}' tidak dikenal.\n\n{_HELP_TEXT}")


def _poll_telegram_updates_once() -> None:
    """Satu kali polling getUpdates (long-poll). Dipanggil dari thread terpisah
    (blocking request) supaya tidak menahan event loop utama."""
    global _telegram_offset, _telegram_first_poll

    if not CONFIG["TELEGRAM_ENABLED"]:
        return

    url = f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/getUpdates"
    params = {"timeout": 10}
    if _telegram_offset is not None:
        params["offset"] = _telegram_offset

    try:
        resp = requests.get(url, params=params, timeout=15)
        data = resp.json()
    except Exception as e:
        logger.warning(f"Gagal polling Telegram: {e}")
        return

    if not data.get("ok"):
        logger.warning(f"Telegram getUpdates gagal: {data}")
        return

    for update in data.get("result", []):
        _telegram_offset = update["update_id"] + 1

        if _telegram_first_poll:
            # Lewati backlog pesan lama dari sebelum script ini dijalankan,
            # supaya tidak "meledak" balas ulang perintah lama pas restart.
            continue

        message = update.get("message") or {}
        chat_id = str(message.get("chat", {}).get("id", ""))
        perintah = (message.get("text") or "").strip().split(" ")[0].lower().split("@")[0]
        if perintah == "/id":
            # Siapa pun boleh tahu chat ID-nya sendiri (dipakai untuk mengisi chat ID owner)
            kirim_telegram_ke(chat_id, f"Chat ID ini: <code>{_esc(chat_id)}</code>")
            continue
        if chat_id in _chat_owner():
            try:
                if _handle_perintah_owner(chat_id, message.get("text", "")):
                    continue
            except Exception as e:
                logger.error(f"Error saat proses perintah owner: {e}")
                continue
        if chat_id != str(CONFIG["TELEGRAM_CHAT_ID"]):
            continue  # abaikan chat lain — data pelanggan tidak boleh bocor ke chat lain

        try:
            _handle_telegram_command(message.get("text", ""))
        except Exception as e:
            logger.error(f"Error saat proses command Telegram: {e}")

    _telegram_first_poll = False


async def telegram_command_listener():
    """Loop independen dari background_monitor_loop — polling perintah masuk
    tanpa mengganggu siklus fetch data SNMP/MikroTik."""
    while True:
        try:
            await asyncio.to_thread(_poll_telegram_updates_once)
        except Exception as e:
            logger.error(f"Error tak terduga di telegram_command_listener: {e}")
        await asyncio.sleep(CONFIG["TELEGRAM_POLL_INTERVAL_SECONDS"])


# ============================================================
# 7. FASTAPI APP
# ============================================================

# /docs, /redoc, /openapi.json dimatikan: dashboard terbuka ke internet, peta API tidak perlu diumbar.
app = FastAPI(title="ISP Monitoring Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
# Kompresi gzip: halaman & data API (teks/JSON) jadi ±5x lebih kecil, terasa di sinyal HP pedesaan.
app.add_middleware(GZipMiddleware, minimum_size=1024)

# Dashboard dan API dilayani dari origin yang sama, jadi CORS tidak dibuka:
# dengan CORS "*" situs lain yang dibuka admin di browser bisa ikut memanggil
# API (mis. mengisolir pelanggan).


# ============================================================
# 7a. AKUN & SESI LOGIN
# ============================================================
# Akun disimpan di billing.db (tabel akun), password di-hash PBKDF2-SHA256.
# Login membuat sesi acak; yang disimpan di database hanya hash token-nya,
# jadi salinan database/backup tidak bisa dipakai untuk masuk.
# Cookie sesi: HttpOnly (tidak terbaca JavaScript), SameSite=Strict (tidak
# terkirim dari situs lain -> aman dari CSRF), Secure bila lewat HTTPS.

_COOKIE_SESI = "indeso_sesi"
_POLA_USERNAME = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
_PERAN = ("owner", "admin", "mitra", "reseller", "wilayah")
_PERAN_LOKASI = ("mitra", "reseller", "wilayah")   # akun yang diikat ke satu lokasi
_PERAN_PENUH = ("owner", "admin")     # akses seluruh dashboard

# Alamat yang boleh dibuka tanpa login, dan yang boleh dibuka akun mitra.
# Selain itu: tanpa login -> 401/ke halaman login, mitra -> 403.
_JALUR_PUBLIK = re.compile(r"^/(login|favicon\.ico|static/inter\.woff2|static/banner\.jpg|api/login|api/setup|api/setup-status|healthz"
                           r"|portal|api/portal/login|api/portal/daftar|static/qrcode\.js"
                           r"|syarat-ketentuan|kebijakan-privasi|kebijakan-pengembalian-dana|api/portal/info"
                           r"|hotspot/\d+/((login|alogin|status|logout|error)\.html|errors\.txt)|masuk|petugas|pelanggan"
                           r"|api/wa/webhook)$")       # webhook gateway WA: dijaga tanda tangan HMAC (indeso/wa.py)
_JALUR_MITRA = re.compile(r"^/(|api/me|api/logout|api/akun/saya/password|api/mitra/.*)$")
# Reseller (warung) voucher hotspot: hanya halaman jual vouchernya sendiri.
_JALUR_RESELLER = re.compile(r"^/(|api/me|api/logout|api/akun/saya/password|api/reseller/.*)$")
# Admin wilayah: hanya halaman wilayahnya (pelanggan satu lokasi + keuangan lokasi itu, lihat saja).
_JALUR_WILAYAH = re.compile(r"^/(|api/me|api/logout|api/akun/saya/password|api/wilayah/.*)$")


# Hash palsu untuk username yang tidak ada, supaya lama prosesnya sama
# (penyerang tidak bisa menebak username dari waktu respons).
_HASH_PALSU = _hash_password(secrets.token_hex(8))


def _cek_password_baru(pw: str) -> None:
    if len(pw) < 8:
        raise HTTPException(status_code=400, detail="Password minimal 8 karakter.")
    if len(pw) > 128:
        raise HTTPException(status_code=400, detail="Password maksimal 128 karakter.")


def init_akun_db() -> None:
    with db(polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS akun (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                peran TEXT NOT NULL,
                aktif INTEGER NOT NULL DEFAULT 1,
                dibuat TEXT NOT NULL,
                login_terakhir TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sesi (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                dibuat TEXT NOT NULL,
                terakhir_aktif TEXT NOT NULL,
                ip TEXT,
                perangkat TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sesi_user ON sesi(username)")
        # Akun mitra diikat ke satu lokasi: hanya melihat pelanggan, tiket, dan komisi lokasinya (data lama: lokasi 1).
        if "lokasi" not in [r[1] for r in conn.execute("PRAGMA table_info(akun)").fetchall()]:
            conn.execute("ALTER TABLE akun ADD COLUMN lokasi INTEGER")
        conn.execute("UPDATE akun SET lokasi = 1 WHERE peran = 'mitra' AND lokasi IS NULL")
        # Akun portal pelanggan: terpisah dari akun staf (tabel, sesi, dan cookie sendiri), jadi sesi
        # pelanggan tidak pernah bisa membuka API staf. status: menunggu (belum disetujui admin) / aktif / nonaktif.
        conn.execute("""
            CREATE TABLE IF NOT EXISTS portal_akun (
                login TEXT PRIMARY KEY COLLATE NOCASE,
                pelanggan TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'menunggu',
                no_hp TEXT,
                dibuat TEXT NOT NULL,
                disetujui TEXT,
                login_terakhir TEXT
            )
        """)
        # Akun dibuat admin (login = ID pelanggan): sandi_awal 6 angka acak per pelanggan, terlihat admin hanya
        # sampai pelanggan menggantinya (wajib_ganti = 1 -> portal meminta ganti sandi sebelum yang lain).
        kol_pa = [r[1] for r in conn.execute("PRAGMA table_info(portal_akun)").fetchall()]
        if "sandi_awal" not in kol_pa:
            conn.execute("ALTER TABLE portal_akun ADD COLUMN sandi_awal TEXT")
        if "wajib_ganti" not in kol_pa:
            conn.execute("ALTER TABLE portal_akun ADD COLUMN wajib_ganti INTEGER NOT NULL DEFAULT 0")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS portal_sesi (
                token_hash TEXT PRIMARY KEY,
                login TEXT NOT NULL,
                dibuat TEXT NOT NULL,
                terakhir_aktif TEXT NOT NULL
            )
        """)
        # Impor sekali dari .env (cara lama). Setelah tabel akun terisi, akun
        # dikelola dari menu Pengaturan dan isian akun di .env tidak dipakai lagi.
        if conn.execute("SELECT COUNT(*) FROM akun").fetchone()[0] == 0:
            def parse(teks):
                for item in (teks or "").split(","):
                    nama, _, pw = item.strip().partition(":")
                    if nama.strip() and pw:
                        yield nama.strip(), pw
            akun = {n: (pw, "mitra") for n, pw in parse(CONFIG["MITRA_USERS"])}
            akun.update({n: (pw, "admin") for n, pw in parse(CONFIG["DASHBOARD_USERS"])})
            if CONFIG["DASHBOARD_PASSWORD"]:
                akun[CONFIG["DASHBOARD_USER"]] = (CONFIG["DASHBOARD_PASSWORD"], "admin")
            if akun and not any(p == "admin" for _pw, p in akun.values()):
                logger.warning("Akun mitra di .env tidak diimpor karena belum ada akun admin.")
                akun = {}
            sekarang = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for nama, (pw, peran) in akun.items():
                conn.execute(
                    "INSERT INTO akun (username, password_hash, peran, dibuat) VALUES (?,?,?,?)",
                    (nama, _hash_password(pw), peran, sekarang),
                )
            if akun:
                logger.warning(f"{len(akun)} akun diimpor dari .env: {', '.join(sorted(akun))}. "
                               "Selanjutnya kelola akun dari menu Pengaturan; boleh hapus isian akun di .env.")
        conn.commit()


def _jumlah_akun() -> int:
    with db(polos=True) as conn:
        return conn.execute("SELECT COUNT(*) FROM akun").fetchone()[0]


def _ambil_sesi(token: str) -> Optional[tuple[str, str]]:
    """Kembalikan (username, peran) untuk token sesi yang masih berlaku."""
    if not token:
        return None
    sekarang = datetime.now()
    th = _hash_token(token)
    with db(polos=True) as conn:
        r = conn.execute(
            "SELECT s.username, s.dibuat, s.terakhir_aktif, a.peran FROM sesi s "
            "JOIN akun a ON a.username = s.username WHERE s.token_hash = ? AND a.aktif = 1",
            (th,),
        ).fetchone()
        if not r:
            return None
        username, dibuat, terakhir, peran = r
        if (sekarang - datetime.fromisoformat(terakhir) > timedelta(hours=CONFIG["SESI_IDLE_JAM"])
                or sekarang - datetime.fromisoformat(dibuat) > timedelta(days=CONFIG["SESI_MAKS_HARI"])):
            conn.execute("DELETE FROM sesi WHERE token_hash = ?", (th,))
            conn.commit()
            return None
        # Perbarui waktu aktif paling sering sekali per menit, supaya tidak menulis tiap request.
        if sekarang - datetime.fromisoformat(terakhir) > timedelta(minutes=1):
            conn.execute("UPDATE sesi SET terakhir_aktif = ? WHERE token_hash = ?",
                         (sekarang.isoformat(timespec="seconds"), th))
            conn.commit()
        return username, peran


def _cabut_sesi(username: str, kecuali_token: Optional[str] = None) -> int:
    with db(polos=True) as conn:
        if kecuali_token:
            n = conn.execute("DELETE FROM sesi WHERE username = ? AND token_hash != ?",
                             (username, _hash_token(kecuali_token))).rowcount
        else:
            n = conn.execute("DELETE FROM sesi WHERE username = ?", (username,)).rowcount
        conn.commit()
        return n


def _ip(request: Request) -> str:
    return request.client.host if request.client else "-"


# --- Pembatas percobaan login (di memori): 5 gagal per IP atau 10 gagal per
# username dalam 15 menit -> dikunci 15 menit sejak gagal terakhir. ---
_gagal_login: dict[str, list[datetime]] = {}
_BATAS_GAGAL = {"ip": 5, "user": 10}
_JENDELA_GAGAL = timedelta(minutes=15)


def _terkunci(kunci: str, batas: int, sekarang: datetime) -> Optional[int]:
    daftar = [t for t in _gagal_login.get(kunci, []) if sekarang - t < _JENDELA_GAGAL]
    _gagal_login[kunci] = daftar
    if len(daftar) >= batas:
        return int((_JENDELA_GAGAL - (sekarang - daftar[-1])).total_seconds() // 60) + 1
    return None


def _catat_gagal(kunci: str, sekarang: datetime) -> None:
    # Bersihkan catatan kedaluwarsa supaya penyerang yang berganti-ganti IP/username
    # tidak bisa membuat memori server membengkak.
    if len(_gagal_login) > 5000:
        for k in [k for k, v in _gagal_login.items() if not v or sekarang - v[-1] >= _JENDELA_GAGAL]:
            _gagal_login.pop(k, None)
    _gagal_login.setdefault(kunci, []).append(sekarang)


_HEADER_KEAMANAN = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'"
    ),
}


def _asal_sah(request: Request) -> bool:
    """Tolak request pengubah data yang datang dari situs lain (lapisan kedua
    selain SameSite=Strict). Tanpa header Origin/Referer (mis. curl) dibiarkan."""
    asal = request.headers.get("origin") or request.headers.get("referer")
    if not asal:
        return True
    host = request.headers.get("host", "")
    return re.sub(r"^https?://", "", asal).split("/")[0] == host


@app.middleware("http")
async def wajib_login(request: Request, call_next):
    """Semua halaman dan API wajib login, kecuali halaman login itu sendiri.
    request.state.user / peran dipakai endpoint dan log aktivitas."""
    jalur = request.url.path
    request.state.user = None
    request.state.peran = None
    request.state.token = request.cookies.get(_COOKIE_SESI, "")

    if request.method not in ("GET", "HEAD", "OPTIONS") and not _asal_sah(request):
        return JSONResponse({"detail": "Permintaan ditolak (asal tidak sah)."}, status_code=403)

    if jalur.startswith("/api/portal/") and not _JALUR_PUBLIK.match(jalur):
        # Portal pelanggan: hanya sesi portal (cookie sendiri) yang berlaku di sini, dan sesi portal tidak
        # berlaku di jalur lain mana pun.
        akun = await asyncio.to_thread(_ambil_sesi_portal, request.cookies.get(_COOKIE_PORTAL, ""))
        if akun is None:
            return JSONResponse({"detail": "Sesi berakhir, silakan masuk lagi."}, status_code=401)
        request.state.portal = akun
        request.state.user = "portal:" + akun["login"]
        if akun.get("wajib_ganti") and jalur not in ("/api/portal/password", "/api/portal/logout"):
            return JSONResponse({"detail": "Ganti sandi awal dulu sebelum memakai portal.", "wajib_ganti": True},
                                status_code=403)
    elif not _JALUR_PUBLIK.match(jalur):
        sesi = await asyncio.to_thread(_ambil_sesi, request.state.token)
        if sesi is None and jalur == "/" and request.method in ("GET", "HEAD"):
            # Pengunjung (calon pelanggan, pemeriksa payment gateway) melihat beranda publik; staf yang
            # sudah masuk melihat dashboard seperti biasa.
            return _respons_publik(await asyncio.to_thread(_halaman_beranda))
        if sesi is None:
            if jalur.startswith("/api/"):
                return JSONResponse({"detail": "Sesi berakhir, silakan login lagi."}, status_code=401)
            return RedirectResponse("/login", status_code=303)
        request.state.user, request.state.peran = sesi
        if request.state.peran == "reseller" and not _JALUR_RESELLER.match(jalur):
            if jalur.startswith("/api/"):
                return JSONResponse({"detail": "Akun reseller hanya untuk menjual voucher hotspot."}, status_code=403)
            return RedirectResponse("/", status_code=303)
        if request.state.peran == "wilayah" and not _JALUR_WILAYAH.match(jalur):
            if jalur.startswith("/api/"):
                return JSONResponse({"detail": "Akun admin wilayah hanya untuk data wilayahnya."}, status_code=403)
            return RedirectResponse("/", status_code=303)
        if request.state.peran == "mitra" and not _JALUR_MITRA.match(jalur):
            if jalur.startswith("/api/"):
                return JSONResponse({"detail": "Akun mitra tidak punya akses ke fitur ini."}, status_code=403)
            return RedirectResponse("/", status_code=303)

    response = await call_next(request)
    for k, v in _HEADER_KEAMANAN.items():
        response.headers.setdefault(k, v)
    if jalur.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def _lokasi_mitra(request: Request) -> int:
    with db(polos=True) as conn:
        r = conn.execute("SELECT lokasi FROM akun WHERE username = ?", (request.state.user,)).fetchone()
    return (r[0] if r else None) or 1


def _wajib_admin(request: Request) -> None:
    if request.state.peran not in _PERAN_PENUH:
        raise HTTPException(status_code=403, detail="Khusus admin.")


def _pasang_cookie(response: Response, request: Request, token: str) -> None:
    https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    response.set_cookie(
        _COOKIE_SESI, token, httponly=True, samesite="strict", secure=https,
        max_age=CONFIG["SESI_MAKS_HARI"] * 86400, path="/",
    )


def _buat_sesi(username: str, request: Request) -> str:
    token = secrets.token_urlsafe(32)
    sekarang = datetime.now().isoformat(timespec="seconds")
    with db(polos=True) as conn:
        # Bersihkan sesi kedaluwarsa sekalian
        batas_idle = (datetime.now() - timedelta(hours=CONFIG["SESI_IDLE_JAM"])).isoformat(timespec="seconds")
        conn.execute("DELETE FROM sesi WHERE terakhir_aktif < ?", (batas_idle,))
        conn.execute(
            "INSERT INTO sesi (token_hash, username, dibuat, terakhir_aktif, ip, perangkat) VALUES (?,?,?,?,?,?)",
            (_hash_token(token), username, sekarang, sekarang, _ip(request),
             (request.headers.get("user-agent") or "")[:200]),
        )
        conn.execute("UPDATE akun SET login_terakhir = ? WHERE username = ?",
                     (sekarang.replace("T", " "), username))
        conn.commit()
    return token


class LoginIn(BaseModel):
    username: str
    password: str


@app.get("/masuk", include_in_schema=False)
@app.get("/petugas", include_in_schema=False)
def alamat_masuk_petugas():
    """Alamat pendek yang mudah diingat (satu pintu masuk untuk semua akun)."""
    return RedirectResponse("/login", status_code=302)


@app.get("/pelanggan", include_in_schema=False)
def alamat_masuk_pelanggan():
    return RedirectResponse("/login", status_code=302)


@app.get("/login")
async def halaman_login(request: Request):
    # Sudah masuk? Langsung ke halamannya (staf -> dashboard sesuai peran, pelanggan -> portal).
    if await asyncio.to_thread(_ambil_sesi, request.cookies.get(_COOKIE_SESI, "")):
        return RedirectResponse("/", status_code=303)
    if await asyncio.to_thread(_ambil_sesi_portal, request.cookies.get(_COOKIE_PORTAL, "")):
        return RedirectResponse("/portal", status_code=303)
    return FileResponse(os.path.join(BASE_DIR, "login.html"), headers={"Cache-Control": "no-cache"})


@app.get("/static/qrcode.js", include_in_schema=False)
def qrcode_js():
    """Pembuat kode QR (qrcode-generator, Kazuhiko Arase, lisensi MIT) untuk kartu & jual voucher hotspot."""
    return FileResponse(os.path.join(BASE_DIR, "static", "qrcode.js"), media_type="text/javascript",
                        headers={"Cache-Control": "public, max-age=86400"})


@app.get("/static/banner.jpg", include_in_schema=False)
def banner_jpg():
    """Foto banner dashboard: berkas terpisah supaya disimpan browser (dulu tertanam 220 KB di setiap halaman)."""
    return FileResponse(os.path.join(BASE_DIR, "static", "banner.jpg"), media_type="image/jpeg",
                        headers={"Cache-Control": "public, max-age=2592000"})


@app.get("/static/inter.woff2", include_in_schema=False)
def font_inter():
    """Font Inter (SIL OFL) disajikan sendiri: CSP hanya mengizinkan sumber 'self'."""
    return FileResponse(os.path.join(BASE_DIR, "static", "inter.woff2"), media_type="font/woff2",
                        headers={"Cache-Control": "public, max-age=2592000"})


@app.get("/api/setup-status")
def setup_status():
    return {"perlu_setup": _jumlah_akun() == 0}


@app.post("/api/setup")
def setup_admin_pertama(d: LoginIn, request: Request):
    """Hanya bisa dipakai selama belum ada akun sama sekali (instalasi baru)."""
    username = d.username.strip()
    if not _POLA_USERNAME.match(username):
        raise HTTPException(status_code=400, detail="Username 3-32 karakter: huruf, angka, titik, minus, garis bawah.")
    _cek_password_baru(d.password)
    with db(polos=True) as conn:
        conn.execute("BEGIN IMMEDIATE")   # cegah dua setup bersamaan
        if conn.execute("SELECT COUNT(*) FROM akun").fetchone()[0] > 0:
            conn.rollback()
            raise HTTPException(status_code=409, detail="Akun admin sudah dibuat. Silakan login.")
        conn.execute("INSERT INTO akun (username, password_hash, peran, dibuat) VALUES (?,?,?,?)",
                     (username, _hash_password(d.password), "owner", datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    catat_aktivitas(username, "akun_tambah", f"owner pertama dibuat dari {_ip(request)}")
    token = _buat_sesi(username, request)
    resp = JSONResponse({"ok": True, "peran": "owner"})
    _pasang_cookie(resp, request, token)
    return resp


@app.post("/api/login")
def login(d: LoginIn, request: Request):
    """SATU PINTU MASUK untuk semua akun. Dicoba akun staf dulu (owner/admin/mitra/reseller/admin wilayah); bila
    bukan, akun Portal Pelanggan (username atau ID pelanggan). Jawaban menyebut `arah` tujuan setelah masuk."""
    username = d.username.strip()
    sekarang = datetime.now()
    ip = _ip(request)
    login_portal = _login_portal_baku(username)
    for kunci, batas in ((f"ip:{ip}", _BATAS_GAGAL["ip"]), (f"user:{username.lower()}", _BATAS_GAGAL["user"]),
                         (f"portal-user:{login_portal.lower()}", _BATAS_GAGAL["user"])):
        menit = _terkunci(kunci, batas, sekarang)
        if menit:
            raise HTTPException(status_code=429, detail=f"Terlalu banyak percobaan gagal. Coba lagi dalam {menit} menit.")
    with db(polos=True) as conn:
        r = conn.execute("SELECT username, password_hash, peran, aktif FROM akun WHERE username = ?",
                         (username,)).fetchone()
    ok = _cek_password(d.password, r[1] if r else _HASH_PALSU) and r is not None
    if ok and not r[3]:
        _catat_gagal(f"ip:{ip}", sekarang)
        _catat_gagal(f"user:{username.lower()}", sekarang)
        catat_aktivitas(username[:32] or "-", "login_gagal", f"dari {ip} (akun nonaktif)")
        raise HTTPException(status_code=401, detail="Akun ini sedang dinonaktifkan. Hubungi admin.")
    if not ok:
        # Bukan akun staf: coba akun Portal Pelanggan.
        rp = _cek_akun_portal(login_portal, d.password)
        if rp is not None:
            _gagal_login.pop(f"portal-user:{login_portal.lower()}", None)
            return _buka_sesi_portal(rp, request, sekarang)
        _catat_gagal(f"ip:{ip}", sekarang)
        _catat_gagal(f"user:{username.lower()}", sekarang)
        _catat_gagal(f"portal-user:{login_portal.lower()}", sekarang)
        catat_aktivitas(username[:32] or "-", "login_gagal", f"dari {ip}")
        raise HTTPException(status_code=401, detail="Username atau password salah.")
    _gagal_login.pop(f"user:{username.lower()}", None)
    if not (r[1] or "").startswith(f"pbkdf2_sha256${_PBKDF2_ITERASI}$"):
        # Password tersimpan dengan iterasi lama: simpan ulang dengan iterasi sekarang.
        with db(polos=True) as conn:
            conn.execute("UPDATE akun SET password_hash=? WHERE username=?", (_hash_password(d.password), r[0]))
            conn.commit()
    token = _buat_sesi(r[0], request)
    catat_aktivitas(r[0], "login", f"dari {ip}")
    resp = JSONResponse({"ok": True, "peran": r[2], "jenis": "petugas", "arah": "/"})
    _pasang_cookie(resp, request, token)
    return resp


@app.post("/api/logout")
def logout(request: Request):
    with db(polos=True) as conn:
        conn.execute("DELETE FROM sesi WHERE token_hash = ?", (_hash_token(request.state.token),))
        conn.commit()
    catat_aktivitas(request.state.user, "logout", f"dari {_ip(request)}")
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_COOKIE_SESI, path="/")
    return resp


@app.get("/api/me")
def akun_saya(request: Request):
    return {"username": request.state.user, "peran": request.state.peran}


class GantiPasswordIn(BaseModel):
    lama: str
    baru: str


@app.post("/api/akun/saya/password")
def ganti_password_saya(d: GantiPasswordIn, request: Request):
    _cek_password_baru(d.baru)
    with db(polos=True) as conn:
        r = conn.execute("SELECT password_hash FROM akun WHERE username = ?", (request.state.user,)).fetchone()
        if not r or not _cek_password(d.lama, r[0]):
            raise HTTPException(status_code=400, detail="Password lama salah.")
        conn.execute("UPDATE akun SET password_hash = ? WHERE username = ?",
                     (_hash_password(d.baru), request.state.user))
        conn.commit()
    n = _cabut_sesi(request.state.user, kecuali_token=request.state.token)
    catat_aktivitas(request.state.user, "akun_password", f"ganti password sendiri, {n} sesi lain dicabut")
    return {"ok": True, "sesi_lain_dicabut": n}


# --- Kelola akun (khusus admin) ---

class AkunIn(BaseModel):
    username: str
    password: str
    peran: str = "admin"
    lokasi: Optional[int] = None       # wajib berarti untuk mitra; bawaan lokasi 1


class AkunUbahIn(BaseModel):
    peran: Optional[str] = None
    aktif: Optional[bool] = None
    lokasi: Optional[int] = None


class ResetPasswordIn(BaseModel):
    baru: str


def _cek_hak_owner(conn, request: Request, peran_lama: Optional[str], peran_baru: Optional[str]) -> None:
    """Peran owner hanya boleh diberikan/dicabut oleh owner. Selama belum ada
    owner sama sekali, admin boleh menetapkan owner pertama."""
    if "owner" not in (peran_lama, peran_baru) or peran_lama == peran_baru:
        return
    ada_owner = conn.execute("SELECT 1 FROM akun WHERE peran='owner' AND aktif=1 LIMIT 1").fetchone()
    if request.state.peran != "owner" and ada_owner:
        raise HTTPException(status_code=403, detail="Hanya owner yang bisa memberi atau mencabut peran owner.")


def _jaga_akun_owner(conn, request: Request, username: str) -> None:
    """Admin tidak boleh mengutak-atik akun owner (reset password, keluarkan, hapus)."""
    r = conn.execute("SELECT peran FROM akun WHERE username = ?", (username,)).fetchone()
    if r and r[0] == "owner" and request.state.peran != "owner" and username != request.state.user:
        raise HTTPException(status_code=403, detail="Akun owner hanya bisa diubah oleh owner.")


def _tanggungan_akun(conn, username: str) -> Optional[str]:
    """Alasan akun ini belum boleh dihapus/dipindah lokasi: masih memegang kas wilayah, atau (reseller) masih punya
    stok voucher / uang voucher yang belum disetor. None = aman."""
    try:
        lok = conn.execute("SELECT nama FROM lokasi WHERE pj_kas = ?", (username,)).fetchone()
    except sqlite3.OperationalError:
        lok = None
    if lok:
        return f"Akun ini admin wilayah (pemegang kas) {lok[0]}. Ganti dulu admin wilayahnya di Pelanggan → Lokasi."
    try:
        v = conn.execute("SELECT SUM(status IN ('stok','menunggu')), SUM(status = 'terjual' AND setoran_id IS NULL) "
                         "FROM hs_voucher WHERE reseller = ?", (username,)).fetchone()
    except sqlite3.OperationalError:
        v = None
    if v and (v[0] or v[1]):
        return (f"Reseller ini masih memegang {v[0] or 0} voucher stok dan {v[1] or 0} voucher terjual yang belum disetor. "
                "Terima setorannya dan tarik sisa voucher dulu di menu Hotspot.")
    return None


def _admin_aktif_lain(conn, username: str) -> int:
    return conn.execute(
        "SELECT COUNT(*) FROM akun WHERE peran IN ('owner','admin') AND aktif=1 AND username != ?", (username,)
    ).fetchone()[0]


@app.get("/api/akun")
def list_akun(request: Request):
    _wajib_admin(request)
    batas = (datetime.now() - timedelta(hours=CONFIG["SESI_IDLE_JAM"])).isoformat(timespec="seconds")
    with db() as conn:
        rows = conn.execute(
            "SELECT a.username, a.peran, a.aktif, a.dibuat, a.login_terakhir, a.lokasi, "
            "(SELECT COUNT(*) FROM sesi s WHERE s.username = a.username AND s.terakhir_aktif >= ?) AS sesi_aktif "
            "FROM akun a ORDER BY a.peran, a.username COLLATE NOCASE", (batas,)
        ).fetchall()
    return {"saya": request.state.user, "akun": [dict(r) for r in rows]}


@app.post("/api/akun")
def tambah_akun(d: AkunIn, request: Request):
    _wajib_admin(request)
    username = d.username.strip()
    if not _POLA_USERNAME.match(username):
        raise HTTPException(status_code=400, detail="Username 3-32 karakter: huruf, angka, titik, minus, garis bawah.")
    if d.peran not in _PERAN:
        raise HTTPException(status_code=400, detail="Peran harus owner, admin, mitra, reseller, atau wilayah.")
    _cek_password_baru(d.password)
    with db() as conn:
        if conn.execute("SELECT 1 FROM portal_akun WHERE login = ?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="Username sudah dipakai akun Portal Pelanggan.")
        _cek_hak_owner(conn, request, None, d.peran)
        lokasi = _cek_lokasi(conn, d.lokasi or 1) if d.peran in _PERAN_LOKASI else None
        try:
            conn.execute("INSERT INTO akun (username, password_hash, peran, dibuat, lokasi) VALUES (?,?,?,?,?)",
                         (username, _hash_password(d.password), d.peran, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), lokasi))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Username sudah dipakai.")
        conn.commit()
    catat_aktivitas(request.state.user, "akun_tambah", f"{username} ({d.peran}" + (f", lokasi {lokasi})" if lokasi else ")"))
    return {"ok": True}


@app.put("/api/akun/{username}")
def ubah_akun(username: str, d: AkunUbahIn, request: Request):
    _wajib_admin(request)
    if d.peran is not None and d.peran not in _PERAN:
        raise HTTPException(status_code=400, detail="Peran harus owner, admin, mitra, reseller, atau wilayah.")
    with db() as conn:
        r = conn.execute("SELECT peran, aktif, lokasi FROM akun WHERE username = ?", (username,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Akun tidak ditemukan.")
        peran = d.peran if d.peran is not None else r["peran"]
        lokasi = ((_cek_lokasi(conn, d.lokasi) if d.lokasi is not None else (r["lokasi"] or 1))
                  if peran in _PERAN_LOKASI else None)
        aktif = int(d.aktif) if d.aktif is not None else r["aktif"]
        _cek_hak_owner(conn, request, r["peran"], peran)
        if r["peran"] == "owner" and request.state.peran != "owner":
            raise HTTPException(status_code=403, detail="Akun owner hanya bisa diubah oleh owner.")
        if username == request.state.user and (peran not in _PERAN_PENUH or not aktif):
            raise HTTPException(status_code=400, detail="Tidak bisa menonaktifkan akun sendiri atau menjadikannya mitra.")
        if (r["peran"] in _PERAN_PENUH and r["aktif"] and (peran not in _PERAN_PENUH or not aktif)
                and _admin_aktif_lain(conn, username) == 0):
            raise HTTPException(status_code=400, detail="Harus ada minimal satu admin aktif.")
        if (peran != r["peran"] or (lokasi or 1) != (r["lokasi"] or 1)) and (alasan := _tanggungan_akun(conn, username)):
            raise HTTPException(status_code=400, detail=alasan)
        conn.execute("UPDATE akun SET peran = ?, aktif = ?, lokasi = ? WHERE username = ?", (peran, aktif, lokasi, username))
        conn.commit()
    ubah = []
    if peran != r["peran"]:
        ubah.append(f"peran {r['peran']} → {peran}")
    if aktif != r["aktif"]:
        ubah.append("diaktifkan" if aktif else "dinonaktifkan")
    if peran in _PERAN_LOKASI and lokasi != r["lokasi"]:
        ubah.append(f"lokasi {r['lokasi'] or '-'} → {lokasi}")
    if ubah:
        # Perubahan hak akses langsung berlaku: paksa login ulang.
        _cabut_sesi(username)
        catat_aktivitas(request.state.user, "akun_ubah", f"{username}: " + ", ".join(ubah))
    return {"ok": True}


@app.post("/api/akun/{username}/password")
def reset_password_akun(username: str, d: ResetPasswordIn, request: Request):
    _wajib_admin(request)
    _cek_password_baru(d.baru)
    with db() as conn:
        _jaga_akun_owner(conn, request, username)
        n = conn.execute("UPDATE akun SET password_hash = ? WHERE username = ?",
                         (_hash_password(d.baru), username)).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Akun tidak ditemukan.")
    _cabut_sesi(username, kecuali_token=request.state.token if username == request.state.user else None)
    catat_aktivitas(request.state.user, "akun_password", f"reset password {username}")
    return {"ok": True}


@app.post("/api/akun/{username}/logout")
def cabut_sesi_akun(username: str, request: Request):
    _wajib_admin(request)
    with db() as conn:
        _jaga_akun_owner(conn, request, username)
    n = _cabut_sesi(username, kecuali_token=request.state.token if username == request.state.user else None)
    catat_aktivitas(request.state.user, "akun_cabut_sesi", f"{username}: {n} sesi")
    return {"ok": True, "dicabut": n}


@app.delete("/api/akun/{username}")
def hapus_akun(username: str, request: Request):
    _wajib_admin(request)
    if username == request.state.user:
        raise HTTPException(status_code=400, detail="Tidak bisa menghapus akun sendiri.")
    with db() as conn:
        r = conn.execute("SELECT peran, aktif FROM akun WHERE username = ?", (username,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Akun tidak ditemukan.")
        _jaga_akun_owner(conn, request, username)
        if r["peran"] in _PERAN_PENUH and r["aktif"] and _admin_aktif_lain(conn, username) == 0:
            raise HTTPException(status_code=400, detail="Harus ada minimal satu admin aktif.")
        if alasan := _tanggungan_akun(conn, username):
            raise HTTPException(status_code=400, detail=alasan)
        conn.execute("DELETE FROM akun WHERE username = ?", (username,))
        conn.execute("DELETE FROM sesi WHERE username = ?", (username,))
        conn.commit()
    catat_aktivitas(request.state.user, "akun_hapus", f"{username} ({r['peran']})")
    return {"ok": True}


_background_tasks: list[asyncio.Task] = []


def siapkan_database() -> None:
    """SATU tempat untuk menyiapkan struktur semua database saat INDESO menyala: tabel dibuat dan kolom baru
    ditambahkan bila belum ada; data yang sudah ada tidak diubah. Urutan penting (mis. keuangan sebelum hotspot,
    karena hotspot menambah kategori kas). Fungsi _siapkan_* yang masih dipanggil di dalam fitur tidak lagi
    mengulang pekerjaan ini (lihat _skema_sekali).
    Berkas: isp_history.db = riwayat ONU/trafik, event, catatan ONU baru; billing.db = semua data usaha."""
    for f in (init_history_db, init_event_db, init_billing_db, init_akun_db, init_keuangan_db, init_nota_db,
              init_tiket_db):
        f()
    with db() as conn:
        # Hanya struktur tabel; data awal fitur (bulan mulai kas wilayah, kategori Hotspot) tetap dibuat saat fiturnya
        # pertama kali dipakai, seperti sebelumnya.
        for f in (_siapkan_gudang, _siapkan_kunci_komisi, _skema_kas_wilayah, _siapkan_material, _skema_hotspot,
                  _siapkan_qris, _skema_pemasangan, _skema_redeem, _skema_wa):
            f(conn)
    _siapkan_tabel_isolir()


@app.on_event("startup")
async def on_startup():
    await asyncio.to_thread(siapkan_database)
    await asyncio.to_thread(_muat_pengaturan)
    logger.info(
        f"Target: MikroTik {CONFIG['MIKROTIK_HOST']}:{CONFIG['MIKROTIK_PORT']}, "
        f"OLT SNMP v{CONFIG['OLT_SNMP_VERSION']} {CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']}"
    )
    if await asyncio.to_thread(_jumlah_akun) == 0:
        logger.warning("Belum ada akun. Buka dashboard di browser untuk membuat akun admin pertama.")
    # Simpan referensinya: task tanpa referensi bisa dibersihkan garbage collector.
    _background_tasks.extend([
        asyncio.create_task(background_monitor_loop()),
        asyncio.create_task(telegram_command_listener()),
        asyncio.create_task(history_logger_loop()),
        asyncio.create_task(daily_report_loop()),
        asyncio.create_task(upstream_loop()),
        asyncio.create_task(bw_loop()),
        asyncio.create_task(wa_loop()),
        asyncio.create_task(link_loop()),
    ])
    logger.info("Semua background task dimulai: monitor, telegram listener, history logger, daily report.")


@app.get("/")
async def serve_dashboard(request: Request):
    # no-cache: browser selalu cek ulang ke server, jadi update index.html langsung terpakai
    halaman = {"mitra": "mitra.html", "reseller": "reseller.html", "wilayah": "wilayah.html"}.get(request.state.peran,
                                                                                                "index.html")
    return FileResponse(os.path.join(BASE_DIR, halaman), headers={"Cache-Control": "no-cache"})

def _salin(model, **perubahan):
    """Salin objek Pydantic dengan nilai baru (jalan di Pydantic v1 maupun v2)."""
    if hasattr(model, "model_copy"):
        return model.model_copy(update=perubahan)
    return model.copy(update=perubahan)


def _perkaya_pelanggan(data: DashboardData) -> DashboardData:
    with db() as conn:
        rows = conn.execute(
            f"SELECT p.username, p.nama, p.status, COALESCE(p.koneksi, 'pppoe') AS koneksi, {_SQL_DIPANTAU} AS dipantau, "
            "k.nama AS paket, k.kecepatan_mbps FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id"
        ).fetchall()
    info = {r["username"]: r for r in rows}
    users = []
    for u in data.pppoe_users:
        r = info.get(u.username)
        if r:
            u = _salin(u, nama=r["nama"], paket=r["paket"], kecepatan_paket=r["kecepatan_mbps"])
        users.append(u)
    aktif = [r for r in rows if r["status"] == "aktif"]
    online = {u.username for u in data.pppoe_users}
    return _salin(
        data, pppoe_users=users,
        pelanggan_pppoe=sum(1 for r in aktif if r["dipantau"]),
        pelanggan_online=sum(1 for r in aktif if r["dipantau"] and r["username"] in online),
        pelanggan_ap=sum(1 for r in aktif if r["koneksi"] == "ap"),
        pelanggan_lain=sum(1 for r in aktif if not r["dipantau"] and r["koneksi"] != "ap"),
        sesi_tak_terdaftar=sum(1 for u in online if u not in info))

@app.get("/api/status", response_model=DashboardData)
async def get_status():
    if _latest_data is None:
        pppoe_users, mikrotik_error = await asyncio.to_thread(fetch_pppoe_active)
        onu_list = await fetch_all_onu()
        _attach_pppoe_username(onu_list, pppoe_users)
        data = _build_dashboard(pppoe_users, mikrotik_error, onu_list)
    else:
        data = _latest_data
    return await asyncio.to_thread(_perkaya_pelanggan, data)



# ------------------------------------------------------------
# API Alert & Event
# ------------------------------------------------------------

_URUT_TINGKAT = {"kritis": 0, "peringatan": 1, "info": 2}


@app.get("/api/alert")
def get_alert_aktif():
    """Masalah yang SEDANG terjadi (dihitung dari kondisi terkini), beda dengan
    /api/event yang berisi riwayat kejadian."""
    data = _latest_data
    alert = []
    sekarang = datetime.now()
    if data is not None:
        if not data.mikrotik_online:
            alert.append({"tingkat": "kritis", "sumber": "mikrotik", "judul": "MikroTik tidak terhubung",
                          "detail": data.mikrotik_error or "", "pelanggan": None, "sejak": None})
        if not data.olt_online:
            alert.append({"tingkat": "kritis", "sumber": "olt", "judul": "OLT tidak merespons SNMP",
                          "detail": f"{CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']}", "pelanggan": None, "sejak": None})
        for o in data.onu_list:
            lokasi = f"PON {o.pon} / ONU {o.onu_id}"
            if o.online and o.status in ("CRITICAL", "WARNING"):
                alert.append({"tingkat": "kritis" if o.status == "CRITICAL" else "peringatan", "sumber": "olt",
                              "judul": "Redaman kritis" if o.status == "CRITICAL" else "Redaman mendekati batas",
                              "detail": f"{lokasi} · OLT-RX {o.olt_rx_dbm} / ONU-RX "
                                        f"{'-' if o.onu_rx_dbm is None else o.onu_rx_dbm} dBm",
                              "pelanggan": o.pppoe_username, "sejak": None})
            if o.online and o.hardware_status == "PERLU_CEK":
                alert.append({"tingkat": "peringatan", "sumber": "olt", "judul": "Hardware ONT perlu dicek",
                              "detail": f"{lokasi} · " + "; ".join(o.hardware_notes),
                              "pelanggan": o.pppoe_username, "sejak": None})
    # Pelanggan yang sedang putus (sudah lewat masa tunggu)
    nama = {}
    try:
        nama = {u: d.get("nama") for u, d in _data_pelanggan().items()}
    except Exception:
        pass
    for u, st in list(_putus_aktif.items()):
        if st.get("alert"):
            menit = round((sekarang - st["mulai"]).total_seconds() / 60)
            alert.append({"tingkat": "peringatan", "sumber": "mikrotik", "judul": "Pelanggan putus",
                          "detail": (f"{nama.get(u) or u} · " if nama.get(u) else "")
                          + ("sejak sebelum pemantauan dimulai" if st.get("awal") else f"±{menit} menit"),
                          "pelanggan": u, "sejak": st["mulai"].strftime("%Y-%m-%d %H:%M:%S")})
    res = _mikrotik_resource
    if res and sekarang - res.get("waktu", sekarang) < timedelta(minutes=10):
        if res.get("cpu", 0) >= CONFIG["MIKROTIK_CPU_PERINGATAN"]:
            alert.append({"tingkat": "peringatan", "sumber": "mikrotik", "judul": "CPU MikroTik tinggi",
                          "detail": f"CPU {res['cpu']}%", "pelanggan": None, "sejak": None})
        if (res.get("memori_persen") or 0) >= 90:
            alert.append({"tingkat": "peringatan", "sumber": "mikrotik", "judul": "Memori MikroTik hampir penuh",
                          "detail": f"Terpakai {res['memori_persen']}%", "pelanggan": None, "sejak": None})
    # Percobaan login gagal ke MikroTik dalam 1 jam terakhir
    with db("riwayat", polos=True) as conn:
        n, terakhir = conn.execute(
            "SELECT COUNT(*), MAX(waktu) FROM event WHERE kategori='keamanan' AND waktu >= ?",
            ((sekarang - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),),
        ).fetchone()
    if n:
        alert.append({"tingkat": "kritis", "sumber": "mikrotik", "judul": "Login gagal ke MikroTik",
                      "detail": f"{n}x dalam 1 jam terakhir, terakhir {terakhir[11:16]}. Cek Riwayat untuk asal IP.",
                      "pelanggan": None, "sejak": terakhir})
    alert.sort(key=lambda a: (_URUT_TINGKAT[a["tingkat"]], a["judul"], a["pelanggan"] or ""))
    return {
        "ringkasan": {"kritis": sum(a["tingkat"] == "kritis" for a in alert),
                      "peringatan": sum(a["tingkat"] == "peringatan" for a in alert)},
        "mikrotik": {k: v for k, v in res.items() if k != "waktu"} if res else None,
        "alert": alert,
    }


@app.get("/api/event")
def get_event(jam: int = 24, sumber: str = "", tingkat: str = "", cari: str = "", limit: int = 300):
    jam = max(1, min(jam, 24 * 90))
    limit = max(1, min(limit, 1000))
    sql = "SELECT waktu, sumber, tingkat, kategori, judul, detail, pelanggan FROM event WHERE waktu >= ?"
    arg: list = [(datetime.now() - timedelta(hours=jam)).strftime("%Y-%m-%d %H:%M:%S")]
    if sumber in ("mikrotik", "olt", "sistem"):
        sql += " AND sumber = ?"
        arg.append(sumber)
    if tingkat in ("kritis", "peringatan", "info"):
        sql += " AND tingkat = ?"
        arg.append(tingkat)
    if cari.strip():
        sql += " AND (judul LIKE ? OR detail LIKE ? OR pelanggan LIKE ?)"
        arg += [f"%{cari.strip()}%"] * 3
    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql + " ORDER BY waktu DESC, id DESC LIMIT ?", arg + [limit]).fetchall()
        hitung = dict(conn.execute(
            "SELECT tingkat, COUNT(*) FROM event WHERE waktu >= ? GROUP BY tingkat", (arg[0],)).fetchall())
    finally:
        conn.close()
    return {"jam": jam, "ringkasan": {t: hitung.get(t, 0) for t in ("kritis", "peringatan", "info")},
            "event": [dict(r) for r in rows]}


@app.get("/api/pelanggan/{nama}")
async def get_pelanggan(nama: str):
    """Cari pelanggan by nama (substring, case-insensitive) — versi HTTP dari
    perintah /cek di Telegram, buat dipakai lewat browser/curl."""
    matches = find_onu_by_name(nama)
    if not matches:
        return {"found": 0, "results": []}
    return {"found": len(matches), "results": [(m.model_dump() if hasattr(m, "model_dump") else m.dict()) for m in matches]}

_cache_boncos: tuple[float, list] = (0.0, [])


@app.get("/api/boncos")
async def get_boncos():
    # Riwayat pemakaian hanya bertambah tiap HISTORY_INTERVAL_SECONDS, jadi hasilnya
    # disimpan sebentar: query agregat 7 hari ini cukup berat bila diulang tiap beberapa detik di HP.
    global _cache_boncos
    if time.monotonic() - _cache_boncos[0] > 120:
        _cache_boncos = (time.monotonic(), await asyncio.to_thread(get_boncos_candidates))
    return {"candidates": _cache_boncos[1]}


@app.get("/api/putus")
async def get_putus():
    return {"candidates": await asyncio.to_thread(get_frequent_disconnect_candidates)}

class PaketIn(BaseModel):
    nama: str
    kecepatan_mbps: float
    harga: int


def _kunci_db(conn) -> tuple:
    """Identitas berkas database: jalur + inode (berkas yang diganti, mis. dipulihkan dari backup, dianggap baru)."""
    jalur = conn.execute("PRAGMA database_list").fetchone()[2] or ":memory:"
    try:
        return jalur, os.stat(jalur).st_ino
    except OSError:
        return jalur, None


def _skema_sekali(fungsi):
    """Penanda untuk fungsi yang membuat/mengubah tabel (_siapkan_*): cukup dijalankan SEKALI per berkas database
    selama INDESO menyala, bukan di setiap permintaan. Dipanggil di tengah transaksi milik pemanggil = dijalankan
    seperti biasa tanpa ditandai (bisa saja dibatalkan pemanggil). Perubahan milik fungsi itu sendiri (mis. baris
    kategori bawaan) langsung disimpan supaya tidak ikut hilang bila pemanggil batal."""
    sudah: set = set()

    @functools.wraps(fungsi)
    def bungkus(conn):
        if conn.in_transaction:
            return fungsi(conn)
        kunci = _kunci_db(conn)
        if kunci in sudah:
            return None
        hasil = fungsi(conn)
        if conn.in_transaction:
            conn.commit()
        sudah.add(kunci)
        return hasil
    bungkus.lupakan = sudah.clear          # untuk tes / setelah memulihkan database
    return bungkus


@contextlib.contextmanager
def db(berkas: str = "billing", polos: bool = False):
    """Buka database dan PASTI menutupnya lagi, walau terjadi galat:

        with db() as conn:                       # billing.db, baris bisa dibaca r["nama"]
            conn.execute(...)
            conn.commit()                        # simpan tetap ditulis sendiri, seperti biasa
        with db("riwayat") as conn: ...          # isp_history.db
        with db(polos=True) as conn: ...         # baris berupa tuple biasa

    Perubahan yang belum di-commit dibatalkan saat koneksi ditutup (sama seperti sebelumnya)."""
    jalur = CONFIG["HISTORY_DB_PATH"] if berkas == "riwayat" else CONFIG["BILLING_DB_PATH"]
    conn = sqlite3.connect(jalur, timeout=15)
    if not polos:
        conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def _billing_conn():
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def catat_aktivitas(oleh: str, aksi: str, detail: str = "") -> None:
    """Catat aksi penting (siapa, kapan, apa) untuk audit internal. Tidak boleh
    menggagalkan aksi utamanya, jadi error cukup di-log."""
    try:
        with db(polos=True) as conn:
            conn.execute(
                "INSERT INTO aktivitas (waktu, oleh, aksi, detail) VALUES (?,?,?,?)",
                (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), oleh, aksi, detail),
            )
            conn.commit()
    except Exception as e:
        logger.error(f"Gagal catat aktivitas {aksi}: {e}")


def _oleh(request: Request) -> str:
    return getattr(request.state, "user", None) or "-"


# --- Pengaturan yang bisa diubah admin dari dashboard (tersimpan di tabel
# pengaturan, menimpa nilai default CONFIG). Hanya daftar ini yang boleh diubah. ---
_PENGATURAN = {
    "JATUH_TEMPO_TANGGAL": {"label": "Tanggal jatuh tempo tagihan", "tipe": "int", "min": 1, "max": 28},
    "ISOLIR_MODE": {"label": "Mode isolir otomatis", "tipe": "pilihan", "pilihan": ["aktif", "simulasi"]},
    "ISOLIR_TOLERANSI_HARI": {"label": "Toleransi isolir setelah jatuh tempo (hari)", "tipe": "int", "min": 0, "max": 30},
    "ISOLIR_MAKS_SEKALI": {"label": "Maks. pelanggan diisolir otomatis sekali jalan (batas bawah)", "tipe": "int", "min": 1, "max": 500},
    "ISOLIR_MAKS_PERSEN": {"label": "Isolir ditahan bila menunggak lebih dari (% pelanggan berbayar aktif)", "tipe": "int",
                           "min": 5, "max": 100},
    "ISOLIR_JAM": {"label": "Jam isolir otomatis (0-23)", "tipe": "int", "min": 0, "max": 23},
    "TAGIHAN_JAM": {"label": "Jam pembuatan tagihan otomatis (0-23)", "tipe": "int", "min": 0, "max": 23},
    "MITRA_INSENTIF_PER_PELANGGAN": {"label": "Komisi mitra per pelanggan lunas (Rp)", "tipe": "int", "min": 0, "max": 1_000_000},
    "PUTUS_TUNGGU_MENIT": {"label": "Tunggu sebelum alert putus (menit)", "tipe": "int", "min": 1, "max": 240},
    "UPSTREAM_KAPASITAS_MBPS": {"label": "Kapasitas download internet pusat, jumlah semua ISP/WAN (Mbps, 0 = alert penuh mati)",
                                "tipe": "int", "min": 0, "max": 100000},
    "UPSTREAM_WAN": {"label": "Interface WAN MikroTik ke ISP untuk tes ping (Otomatis = dari default route)",
                     "tipe": "interface", "pola": r"^[\w.\-<>@ ]{0,64}$"},
    "UPSTREAM_TRAFIK_IF": {"label": "Interface ke OLT untuk trafik total pelanggan (Otomatis = interface server PPPoE)",
                           "tipe": "interface", "pola": r"^[\w.\-<>@ ]{0,64}$"},
    "UPSTREAM_TUJUAN": {"label": "Tujuan ping internet pusat (pisahkan koma)", "tipe": "teks",
                        "pola": r"^\s*[A-Za-z0-9.\-]{1,253}(\s*,\s*[A-Za-z0-9.\-]{1,253}){0,4}\s*$", "contoh": "8.8.8.8,1.1.1.1"},
    "SPEEDTEST_URL": {"label": "File uji speedtest dari ONU (HTTP, 10–50 MB; kosong = file di server ACS)", "tipe": "teks",
                      "pola": r"^\s*(http://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~%/\-?=&+]*)?)?\s*$",
                      "contoh": "http://10.99.0.1:7567/indeso-uji-20MB.bin",
                      "bantuan": "ONU hanya bisa HTTP (bukan HTTPS). Pakai server yang dekat (VPS INDESO lewat "
                                 "terowongan atau mirror di Indonesia) supaya yang terukur jaringan Anda, bukan jarak."},
    "PUTUS_SENYAP_MALAM": {"label": "Jam malam: listrik ONU mati tidak dikabarkan satu per satu (mis. 21-06, kosong = selalu kabarkan)",
                           "tipe": "teks", "pola": r"^\s*((\d|1\d|2[0-3])\s*-\s*(\d|1\d|2[0-3]))?\s*$", "contoh": "21-06",
                           "bantuan": "Masuk ringkasan laporan harian. Gangguan massal tetap dikabarkan langsung."},
    "SHORT_UPTIME_MIN_COUNT": {"label": "Laporan 'sering sambung ulang': minimal sambung ulang per hari", "tipe": "int",
                               "min": 2, "max": 100},
    "TIKET_PENGINGAT_JAM": {"label": "Ingatkan tiket gangguan yang belum selesai setelah (jam, 0 = mati)", "tipe": "int",
                            "min": 0, "max": 168},
    "DAILY_REPORT_HOUR": {"label": "Jam laporan harian Telegram (0-23)", "tipe": "int", "min": 0, "max": 23},
    "LAPORAN_BULANAN_AKTIF": {"label": "Laporan keuangan bulanan ke Telegram owner", "tipe": "pilihan",
                              "pilihan": ["ya", "tidak"], "owner": True},
    "LAPORAN_BULANAN_JAM": {"label": "Jam kirim laporan bulanan, tanggal 1 (0-23)", "tipe": "int", "min": 0, "max": 23,
                            "owner": True},
    "NAMA_USAHA": {"label": "Nama usaha (tampil di pesan WA & kwitansi)", "tipe": "teksbebas", "maks": 60},
    "PORTAL_PENGUMUMAN": {"label": "Pengumuman di portal pelanggan (kosong = tidak ada)", "tipe": "teksbebas", "maks": 300,
                          "baris": 2, "boleh_kosong": True,
                          "bantuan": "Contoh: Pemeliharaan jaringan Minggu 14 Des pukul 02.00–03.00, internet putus sebentar. "
                                     "Gangguan massal tidak perlu ditulis di sini: portal mengumumkannya otomatis."},
    "PORTAL_PENGUMUMAN_SAMPAI": {"label": "Pengumuman portal tampil sampai (YYYY-MM-DD HH:MM, kosong = terus)",
                                 "tipe": "teks", "contoh": "2026-12-14 03:00",
                                 "pola": r"^\s*(\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01]) ([01]\d|2[0-3]):[0-5]\d)?\s*$"},
    "INFO_BAYAR": {"label": "Cara bayar di pesan WA (nomor rekening, QRIS, nama admin)", "tipe": "teksbebas", "maks": 500,
                   "baris": 3, "bantuan": "Contoh: Transfer BRI 1234-01-000123-50-6 a.n. Arif, atau QRIS di kios. "
                                          "Kirim bukti ke nomor ini."},
    "USAHA_DESKRIPSI": {"label": "Halaman publik: deskripsi singkat usaha", "tipe": "teksbebas", "maks": 400, "baris": 3,
                        "owner": True, "bantuan": "Tampil di beranda app.internetdesa.biz.id (dibaca pemeriksa payment gateway)."},
    "USAHA_PEMILIK": {"label": "Halaman publik: nama pemilik / penanggung jawab", "tipe": "teksbebas", "maks": 80,
                      "owner": True, "boleh_kosong": True,
                      "bantuan": "Usaha perorangan: isi sesuai KTP yang didaftarkan ke payment gateway."},
    "USAHA_ALAMAT": {"label": "Halaman publik: alamat usaha", "tipe": "teksbebas", "maks": 200, "baris": 2,
                     "owner": True, "boleh_kosong": True},
    "USAHA_AREA": {"label": "Halaman publik: area layanan (desa/kecamatan)", "tipe": "teksbebas", "maks": 200,
                   "owner": True, "boleh_kosong": True},
    "USAHA_WA": {"label": "Halaman publik: nomor WhatsApp layanan pelanggan", "tipe": "teks", "owner": True,
                 "pola": r"^\s*((\+?62|0)8\d{7,12})?\s*$", "contoh": "081234567890"},
    "USAHA_EMAIL": {"label": "Halaman publik: email layanan pelanggan", "tipe": "teks", "owner": True,
                    "pola": r"^\s*([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24})?\s*$",
                    "contoh": "halo@internetdesa.biz.id"},
    "USAHA_JAM": {"label": "Halaman publik: jam layanan pelanggan", "tipe": "teksbebas", "maks": 80, "owner": True},
    "QRIS_NOMINAL": {"label": "QRIS di portal dengan nominal tagihan otomatis", "tipe": "pilihan", "pilihan": ["ya", "tidak"],
                     "owner": True,
                     "bantuan": "ya = nominal terisi otomatis saat dipindai. Bila ada aplikasi pembayaran yang menolak, pilih "
                                "tidak: portal menampilkan QRIS toko asli dan pelanggan mengetik nominal yang tertera."},
    "TEMPLATE_PENGINGAT": {"label": "Teks pengingat tagihan WA", "tipe": "teksbebas", "maks": 1500, "baris": 8,
                           "bantuan": "Penanda yang diisi otomatis: {nama} {usaha} {rincian} (daftar bulan & jumlah) "
                                      "{total} {cara_bayar} {username} {id} (ID pelanggan) {portal} (alamat Portal Pelanggan). Bila QRIS "
                                      "portal aktif dan {portal} tidak dipakai, ajakan bayar lewat portal ditambahkan "
                                      "di akhir pesan. Huruf di antara *bintang* jadi tebal di WA."},
    "PENGINGAT_JEDA_HARI": {"label": "Pengingat massal: lewati pelanggan yang sudah diingatkan dalam (hari)", "tipe": "int",
                            "min": 0, "max": 30},
    "ONU_SANDI_ADMIN": {"label": "Password admin web ONU (dipasang tombol 🔒 Amankan ONU)", "tipe": "rahasia",
                        "owner": True,
                        "bantuan": "8–32 karakter tanpa spasi atau tanda kutip. Tidak pernah ditampilkan lagi setelah "
                                   "disimpan; kosongkan kolom ini bila tidak ingin mengubahnya. Catat di tempat aman: "
                                   "dipakai untuk masuk ke web ONU (akun admin)."},
    "POLL_INTERVAL_SECONDS": {"label": "Jeda baca OLT & MikroTik untuk semua pelanggan (detik)", "tipe": "int",
                              "min": 30, "max": 600,
                              "bantuan": "Diagnosa satu pelanggan selalu dibaca langsung dari OLT dan MikroTik saat dibuka. "
                                         "Jeda ini untuk daftar ONU, peringatan offline/putus, isolir, dan grafik. "
                                         "Lebih kecil = peringatan lebih cepat, beban OLT & MikroTik naik."},
    "UPSTREAM_PANTAU": {"label": "Pantau internet pusat otomatis (ping & trafik WAN dari MikroTik)", "tipe": "pilihan",
                        "pilihan": ["tidak", "ya"],
                        "bantuan": "tidak = diukur hanya saat halaman Internet Pusat dibuka (beban MikroTik paling "
                                   "ringan, tanpa peringatan Telegram internet penuh/putus). ya = diukur tiap 2 menit."},
    "BW_PANTAU": {"label": "Catat pemakaian bandwidth pelanggan tiap 5 menit (laporan negosiasi bandwidth)", "tipe": "pilihan",
                  "pilihan": ["ya", "tidak"], "owner": True,
                  "bantuan": "Membaca counter byte interface jalur ke OLT MikroTik pusat tiap 5 menit (sangat ringan). Hasilnya di "
                             "Internet Pusat → Laporan bandwidth."},
    "LINK_ALERT": {"label": "Alert Telegram link port MikroTik turun-naik & PPPoE aktif turun mendadak", "tipe": "pilihan",
                   "pilihan": ["ya", "tidak"],
                   "bantuan": "Dibaca tiap 30 detik (daftar interface + jumlah PPPoE aktif, ringan). Menangkap gangguan "
                              "singkat, mis. SFP ke OLT putus 1 detik, yang tidak tertangkap alert putus pelanggan."},
    "PPPOE_TURUN_MIN": {"label": "Alert PPPoE turun mendadak: minimal turun (sesi, dan sedikitnya 30%)", "tipe": "int",
                        "min": 2, "max": 1000},
    "BW_JAM_PADAT": {"label": "Jam padat untuk laporan bandwidth (mis. 19-23)", "tipe": "teks", "owner": True,
                     "pola": r"^\s*([01]?\d|2[0-3])\s*-\s*([01]?\d|2[0-3])\s*$", "contoh": "19-23",
                     "bantuan": "Jam mulai sampai jam selesai (jam selesai tidak termasuk). 19-23 = pukul 19:00–23:00."},
    "BW_IF": {"label": "Interface pengukuran bandwidth (kosong = otomatis: jalur ke OLT / server PPPoE)", "tipe": "teks",
              "owner": True, "pola": r"^[A-Za-z0-9_.<>\-, ]{0,120}$", "contoh": "SFP OLT",
              "bantuan": "Semua trafik pelanggan lewat jalur ke OLT, WAN mana pun yang dipakai (Metro atau MyRep). "
                         "Kosong = interface tempat server PPPoE berjalan. Beberapa interface: pisahkan dengan koma."},
    "KOMISI_MULAI": {"label": "Komisi mitra dihitung mulai bulan (YYYY-MM, kosong = sejak data pertama)", "tipe": "teks",
                     "pola": r"^\s*(\d{4}-(0[1-9]|1[0-2]))?\s*$", "owner": True, "contoh": "2026-10",
                     "bantuan": "Bulan sebelumnya tidak ditampilkan dan tidak dihitung sebagai komisi belum dibayar."},
    "BAGI_HASIL_MULAI": {"label": "Bagi hasil wilayah berlaku mulai buku bulan (YYYY-MM)", "tipe": "teks",
                         "pola": r"^\s*\d{4}-(0[1-9]|1[0-2])\s*$", "owner": True, "contoh": "2027-01",
                         "bantuan": "Mulai buku ini, laba bersih wilayah (setelah semua beban operasional & pengembalian "
                                    "pinjaman Pusat) dibagi: bagian admin wilayah ditahan wilayah, sisanya disetor ke Pusat. "
                                    "Buku sebelumnya: seluruh kas wilayah disetor."},
    "BAGI_HASIL_ADMIN_PERSEN": {"label": "Bagian admin wilayah dari laba bersih wilayah (%)", "tipe": "int",
                                "min": 0, "max": 100, "owner": True,
                                "bantuan": "Mis. 40 = admin wilayah 40%, Pusat 60%."},
    "KAS_CADANGAN_BULAN": {"label": "Kas cadangan ideal (bulan beban operasional)", "tipe": "int", "min": 1, "max": 12,
                           "owner": True,
                           "bantuan": "Dipakai indikator Kesehatan finansial di Keuangan: kas aman = N bulan beban operasional "
                                      "+ kewajiban 30 hari ke depan. Umumnya 3 bulan; lebih besar bila pemasukan tidak menentu."},
    "TELEGRAM_OWNER_CHAT_ID": {"label": "Chat ID tujuan laporan keuangan: grup internal owner dan/atau chat pribadi (pisahkan koma)",
                               "tipe": "teks", "pola": r"^\s*(-?\d{5,20}\s*(,\s*-?\d{5,20}\s*)*)?$", "owner": True,
                               "bantuan": "Grup: tambahkan bot ke grup internal owner, lalu kirim /id di grup itu "
                                          "(ID grup diawali tanda minus). Chat pribadi: kirim /id ke bot."},
}


def _validasi_pengaturan(kunci: str, nilai, periksa_mikrotik: bool = True):
    meta = _PENGATURAN.get(kunci)
    if meta is None:
        raise HTTPException(status_code=400, detail=f"Pengaturan {kunci} tidak bisa diubah dari dashboard.")
    if meta["tipe"] == "int":
        try:
            nilai = int(nilai)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{meta['label']} harus angka.")
        if not meta["min"] <= nilai <= meta["max"]:
            raise HTTPException(status_code=400, detail=f"{meta['label']} harus {meta['min']}–{meta['max']}.")
        return nilai
    if meta["tipe"] == "rahasia":
        nilai = str(nilai or "")
        if not nilai:
            return CONFIG.get(kunci) or ""          # kolom kosong = tidak diubah (nilai lama tidak pernah dikirim ke browser)
        if not re.fullmatch(r"[A-Za-z0-9!#$%&*+,.:;=?@^_~\-]{8,32}", nilai):
            raise HTTPException(status_code=400, detail=f"{meta['label']}: 8–32 karakter, huruf/angka/simbol biasa "
                                                        "tanpa spasi atau tanda kutip.")
        return nilai
    if meta["tipe"] == "teksbebas":
        nilai = str(nilai or "").replace("\r\n", "\n").strip()
        if not nilai and not meta.get("boleh_kosong"):
            raise HTTPException(status_code=400, detail=f"{meta['label']} tidak boleh kosong.")
        if len(nilai) > meta["maks"]:
            raise HTTPException(status_code=400, detail=f"{meta['label']} maksimal {meta['maks']} huruf.")
        return nilai
    if meta["tipe"] == "interface":
        nilai = str(nilai or "").strip()
        if not re.fullmatch(meta["pola"], nilai):
            raise HTTPException(status_code=400, detail=f"{meta['label']}: nama interface tidak valid.")
        # Dicek ke MikroTik hanya bila diubah (bukan saat INDESO menyala atau menyimpan pengaturan lain).
        ada = _daftar_interface_mikrotik() if periksa_mikrotik and nilai and nilai != CONFIG.get(kunci) else None
        if ada is not None and nilai not in {i["nama"] for i in ada}:
            raise HTTPException(status_code=400, detail=f"Interface '{nilai}' tidak ada di MikroTik. Pilih dari daftar.")
        return nilai
    if meta["tipe"] == "teks":
        nilai = str(nilai or "").strip()
        if not re.fullmatch(meta["pola"], nilai):
            raise HTTPException(status_code=400, detail=f"{meta['label']}: format tidak valid.")
        return ",".join(x.strip() for x in nilai.split(",") if x.strip())
    if nilai not in meta["pilihan"]:
        raise HTTPException(status_code=400, detail=f"{meta['label']} harus salah satu: {', '.join(meta['pilihan'])}.")
    return nilai


def _muat_pengaturan() -> None:
    with db(polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        conn.commit()
        for kunci, nilai in conn.execute("SELECT kunci, nilai FROM pengaturan").fetchall():
            try:
                CONFIG[kunci] = _validasi_pengaturan(kunci, nilai, periksa_mikrotik=False)
            except HTTPException as e:
                logger.warning(f"Pengaturan tersimpan {kunci}={nilai!r} diabaikan: {e.detail}")


@app.get("/api/pengaturan")
def get_pengaturan(request: Request):
    _wajib_admin(request)
    folder = _folder_backup()
    backup = _daftar_backup(folder)
    return {
        "peran": request.state.peran,
        # Pengaturan rahasia tidak pernah dikirim ke browser: hanya tanda sudah terisi atau belum.
        "pengaturan": [{"kunci": k, **m, "nilai": "" if m["tipe"] == "rahasia" else CONFIG[k],
                        **({"terisi": bool(CONFIG.get(k))} if m["tipe"] == "rahasia" else {})} for k, m in _PENGATURAN.items()],
        "sistem": {
            "mikrotik": f"{CONFIG['MIKROTIK_HOST']}:{CONFIG['MIKROTIK_PORT']} (user {CONFIG['MIKROTIK_USER']})",
            "olt": f"{CONFIG['OLT_HOST']}:{CONFIG['OLT_SNMP_PORT']} (SNMP v{CONFIG['OLT_SNMP_VERSION']})",
            "profil_isolir": CONFIG["ISOLIR_PROFILE"],
            "telegram": "aktif" if CONFIG["TELEGRAM_ENABLED"] else "mati",
            "backup_terakhir": backup[-1] if backup else None,
            "jumlah_backup": len(backup),
            "data_terakhir": _latest_data.timestamp if _latest_data else None,
            "sesi_idle_jam": CONFIG["SESI_IDLE_JAM"],
            "backup_nota_terakhir": _status_get("backup_nota_terakhir_pada") or None,
            "nota_belum_dibackup": _hitung_nota_belum_backup(),
            "backup_ke": "tujuan laporan owner" if _chat_owner() else "grup operasional (isi chat owner agar lebih aman)",
            "nota_mb": round(sum(os.path.getsize(os.path.join(d, f)) for d, _s, fs in os.walk(_folder_nota())
                                 for f in fs) / 1048576, 1),
        },
    }


class PengaturanIn(BaseModel):
    nilai: dict


@app.put("/api/pengaturan")
def ubah_pengaturan(d: PengaturanIn, request: Request):
    _wajib_admin(request)
    baru = {k: _validasi_pengaturan(k, v) for k, v in d.nilai.items()}
    berubah = {k: v for k, v in baru.items() if CONFIG[k] != v}
    terkunci = [k for k in berubah if _PENGATURAN[k].get("owner") and request.state.peran != "owner"]
    if terkunci:
        raise HTTPException(status_code=403, detail="Hanya owner yang bisa mengubah: "
                            + ", ".join(_PENGATURAN[k]["label"] for k in terkunci))
    if berubah:
        with db() as conn:
            conn.executemany("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES (?,?)",
                             [(k, str(v)) for k, v in berubah.items()])
            conn.commit()
        detail = "; ".join(f"{_PENGATURAN[k]['label']}: " + ("diganti" if _PENGATURAN[k]["tipe"] == "rahasia"
                                                             else f"{CONFIG[k]} → {v}") for k, v in berubah.items())
        CONFIG.update(berubah)
        catat_aktivitas(request.state.user, "pengaturan_ubah", detail)
    return {"ok": True, "berubah": len(berubah)}


@app.get("/api/aktivitas")
def list_aktivitas(request: Request, limit: int = 200, cari: str = ""):
    _wajib_admin(request)
    limit = max(1, min(limit, 1000))
    with db() as conn:
        if cari.strip():
            pola = f"%{cari.strip()}%"
            rows = conn.execute(
                "SELECT waktu, oleh, aksi, detail FROM aktivitas "
                "WHERE detail LIKE ? OR aksi LIKE ? OR oleh LIKE ? ORDER BY id DESC LIMIT ?",
                (pola, pola, pola, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT waktu, oleh, aksi, detail FROM aktivitas ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return {"aktivitas": [dict(r) for r in rows]}


@app.get("/api/paket")
def list_paket():
    with db() as conn:
        rows = conn.execute(
            "SELECT k.id, k.nama, k.kecepatan_mbps, k.harga, "
            "(SELECT COUNT(*) FROM pelanggan p WHERE p.paket_id = k.id AND p.status = 'aktif') AS jumlah_pelanggan "
            "FROM paket k ORDER BY k.kecepatan_mbps, k.harga"
        ).fetchall()
        return {"paket": [dict(r) for r in rows]}


def _cek_paket(p: PaketIn) -> str:
    nama = p.nama.strip()
    if not nama or p.kecepatan_mbps <= 0 or p.harga < 0:
        raise HTTPException(status_code=400, detail="Data paket tidak valid: nama wajib, kecepatan > 0, harga tidak negatif.")
    return nama


@app.post("/api/paket")
def tambah_paket(p: PaketIn, request: Request):
    nama = _cek_paket(p)
    with db() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO paket (nama, kecepatan_mbps, harga) VALUES (?,?,?)",
                (nama, p.kecepatan_mbps, p.harga),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Nama paket sudah ada.")
        conn.commit()
    catat_aktivitas(_oleh(request), "paket_tambah", f"{nama} {p.kecepatan_mbps:g} Mbps {_rp(p.harga)}")
    return {"id": cur.lastrowid}


@app.put("/api/paket/{paket_id}")
def ubah_paket(paket_id: int, p: PaketIn, request: Request):
    """Harga baru hanya berlaku untuk tagihan yang dibuat setelahnya; tagihan yang
    sudah ada tidak berubah."""
    nama = _cek_paket(p)
    with db() as conn:
        lama = conn.execute("SELECT nama, kecepatan_mbps, harga FROM paket WHERE id=?", (paket_id,)).fetchone()
        if not lama:
            raise HTTPException(status_code=404, detail="Paket tidak ditemukan.")
        try:
            conn.execute(
                "UPDATE paket SET nama=?, kecepatan_mbps=?, harga=? WHERE id=?",
                (nama, p.kecepatan_mbps, p.harga, paket_id),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Nama paket sudah dipakai paket lain.")
        conn.commit()
    catat_aktivitas(
        _oleh(request), "paket_ubah",
        f"{lama['nama']} {lama['kecepatan_mbps']:g} Mbps {_rp(lama['harga'])} → "
        f"{nama} {p.kecepatan_mbps:g} Mbps {_rp(p.harga)}",
    )
    return {"ok": True}


@app.delete("/api/paket/{paket_id}")
def hapus_paket(paket_id: int, request: Request):
    with db() as conn:
        lama = conn.execute("SELECT nama FROM paket WHERE id=?", (paket_id,)).fetchone()
        if not lama:
            raise HTTPException(status_code=404, detail="Paket tidak ditemukan.")
        dipakai = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE paket_id=?", (paket_id,)).fetchone()[0]
        if dipakai:
            raise HTTPException(
                status_code=409,
                detail=f"Paket masih dipakai {dipakai} pelanggan (termasuk yang berhenti). Pindahkan dulu ke paket lain.",
            )
        conn.execute("DELETE FROM paket WHERE id=?", (paket_id,))
        conn.commit()
    catat_aktivitas(_oleh(request), "paket_hapus", lama["nama"])
    return {"ok": True}

def fetch_ppp_secrets() -> list[dict]:
    connection = _mikrotik_pool()
    try:
        api = connection.get_api()
        rows = api.get_resource("/ppp/secret").get()
        return [
            {"name": r.get("name"), "profile": r.get("profile")}
            for r in rows if r.get("name")
        ]
    finally:
        connection.disconnect()


def _kecepatan_dari_profil(profile: Optional[str]) -> Optional[float]:
    # "paket-10mbps" (W1) atau "W2-10M" (W2)
    m = re.search(r"(\d+)\s*m(?:bps)?\b", (profile or "").lower())
    return float(m.group(1)) if m else None


def _simpan_secret_pelanggan(conn: sqlite3.Connection, secrets: list[dict]) -> tuple[list, int, list]:
    """Inti impor secret MikroTik → pelanggan (yang sudah ada tidak diubah, kecuali paket yang masih kosong).
    Dipakai Impor dari MikroTik dan aktivasi ONU baru. Kembalikan (username baru, jumlah sudah ada, tanpa paket)."""
    paket_by_speed = {
        r["kecepatan_mbps"]: r["id"]
        for r in conn.execute("SELECT id, kecepatan_mbps FROM paket")
    }
    baru, sudah_ada, tanpa_paket = [], 0, []
    for s in secrets:
        paket_id = paket_by_speed.get(_kecepatan_dari_profil(s.get("profile")))
        if paket_id is None:
            tanpa_paket.append(f'{s["name"]} ({s.get("profile")})')
        cur = conn.execute(
            "INSERT OR IGNORE INTO pelanggan (username, nama, paket_id, lokasi) VALUES (?,?,?,?)",
            (s["name"], s["name"], paket_id, int(s.get("lokasi") or 1)),
        )
        if cur.rowcount:
            baru.append(s["name"])
        else:
            sudah_ada += 1
            if paket_id is not None:
                conn.execute(
                    "UPDATE pelanggan SET paket_id=? WHERE username=? AND paket_id IS NULL",
                    (paket_id, s["name"]),
                )
    if baru:
        _nomori_pelanggan(conn)
    return baru, sudah_ada, tanpa_paket


def _secrets_lokasi(lokasi: int) -> list[dict]:
    pool = _pool(lokasi)
    try:
        rows = pool.get_api().get_resource("/ppp/secret").get()
        return [{"name": r.get("name"), "profile": r.get("profile"), "lokasi": lokasi} for r in rows if r.get("name")]
    finally:
        pool.disconnect()


@app.post("/api/impor-pelanggan")
def impor_pelanggan(request: Request):
    try:
        secrets = fetch_ppp_secrets()
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Gagal baca MikroTik: {e}")
    # MikroTik lokasi lain yang dipantau: secret-nya jadi pelanggan lokasi itu. Yang tak terbaca dilewati
    # (pelanggannya juga tidak dilaporkan "tidak ada di MikroTik").
    terbaca, gagal = {1}, []
    for lok in _lokasi_mt_lain():
        try:
            secrets += _secrets_lokasi(lok)
            terbaca.add(lok)
        except Exception as e:
            gagal.append({"lokasi": lok, "pesan": str(e)[:150]})
    with db() as conn:
        daftar_baru, sudah_ada, tanpa_paket = _simpan_secret_pelanggan(conn, secrets)
        baru = len(daftar_baru)
        # Pelanggan aktif yang secret-nya sudah tidak ada di MikroTik: kemungkinan
        # sudah berhenti, perlu ditandai supaya tidak terus ditagih.
        nama_secret = {s["name"] for s in secrets}
        hilang = [
            {"username": r["username"], "nama": r["nama"]}
            # Hanya lokasi yang jaringannya dipantau INDESO (MikroTik ini); pelanggan wilayah lain memang tidak ada di sini.
            for r in conn.execute(f"SELECT username, nama, lokasi FROM pelanggan p WHERE status='aktif' AND {_SQL_DIPANTAU} "
                                  "ORDER BY nama COLLATE NOCASE")
            if r["username"] not in nama_secret and r["lokasi"] in terbaca
        ]
        conn.commit()
    catat_aktivitas(_oleh(request), "impor_pelanggan",
                    f"{len(secrets)} secret, {baru} baru, {len(hilang)} tidak ada di MikroTik")
    return {"total_secret": len(secrets), "baru": baru, "sudah_ada": sudah_ada,
            "tanpa_paket": tanpa_paket, "tidak_ada_di_mikrotik": hilang, "mikrotik_gagal": gagal}

def _cek_tgl_pasang(t: str) -> str:
    t = (t or "").strip()
    if not t:
        return ""
    try:
        datetime.strptime(t, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="Tanggal pasang harus format YYYY-MM-DD.")
    return t


def _cek_diskon(n) -> int:
    n = int(n or 0)
    if not 0 <= n <= 10_000_000:
        raise HTTPException(status_code=400, detail="Diskon tidak valid.")
    return n


class PelangganIn(BaseModel):
    nama: str
    alamat: Optional[str] = None
    no_hp: Optional[str] = None
    paket_id: Optional[int] = None
    gratis: bool = False
    status: Optional[str] = None    # "aktif" / "berhenti"; None = tidak diubah
    tampil_mitra: Optional[bool] = None   # None = tidak diubah
    insentif_gratis: Optional[bool] = None   # None = tidak diubah
    atur_secret: bool = True   # saat status berubah: nonaktifkan/aktifkan secret PPPoE di MikroTik
    tgl_pasang: Optional[str] = None   # None = tidak diubah, "" = dikosongkan
    diskon: Optional[int] = None       # None = tidak diubah
    lokasi: Optional[int] = None       # None = tidak diubah; pindah lokasi = nomor urut baru di lokasi itu
    koneksi: Optional[str] = None      # None = tidak diubah; 'pppoe' | 'ap' (akses point, tanpa secret PPPoE)


def _cek_koneksi(koneksi: Optional[str]) -> str:
    if koneksi not in _KONEKSI:
        raise HTTPException(status_code=400, detail="Cara tersambung harus 'pppoe' atau 'ap' (akses point).")
    return koneksi


def _cek_lokasi(conn, kode) -> int:
    if not conn.execute("SELECT 1 FROM lokasi WHERE kode = ?", (kode,)).fetchone():
        raise HTTPException(status_code=400, detail="Lokasi tidak ditemukan.")
    return int(kode)


@app.get("/api/lokasi")
def list_lokasi(request: Request):
    with db() as conn:
        rows = conn.execute("SELECT l.kode, l.nama, l.jaringan, l.pj_kas, l.isolir_otomatis, l.mt_host, l.mt_port, l.mt_user, "
                            "(COALESCE(l.mt_sandi, '') != '') AS mt_ada_sandi, (SELECT COUNT(*) FROM pelanggan p "
                            "WHERE p.lokasi = l.kode AND p.status = 'aktif') AS pelanggan FROM lokasi l ORDER BY l.kode").fetchall()
    owner = getattr(request.state, "peran", None) == "owner"
    hasil = []
    for r in rows:
        d = {k: r[k] for k in ("kode", "nama", "jaringan", "pj_kas", "pelanggan")}
        d["isolir_otomatis"] = bool(r["isolir_otomatis"])
        if owner and r["kode"] != 1:
            # Sandi MikroTik tidak pernah dikirim ke browser.
            st = _mt_status.get(r["kode"])
            d["mikrotik"] = {"host": r["mt_host"], "port": r["mt_port"] or 8728, "user": r["mt_user"],
                             "ada_sandi": bool(r["mt_ada_sandi"]),
                             "status": ({"ok": st["ok"], "pesan": st["pesan"], "sejak": st["sejak"]} if st else None)}
        hasil.append(d)
    return {"awalan": _AWALAN_ID, "lokasi": hasil}


class MikrotikLokasiIn(BaseModel):
    host: Optional[str] = None
    port: int = 8728
    user: Optional[str] = None
    sandi: Optional[str] = None     # kosong = pakai sandi yang tersimpan
    pantau: bool = True             # True = INDESO memantau & mengelola pelanggan lokasi ini lewat MikroTik ini


def _cek_isian_mt(conn, kode: int, d: MikrotikLokasiIn) -> tuple:
    if kode == 1:
        raise HTTPException(status_code=400, detail="Lokasi 1 memakai MikroTik utama (diatur di berkas .env VPS).")
    lama = conn.execute("SELECT mt_host, mt_port, mt_user, mt_sandi FROM lokasi WHERE kode = ?", (kode,)).fetchone()
    if not lama:
        raise HTTPException(status_code=404, detail="Lokasi tidak ditemukan.")
    host = (d.host if d.host is not None else lama["mt_host"] or "").strip()
    user = (d.user if d.user is not None else lama["mt_user"] or "").strip()
    sandi = d.sandi or lama["mt_sandi"] or ""
    if not re.fullmatch(r"[A-Za-z0-9.:-]{3,100}", host):
        raise HTTPException(status_code=400, detail="Alamat MikroTik tidak valid, mis. 10.97.0.2")
    if not 1 <= int(d.port) <= 65535:
        raise HTTPException(status_code=400, detail="Port API tidak valid (bawaan 8728).")
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", user):
        raise HTTPException(status_code=400, detail="Isi user API MikroTik (huruf/angka, tanpa spasi).")
    if not sandi or len(sandi) > 128:
        raise HTTPException(status_code=400, detail="Isi sandi user API MikroTik.")
    return host, int(d.port), user, sandi


def _tes_mikrotik(host: str, port: int, user: str, sandi: str) -> dict:
    """Coba masuk API MikroTik; kembalikan identitas & kesiapan untuk INDESO. Gagal -> HTTPException 400."""
    pool = None
    try:
        pool = _buat_pool_mt(host, port, user, sandi)
        api = pool.get_api()
        ident = (api.get_resource("/system/identity").get() or [{}])[0].get("name")
        res = (api.get_resource("/system/resource").get() or [{}])[0]
        profil = [p.get("name") for p in api.get_resource("/ppp/profile").get()]
        n_secret = len(api.get_resource("/ppp/secret").get())
        n_aktif = len(api.get_resource("/ppp/active").get())
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Tidak bisa masuk ke MikroTik {host}:{port}: {str(e)[:150]}")
    finally:
        try:
            pool and pool.disconnect()
        except Exception:
            pass
    peringatan = []
    if CONFIG["ISOLIR_PROFILE"] not in profil:
        peringatan.append(f"Profil PPP '{CONFIG['ISOLIR_PROFILE']}' tidak ada di MikroTik ini: isolir otomatis akan gagal.")
    return {"identitas": ident, "versi": res.get("version"), "model": res.get("board-name"),
            "ppp_secret": n_secret, "ppp_aktif": n_aktif, "peringatan": peringatan}


@app.post("/api/lokasi/{kode}/mikrotik/tes")
def tes_mikrotik_lokasi(kode: int, d: MikrotikLokasiIn, request: Request):
    _wajib_owner(request, "Pengaturan MikroTik lokasi hanya bisa diatur owner.")
    with db() as conn:
        host, port, user, sandi = _cek_isian_mt(conn, kode, d)
    return _tes_mikrotik(host, port, user, sandi)


@app.put("/api/lokasi/{kode}/mikrotik")
def atur_mikrotik_lokasi(kode: int, d: MikrotikLokasiIn, request: Request):
    """Sambungkan MikroTik lokasi ini ke INDESO. pantau=True: koneksi dicek dulu, lalu lokasi ini dipantau
    (online/putus, isolir otomatis, sinkron secret, diagnosa) seperti lokasi 1. pantau=False: kembali ke
    "hanya penagihan" (pengaturan koneksi tetap tersimpan)."""
    _wajib_owner(request, "Pengaturan MikroTik lokasi hanya bisa diatur owner.")
    with db() as conn:
        host, port, user, sandi = _cek_isian_mt(conn, kode, d)
    info = _tes_mikrotik(host, port, user, sandi) if d.pantau else None
    with db() as conn:
        conn.execute("UPDATE lokasi SET mt_host = ?, mt_port = ?, mt_user = ?, mt_sandi = ?, jaringan = ? WHERE kode = ?",
                     (host, port, user, sandi, 1 if d.pantau else 0, kode))
        conn.commit()
    _mt_status.pop(kode, None)
    catat_aktivitas(_oleh(request), "lokasi_mikrotik",
                    f"lokasi {kode}: MikroTik {host}:{port} user {user} — "
                    + (f"dipantau ({info['identitas']}, RouterOS {info['versi']})" if d.pantau else "hanya penagihan"))
    return {"ok": True, "pantau": d.pantau, "info": info}


class LokasiIn(BaseModel):
    nama: str


@app.post("/api/lokasi")
def tambah_lokasi(d: LokasiIn, request: Request):
    _wajib_admin(request)
    nama = d.nama.strip()[:60]
    if not nama:
        raise HTTPException(status_code=400, detail="Nama lokasi wajib diisi.")
    with db() as conn:
        kode = conn.execute("SELECT COALESCE(MAX(kode), 0) + 1 FROM lokasi").fetchone()[0]
        if kode > 9:
            raise HTTPException(status_code=400, detail="Kode lokasi maksimal 9.")
        conn.execute("INSERT INTO lokasi (kode, nama) VALUES (?, ?)", (kode, nama))
        conn.commit()
    catat_aktivitas(_oleh(request), "lokasi", f"lokasi {kode} ditambah: {nama}")
    return {"ok": True, "kode": kode}


@app.put("/api/lokasi/{kode}")
def ubah_lokasi(kode: int, d: LokasiIn, request: Request):
    _wajib_admin(request)
    nama = d.nama.strip()[:60]
    if not nama:
        raise HTTPException(status_code=400, detail="Nama lokasi wajib diisi.")
    with db() as conn:
        if not conn.execute("UPDATE lokasi SET nama = ? WHERE kode = ?", (nama, kode)).rowcount:
            raise HTTPException(status_code=404, detail="Lokasi tidak ditemukan.")
        conn.commit()
    catat_aktivitas(_oleh(request), "lokasi", f"lokasi {kode} diubah: {nama}")
    return {"ok": True}


class PjKasIn(BaseModel):
    username: Optional[str] = None      # kosong = kas dipegang Pusat (owner/admin)


@app.put("/api/lokasi/{kode}/pj-kas")
def ubah_pj_kas(kode: int, d: PjKasIn, request: Request):
    """Owner menunjuk pemegang kas lokasi ini (akun admin wilayah atau mitra lokasi itu) yang menyetor ke Pusat."""
    _wajib_owner(request, "Admin wilayah (pemegang kas) hanya bisa diatur owner.")
    u = (d.username or "").strip() or None
    with db() as conn:
        _cek_lokasi(conn, kode)
        if u:
            a = conn.execute("SELECT a.username, a.peran, COALESCE(a.lokasi, 1) AS lokasi, l.nama AS nama_lokasi FROM akun a "
                             "LEFT JOIN lokasi l ON l.kode = COALESCE(a.lokasi, 1) WHERE a.username = ? COLLATE NOCASE",
                             (u,)).fetchone()
            nama = conn.execute("SELECT nama FROM lokasi WHERE kode = ?", (kode,)).fetchone()[0]
            if not a:
                raise HTTPException(status_code=400, detail=f"Akun '{u}' tidak ditemukan. Periksa ejaannya di "
                                                            "Pengaturan → Pengguna.")
            if a["peran"] not in ("mitra", "wilayah"):
                raise HTTPException(status_code=400, detail=f"Akun {a['username']} berperan {a['peran']}. Pemegang kas harus "
                                                            "akun admin wilayah atau mitra.")
            if a["lokasi"] != kode:
                raise HTTPException(status_code=400, detail=f"Akun {a['username']} terdaftar di lokasi "
                                                            f"{a['nama_lokasi'] or a['lokasi']}, bukan {nama}. Ubah lokasi "
                                                            "akunnya dulu di Pengaturan → Pengguna.")
            u = a["username"]          # ejaan persis seperti di daftar akun
        conn.execute("UPDATE lokasi SET pj_kas = ? WHERE kode = ?", (u, kode))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_wilayah", f"admin wilayah (pemegang kas) lokasi {kode}: {u or 'Pusat'}")
    return {"ok": True}


class IsolirOtomatisIn(BaseModel):
    aktif: bool


@app.put("/api/lokasi/{kode}/isolir-otomatis")
def ubah_isolir_otomatis(kode: int, d: IsolirOtomatisIn, request: Request):
    """Owner menyalakan/mematikan isolir otomatis untuk pelanggan menunggak di lokasi ini."""
    _wajib_owner(request, "Isolir otomatis per lokasi hanya bisa diatur owner.")
    with db() as conn:
        _cek_lokasi(conn, kode)
        conn.execute("UPDATE lokasi SET isolir_otomatis = ? WHERE kode = ?", (1 if d.aktif else 0, kode))
        conn.commit()
    catat_aktivitas(_oleh(request), "isolir_otomatis",
                    f"isolir otomatis lokasi {kode}: {'dinyalakan' if d.aktif else 'dimatikan'}")
    return {"ok": True, "aktif": d.aktif}


@app.get("/api/data-pelanggan")
def list_data_pelanggan():
    with db() as conn:
        rows = conn.execute(
            "SELECT p.username, p.nama, p.alamat, p.no_hp, p.paket_id, p.gratis, "
            "p.status, p.berhenti_sejak, p.tampil_mitra, p.insentif_gratis, p.secret_target, p.secret_nonaktif, "
            f"p.tgl_pasang, p.diskon, p.lokasi, COALESCE(p.koneksi, 'pppoe') AS koneksi, {_SQL_ID} AS id_pelanggan, "
            "k.nama AS paket, k.harga FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id "
            "ORDER BY p.nama COLLATE NOCASE"
        ).fetchall()
        return {"pelanggan": [dict(r) for r in rows]}


def _daftar_interface_mikrotik() -> Optional[list]:
    """Daftar interface MikroTik (nama persis), atau None bila MikroTik tidak bisa dibaca.
    Interface PPPoE pelanggan (<pppoe-…>) tidak ikut."""
    pool = _mikrotik_pool()
    try:
        rows = pool.get_api().get_resource("/interface").get()
    except Exception as e:
        logger.warning(f"Gagal membaca daftar interface MikroTik: {e}")
        return None
    finally:
        try:
            pool.disconnect()
        except Exception:
            pass
    hasil = []
    for r in rows:
        nama = r.get("name") or ""
        if not nama or nama.startswith("<pppoe-") or r.get("type") in ("pppoe-in", "l2tp-in", "pptp-in", "sstp-in", "ovpn-in"):
            continue
        hasil.append({"nama": nama, "jenis": r.get("type"), "jalan": str(r.get("running", "")).lower() in ("true", "yes"),
                      "mati": str(r.get("disabled", "")).lower() in ("true", "yes"), "komentar": r.get("comment") or ""})
    return sorted(hasil, key=lambda i: (i["mati"], not i["jalan"], i["nama"].lower()))


@app.get("/api/mikrotik/interface")
def mikrotik_interface(request: Request):
    _wajib_admin(request)
    ada = _daftar_interface_mikrotik()
    if ada is None:
        raise HTTPException(status_code=502, detail="MikroTik tidak bisa dibaca.")
    return {"interface": ada}


@app.get("/api/mikrotik/profil")
def mikrotik_profil(request: Request):
    """Daftar profil PPPoE di MikroTik untuk formulir pasang baru."""
    _wajib_admin(request)
    connection = _mikrotik_pool()
    try:
        rows = connection.get_api().get_resource("/ppp/profile").get()
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Gagal baca MikroTik: {e}")
    finally:
        try:
            connection.disconnect()
        except Exception:
            pass
    nama = [r.get("name") for r in rows if r.get("name") and r.get("name") != CONFIG["ISOLIR_PROFILE"]]
    return {"profil": [{"nama": n, "mbps": _kecepatan_dari_profil(n)} for n in nama]}


def _buat_tagihan_pertama(conn, username: str, periode: str, tgl_pasang: str, harga: int, diskon: int, cara: str,
                          jumlah: Optional[int], oleh: str) -> int:
    """Tagihan bulan pasang menurut pilihan admin: prorata otomatis, penuh satu bulan, atau jumlah yang diisi manual.
    Jatuh tempo tetap paling cepat 7 hari setelah pasang."""
    if cara == "prorata":
        return _buat_tagihan_satu(conn, username, periode)
    if conn.execute("SELECT 1 FROM pelanggan WHERE username = ? AND (gratis = 1 OR status != 'aktif')", (username,)).fetchone():
        return 0
    jatuh_tempo = max(f"{periode}-{CONFIG['JATUH_TEMPO_TANGGAL']:02d}",
                      (datetime.strptime(tgl_pasang, "%Y-%m-%d") + timedelta(days=7)).strftime("%Y-%m-%d"))
    if cara == "penuh":
        jumlah = max(0, int(harga) - int(diskon or 0))
        catatan = "bulan pertama penuh" + (f"; diskon {_rp(diskon)}" if diskon else "")
    else:
        catatan = f"bulan pertama diisi manual oleh {oleh}"
    if not jumlah:
        return 0
    n = conn.execute("INSERT OR IGNORE INTO tagihan (username, periode, jumlah, jatuh_tempo, catatan) VALUES (?,?,?,?,?)",
                     (username, periode, int(jumlah), jatuh_tempo, catatan)).rowcount
    if n:
        terapkan_voucher(conn, username)        # voucher promo yang menunggu langsung memotong tagihan baru
    return n


class TambahPelangganIn(BaseModel):
    username: str
    nama: str
    alamat: Optional[str] = None
    no_hp: Optional[str] = None
    paket_id: int
    tgl_pasang: str
    diskon: int = 0
    lokasi: int = 1
    koneksi: str = "pppoe"             # 'pppoe' | 'ap' (akses point, tanpa secret PPPoE di MikroTik)
    tagih_bulan_ini: bool = True       # langsung buat tagihan bulan pasang (dan bulan-bulan sesudahnya s/d sekarang)
    tagihan_pertama: str = "prorata"   # prorata | penuh | manual — cara menghitung tagihan bulan pasang
    jumlah_pertama: Optional[int] = None   # wajib bila tagihan_pertama = manual


@app.post("/api/data-pelanggan")
def tambah_pelanggan(d: TambahPelangganIn, request: Request):
    """Catat pelanggan baru untuk penagihan (data saja). Pemasangan, akun PPPoE di MikroTik, biaya pasang, dan
    pemakaian barang dikerjakan manual di luar formulir ini."""
    _wajib_admin(request)
    return _tambah_pelanggan(d, request)


def _tambah_pelanggan(d: TambahPelangganIn, request: Request) -> dict:
    username = d.username.strip()
    if not re.fullmatch(r"[A-Za-z0-9._@-]{2,40}", username):
        raise HTTPException(status_code=400, detail="Username PPPoE 2–40 huruf/angka (boleh . _ - @), tanpa spasi.")
    nama = d.nama.strip()
    if not nama:
        raise HTTPException(status_code=400, detail="Nama pelanggan wajib diisi.")
    tgl = _cek_tgl_pasang(d.tgl_pasang)
    if not tgl:
        raise HTTPException(status_code=400, detail="Tanggal pasang wajib diisi.")
    if tgl > datetime.now().strftime("%Y-%m-%d"):
        raise HTTPException(status_code=400, detail="Tanggal pasang tidak boleh di masa depan.")
    diskon = _cek_diskon(d.diskon)
    periode = tgl[:7]
    if d.tagihan_pertama not in ("prorata", "penuh", "manual"):
        raise HTTPException(status_code=400, detail="Cara tagihan pertama harus prorata, penuh, atau manual.")
    if d.tagihan_pertama == "manual" and not (d.jumlah_pertama and 0 < d.jumlah_pertama <= 10_000_000):
        raise HTTPException(status_code=400, detail="Isi jumlah tagihan bulan pertama (lebih dari Rp0).")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        paket = conn.execute("SELECT * FROM paket WHERE id = ?", (d.paket_id,)).fetchone()
        if not paket:
            raise HTTPException(status_code=400, detail="Paket tidak ditemukan.")
        lokasi = _cek_lokasi(conn, d.lokasi)
        if conn.execute("SELECT 1 FROM pelanggan WHERE username = ? COLLATE NOCASE", (username,)).fetchone():
            raise HTTPException(status_code=409, detail=f"Username {username} sudah terdaftar di INDESO. "
                                                        "Username harus unik di semua lokasi.")
        conn.execute("INSERT INTO pelanggan (username, nama, alamat, no_hp, paket_id, tgl_pasang, diskon, lokasi, koneksi) "
                     "VALUES (?,?,?,?,?,?,?,?,?)", (username, nama, (d.alamat or "").strip() or None,
                                                    (d.no_hp or "").strip() or None, d.paket_id, tgl, diskon, lokasi,
                                                    _cek_koneksi(d.koneksi)))
        _nomori_pelanggan(conn)
        tagihan, n_tagihan = None, 0
        if d.tagih_bulan_ini:
            # Dicatat mundur (pasang bulan lalu): tagihan bulan pasang (prorata) sampai bulan berjalan sekaligus,
            # supaya bulan-bulan sesudahnya tidak terlewat (tagihan otomatis hanya dibuat di akhir/awal bulan).
            n_tagihan += _buat_tagihan_pertama(conn, username, periode, tgl, paket["harga"], diskon,
                                               d.tagihan_pertama, d.jumlah_pertama, _oleh(request))
            p, akhir = _geser_periode(periode, 1), datetime.now().strftime("%Y-%m")
            while p <= akhir:
                n_tagihan += _buat_tagihan_satu(conn, username, p)
                p = _geser_periode(p, 1)
            r = conn.execute("SELECT id, periode, jumlah, jatuh_tempo, catatan FROM tagihan WHERE username = ? AND periode = ?",
                             (username, periode)).fetchone()
            tagihan = dict(r) if r else None
        id_pel = conn.execute(f"SELECT {_SQL_ID} FROM pelanggan p WHERE p.username = ?", (username,)).fetchone()[0]
        conn.commit()
    catat_aktivitas(_oleh(request), "pelanggan_tambah",
                    f"{id_pel} {username} ({nama}) lokasi {lokasi}, paket {paket['nama']}, pasang {tgl}"
                    + (" · akses point" if d.koneksi == "ap" else "")
                    + (f", diskon {_rp(diskon)}/bln" if diskon else "")
                    + (f", tagihan {periode} {_rp(tagihan['jumlah'])}" if tagihan else "")
                    + (f" (+{n_tagihan - 1} bulan berikutnya)" if n_tagihan > 1 else ""))
    return {"ok": True, "username": username, "id_pelanggan": id_pel, "tagihan": tagihan, "jumlah_tagihan": n_tagihan}


# WAREHOUSE (gudang) & permintaan material → indeso/gudang.py (dimuat di akhir berkas ini).

def _hapus_secret_mikrotik(username: str) -> tuple[bool, str]:
    """Hapus PPP secret pelanggan di MikroTik lokasinya (sesi aktif diputus dulu)."""
    pool = _pool(_lokasi_pengguna([username])[username])
    try:
        api = pool.get_api()
        aktif = api.get_resource("/ppp/active")
        for sesi in aktif.get(name=username):
            aktif.remove(id=sesi["id"])
        secret = api.get_resource("/ppp/secret")
        rows = secret.get(name=username)
        if not rows:
            return True, "secret tidak ada di MikroTik"
        secret.remove(id=rows[0]["id"])
        return True, "secret PPPoE dihapus dari MikroTik"
    finally:
        pool.disconnect()


@app.delete("/api/data-pelanggan/{username}")
def hapus_pelanggan(username: str, request: Request, hapus_secret: bool = False):
    """Hapus pelanggan yang salah input / tidak jadi berlangganan. Pelanggan yang punya riwayat pembayaran tidak bisa
    dihapus (laporan keuangan & kwitansi harus tetap utuh) — ubah statusnya menjadi Berhenti. Tagihan belum dibayar,
    pengingat, dan akun portalnya ikut dihapus; tiket & log aktivitas tetap sebagai riwayat.
    hapus_secret: hapus juga PPP secret di MikroTik lokasinya (bila tidak, Impor dari MikroTik akan memunculkannya lagi)."""
    _wajib_admin(request)
    return _hapus_pelanggan(username, request, hapus_secret)


def _hapus_pelanggan(username: str, request: Request, hapus_secret: bool = False) -> dict:
    with db() as conn:
        _siapkan_qris(conn)
        _siapkan_gudang(conn)
        p = conn.execute(f"SELECT p.username, p.nama, {_SQL_ID} AS id_pelanggan FROM pelanggan p WHERE p.username = ?",
                         (username,)).fetchone()
        if not p:
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
        n_lunas = conn.execute("SELECT COUNT(*) FROM tagihan WHERE username = ? AND status = 'lunas'", (username,)).fetchone()[0]
        if n_lunas:
            raise HTTPException(status_code=409, detail=f"{p['nama']} punya riwayat pembayaran ({n_lunas} tagihan lunas), jadi "
                                "tidak bisa dihapus supaya laporan keuangan tetap utuh. Ubah statusnya menjadi Berhenti.")
        if conn.execute("SELECT 1 FROM konfirmasi_bayar WHERE username = ? AND status = 'menunggu'", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="Ada konfirmasi bayar dari pelanggan ini yang belum diperiksa. "
                                "Terima atau tolak dulu di Penagihan.")
        if conn.execute("SELECT 1 FROM isolir WHERE username = ?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="Pelanggan sedang diisolir. Buka isolirnya dulu supaya profil "
                                "PPPoE di MikroTik kembali normal.")
        if conn.execute("SELECT 1 FROM gudang_mutasi WHERE username = ? AND status = 'aktif'", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="Ada barang gudang yang tercatat terpasang di pelanggan ini. "
                                "Batalkan/kembalikan barangnya dulu di Gudang, atau ubah status menjadi Berhenti.")
        dipantau = _dipantau(conn, username)
    secret = None
    if hapus_secret and dipantau:
        try:
            ok, pesan = _hapus_secret_mikrotik(username)
        except Exception as e:
            ok, pesan = False, f"MikroTik tidak terbaca: {e}"
        if not ok:
            raise HTTPException(status_code=502, detail=f"Gagal menghapus secret di MikroTik ({pesan[:120]}). Pelanggan belum "
                                "dihapus; coba lagi atau hapus tanpa menghapus secret.")
        secret = pesan
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        n_tagihan = conn.execute("DELETE FROM tagihan WHERE username = ? AND status != 'lunas'", (username,)).rowcount
        conn.execute("DELETE FROM pengingat WHERE username = ?", (username,))
        logins = [r[0] for r in conn.execute("SELECT login FROM portal_akun WHERE pelanggan = ?", (username,))]
        for login in logins:
            conn.execute("DELETE FROM portal_sesi WHERE login = ?", (login,))
        conn.execute("DELETE FROM portal_akun WHERE pelanggan = ?", (username,))
        conn.execute("DELETE FROM konfirmasi_bayar WHERE username = ?", (username,))
        if conn.execute("DELETE FROM pelanggan WHERE username = ? AND NOT EXISTS (SELECT 1 FROM tagihan WHERE "
                        "username = ? AND status = 'lunas')", (username, username)).rowcount == 0:
            raise HTTPException(status_code=409, detail="Pelanggan baru saja membayar; tidak dihapus.")
        conn.commit()
    catat_aktivitas(_oleh(request), "pelanggan_hapus",
                    f"{p['id_pelanggan']} {username} ({p['nama']}) dihapus · {n_tagihan} tagihan belum bayar ikut dihapus"
                    + (f" · {len(logins)} akun portal" if logins else "") + (f" · {secret}" if secret else ""))
    _lepas_onu_pelanggan(username, "dihapus", _oleh(request))
    return {"ok": True, "tagihan_dihapus": n_tagihan, "akun_portal_dihapus": len(logins), "secret": secret,
            "secret_tetap": bool(dipantau and not hapus_secret)}


@app.put("/api/data-pelanggan/{username}")
def ubah_data_pelanggan(username: str, d: PelangganIn, request: Request):
    nama = d.nama.strip()
    if not nama:
        raise HTTPException(status_code=400, detail="Nama tidak boleh kosong.")
    if d.status is not None and d.status not in ("aktif", "berhenti"):
        raise HTTPException(status_code=400, detail="Status harus 'aktif' atau 'berhenti'.")
    sekarang = datetime.now()
    with db() as conn:
        lama = conn.execute(
            "SELECT p.*, k.nama AS paket FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id WHERE p.username=?",
            (username,),
        ).fetchone()
        if not lama:
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
        paket_baru = None
        if d.paket_id is not None:
            paket_baru = conn.execute("SELECT nama FROM paket WHERE id=?", (d.paket_id,)).fetchone()
            if not paket_baru:
                raise HTTPException(status_code=400, detail="Paket tidak ditemukan.")
        status = d.status or lama["status"]
        berhenti_sejak = lama["berhenti_sejak"]
        if status == "berhenti" and lama["status"] != "berhenti":
            berhenti_sejak = sekarang.strftime("%Y-%m-%d")
        elif status == "aktif":
            berhenti_sejak = None
        tgl_pasang = lama["tgl_pasang"] if d.tgl_pasang is None else (_cek_tgl_pasang(d.tgl_pasang) or None)
        diskon = lama["diskon"] if d.diskon is None else _cek_diskon(d.diskon)
        tampil_mitra = lama["tampil_mitra"] if d.tampil_mitra is None else int(d.tampil_mitra)
        insentif_gratis = lama["insentif_gratis"] if d.insentif_gratis is None else int(d.insentif_gratis)
        if not d.gratis:
            insentif_gratis = 0          # pelanggan berbayar dihitung dari tagihan lunas
        elif insentif_gratis:
            tampil_mitra = 1             # dihitung insentif = pasti terlihat oleh mitra
        conn.execute(
            "UPDATE pelanggan SET nama=?, alamat=?, no_hp=?, paket_id=?, gratis=?, status=?, berhenti_sejak=?, "
            "tampil_mitra=?, insentif_gratis=?, tgl_pasang=?, diskon=? WHERE username=?",
            (nama, (d.alamat or "").strip() or None, (d.no_hp or "").strip() or None,
             d.paket_id, int(d.gratis), status, berhenti_sejak, tampil_mitra, insentif_gratis, tgl_pasang, diskon, username),
        )
        if d.lokasi is not None and int(d.lokasi) != lama["lokasi"]:
            # Pindah lokasi: nomor urut baru di lokasi tujuan (ID pelanggan ikut berubah).
            conn.execute("UPDATE pelanggan SET lokasi = ?, no_urut = NULL WHERE username = ?",
                         (_cek_lokasi(conn, d.lokasi), username))
            _nomori_pelanggan(conn)
        koneksi_lama = lama["koneksi"] or "pppoe"
        if d.koneksi is not None and d.koneksi != koneksi_lama:
            conn.execute("UPDATE pelanggan SET koneksi = ? WHERE username = ?", (_cek_koneksi(d.koneksi), username))
        terhapus, hapus_rinci = 0, []
        syarat = None
        if d.gratis:
            syarat = ("username=? AND status='belum'", (username,))
        elif status == "berhenti" and lama["status"] != "berhenti":
            # Tagihan bulan-bulan setelah bulan berhenti dibatalkan; tunggakan
            # sampai bulan ini tetap ada karena layanannya sudah dipakai.
            syarat = ("username=? AND status='belum' AND periode > ?", (username, sekarang.strftime("%Y-%m")))
        if syarat:
            # Penghapusan piutang dicatat rinci (periode & nominal) sebagai jejak audit.
            hapus_rinci = conn.execute(f"SELECT periode, jumlah FROM tagihan WHERE {syarat[0]} ORDER BY periode",
                                       syarat[1]).fetchall()
            terhapus = conn.execute(f"DELETE FROM tagihan WHERE {syarat[0]}", syarat[1]).rowcount
        # Paket/diskon/tanggal pasang dibetulkan (mis. salah input): tagihan yang belum dibayar ikut dihitung ulang.
        sebab = [x for x, ya in (("paket", lama["paket_id"] != d.paket_id), ("diskon", (lama["diskon"] or 0) != diskon),
                                 ("tanggal pasang", (lama["tgl_pasang"] or "") != (tgl_pasang or ""))) if ya]
        disesuaikan, dilewati = [], []
        if sebab and not d.gratis and status == "aktif":
            disesuaikan, dilewati = _sesuaikan_tagihan_belum_bayar(conn, username, " & ".join(sebab) + " dibetulkan", _oleh(request))
        conn.commit()

    perubahan = []
    if lama["nama"] != nama:
        perubahan.append(f"nama {lama['nama']} → {nama}")
    if lama["paket_id"] != d.paket_id:
        perubahan.append(f"paket {lama['paket'] or '-'} → {paket_baru['nama'] if paket_baru else '-'}")
    if bool(lama["gratis"]) != d.gratis:
        perubahan.append("jadi GRATIS" if d.gratis else "tidak gratis lagi")
    if lama["status"] != status:
        perubahan.append(f"status {lama['status']} → {status}")
    if lama["tampil_mitra"] != tampil_mitra:
        perubahan.append("ditampilkan ke mitra" if tampil_mitra else "disembunyikan dari mitra")
    if lama["insentif_gratis"] != insentif_gratis:
        perubahan.append("gratis dihitung komisi mitra" if insentif_gratis else "gratis tidak dihitung komisi")
    if (lama["tgl_pasang"] or "") != (tgl_pasang or ""):
        perubahan.append(f"tanggal pasang {lama['tgl_pasang'] or '-'} → {tgl_pasang or '-'}")
    if (lama["diskon"] or 0) != diskon:
        perubahan.append(f"diskon {_rp(lama['diskon'] or 0)} → {_rp(diskon)}/bulan")
    if d.lokasi is not None and int(d.lokasi) != lama["lokasi"]:
        perubahan.append(f"lokasi {lama['lokasi']} → {d.lokasi} (ID {_id_pelanggan(lama['lokasi'], lama['no_urut'])} diganti)")
    if d.koneksi is not None and d.koneksi != (lama["koneksi"] or "pppoe"):
        perubahan.append(f"cara tersambung {_KONEKSI[lama['koneksi'] or 'pppoe']} → {_KONEKSI[d.koneksi]}")
    if (lama["alamat"] or "") != (d.alamat or "").strip() or (lama["no_hp"] or "") != (d.no_hp or "").strip():
        perubahan.append("kontak/alamat diubah")
    if terhapus:
        perubahan.append(f"{terhapus} tagihan belum bayar dihapus ({_rp(sum(r['jumlah'] for r in hapus_rinci))}: "
                         + ", ".join(f"{r['periode']} {_rp(r['jumlah'])}" for r in hapus_rinci[:12]) + ")")
    if disesuaikan:
        perubahan.append(f"{len(disesuaikan)} tagihan belum bayar disesuaikan: "
                         + ", ".join(f"{x['periode']} {_rp(x['lama'])} → {_rp(x['baru'])}" for x in disesuaikan[:12]))
    if dilewati:
        perubahan.append("tidak disesuaikan: " + ", ".join(f"{x['periode']} ({x['alasan']})" for x in dilewati[:12]))
    if perubahan:
        catat_aktivitas(_oleh(request), "pelanggan_ubah", f"{username}: " + "; ".join(perubahan))

    # Status berubah -> nonaktifkan / aktifkan secret PPPoE di MikroTik
    secret = None
    with db() as conn:
        dipantau = _dipantau(conn, username)
    if lama["status"] != status and dipantau:
        if d.atur_secret:
            secret = _terapkan_secret(username, "nonaktif" if status == "berhenti" else "aktif", _oleh(request))
        elif lama["secret_target"]:
            # Sinkron lama yang masih tertunda tidak berlaku lagi setelah status diubah,
            # supaya pelanggan yang baru diaktifkan tidak ikut dinonaktifkan nanti.
            with db(polos=True) as conn:
                conn.execute("UPDATE pelanggan SET secret_target = NULL WHERE username = ?", (username,))
                conn.commit()
            catat_aktivitas(_oleh(request), "secret_tertunda", f"{username}: sinkron secret tertunda dibatalkan (status diubah)")
    if lama["status"] != status and status == "berhenti":
        _lepas_onu_pelanggan(username, "berhenti", _oleh(request))
    return {"ok": True, "tagihan_dihapus": terhapus, "secret": secret, "tagihan_disesuaikan": disesuaikan,
            "tagihan_dilewati": dilewati}


def _atur_secret_mikrotik(username: str, nonaktif: bool) -> tuple[bool, str]:
    """disabled=yes/no pada /ppp/secret; saat dinonaktifkan sesi aktifnya diputus.
    Secret TIDAK dihapus, jadi password & profil tetap ada bila pelanggan kembali.
    MikroTik yang dipakai: MikroTik lokasi pelanggan."""
    pool = _pool(_lokasi_pengguna([username])[username])
    try:
        api = pool.get_api()
        secret = api.get_resource("/ppp/secret")
        rows = secret.get(name=username)
        if not rows:
            return False, "secret tidak ditemukan di MikroTik"
        secret.set(id=rows[0]["id"], disabled="yes" if nonaktif else "no")
        putus = 0
        if nonaktif:
            aktif = api.get_resource("/ppp/active")
            for sesi in aktif.get(name=username):
                aktif.remove(id=sesi["id"])
                putus += 1
        return True, ("dinonaktifkan" + (", sesi aktif diputus" if putus else "")) if nonaktif else "diaktifkan"
    finally:
        pool.disconnect()


_KATA_SECRET = {"nonaktif": ("dinonaktifkan", "menonaktifkan"), "aktif": ("diaktifkan", "mengaktifkan")}


def _terapkan_secret(username: str, target: str, oleh: str, ulang: bool = False) -> dict:
    """Terapkan target ('nonaktif'/'aktif'). Bila MikroTik gagal, simpan sebagai
    tertunda (secret_target) supaya dicoba ulang tiap siklus pemantauan."""
    try:
        ok, pesan = _atur_secret_mikrotik(username, target == "nonaktif")
    except Exception as e:
        ok, pesan = False, f"MikroTik tidak terbaca: {e}"
    tidak_ada = not ok and "tidak ditemukan" in pesan
    with db(polos=True) as conn:
        if ok or tidak_ada:
            conn.execute("UPDATE pelanggan SET secret_target = NULL, secret_nonaktif = ? WHERE username = ?",
                         (1 if (ok and target == "nonaktif") else 0, username))
        else:
            conn.execute("UPDATE pelanggan SET secret_target = ? WHERE username = ?", (target, username))
        conn.commit()
    if ok:
        catat_aktivitas(oleh, "secret_" + target, f"{username}: secret PPPoE {pesan}")
    elif tidak_ada:
        catat_aktivitas(oleh, "secret_" + target, f"{username}: {pesan} (dilewati)")
    elif not ulang:      # percobaan ulang otomatis tidak dicatat tiap siklus
        catat_aktivitas(oleh, "secret_tertunda",
                        f"{username}: gagal {_KATA_SECRET[target][1]} secret ({pesan[:120]}), dicoba ulang otomatis")
    return {"ok": ok, "pesan": pesan, "tertunda": not ok and not tidak_ada}


_secret_gagal_dikabari: set = set()


def proses_sinkron_secret() -> None:
    """Tiap siklus: coba lagi secret yang tertunda (MikroTik sempat tak terjangkau)."""
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    try:
        tertunda = conn.execute(
            "SELECT username, nama, secret_target FROM pelanggan WHERE secret_target IS NOT NULL").fetchall()
    except sqlite3.OperationalError:
        return
    finally:
        conn.close()
    for username, nama, target in tertunda:
        hasil = _terapkan_secret(username, target, "sistem", ulang=True)
        if hasil["ok"]:
            _secret_gagal_dikabari.discard(username)
            send_telegram_message(f"✅ Secret PPPoE {_esc(nama or username)} berhasil {_KATA_SECRET[target][0]} "
                                  "(sempat tertunda karena MikroTik tidak terjangkau).")
        elif hasil["tertunda"] and username not in _secret_gagal_dikabari:
            _secret_gagal_dikabari.add(username)
            send_telegram_message(f"⚠️ Gagal {_KATA_SECRET[target][1]} secret PPPoE {_esc(nama or username)}: "
                                  f"{_esc(hasil['pesan'][:150])}\nDicoba ulang otomatis tiap siklus.")


@app.post("/api/tagihan/buat")
def buat_tagihan_api(periode: str, request: Request):
    hasil = buat_tagihan(periode)
    catat_aktivitas(_oleh(request), "tagihan_buat",
                    f"periode {periode}: {hasil['baru']} baru, {hasil['sudah_ada']} sudah ada")
    return hasil


def _hitung_tagihan(harga: int, diskon: int, tgl_pasang: Optional[str], periode: str) -> Optional[tuple]:
    """(jumlah, jatuh_tempo, catatan) untuk satu pelanggan di satu periode, atau None bila belum
    berlangganan di periode itu. Bulan pertama dihitung prorata sejak tanggal pasang:
    (harga − diskon) × sisa hari ÷ jumlah hari bulan itu, dibulatkan ke Rp1.000 terdekat."""
    import calendar
    tahun, bulan = map(int, periode.split("-"))
    hari_bulan = calendar.monthrange(tahun, bulan)[1]
    jatuh_tempo = f"{periode}-{CONFIG['JATUH_TEMPO_TANGGAL']:02d}"
    dasar = max(0, int(harga) - int(diskon or 0))
    catatan = [f"diskon {_rp(diskon)}"] if diskon else []
    if tgl_pasang:
        if tgl_pasang[:7] > periode:
            return None
        if tgl_pasang[:7] == periode and int(tgl_pasang[8:10]) > 1:
            hari = hari_bulan - int(tgl_pasang[8:10]) + 1
            dasar = int(dasar * hari / hari_bulan / 1000 + 0.5) * 1000
            catatan.insert(0, f"prorata {hari}/{hari_bulan} hari sejak {tgl_pasang}")
            # beri waktu bayar: paling cepat 7 hari setelah pasang
            batas = (datetime.strptime(tgl_pasang, "%Y-%m-%d") + timedelta(days=7)).strftime("%Y-%m-%d")
            jatuh_tempo = max(jatuh_tempo, batas)
    if dasar <= 0:
        return None
    return dasar, jatuh_tempo, "; ".join(catatan) or None


def _buat_tagihan_satu(conn, username: str, periode: str) -> int:
    r = conn.execute("SELECT k.harga, p.diskon, p.tgl_pasang FROM pelanggan p JOIN paket k ON k.id = p.paket_id "
                     "WHERE p.username = ? AND p.gratis = 0 AND p.status = 'aktif'", (username,)).fetchone()
    if not r:
        return 0
    h = _hitung_tagihan(r["harga"], r["diskon"], r["tgl_pasang"], periode)
    if not h:
        return 0
    n = conn.execute("INSERT OR IGNORE INTO tagihan (username, periode, jumlah, jatuh_tempo, catatan) VALUES (?,?,?,?,?)",
                     (username, periode, *h)).rowcount
    if n:
        terapkan_voucher(conn, username)        # voucher promo yang menunggu langsung memotong tagihan baru
    return n


def _sesuaikan_tagihan_belum_bayar(conn, username: str, sebab: str, oleh: str) -> tuple[list, list]:
    """Paket/diskon/tanggal pasang dibetulkan: tagihan BELUM BAYAR dihitung ulang dengan data pelanggan terbaru.
    Tidak disentuh (dilaporkan supaya dicek manual): tagihan lunas, jumlah yang diisi/diubah manual oleh admin, dan
    tagihan yang bukti bayarnya sedang menunggu pemeriksaan (pelanggan sudah transfer sejumlah tagihan lama)."""
    r = conn.execute("SELECT k.harga, p.diskon, p.tgl_pasang FROM pelanggan p JOIN paket k ON k.id = p.paket_id "
                     "WHERE p.username = ? AND p.gratis = 0 AND p.status = 'aktif'", (username,)).fetchone()
    if not r:
        return [], []
    menunggu = set()
    try:
        for k in conn.execute("SELECT tagihan_ids FROM konfirmasi_bayar WHERE username = ? AND status = 'menunggu'", (username,)):
            menunggu |= {int(x) for x in re.findall(r"\d+", k["tagihan_ids"] or "")}
    except sqlite3.OperationalError:
        pass                                    # tabel konfirmasi belum ada = tidak ada yang menunggu
    ubah, lewat = [], []
    for t in conn.execute("SELECT * FROM tagihan WHERE username = ? AND status != 'lunas' ORDER BY periode", (username,)).fetchall():
        cat = t["catatan"] or ""
        if "diisi manual" in cat or "diubah Rp" in cat:
            lewat.append({"periode": t["periode"], "jumlah": t["jumlah"], "alasan": "jumlahnya diisi/diubah manual"})
            continue
        if t["id"] in menunggu:
            lewat.append({"periode": t["periode"], "jumlah": t["jumlah"], "alasan": "bukti bayar sedang diperiksa"})
            continue
        if "bulan pertama penuh" in cat:
            dasar = max(0, int(r["harga"]) - int(r["diskon"] or 0))
            h = (dasar, t["jatuh_tempo"], "bulan pertama penuh" + (f"; diskon {_rp(r['diskon'])}" if r["diskon"] else "")) if dasar else None
        else:
            h = _hitung_tagihan(r["harga"], r["diskon"], r["tgl_pasang"], t["periode"])
        if not h:
            lewat.append({"periode": t["periode"], "jumlah": t["jumlah"], "alasan": "tidak bisa dihitung ulang (cek tanggal pasang)"})
            continue
        # Voucher promo yang menempel tetap memotong jumlah baru; bila tidak muat lagi, dilepas (dipakai ulang di bawah).
        pot = potongan_voucher(conn, t["id"])
        if pot and h[0] > pot:
            h = (h[0] - pot, h[1], "; ".join(x for x in (h[2], f"dipotong voucher promo {_rp(pot)}") if x))
        elif pot:
            lepas_voucher_tagihan(conn, t["id"])
        if h[0] == t["jumlah"] and h[1] == t["jatuh_tempo"]:
            continue
        catatan = "; ".join(x for x in (h[2], f"disesuaikan {_rp(t['jumlah'])} → {_rp(h[0])} ({sebab}) oleh {oleh}") if x)
        conn.execute("UPDATE tagihan SET jumlah = ?, jatuh_tempo = ?, catatan = ? WHERE id = ? AND status != 'lunas'",
                     (h[0], h[1], catatan[:500], t["id"]))
        ubah.append({"periode": t["periode"], "lama": t["jumlah"], "baru": h[0]})
    terapkan_voucher(conn, username)            # voucher yang dilepas di atas dicoba lagi ke tagihan lain
    return ubah, lewat


def _bulan_pasang_terpotong(conn, username: str, periode: str) -> bool:
    """True bila periode ini bulan pasang pelanggan yang mulai setelah tanggal 1 dan tagihannya belum ada."""
    r = conn.execute("SELECT tgl_pasang FROM pelanggan WHERE username = ?", (username,)).fetchone()
    if not r or not r[0] or r[0][:7] != periode or int(r[0][8:10]) <= 1:
        return False
    return not conn.execute("SELECT 1 FROM tagihan WHERE username = ? AND periode = ?", (username, periode)).fetchone()


class TagihanPertamaIn(BaseModel):
    cara: str                       # prorata | penuh | manual
    jumlah: Optional[int] = None    # wajib bila manual


@app.post("/api/tagihan/pertama/{username}")
def tagihan_pertama(username: str, d: TagihanPertamaIn, request: Request):
    """Buat tagihan bulan pasang satu pelanggan dengan cara yang dipilih admin."""
    _wajib_admin(request)
    if d.cara not in ("prorata", "penuh", "manual"):
        raise HTTPException(status_code=400, detail="Cara tagihan pertama harus prorata, penuh, atau manual.")
    if d.cara == "manual" and not (d.jumlah and 0 < d.jumlah <= 10_000_000):
        raise HTTPException(status_code=400, detail="Isi jumlah tagihan bulan pertama (lebih dari Rp0).")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        p = conn.execute("SELECT p.username, p.nama, p.tgl_pasang, p.diskon, p.gratis, p.status, k.harga FROM pelanggan p "
                         "JOIN paket k ON k.id = p.paket_id WHERE p.username = ?", (username,)).fetchone()
        if not p:
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan atau belum punya paket.")
        if p["gratis"] or p["status"] != "aktif":
            raise HTTPException(status_code=400, detail="Pelanggan gratis/berhenti tidak ditagih.")
        if not p["tgl_pasang"]:
            raise HTTPException(status_code=400, detail="Tanggal pasang pelanggan belum diisi.")
        periode = p["tgl_pasang"][:7]
        if conn.execute("SELECT 1 FROM tagihan WHERE username = ? AND periode = ?", (username, periode)).fetchone():
            raise HTTPException(status_code=409, detail=f"Tagihan {_nama_periode(periode)} sudah ada. Pakai Ubah jumlah.")
        n = _buat_tagihan_pertama(conn, username, periode, p["tgl_pasang"], p["harga"], p["diskon"], d.cara, d.jumlah,
                                  _oleh(request))
        if not n:
            raise HTTPException(status_code=400, detail="Tagihan tidak dibuat (jumlahnya Rp0).")
        t = dict(conn.execute("SELECT id, periode, jumlah, jatuh_tempo, catatan FROM tagihan WHERE username = ? AND periode = ?",
                              (username, periode)).fetchone())
        conn.commit()
    catat_aktivitas(_oleh(request), "tagihan_buat",
                    f"tagihan pertama {username} {periode} {_rp(t['jumlah'])} ({d.cara})")
    return {"ok": True, "tagihan": t}


def buat_tagihan(periode: str):
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM, contoh 2026-11.")
    jatuh_tempo = f"{periode}-{CONFIG['JATUH_TEMPO_TANGGAL']:02d}"
    with db() as conn:
        rows = conn.execute(
            "SELECT p.username FROM pelanggan p JOIN paket k ON k.id = p.paket_id "
            "WHERE p.gratis = 0 AND p.status = 'aktif'"
        ).fetchall()
        baru = menunggu = 0
        for r in rows:
            if _bulan_pasang_terpotong(conn, r["username"], periode):
                # Tagihan bulan pertama tidak pernah dibuat otomatis (prorata): admin memilih sendiri lewat Tambah
                # pelanggan atau tombol "Buat tagihan pertama" di Penagihan (prorata / penuh / isi manual).
                menunggu += 1
                continue
            baru += _buat_tagihan_satu(conn, r["username"], periode)
        tanpa_paket = conn.execute(
            "SELECT COUNT(*) FROM pelanggan WHERE paket_id IS NULL AND gratis = 0 AND status = 'aktif'"
        ).fetchone()[0]
        conn.commit()
        return {"periode": periode, "jatuh_tempo": jatuh_tempo, "baru": baru, "menunggu_pertama": menunggu,
                "sudah_ada": len(rows) - baru - menunggu, "tanpa_paket": tanpa_paket}


@app.get("/api/tagihan")
def list_tagihan(periode: str):
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM, contoh 2026-11.")
    with db() as conn:
        rows = conn.execute(
            "SELECT t.id, t.username, p.nama, p.no_hp, t.jumlah, t.jatuh_tempo, t.status, t.tgl_bayar, "
            f"t.metode_bayar, t.lunas_oleh, t.lunas_pada, t.catatan, {_SQL_ID} AS id_pelanggan, p.lokasi "
            "FROM tagihan t JOIN pelanggan p ON p.username = t.username "
            "WHERE t.periode = ? ORDER BY t.status ASC, p.nama COLLATE NOCASE",
            (periode,),
        ).fetchall()
        total = sum(r["jumlah"] for r in rows)
        lunas = sum(r["jumlah"] for r in rows if r["status"] == "lunas")
        # Pelanggan tanpa tagihan di periode ini (gratis, belum punya paket, atau
        # tagihannya belum dibuat) tetap dikirim supaya bisa diisolir manual.
        tanpa_tagihan = conn.execute(
            "SELECT p.username, p.nama, p.no_hp, p.gratis, p.paket_id, p.status, p.lokasi, p.tgl_pasang FROM pelanggan p "
            "WHERE p.username NOT IN (SELECT username FROM tagihan WHERE periode = ?) "
            "AND (p.status = 'aktif' OR p.username IN (SELECT username FROM isolir)) "
            "ORDER BY p.gratis DESC, p.nama COLLATE NOCASE",
            (periode,),
        ).fetchall()
        insentif = _hitung_insentif(conn, periode)
        return {
            "periode": periode,
            "insentif_mitra": {k: insentif.get(k, 0) for k in ("jumlah_lunas", "jumlah_gratis", "jumlah_susulan", "jumlah", "per_pelanggan", "total")} if conn.execute(
                "SELECT 1 FROM akun WHERE peran='mitra' LIMIT 1").fetchone() else None,
            "ringkasan": {"jumlah_tagihan": len(rows), "total": total,
                          "terbayar": lunas, "belum_bayar": total - lunas},
            "tagihan": [dict(r) for r in rows],
            "tanpa_tagihan": [dict(r) for r in tanpa_tagihan],
        }


def _kelompok_umur(hari_telat: int) -> str:
    if hari_telat <= 0:
        return "belum_jatuh_tempo"
    return "1_30" if hari_telat <= 30 else ("31_60" if hari_telat <= 60 else "60_lebih")


@app.get("/api/tagihan/tunggakan")
def list_tunggakan():
    """Semua tagihan belum lunas dari semua bulan, dikelompokkan per pelanggan, dengan
    umur piutang dihitung dari jatuh tempo TERTUA (0 / 1–30 / 31–60 / >60 hari)."""
    _siapkan_tabel_isolir()
    hari_ini = datetime.now().date()
    with db() as conn:
        rows = conn.execute(
            "SELECT t.id, t.username, t.periode, t.jumlah, t.jatuh_tempo, p.nama, p.no_hp, p.status AS status_pelanggan, "
            f"k.nama AS paket, (i.username IS NOT NULL) AS isolir, {_SQL_ID} AS id_pelanggan, p.lokasi "
            "FROM tagihan t JOIN pelanggan p ON p.username = t.username "
            "LEFT JOIN paket k ON k.id = p.paket_id LEFT JOIN isolir i ON i.username = t.username "
            "WHERE t.status != 'lunas' ORDER BY t.username, t.periode"
        ).fetchall()
        diingatkan = dict(conn.execute("SELECT username, MAX(waktu) FROM pengingat GROUP BY username").fetchall())
    per = {}
    for r in rows:
        telat = (hari_ini - datetime.strptime(r["jatuh_tempo"], "%Y-%m-%d").date()).days
        g = per.setdefault(r["username"], {
            "username": r["username"], "id_pelanggan": r["id_pelanggan"], "lokasi": r["lokasi"], "nama": r["nama"], "no_hp": r["no_hp"], "paket": r["paket"],
            "status_pelanggan": r["status_pelanggan"], "isolir": bool(r["isolir"]), "tagihan": [],
            "total": 0, "hari_telat": telat, "diingatkan": diingatkan.get(r["username"]),
        })
        g["tagihan"].append({"id": r["id"], "periode": r["periode"], "jumlah": r["jumlah"],
                             "jatuh_tempo": r["jatuh_tempo"], "hari_telat": telat})
        g["total"] += r["jumlah"]
        g["hari_telat"] = max(g["hari_telat"], telat)
    daftar = sorted(per.values(), key=lambda g: (-g["hari_telat"], -g["total"], (g["nama"] or "").lower()))
    ringkasan = {k: {"pelanggan": 0, "total": 0} for k in ("belum_jatuh_tempo", "1_30", "31_60", "60_lebih")}
    for g in daftar:
        g["bulan"] = len(g["tagihan"])
        g["bulan_telat"] = sum(1 for t in g["tagihan"] if t["hari_telat"] > 0)
        g["kelompok"] = _kelompok_umur(g["hari_telat"])
        ringkasan[g["kelompok"]]["pelanggan"] += 1
        ringkasan[g["kelompok"]]["total"] += g["total"]
    return {
        "per": hari_ini.isoformat(),
        "jeda_pengingat_hari": CONFIG["PENGINGAT_JEDA_HARI"],
        "jumlah_pelanggan": len(daftar),
        "total": sum(g["total"] for g in daftar),
        "total_telat": sum(t["jumlah"] for g in daftar for t in g["tagihan"] if t["hari_telat"] > 0),
        "kelompok": ringkasan,
        "pelanggan": daftar,
    }


@app.get("/api/pesan-wa")
def pengaturan_pesan_wa():
    """Teks yang dipakai browser untuk menyusun pesan WA ke pelanggan."""
    with db() as conn:
        qris = _qris_aktif(conn) is not None
    return {"usaha": CONFIG["NAMA_USAHA"], "cara_bayar": CONFIG["INFO_BAYAR"], "template": CONFIG["TEMPLATE_PENGINGAT"],
            "qris": qris}


class PengingatIn(BaseModel):
    username: str
    total: int = 0
    bulan: int = 0


@app.post("/api/tagihan/pengingat")
def catat_pengingat(d: PengingatIn, request: Request):
    """Catat bahwa pelanggan sudah diingatkan lewat WA (pesan dikirim dari HP admin), supaya
    pengingat massal tidak mengirim ulang ke orang yang sama dalam beberapa hari."""
    with db() as conn:
        if not conn.execute("SELECT 1 FROM pelanggan WHERE username = ?", (d.username,)).fetchone():
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
        conn.execute("INSERT INTO pengingat (username, waktu, oleh, total, bulan) VALUES (?,?,?,?,?)",
                     (d.username, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), _oleh(request),
                      max(0, d.total), max(0, d.bulan)))
        conn.commit()
    return {"ok": True}


def _data_kwitansi(tagihan_id: int) -> dict:
    with db() as conn:
        r = conn.execute(
            "SELECT t.id, t.username, t.periode, t.jumlah, t.status, t.tgl_bayar, t.metode_bayar, t.lunas_oleh, "
            "t.lunas_pada, p.nama, p.no_hp, p.alamat, k.nama AS paket "
            "FROM tagihan t JOIN pelanggan p ON p.username = t.username LEFT JOIN paket k ON k.id = p.paket_id "
            "WHERE t.id = ?", (tagihan_id,)
        ).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Tagihan tidak ditemukan.")
        if r["status"] != "lunas":
            raise HTTPException(status_code=400, detail="Kwitansi hanya untuk tagihan yang sudah lunas.")
        sisa = conn.execute("SELECT COUNT(*), COALESCE(SUM(jumlah), 0) FROM tagihan WHERE username = ? AND status != 'lunas'",
                            (r["username"],)).fetchone()
    d = dict(r)
    d["nomor"] = f"KW/{r['periode'].replace('-', '')}/{r['id']:05d}"
    d["nama_periode"] = _nama_periode(r["periode"])
    d["sisa_bulan"], d["sisa_total"] = sisa[0], sisa[1]
    return d


@app.get("/api/tagihan/{tagihan_id}/kwitansi")
def kwitansi_tagihan(tagihan_id: int):
    """Data kwitansi untuk dikirim ke pelanggan lewat WA (teks disusun di browser)."""
    return _data_kwitansi(tagihan_id)


_METODE_LABEL = {"tunai": "Tunai", "transfer": "Transfer bank", "qris": "QRIS / e-wallet", "lainnya": "Lainnya"}


@app.get("/kwitansi/{tagihan_id}")
def kwitansi_cetak(tagihan_id: int):
    """Halaman kwitansi siap cetak / simpan PDF (ukuran setengah A4 / layar HP)."""
    return _respons_kwitansi(tagihan_id)


@app.get("/api/portal/kwitansi/{periode}")
def portal_kwitansi(periode: str, request: Request):
    """Kwitansi tagihan lunas milik pelanggan yang sedang masuk portal."""
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Periode tidak valid.")
    with db() as conn:
        r = conn.execute("SELECT id FROM tagihan WHERE username = ? AND periode = ? AND status = 'lunas'",
                         (request.state.portal["pelanggan"], periode)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="Kwitansi belum tersedia: tagihan ini belum lunas.")
    return _respons_kwitansi(r["id"])


def _respons_kwitansi(tagihan_id: int):
    d = _data_kwitansi(tagihan_id)
    e = _esc
    sisa = (f'<p class="sisa">Masih ada tagihan belum lunas: {d["sisa_bulan"]} bulan, {e(_rp(d["sisa_total"]))}.</p>'
            if d["sisa_bulan"] else "")
    html = f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Kwitansi {e(d["nomor"])}</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#eef3ef;margin:0;padding:16px;color:#16241c}}
.kw{{max-width:560px;margin:0 auto;background:#fff;border:1px solid #d6e3da;border-radius:12px;padding:22px 24px}}
.kop{{display:flex;justify-content:space-between;align-items:flex-start;border-bottom:2px solid #0b7a3b;padding-bottom:10px;margin-bottom:14px}}
.kop h1{{font-size:20px;margin:0;color:#0b7a3b}} .kop small{{color:#5f7669}} .no{{text-align:right;font-size:13px}}
table{{width:100%;border-collapse:collapse;font-size:14px}} td{{padding:6px 0;vertical-align:top}} td:first-child{{color:#5f7669;width:40%}}
.jml{{font-size:24px;font-weight:800;margin:14px 0 4px}} .cap{{display:inline-block;border:2px solid #0b7a3b;color:#0b7a3b;
border-radius:8px;padding:4px 12px;font-weight:800;letter-spacing:1px;transform:rotate(-4deg);margin-top:8px}}
.sisa{{color:#b45309;font-size:13px}} .kaki{{margin-top:18px;font-size:12px;color:#5f7669}}
.aksi{{max-width:560px;margin:12px auto 0;display:flex;gap:8px}} .aksi button{{flex:1;padding:10px;border-radius:9px;border:1px solid #0b7a3b;
background:#0b7a3b;color:#fff;font-weight:700;font-size:14px}} .aksi button.l{{background:#fff;color:#0b7a3b}}
@media print{{body{{background:#fff;padding:0}} .kw{{border:none}} .aksi{{display:none}}}}
</style></head><body>
<div class="kw">
 <div class="kop"><div><h1>KWITANSI</h1><small>{e(CONFIG.get("NAMA_USAHA") or "Internet Desa")}</small></div>
 <div class="no">No. <b>{e(d["nomor"])}</b><br>{e(_tgl_indo(d["tgl_bayar"]))}</div></div>
 <table>
  <tr><td>Telah diterima dari</td><td><b>{e(d["nama"])}</b><br><small>ID pelanggan: {e(d["username"])}</small></td></tr>
  <tr><td>Untuk pembayaran</td><td>Langganan internet {e(d["nama_periode"])}{(" · paket " + e(d["paket"])) if d["paket"] else ""}</td></tr>
  <tr><td>Tanggal bayar</td><td>{e(_tgl_indo(d["tgl_bayar"]))}</td></tr>
  <tr><td>Metode</td><td>{e(_METODE_LABEL.get(d["metode_bayar"] or "", d["metode_bayar"] or "-"))}</td></tr>
  <tr><td>Diterima oleh</td><td>{e(d["lunas_oleh"] or "-")}</td></tr>
 </table>
 <div class="jml">{e(_rp(d["jumlah"]))}</div>
 <div class="cap">LUNAS</div>
 {sisa}
 <div class="kaki">Kwitansi ini dibuat oleh sistem dan sah tanpa tanda tangan. Simpan sebagai bukti pembayaran.</div>
</div>
<div class="aksi"><button onclick="window.print()">Cetak / Simpan PDF</button><button class="l" onclick="window.close()">Tutup</button></div>
</body></html>"""
    return Response(html, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})


def _info_tagihan(conn, tagihan_id: int):
    r = conn.execute(
        "SELECT t.username, t.periode, t.jumlah, t.status FROM tagihan t WHERE t.id=?", (tagihan_id,)
    ).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="Tagihan tidak ditemukan.")
    return r


class BatalIn(BaseModel):
    alasan: str


class LunasIn(BaseModel):
    tanggal: Optional[str] = None       # tanggal uang diterima; kosong = hari ini
    metode: str = "tunai"
    diterima: Optional[str] = None      # 'pusat' | 'wilayah'; kosong = tunai -> wilayah, transfer/QRIS -> pusat


def _uang_di(conn, username: str, diterima: Optional[str], metode: str) -> str:
    """Pemegang uang pembayaran. Lokasi tanpa admin wilayah (pemegang kas): selalu Pusat."""
    pj = conn.execute("SELECT l.pj_kas FROM pelanggan p LEFT JOIN lokasi l ON l.kode = COALESCE(p.lokasi, 1) "
                      "WHERE p.username = ?", (username,)).fetchone()
    if not pj or not pj[0]:
        return "pusat"
    if diterima in ("pusat", "wilayah"):
        return diterima
    return "wilayah" if metode == "tunai" else "pusat"


@app.post("/api/tagihan/{tagihan_id}/lunas")
def tandai_lunas(tagihan_id: int, request: Request, d: Optional[LunasIn] = None):
    d = d or LunasIn()
    tanggal = d.tanggal or datetime.now().strftime("%Y-%m-%d")
    _cek_tanggal_lalu(tanggal, "Tanggal bayar")
    if tanggal > datetime.now().strftime("%Y-%m-%d"):
        raise HTTPException(status_code=400, detail="Tanggal bayar tidak boleh di masa depan.")
    if d.metode not in _METODE:
        raise HTTPException(status_code=400, detail="Metode harus tunai, transfer, qris, atau lainnya.")
    if d.diterima not in (None, "", "pusat", "wilayah"):
        raise HTTPException(status_code=400, detail="Uang diterima oleh Pusat atau admin wilayah.")
    with db() as conn:
        t = _info_tagihan(conn, tagihan_id)
        if t["status"] == "lunas":
            # Jangan menimpa tanggal bayar lama: pendapatan bulan itu bisa pindah ke hari ini.
            return {"ok": True, "sudah_lunas": True}
        _wajib_buku_terbuka(conn, tanggal)
        # Bersyarat status: dua klik/dua admin bersamaan hanya satu yang tercatat.
        cur = conn.execute(
            "UPDATE tagihan SET status='lunas', tgl_bayar=?, metode_bayar=?, lunas_oleh=?, lunas_pada=?, "
            "lokasi_kas=(SELECT lokasi FROM pelanggan WHERE username = tagihan.username), uang_di=? "
            "WHERE id=? AND status != 'lunas'",
            (tanggal, d.metode, _oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             _uang_di(conn, t["username"], d.diterima or None, d.metode), tagihan_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            return {"ok": True, "sudah_lunas": True}
    catat_aktivitas(_oleh(request), "tagihan_lunas",
                    f"{t['username']} {t['periode']} {_rp(t['jumlah'])} · dibayar {tanggal} ({d.metode})")
    return {"ok": True}


class UbahJumlahIn(BaseModel):
    jumlah: int
    alasan: str


@app.post("/api/tagihan/{tagihan_id}/jumlah")
def ubah_jumlah_tagihan(tagihan_id: int, d: UbahJumlahIn, request: Request):
    """Admin mengoreksi jumlah tagihan yang BELUM dibayar (mis. kesepakatan bulan pertama). Alasan wajib dan
    jumlah lama tercatat di catatan tagihan & log aktivitas. Tagihan lunas tidak bisa diubah (batalkan dulu)."""
    _wajib_admin(request)
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan perubahan jumlah tagihan.")
    if not 0 < d.jumlah <= 10_000_000:
        raise HTTPException(status_code=400, detail="Jumlah tagihan harus lebih dari Rp0.")
    with db() as conn:
        t = conn.execute("SELECT * FROM tagihan WHERE id = ?", (tagihan_id,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Tagihan tidak ditemukan.")
        if t["status"] == "lunas":
            raise HTTPException(status_code=400, detail="Tagihan sudah lunas. Batalkan pelunasannya dulu bila jumlahnya salah.")
        catatan = "; ".join(x for x in (t["catatan"], f"diubah {_rp(t['jumlah'])} → {_rp(d.jumlah)} oleh {_oleh(request)}: "
                                        f"{alasan[:100]}") if x)
        conn.execute("UPDATE tagihan SET jumlah = ?, catatan = ? WHERE id = ? AND status != 'lunas'",
                     (d.jumlah, catatan[:500], tagihan_id))
        conn.commit()
    catat_aktivitas(_oleh(request), "tagihan_ubah",
                    f"{t['username']} {t['periode']}: {_rp(t['jumlah'])} → {_rp(d.jumlah)} ({alasan[:120]})")
    return {"ok": True}


@app.post("/api/tagihan/{tagihan_id}/batal")
def batalkan_lunas(tagihan_id: int, d: BatalIn, request: Request):
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan pelunasan.")
    with db() as conn:
        t = conn.execute("SELECT * FROM tagihan WHERE id=?", (tagihan_id,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Tagihan tidak ditemukan.")
        if t["status"] != "lunas":
            return {"ok": True}
        _wajib_buku_terbuka(conn, t["tgl_bayar"])
        cur = conn.execute("UPDATE tagihan SET status='belum', tgl_bayar=NULL, metode_bayar=NULL, lunas_oleh=NULL, "
                           "lunas_pada=NULL, lokasi_kas=NULL, uang_di=NULL WHERE id=? AND status='lunas'", (tagihan_id,))
        conn.commit()
        if cur.rowcount == 0:
            return {"ok": True}
    catat_aktivitas(_oleh(request), "tagihan_batal_lunas",
                    f"{t['username']} {t['periode']} {_rp(t['jumlah'])} · pembayaran {t['tgl_bayar']} "
                    f"({t['metode_bayar'] or '-'}, dicatat {t['lunas_oleh'] or '-'}) dibatalkan: {alasan[:150]}")
    return {"ok": True}


# ============================================================
# 6f. KEUANGAN — kas masuk/keluar + pendapatan langganan dari billing
# ============================================================
# Dasar kas (cash basis): pendapatan langganan = tagihan LUNAS menurut tanggal
# bayar, jadi tidak perlu dicatat ulang. Transaksi manual tidak pernah dihapus;
# yang salah "dibatalkan" dengan alasan sehingga jejaknya tetap ada.
# Kategori dengan pengaruh_laba = 0 (setoran modal, ambil pribadi pemilik)
# memengaruhi saldo kas tetapi tidak dihitung sebagai pendapatan/beban.

_KATEGORI_AWAL = [
    # (nama, jenis, pengaruh_laba)
    ("Beban bahan habis pakai (konektor, pigtail, isolasi)", "keluar", 1),
    ("Beban bandwidth (upstream)", "keluar", 1),
    ("Beban gaji & upah", "keluar", 1),
    ("Beban jasa & pemeliharaan", "keluar", 1),
    ("Beban listrik", "keluar", 1),
    ("Beban sewa (tiang, lahan, tempat)", "keluar", 1),
    ("Beban transportasi & BBM", "keluar", 1),
    ("Beban komisi mitra", "keluar", 1),
    ("Beban pajak & retribusi", "keluar", 1),
    ("Beban operasional lainnya", "keluar", 1),
    ("Prive (penarikan pemilik)", "keluar", 0),
    ("Pendapatan jasa pemasangan", "masuk", 1),
    ("Pendapatan penjualan perangkat", "masuk", 1),
    ("Pendapatan lain-lain", "masuk", 1),
    ("Setoran modal", "masuk", 0),
]
_METODE = ("tunai", "transfer", "qris", "lainnya")
# Kategori khusus untuk pembayaran/cicilan utang: mengurangi kas tetapi bukan
# beban (bebannya sudah dihitung saat pembelian kredit dicatat).
_KAT_BAYAR_UTANG = "Pelunasan liabilitas"
_KAT_INSENTIF = "Beban komisi mitra"  # dibayar lewat tab Komisi Mitra, terikat ke periode
_KAT_BUNGA = "Beban bunga & biaya angsuran"  # selisih total cicilan dengan harga barang
_KAT_PENYUSUTAN = "Beban penyusutan aset tetap"
# Dana talangan pemilik: uang pribadi pemilik yang dipinjamkan ke usaha dan nanti dikembalikan.
# Bukan pendapatan dan bukan modal — dicatat sebagai utang usaha kepada pemilik.
_KAT_TALANGAN_MASUK = "Dana talangan pemilik (pinjaman)"
_KAT_TALANGAN_KEMBALI = "Pengembalian dana talangan pemilik"
# Aset tetap (SAK EMKM): dicatat sebagai aset, lalu dibebankan bertahap lewat penyusutan
# garis lurus. Umur manfaat mengikuti kelompok harta pajak (PMK 72/2023): kelompok 1 = 4 tahun,
# kelompok 2 = 8 tahun.
_KAT_ASET_AWAL = [
    ("Aset: perangkat jaringan (OLT, router, switch, ONU, AP)", 48),
    ("Aset: kabel fiber & instalasi (tiang, ODP, ODC, splitter)", 96),
    ("Aset: peralatan kerja & kantor (splicer, OPM, laptop)", 48),
]
_KAT_PERANGKAT_LAMA = "Pembelian perangkat (ONT, router, kabel, dll.)"
# Nama kategori lama -> nama baku akuntansi (data lama ikut berganti nama, id tetap).
_NAMA_KATEGORI_BAKU = [
    ("Bahan habis pakai (konektor, pigtail, isolasi, dll.)", "Beban bahan habis pakai (konektor, pigtail, isolasi)", "keluar"),
    ("Bandwidth / upstream", "Beban bandwidth (upstream)", "keluar"),
    ("Gaji & upah teknisi", "Beban gaji & upah", "keluar"),
    ("Jasa & perbaikan", "Beban jasa & pemeliharaan", "keluar"),
    ("Listrik", "Beban listrik", "keluar"),
    ("Sewa tiang / lahan / tempat", "Beban sewa (tiang, lahan, tempat)", "keluar"),
    ("Transportasi & BBM", "Beban transportasi & BBM", "keluar"),
    ("Insentif mitra", "Beban komisi mitra", "keluar"),
    ("Pajak & retribusi", "Beban pajak & retribusi", "keluar"),
    ("Operasional lain", "Beban operasional lainnya", "keluar"),
    ("Ambil pribadi pemilik (prive)", "Prive (penarikan pemilik)", "keluar"),
    ("Biaya pemasangan baru", "Pendapatan jasa pemasangan", "masuk"),
    ("Penjualan perangkat", "Pendapatan penjualan perangkat", "masuk"),
    ("Pemasukan lain", "Pendapatan lain-lain", "masuk"),
    ("Setoran modal pemilik", "Setoran modal", "masuk"),
    ("Pembayaran utang", "Pelunasan liabilitas", "keluar"),
    ("Bunga & biaya cicilan", "Beban bunga & biaya angsuran", "keluar"),
]
_KAT_PERANGKAT_BARU = "Beban bahan habis pakai (konektor, pigtail, isolasi)"


def _beri_nomor(conn, tid: int) -> str:
    """Nomor bukti kas: BKM-YYMM-0001 (masuk) / BKK-YYMM-0001 (keluar), berurutan per bulan tanggal transaksi."""
    jenis, tanggal = conn.execute("SELECT jenis, tanggal FROM transaksi WHERE id=?", (tid,)).fetchone()
    awalan = f"{'BKM' if jenis == 'masuk' else 'BKK'}-{tanggal[2:4]}{tanggal[5:7]}-"
    terakhir = conn.execute("SELECT MAX(CAST(substr(nomor, 10) AS INTEGER)) FROM transaksi WHERE nomor LIKE ?",
                            (awalan + "%",)).fetchone()[0] or 0
    nomor = f"{awalan}{terakhir + 1:04d}"
    conn.execute("UPDATE transaksi SET nomor=? WHERE id=?", (nomor, tid))
    return nomor


def init_keuangan_db() -> None:
    with db(polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS kategori_kas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nama TEXT NOT NULL,
                jenis TEXT NOT NULL CHECK (jenis IN ('masuk','keluar')),
                pengaruh_laba INTEGER NOT NULL DEFAULT 1,
                aktif INTEGER NOT NULL DEFAULT 1,
                UNIQUE (nama, jenis)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS transaksi (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tanggal TEXT NOT NULL,
                jenis TEXT NOT NULL CHECK (jenis IN ('masuk','keluar')),
                kategori_id INTEGER NOT NULL REFERENCES kategori_kas(id),
                jumlah INTEGER NOT NULL CHECK (jumlah > 0),
                metode TEXT NOT NULL DEFAULT 'tunai',
                keterangan TEXT,
                dicatat_oleh TEXT NOT NULL,
                dicatat_pada TEXT NOT NULL,
                diubah_oleh TEXT,
                diubah_pada TEXT,
                status TEXT NOT NULL DEFAULT 'aktif',
                batal_oleh TEXT,
                batal_pada TEXT,
                batal_alasan TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_transaksi_tanggal ON transaksi(tanggal)")
        # Kas tempat uang transaksi ini berada: NULL = Pusat, angka = kas wilayah (lokasi) yang dipegang admin wilayahnya.
        if "lokasi" not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
            conn.execute("ALTER TABLE transaksi ADD COLUMN lokasi INTEGER")
        for lama, baru, jenis in _NAMA_KATEGORI_BAKU:
            conn.execute("UPDATE OR IGNORE kategori_kas SET nama=? WHERE nama=? AND jenis=?", (baru, lama, jenis))
        if conn.execute("SELECT COUNT(*) FROM kategori_kas").fetchone()[0] == 0:
            conn.executemany("INSERT INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?,?,?)", _KATEGORI_AWAL)
        # --- Utang (pembelian kredit) ---
        if "khusus" not in [r[1] for r in conn.execute("PRAGMA table_info(kategori_kas)")]:
            conn.execute("ALTER TABLE kategori_kas ADD COLUMN khusus INTEGER NOT NULL DEFAULT 0")
        conn.execute("INSERT OR IGNORE INTO kategori_kas (nama, jenis, pengaruh_laba, khusus) VALUES (?, 'keluar', 0, 1)",
                     (_KAT_BAYAR_UTANG,))
        conn.execute("UPDATE kategori_kas SET khusus = 1, pengaruh_laba = 0 WHERE nama = ? AND jenis = 'keluar'",
                     (_KAT_BAYAR_UTANG,))
        if "utang_id" not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
            conn.execute("ALTER TABLE transaksi ADD COLUMN utang_id INTEGER REFERENCES utang(id)")
        # Pembayaran insentif mitra terikat ke periode insentifnya (insentif Oktober
        # biasanya dibayar November). Data lama tanpa periode dianggap periode bulan tanggalnya.
        if "insentif_periode" not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
            conn.execute("ALTER TABLE transaksi ADD COLUMN insentif_periode TEXT")
        if "insentif_lokasi" not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
            conn.execute("ALTER TABLE transaksi ADD COLUMN insentif_lokasi INTEGER")     # NULL = lokasi 1 (data lama)
        # Pengeluaran Pusat yang dibebankan ke satu wilayah (mis. bagian bandwidth): dihitung sebagai beban operasional
        # wilayah itu dalam bagi hasil.
        if "beban_lokasi" not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
            conn.execute("ALTER TABLE transaksi ADD COLUMN beban_lokasi INTEGER")
        # Banyaknya barang (mis. 10 pcs, 150 meter) — opsional, untuk keterangan & harga satuan.
        for kol, tipe in (("qty", "REAL"), ("satuan", "TEXT"), ("nomor", "TEXT")):
            if kol not in [r[1] for r in conn.execute("PRAGMA table_info(transaksi)")]:
                conn.execute(f"ALTER TABLE transaksi ADD COLUMN {kol} {tipe}")
        # Nomor bukti kas berurutan per bulan: BKM (bukti kas masuk) / BKK (bukti kas keluar).
        for (tid,) in conn.execute("SELECT id FROM transaksi WHERE nomor IS NULL ORDER BY tanggal, id").fetchall():
            _beri_nomor(conn, tid)
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_transaksi_nomor ON transaksi(nomor)")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS utang (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tanggal TEXT NOT NULL,
                pemasok TEXT NOT NULL,
                kategori_id INTEGER NOT NULL REFERENCES kategori_kas(id),
                jumlah INTEGER NOT NULL CHECK (jumlah > 0),
                jatuh_tempo TEXT,
                keterangan TEXT,
                dicatat_oleh TEXT NOT NULL,
                dicatat_pada TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'aktif',
                batal_oleh TEXT,
                batal_pada TEXT,
                batal_alasan TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_utang_tanggal ON utang(tanggal)")
        # Tutup buku: bulan yang sudah diperiksa owner dikunci, tidak bisa ditambah/diubah/dihapus.
        conn.execute("CREATE TABLE IF NOT EXISTS tutup_buku (periode TEXT PRIMARY KEY, oleh TEXT NOT NULL, "
                     "pada TEXT NOT NULL, catatan TEXT)")
        for kol, tipe in (("qty", "REAL"), ("satuan", "TEXT")):
            if kol not in [r[1] for r in conn.execute("PRAGMA table_info(utang)")]:
                conn.execute(f"ALTER TABLE utang ADD COLUMN {kol} {tipe}")
        # Cicilan bulanan (mis. PayLater): jumlah = total kewajiban (uang muka + semua cicilan),
        # pokok = harga barang; selisihnya bunga/biaya layanan (dibebankan terpisah).
        kol_u = [r[1] for r in conn.execute("PRAGMA table_info(utang)")]
        for kol, tipe in (("pokok", "INTEGER"), ("uang_muka", "INTEGER NOT NULL DEFAULT 0"),
                          ("tenor", "INTEGER"), ("cicilan", "INTEGER")):
            if kol not in kol_u:
                conn.execute(f"ALTER TABLE utang ADD COLUMN {kol} {tipe}")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS utang_cicilan (
                utang_id INTEGER NOT NULL REFERENCES utang(id),
                ke INTEGER NOT NULL,
                jatuh_tempo TEXT NOT NULL,
                jumlah INTEGER NOT NULL,
                PRIMARY KEY (utang_id, ke)
            )
        """)
        conn.execute("INSERT OR IGNORE INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?, 'keluar', 1)",
                     (_KAT_BUNGA,))
        conn.execute("INSERT OR IGNORE INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?, 'masuk', 0)", (_KAT_TALANGAN_MASUK,))
        conn.execute("INSERT OR IGNORE INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?, 'keluar', 0)", (_KAT_TALANGAN_KEMBALI,))
        # Aset tetap: umur_bulan terisi = pembelian dicatat sebagai aset, disusutkan per bulan.
        if "umur_bulan" not in [r[1] for r in conn.execute("PRAGMA table_info(kategori_kas)")]:
            conn.execute("ALTER TABLE kategori_kas ADD COLUMN umur_bulan INTEGER")
        for nama, umur in _KAT_ASET_AWAL:
            conn.execute("INSERT OR IGNORE INTO kategori_kas (nama, jenis, pengaruh_laba, umur_bulan) VALUES (?, 'keluar', 1, ?)",
                         (nama, umur))
        # Kategori lama "Pembelian perangkat" mencampur aset dan bahan habis pakai. Bila belum
        # dipakai, diganti nama menjadi bahan habis pakai (perangkat besar masuk kategori aset).
        lama = conn.execute("SELECT id FROM kategori_kas WHERE nama=? AND jenis='keluar'", (_KAT_PERANGKAT_LAMA,)).fetchone()
        if lama and not conn.execute("SELECT 1 FROM transaksi WHERE kategori_id=? UNION ALL SELECT 1 FROM utang WHERE kategori_id=? LIMIT 1",
                                     (lama[0], lama[0])).fetchone():
            conn.execute("UPDATE OR IGNORE kategori_kas SET nama=? WHERE id=?", (_KAT_PERANGKAT_BARU, lama[0]))
        conn.commit()


def _batas_periode(periode: str) -> tuple[str, str]:
    """('2026-10-01', '2026-11-01') — awal inklusif, akhir eksklusif. 'semua' = seluruh riwayat."""
    if periode == "semua":
        return "0000-01-01", "9999-12-31"
    awal = datetime.strptime(periode + "-01", "%Y-%m-%d")
    akhir = (awal + timedelta(days=32)).replace(day=1)
    return awal.strftime("%Y-%m-%d"), akhir.strftime("%Y-%m-%d")


def _bunga_diakui(conn, awal: str, akhir: str) -> tuple[int, int]:
    """(total bunga, jumlah utang) yang diakui untuk cicilan jatuh tempo di [awal, akhir).
    Bunga dibagi rata per cicilan; sisa pembulatan masuk cicilan terakhir."""
    total, utang = 0, set()
    for r in conn.execute(
            "SELECT u.id, u.jumlah - u.pokok AS bunga, u.tenor, c.ke FROM utang u JOIN utang_cicilan c ON c.utang_id = u.id "
            "WHERE u.status='aktif' AND u.pokok IS NOT NULL AND u.jumlah > u.pokok AND u.tenor > 0 "
            "AND c.jatuh_tempo >= ? AND c.jatuh_tempo < ?", (awal, akhir)):
        bagian = r["bunga"] // r["tenor"] + (r["bunga"] % r["tenor"] if r["ke"] == r["tenor"] else 0)
        total += bagian
        utang.add(r["id"])
    return total, len(utang)


def _perolehan_aset(conn, sebelum: str = "9999-12-31") -> list[dict]:
    """Semua pembelian aset tetap (tunai & kredit) bertanggal < sebelum."""
    rows = conn.execute(
        "SELECT 'transaksi' AS sumber, t.id, t.tanggal, t.jumlah AS harga, t.kategori_id, k.nama AS kategori, k.umur_bulan, "
        "t.keterangan FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
        "WHERE t.status='aktif' AND t.jenis='keluar' AND k.umur_bulan > 0 AND t.tanggal < ? "
        "UNION ALL "
        "SELECT 'utang', u.id, u.tanggal, COALESCE(u.pokok, u.jumlah), u.kategori_id, k.nama, k.umur_bulan, "
        "u.pemasok || COALESCE(' — ' || u.keterangan, '') FROM utang u JOIN kategori_kas k ON k.id = u.kategori_id "
        "WHERE u.status='aktif' AND k.umur_bulan > 0 AND u.tanggal < ? ORDER BY 3", (sebelum, sebelum)).fetchall()
    return [dict(r) for r in rows]


def _susut_aset(a: dict, bulan_awal: int, bulan_akhir: int) -> int:
    """Penyusutan garis lurus satu aset untuk bulan [bulan_awal, bulan_akhir) (indeks bulan).
    Disusutkan mulai bulan perolehan; sisa pembulatan masuk bulan terakhir umur manfaat."""
    mulai, umur = _bulan_ke(a["tanggal"]), a["umur_bulan"]
    dari, sampai = max(bulan_awal, mulai), min(bulan_akhir, mulai + umur)
    if sampai <= dari:
        return 0
    per_bulan = a["harga"] // umur
    total = per_bulan * (sampai - dari)
    if dari <= mulai + umur - 1 < sampai:
        total += a["harga"] - per_bulan * umur
    return total


def _penyusutan(conn, awal: str, akhir: str) -> tuple[int, int]:
    """(beban penyusutan, jumlah aset) untuk periode [awal, akhir)."""
    if awal <= "0001":
        b_awal = 0
    else:
        b_awal = _bulan_ke(awal)
    b_akhir = _bulan_ke(akhir) if akhir < "9999" else 10**9
    total, n = 0, 0
    for a in _perolehan_aset(conn, akhir):
        x = _susut_aset(a, b_awal, b_akhir)
        if x:
            total, n = total + x, n + 1
    return total, n


def _ringkasan_aset(conn, akhir: str) -> dict:
    """Posisi aset tetap per tanggal akhir (eksklusif): harga perolehan, akumulasi penyusutan, nilai buku."""
    daftar = []
    for a in _perolehan_aset(conn, akhir):
        akum = _susut_aset(a, 0, _bulan_ke(akhir) if akhir < "9999" else 10**9)
        daftar.append({**a, "akumulasi": akum, "nilai_buku": a["harga"] - akum,
                       "susut_per_bulan": a["harga"] // a["umur_bulan"],
                       "habis": _geser_periode(a["tanggal"][:7], a["umur_bulan"] - 1)})
    harga = sum(a["harga"] for a in daftar)
    akum = sum(a["akumulasi"] for a in daftar)
    return {"harga_perolehan": harga, "akumulasi": akum, "nilai_buku": harga - akum, "daftar": daftar}


_KAT_BAGI_HASIL = "Bagi hasil admin wilayah"


def _bagian_admin_tercatat(conn, awal: str, akhir: str) -> int:
    """Bagian admin wilayah (bagi hasil: % dari laba bersih WILAYAH ITU, hanya wilayah yang punya admin/pemegang kas)
    untuk bulan buku yang SUDAH DITUTUP dengan awal bulan di [awal, akhir). Uang ini ditahan admin wilayah saat buku
    ditutup, jadi bagi usaha: beban (mengurangi laba) dan uang keluar (mengurangi kas). Bulan yang bukunya masih terbuka
    belum dihitung; bila buku dibuka kembali, otomatis hilang lagi."""
    mulai = (CONFIG.get("BAGI_HASIL_MULAI") or "").strip() or "2027-01"
    if akhir <= f"{mulai}-01" or not int(CONFIG.get("BAGI_HASIL_ADMIN_PERSEN") or 0):
        return 0
    try:
        tutup = conn.execute("SELECT MAX(periode) FROM tutup_buku").fetchone()[0] or ""
        if tutup < mulai:
            return 0
        wilayah = [r[0] for r in conn.execute("SELECT kode FROM lokasi WHERE kode != 1 AND pj_kas IS NOT NULL AND pj_kas != ''")]
        if not wilayah or not conn.execute("SELECT 1 FROM pengaturan WHERE kunci = ?", (_KUNCI_KAS_MULAI,)).fetchone():
            return 0
    except sqlite3.OperationalError:
        return 0
    return sum(b["bagian_admin"] for kode in wilayah for b in _bagi_hasil_wilayah(conn, kode)["bulan"]
               if b["ditutup"] and awal <= f"{b['periode']}-01" < akhir)


def _ringkas_periode(conn, periode: str) -> dict:
    awal, akhir = _batas_periode(periode)
    return _ringkas_antara(conn, awal, akhir, periode)


def _ringkas_antara(conn, awal: str, akhir: str, periode: Optional[str] = None) -> dict:
    """Laba: pendapatan (langganan lunas + pemasukan) - beban (pengeluaran tunai +
    pembelian kredit, dihitung pada tanggal pembelian). Kas: hanya uang yang
    benar-benar keluar/masuk (cicilan utang mengurangi kas, bukan beban lagi)."""
    langganan = conn.execute(
        "SELECT COALESCE(SUM(jumlah),0), COUNT(*) FROM tagihan WHERE status='lunas' AND tgl_bayar >= ? AND tgl_bayar < ?",
        (awal, akhir),
    ).fetchone()
    per_kat = conn.execute(
        "SELECT k.id, k.nama, t.jenis, k.pengaruh_laba, k.khusus, k.umur_bulan, SUM(t.jumlah) AS total, COUNT(*) AS n "
        "FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
        "WHERE t.status='aktif' AND t.tanggal >= ? AND t.tanggal < ? GROUP BY k.id",
        (awal, akhir),
    ).fetchall()
    kredit = {r["kategori_id"]: dict(r) for r in conn.execute(
        "SELECT u.kategori_id, k.nama, k.pengaruh_laba, k.umur_bulan, SUM(COALESCE(u.pokok, u.jumlah)) AS total, COUNT(*) AS n "
        "FROM utang u JOIN kategori_kas k ON k.id = u.kategori_id "
        "WHERE u.status='aktif' AND u.tanggal >= ? AND u.tanggal < ? GROUP BY u.kategori_id",
        (awal, akhir),
    ).fetchall()}
    # Bunga/biaya cicilan (total cicilan - harga barang) adalah biaya pendanaan: diakui per
    # bulan sesuai jadwal cicilan yang jatuh tempo di periode ini (basis akrual), bukan
    # sekaligus di bulan pembelian.
    bunga = _bunga_diakui(conn, awal, akhir)
    if bunga[0]:
        kb = conn.execute("SELECT id FROM kategori_kas WHERE nama = ? AND jenis='keluar'", (_KAT_BUNGA,)).fetchone()
        if kb:
            g = kredit.setdefault(kb[0], {"kategori_id": kb[0], "nama": _KAT_BUNGA, "pengaruh_laba": 1, "umur_bulan": None,
                                          "total": 0, "n": 0})
            g["total"] += bunga[0]
            g["n"] += bunga[1]
    aset = lambda r: bool(r["umur_bulan"])
    masuk_ops = sum(r["total"] for r in per_kat if r["jenis"] == "masuk" and r["pengaruh_laba"])
    keluar_tunai = sum(r["total"] for r in per_kat if r["jenis"] == "keluar" and r["pengaruh_laba"] and not aset(r))
    beli_aset_tunai = sum(r["total"] for r in per_kat if r["jenis"] == "keluar" and aset(r))
    talangan_masuk = sum(r["total"] for r in per_kat if r["jenis"] == "masuk" and r["nama"] == _KAT_TALANGAN_MASUK)
    talangan_kembali = sum(r["total"] for r in per_kat if r["jenis"] == "keluar" and r["nama"] == _KAT_TALANGAN_KEMBALI)
    masuk_lain = sum(r["total"] for r in per_kat if r["jenis"] == "masuk" and not r["pengaruh_laba"]) - talangan_masuk
    prive = (sum(r["total"] for r in per_kat if r["jenis"] == "keluar" and not r["pengaruh_laba"] and not r["khusus"] and not aset(r))
             - talangan_kembali)
    bayar_utang = sum(r["total"] for r in per_kat if r["khusus"])
    beban_kredit = sum(r["total"] for r in kredit.values() if not aset(r))
    beli_aset_kredit = sum(r["total"] for r in kredit.values() if aset(r))
    susut = _penyusutan(conn, awal, akhir)
    # Rincian per kategori: gabungan tunai + kredit (tanpa kategori khusus pembayaran utang)
    gabung: dict[int, dict] = {}
    for r in per_kat:
        if r["khusus"]:
            continue
        gabung[r["id"]] = {"id": r["id"], "nama": r["nama"], "jenis": r["jenis"], "pengaruh_laba": r["pengaruh_laba"],
                           "aset": aset(r), "total": r["total"], "n": r["n"], "kredit": 0}
    for kid, r in kredit.items():
        g = gabung.setdefault(kid, {"id": kid, "nama": r["nama"], "jenis": "keluar", "pengaruh_laba": r["pengaruh_laba"],
                                    "aset": aset(r), "total": 0, "n": 0, "kredit": 0})
        g["total"] += r["total"]
        g["n"] += r["n"]
        g["kredit"] += r["total"]
    if susut[0]:
        # Baris tiruan (id 0): bukan kategori yang bisa dipilih saat mencatat transaksi.
        gabung[0] = {"id": 0, "nama": _KAT_PENYUSUTAN, "jenis": "keluar", "pengaruh_laba": 1, "aset": False,
                     "penyusutan": True, "total": susut[0], "n": susut[1], "kredit": 0}
    bagi_hasil = _bagian_admin_tercatat(conn, awal, akhir)
    if bagi_hasil:
        # Baris tiruan (id -1): dihitung dari bagi hasil wilayah, bukan transaksi yang dicatat.
        gabung[-1] = {"id": -1, "nama": _KAT_BAGI_HASIL, "jenis": "keluar", "pengaruh_laba": 1, "aset": False,
                      "bagi_hasil": True, "total": bagi_hasil, "n": 1, "kredit": 0}
    pendapatan = langganan[0] + masuk_ops
    beban = keluar_tunai + beban_kredit + susut[0] + bagi_hasil
    return {
        "periode": periode,
        "pendapatan_langganan": langganan[0], "jumlah_pembayaran": langganan[1],
        "pendapatan_lain": masuk_ops, "pendapatan": pendapatan,
        "beban": beban, "beban_kredit": beban_kredit, "beban_tunai": keluar_tunai, "penyusutan": susut[0],
        "bagi_hasil_admin": bagi_hasil,
        "laba": pendapatan - beban,
        "beli_aset": beli_aset_tunai + beli_aset_kredit, "beli_aset_tunai": beli_aset_tunai,
        "beli_aset_kredit": beli_aset_kredit,
        "modal_masuk": masuk_lain, "prive": prive, "bayar_utang": bayar_utang,
        "talangan_masuk": talangan_masuk, "talangan_kembali": talangan_kembali,
        "arus_kas": (pendapatan + masuk_lain + talangan_masuk - keluar_tunai - beli_aset_tunai - prive - bayar_utang
                     - talangan_kembali - bagi_hasil),
        "per_kategori": sorted(gabung.values(), key=lambda g: -g["total"]),
    }


def _saldo_kas_sampai(conn, tanggal_eksklusif: str) -> int:
    lunas = conn.execute("SELECT COALESCE(SUM(jumlah),0) FROM tagihan WHERE status='lunas' AND tgl_bayar < ?",
                         (tanggal_eksklusif,)).fetchone()[0]
    masuk = conn.execute("SELECT COALESCE(SUM(jumlah),0) FROM transaksi WHERE status='aktif' AND jenis='masuk' AND tanggal < ?",
                         (tanggal_eksklusif,)).fetchone()[0]
    keluar = conn.execute("SELECT COALESCE(SUM(jumlah),0) FROM transaksi WHERE status='aktif' AND jenis='keluar' AND tanggal < ?",
                          (tanggal_eksklusif,)).fetchone()[0]
    return lunas + masuk - keluar - _bagian_admin_tercatat(conn, "0000-01-01", tanggal_eksklusif)


def _kas_terendah(conn, awal: str, akhir: str, saldo_awal: int) -> dict:
    """Saldo kas terendah di akhir hari selama [awal, akhir): menunjukkan kapan kas sempat minus
    (biasanya karena ada uang pribadi pemilik yang terpakai tapi belum dicatat)."""
    harian: dict = {}
    for tgl, n in conn.execute("SELECT substr(tgl_bayar,1,10), SUM(jumlah) FROM tagihan WHERE status='lunas' "
                               "AND tgl_bayar >= ? AND tgl_bayar < ? GROUP BY 1", (awal, akhir)):
        harian[tgl] = harian.get(tgl, 0) + n
    for tgl, n in conn.execute("SELECT tanggal, SUM(CASE WHEN jenis='masuk' THEN jumlah ELSE -jumlah END) FROM transaksi "
                               "WHERE status='aktif' AND tanggal >= ? AND tanggal < ? GROUP BY 1", (awal, akhir)):
        harian[tgl] = harian.get(tgl, 0) + n
    saldo, terendah = saldo_awal, {"tanggal": None, "saldo": saldo_awal}
    for tgl in sorted(harian):
        saldo += harian[tgl]
        if saldo < terendah["saldo"]:
            terendah = {"tanggal": tgl, "saldo": saldo}
    return terendah


_KUNCI_ABAIKAN_KAS = "KAS_MINUS_DIABAIKAN_SAMPAI"


def _kas_minus_diabaikan(conn) -> str:
    """Periode terakhir (YYYY-MM) yang peringatan kas minusnya diabaikan owner, mis. bulan-bulan
    sebelum pencatatan rapi yang transaksinya sudah tidak bisa dilacak. '' = tidak ada."""
    conn.execute("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
    r = conn.execute("SELECT nilai FROM pengaturan WHERE kunci = ?", (_KUNCI_ABAIKAN_KAS,)).fetchone()
    return r[0] if r else ""


class AbaikanKasIn(BaseModel):
    periode: str = ""      # kosong = tampilkan lagi semua peringatan


@app.post("/api/keuangan/abaikan-kas-minus")
def keuangan_abaikan_kas_minus(d: AbaikanKasIn, request: Request):
    _wajib_owner(request, "Hanya owner yang bisa mengabaikan peringatan kas minus.")
    if d.periode and (not _periode_valid(d.periode) or d.periode > datetime.now().strftime("%Y-%m")):
        raise HTTPException(status_code=400, detail="Periode tidak valid.")
    with db() as conn:
        _kas_minus_diabaikan(conn)
        if d.periode:
            conn.execute("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES (?,?)", (_KUNCI_ABAIKAN_KAS, d.periode))
        else:
            conn.execute("DELETE FROM pengaturan WHERE kunci = ?", (_KUNCI_ABAIKAN_KAS,))
        conn.commit()
    catat_aktivitas(_oleh(request), "pengaturan_ubah",
                    f"Peringatan kas minus diabaikan s/d {_nama_periode(d.periode)}" if d.periode
                    else "Peringatan kas minus ditampilkan lagi")
    return {"ok": True, "sampai": d.periode}


@app.get("/api/keuangan/ringkasan")
def keuangan_ringkasan(periode: str, request: Request):
    _wajib_admin(request)
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    awal, akhir = _batas_periode(periode)
    with db() as conn:
        ini = _ringkas_periode(conn, periode)
        lalu = _ringkas_periode(conn, _geser_periode(periode, -1))
        tren = []
        for i in range(5, -1, -1):
            p = _geser_periode(periode, -i)
            r = ini if p == periode else _ringkas_periode(conn, p)
            tren.append({k: r[k] for k in ("periode", "pendapatan", "beban", "laba")})
        saldo_awal = _saldo_kas_sampai(conn, awal)
        saldo_akhir = _saldo_kas_sampai(conn, akhir)
        kas_terendah = _kas_terendah(conn, awal, akhir, saldo_awal)
        kum = _ringkas_antara(conn, "0000-01-01", akhir)
        talangan_sisa = kum["talangan_masuk"] - kum["talangan_kembali"]
        piutang_periode = conn.execute(
            "SELECT COALESCE(SUM(jumlah),0), COUNT(*) FROM tagihan WHERE periode = ? AND status='belum'", (periode,)
        ).fetchone()
        piutang_total = conn.execute(
            "SELECT COALESCE(SUM(t.jumlah),0), COUNT(*) FROM tagihan t JOIN pelanggan p ON p.username = t.username "
            "WHERE t.status='belum' AND t.periode <= ?", (periode,)
        ).fetchone()
        tagihan_periode = conn.execute(
            "SELECT COALESCE(SUM(jumlah),0), COUNT(*) FROM tagihan WHERE periode = ?", (periode,)
        ).fetchone()
        p_komisi = _geser_periode(periode, 1)          # hasil kerja bulan ini = tagihan bulan depan
        insentif = _hitung_insentif(conn, p_komisi)
        insentif_dibayar = _insentif_dibayar(conn, p_komisi)
        insentif_tunggak = _insentif_tertunggak(conn, p_komisi)
        pelanggan_aktif = conn.execute(
            "SELECT COUNT(*) FROM pelanggan WHERE status='aktif' AND gratis=0").fetchone()[0]
        utang_info = _ringkas_utang(conn)
        tanpa_nota = _tanpa_nota(conn, awal, akhir)
        terbaru = conn.execute(
            "SELECT t.id, t.tanggal, t.jenis, k.nama AS kategori, t.jumlah, t.keterangan, t.dicatat_oleh, t.status "
            "FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id ORDER BY t.id DESC LIMIT 8"
        ).fetchall()
        estimasi = _estimasi_laba(conn, periode, ini, tren, piutang_periode[0])
        kas_terpisah = _kas_terpisah(conn, periode, saldo_akhir)
    with db() as conn:
        tb = _buku_tertutup(conn, periode)
        abaikan = _kas_minus_diabaikan(conn)
        conn.commit()
    minus = saldo_akhir < 0 or kas_terendah["saldo"] < 0
    return {
        **ini,
        "tutup_buku": dict(tb) if tb else None,
        "kas_negatif": minus and not (abaikan and periode <= abaikan),
        "kas_negatif_diabaikan": minus and bool(abaikan and periode <= abaikan),
        "kas_minus_diabaikan_sampai": abaikan,
        "kas_terendah": kas_terendah, "talangan_sisa": talangan_sisa,
        "bulan_lalu": {k: lalu[k] for k in ("pendapatan", "beban", "laba")},
        "tren": tren,
        "saldo_awal": saldo_awal, "saldo_akhir": saldo_akhir, "kas_terpisah": kas_terpisah,
        "tagihan_periode": {"total": tagihan_periode[0], "jumlah": tagihan_periode[1]},
        "piutang_periode": {"total": piutang_periode[0], "jumlah": piutang_periode[1]},
        "piutang_total": {"total": piutang_total[0], "jumlah": piutang_total[1]},
        "insentif_mitra": {"terhitung": insentif["total"], "dibayar": insentif_dibayar,
                           "tertunggak_total": insentif_tunggak["total"], "tertunggak_bulan": insentif_tunggak["bulan"]},
        "utang": utang_info,
        "tanpa_nota": tanpa_nota,
        "pelanggan_berbayar": pelanggan_aktif,
        "transaksi_terbaru": [dict(r) for r in terbaru],
        "estimasi": estimasi,
    }


def _kesehatan_keuangan(conn) -> dict:
    """Indikator kesehatan finansial seluruh usaha (hari ini).
    Kebutuhan kas aman = KAS_CADANGAN_BULAN x beban operasional rata-rata 3 bulan terakhir (tanpa penyusutan: bukan
    uang keluar) + kewajiban 30 hari ke depan (utang/cicilan jatuh tempo atau sudah lewat + komisi mitra belum dibayar).
    Sehat: kas >= kebutuhan. Waspada: kas cukup untuk 1 bulan beban + kewajiban. Bahaya: kurang dari itu."""
    sekarang = datetime.now()
    hari, besok = sekarang.strftime("%Y-%m-%d"), (sekarang + timedelta(days=1)).strftime("%Y-%m-%d")
    batas30 = (sekarang + timedelta(days=30)).strftime("%Y-%m-%d")
    per = sekarang.strftime("%Y-%m")
    kas = _saldo_kas_sampai(conn, besok)
    bulan = [r for r in (_ringkas_periode(conn, _geser_periode(per, -i)) for i in (1, 2, 3)) if r["pendapatan"] or r["beban"]]
    sumber = "3 bulan terakhir" if len(bulan) == 3 else (f"{len(bulan)} bulan terakhir" if bulan else "bulan ini")
    if not bulan:
        bulan = [_ringkas_periode(conn, per)]
    n = len(bulan)
    beban_kas = round(sum(b["beban"] - (b.get("penyusutan") or 0) for b in bulan) / n)
    pendapatan = round(sum(b["pendapatan"] for b in bulan) / n)
    laba = round(sum(b["laba"] for b in bulan) / n)
    t_pend = sum(b["pendapatan"] for b in bulan)
    margin = round(sum(b["laba"] for b in bulan) * 100 / t_pend) if t_pend else None
    # kewajiban 30 hari: cicilan per jadwal; utang sekali bayar bila jatuh tempo <= 30 hari (atau tanpa tanggal)
    utang30 = 0
    for u in _daftar_utang(conn, hanya_belum=True):
        if u.get("jadwal"):
            utang30 += sum(c["sisa"] for c in u["jadwal"] if c["sisa"] > 0 and c["jatuh_tempo"] <= batas30)
        elif u["sisa"] > 0 and (not u.get("jatuh_tempo") or u["jatuh_tempo"] <= batas30):
            utang30 += u["sisa"]
    komisi = _insentif_tertunggak(conn, _geser_periode(per, 1))["total"]
    kewajiban = utang30 + komisi
    target = max(1, min(12, int(CONFIG.get("KAS_CADANGAN_BULAN") or 3)))
    kebutuhan = target * beban_kas + kewajiban
    minimum = beban_kas + kewajiban
    status = "sehat" if kas >= kebutuhan else ("waspada" if kas >= minimum else "bahaya")
    daya_tahan = round((kas - kewajiban) / beban_kas, 1) if beban_kas > 0 else None
    lalu = _geser_periode(per, -1)
    tg = conn.execute("SELECT COALESCE(SUM(jumlah), 0), COALESCE(SUM(CASE WHEN status = 'lunas' THEN jumlah END), 0) "
                      "FROM tagihan WHERE periode = ?", (lalu,)).fetchone()
    macet = conn.execute("SELECT COALESCE(SUM(jumlah), 0), COUNT(DISTINCT username) FROM tagihan WHERE status = 'belum' "
                         "AND periode <= ?", (_geser_periode(per, -2),)).fetchone()
    kum = _ringkas_antara(conn, "0000-01-01", besok)
    talangan = max(0, kum["talangan_masuk"] - kum["talangan_kembali"])
    saran = []
    if status != "sehat":
        saran.append(f"Kumpulkan kas {_rp(max(0, kebutuhan - kas))} lagi untuk mencapai cadangan aman {target} bulan.")
    if macet[0]:
        saran.append(f"Tagih {macet[1]} pelanggan yang menunggak 2 bulan atau lebih ({_rp(macet[0])}).")
    if margin is not None and margin < 20:
        saran.append("Margin laba di bawah 20%: tinjau beban terbesar (bandwidth, material, komisi) atau harga paket.")
    if laba < 0:
        saran.append("Rata-rata usaha merugi: beban lebih besar dari pendapatan. Tunda belanja yang tidak mendesak.")
    if utang30:
        saran.append(f"Siapkan {_rp(utang30)} untuk utang/cicilan yang jatuh tempo 30 hari ke depan.")
    return {"status": status, "kas": kas, "kebutuhan": kebutuhan, "minimum": minimum, "kurang": max(0, kebutuhan - kas),
            "target_bulan": target, "beban_bulanan": beban_kas, "pendapatan_bulanan": pendapatan, "laba_bulanan": laba,
            "dasar": sumber, "kewajiban_30": kewajiban, "utang_30": utang30, "komisi_belum_dibayar": komisi,
            "daya_tahan_bulan": daya_tahan, "margin_persen": margin,
            "penagihan_bulan_lalu": {"periode": lalu, "persen": round(tg[1] * 100 / tg[0]) if tg[0] else None},
            "piutang_macet": {"total": macet[0], "pelanggan": macet[1]}, "talangan_pemilik": talangan,
            "saran": saran, "per": hari}


@app.get("/api/keuangan/kesehatan")
def keuangan_kesehatan(request: Request):
    _wajib_admin(request)
    with db() as conn:
        return _kesehatan_keuangan(conn)


def _estimasi_laba(conn, periode: str, ini: dict, tren: list, belum_bayar: int) -> Optional[dict]:
    """Perkiraan laba bersih akhir bulan BERJALAN (bulan lain: angka sebenarnya sudah final, tidak diperkirakan).
    Pendapatan: yang sudah tercatat + tagihan bulan ini yang belum dibayar x kebiasaan bayar (porsi tagihan 3 bulan
    terakhir yang lunas di bulan yang sama). Beban: yang sudah tercatat, atau rata-rata 3 bulan terakhir bila lebih
    besar (beban rutin seperti bandwidth/komisi biasanya baru dicatat belakangan)."""
    if periode != datetime.now().strftime("%Y-%m"):
        return None
    lalu = [r for r in tren if r["periode"] < periode][-3:]
    beban_rata = round(sum(r["beban"] for r in lalu) / len(lalu)) if lalu else 0
    total = lunas = 0
    for r in lalu:
        akhir = _batas_periode(r["periode"])[1]
        t, l = conn.execute("SELECT COALESCE(SUM(jumlah), 0), COALESCE(SUM(CASE WHEN status = 'lunas' AND tgl_bayar < ? "
                            "THEN jumlah END), 0) FROM tagihan WHERE periode = ?", (akhir, r["periode"])).fetchone()
        total, lunas = total + t, lunas + l
    tingkat = (lunas / total) if total else 1.0
    pend = ini["pendapatan"] + round(belum_bayar * tingkat)
    beban = max(ini["beban"], beban_rata)
    hari = datetime.now().day
    hari_bulan = (datetime.strptime(_batas_periode(periode)[1], "%Y-%m-%d") - timedelta(days=1)).day
    return {"pendapatan": pend, "pendapatan_maks": ini["pendapatan"] + belum_bayar, "beban": beban,
            "beban_tercatat": ini["beban"], "beban_rata_3_bulan": beban_rata, "tagihan_belum": belum_bayar,
            "tingkat_bayar_persen": round(tingkat * 100), "ada_riwayat": bool(total),
            "laba": pend - beban, "laba_maks": ini["pendapatan"] + belum_bayar - beban,
            "hari_ke": hari, "hari_bulan": hari_bulan}



def _sisa_utang_per(conn, akhir: str) -> int:
    """Kewajiban kepada pemasok per tanggal akhir (eksklusif): total kredit - pembayaran,
    dikurangi bunga cicilan yang baru jatuh tempo setelah tanggal itu (belum terjadi)."""
    kredit = conn.execute("SELECT COALESCE(SUM(jumlah),0) FROM utang WHERE status='aktif' AND tanggal < ?", (akhir,)).fetchone()[0]
    bayar = conn.execute(
        "SELECT COALESCE(SUM(t.jumlah),0) FROM transaksi t JOIN kategori_kas k ON k.id=t.kategori_id "
        "WHERE t.status='aktif' AND k.khusus=1 AND t.tanggal < ?", (akhir,)).fetchone()[0]
    tangguh = 0
    for r in conn.execute(
            "SELECT u.jumlah - u.pokok AS bunga, u.tenor, c.ke FROM utang u JOIN utang_cicilan c ON c.utang_id = u.id "
            "WHERE u.status='aktif' AND u.tanggal < ? AND u.pokok IS NOT NULL AND u.jumlah > u.pokok AND u.tenor > 0 "
            "AND c.jatuh_tempo >= ?", (akhir, akhir)):
        tangguh += r["bunga"] // r["tenor"] + (r["bunga"] % r["tenor"] if r["ke"] == r["tenor"] else 0)
    return kredit - bayar - tangguh


def _posisi_keuangan(conn, akhir: str) -> dict:
    """Laporan posisi keuangan (neraca) per tanggal akhir (eksklusif), basis SAK EMKM sederhana:
    Aset (kas + aset tetap bersih) = Liabilitas (utang usaha) + Ekuitas (modal - prive + laba ditahan)."""
    kum = _ringkas_antara(conn, "0000-01-01", akhir)
    kas = _saldo_kas_sampai(conn, akhir)
    at = _ringkasan_aset(conn, akhir)
    utang = _sisa_utang_per(conn, akhir)
    aset = {"kas": kas, "aset_tetap": at["harga_perolehan"], "akumulasi_penyusutan": -at["akumulasi"],
            "bunga_dibayar_dimuka": max(0, -utang)}
    talangan = kum["talangan_masuk"] - kum["talangan_kembali"]
    kewajiban = {"utang_usaha": max(0, utang), "utang_pemilik": max(0, talangan)}
    if talangan < 0:                       # dikembalikan melebihi talangan: kelebihannya piutang kepada pemilik
        aset["piutang_pemilik"] = -talangan
    ekuitas = {"modal_disetor": kum["modal_masuk"], "prive": -kum["prive"], "laba_ditahan": kum["laba"]}
    total_aset, total_pasiva = sum(aset.values()), sum(kewajiban.values()) + sum(ekuitas.values())
    piutang = conn.execute("SELECT COALESCE(SUM(t.jumlah),0) FROM tagihan t JOIN pelanggan p ON p.username=t.username "
                           "WHERE t.status='belum' AND t.periode < ?", (akhir[:7],)).fetchone()[0]
    return {"per": (datetime.strptime(akhir, "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d") if akhir < "9999" else None,
            "aset": aset, "kewajiban": kewajiban, "ekuitas": ekuitas,
            "total_aset": total_aset, "total_pasiva": total_pasiva, "seimbang": total_aset == total_pasiva,
            "nilai_buku_aset": at["nilai_buku"], "piutang_belum_diakui": piutang}


@app.get("/api/keuangan/laporan")
def keuangan_laporan(periode: str, request: Request):
    """Laporan keuangan standar untuk satu bulan (atau 'YYYY' untuk satu tahun):
    laba rugi, arus kas (metode langsung), posisi keuangan, dan daftar aset tetap."""
    _wajib_admin(request)
    if re.fullmatch(r"\d{4}", periode or ""):
        awal, akhir = f"{periode}-01-01", f"{int(periode) + 1}-01-01"
        nama = f"Tahun {periode}"
    elif _periode_valid(periode):
        awal, akhir = _batas_periode(periode)
        nama = _nama_periode(periode)
    else:
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM atau YYYY.")
    with db() as conn:
        r = _ringkas_antara(conn, awal, akhir, periode)
        kat = r["per_kategori"]
        pendapatan = [{"nama": "Pendapatan langganan internet", "jumlah": r["pendapatan_langganan"],
                       "ket": f"{r['jumlah_pembayaran']} pembayaran"}]
        pendapatan += [{"nama": k["nama"], "jumlah": k["total"]} for k in kat if k["jenis"] == "masuk" and k["pengaruh_laba"]]
        beban_usaha = [{"nama": k["nama"], "jumlah": k["total"], "kredit": k["kredit"]} for k in kat
                       if k["jenis"] == "keluar" and k["pengaruh_laba"] and not k.get("aset") and k["nama"] != _KAT_BUNGA]
        beban_lain = [{"nama": k["nama"], "jumlah": k["total"]} for k in kat if k["nama"] == _KAT_BUNGA and k["jenis"] == "keluar"]
        bayar_aset = conn.execute(
            "SELECT COALESCE(SUM(t.jumlah),0) FROM transaksi t JOIN utang u ON u.id=t.utang_id "
            "JOIN kategori_kas k ON k.id=u.kategori_id WHERE t.status='aktif' AND k.umur_bulan > 0 "
            "AND t.tanggal >= ? AND t.tanggal < ?", (awal, akhir)).fetchone()[0]
        kas_awal, kas_akhir = _saldo_kas_sampai(conn, awal), _saldo_kas_sampai(conn, akhir)
        posisi = _posisi_keuangan(conn, akhir)
        aset_tetap = _ringkasan_aset(conn, akhir)
        tb = _buku_tertutup(conn, periode) if _periode_valid(periode) else None
    t_pend, t_usaha, t_lain = (sum(x["jumlah"] for x in L) for L in (pendapatan, beban_usaha, beban_lain))
    operasi = [{"nama": "Penerimaan dari pelanggan (langganan & penerimaan usaha)", "jumlah": r["pendapatan"]},
               {"nama": "Pembayaran beban usaha tunai", "jumlah": -r["beban_tunai"]},
               {"nama": "Pembayaran liabilitas pemasok (beban)", "jumlah": -(r["bayar_utang"] - bayar_aset)}]
    investasi = [{"nama": "Pembelian aset tetap tunai", "jumlah": -r["beli_aset_tunai"]},
                 {"nama": "Pembayaran liabilitas pembelian aset", "jumlah": -bayar_aset}]
    pendanaan = [{"nama": "Setoran modal pemilik", "jumlah": r["modal_masuk"]},
                 {"nama": "Pengambilan pribadi pemilik (prive)", "jumlah": -r["prive"]}]
    if r["talangan_masuk"] or r["talangan_kembali"]:
        pendanaan += [{"nama": "Dana talangan dari pemilik", "jumlah": r["talangan_masuk"]},
                      {"nama": "Pengembalian dana talangan pemilik", "jumlah": -r["talangan_kembali"]}]
    bersih = {k: sum(x["jumlah"] for x in L) for k, L in (("operasi", operasi), ("investasi", investasi), ("pendanaan", pendanaan))}
    return {
        "periode": periode, "nama": nama, "awal": awal,
        "akhir": (datetime.strptime(akhir, "%Y-%m-%d") - timedelta(days=1)).strftime("%Y-%m-%d"),
        "tutup_buku": dict(tb) if tb else None,
        "laba_rugi": {"pendapatan": pendapatan, "total_pendapatan": t_pend,
                      "beban_usaha": beban_usaha, "total_beban_usaha": t_usaha, "laba_usaha": t_pend - t_usaha,
                      "beban_lain": beban_lain, "total_beban_lain": t_lain, "laba_bersih": t_pend - t_usaha - t_lain,
                      "margin_persen": round((t_pend - t_usaha - t_lain) * 100 / t_pend) if t_pend else None},
        "arus_kas": {"operasi": operasi, "investasi": investasi, "pendanaan": pendanaan, "bersih": bersih,
                     "kenaikan": sum(bersih.values()), "kas_awal": kas_awal, "kas_akhir": kas_akhir,
                     "cocok": kas_awal + sum(bersih.values()) == kas_akhir},
        "posisi": posisi,
        "aset_tetap": aset_tetap,
        "pembelian_aset": r["beli_aset"],
    }


@app.get("/api/keuangan/valuasi")
def keuangan_valuasi(request: Request):
    """Bahan valuasi usaha (khusus owner), mengikuti cara penilai usaha ISP/jasa langganan kecil:
    - Kinerja dari 12 bulan lengkap terakhir (TTM); bila data belum setahun, run-rate bulan lengkap yang ada (x12).
    - EBITDA = laba + penyusutan + bunga, DIKURANGI bagian admin wilayah (bagi hasil) karena itu hak pihak lain.
      Normalisasi gaji pengelola (owner yang tidak digaji) dilakukan di layar.
    - MRR bersih = harga paket − diskon pelanggan berbayar aktif.
    - Indikator kualitas yang dipakai penilai untuk memilih pengali: churn, tingkat penagihan, pertumbuhan pelanggan,
      margin EBITDA, lama data. Pengali & bobot dipilih di layar; server hanya menyediakan data."""
    _wajib_owner(request, "Valuasi hanya bisa dilihat owner.")
    hari = datetime.now()
    periode_ini = hari.strftime("%Y-%m")
    with db() as conn:
        posisi = _posisi_keuangan(conn, (hari + timedelta(days=1)).strftime("%Y-%m-%d"))
        pel = conn.execute(
            "SELECT COUNT(*) AS n, COALESCE(SUM(MAX(0, k.harga - COALESCE(p.diskon, 0))),0) AS mrr, "
            "COALESCE(SUM(k.harga),0) AS mrr_kotor FROM pelanggan p JOIN paket k ON k.id = p.paket_id "
            "WHERE p.status='aktif' AND p.gratis=0").fetchone()
        n_gratis = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE status='aktif' AND gratis=1").fetchone()[0]
        mulai = [r[0] for r in (
            conn.execute("SELECT MIN(substr(tgl_bayar,1,7)) FROM tagihan WHERE status='lunas'").fetchone(),
            conn.execute("SELECT MIN(substr(tanggal,1,7)) FROM transaksi WHERE status='aktif'").fetchone(),
            conn.execute("SELECT MIN(substr(tanggal,1,7)) FROM utang WHERE status='aktif'").fetchone()) if r[0]]
        awal_data = min(mulai) if mulai else periode_ini
        # Bulan lengkap terakhir, maks. 12 (TTM). Bulan berjalan belum selesai; bila belum ada, pakai bulan berjalan.
        bulan = []
        p = _geser_periode(periode_ini, -1)
        while p >= awal_data and len(bulan) < 12:
            bulan.append(p)
            p = _geser_periode(p, -1)
        if not bulan:
            bulan = [periode_ini]
        # Bagian admin wilayah per bulan (bagi hasil): 40% dari laba bersih WILAYAH ITU SAJA (bukan seluruh usaha), hanya
        # untuk wilayah yang punya admin wilayah (pemegang kas). Bukan milik pemilik usaha, jadi mengurangi EBITDA.
        admin_wil: dict = {}
        try:
            for (kode,) in conn.execute("SELECT kode FROM lokasi WHERE kode != 1 AND pj_kas IS NOT NULL AND pj_kas != ''").fetchall():
                for b in _bagi_hasil_wilayah(conn, kode)["bulan"]:
                    admin_wil[b["periode"]] = admin_wil.get(b["periode"], 0) + b["bagian_admin"]
        except sqlite3.OperationalError:
            pass
        rinci = []
        for per in reversed(bulan):
            r = _ringkas_periode(conn, per)
            bunga = sum(k["total"] for k in r["per_kategori"] if k["nama"] == _KAT_BUNGA and k["jenis"] == "keluar")
            adm = admin_wil.get(per, 0)
            # Bulan yang bukunya sudah ditutup: bagian admin sudah menjadi beban di laba (jangan dikurangi dua kali).
            rinci.append({"periode": per, "pendapatan": r["pendapatan"], "beban": r["beban"], "laba": r["laba"],
                          "penyusutan": r["penyusutan"], "bunga": bunga, "bagian_admin_wilayah": adm,
                          "bagian_admin_tercatat": r["bagi_hasil_admin"],
                          "ebitda": r["laba"] + r["penyusutan"] + bunga - (adm - r["bagi_hasil_admin"])})
        # --- indikator kualitas ---
        def aktif_pada(tgl: str) -> int:
            return conn.execute(
                "SELECT COUNT(*) FROM pelanggan WHERE gratis = 0 AND (tgl_pasang IS NULL OR tgl_pasang <= ?) "
                "AND (status = 'aktif' OR (berhenti_sejak IS NOT NULL AND berhenti_sejak > ?))", (tgl, tgl)).fetchone()[0]
        enam_lalu = _geser_periode(periode_ini, -6) + "-01"
        aktif_6 = aktif_pada(enam_lalu)
        berhenti_6 = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE gratis = 0 AND status = 'berhenti' "
                                  "AND berhenti_sejak >= ? AND berhenti_sejak < ?", (enam_lalu, periode_ini + "-01")).fetchone()[0]
        rata_aktif = (aktif_6 + pel["n"]) / 2 or 1
        churn = round(berhenti_6 / rata_aktif / 6 * 100, 2) if aktif_6 else None
        tiga = [_geser_periode(periode_ini, -i) for i in (1, 2, 3)]
        tg = conn.execute(f"SELECT COALESCE(SUM(jumlah),0), COALESCE(SUM(CASE WHEN status='lunas' THEN jumlah END),0) "
                          f"FROM tagihan WHERE periode IN ({','.join('?' * 3)})", tiga).fetchone()
        tagih = round(tg[1] * 100 / tg[0], 1) if tg[0] else None
        tumbuh = round((pel["n"] - aktif_6) * 100 / aktif_6, 1) if aktif_6 else None
        try:
            pasang = conn.execute(
                "SELECT COUNT(DISTINCT p.id), COALESCE(SUM(m.jumlah * COALESCE(m.harga_satuan, 0)),0) FROM pemasangan p "
                "LEFT JOIN gudang_mutasi m ON m.pemasangan_id = p.id AND m.status = 'aktif' WHERE p.status = 'aktif'").fetchone()
        except sqlite3.OperationalError:
            pasang = (0, 0)
    n = len(rinci)
    rata = {k: round(sum(x[k] for x in rinci) / n) for k in ("pendapatan", "laba", "ebitda", "bagian_admin_wilayah")}
    ttm = n >= 12
    ebitda_tahunan = sum(x["ebitda"] for x in rinci) if ttm else rata["ebitda"] * 12
    pendapatan_tahunan = sum(x["pendapatan"] for x in rinci) if ttm else rata["pendapatan"] * 12
    akhir3 = rinci[-3:]
    utang = posisi["kewajiban"].get("utang_usaha", 0) + posisi["kewajiban"].get("utang_pemilik", 0)
    return {
        "per": hari.strftime("%Y-%m-%d"), "mulai_usaha": awal_data,
        "umur_bulan": max(1, _bulan_ke(periode_ini + "-01") - _bulan_ke(awal_data + "-01") + 1),
        "nilai_buku": posisi["total_aset"] - sum(posisi["kewajiban"].values()),
        "kas": posisi["aset"]["kas"], "aset_tetap_buku": posisi["nilai_buku_aset"], "utang": utang,
        "neraca_seimbang": posisi["seimbang"],
        "pelanggan_berbayar": pel["n"], "pelanggan_gratis": n_gratis, "mrr": pel["mrr"], "mrr_kotor": pel["mrr_kotor"],
        "arpu": round(pel["mrr"] / pel["n"]) if pel["n"] else 0, "arr": pel["mrr"] * 12,
        "bulan_dihitung": rinci, "rata_bulanan": rata, "ttm": ttm,
        "ebitda_tahunan": ebitda_tahunan, "pendapatan_tahunan": pendapatan_tahunan,
        "ebitda_runrate": round(sum(x["ebitda"] for x in akhir3) / len(akhir3)) * 12,
        "kualitas": {"churn_bulanan": churn, "berhenti_6_bulan": berhenti_6, "tingkat_tagih": tagih,
                     "pertumbuhan_6_bulan": tumbuh, "pelanggan_6_bulan_lalu": aktif_6,
                     "margin_ebitda": round(ebitda_tahunan * 100 / pendapatan_tahunan, 1) if pendapatan_tahunan else None,
                     "bulan_data": n},
        "pemasangan": {"jumlah": pasang[0], "material_rata": round(pasang[1] / pasang[0]) if pasang[0] else None},
    }


@app.get("/api/keuangan/keseluruhan")
def keuangan_keseluruhan(request: Request):
    """Gambaran keuangan sejak data pertama tercatat sampai bulan ini."""
    _wajib_admin(request)
    periode_ini = datetime.now().strftime("%Y-%m")
    with db() as conn:
        awal = [r[0] for r in (
            conn.execute("SELECT MIN(substr(tgl_bayar,1,7)) FROM tagihan WHERE status='lunas' AND tgl_bayar IS NOT NULL").fetchone(),
            conn.execute("SELECT MIN(substr(tanggal,1,7)) FROM transaksi WHERE status='aktif'").fetchone(),
            conn.execute("SELECT MIN(substr(tanggal,1,7)) FROM utang WHERE status='aktif'").fetchone(),
        ) if r[0] and _periode_valid(r[0])]
        mulai = min(awal) if awal else periode_ini
        mulai = max(mulai, _geser_periode(periode_ini, -119))     # maks. 10 tahun ditampilkan
        bulanan, kategori = [], {}
        p, laba_kum, saldo = mulai, 0, _saldo_kas_sampai(conn, f"{mulai}-01")
        while p <= periode_ini:
            r = _ringkas_periode(conn, p)
            laba_kum += r["laba"]
            saldo += r["arus_kas"]
            b = {k: r[k] for k in ("periode", "pendapatan", "pendapatan_langganan", "pendapatan_lain", "beban",
                                   "laba", "modal_masuk", "prive", "bayar_utang", "arus_kas", "penyusutan", "beli_aset")}
            b.update(laba_kumulatif=laba_kum, saldo_akhir=saldo)
            bulanan.append(b)
            for k in r["per_kategori"]:
                g = kategori.setdefault(k["id"], {**k, "total": 0, "n": 0, "kredit": 0})
                g["total"] += k["total"]
                g["n"] += k["n"]
                g["kredit"] += k["kredit"]
            p = _geser_periode(p, 1)
        saldo_kas = _saldo_kas_sampai(conn, (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d"))
        utang_info = _ringkas_utang(conn)
        # Bunga cicilan yang jatuh tempo setelah bulan ini belum menjadi beban, jadi juga belum
        # menjadi kewajiban yang sudah terjadi (dikurangkan dari sisa utang di neraca).
        bunga_tangguh = _bunga_diakui(conn, _batas_periode(periode_ini)[1], "9999-12-31")[0]
        # Piutang = tagihan belum dibayar s/d bulan berjalan. Tagihan bulan depan yang sudah dibuat lebih dulu belum jatuh
        # tempo, jadi belum piutang (sama dengan Ikhtisar Bulanan).
        piutang = conn.execute(
            "SELECT COALESCE(SUM(t.jumlah),0), COUNT(*), COUNT(DISTINCT t.username) FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username WHERE t.status='belum' AND t.periode <= ?", (periode_ini,)).fetchone()
        pelanggan = conn.execute(
            "SELECT SUM(status='aktif' AND gratis=0), SUM(status='aktif' AND gratis=1), SUM(status='berhenti') FROM pelanggan").fetchone()
        jml_trx = conn.execute("SELECT COUNT(*) FROM transaksi WHERE status='aktif'").fetchone()[0]
        jml_bayar = conn.execute("SELECT COUNT(*) FROM tagihan WHERE status='lunas'").fetchone()[0]
        insentif = conn.execute(
            "SELECT COALESCE(SUM(t.jumlah),0) FROM transaksi t JOIN kategori_kas k ON k.id=t.kategori_id "
            "WHERE t.status='aktif' AND k.nama=?", (_KAT_INSENTIF,)).fetchone()[0]
    total = {k: sum(b[k] for b in bulanan) for k in ("pendapatan", "pendapatan_langganan", "pendapatan_lain", "beban",
                                                      "laba", "modal_masuk", "prive", "bayar_utang", "penyusutan", "beli_aset")}
    tahunan: dict[str, dict] = {}
    for b in bulanan:
        t = tahunan.setdefault(b["periode"][:4], {"tahun": b["periode"][:4], "pendapatan": 0, "beban": 0, "laba": 0, "bulan": 0})
        for k in ("pendapatan", "beban", "laba"):
            t[k] += b[k]
        t["bulan"] += 1
    ada_data = [b for b in bulanan if b["pendapatan"] or b["beban"]]
    # Neraca per akhir bulan ini. Aset = Kewajiban + Ekuitas harus selalu seimbang;
    # bila tidak, ada data yang janggal dan ditampilkan sebagai peringatan.
    with db() as conn:
        neraca = _posisi_keuangan(conn, _batas_periode(periode_ini)[1])
    total_aset, total_pasiva = neraca["total_aset"], neraca["total_pasiva"]
    peringatan = []
    if total_aset != total_pasiva:
        peringatan.append(f"Neraca tidak seimbang (selisih {_rp(total_aset - total_pasiva)}). Periksa transaksi bertanggal di masa depan atau data yang diubah langsung di database.")
    with db() as conn:
        abaikan = _kas_minus_diabaikan(conn)
        conn.commit()
        try:
            tertutup = {r[0] for r in conn.execute("SELECT periode FROM tutup_buku").fetchall()}
        except sqlite3.OperationalError:
            tertutup = set()
    # Selama buku masih terbuka, kas minus sering hanya karena pemasukan belum dicatat; peringatan
    # baru ditampilkan untuk bulan yang bukunya sudah ditutup (saat tutup buku sudah diingatkan).
    minus = [b["periode"] for b in bulanan if b["saldo_akhir"] < 0 and b["periode"] in tertutup
             and not (abaikan and b["periode"] <= abaikan)]
    if minus:
        peringatan.append(f"Saldo kas tercatat negatif pada {', '.join(_nama_periode(p) for p in minus[:6])}"
                          f"{' dan bulan lain' if len(minus) > 6 else ''}. Uang tidak mungkin minus — kemungkinan ada "
                          "setoran modal/pemasukan yang belum dicatat, atau pengeluaran tercatat dobel.")
    return {
        "mulai": mulai, "sampai": periode_ini, "jumlah_bulan": len(bulanan),
        "total": total, "saldo_kas": saldo_kas,
        "rata_laba": int(total["laba"] / len(ada_data)) if ada_data else 0,
        "terbaik": max(ada_data, key=lambda b: b["laba"])["periode"] if ada_data else None,
        "terburuk": min(ada_data, key=lambda b: b["laba"])["periode"] if ada_data else None,
        "modal_kembali_persen": round(total["laba"] * 100 / total["modal_masuk"]) if total["modal_masuk"] else None,
        "insentif_dibayar": insentif,
        "utang": utang_info,
        "piutang": {"total": piutang[0], "jumlah": piutang[1], "pelanggan": piutang[2]},
        "pelanggan": {"berbayar": pelanggan[0] or 0, "gratis": pelanggan[1] or 0, "berhenti": pelanggan[2] or 0},
        "jumlah_transaksi": jml_trx, "jumlah_pembayaran": jml_bayar,
        "neraca": {**neraca, "piutang_belum_diakui": piutang[0], "bunga_belum_jatuh_tempo": bunga_tangguh},
        "peringatan": peringatan,
        "bulanan": bulanan, "tahunan": list(tahunan.values()),
        "per_kategori": sorted(kategori.values(), key=lambda g: -g["total"]),
    }

@app.get("/api/keuangan/kategori")
def keuangan_kategori(request: Request):
    _wajib_admin(request)
    with db() as conn:
        rows = conn.execute("SELECT k.id, k.nama, k.jenis, k.pengaruh_laba, k.aktif, k.khusus, k.umur_bulan, "
                            "(SELECT COUNT(*) FROM transaksi t WHERE t.kategori_id=k.id) + "
                            "(SELECT COUNT(*) FROM utang u WHERE u.kategori_id=k.id) AS dipakai FROM kategori_kas k "
                            "ORDER BY k.jenis DESC, k.umur_bulan IS NOT NULL, k.id").fetchall()
    bawaan = _nama_kategori_bawaan()
    return {"kategori": [dict(r, bawaan=r["nama"] in bawaan or bool(r["khusus"])) for r in rows]}


class KategoriIn(BaseModel):
    nama: str
    jenis: str
    pengaruh_laba: bool = True
    umur_bulan: Optional[int] = None     # diisi (48/96) = kategori aset tetap yang disusutkan


def _nama_kategori_bawaan() -> set:
    return ({n for n, _j, _l in _KATEGORI_AWAL} | {n for n, _u in _KAT_ASET_AWAL}
            | {_KAT_BAYAR_UTANG, _KAT_INSENTIF, _KAT_BUNGA, _KAT_TALANGAN_MASUK, _KAT_TALANGAN_KEMBALI})


@app.post("/api/keuangan/kategori")
def keuangan_tambah_kategori(d: KategoriIn, request: Request):
    _wajib_admin(request)
    nama = d.nama.strip()
    if not nama or len(nama) > 80 or d.jenis not in ("masuk", "keluar"):
        raise HTTPException(status_code=400, detail="Nama kategori wajib (maks. 80 karakter) dan jenis masuk/keluar.")
    if d.umur_bulan is not None and (d.jenis != "keluar" or d.umur_bulan not in (48, 96)):
        raise HTTPException(status_code=400, detail="Umur aset tetap: 48 bulan (4 tahun) atau 96 bulan (8 tahun), khusus pengeluaran.")
    if d.umur_bulan and not nama.lower().startswith("aset"):
        nama = f"Aset: {nama}"
    with db() as conn:
        try:
            cur = conn.execute("INSERT INTO kategori_kas (nama, jenis, pengaruh_laba, umur_bulan) VALUES (?,?,?,?)",
                               (nama, d.jenis, int(d.pengaruh_laba or bool(d.umur_bulan)), d.umur_bulan))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Kategori itu sudah ada.")
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_kategori", f"tambah kategori {d.jenis}: {nama}"
                    + (f" (aset tetap, {d.umur_bulan // 12} th)" if d.umur_bulan else ""))
    return {"id": cur.lastrowid, "nama": nama}


@app.delete("/api/keuangan/kategori/{kid}")
def keuangan_hapus_kategori(kid: int, request: Request, pindah_ke: Optional[int] = None):
    """Owner: hapus kategori buatan sendiri. Bila sudah dipakai, transaksi & liabilitasnya
    dipindahkan dulu ke kategori lain (jenis sama). Kategori bawaan tidak bisa dihapus."""
    _wajib_owner(request, "Menghapus kategori hanya bisa dilakukan owner.")
    with db() as conn:
        k = conn.execute("SELECT * FROM kategori_kas WHERE id=?", (kid,)).fetchone()
        if not k:
            raise HTTPException(status_code=404, detail="Kategori tidak ditemukan.")
        if k["khusus"] or k["nama"] in _nama_kategori_bawaan():
            raise HTTPException(status_code=400, detail="Kategori bawaan tidak bisa dihapus.")
        tgl = [r[0] for r in conn.execute("SELECT tanggal FROM transaksi WHERE kategori_id=? UNION ALL "
                                          "SELECT tanggal FROM utang WHERE kategori_id=?", (kid, kid))]
        tujuan = None
        if tgl:
            if pindah_ke is None:
                raise HTTPException(status_code=400, detail=f"Kategori ini dipakai {len(tgl)} catatan. Pilih kategori tujuan pemindahan.")
            tujuan = conn.execute("SELECT * FROM kategori_kas WHERE id=?", (pindah_ke,)).fetchone()
            if not tujuan or tujuan["id"] == kid or tujuan["jenis"] != k["jenis"] or tujuan["khusus"]:
                raise HTTPException(status_code=400, detail="Kategori tujuan harus kategori lain dengan jenis yang sama.")
            _wajib_buku_terbuka(conn, *tgl)
            conn.execute("UPDATE transaksi SET kategori_id=? WHERE kategori_id=?", (pindah_ke, kid))
            conn.execute("UPDATE utang SET kategori_id=? WHERE kategori_id=?", (pindah_ke, kid))
        conn.execute("DELETE FROM kategori_kas WHERE id=?", (kid,))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_kategori", f"hapus kategori {k['jenis']}: {k['nama']}"
                    + (f" — {len(tgl)} catatan dipindah ke {tujuan['nama']}" if tujuan else ""))
    return {"ok": True, "dipindah": len(tgl)}


def _daftar_utang(conn, hanya_belum: bool = False) -> list[dict]:
    rows = conn.execute(
        "SELECT u.*, k.nama AS kategori, "
        "(SELECT COALESCE(SUM(t.jumlah),0) FROM transaksi t WHERE t.utang_id = u.id AND t.status='aktif') AS dibayar "
        "FROM utang u JOIN kategori_kas k ON k.id = u.kategori_id "
        "ORDER BY u.status, COALESCE(u.jatuh_tempo, '9999-12-31'), u.id DESC"
    ).fetchall()
    hasil = []
    hari = datetime.now().strftime("%Y-%m-%d")
    jadwal_semua: dict[int, list] = {}
    for c in conn.execute("SELECT utang_id, ke, jatuh_tempo, jumlah FROM utang_cicilan ORDER BY utang_id, ke"):
        jadwal_semua.setdefault(c[0], []).append({"ke": c[1], "jatuh_tempo": c[2], "jumlah": c[3]})
    for r in rows:
        d = dict(r)
        d["sisa"] = d["jumlah"] - d["dibayar"] if d["status"] == "aktif" else 0
        d["lunas"] = d["status"] == "aktif" and d["sisa"] <= 0
        d["bunga"] = max(0, d["jumlah"] - d["pokok"]) if d.get("pokok") is not None else 0
        jadwal = jadwal_semua.get(d["id"])
        if jadwal:
            # Pembayaran (di luar uang muka) menutup cicilan berurutan dari yang pertama
            tertutup = max(0, d["dibayar"] - (d.get("uang_muka") or 0))
            kum, berikut, tertunggak = 0, None, 0
            for c in jadwal:
                awal_c, kum = kum, kum + c["jumlah"]
                dibayar_c = min(c["jumlah"], max(0, tertutup - awal_c))
                c["dibayar"], c["sisa"] = dibayar_c, c["jumlah"] - dibayar_c
                c["status"] = ("lunas" if c["sisa"] <= 0 else
                               ("terlambat" if c["jatuh_tempo"] < hari else ("sebagian" if dibayar_c else "belum")))
                if c["sisa"] > 0 and c["jatuh_tempo"] < hari:
                    tertunggak += c["sisa"]
                if berikut is None and c["sisa"] > 0:
                    berikut = c
            d["jadwal"] = jadwal
            d["jatuh_tempo_akhir"] = jadwal[-1]["jatuh_tempo"]
            d["cicilan_lunas"] = sum(1 for c in jadwal if c["status"] == "lunas")
            if berikut and d["status"] == "aktif":
                d["jatuh_tempo"] = berikut["jatuh_tempo"]          # yang dipakai pengingat & urutan
                d["cicilan_ke"] = berikut["ke"]
                d["tagihan_berikut"] = min(berikut["sisa"], d["sisa"])
            d["tertunggak"] = tertunggak
            d["lewat_tempo"] = bool(d["status"] == "aktif" and tertunggak > 0)
        else:
            d["tagihan_berikut"] = d["sisa"]
            d["lewat_tempo"] = bool(d["status"] == "aktif" and d["sisa"] > 0 and d["jatuh_tempo"] and d["jatuh_tempo"] < hari)
            d["tertunggak"] = d["sisa"] if d["lewat_tempo"] else 0
        if hanya_belum and (d["status"] != "aktif" or d["sisa"] <= 0):
            continue
        hasil.append(d)
    hasil.sort(key=lambda u: (u["status"], u["jatuh_tempo"] or "9999-12-31", -u["id"]))
    return hasil


def _ringkas_utang(conn) -> dict:
    belum = _daftar_utang(conn, hanya_belum=True)
    lewat = [u for u in belum if u["lewat_tempo"]]
    tempo = sorted((u for u in belum if u["jatuh_tempo"]), key=lambda u: u["jatuh_tempo"])
    return {"sisa": sum(u["sisa"] for u in belum), "jumlah": len(belum),
            "lewat_tempo": len(lewat), "lewat_tempo_total": sum(u["tertunggak"] for u in lewat),
            "terdekat": ({"pemasok": tempo[0]["pemasok"], "sisa": tempo[0]["tagihan_berikut"],
                          "jatuh_tempo": tempo[0]["jatuh_tempo"], "cicilan_ke": tempo[0].get("cicilan_ke"),
                          "tenor": tempo[0].get("tenor")} if tempo else None)}


class UtangIn(BaseModel):
    tanggal: str
    pemasok: str
    kategori_id: int
    jumlah: int                         # harga barang/jasa (pokok)
    jatuh_tempo: Optional[str] = None   # sekali bayar; untuk cicilan = jatuh tempo cicilan pertama
    keterangan: Optional[str] = None
    uang_muka: int = 0
    metode_uang_muka: str = "tunai"
    tenor: Optional[int] = None         # diisi = cicilan bulanan sebanyak ini
    cicilan: Optional[int] = None       # nominal per bulan (termasuk bunga/biaya)
    qty: Optional[float] = None
    satuan: Optional[str] = None
    barang_id: Optional[int] = None     # pembelian material: langsung menambah stok barang warehouse ini (sebanyak qty)


def _cek_barang_beli(d) -> None:
    """Pembelian yang masuk stok warehouse wajib berupa pengeluaran dengan banyaknya barang."""
    if d.barang_id is None:
        return
    if getattr(d, "jenis", "keluar") != "keluar":
        raise HTTPException(status_code=400, detail="Yang bisa dimasukkan ke stok warehouse hanya pengeluaran (pembelian).")
    if not d.qty or d.qty <= 0:
        raise HTTPException(status_code=400, detail="Isi banyaknya barang yang dibeli supaya stok warehouse bertambah sejumlah itu.")


class BayarUtangIn(BaseModel):
    tanggal: str
    jumlah: int
    metode: str = "tunai"
    keterangan: Optional[str] = None


def _id_kat_bayar_utang(conn) -> int:
    return conn.execute("SELECT id FROM kategori_kas WHERE khusus = 1 AND nama = ?", (_KAT_BAYAR_UTANG,)).fetchone()[0]


def _catat_bayar_utang(conn, utang_id: int, d: BayarUtangIn, oleh: str) -> int:
    cur = conn.execute(
        "INSERT INTO transaksi (tanggal, jenis, kategori_id, jumlah, metode, keterangan, dicatat_oleh, dicatat_pada, utang_id) "
        "VALUES (?, 'keluar', ?, ?, ?, ?, ?, ?, ?)",
        (d.tanggal, _id_kat_bayar_utang(conn), d.jumlah, d.metode, (d.keterangan or "").strip()[:500] or None,
         oleh, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), utang_id),
    )
    _beri_nomor(conn, cur.lastrowid)
    return cur.lastrowid


# ------------------------------------------------------------
# Nota (foto/PDF bukti transaksi). Disimpan sebagai berkas di folder NOTA_FOLDER
# dengan nama acak; database hanya menyimpan metadata. Tidak pernah dihapus
# permanen: "hapus" hanya menandai, berkasnya tetap ada sebagai jejak audit.
# ------------------------------------------------------------

_JENIS_NOTA = {  # tanda tangan berkas (magic bytes) -> (mime, ekstensi)
    b"\xff\xd8\xff": ("image/jpeg", "jpg"),
    b"\x89PNG\r\n\x1a\n": ("image/png", "png"),
    b"%PDF-": ("application/pdf", "pdf"),
}


def _folder_nota() -> str:
    folder = os.path.join(_env("INDESO_DATA_DIR", BASE_DIR), CONFIG["NOTA_FOLDER"])
    os.makedirs(folder, exist_ok=True)
    return folder


def init_nota_db() -> None:
    with db(polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS nota (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pemilik TEXT NOT NULL CHECK (pemilik IN ('transaksi','utang')),
                pemilik_id INTEGER NOT NULL,
                berkas TEXT NOT NULL UNIQUE,
                mime TEXT NOT NULL,
                ukuran INTEGER NOT NULL,
                nama_asli TEXT,
                diunggah_oleh TEXT NOT NULL,
                diunggah_pada TEXT NOT NULL,
                dihapus_oleh TEXT,
                dihapus_pada TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_nota_pemilik ON nota(pemilik, pemilik_id)")
        conn.execute("CREATE TABLE IF NOT EXISTS status_sistem (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        conn.commit()


def _jenis_berkas(isi: bytes) -> Optional[tuple[str, str]]:
    for awal, jenis in _JENIS_NOTA.items():
        if isi.startswith(awal):
            return jenis
    if isi[:4] == b"RIFF" and isi[8:12] == b"WEBP":
        return "image/webp", "webp"
    return None


def _ambil_pemilik_nota(conn, pemilik: str, pid: int):
    tabel = {"transaksi": "transaksi", "utang": "utang"}.get(pemilik)
    if not tabel:
        raise HTTPException(status_code=404, detail="Jenis tidak dikenal.")
    r = conn.execute(f"SELECT * FROM {tabel} WHERE id = ?", (pid,)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="Transaksi tidak ditemukan.")
    return r


def _boleh_kelola_nota(request: Request, item) -> None:
    """Owner boleh kapan saja. Admin: hanya pada catatannya sendiri, dalam 24 jam."""
    if request.state.peran == "owner":
        return
    if item["dicatat_oleh"] != request.state.user:
        raise HTTPException(status_code=403, detail="Hanya pencatat atau owner yang bisa menambah/menghapus nota.")
    if datetime.now() - datetime.strptime(item["dicatat_pada"], "%Y-%m-%d %H:%M:%S") > timedelta(hours=24):
        raise HTTPException(status_code=403, detail="Lewat 24 jam sejak dicatat — minta owner untuk menambah nota.")


def _daftar_nota(conn, pemilik: str, ids: list[int]) -> dict[int, list[dict]]:
    if not ids:
        return {}
    tanda = ",".join("?" * len(ids))
    hasil: dict[int, list[dict]] = {}
    for r in conn.execute(
        f"SELECT id, pemilik_id, mime, ukuran, nama_asli, diunggah_oleh, diunggah_pada FROM nota "
        f"WHERE pemilik = ? AND pemilik_id IN ({tanda}) AND dihapus_pada IS NULL ORDER BY id", [pemilik, *ids]
    ):
        hasil.setdefault(r["pemilik_id"], []).append(dict(r))
    return hasil


@app.post("/api/keuangan/{pemilik}/{pid}/nota")
async def unggah_nota(pemilik: str, pid: int, request: Request):
    """Isi body = berkas mentah (JPEG/PNG/WEBP/PDF), nama asli di header X-Nama-Berkas.
    Tidak memakai multipart supaya tidak perlu dependensi tambahan."""
    _wajib_admin(request)
    batas = CONFIG["NOTA_MAKS_MB"] * 1024 * 1024
    if int(request.headers.get("content-length") or 0) > batas:
        raise HTTPException(status_code=413, detail=f"Berkas maksimal {CONFIG['NOTA_MAKS_MB']} MB.")
    isi = await request.body()
    if not isi or len(isi) > batas:
        raise HTTPException(status_code=413 if isi else 400,
                            detail=f"Berkas kosong atau lebih dari {CONFIG['NOTA_MAKS_MB']} MB.")
    jenis = _jenis_berkas(isi)
    if not jenis:
        raise HTTPException(status_code=415, detail="Hanya foto (JPG/PNG/WEBP) atau PDF.")
    nama_asli = re.sub(r"[^\w .()-]", "_", request.headers.get("x-nama-berkas", ""))[:120] or None

    def simpan():
        with db() as conn:
            item = _ambil_pemilik_nota(conn, pemilik, pid)
            if item["status"] != "aktif":
                raise HTTPException(status_code=400, detail="Transaksi sudah dibatalkan.")
            _boleh_kelola_nota(request, item)
            n = conn.execute("SELECT COUNT(*) FROM nota WHERE pemilik=? AND pemilik_id=? AND dihapus_pada IS NULL",
                             (pemilik, pid)).fetchone()[0]
            if n >= CONFIG["NOTA_MAKS_PER_ITEM"]:
                raise HTTPException(status_code=400, detail=f"Maksimal {CONFIG['NOTA_MAKS_PER_ITEM']} nota per transaksi.")
            berkas = f"{datetime.now().strftime('%Y%m')}/{secrets.token_hex(12)}.{jenis[1]}"
            path = os.path.join(_folder_nota(), berkas)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(isi)
            cur = conn.execute(
                "INSERT INTO nota (pemilik, pemilik_id, berkas, mime, ukuran, nama_asli, diunggah_oleh, diunggah_pada) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (pemilik, pid, berkas, jenis[0], len(isi), nama_asli, _oleh(request),
                 datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
            conn.commit()
            return cur.lastrowid

    nid = await asyncio.to_thread(simpan)
    kode = f"#U{pid}" if pemilik == "utang" else f"#{pid}"
    catat_aktivitas(_oleh(request), "nota_unggah", f"{kode}: nota {jenis[1].upper()} {round(len(isi) / 1024)} KB")
    return {"id": nid}


@app.get("/api/keuangan/nota/{nid}")
def lihat_nota(nid: int, request: Request):
    _wajib_admin(request)
    with db() as conn:
        r = conn.execute("SELECT berkas, mime, nama_asli FROM nota WHERE id = ?", (nid,)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="Nota tidak ditemukan.")
    path = os.path.realpath(os.path.join(_folder_nota(), r["berkas"]))
    if not path.startswith(os.path.realpath(_folder_nota()) + os.sep) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Berkas nota tidak ada di server.")
    return FileResponse(path, media_type=r["mime"], headers={
        "Content-Disposition": f'inline; filename="nota-{nid}.{r["berkas"].rsplit(".", 1)[-1]}"',
        "Cache-Control": "private, max-age=3600",
    })


@app.delete("/api/keuangan/nota/{nid}")
def hapus_nota(nid: int, request: Request):
    _wajib_admin(request)
    with db() as conn:
        r = conn.execute("SELECT * FROM nota WHERE id = ? AND dihapus_pada IS NULL", (nid,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Nota tidak ditemukan.")
        item = _ambil_pemilik_nota(conn, r["pemilik"], r["pemilik_id"])
        _boleh_kelola_nota(request, item)
        _wajib_buku_terbuka(conn, item["tanggal"])
        conn.execute("UPDATE nota SET dihapus_oleh=?, dihapus_pada=? WHERE id=?",
                     (_oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), nid))
        conn.commit()
    kode = f"#U{r['pemilik_id']}" if r["pemilik"] == "utang" else f"#{r['pemilik_id']}"
    catat_aktivitas(_oleh(request), "nota_hapus", f"{kode}: nota #{nid} dihapus (berkas tetap disimpan)")
    return {"ok": True}


def _tanpa_nota(conn, awal: str, akhir: str) -> dict:
    """Pengeluaran >= NOTA_WAJIB_DI_ATAS yang belum punya nota (transaksi tunai + pembelian kredit)."""
    batas = CONFIG["NOTA_WAJIB_DI_ATAS"]
    trx = conn.execute(
        "SELECT t.id, t.tanggal, t.jumlah, k.nama AS kategori, t.keterangan, t.dicatat_oleh FROM transaksi t "
        "JOIN kategori_kas k ON k.id = t.kategori_id "
        "WHERE t.status='aktif' AND t.jenis='keluar' AND t.utang_id IS NULL AND t.jumlah >= ? "
        "AND t.tanggal >= ? AND t.tanggal < ? AND k.pengaruh_laba = 1 "
        "AND NOT EXISTS (SELECT 1 FROM nota n WHERE n.pemilik='transaksi' AND n.pemilik_id=t.id AND n.dihapus_pada IS NULL)",
        (batas, awal, akhir)).fetchall()
    utg = conn.execute(
        "SELECT u.id, u.tanggal, u.jumlah, k.nama AS kategori, u.pemasok AS keterangan, u.dicatat_oleh FROM utang u "
        "JOIN kategori_kas k ON k.id = u.kategori_id WHERE u.status='aktif' AND u.jumlah >= ? "
        "AND u.tanggal >= ? AND u.tanggal < ? "
        "AND NOT EXISTS (SELECT 1 FROM nota n WHERE n.pemilik='utang' AND n.pemilik_id=u.id AND n.dihapus_pada IS NULL)",
        (batas, awal, akhir)).fetchall()
    daftar = [dict(r, kode=f"#{r['id']}") for r in trx] + [dict(r, kode=f"#U{r['id']}") for r in utg]
    return {"batas": batas, "jumlah": len(daftar), "total": sum(d["jumlah"] for d in daftar),
            "daftar": sorted(daftar, key=lambda d: -d["jumlah"])[:20]}


def _cek_tanggal_lalu(t: str, label: str = "Tanggal") -> None:
    if not _tanggal_valid(t):
        raise HTTPException(status_code=400, detail=f"{label} tidak valid.")
    if t > (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d"):
        raise HTTPException(status_code=400, detail=f"{label} tidak boleh di masa depan.")


# ------------------------------------------------------------
# Tutup buku. Setelah owner memeriksa satu bulan, bulan itu dikunci: tidak ada transaksi,
# pelunasan, utang, pembayaran, atau penghapusan yang boleh bertanggal di bulan itu, supaya
# laporan yang sudah dikirim/diperiksa tidak berubah diam-diam. Koreksi dicatat di bulan
# berjalan, atau owner membuka kembali bukunya dengan alasan (tercatat di log).
# ------------------------------------------------------------

def _buku_tertutup(conn, tanggal: Optional[str]):
    if not tanggal:
        return None
    try:
        return conn.execute("SELECT * FROM tutup_buku WHERE periode = ?", (str(tanggal)[:7],)).fetchone()
    except sqlite3.OperationalError:
        return None


def _wajib_buku_terbuka(conn, *tanggal: Optional[str]) -> None:
    for t in tanggal:
        r = _buku_tertutup(conn, t)
        if r:
            raise HTTPException(status_code=409, detail=(
                f"Buku {_nama_periode(r['periode'])} sudah ditutup oleh {r['oleh']}. Catat koreksinya di bulan berjalan, "
                f"atau minta owner membuka kembali buku bulan itu."))


class TutupBukuIn(BaseModel):
    catatan: Optional[str] = None


@app.get("/api/keuangan/tutup-buku")
def daftar_tutup_buku(request: Request):
    _wajib_admin(request)
    with db() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM tutup_buku ORDER BY periode DESC")]
    return {"tutup_buku": rows}


@app.post("/api/keuangan/tutup-buku/{periode}")
def tutup_buku(periode: str, d: TutupBukuIn, request: Request):
    _wajib_owner(request, "Tutup buku hanya bisa dilakukan owner.")
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    if periode > datetime.now().strftime("%Y-%m"):
        raise HTTPException(status_code=400, detail="Bulan yang belum berjalan tidak bisa ditutup.")
    with db() as conn:
        if _buku_tertutup(conn, periode):
            raise HTTPException(status_code=400, detail="Buku bulan ini sudah ditutup.")
        r = _ringkas_periode(conn, periode)
        # Komisi hasil kerja bulan ini ikut final: tagihan bulan DEPAN (tagihan X = hasil kerja X-1, dibayar awal X)
        _siapkan_kunci_komisi(conn)
        p_komisi = _geser_periode(periode, 1)
        # Periode tanpa tagihan di INDESO (sebelum Penagihan dipakai) tidak dikunci otomatis di Rp0;
        # komisinya dikunci manual oleh owner dengan angka yang disepakati.
        if _ada_tagihan(conn, p_komisi):
            for lok in _kode_lokasi(conn):
                if not conn.execute("SELECT 1 FROM komisi_kunci WHERE periode = ? AND lokasi = ?", (p_komisi, lok)).fetchone():
                    _kunci_komisi(conn, p_komisi, lok, "tutup_buku", _oleh(request))
        conn.execute("INSERT INTO tutup_buku (periode, oleh, pada, catatan) VALUES (?,?,?,?)",
                     (periode, _oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                      (d.catatan or "").strip()[:300] or None))
        saldo = _saldo_kas_sampai(conn, _batas_periode(periode)[1])
        _simpan_snapshot_wilayah(conn, periode)
        conn.commit()
    try:
        _kabar_wajib_setor(f"📒 Buku {_nama_periode(periode)} ditutup.")
    except Exception as e:
        logger.error(f"Gagal mengabarkan wajib setor: {e}")
    catat_aktivitas(_oleh(request), "tutup_buku",
                    f"{_nama_periode(periode)} ditutup · pendapatan {_rp(r['pendapatan'])}, beban {_rp(r['beban'])}, "
                    f"laba {_rp(r['laba'])}, saldo kas akhir {_rp(saldo)}" + (f" · {d.catatan.strip()[:120]}" if d.catatan and d.catatan.strip() else ""))
    return {"ok": True}


@app.post("/api/keuangan/tutup-buku/{periode}/buka")
def buka_buku(periode: str, d: BatalIn, request: Request):
    _wajib_owner(request, "Membuka kembali buku hanya bisa dilakukan owner.")
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan membuka kembali buku.")
    with db() as conn:
        if not _buku_tertutup(conn, periode):
            raise HTTPException(status_code=404, detail="Buku bulan ini belum ditutup.")
        conn.execute("DELETE FROM tutup_buku WHERE periode = ?", (periode,))
        _siapkan_kunci_komisi(conn)
        conn.execute("DELETE FROM komisi_kunci WHERE periode = ? AND sumber = 'tutup_buku'", (_geser_periode(periode, 1),))
        conn.commit()
    catat_aktivitas(_oleh(request), "buka_buku", f"{_nama_periode(periode)} dibuka kembali: {alasan[:200]}")
    return {"ok": True}


@app.get("/api/keuangan/utang")
def keuangan_list_utang(request: Request, status: str = "belum"):
    _wajib_admin(request)
    with db() as conn:
        semua = _daftar_utang(conn)
        bayar = {}
        for r in conn.execute(
            "SELECT t.id, t.utang_id, t.tanggal, t.jumlah, t.metode, t.keterangan, t.dicatat_oleh, t.status, t.batal_alasan "
            "FROM transaksi t WHERE t.utang_id IS NOT NULL ORDER BY t.tanggal, t.id"
        ):
            bayar.setdefault(r["utang_id"], []).append(dict(r))
        ringkas = _ringkas_utang(conn)
        nota = _daftar_nota(conn, "utang", [u["id"] for u in semua])
    for u in semua:
        u["nota"] = nota.get(u["id"], [])
    if status == "belum":
        semua = [u for u in semua if u["status"] == "aktif" and u["sisa"] > 0]
    elif status == "lunas":
        semua = [u for u in semua if u["lunas"]]
    elif status == "dihapus":
        semua = [u for u in semua if u["status"] == "batal"]
    else:
        semua = [u for u in semua if u["status"] == "aktif"]
    for u in semua:
        u["pembayaran"] = bayar.get(u["id"], [])
    return {"saya": request.state.user, "peran": request.state.peran, "ringkasan": ringkas, "utang": semua}


@app.post("/api/keuangan/utang")
def keuangan_tambah_utang(d: UtangIn, request: Request):
    """Pembelian kredit: beban dicatat sekarang, kas berkurang saat dibayar."""
    _wajib_admin(request)
    _cek_tanggal_lalu(d.tanggal, "Tanggal pembelian")
    pemasok = d.pemasok.strip()
    if not pemasok or len(pemasok) > 100:
        raise HTTPException(status_code=400, detail="Isi nama pemasok/toko (maks. 100 karakter).")
    if not 0 < d.jumlah <= 10_000_000_000:
        raise HTTPException(status_code=400, detail="Jumlah harus lebih dari 0.")
    if d.jatuh_tempo and (not _tanggal_valid(d.jatuh_tempo) or d.jatuh_tempo < d.tanggal):
        raise HTTPException(status_code=400, detail="Jatuh tempo tidak valid (tidak boleh sebelum tanggal pembelian).")
    if not 0 <= d.uang_muka < d.jumlah:
        raise HTTPException(status_code=400, detail="Uang muka harus kurang dari total pembelian. Kalau lunas, catat sebagai pengeluaran biasa.")
    if d.metode_uang_muka not in _METODE:
        raise HTTPException(status_code=400, detail="Metode uang muka tidak valid.")
    d.qty, d.satuan = _cek_qty(d.qty, d.satuan)
    _cek_barang_beli(d)
    jadwal, total = [], d.jumlah
    if d.tenor:
        if not 2 <= d.tenor <= 60:
            raise HTTPException(status_code=400, detail="Tenor angsuran 2–60 bulan.")
        if not d.cicilan or d.cicilan <= 0:
            raise HTTPException(status_code=400, detail="Isi nominal angsuran per bulan.")
        if not d.jatuh_tempo:
            raise HTTPException(status_code=400, detail="Isi jatuh tempo angsuran pertama.")
        total = d.uang_muka + d.cicilan * d.tenor
        if total < d.jumlah:
            raise HTTPException(status_code=400, detail=f"Uang muka + {d.tenor} × angsuran ({_rp(total)}) kurang dari harga "
                                f"barang ({_rp(d.jumlah)}). Periksa nominal angsuran.")
        if total > d.jumlah * 3:
            raise HTTPException(status_code=400, detail="Total angsuran lebih dari 3× harga barang — periksa lagi angkanya.")
        jadwal = [(i + 1, _tambah_bulan(d.jatuh_tempo, i), d.cicilan) for i in range(d.tenor)]
    with db() as conn:
        k = conn.execute("SELECT nama, jenis, pengaruh_laba, khusus FROM kategori_kas WHERE id = ?", (d.kategori_id,)).fetchone()
        if not k or k["jenis"] != "keluar" or k["khusus"] or not k["pengaruh_laba"]:
            raise HTTPException(status_code=400, detail="Pilih kategori pengeluaran (beban) untuk pembelian kredit.")
        _wajib_buku_terbuka(conn, d.tanggal)
        oleh = _oleh(request)
        cur = conn.execute(
            "INSERT INTO utang (tanggal, pemasok, kategori_id, jumlah, jatuh_tempo, keterangan, dicatat_oleh, dicatat_pada, "
            "pokok, uang_muka, tenor, cicilan, qty, satuan) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.tanggal, pemasok, d.kategori_id, total, (jadwal[-1][1] if jadwal else d.jatuh_tempo) or None,
             (d.keterangan or "").strip()[:500] or None, oleh, datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             d.jumlah, d.uang_muka, d.tenor if jadwal else None, d.cicilan if jadwal else None, d.qty, d.satuan),
        )
        uid = cur.lastrowid
        conn.executemany("INSERT INTO utang_cicilan (utang_id, ke, jatuh_tempo, jumlah) VALUES (?,?,?,?)",
                         [(uid, ke, tgl, jml) for ke, tgl, jml in jadwal])
        if d.uang_muka:
            _catat_bayar_utang(conn, uid, BayarUtangIn(tanggal=d.tanggal, jumlah=d.uang_muka, metode=d.metode_uang_muka,
                                                       keterangan="Uang muka"), oleh)
        stok = None
        if d.barang_id is not None:      # harga barang = harga pokok (tanpa bunga cicilan) / banyaknya
            _siapkan_gudang(conn)
            stok = _gudang_masuk_pembelian(conn, d.barang_id, d.qty, d.jumlah, d.tanggal, oleh,
                                           f"Pembelian kredit #U{uid} ({pemasok[:40]})", utang_id=uid)
        conn.commit()
    if stok:
        catat_aktivitas(_oleh(request), "gudang_masuk", f"{stok['nama']} +{_angka_stok(stok['jumlah'])} {stok['satuan']} dari "
                        f"pembelian kredit #U{uid}, harga beli {_rp(stok['harga'])}/{stok['satuan']} · stok {_angka_stok(stok['stok'])}")
    catat_aktivitas(_oleh(request), "utang_catat",
                    f"#U{uid} {pemasok} {_rp(d.jumlah)} · {k['nama']} · {d.tanggal}"
                    + (f" · {_teks_qty(d.qty, d.satuan)}" if d.qty else "")
                    + (f" · angsuran {d.tenor}× {_rp(d.cicilan)} mulai {d.jatuh_tempo} (total {_rp(total)}, "
                       f"bunga/biaya {_rp(total - d.jumlah)})" if jadwal else
                       (f" · jatuh tempo {d.jatuh_tempo}" if d.jatuh_tempo else ""))
                    + (f" · uang muka {_rp(d.uang_muka)}" if d.uang_muka else ""))
    return {"id": uid, "total": total, "stok": stok}


@app.post("/api/keuangan/utang/{uid}/bayar")
def keuangan_bayar_utang(uid: int, d: BayarUtangIn, request: Request):
    _wajib_admin(request)
    _cek_tanggal_lalu(d.tanggal)
    if d.metode not in _METODE:
        raise HTTPException(status_code=400, detail="Metode tidak valid.")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")  # kunci dulu: dua bayar bersamaan tidak bisa melebihi sisa
        u = next((x for x in _daftar_utang(conn) if x["id"] == uid), None)
        if not u or u["status"] != "aktif":
            raise HTTPException(status_code=404, detail="Liabilitas tidak ditemukan atau sudah dibatalkan.")
        if u["sisa"] <= 0:
            raise HTTPException(status_code=400, detail="Liabilitas ini sudah lunas.")
        if not 0 < d.jumlah <= u["sisa"]:
            raise HTTPException(status_code=400, detail=f"Jumlah bayar harus 1 sampai {_rp(u['sisa'])} (sisa liabilitas).")
        if d.tanggal < u["tanggal"]:
            raise HTTPException(status_code=400, detail="Tanggal bayar tidak boleh sebelum tanggal pembelian.")
        _wajib_buku_terbuka(conn, d.tanggal)
        tid = _catat_bayar_utang(conn, uid, d, _oleh(request))
        conn.commit()
    sisa = u["sisa"] - d.jumlah
    catat_aktivitas(_oleh(request), "utang_bayar",
                    f"#U{uid} {u['pemasok']}: bayar {_rp(d.jumlah)} ({d.metode}), sisa {_rp(sisa)}" + (" — LUNAS" if not sisa else ""))
    return {"ok": True, "transaksi_id": tid, "sisa": sisa}


@app.post("/api/keuangan/utang/{uid}/batal")
def keuangan_batal_utang(uid: int, d: BatalIn, request: Request):
    _wajib_admin(request)
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan.")
    with db() as conn:
        u = conn.execute("SELECT * FROM utang WHERE id = ?", (uid,)).fetchone()
        if not u or u["status"] != "aktif":
            raise HTTPException(status_code=404, detail="Liabilitas tidak ditemukan atau sudah dibatalkan.")
        _boleh_ubah_transaksi(request, u)
        # Pembayarannya (uang muka/cicilan) ikut dihapus dalam satu langkah. Admin hanya
        # boleh bila semua pembayaran itu juga catatannya sendiri yang masih <= 24 jam.
        bayar = conn.execute("SELECT * FROM transaksi WHERE utang_id = ? AND status='aktif'", (uid,)).fetchall()
        for t in bayar:
            _boleh_ubah_transaksi(request, t)
        _wajib_buku_terbuka(conn, u["tanggal"], *[t["tanggal"] for t in bayar])
        _siapkan_gudang(conn)
        _batal_masuk_pembelian(conn, _oleh(request), alasan, utang_id=uid)       # stok ikut kembali (ditolak bila terpakai)
        waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE utang SET status='batal', batal_oleh=?, batal_pada=?, batal_alasan=? WHERE id=?",
                     (_oleh(request), waktu, alasan[:300], uid))
        conn.execute("UPDATE transaksi SET status='batal', batal_oleh=?, batal_pada=?, batal_alasan=? "
                     "WHERE utang_id = ? AND status='aktif'", (_oleh(request), waktu, f"liabilitas #U{uid} dihapus: {alasan[:250]}", uid))
        conn.commit()
    catat_aktivitas(_oleh(request), "utang_batal",
                    f"#U{uid} {u['pemasok']} {_rp(u['jumlah'])} dihapus: {alasan[:120]}"
                    + (f" (beserta {len(bayar)} pembayaran {_rp(sum(t['jumlah'] for t in bayar))})" if bayar else ""))
    return {"ok": True, "pembayaran_ikut_dihapus": len(bayar)}


def _wajib_owner(request: Request, pesan: str = "Hapus permanen hanya bisa dilakukan owner.") -> None:
    if request.state.peran != "owner":
        raise HTTPException(status_code=403, detail=pesan)


@app.delete("/api/keuangan/transaksi/{tid}")
def keuangan_hapus_permanen(tid: int, request: Request):
    """Owner: hapus permanen transaksi yang SUDAH dihapus (dibatalkan), mis. data uji coba.
    Rinciannya tetap tersimpan di log aktivitas."""
    _wajib_owner(request)
    with db() as conn:
        t = conn.execute("SELECT t.*, k.nama AS kategori FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
                         "WHERE t.id = ?", (tid,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Transaksi tidak ditemukan.")
        if t["status"] != "batal":
            raise HTTPException(status_code=400, detail="Hapus (batalkan) dulu transaksinya, baru bisa dihapus permanen.")
        _wajib_buku_terbuka(conn, t["tanggal"])
        conn.execute("UPDATE nota SET dihapus_oleh=?, dihapus_pada=? WHERE pemilik='transaksi' AND pemilik_id=? "
                     "AND dihapus_pada IS NULL", (_oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), tid))
        conn.execute("DELETE FROM transaksi WHERE id = ?", (tid,))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_hapus_permanen",
                    f"#{tid} {t['tanggal']} {t['jenis']} {_rp(t['jumlah'])} · {t['kategori']} · {t['keterangan'] or '-'} "
                    f"(dicatat {t['dicatat_oleh']}, alasan hapus: {t['batal_alasan'] or '-'})"
                    # Salinan lengkap baris yang dihapus tetap tersimpan sebagai jejak audit.
                    + " | salinan data: " + json.dumps(dict(t), ensure_ascii=False, default=str))
    return {"ok": True}


class KosongkanIn(BaseModel):
    password: str
    konfirmasi: str
    utang: bool = True          # ikut hapus utang/kredit beserta jadwal cicilannya
    tutup_buku: bool = True     # buka kembali semua bulan yang sudah ditutup


_KONFIRMASI_KOSONGKAN = "HAPUS DATA KEUANGAN"


@app.post("/api/keuangan/kosongkan")
def keuangan_kosongkan(d: KosongkanIn, request: Request):
    """Owner: kosongkan seluruh catatan kas (dan utang) untuk dicatat ulang dari awal.
    Database disalin utuh lebih dulu ke folder backup sehingga bisa dikembalikan.
    Pembayaran tagihan pelanggan (Billing) dan kategori tidak disentuh."""
    _wajib_owner(request)
    if d.konfirmasi.strip().upper() != _KONFIRMASI_KOSONGKAN:
        raise HTTPException(status_code=400, detail=f'Ketik "{_KONFIRMASI_KOSONGKAN}" untuk konfirmasi.')
    with db() as conn:
        r = conn.execute("SELECT password_hash FROM akun WHERE username = ?", (request.state.user,)).fetchone()
        if not r or not _cek_password(d.password, r[0]):
            raise HTTPException(status_code=400, detail="Password salah.")
    waktu = datetime.now()
    tujuan = os.path.join(_folder_backup(), f"billing-sebelum-kosongkan-{waktu.strftime('%Y%m%d-%H%M%S')}.db")
    sumber, salinan = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15), sqlite3.connect(tujuan)
    try:
        sumber.backup(salinan)
        salinan.execute("PRAGMA journal_mode=DELETE")
        if salinan.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise HTTPException(status_code=500, detail="Cadangan gagal diperiksa; data tidak dihapus.")
    finally:
        salinan.close()
        sumber.close()
    with db() as conn:
        n = {"transaksi": conn.execute("SELECT COUNT(*) FROM transaksi").fetchone()[0],
             "utang": conn.execute("SELECT COUNT(*) FROM utang").fetchone()[0] if d.utang else 0,
             "tutup_buku": conn.execute("SELECT COUNT(*) FROM tutup_buku").fetchone()[0] if d.tutup_buku else 0}
        oleh = _oleh(request)
        stempel = waktu.strftime("%Y-%m-%d %H:%M:%S")
        if d.utang:
            conn.execute("UPDATE nota SET dihapus_oleh=?, dihapus_pada=? WHERE dihapus_pada IS NULL", (oleh, stempel))
            conn.execute("DELETE FROM transaksi")
            conn.execute("DELETE FROM utang_cicilan")
            conn.execute("DELETE FROM utang")
        else:
            # Pembayaran utang tetap disimpan agar sisa utang tidak berubah.
            conn.execute("UPDATE nota SET dihapus_oleh=?, dihapus_pada=? WHERE dihapus_pada IS NULL AND pemilik='transaksi' "
                         "AND pemilik_id IN (SELECT id FROM transaksi WHERE utang_id IS NULL)", (oleh, stempel))
            n["transaksi"] = conn.execute("SELECT COUNT(*) FROM transaksi WHERE utang_id IS NULL").fetchone()[0]
            conn.execute("DELETE FROM transaksi WHERE utang_id IS NULL")
        if d.tutup_buku:
            conn.execute("DELETE FROM tutup_buku")
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_kosongkan",
                    f"{n['transaksi']} transaksi, {n['utang']} liabilitas, {n['tutup_buku']} tutup buku dihapus · "
                    f"cadangan: {os.path.basename(tujuan)}")
    return {"ok": True, "dihapus": n, "cadangan": os.path.basename(tujuan)}


@app.delete("/api/keuangan/utang/{uid}")
def keuangan_hapus_utang_permanen(uid: int, request: Request):
    _wajib_owner(request)
    with db() as conn:
        u = conn.execute("SELECT * FROM utang WHERE id = ?", (uid,)).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="Liabilitas tidak ditemukan.")
        if u["status"] != "batal":
            raise HTTPException(status_code=400, detail="Hapus (batalkan) dulu utangnya, baru bisa dihapus permanen.")
        waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        bayar = [dict(r) for r in conn.execute("SELECT * FROM transaksi WHERE utang_id = ?", (uid,))]
        ids = [b["id"] for b in bayar]
        _wajib_buku_terbuka(conn, u["tanggal"], *[b["tanggal"] for b in bayar])
        conn.execute("UPDATE nota SET dihapus_oleh=?, dihapus_pada=? WHERE dihapus_pada IS NULL AND "
                     "((pemilik='utang' AND pemilik_id=?) OR (pemilik='transaksi' AND pemilik_id IN "
                     "(SELECT id FROM transaksi WHERE utang_id=?)))", (_oleh(request), waktu, uid, uid))
        conn.execute("DELETE FROM transaksi WHERE utang_id = ?", (uid,))
        conn.execute("DELETE FROM utang_cicilan WHERE utang_id = ?", (uid,))
        conn.execute("DELETE FROM utang WHERE id = ?", (uid,))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_hapus_permanen",
                    f"liabilitas #U{uid} {u['tanggal']} {u['pemasok']} {_rp(u['jumlah'])} (dicatat {u['dicatat_oleh']}, "
                    f"alasan hapus: {u['batal_alasan'] or '-'})" + (f", {len(ids)} pembayaran ikut terhapus" if ids else "")
                    + " | salinan data: " + json.dumps({"utang": dict(u), "pembayaran": bayar}, ensure_ascii=False, default=str))
    return {"ok": True}


_pengingat_utang_terakhir: Optional[str] = None


def proses_pengingat_utang(sekarang=None) -> None:
    """Sekali sehari (setelah TAGIHAN_JAM): kabari utang yang jatuh tempo dalam 3 hari atau sudah lewat."""
    global _pengingat_utang_terakhir
    sekarang = sekarang or datetime.now()
    hari = sekarang.strftime("%Y-%m-%d")
    if sekarang.hour < CONFIG["TAGIHAN_JAM"] or _pengingat_utang_terakhir == hari:
        return
    with db() as conn:
        if conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='utang'", (hari,)).fetchone():
            _pengingat_utang_terakhir = hari
            return
        batas = (sekarang + timedelta(days=3)).strftime("%Y-%m-%d")
        dekat = [u for u in _daftar_utang(conn, hanya_belum=True) if u["jatuh_tempo"] and u["jatuh_tempo"] <= batas]
        if dekat:
            baris = []
            for u in sorted(dekat, key=lambda x: x["jatuh_tempo"]):
                selisih = (datetime.strptime(u["jatuh_tempo"], "%Y-%m-%d").date() - sekarang.date()).days
                ket = f"lewat {-selisih} hari" if selisih < 0 else ("hari ini" if selisih == 0 else f"{selisih} hari lagi")
                apa = (f"angsuran ke-{u['cicilan_ke']}/{u['tenor']} {_rp(u['tagihan_berikut'])}" if u.get("cicilan_ke")
                       else f"sisa {_rp(u['sisa'])}")
                baris.append(f"• {_esc(u['pemasok'])}: {apa}, jatuh tempo {u['jatuh_tempo'][8:10]}/{u['jatuh_tempo'][5:7]} ({ket})")
            send_telegram_message(f"💳 <b>Liabilitas jatuh tempo</b> ({len(dekat)})\n\n" + "\n".join(baris[:15])
                                  + "\n\nBayar lewat dashboard → Keuangan → Liabilitas.")
        conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?, 'utang')", (hari,))
        conn.commit()
        _pengingat_utang_terakhir = hari


def _nama_kerja(periode: str) -> str:
    """Komisi disimpan per periode TAGIHAN. Aturan owner: tagihan bulan X = hasil kerja bulan X-1 (pelanggan membayar
    di muka), dibayar awal bulan X. Contoh: tagihan November 2026 → "hasil kerja Oktober 2026"."""
    return "hasil kerja " + _nama_periode(_geser_periode(periode, -1))


def _insentif_dibayar(conn, periode: str, lokasi: Optional[int] = None) -> int:
    return conn.execute(
        "SELECT COALESCE(SUM(t.jumlah),0) FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
        "WHERE t.status='aktif' AND k.nama = ? AND COALESCE(t.insentif_periode, substr(t.tanggal,1,7)) = ?"
        + ("" if lokasi is None else " AND COALESCE(t.insentif_lokasi, 1) = ?"),
        (_KAT_INSENTIF, periode) + (() if lokasi is None else (lokasi,)),
    ).fetchone()[0]


def _periode_insentif_awal(conn) -> Optional[str]:
    """Bulan pertama ada data: tagihan pertama atau transaksi keuangan pertama (bulan-bulan sebelum
    Penagihan dipakai tetap tampil supaya komisinya bisa dikunci manual & dibayar)."""
    calon = [conn.execute("SELECT MIN(periode) FROM tagihan").fetchone()[0]]
    try:
        calon.append(conn.execute("SELECT MIN(substr(tanggal,1,7)) FROM transaksi WHERE status='aktif'").fetchone()[0])
    except sqlite3.OperationalError:
        pass
    calon = [c for c in calon if c]
    return min(calon) if calon else None


def _ada_tagihan(conn, periode: str) -> bool:
    return conn.execute("SELECT 1 FROM tagihan WHERE periode = ? LIMIT 1", (periode,)).fetchone() is not None


def _rekap_insentif(conn, sampai: str, maks_bulan: int = 24, lokasi: Optional[int] = None) -> list[dict]:
    """Rekap per bulan dari bulan pertama ada data (maks. 24 bulan terakhir) s/d `sampai`, ditambah
    periode tagihan yang sudah dibuat lebih dulu (mis. tagihan bulan depan)."""
    awal = _periode_insentif_awal(conn)
    if not awal:
        return []
    akhir = max(sampai, conn.execute("SELECT MAX(periode) FROM tagihan").fetchone()[0] or sampai)
    awal = max(awal, _geser_periode(akhir, -(maks_bulan - 1)), CONFIG.get("KOMISI_MULAI") or "")
    hasil, p = [], awal
    while p <= akhir:
        ins = _hitung_insentif(conn, p, lokasi)
        dibayar = _insentif_dibayar(conn, p, lokasi)
        sisa = ins["total"] - dibayar
        hasil.append({"periode": p, "jumlah_pelanggan": ins["jumlah"], "jumlah_lunas": ins["jumlah_lunas"],
                      "jumlah_gratis": ins["jumlah_gratis"], "jumlah_susulan": ins.get("jumlah_susulan") or 0,
                      "susulan": [{"nama": x.get("nama") or x["username"], "username": x["username"], "periode": x["susulan"],
                                   "baru": bool(x.get("baru"))}
                                  for x in ins["pelanggan"] if x.get("susulan")],
                      "per_pelanggan": ins["per_pelanggan"],
                      "terhitung": ins["total"], "dibayar": dibayar, "sisa": max(0, sisa),
                      "lebih": max(0, -sisa), "terkunci": ins.get("terkunci"), "ada_tagihan": _ada_tagihan(conn, p),
                      "status": "lunas" if ins["total"] and sisa <= 0 else ("sebagian" if dibayar else
                                                                            ("belum" if ins["total"] else "nihil"))})
        p = _geser_periode(p, 1)
    return hasil


def _insentif_tertunggak(conn, sampai: str, lokasi: Optional[int] = None) -> dict:
    bulan = [b for b in _rekap_insentif(conn, sampai, lokasi=lokasi) if b["sisa"] > 0]
    return {"total": sum(b["sisa"] for b in bulan), "bulan": [{"periode": b["periode"], "sisa": b["sisa"]} for b in bulan]}


def _pembayaran_insentif(conn, periode_list: list[str], lokasi: Optional[int] = None) -> dict[str, list[dict]]:
    if not periode_list:
        return {}
    tanda = ",".join("?" * len(periode_list))
    hasil: dict[str, list[dict]] = {}
    for r in conn.execute(
        f"SELECT t.id, t.tanggal, t.jumlah, t.metode, t.keterangan, t.dicatat_oleh, t.dicatat_pada, t.status, "
        f"t.batal_alasan, COALESCE(t.insentif_periode, substr(t.tanggal,1,7)) AS periode "
        f"FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id WHERE k.nama = ? "
        f"AND COALESCE(t.insentif_periode, substr(t.tanggal,1,7)) IN ({tanda}) "
        + ("" if lokasi is None else "AND COALESCE(t.insentif_lokasi, 1) = ? ") + "ORDER BY t.tanggal, t.id",
        [_KAT_INSENTIF, *periode_list] + ([] if lokasi is None else [lokasi]),
    ):
        hasil.setdefault(r["periode"], []).append(dict(r))
    return hasil


class KunciKomisiIn(BaseModel):
    total: Optional[int] = None        # kosong = pakai angka terhitung sekarang
    catatan: Optional[str] = None


@app.post("/api/keuangan/insentif/{periode}/kunci")
def keuangan_kunci_komisi(periode: str, d: KunciKomisiIn, request: Request, lokasi: int = 1):
    _wajib_owner(request, "Hanya owner yang bisa mengunci komisi mitra.")
    if not _periode_valid(periode) or periode > _geser_periode(datetime.now().strftime("%Y-%m"), 1):
        raise HTTPException(status_code=400, detail="Periode tidak valid.")
    if d.total is not None and not 0 <= d.total <= 100_000_000:
        raise HTTPException(status_code=400, detail="Jumlah komisi tidak valid.")
    with db() as conn:
        _siapkan_kunci_komisi(conn)
        lokasi = _cek_lokasi(conn, lokasi)
        ins = _kunci_komisi(conn, periode, lokasi, "manual", _oleh(request), d.total, (d.catatan or "").strip()[:200] or None)
        conn.commit()
    total = ins["total"] if d.total is None else d.total
    catat_aktivitas(_oleh(request), "komisi_kunci", f"Komisi {_nama_kerja(periode)} lokasi {lokasi} dikunci {_rp(total)}"
                    + (f" (terhitung {_rp(ins['total'])})" if total != ins["total"] else "")
                    + (f" · {d.catatan.strip()[:100]}" if d.catatan and d.catatan.strip() else ""))
    return {"ok": True, "total": total, "terhitung": ins["total"]}


@app.post("/api/keuangan/insentif/{periode}/mulai")
def keuangan_komisi_mulai(periode: str, request: Request):
    """Owner: komisi mitra dihitung mulai bulan ini (bulan-bulan sebelumnya disembunyikan)."""
    _wajib_owner(request, "Hanya owner yang bisa mengatur awal perhitungan komisi.")
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Periode tidak valid.")
    with db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        conn.execute("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES ('KOMISI_MULAI', ?)", (periode,))
        conn.commit()
    lama = CONFIG.get("KOMISI_MULAI") or "-"
    CONFIG["KOMISI_MULAI"] = periode
    catat_aktivitas(_oleh(request), "pengaturan_ubah", f"Komisi mitra dihitung mulai: {lama} → {periode}")
    return {"ok": True, "mulai": periode}


@app.delete("/api/keuangan/insentif/{periode}/kunci")
def keuangan_buka_kunci_komisi(periode: str, request: Request, lokasi: int = 1):
    _wajib_owner(request, "Hanya owner yang bisa membuka kunci komisi mitra.")
    with db() as conn:
        _siapkan_kunci_komisi(conn)
        n = conn.execute("DELETE FROM komisi_kunci WHERE periode = ? AND lokasi = ?", (periode, lokasi)).rowcount
        conn.commit()
    if n:
        catat_aktivitas(_oleh(request), "komisi_kunci", f"Kunci komisi {_nama_kerja(periode)} lokasi {lokasi} dibuka")
    return {"ok": True}


@app.get("/api/keuangan/insentif")
def keuangan_insentif(request: Request, sampai: str = "", lokasi: int = 1):
    _wajib_admin(request)
    sampai = sampai if _periode_valid(sampai) else datetime.now().strftime("%Y-%m")
    with db() as conn:
        lokasi = _cek_lokasi(conn, lokasi)
        daftar_lokasi = [dict(r) for r in conn.execute("SELECT kode, nama FROM lokasi ORDER BY kode")]
        rekap = _rekap_insentif(conn, sampai, lokasi=lokasi)
        bayar = _pembayaran_insentif(conn, [b["periode"] for b in rekap], lokasi)
        nota = _daftar_nota(conn, "transaksi", [p["id"] for ps in bayar.values() for p in ps])
    for b in rekap:
        b["pembayaran"] = [dict(p, nota=nota.get(p["id"], [])) for p in bayar.get(b["periode"], [])]
    rekap.reverse()      # terbaru di atas
    return {"saya": request.state.user, "peran": request.state.peran, "lokasi": lokasi, "daftar_lokasi": daftar_lokasi,
            "ringkasan": {"tertunggak": sum(b["sisa"] for b in rekap),
                          "bulan_tertunggak": sum(1 for b in rekap if b["sisa"] > 0),
                          "dibayar_total": sum(b["dibayar"] for b in rekap)},
            "rekap": rekap}


class BayarInsentifIn(BaseModel):
    tanggal: str
    jumlah: int
    metode: str = "transfer"
    penerima: Optional[str] = None
    keterangan: Optional[str] = None


@app.post("/api/keuangan/insentif/{periode}/bayar")
def keuangan_bayar_insentif(periode: str, d: BayarInsentifIn, request: Request, lokasi: int = 1):
    _wajib_admin(request)
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    _cek_tanggal_lalu(d.tanggal)
    if d.metode not in _METODE:
        raise HTTPException(status_code=400, detail="Metode tidak valid.")
    if d.tanggal[:7] < periode:
        raise HTTPException(status_code=400, detail="Tanggal bayar tidak boleh sebelum bulan insentifnya.")
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")  # kunci dulu: dua bayar bersamaan tidak bisa melebihi sisa
        _wajib_buku_terbuka(conn, d.tanggal)
        lokasi = _cek_lokasi(conn, lokasi)
        ins = _hitung_insentif(conn, periode, lokasi)
        sisa = ins["total"] - _insentif_dibayar(conn, periode, lokasi)
        if sisa <= 0:
            raise HTTPException(status_code=400, detail=f"Komisi {_nama_kerja(periode)} sudah lunas.")
        if not 0 < d.jumlah <= sisa:
            raise HTTPException(status_code=400, detail=f"Jumlah harus 1 sampai {_rp(sisa)} (sisa komisi).")
        kid = conn.execute("SELECT id FROM kategori_kas WHERE nama = ? AND jenis = 'keluar'", (_KAT_INSENTIF,)).fetchone()
        if not kid:
            kid = (conn.execute("INSERT INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?, 'keluar', 1)",
                                (_KAT_INSENTIF,)).lastrowid,)
        penerima = (d.penerima or "").strip()[:60]
        nama_lok = conn.execute("SELECT nama FROM lokasi WHERE kode = ?", (lokasi,)).fetchone()[0]
        ket = f"Komisi {_nama_kerja(periode)}" + (f" {nama_lok}" if len(_kode_lokasi(conn)) > 1 else "") \
            + (f" untuk {penerima}" if penerima else "") \
            + (f" · {d.keterangan.strip()[:300]}" if d.keterangan and d.keterangan.strip() else "")
        cur = conn.execute(
            "INSERT INTO transaksi (tanggal, jenis, kategori_id, jumlah, metode, keterangan, dicatat_oleh, dicatat_pada, "
            "insentif_periode, insentif_lokasi) VALUES (?, 'keluar', ?, ?, ?, ?, ?, ?, ?, ?)",
            (d.tanggal, kid[0], d.jumlah, d.metode, ket, _oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             periode, lokasi),
        )
        nomor = _beri_nomor(conn, cur.lastrowid)
        conn.commit()
    catat_aktivitas(_oleh(request), "insentif_bayar",
                    f"{nomor} {_nama_periode(periode)} lokasi {lokasi}: bayar {_rp(d.jumlah)} ({d.metode})"
                    + (f" ke {penerima}" if penerima else "") + f", sisa {_rp(sisa - d.jumlah)}")
    return {"ok": True, "transaksi_id": cur.lastrowid, "sisa": sisa - d.jumlah}


class TransaksiIn(BaseModel):
    tanggal: str
    jenis: str
    kategori_id: int
    jumlah: int
    metode: str = "tunai"
    keterangan: Optional[str] = None
    qty: Optional[float] = None         # banyaknya barang, mis. 10 (pcs)
    satuan: Optional[str] = None
    lokasi: Optional[int] = None        # kas wilayah tempat uang ini (kosong = Pusat)
    beban_lokasi: Optional[int] = None  # pengeluaran Pusat yang dibebankan ke wilayah ini (bagi hasil)
    barang_id: Optional[int] = None     # pembelian material: langsung menambah stok barang warehouse ini (sebanyak qty)


def _cek_beban_lokasi(conn, d: "TransaksiIn") -> Optional[int]:
    """Hanya pengeluaran dari kas Pusat yang bisa dibebankan ke wilayah (pengeluaran kas wilayah sudah beban wilayah)."""
    if d.beban_lokasi is None:
        return None
    if d.jenis != "keluar" or d.lokasi is not None:
        raise HTTPException(status_code=400, detail="Yang bisa dibebankan ke wilayah hanya pengeluaran dari kas Pusat.")
    return _cek_lokasi(conn, d.beban_lokasi)


def _cek_qty(qty: Optional[float], satuan: Optional[str]) -> tuple[Optional[float], Optional[str]]:
    """Banyaknya barang opsional. Kalau diisi, satuan bawaan 'pcs'."""
    if qty is None or qty == 0:
        return None, None
    if not 0 < qty <= 10_000_000:
        raise HTTPException(status_code=400, detail="Jumlah barang (qty) harus lebih dari 0.")
    satuan = (satuan or "").strip()[:20] or "pcs"
    return (int(qty) if float(qty).is_integer() else round(qty, 3)), satuan


def _cek_transaksi(conn, d: TransaksiIn) -> str:
    if not _tanggal_valid(d.tanggal):
        raise HTTPException(status_code=400, detail="Tanggal tidak valid.")
    if d.tanggal > (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d"):
        raise HTTPException(status_code=400, detail="Tanggal tidak boleh di masa depan.")
    if d.jenis not in ("masuk", "keluar"):
        raise HTTPException(status_code=400, detail="Jenis harus masuk atau keluar.")
    if not 0 < d.jumlah <= 10_000_000_000:
        raise HTTPException(status_code=400, detail="Jumlah harus lebih dari 0.")
    if d.metode not in _METODE:
        raise HTTPException(status_code=400, detail="Metode harus tunai, transfer, qris, atau lainnya.")
    d.qty, d.satuan = _cek_qty(d.qty, d.satuan)
    k = conn.execute("SELECT nama, jenis, aktif, khusus FROM kategori_kas WHERE id = ?", (d.kategori_id,)).fetchone()
    if not k or k["jenis"] != d.jenis:
        raise HTTPException(status_code=400, detail="Kategori tidak cocok dengan jenis transaksi.")
    if k["khusus"]:
        raise HTTPException(status_code=400, detail="Pembayaran liabilitas dicatat dari tab Liabilitas.")
    if k["nama"] == _KAT_INSENTIF:
        raise HTTPException(status_code=400, detail="Pembayaran komisi mitra dicatat dari tab Komisi (agar terikat ke bulannya).")
    if k["nama"] == _KAT_HOTSPOT:
        raise HTTPException(status_code=400, detail="Setoran voucher hotspot dicatat dari menu Hotspot.")
    return k["nama"]


@app.post("/api/keuangan/transaksi")
def keuangan_tambah(d: TransaksiIn, request: Request):
    _wajib_admin(request)
    with db() as conn:
        kat = _cek_transaksi(conn, d)
        if d.lokasi is not None:
            _cek_lokasi(conn, d.lokasi)
        _wajib_buku_terbuka(conn, d.tanggal)
        # Kunci tulis dulu, lalu tolak kiriman kembar (tombol Simpan tertekan dua kali): transaksi
        # yang persis sama dari orang yang sama dalam 20 detik terakhir dianggap dobel.
        conn.execute("BEGIN IMMEDIATE")
        kembar = conn.execute(
            "SELECT id, nomor FROM transaksi WHERE status='aktif' AND dicatat_oleh=? AND tanggal=? AND jenis=? "
            "AND kategori_id=? AND jumlah=? AND COALESCE(keterangan,'')=? AND metode=? AND COALESCE(qty,-1)=? "
            "AND dicatat_pada >= ? ORDER BY id DESC LIMIT 1",
            (_oleh(request), d.tanggal, d.jenis, d.kategori_id, d.jumlah, (d.keterangan or "").strip()[:500], d.metode,
             d.qty if d.qty is not None else -1,
             (datetime.now() - timedelta(seconds=20)).strftime("%Y-%m-%d %H:%M:%S"))).fetchone()
        if kembar:
            conn.rollback()
            raise HTTPException(status_code=409, detail=f"Transaksi yang sama baru saja tercatat ({kembar['nomor']}). "
                                "Bila memang ada dua transaksi kembar, tunggu 20 detik lalu simpan lagi.")
        beban_lokasi = _cek_beban_lokasi(conn, d)
        _cek_barang_beli(d)
        cur = conn.execute(
            "INSERT INTO transaksi (tanggal, jenis, kategori_id, jumlah, metode, keterangan, dicatat_oleh, dicatat_pada, "
            "qty, satuan, lokasi, beban_lokasi) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.tanggal, d.jenis, d.kategori_id, d.jumlah, d.metode, (d.keterangan or "").strip()[:500] or None,
             _oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), d.qty, d.satuan, d.lokasi, beban_lokasi),
        )
        nomor = _beri_nomor(conn, cur.lastrowid)
        stok = None
        if d.barang_id is not None:
            _siapkan_gudang(conn)
            stok = _gudang_masuk_pembelian(conn, d.barang_id, d.qty, d.jumlah, d.tanggal, _oleh(request),
                                           f"Pembelian {nomor}", transaksi_id=cur.lastrowid)
        conn.commit()
    if stok:
        catat_aktivitas(_oleh(request), "gudang_masuk", f"{stok['nama']} +{_angka_stok(stok['jumlah'])} {stok['satuan']} dari "
                        f"pembelian {nomor}, harga beli {_rp(stok['harga'])}/{stok['satuan']} (sebelumnya "
                        f"{_rp(stok['harga_lama'])}) · stok {_angka_stok(stok['stok'])}")
    catat_aktivitas(_oleh(request), "kas_catat",
                    f"{nomor} {'masuk' if d.jenis == 'masuk' else 'keluar'} {_rp(d.jumlah)} · {kat} · {d.tanggal}"
                    + (f" · {_teks_qty(d.qty, d.satuan)}" if d.qty else "")
                    + (f" · {d.keterangan.strip()[:80]}" if d.keterangan and d.keterangan.strip() else ""))
    return {"id": cur.lastrowid, "nomor": nomor, "stok": stok}


def _boleh_ubah_transaksi(request: Request, t) -> None:
    """Owner boleh semua. Admin hanya catatannya sendiri, maksimal 24 jam sejak dicatat."""
    if request.state.peran == "owner":
        return
    if t["dicatat_oleh"] != request.state.user:
        raise HTTPException(status_code=403, detail="Hanya pencatat atau owner yang bisa mengubah transaksi ini.")
    if datetime.now() - datetime.strptime(t["dicatat_pada"], "%Y-%m-%d %H:%M:%S") > timedelta(hours=24):
        raise HTTPException(status_code=403, detail="Lewat 24 jam sejak dicatat — minta owner untuk mengubahnya.")


@app.put("/api/keuangan/transaksi/{tid}")
def keuangan_ubah(tid: int, d: TransaksiIn, request: Request):
    _wajib_admin(request)
    with db() as conn:
        t = conn.execute("SELECT t.*, k.nama AS kategori FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
                         "WHERE t.id = ?", (tid,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Transaksi tidak ditemukan.")
        if t["status"] != "aktif":
            raise HTTPException(status_code=400, detail="Transaksi yang sudah dibatalkan tidak bisa diubah.")
        if t["utang_id"]:
            raise HTTPException(status_code=400, detail="Pembayaran liabilitas tidak bisa diubah. Batalkan, lalu bayar ulang dari tab Liabilitas.")
        if t["insentif_periode"]:
            raise HTTPException(status_code=400, detail="Pembayaran komisi tidak bisa diubah. Batalkan, lalu bayar ulang dari tab Komisi.")
        if "hotspot_setoran_id" in t.keys() and t["hotspot_setoran_id"]:
            raise HTTPException(status_code=400, detail="Setoran voucher hotspot diubah/dibatalkan lewat menu Hotspot.")
        _boleh_ubah_transaksi(request, t)
        kat = _cek_transaksi(conn, d)
        _wajib_buku_terbuka(conn, t["tanggal"], d.tanggal)
        _siapkan_gudang(conn)
        masuk = conn.execute("SELECT id, barang_id, jumlah FROM gudang_mutasi WHERE transaksi_id = ? AND status = 'aktif'",
                             (tid,)).fetchone()
        if masuk and (d.barang_id != masuk["barang_id"] or abs((d.qty or 0) - masuk["jumlah"]) > 1e-9 or d.jenis != "keluar"):
            raise HTTPException(status_code=400, detail="Pembelian ini sudah masuk stok warehouse: barang & banyaknya tidak bisa "
                                                        "diubah. Batalkan transaksinya, lalu catat ulang.")
        if not masuk and d.barang_id is not None:
            raise HTTPException(status_code=400, detail="Transaksi lama tidak bisa dimasukkan ke stok lewat ubah. Catat barang "
                                                        "masuknya di Warehouse → + Masuk.")
        if masuk:
            conn.execute("UPDATE gudang_mutasi SET harga_satuan = ? WHERE id = ?", (round(d.jumlah / masuk["jumlah"], 2), masuk["id"]))
        conn.execute(
            "UPDATE transaksi SET tanggal=?, jenis=?, kategori_id=?, jumlah=?, metode=?, keterangan=?, "
            "qty=?, satuan=?, lokasi=?, beban_lokasi=?, diubah_oleh=?, diubah_pada=? WHERE id=?",
            (d.tanggal, d.jenis, d.kategori_id, d.jumlah, d.metode, (d.keterangan or "").strip()[:500] or None,
             d.qty, d.satuan, _cek_lokasi(conn, d.lokasi) if d.lokasi is not None else None, _cek_beban_lokasi(conn, d),
             _oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), tid),
        )
        nomor_baru = None
        if d.jenis != t["jenis"] or d.tanggal[:7] != t["tanggal"][:7]:
            # Bukti kas lama tidak berlaku lagi (jenis/bulan berubah): terbitkan nomor baru, nomor lama tercatat di log.
            conn.execute("UPDATE transaksi SET nomor=NULL WHERE id=?", (tid,))
            nomor_baru = _beri_nomor(conn, tid)
        conn.commit()
    ubah = [f"{n}: {a} → {b}" for n, a, b in (
        ("tanggal", t["tanggal"], d.tanggal), ("jumlah", _rp(t["jumlah"]), _rp(d.jumlah)),
        ("kategori", t["kategori"], kat), ("metode", t["metode"], d.metode),
        ("qty", _teks_qty(t["qty"], t["satuan"]) or "-", _teks_qty(d.qty, d.satuan) or "-"),
        ("keterangan", t["keterangan"] or "-", (d.keterangan or "").strip() or "-")) if a != b]
    if nomor_baru:
        ubah.append(f"nomor bukti: {t['nomor']} → {nomor_baru}")
    if ubah:
        catat_aktivitas(_oleh(request), "kas_ubah", f"{nomor_baru or t['nomor'] or '#' + str(tid)} " + "; ".join(ubah))
    return {"ok": True}


@app.post("/api/keuangan/transaksi/{tid}/batal")
def keuangan_batal(tid: int, d: BatalIn, request: Request):
    _wajib_admin(request)
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan.")
    with db() as conn:
        t = conn.execute("SELECT * FROM transaksi WHERE id = ?", (tid,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Transaksi tidak ditemukan.")
        if t["status"] != "aktif":
            raise HTTPException(status_code=400, detail="Transaksi sudah dibatalkan.")
        if "hotspot_setoran_id" in t.keys() and t["hotspot_setoran_id"]:
            raise HTTPException(status_code=400, detail="Setoran voucher hotspot dibatalkan lewat menu Hotspot.")
        _boleh_ubah_transaksi(request, t)
        _wajib_buku_terbuka(conn, t["tanggal"])
        _siapkan_gudang(conn)
        _batal_masuk_pembelian(conn, _oleh(request), alasan, transaksi_id=tid)     # stok ikut kembali (ditolak bila terpakai)
        conn.execute("UPDATE transaksi SET status='batal', batal_oleh=?, batal_pada=?, batal_alasan=? WHERE id=?",
                     (_oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), alasan[:300], tid))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_batal", f"#{tid} {_rp(t['jumlah'])} dibatalkan: {alasan[:120]}")
    return {"ok": True}


def _query_transaksi(conn, periode: str, jenis: str, kategori_id: Optional[int], cari: str, batal: bool):
    awal, akhir = _batas_periode(periode)
    _siapkan_gudang(conn)       # kolom barang_id dibaca dari gudang_mutasi (pembelian yang masuk stok)
    sql = ("SELECT t.id, t.tanggal, t.jenis, t.kategori_id, k.nama AS kategori, k.pengaruh_laba, t.jumlah, t.metode, "
           "t.keterangan, t.dicatat_oleh, t.dicatat_pada, t.diubah_oleh, t.diubah_pada, t.status, "
           "t.batal_oleh, t.batal_pada, t.batal_alasan, t.utang_id, t.insentif_periode, t.qty, t.satuan, t.nomor, t.lokasi, t.beban_lokasi, "
           "(SELECT m.barang_id FROM gudang_mutasi m WHERE m.transaksi_id = t.id AND m.status = 'aktif') AS barang_id, "
           "(SELECT u.pemasok FROM utang u WHERE u.id = t.utang_id) AS pemasok "
           "FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id WHERE t.tanggal >= ? AND t.tanggal < ?")
    arg: list = [awal, akhir]
    if jenis in ("masuk", "keluar"):
        sql += " AND t.jenis = ?"
        arg.append(jenis)
    if kategori_id:
        sql += " AND t.kategori_id = ?"
        arg.append(kategori_id)
    if cari.strip():
        sql += " AND (t.keterangan LIKE ? OR k.nama LIKE ? OR t.dicatat_oleh LIKE ?)"
        arg += [f"%{cari.strip()}%"] * 3
    if not batal:
        sql += " AND t.status = 'aktif'"
    return conn.execute(sql + " ORDER BY t.tanggal DESC, t.id DESC", arg).fetchall()


@app.get("/api/keuangan/transaksi")
def keuangan_list(request: Request, periode: str = "semua", jenis: str = "", kategori_id: Optional[int] = None,
                  cari: str = "", batal: bool = False, urut: str = "tanggal", dari: str = "", sampai: str = "",
                  metode: str = ""):
    """Riwayat transaksi. dari/sampai (YYYY-MM-DD, inklusif) mempersempit periode; metode = tunai/
    transfer/qris/lainnya/kredit/langganan; urut = tanggal (terbaru dulu) | lama | dicatat."""
    _wajib_admin(request)
    if periode != "semua" and not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM atau 'semua'.")
    for t in (dari, sampai):
        if t and not _tanggal_valid(t):
            raise HTTPException(status_code=400, detail="Format tanggal harus YYYY-MM-DD.")
    if dari and sampai and dari > sampai:
        dari, sampai = sampai, dari
    awal, akhir = _batas_periode(periode)
    with db() as conn:
        manual = jenis in ("", "masuk", "keluar")
        rows = _query_transaksi(conn, periode, jenis, kategori_id, cari, batal) if manual else []
        conn_batal = conn.execute("SELECT COUNT(*) FROM transaksi WHERE status='batal' AND tanggal >= ? AND tanggal < ?",
                                  (awal, akhir)).fetchone()[0]
        nota = _daftar_nota(conn, "transaksi", [r["id"] for r in rows])
        daftar = [dict(r, sumber="manual", nota=nota.get(r["id"], [])) for r in rows]
        # Supaya riwayat satu bulan lengkap: pembayaran langganan (dari Billing) dan
        # pembelian kredit (dari tab Utang) ikut ditampilkan, hanya-baca di sini.
        # batal=True dipakai tampilan "Yang dihapus", jadi baris otomatis tidak disertakan.
        q = f"%{cari.strip()}%"
        if jenis in ("", "masuk", "langganan") and not kategori_id and not batal:
            for r in conn.execute(
                    "SELECT t.id, t.tgl_bayar, t.periode, t.jumlah, t.username, t.metode_bayar, p.nama FROM tagihan t "
                    "LEFT JOIN pelanggan p ON p.username = t.username "
                    "WHERE t.status='lunas' AND t.tgl_bayar >= ? AND t.tgl_bayar < ? "
                    "AND (? = '%%' OR t.username LIKE ? OR p.nama LIKE ? OR 'pembayaran langganan' LIKE ?)",
                    (awal, akhir, q, q, q, q.lower())):
                daftar.append({"id": r["id"], "sumber": "langganan", "tanggal": r["tgl_bayar"][:10], "jenis": "masuk",
                               "kategori": "Pembayaran langganan", "pengaruh_laba": 1, "jumlah": r["jumlah"],
                               "metode": r["metode_bayar"] or "tunai", "status": "aktif", "username": r["username"],
                               "keterangan": f"{r['nama'] or r['username']} ({r['username']}) · tagihan {_nama_periode(r['periode'])}",
                               "dicatat_oleh": "Billing", "dicatat_pada": r["tgl_bayar"], "nota": [],
                               "pelanggan": r["nama"] or r["username"], "periode_tagihan": r["periode"]})
        if jenis in ("", "keluar", "kredit") and not batal:
            sql = ("SELECT u.id, u.tanggal, u.pemasok, u.jumlah, u.pokok, u.uang_muka, u.tenor, u.keterangan, u.qty, u.satuan, "
                   "u.dicatat_oleh, u.dicatat_pada, u.kategori_id, k.nama AS kategori, k.pengaruh_laba "
                   "FROM utang u JOIN kategori_kas k ON k.id = u.kategori_id "
                   "WHERE u.status='aktif' AND u.tanggal >= ? AND u.tanggal < ?")
            arg: list = [awal, akhir]
            if kategori_id:
                sql += " AND u.kategori_id = ?"
                arg.append(kategori_id)
            if cari.strip():
                sql += " AND (u.pemasok LIKE ? OR u.keterangan LIKE ? OR k.nama LIKE ? OR u.dicatat_oleh LIKE ?)"
                arg += [q] * 4
            kredit = conn.execute(sql, arg).fetchall()
            nota_u = _daftar_nota(conn, "utang", [r["id"] for r in kredit])
            for r in kredit:
                daftar.append({"id": r["id"], "sumber": "kredit", "tanggal": r["tanggal"], "jenis": "keluar",
                               "kategori": r["kategori"], "pengaruh_laba": r["pengaruh_laba"], "jumlah": r["jumlah"],
                               "pokok": r["pokok"], "tenor": r["tenor"], "uang_muka": r["uang_muka"],
                               "qty": r["qty"], "satuan": r["satuan"],
                               "metode": "kredit", "status": "aktif", "pemasok": r["pemasok"],
                               "keterangan": r["keterangan"], "dicatat_oleh": r["dicatat_oleh"],
                               "dicatat_pada": r["dicatat_pada"], "nota": nota_u.get(r["id"], [])})
    if dari:
        daftar = [t for t in daftar if t["tanggal"] >= dari]
    if sampai:
        daftar = [t for t in daftar if t["tanggal"] <= sampai]
    if metode:
        daftar = [t for t in daftar if (t.get("metode") or "") == metode]
    if urut == "dicatat":
        # Urut menurut waktu dicatat: yang baru diinput (berapa pun tanggal transaksinya) di atas.
        daftar.sort(key=lambda t: (t.get("dicatat_pada") or "", t["id"]), reverse=True)
    else:
        daftar.sort(key=lambda t: (t["tanggal"], t.get("dicatat_pada") or ""), reverse=(urut != "lama"))
    aktif = [t for t in daftar if t["status"] == "aktif"]
    tunai = [t for t in aktif if t["sumber"] != "kredit"]
    return {
        "periode": periode, "saya": request.state.user, "peran": request.state.peran,
        "ringkasan": {"masuk": sum(t["jumlah"] for t in tunai if t["jenis"] == "masuk"),
                      "keluar": sum(t["jumlah"] for t in tunai if t["jenis"] == "keluar"),
                      "langganan": sum(t["jumlah"] for t in aktif if t["sumber"] == "langganan"),
                      "n_langganan": sum(1 for t in aktif if t["sumber"] == "langganan"),
                      "kredit": sum(t["jumlah"] for t in aktif if t["sumber"] == "kredit"),
                      "n_kredit": sum(1 for t in aktif if t["sumber"] == "kredit"),
                      "jumlah": len(aktif), "dibatalkan": conn_batal},
        "transaksi": daftar,
    }


def _buat_csv_keuangan(periode: str) -> str:
    """CSV satu bulan: transaksi manual + pembayaran tagihan + pembelian kredit."""
    import csv
    import io
    awal, akhir = _batas_periode(periode)
    with db() as conn:
        trx = _query_transaksi(conn, periode, "", None, "", True)
        bayar = conn.execute(
            "SELECT t.tgl_bayar, t.username, p.nama, t.periode, t.jumlah FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username WHERE t.status='lunas' AND t.tgl_bayar >= ? AND t.tgl_bayar < ? "
            "ORDER BY t.tgl_bayar", (awal, akhir)).fetchall()
        utang = conn.execute(
            "SELECT u.*, k.nama AS kategori FROM utang u JOIN kategori_kas k ON k.id = u.kategori_id "
            "WHERE u.tanggal >= ? AND u.tanggal < ? ORDER BY u.tanggal", (awal, akhir)).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["No. bukti", "Tanggal", "Jenis", "Kategori", "Jumlah", "Qty", "Satuan", "Metode", "Keterangan", "Dicatat oleh", "Status", "Alasan batal"])
    def aman(v):
        # Cegah formula injection saat CSV dibuka di Excel (=, +, -, @ di awal sel)
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    for b in bayar:
        w.writerow(["", b["tgl_bayar"], "masuk", "Pembayaran langganan", b["jumlah"], "", "", "", aman(f"{b['nama']} ({b['username']}) periode {b['periode']}"), "billing", "aktif", ""])
    for t in trx:
        ket = t["keterangan"] or ""
        if t["utang_id"]:
            ket = f"Bayar liabilitas #U{t['utang_id']} {t['pemasok'] or ''}" + (f" · {ket}" if ket else "")
        w.writerow([t["nomor"] or "", t["tanggal"], t["jenis"], aman(t["kategori"]), t["jumlah"], _angka_qty(t["qty"]) or "", aman(t["satuan"] or ""),
                    t["metode"], aman(ket),
                    aman(t["dicatat_oleh"]), t["status"], aman(t["batal_alasan"])])
    for u in utang:
        w.writerow([f"#U{u['id']}", u["tanggal"], "kredit (liabilitas)", aman(u["kategori"]), u["jumlah"], _angka_qty(u["qty"]) or "", aman(u["satuan"] or ""), "kredit",
                    aman(f"#U{u['id']} {u['pemasok']}"
                         + (f" · angsuran {u['tenor']}x {u['cicilan']}, harga barang {u['pokok']}" if u["tenor"] else "")
                         + (f" · jatuh tempo {u['jatuh_tempo']}" if u["jatuh_tempo"] else "")
                         + (f" · {u['keterangan']}" if u["keterangan"] else "")),
                    aman(u["dicatat_oleh"]), u["status"], aman(u["batal_alasan"])])
    # BOM supaya Excel membaca UTF-8 dengan benar
    return "\ufeff" + buf.getvalue()


@app.get("/api/keuangan/ekspor")
def keuangan_ekspor(periode: str, request: Request):
    _wajib_admin(request)
    if periode != "semua" and not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM atau 'semua'.")
    isi = _buat_csv_keuangan(periode)
    catat_aktivitas(_oleh(request), "kas_ekspor", f"periode {periode}")
    return Response(isi, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="keuangan-{periode}.csv"'})


# --- Ekspor CSV pelanggan, tagihan, tunggakan (dibuka di Excel / Google Sheets) ---
def _csv_respon(nama_file: str, header: list, baris: list) -> Response:
    def aman(v):
        # Cegah formula injection saat dibuka di Excel (=, +, -, @ di awal sel); angka dibiarkan apa adanya
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return v
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(header)
    for b in baris:
        w.writerow([aman(x) for x in b])
    return Response("\ufeff" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{nama_file}"'})


@app.get("/api/ekspor/pelanggan")
def ekspor_pelanggan(request: Request):
    _wajib_admin(request)
    _siapkan_tabel_isolir()
    with db() as conn:
        rows = conn.execute(
            f"SELECT p.username, {_SQL_ID} AS id_pelanggan, p.nama, p.alamat, p.no_hp, k.nama AS paket, k.harga, p.status, p.gratis, p.berhenti_sejak, "
            f"(i.username IS NOT NULL) AS isolir, {_SQL_DIPANTAU} AS dipantau, "
            "(SELECT COUNT(*) FROM tagihan t WHERE t.username = p.username AND t.status != 'lunas') AS bulan_tunggak, "
            "(SELECT COALESCE(SUM(jumlah),0) FROM tagihan t WHERE t.username = p.username AND t.status != 'lunas') AS total_tunggak "
            "FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id LEFT JOIN isolir i ON i.username = p.username "
            "ORDER BY p.nama COLLATE NOCASE").fetchall()
    onu = {o.pppoe_username: o for o in (_latest_data.onu_list if _latest_data else []) if o.pppoe_username}
    online = {u.username for u in (_latest_data.pppoe_users if _latest_data else [])}
    baris = []
    for r in rows:
        o = onu.get(r["username"])
        baris.append([r["id_pelanggan"], r["username"], r["nama"], r["alamat"], r["no_hp"], r["paket"], r["harga"], r["status"],
                      "ya" if r["gratis"] else "tidak", r["berhenti_sejak"], "ya" if r["isolir"] else "tidak",
                      ("online" if r["username"] in online else "offline") if r["dipantau"] else "tidak dipantau",
                      f"{o.pon} onu {o.onu_id}" if o else "", (o.serial_number if o else "") or "", (o.model or "").strip('"') if o else "",
                      o.onu_rx_dbm if o else "", r["bulan_tunggak"], r["total_tunggak"]])
    catat_aktivitas(_oleh(request), "ekspor", f"data pelanggan ({len(baris)} baris)")
    return _csv_respon(f"pelanggan-{datetime.now().strftime('%Y-%m-%d')}.csv",
                       ["ID pelanggan", "Username", "Nama", "Alamat", "No. HP", "Paket", "Harga paket", "Status", "Gratis", "Berhenti sejak",
                        "Isolir", "PPPoE", "ONU (PON)", "SN ONU", "Model ONU", "Redaman ONU (dBm)",
                        "Bulan belum lunas", "Total belum lunas"], baris)


@app.get("/api/ekspor/tagihan")
def ekspor_tagihan(periode: str, request: Request):
    _wajib_admin(request)
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    with db() as conn:
        rows = conn.execute(
            "SELECT t.username, p.nama, p.no_hp, t.periode, t.jumlah, t.jatuh_tempo, t.status, t.tgl_bayar, t.metode_bayar, "
            f"t.lunas_oleh, {_SQL_ID} AS id_pelanggan FROM tagihan t JOIN pelanggan p ON p.username = t.username WHERE t.periode = ? "
            "ORDER BY t.status DESC, p.nama COLLATE NOCASE", (periode,)).fetchall()
    baris = [[r["id_pelanggan"], r["username"], r["nama"], r["no_hp"], r["periode"], r["jumlah"], r["jatuh_tempo"],
              "lunas" if r["status"] == "lunas" else "belum", r["tgl_bayar"], r["metode_bayar"], r["lunas_oleh"]] for r in rows]
    catat_aktivitas(_oleh(request), "ekspor", f"tagihan {periode} ({len(baris)} baris)")
    return _csv_respon(f"tagihan-{periode}.csv", ["ID pelanggan", "Username", "Nama", "No. HP", "Periode", "Jumlah", "Jatuh tempo", "Status",
                                                  "Tanggal bayar", "Metode", "Dicatat oleh"], baris)


@app.get("/api/ekspor/tunggakan")
def ekspor_tunggakan(request: Request):
    _wajib_admin(request)
    d = list_tunggakan()
    label = {"belum_jatuh_tempo": "Belum jatuh tempo", "1_30": "Telat 1-30 hari", "31_60": "Telat 31-60 hari",
             "60_lebih": "Telat > 60 hari"}
    baris = [[g["id_pelanggan"], g["username"], g["nama"], g["no_hp"], g["paket"], g["bulan"], ", ".join(t["periode"] for t in g["tagihan"]),
              g["total"], max(g["hari_telat"], 0), label[g["kelompok"]], "ya" if g["isolir"] else "tidak",
              (g["diingatkan"] or "")[:10]] for g in d["pelanggan"]]
    catat_aktivitas(_oleh(request), "ekspor", f"tunggakan ({len(baris)} pelanggan)")
    return _csv_respon(f"tunggakan-{d['per']}.csv", ["ID pelanggan", "Username", "Nama", "No. HP", "Paket", "Jumlah bulan", "Bulan",
                                                     "Total", "Hari telat (tertua)", "Kelompok umur", "Isolir",
                                                     "Terakhir diingatkan"], baris)


# ============================================================
# 6g. LAPORAN KEUANGAN BULANAN KE TELEGRAM OWNER
# ============================================================

def _chat_owner() -> list[str]:
    return [x.strip() for x in str(CONFIG["TELEGRAM_OWNER_CHAT_ID"] or "").split(",") if x.strip()]


def susun_laporan_bulanan(periode: str) -> str:
    """Teks laporan (HTML Telegram, < 4096 karakter) untuk satu periode YYYY-MM. Setiap bagian laporan disusun oleh
    fungsi _lap_* sendiri dari angka yang dikumpulkan _data_laporan_bulanan."""
    d = _data_laporan_bulanan(periode)
    nama_bln = _nama_periode(periode)
    L = [f"📊 <b>Laporan Keuangan {nama_bln}</b>", ""]
    L += _lap_laba_rugi(d["r"], d["lalu"])
    L += _lap_kas(d["r"], d["saldo_awal"], d["saldo_akhir"])
    L += _lap_tagihan(nama_bln, d["tag"], d["piutang"], d["penunggak"])
    L += _lap_liabilitas(d["utang"])
    L += _lap_komisi(periode, nama_bln, d["insentif"], d["ins_bayar"], d["ins_tunggak"])
    L += _lap_pelanggan(d["pel"], d["n_isolir"])
    L += _lap_jaringan(d["ev"], d["ev_top"])
    L += _lap_nota(d["tn"])
    L += _lap_penutup(periode, nama_bln, d["n_trx"], d["n_batal"])
    teks = "\n".join(L)
    return teks if len(teks) < 4000 else teks[:3990] + "…"


def _data_laporan_bulanan(periode: str) -> dict:
    """Semua angka untuk laporan bulanan: keuangan & pelanggan dari billing.db, event jaringan dari isp_history.db."""
    awal, akhir = _batas_periode(periode)
    with db() as conn:
        r = _ringkas_periode(conn, periode)
        lalu = _ringkas_periode(conn, _geser_periode(periode, -1))
        saldo_awal, saldo_akhir = _saldo_kas_sampai(conn, awal), _saldo_kas_sampai(conn, akhir)
        tag = conn.execute("SELECT COALESCE(SUM(jumlah),0), COUNT(*), "
                           "COALESCE(SUM(CASE WHEN status='lunas' THEN jumlah END),0), "
                           "COALESCE(SUM(CASE WHEN status='lunas' THEN 1 END),0) FROM tagihan WHERE periode=?",
                           (periode,)).fetchone()
        piutang = conn.execute(
            "SELECT COALESCE(SUM(jumlah),0), COUNT(*) FROM tagihan WHERE status='belum' AND periode <= ?", (periode,)
        ).fetchone()
        penunggak = conn.execute(
            "SELECT p.nama, p.username, SUM(t.jumlah) AS total, COUNT(*) AS n FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username WHERE t.status='belum' AND t.periode <= ? "
            "GROUP BY t.username ORDER BY total DESC, n DESC LIMIT 5", (periode,)
        ).fetchall()
        utang = _ringkas_utang(conn)
        insentif = _hitung_insentif(conn, periode)
        ins_bayar = _insentif_dibayar(conn, periode)
        ins_tunggak = _insentif_tertunggak(conn, periode)
        pel = conn.execute(
            "SELECT SUM(status='aktif' AND gratis=0), SUM(status='aktif' AND gratis=1), "
            "SUM(status='berhenti' AND berhenti_sejak >= ? AND berhenti_sejak < ?) FROM pelanggan", (awal, akhir)
        ).fetchone()
        n_isolir = conn.execute("SELECT COUNT(*) FROM isolir").fetchone()[0]
        n_trx = conn.execute("SELECT COUNT(*), COUNT(DISTINCT dicatat_oleh) FROM transaksi "
                             "WHERE status='aktif' AND tanggal >= ? AND tanggal < ?", (awal, akhir)).fetchone()
        n_batal = conn.execute("SELECT COUNT(*) FROM transaksi WHERE status='batal' AND tanggal >= ? AND tanggal < ?",
                               (awal, akhir)).fetchone()[0]
        tn = _tanpa_nota(conn, awal, akhir)
    try:
        with db("riwayat", polos=True) as hc:
            ev = dict(hc.execute("SELECT tingkat, COUNT(*) FROM event WHERE waktu >= ? AND waktu < ? GROUP BY tingkat",
                                 (awal, akhir)).fetchall())
            ev_top = hc.execute("SELECT judul, COUNT(*) AS n FROM event WHERE tingkat='kritis' AND waktu >= ? AND waktu < ? "
                                "GROUP BY judul ORDER BY n DESC LIMIT 3", (awal, akhir)).fetchall()
    except Exception:
        ev, ev_top = {}, []
    return {"r": r, "lalu": lalu, "saldo_awal": saldo_awal, "saldo_akhir": saldo_akhir, "tag": tag, "piutang": piutang,
            "penunggak": penunggak, "utang": utang, "insentif": insentif, "ins_bayar": ins_bayar,
            "ins_tunggak": ins_tunggak, "pel": pel, "n_isolir": n_isolir, "n_trx": n_trx, "n_batal": n_batal,
            "tn": tn, "ev": ev, "ev_top": ev_top}


def _lap_rincian(kategori: list, maks: int = 12) -> list:
    """Baris '  • Nama: RpX (n×)' per kategori; sisanya digabung supaya pesan Telegram tetap pendek."""
    L = [f"  • {_esc(k['nama'])}: {_rp(k['total'])}" + (f" ({k['n']}x)" if k.get("n", 0) > 1 else "")
         for k in kategori[:maks]]
    sisa = kategori[maks:]
    if sisa:
        L.append(f"  • {len(sisa)} kategori lain: {_rp(sum(k['total'] for k in sisa))}")
    return L


def _lap_laba_rugi(r: dict, lalu: dict) -> list:
    """Pemasukan & pengeluaran sebulan, dirinci per kategori, lalu laba bersih dan margin."""
    L = ["<b>Pemasukan</b>"]
    L.append(f"Total: <b>{_rp(r['pendapatan'])}</b>{_persen_ubah(r['pendapatan'], lalu['pendapatan'])}")
    masuk = [{"nama": f"Tagihan langganan ({r['jumlah_pembayaran']}x bayar)", "total": r["pendapatan_langganan"]}]
    masuk += [k for k in r["per_kategori"] if k["jenis"] == "masuk" and k["pengaruh_laba"] and k["total"]]
    L += _lap_rincian([k for k in masuk if k["total"]] or masuk)
    L += ["", "<b>Pengeluaran</b>"]
    L.append(f"Total: <b>{_rp(r['beban'])}</b>{_persen_ubah(r['beban'], lalu['beban'])}"
             + (f" (termasuk kredit {_rp(r['beban_kredit'])})" if r["beban_kredit"] else ""))
    keluar = [k for k in r["per_kategori"] if k["jenis"] == "keluar" and k["pengaruh_laba"] and not k.get("aset") and k["total"]]
    L += _lap_rincian(keluar) if keluar else ["  • Belum ada pengeluaran tercatat."]
    if r.get("beli_aset"):
        L.append(f"Pembelian aset (disusutkan, tidak langsung jadi beban): {_rp(r['beli_aset'])}")
    L.append("")
    ikon = "🟢" if r["laba"] >= 0 else "🔴"
    L.append(f"{ikon} Laba bersih: <b>{_rp(r['laba'])}</b>{_persen_ubah(r['laba'], lalu['laba'])}")
    if r["pendapatan"]:
        L.append(f"Margin: {round(r['laba'] * 100 / r['pendapatan'])}%")
    return L


def _lap_kas(r: dict, saldo_awal: int, saldo_akhir: int) -> list:
    """Kas: saldo awal → akhir, serta modal masuk / prive / bayar liabilitas bila ada."""
    L = ["", "<b>Kas</b>", f"Saldo awal {_rp(saldo_awal)} → akhir <b>{_rp(saldo_akhir)}</b>"]
    lain = []
    if r["modal_masuk"]:
        lain.append(f"modal masuk {_rp(r['modal_masuk'])}")
    if r["prive"]:
        lain.append(f"prive {_rp(r['prive'])}")
    if r["bayar_utang"]:
        lain.append(f"bayar liabilitas {_rp(r['bayar_utang'])}")
    if lain:
        L.append("Termasuk " + ", ".join(lain))
    return L


def _lap_tagihan(nama_bln: str, tag, piutang, penunggak) -> list:
    """Tagihan pelanggan bulan ini (lunas berapa), piutang s/d bulan ini, dan 5 penunggak terbesar."""
    L = ["", "<b>Tagihan pelanggan</b>"]
    if tag[1]:
        L.append(f"Tagihan {nama_bln}: {tag[3]}/{tag[1]} lunas ({round(tag[2] * 100 / tag[0]) if tag[0] else 0}%), "
                 f"{_rp(tag[2])} dari {_rp(tag[0])}")
    else:
        L.append(f"Belum ada tagihan untuk {nama_bln}.")
    L.append(f"Piutang s/d bulan ini: <b>{_rp(piutang[0])}</b> ({piutang[1]} tagihan)")
    for p in penunggak:
        L.append(f"  • {_esc(p['nama'] or p['username'])}: {_rp(p['total'])}" + (f" ({p['n']} bulan)" if p["n"] > 1 else ""))
    return L


def _lap_liabilitas(utang: dict) -> list:
    """Liabilitas ke pemasok (hanya bila ada): sisa, lewat jatuh tempo, dan yang terdekat."""
    L = []
    if utang["jumlah"]:
        L += ["", "<b>Liabilitas ke pemasok</b>", f"Sisa: <b>{_rp(utang['sisa'])}</b> ({utang['jumlah']} liabilitas)"]
        if utang["lewat_tempo"]:
            L.append(f"⚠️ Lewat jatuh tempo: {_rp(utang['lewat_tempo_total'])} ({utang['lewat_tempo']} liabilitas)")
        if utang["terdekat"]:
            t = utang["terdekat"]
            L.append(f"Terdekat: {_esc(t['pemasok'])} {_rp(t['sisa'])}"
                     + (f" (angsuran ke-{t['cicilan_ke']}/{t['tenor']})" if t.get("cicilan_ke") else "")
                     + f", {t['jatuh_tempo'][8:10]}/{t['jatuh_tempo'][5:7]}")
    return L


def _lap_komisi(periode: str, nama_bln: str, insentif: dict, ins_bayar: int, ins_tunggak: dict) -> list:
    """Komisi mitra (hanya bila ada): terhitung vs dibayar bulan ini, dan tunggakan bulan lain."""
    L = []
    if insentif["total"] or ins_bayar or ins_tunggak["total"]:
        sisa = max(0, insentif["total"] - ins_bayar)
        L += ["", "<b>Komisi mitra</b>",
              f"{nama_bln}: terhitung {_rp(insentif['total'])} ({insentif['jumlah']} pelanggan), dibayar {_rp(ins_bayar)}"
              + (f" — <b>belum dibayar {_rp(sisa)}</b>" if sisa else " ✅")]
        lain = [b for b in ins_tunggak["bulan"] if b["periode"] != periode]
        if lain:
            L.append("Tunggakan bulan lain: " + ", ".join(f"{_nama_periode(b['periode'])} {_rp(b['sisa'])}" for b in lain[:4]))
    return L


def _lap_pelanggan(pel, n_isolir: int) -> list:
    return ["", "<b>Pelanggan</b>",
            f"Aktif berbayar {pel[0] or 0}, gratis {pel[1] or 0}, berhenti bulan ini {pel[2] or 0}, terisolir saat ini {n_isolir}"]


def _lap_jaringan(ev: dict, ev_top) -> list:
    """Event jaringan bulan ini (hanya bila ada): jumlah kritis/peringatan dan 3 kritis terbanyak."""
    L = []
    if ev:
        L += ["", "<b>Jaringan</b>",
              f"Event: {ev.get('kritis', 0)} kritis, {ev.get('peringatan', 0)} peringatan"]
        if ev_top:
            L.append("Kritis terbanyak: " + ", ".join(f"{_esc(e[0])} ({e[1]}x)" for e in ev_top))
    return L


def _lap_nota(tn: dict) -> list:
    """Pengeluaran besar yang belum ada notanya (hanya bila ada), maks. 5 contoh."""
    L = []
    if tn["jumlah"]:
        L += ["", f"📎 <b>{tn['jumlah']} pengeluaran ≥ {_rp(tn['batas'])} belum ada nota</b> (total {_rp(tn['total'])})"]
        for d in tn["daftar"][:5]:
            L.append(f"  • {d['kode']} {d['tanggal'][8:10]}/{d['tanggal'][5:7]} {_esc(d['kategori'])}: {_rp(d['jumlah'])}"
                     f" ({_esc(d['dicatat_oleh'])})")
    return L


def _lap_penutup(periode: str, nama_bln: str, n_trx, n_batal: int) -> list:
    """Status tutup buku bulan itu dan jumlah transaksi/petugas."""
    with db() as conn:
        tb = _buku_tertutup(conn, periode)
    L = ["", (f"🔒 Buku {nama_bln} sudah ditutup oleh {_esc(tb['oleh'])}." if tb else
              f"⚠️ Buku {nama_bln} belum ditutup — periksa transaksinya lalu tutup buku di menu Keuangan → Ringkasan.")]
    L += ["", f"<i>{n_trx[0]} transaksi dicatat oleh {n_trx[1]} petugas"
          + (f", {n_batal} dibatalkan" if n_batal else "") + ". Rincian di berkas CSV terlampir.</i>"]
    return L


def kirim_laporan_bulanan(periode: str, chat_ids: Optional[list[str]] = None) -> tuple[int, int]:
    """Kirim laporan + CSV ke chat owner. Kembalikan (berhasil, total chat)."""
    tujuan = chat_ids or _chat_owner()
    if not tujuan:
        return 0, 0
    teks = susun_laporan_bulanan(periode)
    csv_isi = _buat_csv_keuangan(periode).encode("utf-8")
    ok = 0
    for cid in tujuan:
        if kirim_telegram_ke(cid, teks):
            ok += 1
            kirim_berkas_telegram(cid, f"keuangan-{periode}.csv", csv_isi, f"Rincian transaksi {_nama_periode(periode)}")
    return ok, len(tujuan)


def _handle_perintah_owner(chat_id: str, text: str) -> bool:
    """Perintah khusus chat owner. True bila sudah ditangani."""
    perintah, _, arg = (text or "").strip().partition(" ")
    if perintah.lower().split("@")[0] != "/laporan":
        return False
    arg = arg.strip()
    periode = arg if _periode_valid(arg) else _geser_periode(datetime.now().strftime("%Y-%m"), -1)
    if arg and not _periode_valid(arg):
        kirim_telegram_ke(chat_id, "Format: <code>/laporan</code> (bulan lalu) atau <code>/laporan 2026-09</code>")
        return True
    kirim_laporan_bulanan(periode, [chat_id])
    catat_aktivitas("telegram-owner", "laporan_bulanan", f"periode {periode} diminta lewat /laporan")
    return True


def proses_laporan_bulanan(sekarang=None) -> None:
    """Tanggal 1-7 (menyusul bila server mati di tanggal 1), setelah LAPORAN_BULANAN_JAM:
    kirim laporan bulan lalu sekali saja (dicatat di otomasi_log)."""
    sekarang = sekarang or datetime.now()
    if CONFIG["LAPORAN_BULANAN_AKTIF"] != "ya" or sekarang.day > 7:
        return
    if sekarang.day == 1 and sekarang.hour < CONFIG["LAPORAN_BULANAN_JAM"]:
        return
    if not _chat_owner():
        return
    periode = _geser_periode(sekarang.strftime("%Y-%m"), -1)
    kunci = f"laporan:{periode}"
    with db() as conn:
        if conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='laporan_bulanan'", (kunci,)).fetchone():
            return
    ok, total = kirim_laporan_bulanan(periode)
    if ok:
        with db() as conn:
            conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?, 'laporan_bulanan')", (kunci,))
            conn.commit()
        catat_aktivitas("sistem", "laporan_bulanan", f"periode {periode} terkirim ke {ok}/{total} chat owner")
    else:
        logger.warning(f"Laporan bulanan {periode} gagal dikirim; dicoba lagi siklus berikutnya.")


@app.get("/api/keuangan/laporan-telegram")
def pratinjau_laporan(periode: str, request: Request):
    if request.state.peran != "owner":
        raise HTTPException(status_code=403, detail="Khusus owner.")
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    return {"periode": periode, "teks": susun_laporan_bulanan(periode), "chat_owner": len(_chat_owner()),
            "aktif": CONFIG["LAPORAN_BULANAN_AKTIF"] == "ya", "jam": CONFIG["LAPORAN_BULANAN_JAM"]}


@app.post("/api/keuangan/laporan-telegram")
def kirim_laporan_sekarang(periode: str, request: Request):
    if request.state.peran != "owner":
        raise HTTPException(status_code=403, detail="Khusus owner.")
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    if not _chat_owner():
        raise HTTPException(status_code=400, detail="Chat ID Telegram owner belum diisi (Pengaturan → Sistem).")
    ok, total = kirim_laporan_bulanan(periode)
    catat_aktivitas(request.state.user, "laporan_bulanan", f"periode {periode} dikirim manual ke {ok}/{total} chat owner")
    if not ok:
        raise HTTPException(status_code=502, detail="Telegram menolak pesan. Pastikan owner sudah menekan Start di bot dan chat ID benar.")
    return {"ok": True, "terkirim": ok, "total": total}


# ============================================================
# 6e. HALAMAN MITRA — hanya pelanggan tampil_mitra=1, kontak saja yang bisa diubah
# ============================================================

@_skema_sekali
def _siapkan_kunci_komisi(conn) -> None:
    """Kunci komisi per (bulan tagihan, lokasi): tiap lokasi punya mitra & komisinya sendiri."""
    kolom = [r[1] for r in conn.execute("PRAGMA table_info(komisi_kunci)").fetchall()]
    if kolom and "lokasi" not in kolom:
        # Tabel lama (satu komisi per bulan, semuanya milik lokasi 1): susun ulang dengan kunci (periode, lokasi).
        conn.execute("ALTER TABLE komisi_kunci RENAME TO komisi_kunci_lama")
    conn.execute("CREATE TABLE IF NOT EXISTS komisi_kunci (periode TEXT NOT NULL, lokasi INTEGER NOT NULL DEFAULT 1, "
                 "jumlah INTEGER, jumlah_lunas INTEGER, jumlah_gratis INTEGER, per_pelanggan INTEGER, total INTEGER NOT NULL, "
                 "pelanggan TEXT, sumber TEXT NOT NULL, oleh TEXT, pada TEXT, catatan TEXT, PRIMARY KEY (periode, lokasi))")
    if kolom and "lokasi" not in kolom:
        conn.execute("INSERT INTO komisi_kunci (periode, lokasi, jumlah, jumlah_lunas, jumlah_gratis, per_pelanggan, total, "
                     "pelanggan, sumber, oleh, pada, catatan) SELECT periode, 1, jumlah, jumlah_lunas, jumlah_gratis, "
                     "per_pelanggan, total, pelanggan, sumber, oleh, pada, catatan FROM komisi_kunci_lama")
        conn.execute("DROP TABLE komisi_kunci_lama")


def _kode_lokasi(conn) -> list[int]:
    return [r[0] for r in conn.execute("SELECT kode FROM lokasi ORDER BY kode").fetchall()] or [1]


def _hitung_insentif(conn, periode: str, lokasi: Optional[int] = None) -> dict:
    """Komisi mitra dari tagihan bulan `periode` = hasil kerja bulan sebelumnya, dibayar awal bulan `periode`
    (lihat _nama_kerja). Bila sudah dikunci
    (otomatis saat tutup buku bulan itu, atau manual oleh owner), angka kuncian yang dipakai, sehingga
    pembayaran susulan atau perubahan tarif tidak mengubah komisi yang sudah final."""
    _siapkan_kunci_komisi(conn)
    if lokasi is None:
        bagian = [_hitung_insentif(conn, periode, x) for x in _kode_lokasi(conn)]
        return {"periode": periode, "per_pelanggan": bagian[0]["per_pelanggan"],
                **{f: sum(b[f] for b in bagian) for f in ("jumlah_lunas", "jumlah_gratis", "jumlah_susulan", "jumlah", "total")},
                "pelanggan": [p for b in bagian for p in b["pelanggan"]],
                "terkunci": bagian[-1]["terkunci"] if all(b["terkunci"] for b in bagian) else None}
    k = conn.execute("SELECT * FROM komisi_kunci WHERE periode = ? AND lokasi = ?", (periode, lokasi)).fetchone()
    if k:
        daftar = json.loads(k["pelanggan"] or "[]")
        return {"periode": periode, "per_pelanggan": k["per_pelanggan"], "jumlah_lunas": k["jumlah_lunas"],
                "jumlah_gratis": k["jumlah_gratis"], "jumlah_susulan": sum(1 for x in daftar if x.get("susulan")),
                "jumlah": k["jumlah"], "total": k["total"], "pelanggan": daftar,
                "terkunci": {"sumber": k["sumber"], "oleh": k["oleh"], "pada": k["pada"], "catatan": k["catatan"]}}
    return {**_hitung_insentif_berjalan(conn, periode, lokasi), "terkunci": None}


def _kunci_komisi(conn, periode: str, lokasi: int, sumber: str, oleh: str, total: Optional[int] = None,
                  catatan: Optional[str] = None) -> dict:
    ins = _hitung_insentif_berjalan(conn, periode, lokasi)
    conn.execute("INSERT OR REPLACE INTO komisi_kunci (periode, lokasi, jumlah, jumlah_lunas, jumlah_gratis, per_pelanggan, "
                 "total, pelanggan, sumber, oleh, pada, catatan) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                 (periode, lokasi, ins["jumlah"], ins["jumlah_lunas"], ins["jumlah_gratis"], ins["per_pelanggan"],
                  ins["total"] if total is None else total, json.dumps(ins["pelanggan"]), sumber, oleh,
                  datetime.now().strftime("%Y-%m-%d %H:%M:%S"), catatan))
    return ins


def _hitung_insentif_berjalan(conn, periode: str, lokasi: int = 1) -> dict:
    """Insentif mitra = (pelanggan dengan tagihan periode itu LUNAS + pelanggan
    gratis yang ditandai insentif_gratis dan masih aktif di periode itu) x tarif.
    Hanya pelanggan yang ditampilkan ke mitra. Menunggak/berhenti tanpa
    pembayaran tidak terhitung."""
    lunas = conn.execute(
        "SELECT p.username, p.nama, t.tgl_bayar FROM tagihan t JOIN pelanggan p ON p.username = t.username "
        "WHERE t.periode = ? AND t.status = 'lunas' AND p.tampil_mitra = 1 AND p.lokasi = ? "
        "AND (p.tgl_pasang IS NULL OR p.tgl_pasang < ?) ORDER BY p.nama COLLATE NOCASE",
        (periode, lokasi, f"{periode}-01"),
    ).fetchall()
    # Pelanggan gratis dihitung untuk periode selama ia belum berhenti sebelum awal periode tersebut, dan baru
    # mulai tanggal 1 bulan tagihannya (aturan owner): tagihan November dibayar di muka oleh pelanggan biasa,
    # tapi "pembayaran otomatis" pelanggan gratis baru terjadi 1 November — sama dengan yang tampil di HP mitra.
    if periode > datetime.now().strftime("%Y-%m"):
        gratis = []
    else:
        gratis = conn.execute(
            "SELECT p.username, p.nama FROM pelanggan p "
            "WHERE p.gratis = 1 AND p.insentif_gratis = 1 AND p.tampil_mitra = 1 AND p.lokasi = ? "
            "AND (p.status = 'aktif' OR p.berhenti_sejak >= ?) AND (p.tgl_pasang IS NULL OR p.tgl_pasang < ?) "
            "AND p.username NOT IN (SELECT username FROM tagihan WHERE periode = ? AND status = 'lunas') "
            "ORDER BY p.nama COLLATE NOCASE",
            (lokasi, f"{periode}-01", f"{periode}-01", periode),
        ).fetchall()
    susulan = _komisi_susulan(conn, periode, lokasi)
    tarif = CONFIG["MITRA_INSENTIF_PER_PELANGGAN"]
    jumlah = len(lunas) + len(gratis) + len(susulan)
    return {"periode": periode, "per_pelanggan": tarif, "jumlah_lunas": len(lunas),
            "jumlah_gratis": len(gratis), "jumlah_susulan": len(susulan), "jumlah": jumlah, "total": jumlah * tarif,
            "pelanggan": [dict(r) for r in lunas] + [{**dict(r), "gratis": True} for r in gratis] + susulan}


def _komisi_susulan(conn, periode: str, lokasi: int) -> list[dict]:
    """Komisi susulan: tagihan bulan lalu yang baru dilunasi SETELAH komisi bulannya dikunci (pelanggan telat bayar).
    Komisinya tidak hilang, tapi masuk ke komisi bulan pertama sesudahnya yang belum dikunci (biasanya bulan berikutnya).
    Satu tagihan hanya menghasilkan satu komisi: yang sudah tercatat di kuncian mana pun tidak dihitung lagi."""
    kunci = {r["periode"]: (r["pada"], json.loads(r["pelanggan"] or "[]")) for r in conn.execute(
        "SELECT periode, pada, pelanggan FROM komisi_kunci WHERE lokasi = ?", (lokasi,))}
    sudah = {(x["susulan"], x["username"]) for _p, (_w, d) in kunci.items() for x in d if x.get("susulan")}
    hasil = []
    for r in conn.execute(
            "SELECT t.periode, p.username, p.nama, t.tgl_bayar, p.tgl_pasang, "
            "COALESCE(t.lunas_pada, t.tgl_bayar) AS waktu FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username WHERE t.status = 'lunas' AND t.periode < ? "
            "AND p.tampil_mitra = 1 AND p.lokasi = ? ORDER BY t.periode, p.nama COLLATE NOCASE", (periode, lokasi)):
        k = kunci.get(r["periode"])
        baru = bool(r["tgl_pasang"]) and r["tgl_pasang"] >= f"{r['periode']}-01"
        if (r["periode"], r["username"]) in sudah:
            continue
        if k and any(x.get("username") == r["username"] and not x.get("susulan") for x in k[1]):
            continue                    # sudah dihitung di komisi bulannya sendiri (data lama)
        # Pelanggan baru (pasang di bulan tagihannya): tagihan bulan pertamanya TIDAK menghasilkan komisi (aturan
        # owner) — komisinya mulai dari tagihan bulan berikutnya seperti pelanggan biasa, bukan susulan.
        if baru:
            continue
        # Pelanggan lama: susulan hanya bila dilunasi setelah komisi bulannya dikunci.
        if not k or not r["waktu"] or r["waktu"] <= (k[0] or ""):
            continue
        tujuan = _geser_periode(r["periode"], 1)
        while tujuan in kunci:
            tujuan = _geser_periode(tujuan, 1)
        if tujuan == periode:
            hasil.append({"username": r["username"], "nama": r["nama"], "tgl_bayar": r["tgl_bayar"], "susulan": r["periode"],
                          "baru": baru})
    return hasil


@app.get("/api/mitra/pelanggan")
def mitra_list_pelanggan(periode: str, request: Request):
    if not _periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    # Mitra hanya melihat lokasinya; admin/owner yang membuka halaman ini melihat lokasi 1.
    lok = _lokasi_mitra(request) if request.state.peran == "mitra" else 1
    with db() as conn:
        # Bulan pertama di akun mitra: tagihan pertama di INDESO (dan tidak sebelum KOMISI_MULAI). Bulan sebelum
        # Penagihan dipakai tidak ditampilkan ke mitra.
        awal_mitra = max(conn.execute("SELECT MIN(periode) FROM tagihan").fetchone()[0] or periode,
                         CONFIG.get("KOMISI_MULAI") or "")
        if periode < awal_mitra:
            periode = awal_mitra
        rows = conn.execute(
            f"SELECT p.username, {_SQL_ID} AS id_pelanggan, p.nama, p.alamat, p.no_hp, p.status, p.gratis, p.insentif_gratis, k.nama AS paket, "
            "t.status AS status_bayar, t.tgl_bayar, t.jatuh_tempo, p.tgl_pasang, "
            "(SELECT 1 FROM isolir i WHERE i.username = p.username) AS terisolir "
            "FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id "
            "LEFT JOIN tagihan t ON t.username = p.username AND t.periode = ? "
            # Pelanggan yang berhenti tetap tampil bila masih punya tagihan bulan itu,
            # supaya jumlahnya cocok dengan perhitungan insentif.
            "WHERE p.tampil_mitra = 1 AND p.lokasi = ? AND (p.status = 'aktif' OR t.id IS NOT NULL) "
            "ORDER BY p.nama COLLATE NOCASE",
            (periode, lok),
        ).fetchall()
        insentif = _hitung_insentif(conn, periode, lok)
        insentif["dibayar"] = _insentif_dibayar(conn, periode, lok)
        insentif["sisa"] = max(0, insentif["total"] - insentif["dibayar"])
        # Mitra hanya melihat tanggal, jumlah, dan metode pembayaran (bukan catatan internal)
        insentif["pembayaran"] = [{"tanggal": p["tanggal"], "jumlah": p["jumlah"], "metode": p["metode"]}
                                  for p in _pembayaran_insentif(conn, [periode], lok).get(periode, [])
                                  if p["status"] == "aktif"]
        insentif["tertunggak_lain"] = [b for b in _insentif_tertunggak(conn, periode, lok)["bulan"] if b["periode"] != periode]
    # Pelanggan gratis yang ikut dihitung komisi (mis. pengurus) ditampilkan ke mitra seperti pelanggan
    # biasa: otomatis "lunas" sejak tanggal 1 bulan itu. Status gratisnya tidak dikirim ke HP mitra sama
    # sekali, supaya tidak menimbulkan iri; jumlah komisinya tetap sama.
    bulan_ini = datetime.now().strftime("%Y-%m")
    dihitung = {x["username"] for x in insentif.get("pelanggan", []) if not x.get("susulan")}
    daftar = []
    for r in rows:
        p = dict(r)
        tgl_pasang = p.pop("tgl_pasang", None)
        if tgl_pasang and tgl_pasang >= f"{periode}-01" and p["username"] not in dihitung:
            # Pelanggan baru bulan ini tetap TAMPIL (supaya jumlahnya cocok dengan MikroTik), ditandai "baru":
            # bukan hasil kerja bulan lalu, jadi komisinya baru dihitung bulan berikutnya.
            p["baru"] = True
            p["komisi_mulai"] = _geser_periode(periode, 1)
        elif p["status_bayar"] == "lunas" and not p["gratis"] and p["username"] not in dihitung:
            p["komisi_bulan_depan"] = True      # dilunasi setelah komisi bulan ini final: masuk komisi bulan depan
        if p["gratis"] and p["insentif_gratis"]:
            p["status_bayar"], p["tgl_bayar"], p["jatuh_tempo"] = (
                ("lunas", f"{periode}-01", f"{periode}-{CONFIG['JATUH_TEMPO_TANGGAL']:02d}") if periode <= bulan_ini
                else (None, None, None))
        p.pop("insentif_gratis", None)
        p["gratis"] = 0 if r["insentif_gratis"] else p["gratis"]
        daftar.append(p)
    insentif["jumlah_lunas"] += insentif.get("jumlah_gratis") or 0
    insentif["jumlah_gratis"] = 0
    # Susulan: nama & bulan tagihannya ditampilkan ke mitra supaya jelas kenapa komisinya bertambah.
    insentif["susulan"] = [{"nama": x.get("nama") or x["username"], "periode": x["susulan"], "baru": bool(x.get("baru"))}
                           for x in insentif.get("pelanggan", []) if x.get("susulan")]
    insentif.pop("pelanggan", None)        # daftar internal (berisi tanda gratis) tidak dikirim ke mitra
    t = insentif.get("terkunci")
    insentif["final"] = bool(t)
    insentif["terkunci"] = {"pada": t["pada"]} if t else None
    insentif["dibayar_bulan"] = periode                      # tagihan X = hasil kerja X-1, dibayar awal X
    insentif["kerja_bulan"] = _geser_periode(periode, -1)
    return {"akun": _oleh(request), "periode": periode, "insentif": insentif, "pelanggan": daftar,
            "awal": awal_mitra}


def _xlsx(baris: list, lebar: list, tebal: set) -> bytes:
    """Berkas Excel (.xlsx) satu lembar tanpa pustaka tambahan. Semua teks disimpan sebagai teks (bukan rumus),
    jadi isi sel seperti '=...' tidak pernah dijalankan Excel. `tebal` = nomor baris (0-based) yang dicetak tebal."""
    import zipfile
    from xml.sax.saxutils import escape as x

    def kolom(i):
        n = ""
        i += 1
        while i:
            i, r = divmod(i - 1, 26)
            n = chr(65 + r) + n
        return n
    isi = []
    for ri, b in enumerate(baris):
        sel = []
        for ci, v in enumerate(b):
            ref, st = f"{kolom(ci)}{ri + 1}", ' s="1"' if ri in tebal else ""
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                sel.append(f'<c r="{ref}"{st}><v>{v}</v></c>')
            elif v not in (None, ""):
                t = x(str(v)).replace("\r", "")
                sel.append(f'<c r="{ref}" t="inlineStr"{st}><is><t xml:space="preserve">{t}</t></is></c>')
        isi.append(f'<row r="{ri + 1}">{"".join(sel)}</row>')
    cols = "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>' for i, w in enumerate(lebar))
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    berkas = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{rel}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<?xml version="1.0" encoding="UTF-8"?><workbook {ns} xmlns:r="{rel}"><sheets>'
        '<sheet name="Pelanggan" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/>'
        f'<Relationship Id="rId2" Type="{rel}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": f'<?xml version="1.0" encoding="UTF-8"?><styleSheet {ns}>'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
        '<cellXfs count="2"><xf fontId="0" xfId="0"/><xf fontId="1" xfId="0" applyFont="1"/></cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>',
        "xl/worksheets/sheet1.xml": f'<?xml version="1.0" encoding="UTF-8"?><worksheet {ns}><cols>{cols}</cols>'
        f'<sheetData>{"".join(isi)}</sheetData></worksheet>',
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for nama, data in berkas.items():
            z.writestr(nama, data)
    return buf.getvalue()


@app.get("/api/mitra/ekspor")
def mitra_ekspor(periode: str, request: Request):
    """Daftar pelanggan mitra satu bulan + ringkasan komisi sebagai berkas Excel. Isinya sama persis dengan yang
    tampil di HP mitra (pelanggan gratis yang dihitung komisi tetap tampil lunas, tanpa catatan internal)."""
    d = mitra_list_pelanggan(periode, request)
    periode, ins, hari = d["periode"], d["insentif"], datetime.now().strftime("%Y-%m-%d")
    baris = [[f"Pelanggan mitra {d['akun']}: tagihan {_nama_periode(periode)}"],
             [f"Diekspor {datetime.now().strftime('%Y-%m-%d %H:%M')}"], [],
             ["No", "ID pelanggan", "Nama", "Username", "Paket", "Alamat", "No. HP", "Status bayar", "Tanggal bayar",
              "Jatuh tempo", "Keterangan"]]
    lunas = belum = telat = baru = 0
    # Hanya pelanggan yang punya tagihan bulan ini (lunas/belum), supaya jumlah barisnya sama dengan ringkasan
    # "sudah bayar + belum bayar" di HP mitra. Pelanggan gratis yang dihitung komisi sudah tampil lunas.
    ditagih = [p for p in d["pelanggan"] if p["status_bayar"] in ("lunas", "belum")]
    for i, p in enumerate(ditagih, 1):
        if p["status_bayar"] == "lunas" and p.get("baru"):
            status, baru = f"Lunas (pelanggan baru, komisi mulai {_nama_periode(p['komisi_mulai'])})", baru + 1
        elif p["status_bayar"] == "lunas" and p.get("komisi_bulan_depan"):
            status, telat = "Lunas (bayar setelah komisi final, komisi bulan depan)", telat + 1
        elif p["status_bayar"] == "lunas":
            status, lunas = "Lunas", lunas + 1
        else:
            status, belum = ("Terlambat" if (p["jatuh_tempo"] or "") < hari else "Belum bayar"), belum + 1
        ket = ", ".join(k for k, ya in (("Pelanggan baru", p.get("baru")), ("Berhenti", p["status"] == "berhenti"),
                                        ("Isolir", p["terisolir"])) if ya)
        baris.append([i, p["id_pelanggan"], p["nama"], p["username"], p["paket"], p["alamat"], p["no_hp"], status,
                      p["tgl_bayar"] or "", p["jatuh_tempo"] or "", ket])
    awal_ringkas = len(baris) + 1
    baris += [[], ["Ringkasan"], ["Sudah bayar", lunas], ["Belum bayar", belum]]
    if telat:
        baris.append(["Bayar setelah komisi final (komisi bulan depan)", telat])
    if baru:
        baris.append(["Pelanggan baru sudah bayar (komisi mulai bulan depan)", baru])
    for x in ins.get("susulan", []):
        baris.append([f"Komisi susulan: {x['nama']}", f"{'pelanggan baru, ' if x['baru'] else ''}tagihan {_nama_periode(x['periode'])}"])
    baris += [
              [f"Komisi hasil kerja {_nama_periode(ins['kerja_bulan'])}", ins["total"]],
              ["Komisi sudah dibayar", ins["dibayar"]], ["Komisi belum dibayar", ins["sisa"]],
              ["Status komisi", "final" if ins["final"] else "masih berjalan, final saat tutup buku"]]
    catat_aktivitas(_oleh(request), "ekspor", f"Excel pelanggan mitra {periode} ({len(ditagih)} baris)")
    isi = _xlsx(baris, [5, 15, 26, 16, 12, 30, 15, 13, 13, 12, 16], {0, 3, awal_ringkas})
    return Response(isi, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="pelanggan-mitra-{periode}.xlsx"'})


class KontakIn(BaseModel):
    nama: str
    alamat: Optional[str] = None
    no_hp: Optional[str] = None


@app.put("/api/mitra/pelanggan/{username}")
def mitra_ubah_kontak(username: str, d: KontakIn, request: Request):
    nama = d.nama.strip()
    if not nama:
        raise HTTPException(status_code=400, detail="Nama tidak boleh kosong.")
    alamat = (d.alamat or "").strip() or None
    no_hp = (d.no_hp or "").strip() or None
    with db() as conn:
        lama = conn.execute(
            "SELECT nama, alamat, no_hp FROM pelanggan WHERE username=? AND tampil_mitra=1 AND status='aktif' AND lokasi=?",
            (username, _lokasi_mitra(request)),
        ).fetchone()
        if not lama:
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
        conn.execute("UPDATE pelanggan SET nama=?, alamat=?, no_hp=? WHERE username=?", (nama, alamat, no_hp, username))
        conn.commit()
    ubah = [f for f, a, b in (("nama", lama["nama"], nama), ("alamat", lama["alamat"], alamat), ("no HP", lama["no_hp"], no_hp)) if a != b]
    if ubah:
        catat_aktivitas(_oleh(request), "mitra_ubah_kontak", f"{username}: {', '.join(ubah)} diubah")
    return {"ok": True}


# ============================================================
# TIKET GANGGUAN — keluhan pelanggan dicatat, ditugaskan, dipantau sampai selesai
# ============================================================

_KATEGORI_TIKET = ("Internet mati", "Internet lambat", "Putus-putus", "Kabel / ONU rusak",
                   "Tagihan / pembayaran", "Pindah / pasang baru", "Lainnya")
_STATUS_TIKET_TERBUKA = ("baru", "dikerjakan")


def init_tiket_db() -> None:
    with db(polos=True) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tiket (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                nama TEXT,
                kategori TEXT NOT NULL,
                keterangan TEXT,
                prioritas TEXT NOT NULL DEFAULT 'normal',
                status TEXT NOT NULL DEFAULT 'baru',
                teknisi TEXT,
                dibuat_oleh TEXT NOT NULL,
                dibuat_pada TEXT NOT NULL,
                diambil_pada TEXT,
                selesai_pada TEXT,
                solusi TEXT,
                diingatkan_pada TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tiket_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tiket_id INTEGER NOT NULL REFERENCES tiket(id),
                waktu TEXT NOT NULL,
                oleh TEXT NOT NULL,
                aksi TEXT NOT NULL,
                catatan TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tiket_status ON tiket(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_tiket_log ON tiket_log(tiket_id)")
        conn.commit()


def _log_tiket(conn, tid: int, oleh: str, aksi: str, catatan: Optional[str] = None) -> None:
    conn.execute("INSERT INTO tiket_log (tiket_id, waktu, oleh, aksi, catatan) VALUES (?,?,?,?,?)",
                 (tid, _sekarang_str(), oleh, aksi, catatan))


def _diagnosa_pelanggan(conn, username: Optional[str]) -> Optional[dict]:
    """Kondisi pelanggan saat ini dari data monitoring terakhir, supaya teknisi
    langsung tahu apakah PPPoE online, redaman ONU, isolir, atau tagihan menunggak."""
    if not username:
        return None
    hasil = {"pppoe_online": None, "ip": None, "uptime": None, "onu": None,
             "terisolir": False, "tagihan_belum": [], "data_monitoring": _latest_data is not None}
    if _latest_data is not None:
        u = next((x for x in _latest_data.pppoe_users if x.username == username), None)
        hasil["pppoe_online"] = u is not None
        if u:
            hasil["ip"], hasil["uptime"] = u.ip_address, u.uptime
        onu = next((o for o in _latest_data.onu_list if o.pppoe_username == username), None)
        if onu:
            hasil["onu"] = {"pon": onu.pon, "onu_id": onu.onu_id, "status": onu.status, "online": onu.online,
                            "olt_rx_dbm": onu.olt_rx_dbm, "onu_rx_dbm": onu.onu_rx_dbm,
                            "serial": onu.serial_number, "model": onu.model}
    try:
        hasil["terisolir"] = conn.execute("SELECT 1 FROM isolir WHERE username=?", (username,)).fetchone() is not None
    except sqlite3.OperationalError:
        pass
    hasil["tagihan_belum"] = [dict(r) for r in conn.execute(
        "SELECT periode, jumlah, jatuh_tempo FROM tagihan WHERE username=? AND status='belum' ORDER BY periode",
        (username,))]
    return hasil


def _baris_tiket(r) -> dict:
    t = dict(r)
    t["umur"] = _durasi_teks(t["dibuat_pada"], t["selesai_pada"])
    t["terbuka"] = t["status"] in _STATUS_TIKET_TERBUKA
    return t


def _teks_tiket(t, judul: str) -> str:
    siapa = f"{_esc(t['nama'] or t['username'])} ({_esc(t['username'])})" if t["username"] else "Umum / jaringan"
    baris = [f"{judul} <b>#T{t['id']}</b>{' 🔺 PRIORITAS TINGGI' if t['prioritas'] == 'tinggi' else ''}",
             f"Pelanggan: {siapa}", f"Masalah: {_esc(t['kategori'])}"]
    if t["keterangan"]:
        baris.append(f"Keterangan: {_esc(t['keterangan'])}")
    return "\n".join(baris)


def _kabar_tiket(teks: str) -> None:
    try:
        kirim_telegram_ke(str(CONFIG["TELEGRAM_CHAT_ID"]), teks)
    except Exception as e:
        logger.error(f"Gagal kirim kabar tiket: {e}")


def _akun_teknisi(conn) -> list[str]:
    return [r[0] for r in conn.execute(
        "SELECT username FROM akun WHERE aktif=1 AND peran IN ('owner','admin') ORDER BY username COLLATE NOCASE")]


class TiketIn(BaseModel):
    username: Optional[str] = None
    kategori: str
    keterangan: Optional[str] = None
    prioritas: str = "normal"
    teknisi: Optional[str] = None


def _buat_tiket(d: TiketIn, oleh: str, hanya_mitra: bool = False, lokasi_mitra: int = 1) -> dict:
    kategori = d.kategori.strip()
    if kategori not in _KATEGORI_TIKET:
        raise HTTPException(status_code=400, detail="Jenis masalah tidak dikenal.")
    if d.prioritas not in ("normal", "tinggi"):
        raise HTTPException(status_code=400, detail="Prioritas harus normal atau tinggi.")
    keterangan = (d.keterangan or "").strip()[:1000] or None
    username = (d.username or "").strip() or None
    if hanya_mitra and not username:
        raise HTTPException(status_code=400, detail="Pilih pelanggan yang mengalami gangguan.")
    if not username and not keterangan:
        raise HTTPException(status_code=400, detail="Tuliskan keterangan untuk tiket tanpa pelanggan.")
    with db() as conn:
        nama = None
        if username:
            sql = "SELECT nama FROM pelanggan WHERE username=?" + (" AND tampil_mitra=1 AND status='aktif' AND lokasi=?"
                                                                   if hanya_mitra else "")
            p = conn.execute(sql, (username, lokasi_mitra) if hanya_mitra else (username,)).fetchone()
            if not p:
                raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
            nama = p["nama"]
            ada = conn.execute(
                f"SELECT id FROM tiket WHERE username=? AND status IN {_STATUS_TIKET_TERBUKA}", (username,)).fetchone()
            if ada:
                raise HTTPException(status_code=409,
                                    detail=f"Pelanggan ini sudah punya tiket terbuka #T{ada['id']}. Tambahkan catatan di tiket itu.")
        teknisi = (d.teknisi or "").strip() or None
        if teknisi and teknisi not in _akun_teknisi(conn):
            raise HTTPException(status_code=400, detail="Teknisi harus akun admin/owner yang aktif.")
        sekarang = _sekarang_str()
        cur = conn.execute(
            "INSERT INTO tiket (username, nama, kategori, keterangan, prioritas, status, teknisi, dibuat_oleh, "
            "dibuat_pada, diambil_pada) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (username, nama, kategori, keterangan, d.prioritas, "dikerjakan" if teknisi else "baru",
             teknisi, oleh, sekarang, sekarang if teknisi else None))
        tid = cur.lastrowid
        _log_tiket(conn, tid, oleh, "buat", keterangan)
        if teknisi:
            _log_tiket(conn, tid, oleh, "tugaskan", teknisi)
        conn.commit()
        t = conn.execute("SELECT * FROM tiket WHERE id=?", (tid,)).fetchone()
    catat_aktivitas(oleh, "tiket_buat", f"#T{tid} {username or 'umum'}: {kategori}")
    teks = _teks_tiket(t, "🛠 Tiket baru")
    teks += f"\nDilaporkan: {_esc(oleh)}" + (f"\nTeknisi: {_esc(teknisi)}" if teknisi else "\nBelum ada teknisi — ambil di menu Tiket.")
    _kabar_tiket(teks)
    return {"ok": True, "id": tid}


@app.get("/api/tiket")
def list_tiket(request: Request, status: str = "terbuka", cari: str = "", limit: int = 300):
    _wajib_admin(request)
    where, arg = [], []
    if status == "terbuka":
        where.append(f"status IN {_STATUS_TIKET_TERBUKA}")
    elif status in ("baru", "dikerjakan", "selesai", "batal"):
        where.append("status = ?")
        arg.append(status)
    elif status == "saya":
        where.append(f"status IN {_STATUS_TIKET_TERBUKA} AND teknisi = ?")
        arg.append(_oleh(request))
    if cari.strip():
        q = f"%{cari.strip()}%"
        where.append("(username LIKE ? OR nama LIKE ? OR keterangan LIKE ? OR kategori LIKE ? OR teknisi LIKE ? OR CAST(id AS TEXT) = ?)")
        arg += [q, q, q, q, q, cari.strip().lstrip("#Tt")]
    sql = "SELECT * FROM tiket" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY CASE WHEN status IN ('baru','dikerjakan') THEN 0 ELSE 1 END, " \
           "CASE prioritas WHEN 'tinggi' THEN 0 ELSE 1 END, " \
           "CASE WHEN status IN ('baru','dikerjakan') THEN dibuat_pada END ASC, id DESC LIMIT ?"
    arg.append(max(1, min(limit, 1000)))
    batas30 = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    with db() as conn:
        rows = [_baris_tiket(r) for r in conn.execute(sql, arg)]
        hitung = dict(conn.execute("SELECT status, COUNT(*) FROM tiket GROUP BY status").fetchall())
        selesai30 = conn.execute(
            "SELECT dibuat_pada, selesai_pada FROM tiket WHERE status='selesai' AND selesai_pada >= ?", (batas30,)).fetchall()
        teknisi = _akun_teknisi(conn)
    menit = [(datetime.strptime(b, "%Y-%m-%d %H:%M:%S") - datetime.strptime(a, "%Y-%m-%d %H:%M:%S")).total_seconds() / 60
             for a, b in selesai30]
    rata = int(sum(menit) / len(menit)) if menit else None
    return {"saya": _oleh(request), "peran": request.state.peran, "kategori": list(_KATEGORI_TIKET), "teknisi": teknisi,
            "ringkasan": {"baru": hitung.get("baru", 0), "dikerjakan": hitung.get("dikerjakan", 0),
                          "terbuka": hitung.get("baru", 0) + hitung.get("dikerjakan", 0),
                          "selesai_30hari": len(menit),
                          "rata_selesai": _teks_menit(rata) if rata is not None else None},
            "tiket": rows}


@app.post("/api/tiket")
def tambah_tiket(d: TiketIn, request: Request):
    _wajib_admin(request)
    return _buat_tiket(d, _oleh(request))


@app.get("/api/tiket/{tid}")
def detail_tiket(tid: int, request: Request):
    _wajib_admin(request)
    with db() as conn:
        t = conn.execute("SELECT * FROM tiket WHERE id=?", (tid,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Tiket tidak ditemukan.")
        log = [dict(r) for r in conn.execute("SELECT waktu, oleh, aksi, catatan FROM tiket_log WHERE tiket_id=? ORDER BY id", (tid,))]
        kontak = None
        if t["username"]:
            p = conn.execute("SELECT nama, alamat, no_hp FROM pelanggan WHERE username=?", (t["username"],)).fetchone()
            kontak = dict(p) if p else None
        riwayat = [dict(r) for r in conn.execute(
            "SELECT id, kategori, status, dibuat_pada, solusi FROM tiket WHERE username=? AND id<>? ORDER BY id DESC LIMIT 5",
            (t["username"], tid))] if t["username"] else []
        diagnosa = _diagnosa_pelanggan(conn, t["username"]) if t["status"] in _STATUS_TIKET_TERBUKA else None
    return {"tiket": _baris_tiket(t), "log": log, "kontak": kontak, "riwayat": riwayat, "diagnosa": diagnosa}


class AksiTiketIn(BaseModel):
    aksi: str                   # ambil | tugaskan | selesai | batal | buka | catatan | prioritas
    catatan: Optional[str] = None
    teknisi: Optional[str] = None
    prioritas: Optional[str] = None


@app.post("/api/tiket/{tid}/aksi")
def aksi_tiket(tid: int, d: AksiTiketIn, request: Request):
    _wajib_admin(request)
    oleh = _oleh(request)
    catatan = (d.catatan or "").strip()[:1000] or None
    with db() as conn:
        t = conn.execute("SELECT * FROM tiket WHERE id=?", (tid,)).fetchone()
        if not t:
            raise HTTPException(status_code=404, detail="Tiket tidak ditemukan.")
        terbuka = t["status"] in _STATUS_TIKET_TERBUKA
        sekarang = _sekarang_str()
        kabar = None
        if d.aksi in ("ambil", "tugaskan"):
            if not terbuka:
                raise HTTPException(status_code=400, detail="Tiket sudah ditutup. Buka lagi dulu bila perlu.")
            teknisi = oleh if d.aksi == "ambil" else (d.teknisi or "").strip()
            if teknisi not in _akun_teknisi(conn):
                raise HTTPException(status_code=400, detail="Teknisi harus akun admin/owner yang aktif.")
            conn.execute("UPDATE tiket SET teknisi=?, status='dikerjakan', diambil_pada=COALESCE(diambil_pada, ?) WHERE id=?",
                         (teknisi, sekarang, tid))
            _log_tiket(conn, tid, oleh, "tugaskan", teknisi)
            if teknisi != oleh:
                kabar = f"👷 Tiket <b>#T{tid}</b> ({_esc(t['nama'] or t['username'] or 'umum')}) ditugaskan ke <b>{_esc(teknisi)}</b> oleh {_esc(oleh)}."
        elif d.aksi == "selesai":
            if not terbuka:
                raise HTTPException(status_code=400, detail="Tiket sudah ditutup.")
            if not catatan or len(catatan) < 3:
                raise HTTPException(status_code=400, detail="Tuliskan apa yang dikerjakan / penyebabnya.")
            conn.execute("UPDATE tiket SET status='selesai', selesai_pada=?, solusi=?, "
                         "teknisi=COALESCE(teknisi, ?), diambil_pada=COALESCE(diambil_pada, ?) WHERE id=?",
                         (sekarang, catatan, oleh, sekarang, tid))
            _log_tiket(conn, tid, oleh, "selesai", catatan)
            kabar = (f"✅ Tiket <b>#T{tid}</b> selesai — {_esc(t['nama'] or t['username'] or 'umum')} ({_esc(t['kategori'])})\n"
                     f"Solusi: {_esc(catatan)}\nOleh {_esc(oleh)} · waktu penanganan {_durasi_teks(t['dibuat_pada'], sekarang)}")
        elif d.aksi == "batal":
            if not terbuka:
                raise HTTPException(status_code=400, detail="Tiket sudah ditutup.")
            if not catatan or len(catatan) < 3:
                raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan.")
            conn.execute("UPDATE tiket SET status='batal', selesai_pada=?, solusi=? WHERE id=?", (sekarang, catatan, tid))
            _log_tiket(conn, tid, oleh, "batal", catatan)
        elif d.aksi == "buka":
            if terbuka:
                raise HTTPException(status_code=400, detail="Tiket masih terbuka.")
            if t["username"]:
                ada = conn.execute(f"SELECT id FROM tiket WHERE username=? AND id<>? AND status IN {_STATUS_TIKET_TERBUKA}",
                                   (t["username"], tid)).fetchone()
                if ada:
                    raise HTTPException(status_code=409, detail=f"Pelanggan ini sudah punya tiket terbuka #T{ada['id']}.")
            conn.execute("UPDATE tiket SET status=?, selesai_pada=NULL, solusi=NULL, diingatkan_pada=NULL WHERE id=?",
                         ("dikerjakan" if t["teknisi"] else "baru", tid))
            _log_tiket(conn, tid, oleh, "buka", catatan)
        elif d.aksi == "catatan":
            if not catatan:
                raise HTTPException(status_code=400, detail="Catatan kosong.")
            _log_tiket(conn, tid, oleh, "catatan", catatan)
        elif d.aksi == "prioritas":
            if d.prioritas not in ("normal", "tinggi"):
                raise HTTPException(status_code=400, detail="Prioritas harus normal atau tinggi.")
            conn.execute("UPDATE tiket SET prioritas=? WHERE id=?", (d.prioritas, tid))
            _log_tiket(conn, tid, oleh, "prioritas", d.prioritas)
        else:
            raise HTTPException(status_code=400, detail="Aksi tidak dikenal.")
        conn.commit()
    if d.aksi != "catatan":
        catat_aktivitas(oleh, f"tiket_{d.aksi}", f"#T{tid}" + (f": {catatan[:120]}" if catatan else "")
                        + (f" → {d.teknisi}" if d.aksi == "tugaskan" else ""))
    if kabar:
        _kabar_tiket(kabar)
    return {"ok": True}


# --- Mitra: lapor gangguan untuk pelanggannya dan pantau statusnya ---

@app.get("/api/mitra/tiket")
def mitra_list_tiket(request: Request):
    with db() as conn:
        rows = conn.execute(
            "SELECT t.id, t.username, t.nama, t.kategori, t.keterangan, t.status, t.teknisi, t.dibuat_pada, "
            "t.selesai_pada, t.solusi, t.dibuat_oleh FROM tiket t JOIN pelanggan p ON p.username = t.username "
            "WHERE p.tampil_mitra = 1 AND p.lokasi = ? AND (t.status IN ('baru','dikerjakan') OR t.dibuat_pada >= ?) "
            "ORDER BY CASE WHEN t.status IN ('baru','dikerjakan') THEN 0 ELSE 1 END, t.id DESC LIMIT 100",
            (_lokasi_mitra(request), (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S"))).fetchall()
    return {"kategori": list(_KATEGORI_TIKET), "tiket": [_baris_tiket(r) for r in rows]}


class TiketMitraIn(BaseModel):
    username: str
    kategori: str
    keterangan: Optional[str] = None


@app.post("/api/mitra/tiket")
def mitra_tambah_tiket(d: TiketMitraIn, request: Request):
    return _buat_tiket(TiketIn(username=d.username, kategori=d.kategori, keterangan=d.keterangan),
                       _oleh(request), hanya_mitra=True, lokasi_mitra=_lokasi_mitra(request))




# ============================================================
# KAS WILAYAH & SETORAN KE PUSAT
# ============================================================
# Uang masuk tiap wilayah (pembayaran tagihan pelanggan lokasi itu + transaksi berlabel lokasi itu, mis. setoran
# voucher hotspot) dipegang admin wilayahnya. Setelah tutup buku, SELURUH saldo wilayah sampai akhir bulan
# yang sudah ditutup wajib disetor ke Pusat. Setoran tidak otomatis: admin wilayah mencatat setoran + foto bukti,
# lalu owner (CFO) menerima atau menolaknya. Setoran hanya memindahkan uang antar-kas usaha yang sama, jadi bukan
# pendapatan/beban dan tidak mengubah saldo kas total; yang berubah hanya posisi "uang di tangan" tiap wilayah.

_KUNCI_KAS_MULAI = "KAS_WILAYAH_MULAI"
SETOR_INGAT_HARI = 3


@_skema_sekali
def _skema_kas_wilayah(conn) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS kas_setoran (
        id INTEGER PRIMARY KEY AUTOINCREMENT, lokasi INTEGER NOT NULL, jumlah INTEGER NOT NULL, tanggal TEXT NOT NULL,
        metode TEXT NOT NULL, catatan TEXT, dibuat_oleh TEXT NOT NULL, dibuat_pada TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'tanpa_bukti', berkas TEXT, mime TEXT, diperiksa_oleh TEXT, diperiksa_pada TEXT,
        alasan_tolak TEXT)""")
    conn.execute("CREATE TABLE IF NOT EXISTS pengaturan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
    # Dana yang dipinjamkan Pusat ke wilayah yang rugi (beban > uang kas wilayah). Wajib dikembalikan dari laba bulan
    # berikutnya sebelum laba dibagi. status: menunggu / disetujui (uang sudah diberikan) / ditolak / batal.
    conn.execute("""CREATE TABLE IF NOT EXISTS pinjaman_wilayah (
        id INTEGER PRIMARY KEY AUTOINCREMENT, lokasi INTEGER NOT NULL, jumlah INTEGER NOT NULL, alasan TEXT,
        diminta_oleh TEXT NOT NULL, diminta_pada TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'menunggu',
        tanggal_cair TEXT, diproses_oleh TEXT, diproses_pada TEXT, catatan TEXT)""")
    # Modal wilayah: wilayah yang dimodali bersama (mis. admin W2 33%, Pusat 67%). pihak 'admin' = setoran uang admin
    # wilayah (masuk kas Pusat sebagai setoran modal); 'pusat' = dana Pusat yang dialokasikan untuk wilayah itu.
    conn.execute("""CREATE TABLE IF NOT EXISTS modal_wilayah (
        id INTEGER PRIMARY KEY AUTOINCREMENT, lokasi INTEGER NOT NULL, pihak TEXT NOT NULL, jumlah INTEGER NOT NULL,
        tanggal TEXT NOT NULL, keterangan TEXT, transaksi_id INTEGER, dicatat_oleh TEXT NOT NULL, dicatat_pada TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'aktif', batal_alasan TEXT)""")
    kol = [r[1] for r in conn.execute("PRAGMA table_info(lokasi)")]
    for k, tipe in (("modal_target", "INTEGER"), ("modal_porsi_admin", "REAL")):
        if k not in kol:
            conn.execute(f"ALTER TABLE lokasi ADD COLUMN {k} {tipe}")


def _siapkan_kas_wilayah(conn) -> str:
    """Tabel kas wilayah + bulan mulai pencatatannya (dibuat saat pertama kali dipakai)."""
    _skema_kas_wilayah(conn)
    r = conn.execute("SELECT nilai FROM pengaturan WHERE kunci = ?", (_KUNCI_KAS_MULAI,)).fetchone()
    if not r:
        # Pertama kali dipakai: kas wilayah dihitung mulai bulan ini (riwayat sebelumnya sudah di tangan Pusat).
        mulai = datetime.now().strftime("%Y-%m")
        conn.execute("INSERT INTO pengaturan (kunci, nilai) VALUES (?, ?)", (_KUNCI_KAS_MULAI, mulai))
        conn.commit()
        return mulai
    return r[0]


def _masuk_wilayah(conn, lokasi: int, dari: str, sampai: str, fisik: bool = True) -> int:
    """Uang yang diterima wilayah pada [dari, sampai): tagihan lunas pelanggan lokasi itu + transaksi berlabel lokasi.
    fisik: hanya yang uangnya dipegang admin wilayah (tanpa QRIS/transfer yang masuk rekening Pusat)."""
    tagihan = conn.execute("SELECT COALESCE(SUM(t.jumlah), 0) FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                           "WHERE t.status = 'lunas' AND COALESCE(t.lokasi_kas, p.lokasi) = ? AND t.tgl_bayar >= ? "
                           "AND t.tgl_bayar < ?" + (" AND COALESCE(t.uang_di, 'wilayah') != 'pusat'" if fisik else ""),
                           (lokasi, dari, sampai)).fetchone()[0]
    trx = conn.execute("SELECT COALESCE(SUM(CASE WHEN jenis = 'masuk' THEN jumlah ELSE -jumlah END), 0) FROM transaksi "
                       "WHERE status = 'aktif' AND lokasi = ? AND tanggal >= ? AND tanggal < ?",
                       (lokasi, dari, sampai)).fetchone()[0]
    return tagihan + trx


# --- Bagi hasil wilayah (mulai BAGI_HASIL_MULAI) & kas wilayah terpisah ---
# Mulai buku BAGI_HASIL_MULAI, wilayah yang punya admin (pemegang kas) punya KAS SENDIRI, terpisah dari kas Pusat:
#   + modal wilayah (setoran admin & alokasi Pusat; bila uangnya dipegang Pusat = uang wilayah yang dititipkan di Pusat)
#   + pendapatan & transaksi kas wilayah
#   - semua yang dibayar Pusat untuk wilayah (pengeluaran "dibebankan ke wilayah" termasuk aset, komisi mitra wilayah,
#     material dari gudang Pusat): langsung memotong kas wilayah, bukan kas Pusat
#   + pinjaman dari Pusat yang cair
#   saat buku ditutup: - bagian admin (40% laba bersih) - bagian Pusat (60%) - pengembalian pinjaman (bila kas cukup).
# Bila kas wilayah minus saat buku ditutup, kekurangannya otomatis menjadi PINJAMAN wilayah ke Pusat, dikembalikan
# dari kas wilayah di buku berikutnya. Rugi suatu bulan dibawa: laba bulan berikutnya menutup rugi itu dulu sebelum
# dibagi. Laba dihitung akrual (aset lewat penyusutan), kas dihitung tunai (aset memotong kas seharga belinya).

def _bh_angka(conn, lokasi: int, periode: str) -> dict:
    a, b = _batas_periode(periode)
    tagihan = conn.execute("SELECT COALESCE(SUM(t.jumlah), 0) FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                           "WHERE t.status = 'lunas' AND COALESCE(t.lokasi_kas, p.lokasi) = ? AND t.tgl_bayar >= ? "
                           "AND t.tgl_bayar < ?", (lokasi, a, b)).fetchone()[0]
    kas = {(r[0], r[1]): r[2] for r in conn.execute(
        "SELECT t.jenis, COALESCE(k.pengaruh_laba, 1), COALESCE(SUM(t.jumlah), 0) FROM transaksi t "
        "LEFT JOIN kategori_kas k ON k.id = t.kategori_id WHERE t.status = 'aktif' AND t.lokasi = ? AND t.tanggal >= ? "
        "AND t.tanggal < ? AND COALESCE(k.umur_bulan, 0) = 0 GROUP BY 1, 2", (lokasi, a, b))}
    komisi = conn.execute("SELECT COALESCE(SUM(jumlah), 0) FROM transaksi WHERE status = 'aktif' AND jenis = 'keluar' "
                          "AND lokasi IS NULL AND insentif_periode IS NOT NULL AND COALESCE(insentif_lokasi, 1) = ? "
                          "AND tanggal >= ? AND tanggal < ?", (lokasi, a, b)).fetchone()[0]
    beban_pusat = conn.execute("SELECT COALESCE(SUM(t.jumlah), 0) FROM transaksi t LEFT JOIN kategori_kas k ON k.id = t.kategori_id "
                               "WHERE t.status = 'aktif' AND t.jenis = 'keluar' AND t.lokasi IS NULL AND t.insentif_periode IS NULL "
                               "AND t.beban_lokasi = ? AND t.tanggal >= ? AND t.tanggal < ? AND COALESCE(k.umur_bulan, 0) = 0",
                               (lokasi, a, b)).fetchone()[0]
    # Aset wilayah (dibeli dari kas wilayah atau dari Pusat lalu dibebankan ke wilayah, mis. dari modal bersama): tidak
    # memotong laba sekaligus, tapi lewat penyusutan per bulan sesuai umur manfaat kategorinya.
    bln = _bulan_ke(a)
    susut = sum(_susut_aset(x, bln, bln + 1) for x in _aset_wilayah(conn, lokasi, b))
    material = 0
    try:
        material = round(conn.execute(
            "SELECT COALESCE(SUM(m.jumlah * COALESCE(m.harga_satuan, g.harga, 0)), 0) FROM gudang_mutasi m "
            "JOIN gudang_barang g ON g.id = m.barang_id LEFT JOIN pelanggan p ON p.username = m.username "
            "WHERE m.status = 'aktif' AND m.jenis = 'keluar' AND m.tanggal >= ? AND m.tanggal < ? "
            "AND COALESCE(m.lokasi_tujuan, p.lokasi) = ?", (a, b, lokasi)).fetchone()[0])
    except sqlite3.OperationalError:
        pass        # warehouse belum pernah dipakai
    cair = conn.execute("SELECT COALESCE(SUM(jumlah), 0) FROM pinjaman_wilayah WHERE lokasi = ? AND status = 'disetujui' "
                        "AND tanggal_cair >= ? AND tanggal_cair < ?", (lokasi, a, b)).fetchone()[0]
    return {"pendapatan": tagihan + kas.get(("masuk", 1), 0), "pendapatan_tagihan": tagihan,
            "pendapatan_lain": kas.get(("masuk", 1), 0), "beban_kas_wilayah": kas.get(("keluar", 1), 0),
            "komisi_mitra": komisi, "material": material, "beban_pusat": beban_pusat, "penyusutan_aset": susut,
            "pinjaman_cair": cair}


def _aset_wilayah(conn, lokasi: int, sebelum: str = "9999-12-31") -> list[dict]:
    """Aset tetap milik wilayah: dibeli dari kas wilayah, atau dari kas Pusat lalu 'dibebankan ke wilayah' itu."""
    return [dict(r) for r in conn.execute(
        "SELECT t.id, t.tanggal, t.jumlah AS harga, k.nama AS kategori, k.umur_bulan, t.keterangan FROM transaksi t "
        "JOIN kategori_kas k ON k.id = t.kategori_id WHERE t.status = 'aktif' AND t.jenis = 'keluar' AND k.umur_bulan > 0 "
        "AND (t.lokasi = ? OR (t.lokasi IS NULL AND t.beban_lokasi = ?)) AND t.tanggal < ? ORDER BY t.tanggal",
        (lokasi, lokasi, sebelum))]


def _arus_kas_wilayah(conn, lokasi: int, dari: str, sampai: str) -> dict:
    """Uang tunai kas wilayah pada [dari, sampai) di luar bagi hasil: transaksi kas wilayah (semua kategori), modal, dan
    semua yang dibayar Pusat untuk wilayah (memotong kas wilayah)."""
    trx = conn.execute("SELECT COALESCE(SUM(CASE WHEN jenis = 'masuk' THEN jumlah ELSE -jumlah END), 0) FROM transaksi "
                       "WHERE status = 'aktif' AND lokasi = ? AND tanggal >= ? AND tanggal < ?", (lokasi, dari, sampai)).fetchone()[0]
    aset_pusat = conn.execute("SELECT COALESCE(SUM(t.jumlah), 0) FROM transaksi t JOIN kategori_kas k ON k.id = t.kategori_id "
                              "WHERE t.status = 'aktif' AND t.jenis = 'keluar' AND t.lokasi IS NULL AND t.beban_lokasi = ? "
                              "AND k.umur_bulan > 0 AND t.tanggal >= ? AND t.tanggal < ?", (lokasi, dari, sampai)).fetchone()[0]
    modal = conn.execute("SELECT COALESCE(SUM(jumlah), 0) FROM modal_wilayah WHERE lokasi = ? AND status = 'aktif' "
                         "AND tanggal >= ? AND tanggal < ?", (lokasi, dari, sampai)).fetchone()[0]
    return {"trx": trx, "aset_pusat": aset_pusat, "modal": modal}


def _bagi_hasil_wilayah(conn, lokasi: int) -> dict:
    """Rincian bagi hasil & kas wilayah per bulan buku (dari BAGI_HASIL_MULAI sampai bulan berjalan)."""
    persen = max(0, min(100, int(CONFIG.get("BAGI_HASIL_ADMIN_PERSEN") or 0)))
    mulai_bh = (CONFIG.get("BAGI_HASIL_MULAI") or "").strip() or "2027-01"
    mulai = max(mulai_bh, _siapkan_kas_wilayah(conn))
    awal_bh = f"{mulai}-01"
    tutup = conn.execute("SELECT MAX(periode) FROM tutup_buku").fetchone()[0] or ""
    sekarang = datetime.now().strftime("%Y-%m")
    hutang = conn.execute("SELECT COALESCE(SUM(jumlah), 0) FROM pinjaman_wilayah WHERE lokasi = ? AND status = 'disetujui' "
                          "AND tanggal_cair < ?", (lokasi, awal_bh)).fetchone()[0]
    # Kas awal: modal yang belum terpakai untuk aset wilayah sebelum kas terpisah berlaku (+ pinjaman yang sudah cair).
    # Kas operasional bulan-bulan
    # sebelumnya sudah disetor seluruhnya ke Pusat (aturan lama).
    sebelum = _arus_kas_wilayah(conn, lokasi, "0000-01-01", awal_bh)
    aset_lama = sum(a["harga"] for a in _aset_wilayah(conn, lokasi, awal_bh))
    kas = max(0, sebelum["modal"] - aset_lama) + hutang          # + pinjaman yang sudah cair (uangnya di wilayah)
    kas_mulai, rugi_bawaan = kas, 0
    bulan, per = [], mulai
    while per <= sekarang:
        a, b = _batas_periode(per)
        x = _bh_angka(conn, lokasi, per)
        ak = _arus_kas_wilayah(conn, lokasi, a, b)
        ditutup = per <= tutup
        beban_pusat_total = x["komisi_mitra"] + x["material"] + x["beban_pusat"] + x["penyusutan_aset"]
        kas_operasional = x["pendapatan"] - x["beban_kas_wilayah"]
        laba_operasional = kas_operasional - beban_pusat_total
        if laba_operasional < 0:
            tutup_rugi, rugi_bawaan = 0, rugi_bawaan - laba_operasional
        else:
            tutup_rugi = min(rugi_bawaan, laba_operasional)
            rugi_bawaan -= tutup_rugi
        laba = max(0, laba_operasional) - tutup_rugi
        admin = round(laba * persen / 100)
        pusat = laba - admin
        # Arus kas tunai wilayah bulan ini
        dibayar_pusat = x["komisi_mitra"] + x["material"] + x["beban_pusat"] + ak["aset_pusat"]
        kas_awal, hutang_awal = kas, hutang
        kas = kas + x["pendapatan_tagihan"] + ak["trx"] + ak["modal"] + x["pinjaman_cair"] - dibayar_pusat
        sisa = kas - admin - pusat
        kembali = min(hutang, max(0, sisa))
        otomatis = max(0, -(sisa - kembali))
        if ditutup:
            kas = sisa - kembali + otomatis
            hutang = hutang - kembali + otomatis
        hutang += x["pinjaman_cair"]
        bulan.append({**x, "periode": per, "ditutup": ditutup, "beban_pusat_total": beban_pusat_total,
                      "kas_operasional": kas_operasional, "laba_operasional": laba_operasional,
                      "rugi": laba_operasional < 0, "rugi_ditutup": tutup_rugi, "rugi_dibawa": rugi_bawaan,
                      "laba_bersih": laba, "bagian_admin": admin, "bagian_pusat": pusat,
                      "kas_awal": kas_awal, "kas_trx": ak["trx"], "modal_masuk": ak["modal"],
                      "dibayar_pusat": dibayar_pusat, "aset_dari_pusat": ak["aset_pusat"],
                      "hutang_awal": hutang_awal, "pengembalian_pinjaman": kembali, "pinjaman_otomatis": otomatis,
                      "setor_bulan_ini": pusat + kembali, "kas_akhir": kas, "hutang_akhir": hutang})
        per = _geser_periode(per, 1)
    return {"persen_admin": persen, "persen_pusat": 100 - persen, "mulai": mulai_bh, "bulan": bulan,
            "kas_mulai": kas_mulai, "kas_wilayah": kas, "hutang_pinjaman": hutang, "rugi_dibawa": rugi_bawaan,
            "admin_ditahan": sum(b["bagian_admin"] for b in bulan if b["ditutup"])}


# --- Angka kas wilayah dibekukan saat tutup buku ---
# Kas wilayah dihitung ulang dari transaksi setiap kali dibuka. Supaya perubahan mundur (buku dibuka lagi, transaksi
# lama diubah, pengaturan bagi hasil diganti) tidak diam-diam mengubah angka yang sudah disetor, angka per wilayah
# disimpan saat buku ditutup, dan selisihnya ditampilkan sebagai peringatan.
_SNAP_KOLOM = ("kas_akhir", "bagian_admin", "bagian_pusat", "pengembalian_pinjaman", "pinjaman_otomatis", "hutang_akhir")


def _skema_snapshot_wilayah(conn) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS tutup_buku_wilayah (periode TEXT NOT NULL, lokasi INTEGER NOT NULL, "
                 + ", ".join(f"{k} INTEGER NOT NULL DEFAULT 0" for k in _SNAP_KOLOM)
                 + ", wajib_setor INTEGER NOT NULL DEFAULT 0, pada TEXT NOT NULL, PRIMARY KEY (periode, lokasi))")


def _simpan_snapshot_wilayah(conn, periode: str) -> None:
    _skema_snapshot_wilayah(conn)
    try:
        wilayah = [r[0] for r in conn.execute("SELECT kode FROM lokasi WHERE kode != 1 AND pj_kas IS NOT NULL AND pj_kas != ''")]
    except sqlite3.OperationalError:
        return
    for kode in wilayah:
        b = next((x for x in _bagi_hasil_wilayah(conn, kode)["bulan"] if x["periode"] == periode), None)
        if not b:
            continue
        wajib = _posisi_kas_wilayah(conn, kode)["wajib_setor"]
        conn.execute(f"INSERT OR REPLACE INTO tutup_buku_wilayah (periode, lokasi, {', '.join(_SNAP_KOLOM)}, wajib_setor, pada) "
                     f"VALUES (?, ?, {', '.join('?' * len(_SNAP_KOLOM))}, ?, ?)",
                     (periode, kode, *[int(b[k]) for k in _SNAP_KOLOM], wajib, _sekarang_str()))


def _beda_snapshot(conn, lokasi: int, bulan: list) -> list[dict]:
    """Bulan buku yang ditutup yang angkanya sekarang berbeda dari saat ditutup (beserta angka lamanya)."""
    _skema_snapshot_wilayah(conn)
    snap = {r["periode"]: dict(r) for r in conn.execute("SELECT * FROM tutup_buku_wilayah WHERE lokasi = ?", (lokasi,))}
    beda = []
    for b in bulan:
        s = snap.get(b["periode"])
        if b["ditutup"] and s:
            kolom = [k for k in _SNAP_KOLOM if int(b[k]) != s[k]]
            if kolom:
                b["snapshot"] = {k: s[k] for k in _SNAP_KOLOM}
                beda.append({"periode": b["periode"], "kolom": kolom, "saat_tutup": {k: s[k] for k in kolom},
                             "sekarang": {k: int(b[k]) for k in kolom}, "ditutup_pada": s["pada"]})
    return beda


def _kas_terpisah(conn, periode: str, saldo_total: int) -> Optional[dict]:
    """Rincian saldo kas usaha di akhir periode: kas milik Pusat vs kas milik tiap wilayah (yang punya admin/pemegang kas,
    mulai bagi hasil berlaku). Kas wilayah minus / pinjaman = piutang Pusat ke wilayah (bukan kas)."""
    try:
        wilayah = conn.execute("SELECT kode, nama FROM lokasi WHERE kode != 1 AND pj_kas IS NOT NULL AND pj_kas != '' "
                               "ORDER BY kode").fetchall()
    except sqlite3.OperationalError:
        return None
    rinci = []
    for l in wilayah:
        baris = [b for b in _bagi_hasil_wilayah(conn, l["kode"])["bulan"] if b["periode"] <= periode]
        if not baris:
            continue
        b = baris[-1]
        rinci.append({"lokasi": l["kode"], "nama": l["nama"], "kas": max(0, b["kas_akhir"]),
                      "piutang": b["hutang_akhir"] + max(0, -b["kas_akhir"]), "ditutup": b["ditutup"]})
    if not rinci:
        return None
    return {"kas_pusat": saldo_total - sum(r["kas"] for r in rinci), "wilayah": rinci,
            "piutang_wilayah": sum(r["piutang"] for r in rinci)}


def _posisi_kas_wilayah(conn, lokasi: int) -> dict:
    mulai = _siapkan_kas_wilayah(conn)
    dari = f"{mulai}-01"
    sekarang = datetime.now()
    besok = (sekarang + timedelta(days=1)).strftime("%Y-%m-%d")
    tutup = conn.execute("SELECT MAX(periode) FROM tutup_buku WHERE periode >= ?", (mulai,)).fetchone()[0]
    sampai_tutup = _batas_periode(tutup)[1] if tutup else dari
    setor = {r["status"]: (r["n"], r["total"]) for r in conn.execute(
        "SELECT status, COUNT(*) AS n, COALESCE(SUM(jumlah), 0) AS total FROM kas_setoran WHERE lokasi = ? GROUP BY status",
        (lokasi,))}
    diterima = setor.get("diterima", (0, 0))[1]
    pj = conn.execute("SELECT pj_kas FROM lokasi WHERE kode = ?", (lokasi,)).fetchone()
    pj = pj[0] if pj else None
    masuk_total = _masuk_wilayah(conn, lokasi, dari, besok)
    # Tanpa admin wilayah, uang lokasi ini dipegang Pusat sendiri: tidak ada yang perlu disetor (dan tidak ada bagi hasil).
    bh = _bagi_hasil_wilayah(conn, lokasi) if pj else None
    ditahan = bh["admin_ditahan"] if bh else 0
    cair = conn.execute("SELECT COALESCE(SUM(jumlah), 0) FROM pinjaman_wilayah WHERE lokasi = ? AND status = 'disetujui' "
                        "AND tanggal_cair < ?", (lokasi, sampai_tutup)).fetchone()[0] if pj else 0
    # Uang wilayah yang dipegang admin (di luar bagian admin sendiri; pinjaman cair diterima admin).
    di_tangan = (masuk_total - diterima - ditahan + (conn.execute(
        "SELECT COALESCE(SUM(jumlah), 0) FROM pinjaman_wilayah WHERE lokasi = ? AND status = 'disetujui'",
        (lokasi,)).fetchone()[0])) if pj else 0
    # Kas wilayah (milik wilayah) per buku terakhir yang ditutup. Bagian yang tidak dipegang admin ada di Pusat
    # (titipan, mis. modal). Wajib setor = uang di tangan admin yang melebihi kas milik wilayah = hak Pusat.
    tertutup = [b for b in bh["bulan"] if b["ditutup"]] if bh else []
    kas_tutup = tertutup[-1]["kas_akhir"] if tertutup else 0
    wajib = (_masuk_wilayah(conn, lokasi, dari, sampai_tutup) - diterima - ditahan + cair - kas_tutup) if pj else 0
    bln = sekarang.strftime("%Y-%m")
    kas_wil = None
    beda = _beda_snapshot(conn, lokasi, bh["bulan"]) if bh else []
    if bh and bh["bulan"]:
        kas_wil = {"saldo": bh["kas_wilayah"], "dipegang_admin": di_tangan, "di_pusat": bh["kas_wilayah"] - di_tangan,
                   "hutang": bh["hutang_pinjaman"], "rugi_dibawa": bh["rugi_dibawa"]}
    return {"lokasi": lokasi, "mulai": mulai, "tutup_terakhir": tutup, "admin_wilayah": pj,
            "masuk_bulan_ini": _masuk_wilayah(conn, lokasi, f"{bln}-01", besok, fisik=False), "kas": kas_wil,
            "berubah_sejak_tutup": beda,
            "di_tangan": di_tangan, "wajib_setor": max(0, wajib),
            "menunggu": {"n": setor.get("menunggu", (0, 0))[0], "jumlah": setor.get("menunggu", (0, 0))[1]},
            "tanpa_bukti": setor.get("tanpa_bukti", (0, 0))[0], "diterima_total": diterima,
            "bagian_admin_ditahan": ditahan, "bagi_hasil": bh,
            "pinjaman": _daftar_pinjaman(conn, lokasi, limit=10) if pj else [],
            "modal": _modal_wilayah(conn, lokasi)}


def _daftar_setoran(conn, lokasi: Optional[int] = None, limit: int = 30) -> list[dict]:
    rows = conn.execute("SELECT s.*, l.nama AS nama_lokasi FROM kas_setoran s LEFT JOIN lokasi l ON l.kode = s.lokasi "
                        + ("WHERE s.lokasi = ? " if lokasi is not None else "") + "ORDER BY s.id DESC LIMIT ?",
                        ((lokasi, limit) if lokasi is not None else (limit,))).fetchall()
    return [{k: r[k] for k in r.keys() if k not in ("berkas", "mime")} | {"ada_bukti": bool(r["berkas"])} for r in rows]


def _kabar_wajib_setor(judul: str) -> bool:
    """Telegram: wilayah yang masih wajib setor & setoran yang menunggu konfirmasi owner. False bila tidak ada."""
    with db() as conn:
        _siapkan_kas_wilayah(conn)
        baris = []
        for l in conn.execute("SELECT kode, nama FROM lokasi ORDER BY kode").fetchall():
            pos = _posisi_kas_wilayah(conn, l["kode"])
            if pos["wajib_setor"] > 0:
                baris.append(f"• {_esc(l['nama'])}: wajib setor <b>{_rp(pos['wajib_setor'])}</b>"
                             + (f" ({pos['menunggu']['n']} setoran menunggu diperiksa)" if pos["menunggu"]["n"] else ""))
            elif pos["menunggu"]["n"]:
                baris.append(f"• {_esc(l['nama'])}: {pos['menunggu']['n']} setoran menunggu diperiksa owner")
    if not baris:
        return False
    send_telegram_message(f"{judul}\n💰 <b>Setoran wilayah ke Pusat</b>\n" + "\n".join(baris)
                          + "\nSetor lalu lampirkan bukti di INDESO; owner menerima di Keuangan → Kas Wilayah.")
    return True


def proses_pengingat_setoran(sekarang=None) -> None:
    """Tiap SETOR_INGAT_HARI hari (setelah TAGIHAN_JAM) selama masih ada yang wajib disetor atau menunggu diperiksa."""
    sekarang = sekarang or datetime.now()
    if sekarang.hour < CONFIG["TAGIHAN_JAM"]:
        return
    hari = sekarang.strftime("%Y-%m-%d")
    conn = _billing_conn()
    try:
        terakhir = conn.execute("SELECT MAX(tanggal) FROM otomasi_log WHERE jenis = 'setor_wilayah'").fetchone()[0]
    except sqlite3.OperationalError:
        terakhir = None
    finally:
        conn.close()
    if terakhir and (sekarang - datetime.strptime(terakhir, "%Y-%m-%d")).days < SETOR_INGAT_HARI:
        return
    if _kabar_wajib_setor("⏰ Pengingat"):
        with db() as conn:
            conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?, 'setor_wilayah')", (hari,))
            conn.commit()


def _boleh_lokasi_kas(request: Request, lokasi: int) -> None:
    """Admin/owner: semua wilayah. Akun admin wilayah / mitra: hanya bila ditunjuk owner sebagai pemegang kas lokasi itu."""
    if request.state.peran in _PERAN_PENUH:
        return
    if request.state.peran in ("mitra", "wilayah"):
        with db() as conn:
            r = conn.execute("SELECT pj_kas FROM lokasi WHERE kode = ?", (lokasi,)).fetchone()
        if r and r["pj_kas"] == request.state.user:
            return
    raise HTTPException(status_code=403, detail="Anda bukan admin wilayah (pemegang kas) lokasi ini.")


@app.get("/api/kas-wilayah")
def kas_wilayah(request: Request):
    _wajib_admin(request)
    with db() as conn:
        mulai = _siapkan_kas_wilayah(conn)
        wilayah = [dict(_posisi_kas_wilayah(conn, l["kode"]), nama=l["nama"])
                   for l in conn.execute("SELECT kode, nama FROM lokasi ORDER BY kode").fetchall()]
        setoran = _daftar_setoran(conn, limit=60)
    return {"peran": request.state.peran, "mulai": mulai, "wilayah": wilayah, "setoran": setoran}


# --- Modal wilayah (dimodali bersama: mis. admin W2 33%, Pusat 67%) ---
# Laba tetap dibagi menurut bagi hasil (40/60); porsi modal menentukan hak atas NILAI wilayah bila dijual/berhenti.
# Barang yang dibeli dari modal dicatat sebagai aset wilayah (kategori aset, kas wilayah atau "dibebankan ke wilayah")
# dan disusutkan per bulan.

def _modal_wilayah(conn, lokasi: int) -> Optional[dict]:
    _skema_kas_wilayah(conn)
    l = conn.execute("SELECT modal_target, modal_porsi_admin FROM lokasi WHERE kode = ?", (lokasi,)).fetchone()
    daftar = [dict(r) for r in conn.execute("SELECT * FROM modal_wilayah WHERE lokasi = ? ORDER BY tanggal DESC, id DESC",
                                            (lokasi,))]
    if not l or (not l["modal_target"] and not daftar):
        return None
    aktif = [x for x in daftar if x["status"] == "aktif"]
    setor = {p: sum(x["jumlah"] for x in aktif if x["pihak"] == p) for p in ("admin", "pusat")}
    target, porsi = l["modal_target"] or 0, l["modal_porsi_admin"] or 0
    akhir = _batas_periode(datetime.now().strftime("%Y-%m"))[1]      # per akhir bulan ini (sama dengan neraca)
    aset = []
    for a in _aset_wilayah(conn, lokasi, akhir):
        akum = _susut_aset(a, 0, _bulan_ke(akhir))
        aset.append({**a, "akumulasi": akum, "nilai_buku": a["harga"] - akum})
    nilai_buku = sum(a["nilai_buku"] for a in aset)
    return {"target": target, "porsi_admin": porsi, "porsi_pusat": round(100 - porsi, 2) if porsi else None,
            "target_admin": round(target * porsi / 100), "target_pusat": target - round(target * porsi / 100),
            "setor_admin": setor["admin"], "setor_pusat": setor["pusat"], "terkumpul": setor["admin"] + setor["pusat"],
            "aset": aset, "aset_harga": sum(a["harga"] for a in aset), "aset_nilai_buku": nilai_buku,
            "hak_admin_aset": round(nilai_buku * porsi / 100), "riwayat": daftar[:20]}


class AturModalIn(BaseModel):
    target: int
    porsi_admin: float


@app.put("/api/kas-wilayah/{lokasi}/modal")
def kas_wilayah_atur_modal(lokasi: int, d: AturModalIn, request: Request):
    _wajib_owner(request, "Hanya owner yang bisa mengatur modal wilayah.")
    if not 0 <= d.target <= 10_000_000_000 or not 0 < d.porsi_admin < 100:
        raise HTTPException(status_code=400, detail="Isi total modal dan porsi admin wilayah (1–99%).")
    with db() as conn:
        _skema_kas_wilayah(conn)
        if lokasi == 1 or not conn.execute("SELECT 1 FROM lokasi WHERE kode = ?", (lokasi,)).fetchone():
            raise HTTPException(status_code=400, detail="Modal bersama hanya untuk wilayah (bukan Pusat).")
        conn.execute("UPDATE lokasi SET modal_target = ?, modal_porsi_admin = ? WHERE kode = ?",
                     (d.target, round(d.porsi_admin, 2), lokasi))
        conn.commit()
    catat_aktivitas(_oleh(request), "modal_wilayah", f"Lokasi {lokasi}: total modal {_rp(d.target)}, porsi admin "
                    f"{d.porsi_admin:g}% / Pusat {100 - d.porsi_admin:g}%")
    return {"ok": True}


class SetorModalIn(BaseModel):
    pihak: str                  # admin | pusat
    jumlah: int
    tanggal: str
    keterangan: Optional[str] = None


@app.post("/api/kas-wilayah/{lokasi}/modal/setor")
def kas_wilayah_setor_modal(lokasi: int, d: SetorModalIn, request: Request):
    """admin: uang modal dari admin wilayah yang dipegang Pusat → kas Pusat sebagai 'Setoran modal' (bukan pendapatan,
    bukan kas wilayah, jadi tidak ikut wajib setor). pusat: alokasi dana Pusat untuk wilayah (tidak ada uang berpindah)."""
    _wajib_owner(request, "Hanya owner yang bisa mencatat modal wilayah.")
    if d.pihak not in ("admin", "pusat"):
        raise HTTPException(status_code=400, detail="Pihak harus admin atau pusat.")
    if not 0 < d.jumlah <= 10_000_000_000:
        raise HTTPException(status_code=400, detail="Jumlah modal tidak valid.")
    _cek_tanggal_lalu(d.tanggal)
    oleh, ket = _oleh(request), (d.keterangan or "").strip()[:200] or None
    with db() as conn:
        _skema_kas_wilayah(conn)
        conn.execute("BEGIN IMMEDIATE")
        l = conn.execute("SELECT nama, modal_target, pj_kas FROM lokasi WHERE kode = ?", (lokasi,)).fetchone()
        if not l or lokasi == 1 or not l["modal_target"]:
            raise HTTPException(status_code=400, detail="Atur dulu total modal & porsi wilayah ini.")
        tid = nomor = None
        if d.pihak == "admin":
            _wajib_buku_terbuka(conn, d.tanggal)
            kid = conn.execute("SELECT id FROM kategori_kas WHERE nama = 'Setoran modal' AND jenis = 'masuk'").fetchone()
            kid = kid[0] if kid else conn.execute("INSERT INTO kategori_kas (nama, jenis, pengaruh_laba) "
                                                  "VALUES ('Setoran modal', 'masuk', 0)").lastrowid
            tid = conn.execute(
                "INSERT INTO transaksi (tanggal, jenis, kategori_id, jumlah, metode, keterangan, dicatat_oleh, dicatat_pada) "
                "VALUES (?, 'masuk', ?, ?, 'tunai', ?, ?, ?)",
                (d.tanggal, kid, d.jumlah, f"Modal {l['nama']} dari admin wilayah {l['pj_kas'] or ''}".strip()
                 + (f" · {ket}" if ket else ""), oleh, _sekarang_str())).lastrowid
            nomor = _beri_nomor(conn, tid)
        mid = conn.execute("INSERT INTO modal_wilayah (lokasi, pihak, jumlah, tanggal, keterangan, transaksi_id, dicatat_oleh, "
                           "dicatat_pada) VALUES (?,?,?,?,?,?,?,?)",
                           (lokasi, d.pihak, d.jumlah, d.tanggal, ket, tid, oleh, _sekarang_str())).lastrowid
        conn.commit()
    catat_aktivitas(oleh, "modal_wilayah", f"#MD{mid} {l['nama']}: modal {d.pihak} {_rp(d.jumlah)}"
                    + (f" (kas masuk {nomor})" if nomor else " (alokasi dana Pusat)") + (f" · {ket}" if ket else ""))
    return {"ok": True, "id": mid, "nomor": nomor}


class UbahModalIn(BaseModel):
    jumlah: int
    tanggal: str
    keterangan: Optional[str] = None


@app.put("/api/kas-wilayah/modal/{mid}")
def kas_wilayah_ubah_modal(mid: int, d: UbahModalIn, request: Request):
    """Betulkan catatan modal yang salah (jumlah/tanggal/keterangan). Setoran admin ikut mengubah kas masuknya di Keuangan
    (buku bulan lama & baru harus masih terbuka). Jejak perubahan tercatat di log aktivitas."""
    _wajib_owner(request, "Hanya owner yang bisa mengubah catatan modal.")
    if not 0 < d.jumlah <= 10_000_000_000:
        raise HTTPException(status_code=400, detail="Jumlah modal tidak valid.")
    _cek_tanggal_lalu(d.tanggal)
    ket = (d.keterangan or "").strip()[:200] or None
    with db() as conn:
        _skema_kas_wilayah(conn)
        conn.execute("BEGIN IMMEDIATE")
        m = conn.execute("SELECT * FROM modal_wilayah WHERE id = ?", (mid,)).fetchone()
        if not m or m["status"] != "aktif":
            raise HTTPException(status_code=404, detail="Catatan modal tidak ditemukan atau sudah dibatalkan.")
        if m["transaksi_id"]:
            t = conn.execute("SELECT tanggal, keterangan FROM transaksi WHERE id = ? AND status = 'aktif'",
                             (m["transaksi_id"],)).fetchone()
            if t:
                _wajib_buku_terbuka(conn, t["tanggal"], d.tanggal)
                dasar = (t["keterangan"] or "").split(" · ")[0]
                conn.execute("UPDATE transaksi SET jumlah = ?, tanggal = ?, keterangan = ?, diubah_oleh = ?, diubah_pada = ? "
                             "WHERE id = ?", (d.jumlah, d.tanggal, dasar + (f" · {ket}" if ket else ""), _oleh(request),
                                              _sekarang_str(), m["transaksi_id"]))
                if t["tanggal"][:7] != d.tanggal[:7]:
                    conn.execute("UPDATE transaksi SET nomor = NULL WHERE id = ?", (m["transaksi_id"],))
                    _beri_nomor(conn, m["transaksi_id"])
        conn.execute("UPDATE modal_wilayah SET jumlah = ?, tanggal = ?, keterangan = ? WHERE id = ?",
                     (d.jumlah, d.tanggal, ket, mid))
        conn.commit()
    catat_aktivitas(_oleh(request), "modal_wilayah", f"#MD{mid} lokasi {m['lokasi']} diubah: {_rp(m['jumlah'])} {m['tanggal']} → "
                    f"{_rp(d.jumlah)} {d.tanggal}" + (f" · {ket}" if ket else ""))
    return {"ok": True}


class BatalModalIn(BaseModel):
    alasan: str


@app.post("/api/kas-wilayah/modal/{mid}/batal")
def kas_wilayah_batal_modal(mid: int, d: BatalModalIn, request: Request):
    _wajib_owner(request, "Hanya owner yang bisa membatalkan catatan modal.")
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan.")
    with db() as conn:
        _skema_kas_wilayah(conn)
        conn.execute("BEGIN IMMEDIATE")
        m = conn.execute("SELECT * FROM modal_wilayah WHERE id = ?", (mid,)).fetchone()
        if not m or m["status"] != "aktif":
            raise HTTPException(status_code=404, detail="Catatan modal tidak ditemukan atau sudah dibatalkan.")
        if m["transaksi_id"]:
            t = conn.execute("SELECT tanggal, status FROM transaksi WHERE id = ?", (m["transaksi_id"],)).fetchone()
            if t and t["status"] == "aktif":
                _wajib_buku_terbuka(conn, t["tanggal"])
                conn.execute("UPDATE transaksi SET status='batal', batal_oleh=?, batal_pada=?, batal_alasan=? WHERE id=?",
                             (_oleh(request), _sekarang_str(), f"Modal #MD{mid} dibatalkan: {alasan[:150]}", m["transaksi_id"]))
        conn.execute("UPDATE modal_wilayah SET status = 'batal', batal_alasan = ? WHERE id = ?", (alasan[:200], mid))
        conn.commit()
    catat_aktivitas(_oleh(request), "modal_wilayah", f"#MD{mid} lokasi {m['lokasi']} {_rp(m['jumlah'])} dibatalkan: {alasan[:120]}")
    return {"ok": True}


class KasMulaiIn(BaseModel):
    periode: str


@app.post("/api/kas-wilayah/mulai")
def kas_wilayah_mulai(d: KasMulaiIn, request: Request):
    _wajib_owner(request, "Hanya owner yang bisa mengatur awal perhitungan kas wilayah.")
    if not _periode_valid(d.periode) or d.periode > datetime.now().strftime("%Y-%m"):
        raise HTTPException(status_code=400, detail="Periode tidak valid.")
    with db() as conn:
        lama = _siapkan_kas_wilayah(conn)
        conn.execute("INSERT OR REPLACE INTO pengaturan (kunci, nilai) VALUES (?, ?)", (_KUNCI_KAS_MULAI, d.periode))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_wilayah", f"kas wilayah dihitung mulai {lama} → {d.periode}")
    return {"ok": True}


class SetoranWilayahIn(BaseModel):
    lokasi: int
    jumlah: int
    tanggal: str
    metode: str = "transfer"
    catatan: Optional[str] = None


def _catat_setoran(d: SetoranWilayahIn, request: Request) -> dict:
    _boleh_lokasi_kas(request, d.lokasi)
    _cek_tanggal_lalu(d.tanggal, "Tanggal setor")
    if d.metode not in _METODE:
        raise HTTPException(status_code=400, detail="Metode tidak valid.")
    if not 0 < d.jumlah <= 1_000_000_000:
        raise HTTPException(status_code=400, detail="Jumlah setoran tidak valid.")
    with db() as conn:
        _cek_lokasi(conn, d.lokasi)
        _siapkan_kas_wilayah(conn)
        if not conn.execute("SELECT pj_kas FROM lokasi WHERE kode = ?", (d.lokasi,)).fetchone()[0]:
            raise HTTPException(status_code=400, detail="Lokasi ini belum punya admin wilayah: uangnya dipegang Pusat, "
                                                        "tidak perlu disetor.")
        sid = conn.execute("INSERT INTO kas_setoran (lokasi, jumlah, tanggal, metode, catatan, dibuat_oleh, dibuat_pada) "
                           "VALUES (?,?,?,?,?,?,?)", (d.lokasi, d.jumlah, d.tanggal, d.metode,
                                                      (d.catatan or "").strip()[:300] or None, _oleh(request),
                                                      _sekarang_str())).lastrowid
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_setoran", f"#S{sid} lokasi {d.lokasi}: setor {_rp(d.jumlah)} ({d.metode}), menunggu bukti")
    return {"ok": True, "id": sid}


async def _unggah_bukti_setoran(sid: int, request: Request) -> dict:
    batas = CONFIG["NOTA_MAKS_MB"] * 1024 * 1024
    if int(request.headers.get("content-length") or 0) > batas:
        raise HTTPException(status_code=413, detail=f"Berkas maksimal {CONFIG['NOTA_MAKS_MB']} MB.")
    isi = await request.body()
    if not isi or len(isi) > batas:
        raise HTTPException(status_code=413 if isi else 400, detail=f"Berkas kosong atau lebih dari {CONFIG['NOTA_MAKS_MB']} MB.")
    jenis = _jenis_berkas(isi)
    if not jenis:
        raise HTTPException(status_code=415, detail="Bukti setor harus foto (JPG/PNG/WEBP) atau PDF.")

    def simpan():
        with db() as conn:
            _siapkan_kas_wilayah(conn)
            s = conn.execute("SELECT * FROM kas_setoran WHERE id = ?", (sid,)).fetchone()
            if not s:
                raise HTTPException(status_code=404, detail="Setoran tidak ditemukan.")
            _boleh_lokasi_kas(request, s["lokasi"])
            if s["status"] not in ("tanpa_bukti", "ditolak", "menunggu"):
                raise HTTPException(status_code=400, detail="Setoran yang sudah diterima tidak bisa diubah buktinya.")
            if request.state.peran != "owner" and s["dibuat_oleh"] != _oleh(request):
                raise HTTPException(status_code=403, detail="Hanya pencatat setoran atau owner yang bisa melampirkan bukti.")
            berkas = f"setoran/{datetime.now().strftime('%Y%m')}/{secrets.token_hex(12)}.{jenis[1]}"
            path = os.path.join(_folder_nota(), berkas)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(isi)
            conn.execute("UPDATE kas_setoran SET berkas = ?, mime = ?, status = 'menunggu', alasan_tolak = NULL WHERE id = ?",
                         (berkas, jenis[0], sid))
            conn.commit()
            return s

    s = await asyncio.to_thread(simpan)
    catat_aktivitas(_oleh(request), "kas_setoran", f"#S{sid}: bukti setor diunggah, menunggu diperiksa owner")
    try:
        send_telegram_message(f"💰 Setoran wilayah #S{sid} {_rp(s['jumlah'])} oleh {_esc(_oleh(request))} menunggu "
                              "diperiksa (Keuangan → Kas Wilayah).")
    except Exception:
        pass
    return {"ok": True}


@app.post("/api/kas-wilayah/setoran")
def kas_wilayah_setor(d: SetoranWilayahIn, request: Request):
    _wajib_admin(request)
    return _catat_setoran(d, request)


@app.post("/api/kas-wilayah/setoran/{sid}/bukti")
async def kas_wilayah_bukti(sid: int, request: Request):
    _wajib_admin(request)
    return await _unggah_bukti_setoran(sid, request)


@app.get("/api/kas-wilayah/setoran/{sid}/bukti")
def kas_wilayah_lihat_bukti(sid: int, request: Request):
    with db() as conn:
        _siapkan_kas_wilayah(conn)
        s = conn.execute("SELECT lokasi, berkas, mime FROM kas_setoran WHERE id = ?", (sid,)).fetchone()
    if not s or not s["berkas"]:
        raise HTTPException(status_code=404, detail="Bukti tidak ditemukan.")
    _boleh_lokasi_kas(request, s["lokasi"])
    path = os.path.realpath(os.path.join(_folder_nota(), s["berkas"]))
    if not path.startswith(os.path.realpath(_folder_nota()) + os.sep) or not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="Berkas bukti tidak ada di server.")
    return FileResponse(path, media_type=s["mime"], headers={"Cache-Control": "private, max-age=3600"})


class PeriksaSetoranIn(BaseModel):
    terima: bool
    alasan: Optional[str] = None


@app.post("/api/kas-wilayah/setoran/{sid}/periksa")
def kas_wilayah_periksa(sid: int, d: PeriksaSetoranIn, request: Request):
    """Owner (CFO) menerima setoran (uang pindah ke Pusat) atau menolaknya dengan alasan (bukti dikirim ulang)."""
    _wajib_owner(request, "Hanya owner yang bisa menerima atau menolak setoran wilayah.")
    alasan = (d.alasan or "").strip()
    if not d.terima and len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan penolakan.")
    with db() as conn:
        _siapkan_kas_wilayah(conn)
        s = conn.execute("SELECT * FROM kas_setoran WHERE id = ?", (sid,)).fetchone()
        if not s:
            raise HTTPException(status_code=404, detail="Setoran tidak ditemukan.")
        if s["status"] != "menunggu":
            raise HTTPException(status_code=400, detail="Setoran ini tidak sedang menunggu diperiksa (bukti belum ada atau sudah diperiksa).")
        conn.execute("UPDATE kas_setoran SET status = ?, diperiksa_oleh = ?, diperiksa_pada = ?, alasan_tolak = ? WHERE id = ?",
                     ("diterima" if d.terima else "ditolak", _oleh(request), _sekarang_str(),
                      None if d.terima else alasan[:300], sid))
        conn.commit()
    catat_aktivitas(_oleh(request), "kas_setoran", f"#S{sid} lokasi {s['lokasi']} {_rp(s['jumlah'])}: "
                    + ("DITERIMA Pusat" if d.terima else f"ditolak ({alasan[:120]})"))
    return {"ok": True}


# --- Admin wilayah (pemegang kas) yang login dengan akun mitra, mis. W2 ---

@app.get("/api/mitra/kas")
def mitra_kas(request: Request):
    lok = _lokasi_mitra(request)
    _boleh_lokasi_kas(request, lok)
    with db() as conn:
        pos = _posisi_kas_wilayah(conn, lok)
        setoran = _daftar_setoran(conn, lok, limit=20)
    return {"posisi": pos, "setoran": setoran}


class SetoranMitraIn(BaseModel):
    jumlah: int
    tanggal: str
    metode: str = "transfer"
    catatan: Optional[str] = None


@app.post("/api/mitra/kas/setoran")
def mitra_kas_setor(d: SetoranMitraIn, request: Request):
    return _catat_setoran(SetoranWilayahIn(lokasi=_lokasi_mitra(request), **d.model_dump()), request)


@app.post("/api/mitra/kas/setoran/{sid}/bukti")
async def mitra_kas_bukti(sid: int, request: Request):
    return await _unggah_bukti_setoran(sid, request)


@app.get("/api/mitra/kas/setoran/{sid}/bukti")
def mitra_kas_lihat_bukti(sid: int, request: Request):
    return kas_wilayah_lihat_bukti(sid, request)


# --- Pinjaman Pusat ke wilayah (bagi hasil tahap 2) ---
# Wilayah yang rugi / kasnya tidak cukup menutup beban mengajukan pinjaman ke Pusat (seperti meminta material). Owner
# menyetujui saat uangnya diberikan (tanggal cair) atau menolak dengan alasan. Pinjaman yang cair di bulan X wajib
# dikembalikan dari laba bersih wilayah mulai bulan X+1, SEBELUM laba dibagi (lihat _bagi_hasil_wilayah). Bagi usaha
# secara keseluruhan ini perpindahan uang Pusat → wilayah, bukan pendapatan/beban.

def _daftar_pinjaman(conn, lokasi: Optional[int] = None, limit: int = 30) -> list[dict]:
    _skema_kas_wilayah(conn)
    rows = conn.execute("SELECT p.*, l.nama AS nama_lokasi FROM pinjaman_wilayah p LEFT JOIN lokasi l ON l.kode = p.lokasi "
                        + ("WHERE p.lokasi = ? " if lokasi is not None else "")
                        + "ORDER BY p.status = 'menunggu' DESC, p.id DESC LIMIT ?",
                        ((lokasi, limit) if lokasi is not None else (limit,))).fetchall()
    return [dict(r) for r in rows]


class PinjamanIn(BaseModel):
    jumlah: int
    alasan: str


def _ajukan_pinjaman(lokasi: int, d: PinjamanIn, request: Request) -> dict:
    _boleh_lokasi_kas(request, lokasi)
    alasan = " ".join(d.alasan.split())[:300]
    if not 0 < d.jumlah <= 100_000_000:
        raise HTTPException(status_code=400, detail="Jumlah pinjaman tidak valid.")
    if len(alasan) < 5:
        raise HTTPException(status_code=400, detail="Tuliskan untuk apa pinjaman ini (mis. bayar bandwidth, kas minus).")
    oleh = _oleh(request)
    with db() as conn:
        _skema_kas_wilayah(conn)
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM pinjaman_wilayah WHERE lokasi = ? AND status = 'menunggu'", (lokasi,)).fetchone():
            raise HTTPException(status_code=409, detail="Masih ada pengajuan pinjaman yang menunggu persetujuan Pusat.")
        pid = conn.execute("INSERT INTO pinjaman_wilayah (lokasi, jumlah, alasan, diminta_oleh, diminta_pada) VALUES (?,?,?,?,?)",
                           (lokasi, d.jumlah, alasan, oleh, _sekarang_str())).lastrowid
        nama = (conn.execute("SELECT nama FROM lokasi WHERE kode = ?", (lokasi,)).fetchone() or [str(lokasi)])[0]
        conn.commit()
    catat_aktivitas(oleh, "pinjaman_wilayah", f"#PJ{pid} {nama}: ajukan pinjaman {_rp(d.jumlah)} · {alasan[:120]}")
    teks = (f"🏦 <b>Pengajuan pinjaman wilayah</b> #PJ{pid}\n\nWilayah: <b>{_esc(nama)}</b> (oleh {_esc(oleh)})\n"
            f"Jumlah: <b>{_rp(d.jumlah)}</b>\nKeperluan: {_esc(alasan)}\n\nDikembalikan dari laba wilayah bulan berikutnya "
            "sebelum laba dibagi. Setujui/tolak di dashboard → Keuangan → Kas Wilayah.")
    if _chat_owner():
        for chat in _chat_owner():
            kirim_telegram_ke(chat, teks)
    else:
        send_telegram_message(teks)
    return {"ok": True, "id": pid}


def _batal_pinjaman(lokasi: int, pid: int, request: Request) -> dict:
    _boleh_lokasi_kas(request, lokasi)
    with db() as conn:
        _skema_kas_wilayah(conn)
        n = conn.execute("UPDATE pinjaman_wilayah SET status = 'batal', diproses_oleh = ?, diproses_pada = ? "
                         "WHERE id = ? AND lokasi = ? AND status = 'menunggu'",
                         (_oleh(request), _sekarang_str(), pid, lokasi)).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=409, detail="Pengajuan ini sudah diproses.")
    catat_aktivitas(_oleh(request), "pinjaman_wilayah", f"#PJ{pid} dibatalkan pengaju")
    return {"ok": True}


@app.post("/api/mitra/pinjaman")
def mitra_ajukan_pinjaman(d: PinjamanIn, request: Request):
    return _ajukan_pinjaman(_lokasi_mitra(request), d, request)


@app.post("/api/mitra/pinjaman/{pid}/batal")
def mitra_batal_pinjaman(pid: int, request: Request):
    return _batal_pinjaman(_lokasi_mitra(request), pid, request)


class ProsesPinjamanIn(BaseModel):
    setujui: bool
    tanggal_cair: Optional[str] = None     # tanggal uang diberikan; kosong = hari ini
    catatan: Optional[str] = None          # wajib bila ditolak (alasan)


@app.post("/api/kas-wilayah/pinjaman/{pid}/proses")
def kas_wilayah_proses_pinjaman(pid: int, d: ProsesPinjamanIn, request: Request):
    _wajib_owner(request, "Hanya owner yang bisa menyetujui atau menolak pinjaman wilayah.")
    catatan = (d.catatan or "").strip()[:300] or None
    if not d.setujui and not (catatan and len(catatan) >= 3):
        raise HTTPException(status_code=400, detail="Tuliskan alasan penolakan (dilihat admin wilayah).")
    tanggal = d.tanggal_cair or datetime.now().strftime("%Y-%m-%d")
    if d.setujui:
        _cek_tanggal_lalu(tanggal, "Tanggal cair")
    with db() as conn:
        _skema_kas_wilayah(conn)
        conn.execute("BEGIN IMMEDIATE")
        p = conn.execute("SELECT * FROM pinjaman_wilayah WHERE id = ?", (pid,)).fetchone()
        if not p:
            raise HTTPException(status_code=404, detail="Pengajuan tidak ditemukan.")
        if p["status"] != "menunggu":
            raise HTTPException(status_code=409, detail="Pengajuan ini sudah diproses.")
        if d.setujui:
            _wajib_buku_terbuka(conn, tanggal)        # bulan cair menentukan mulai pengembalian
        conn.execute("UPDATE pinjaman_wilayah SET status = ?, tanggal_cair = ?, diproses_oleh = ?, diproses_pada = ?, "
                     "catatan = ? WHERE id = ?", ("disetujui" if d.setujui else "ditolak", tanggal if d.setujui else None,
                                                   _oleh(request), _sekarang_str(), catatan, pid))
        conn.commit()
    catat_aktivitas(_oleh(request), "pinjaman_wilayah", f"#PJ{pid} lokasi {p['lokasi']} {_rp(p['jumlah'])}: "
                    + (f"DISETUJUI, cair {tanggal}" if d.setujui else f"ditolak ({catatan})"))
    return {"ok": True}

# ADMIN WILAYAH (halaman & /api/wilayah/*) → indeso/wilayah.py (dimuat di akhir berkas ini).

# HOTSPOT (voucher WiFi) & halaman reseller → indeso/hotspot.py (dimuat di akhir berkas ini).

# ============================================================
# PORTAL PELANGGAN (/portal)
# ============================================================
# Pelanggan mendaftar sendiri dengan nomor HP yang tercatat di data pelanggan, lalu admin menyetujui
# di menu Pelanggan → Akun portal. Akun, sesi, dan cookie terpisah dari akun staf. Pelanggan hanya melihat
# datanya sendiri: tagihan, status internet, WiFi (nama & jumlah perangkat; bisa ganti nama/sandi), gangguan.
# Sandi WiFi tidak pernah ditampilkan: ONU tidak mengirimkannya balik ke ACS.

_COOKIE_PORTAL = "indeso_portal"
_PORTAL_SESI_HARI = 30
_BATAS_GANTI_WIFI = 5            # per pelanggan per jam
_ganti_wifi_portal: dict[str, list[datetime]] = {}


def _ambil_sesi_portal(token: str) -> Optional[dict]:
    if not token:
        return None
    sekarang = datetime.now()
    th = _hash_token(token)
    with db() as conn:
        r = conn.execute("SELECT s.login, s.terakhir_aktif, a.pelanggan, a.wajib_ganti FROM portal_sesi s JOIN portal_akun a "
                         "ON a.login = s.login WHERE s.token_hash = ? AND a.status = 'aktif'", (th,)).fetchone()
        if not r:
            return None
        if sekarang - datetime.fromisoformat(r["terakhir_aktif"]) > timedelta(days=_PORTAL_SESI_HARI):
            conn.execute("DELETE FROM portal_sesi WHERE token_hash = ?", (th,))
            conn.commit()
            return None
        if sekarang - datetime.fromisoformat(r["terakhir_aktif"]) > timedelta(hours=1):
            conn.execute("UPDATE portal_sesi SET terakhir_aktif = ? WHERE token_hash = ?",
                         (sekarang.isoformat(timespec="seconds"), th))
            conn.commit()
        return {"login": r["login"], "pelanggan": r["pelanggan"], "wajib_ganti": bool(r["wajib_ganti"])}


def _cabut_sesi_portal(login: str, kecuali: Optional[str] = None) -> int:
    with db() as conn:
        n = conn.execute("DELETE FROM portal_sesi WHERE login = ? AND token_hash != ?",
                         (login, _hash_token(kecuali) if kecuali else "")).rowcount
        conn.commit()
        return n


# ============================================================
# HALAMAN PUBLIK — beranda, syarat & ketentuan, kebijakan privasi, kebijakan pengembalian dana.
# Dibaca calon pelanggan dan pemeriksa payment gateway (verifikasi merchant). Isi usaha dari Pengaturan
# (USAHA_*); angka jatuh tempo & isolir mengikuti pengaturan yang berlaku.
# ============================================================

_CSS_PUBLIK = """
@font-face{font-family:Inter;src:url(/static/inter.woff2) format('woff2');font-weight:100 900;font-display:swap}
:root{--g:#006b37;--g2:#07813f;--ink:#163528;--mut:#5f7268;--line:#dce8df;--bg:#f4f8f5}
*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,sans-serif;color:var(--ink);background:var(--bg);line-height:1.6}
a{color:var(--g2)}header{background:linear-gradient(135deg,#004a27,#07813f);color:#fff;padding:28px 16px 34px}
.w{max-width:860px;margin:0 auto;padding:0 16px}header .w{padding:0}header h1{margin:0;font-size:28px}
header p{margin:6px 0 0;opacity:.92}nav{display:flex;gap:14px;flex-wrap:wrap;margin-top:14px;font-size:14px}
nav a{color:#fff;font-weight:600;text-decoration:none;border-bottom:1px solid rgba(255,255,255,.4)}
main{padding:20px 0 30px}section{background:#fff;border:1px solid var(--line);border-radius:14px;padding:18px 18px;margin-bottom:14px}
h2{font-size:19px;margin:0 0 8px}h3{font-size:16px;margin:16px 0 4px}p,li{font-size:15px}
table{width:100%;border-collapse:collapse;font-size:15px}th,td{text-align:left;padding:9px 6px;border-bottom:1px solid var(--line)}
td.r,th.r{text-align:right;white-space:nowrap}.mut{color:var(--mut);font-size:13px}
.btn{display:inline-block;background:var(--g);color:#fff;padding:10px 16px;border-radius:10px;text-decoration:none;font-weight:700;margin:4px 6px 0 0}
.btn.o{background:#fff;color:var(--g);border:1px solid var(--g)}
footer{border-top:1px solid var(--line);padding:18px 0 28px;font-size:13px;color:var(--mut)}footer a{margin-right:14px}
nav a.masuk{background:#fff;color:var(--g);border:0;border-radius:999px;padding:2px 12px}
.pintu1{border:2px solid #bfe6cb;background:linear-gradient(135deg,#fff,#effaf3)}
.btn.besar{display:block;text-align:center;font-size:17px;padding:14px 18px;margin:12px 0 0;border-radius:12px}
"""


def _e(x) -> str:
    import html as _h
    return _h.escape(str(x or ""))


def _wa_link(no: str) -> str:
    d = re.sub(r"\D", "", no or "")
    if d.startswith("0"):
        d = "62" + d[1:]
    return f"https://wa.me/{d}" if d else ""


def _kontak_html() -> str:
    c = CONFIG
    baris = []
    if c.get("USAHA_PEMILIK"):
        baris.append(f"<li>Penanggung jawab: <b>{_e(c['USAHA_PEMILIK'])}</b></li>")
    if c.get("USAHA_ALAMAT"):
        baris.append(f"<li>Alamat: {_e(c['USAHA_ALAMAT'])}</li>")
    if c.get("USAHA_WA"):
        baris.append(f'<li>WhatsApp: <a href="{_e(_wa_link(c["USAHA_WA"]))}" rel="noopener">{_e(c["USAHA_WA"])}</a></li>')
    if c.get("USAHA_EMAIL"):
        baris.append(f'<li>Email: <a href="mailto:{_e(c["USAHA_EMAIL"])}">{_e(c["USAHA_EMAIL"])}</a></li>')
    if c.get("USAHA_JAM"):
        baris.append(f"<li>Jam layanan: {_e(c['USAHA_JAM'])}</li>")
    return "<ul>" + "".join(baris) + "</ul>" if baris else "<p class=mut>Kontak belum diisi.</p>"


def _halaman_publik(judul: str, isi: str) -> str:
    usaha = _e(CONFIG.get("NAMA_USAHA") or "Internet Desa")
    tahun = datetime.now().year
    return f"""<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{_e(judul)} · {usaha}</title>
<meta name="description" content="{_e(CONFIG.get('USAHA_DESKRIPSI') or '')}"><style>{_CSS_PUBLIK}</style></head><body>
<header><div class="w"><h1>{usaha}</h1><p>{_e(CONFIG.get('USAHA_DESKRIPSI') or '')}</p>
<nav><a href="/">Beranda</a><a class="masuk" href="/login">Masuk</a><a href="/syarat-ketentuan">Syarat &amp; Ketentuan</a>
<a href="/kebijakan-privasi">Kebijakan Privasi</a><a href="/kebijakan-pengembalian-dana">Pengembalian Dana</a></nav></div></header>
<main><div class="w">{isi}</div></main>
<footer><div class="w"><a href="/syarat-ketentuan">Syarat &amp; Ketentuan</a><a href="/kebijakan-privasi">Kebijakan Privasi</a>
<a href="/kebijakan-pengembalian-dana">Kebijakan Pengembalian Dana</a><a href="/login">Masuk</a>
<div style="margin-top:8px">© {tahun} {usaha}{(' · ' + _e(CONFIG['USAHA_PEMILIK'])) if CONFIG.get('USAHA_PEMILIK') else ''}</div></div></footer>
</body></html>"""


def _respons_publik(teks: str):
    return Response(teks, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})


def _ketentuan_tagihan() -> dict:
    tgl = int(CONFIG["JATUH_TEMPO_TANGGAL"])
    tol = int(CONFIG["ISOLIR_TOLERANSI_HARI"])
    return {"tempo": tgl, "isolir_tgl": tgl + tol + 1, "isolir_jam": int(CONFIG["ISOLIR_JAM"])}


def _halaman_beranda() -> str:
    with db() as conn:
        paket = conn.execute("SELECT nama, kecepatan_mbps, harga FROM paket WHERE harga > 0 "
                             "ORDER BY harga, kecepatan_mbps").fetchall()
    k = _ketentuan_tagihan()
    baris = "".join(f"<tr><td>{_e(p['nama'])}</td><td>{p['kecepatan_mbps']:g} Mbps</td>"
                    f"<td class=r><b>{_rp_publik(p['harga'])}</b>/bulan</td></tr>" for p in paket)
    tabel = (f"<table><tr><th>Paket</th><th>Kecepatan</th><th class=r>Harga</th></tr>{baris}</table>"
             if paket else "<p class=mut>Daftar paket sedang diperbarui. Hubungi kami untuk informasi harga.</p>")
    wa = _wa_link(CONFIG.get("USAHA_WA") or "")
    area = CONFIG.get("USAHA_AREA")
    # Satu pintu masuk paling atas (/login): sistem yang membedakan akun pelanggan dan staf setelah masuk.
    # (Dulu hanya ada tautan kecil "Masuk petugas" di kaki halaman sehingga teknisi kesulitan menemukannya.)
    isi = f"""
<section class="pintu1"><h2>Masuk ke akun</h2>
<p>Satu pintu untuk <b>pelanggan, petugas, teknisi, mitra, dan warung voucher</b>. Setelah masuk, Anda otomatis dibawa
ke halaman yang sesuai dengan akun Anda.</p>
<a class="btn besar" href="/login">Masuk →</a>
<p class=mut style="margin:10px 0 0">Alamat singkat: <b>/masuk</b> · Pelanggan yang belum punya akun:
<a href="/portal#daftar">daftar akun pelanggan</a>.</p></section>
<section><h2>Layanan kami</h2><p>{_e(CONFIG.get('USAHA_DESKRIPSI') or '')}</p>
{f'<p>Area layanan: <b>{_e(area)}</b></p>' if area else ''}
<p>{f'<a class=btn href="{_e(wa)}" rel="noopener">Tanya / daftar lewat WhatsApp</a>' if wa else ''}<a class="btn o" href="/portal">Portal Pelanggan</a></p></section>
<section><h2>Paket &amp; harga</h2>{tabel}
<p class=mut>Harga dalam Rupiah per bulan. Kecepatan adalah kecepatan maksimum (hingga), dibagi wajar di jaringan bersama.
Bulan pertama dapat dihitung sebagian (prorata) sesuai tanggal pemasangan, sesuai kesepakatan saat pendaftaran.</p></section>
<section><h2>Cara berlangganan</h2><ol>
<li>Hubungi kami lewat WhatsApp atau datang langsung; sebutkan alamat pemasangan dan paket yang dipilih.</li>
<li>Petugas mengecek jangkauan jaringan di lokasi Anda.</li>
<li>Pemasangan dan aktivasi; Anda menerima ID pelanggan untuk masuk ke Portal Pelanggan.</li></ol></section>
<section><h2>Tagihan &amp; cara pembayaran</h2>
<p>Tagihan diterbitkan setiap bulan dan jatuh tempo tanggal <b>{k['tempo']}</b>. Rincian tagihan, riwayat pembayaran,
dan kwitansi dapat dilihat di <a href="/portal">Portal Pelanggan</a>.</p>
<p>{_e(CONFIG.get('INFO_BAYAR') or '')}</p>
<p>Bila tagihan belum dibayar, layanan dibatasi mulai tanggal {k['isolir_tgl']} pukul {k['isolir_jam']:02d}.00 dan
pulih otomatis setelah pembayaran tercatat. Ketentuan lengkap: <a href="/syarat-ketentuan">Syarat &amp; Ketentuan</a>
dan <a href="/kebijakan-pengembalian-dana">Kebijakan Pengembalian Dana</a>.</p></section>
<section><h2>Bantuan &amp; gangguan</h2><p>Laporkan gangguan lewat Portal Pelanggan (menu Lapor Gangguan) atau kontak di bawah.</p></section>
<section><h2>Kontak</h2>{_kontak_html()}</section>"""
    return _halaman_publik("Beranda", isi)


@app.get("/syarat-ketentuan")
def halaman_syarat():
    k = _ketentuan_tagihan()
    u = _e(CONFIG.get("NAMA_USAHA") or "Internet Desa")
    isi = f"""<section><h2>Syarat &amp; Ketentuan Layanan</h2>
<p class=mut>Berlaku untuk seluruh pelanggan layanan internet {u}. Dengan berlangganan, pelanggan dianggap telah membaca
dan menyetujui ketentuan ini.</p>
<h3>1. Layanan</h3><p>{u} menyediakan layanan internet rumah berlangganan bulanan di area layanan kami. Kecepatan paket
adalah kecepatan maksimum ("hingga") pada jaringan bersama; kecepatan nyata dapat dipengaruhi jumlah pengguna, perangkat
pelanggan, dan kondisi jaringan penyedia di atas kami.</p>
<h3>2. Pendaftaran &amp; pemasangan</h3><p>Pelanggan memberikan nama, alamat pemasangan, dan nomor telepon yang benar.
Pemasangan dilakukan setelah lokasi dinyatakan terjangkau. Status kepemilikan perangkat yang dipasang (dipinjamkan atau
dibeli) mengikuti kesepakatan saat pemasangan.</p>
<h3>3. Tagihan &amp; pembayaran</h3><ul>
<li>Tagihan diterbitkan setiap bulan sesuai harga paket dan jatuh tempo tanggal {k['tempo']}.</li>
<li>Tagihan bulan pertama dapat dihitung sebagian (prorata) atau penuh sesuai kesepakatan saat pendaftaran.</li>
<li>Pembayaran dilakukan melalui metode yang kami sediakan (lihat Beranda dan Portal Pelanggan). Pembayaran dianggap
lunas setelah tercatat di sistem kami; bukti pembayaran (kwitansi) tersedia di Portal Pelanggan.</li>
<li>Bila tagihan belum dibayar, layanan dibatasi (isolir) mulai tanggal {k['isolir_tgl']} pukul {k['isolir_jam']:02d}.00
dan pulih otomatis setelah pembayaran tercatat.</li>
<li>Perubahan harga paket diberitahukan kepada pelanggan sebelum berlaku.</li></ul>
<h3>4. Penggunaan yang dilarang</h3><p>Layanan tidak boleh dipakai untuk kegiatan yang melanggar hukum Indonesia,
termasuk perjudian, penipuan, penyebaran konten terlarang, serangan atau gangguan terhadap jaringan dan pengguna lain,
serta menjual kembali layanan tanpa izin tertulis dari kami. Akses ke situs yang diblokir pemerintah mengikuti
ketentuan yang berlaku. Pelanggaran dapat mengakibatkan layanan dihentikan.</p>
<h3>5. Gangguan &amp; perawatan</h3><p>Gangguan dapat dilaporkan lewat Portal Pelanggan atau kontak kami dan ditangani
secepatnya pada jam layanan. Perawatan jaringan terjadwal diupayakan pada jam sepi dan diberitahukan bila memungkinkan.
Kompensasi atas gangguan diatur dalam <a href="/kebijakan-pengembalian-dana">Kebijakan Pengembalian Dana</a>.</p>
<h3>6. Berhenti berlangganan</h3><p>Pelanggan dapat berhenti kapan saja dengan memberi tahu kami sebelum tanggal jatuh
tempo bulan berikutnya. Tagihan yang telah berjalan tetap wajib dilunasi. Perangkat milik kami dikembalikan atau
diambil petugas.</p>
<h3>7. Data pribadi</h3><p>Pengelolaan data pelanggan diatur dalam <a href="/kebijakan-privasi">Kebijakan Privasi</a>.</p>
<h3>8. Lain-lain</h3><p>Ketentuan ini tunduk pada hukum Republik Indonesia dan dapat diperbarui; versi terbaru selalu
tersedia di halaman ini. Pertanyaan dapat disampaikan melalui kontak di bawah.</p></section>
<section><h2>Kontak</h2>{_kontak_html()}</section>"""
    return _respons_publik(_halaman_publik("Syarat & Ketentuan", isi))


@app.get("/kebijakan-privasi")
def halaman_privasi():
    u = _e(CONFIG.get("NAMA_USAHA") or "Internet Desa")
    isi = f"""<section><h2>Kebijakan Privasi</h2>
<p class=mut>Kebijakan ini menjelaskan data pribadi yang dikelola {u} dan cara kami melindunginya, dengan memperhatikan
Undang-Undang Nomor 27 Tahun 2022 tentang Pelindungan Data Pribadi.</p>
<h3>1. Data yang kami kumpulkan</h3><ul>
<li>Identitas dan kontak: nama, alamat pemasangan, nomor telepon/WhatsApp.</li>
<li>Data layanan: paket, ID pelanggan, akun koneksi, tagihan, riwayat pembayaran, dan laporan gangguan.</li>
<li>Data teknis jaringan: status perangkat di rumah pelanggan (model, nama jaringan WiFi, status koneksi), alamat IP,
waktu tersambung/terputus, dan jumlah pemakaian bandwidth, untuk menjaga mutu layanan.</li>
<li>Data pembayaran online diproses oleh penyedia layanan pembayaran (payment gateway); kami tidak menyimpan nomor kartu,
PIN, atau kata sandi rekening/dompet digital Anda.</li></ul>
<p>Sistem kami tidak mencatat isi komunikasi maupun daftar situs yang Anda kunjungi.</p>
<h3>2. Penggunaan data</h3><p>Data dipakai untuk memasang dan menjalankan layanan, menagih dan mencatat pembayaran,
menangani gangguan, menjaga keamanan jaringan, serta memenuhi kewajiban hukum.</p>
<h3>3. Pembagian data</h3><p>Kami tidak menjual data pribadi. Data hanya dibagikan seperlunya kepada: penyedia layanan
pembayaran untuk memproses pembayaran Anda, penyedia server/infrastruktur yang menyimpan sistem kami, dan pihak berwenang
bila diwajibkan peraturan perundang-undangan.</p>
<h3>4. Penyimpanan &amp; keamanan</h3><p>Data disimpan di server yang hanya dapat diakses petugas berwenang dengan akun
masing-masing, dan dicadangkan secara berkala. Data tagihan dan pembayaran disimpan selama diperlukan untuk penagihan
dan pembukuan usaha.</p>
<h3>5. Hak Anda</h3><p>Anda dapat meminta salinan, perbaikan, atau penghapusan data pribadi Anda (dengan memperhatikan
kewajiban pembukuan) melalui kontak di bawah. Nama dan nomor telepon juga dapat diperbarui sendiri lewat Portal Pelanggan.</p>
<h3>6. Perubahan kebijakan</h3><p>Kebijakan ini dapat diperbarui; versi terbaru selalu tersedia di halaman ini.</p></section>
<section><h2>Kontak</h2>{_kontak_html()}</section>"""
    return _respons_publik(_halaman_publik("Kebijakan Privasi", isi))


@app.get("/kebijakan-pengembalian-dana")
def halaman_pengembalian():
    u = _e(CONFIG.get("NAMA_USAHA") or "Internet Desa")
    isi = f"""<section><h2>Kebijakan Pengembalian Dana</h2>
<p class=mut>Berlaku untuk pembayaran tagihan layanan internet {u}, baik tunai, transfer, maupun pembayaran online.</p>
<h3>1. Prinsip umum</h3><p>Tagihan adalah biaya berlangganan untuk periode yang sudah atau sedang berjalan, sehingga
pembayaran yang sah untuk periode tersebut pada dasarnya tidak dapat dikembalikan, kecuali dalam keadaan di bawah ini.</p>
<h3>2. Dana dikembalikan bila</h3><ul>
<li><b>Pembayaran ganda atau kelebihan bayar</b> untuk tagihan yang sama.</li>
<li><b>Pembayaran untuk tagihan yang keliru</b>, misalnya salah ID pelanggan atau tagihan yang seharusnya tidak terbit.</li>
<li><b>Layanan tidak dapat dipasang/diaktifkan</b> setelah pembayaran diterima.</li></ul>
<h3>3. Kompensasi gangguan</h3><p>Bila layanan terputus karena gangguan di pihak kami lebih dari 3 (tiga) hari
berturut-turut dalam satu periode tagihan, pelanggan dapat mengajukan potongan tagihan sebanding dengan lama gangguan,
yang diperhitungkan pada tagihan berikutnya. Gangguan akibat perangkat, listrik, atau instalasi di sisi pelanggan,
maupun pembatasan layanan karena tagihan belum dibayar, tidak termasuk.</p>
<h3>4. Cara mengajukan</h3><ol>
<li>Hubungi kami melalui kontak di bawah paling lambat 30 hari setelah pembayaran, sertakan ID pelanggan dan bukti
pembayaran.</li>
<li>Kami memeriksa pengajuan dan memberi jawaban paling lambat 3 hari kerja.</li>
<li>Bila disetujui, dana dikembalikan paling lambat 14 hari kerja ke rekening/dompet digital atas nama pelanggan, atau
diperhitungkan sebagai saldo tagihan berikutnya sesuai pilihan pelanggan.</li></ol>
<p>Biaya transfer pengembalian dana ditanggung oleh kami.</p></section>
<section><h2>Kontak</h2>{_kontak_html()}</section>"""
    return _respons_publik(_halaman_publik("Kebijakan Pengembalian Dana", isi))


@app.get("/portal")
async def halaman_portal():
    return FileResponse(os.path.join(BASE_DIR, "portal.html"), headers={"Cache-Control": "no-cache"})


class PortalDaftarIn(BaseModel):
    no_hp: str
    id_pelanggan: Optional[str] = None     # wajib hanya bila nomor HP tercatat di lebih dari satu sambungan
    login: str
    password: str


@app.post("/api/portal/daftar")
def portal_daftar(d: PortalDaftarIn, request: Request):
    sekarang, kunci = datetime.now(), f"portal-daftar:{_ip(request)}"
    menit = _terkunci(kunci, 5, sekarang)
    if menit:
        raise HTTPException(status_code=429, detail=f"Terlalu banyak percobaan. Coba lagi dalam {menit} menit.")
    login = d.login.strip()
    if not _POLA_USERNAME.match(login):
        raise HTTPException(status_code=400, detail="Username 3-32 karakter: huruf, angka, titik, minus, garis bawah.")
    if login.startswith(_AWALAN_ID):
        # Login berbentuk ID pelanggan dicadangkan untuk akun yang dibuat admin (login = ID pelanggan itu sendiri).
        raise HTTPException(status_code=400, detail="Username tidak boleh diawali nomor ID pelanggan. Pilih nama lain.")
    _cek_password_baru(d.password)
    with db() as conn:
        _cek_login_portal_bebas(conn, login)
        hp = _hp_baku(d.no_hp)
        cocok = [r for r in conn.execute(f"SELECT username, nama, no_hp, {_SQL_ID} AS id_pelanggan FROM pelanggan p "
                                         "WHERE status = 'aktif' AND COALESCE(no_hp, '') != ''").fetchall()
                 if len(hp) >= 9 and _hp_baku(r["no_hp"]) == hp]
        idp = re.sub(r"\D", "", d.id_pelanggan or "")
        if idp:
            cocok = [r for r in cocok if re.sub(r"\D", "", r["id_pelanggan"] or "") == idp]
        if not cocok:
            _catat_gagal(kunci, sekarang)
            raise HTTPException(status_code=400, detail="Nomor HP ini belum tercatat sebagai pelanggan. Periksa "
                                                        "nomornya" + (" dan ID pelanggan" if idp else "")
                                                        + ", atau hubungi admin untuk mencatatkannya.")
        if len(cocok) > 1:
            raise HTTPException(status_code=409, detail="Nomor HP ini tercatat untuk lebih dari satu sambungan. Isi "
                                                        "juga ID pelanggan (463376-…) yang tertera di pesan tagihan.")
        p = cocok[0]
        if conn.execute("SELECT 1 FROM portal_akun WHERE pelanggan = ?", (p["username"],)).fetchone():
            raise HTTPException(status_code=409, detail="Pelanggan ini sudah punya akun (atau sedang menunggu "
                                                        "persetujuan). Hubungi admin bila lupa password.")
        try:
            conn.execute("INSERT INTO portal_akun (login, pelanggan, password_hash, status, no_hp, dibuat) "
                         "VALUES (?,?,?,'menunggu',?,?)", (login, p["username"], _hash_password(d.password),
                                                           _hp_baku(d.no_hp), _sekarang_str()))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Username sudah dipakai, pilih yang lain.")
        conn.commit()
    catat_aktivitas("portal:" + login, "portal_daftar", f"untuk pelanggan {p['username']} dari {_ip(request)}")
    kirim_telegram_ke(str(CONFIG["TELEGRAM_CHAT_ID"]),
                      f"👤 <b>Pendaftaran akun portal</b>\n{_esc(p['nama'] or p['username'])} ({_esc(p['username'])}) "
                      f"mendaftar dengan login <b>{_esc(login)}</b>.\nSetujui di menu Pelanggan → Akun portal.")
    return {"ok": True, "pesan": "Pendaftaran terkirim. Akun bisa dipakai setelah disetujui admin."}


def _cek_akun_portal(login: str, password: str):
    """Akun Portal Pelanggan bila password cocok (None bila tidak). Akun yang belum disetujui/nonaktif: ditolak jelas.
    ID pelanggan (463376-L-NNNN) selalu bisa dipakai masuk, juga setelah pelanggan mengganti usernamenya."""
    with db() as conn:
        r = conn.execute("SELECT login, password_hash, status, wajib_ganti FROM portal_akun WHERE login = ?", (login,)).fetchone()
        if r is None and re.fullmatch(rf"{_AWALAN_ID}-\d-\d{{4}}", login):
            r = conn.execute(f"SELECT a.login, a.password_hash, a.status, a.wajib_ganti FROM portal_akun a "
                             f"JOIN pelanggan p ON p.username = a.pelanggan WHERE {_SQL_ID} = ?", (login,)).fetchone()
    if not (_cek_password(password, r["password_hash"] if r else _HASH_PALSU) and r is not None):
        return None
    if r["status"] != "aktif":
        raise HTTPException(status_code=403, detail="Akun belum disetujui admin." if r["status"] == "menunggu"
                            else "Akun ini sedang dinonaktifkan. Hubungi admin.")
    return r


@app.post("/api/portal/login")
def portal_login(d: LoginIn, request: Request):
    login, sekarang, ip = _login_portal_baku(d.username), datetime.now(), _ip(request)
    for kunci, batas in ((f"portal-ip:{ip}", _BATAS_GAGAL["ip"]), (f"portal-user:{login.lower()}", _BATAS_GAGAL["user"])):
        menit = _terkunci(kunci, batas, sekarang)
        if menit:
            raise HTTPException(status_code=429, detail=f"Terlalu banyak percobaan gagal. Coba lagi dalam {menit} menit.")
    r = _cek_akun_portal(login, d.password)
    if r is None:
        _catat_gagal(f"portal-ip:{ip}", sekarang)
        _catat_gagal(f"portal-user:{login.lower()}", sekarang)
        raise HTTPException(status_code=401, detail="Username atau password salah.")
    _gagal_login.pop(f"portal-user:{login.lower()}", None)
    return _buka_sesi_portal(r, request, sekarang)


def _buka_sesi_portal(r, request: Request, sekarang: datetime) -> JSONResponse:
    token, waktu = secrets.token_urlsafe(32), sekarang.isoformat(timespec="seconds")
    with db() as conn:
        conn.execute("DELETE FROM portal_sesi WHERE terakhir_aktif < ?",
                     ((sekarang - timedelta(days=_PORTAL_SESI_HARI)).isoformat(timespec="seconds"),))
        conn.execute("INSERT INTO portal_sesi (token_hash, login, dibuat, terakhir_aktif) VALUES (?,?,?,?)",
                     (_hash_token(token), r["login"], waktu, waktu))
        conn.execute("UPDATE portal_akun SET login_terakhir = ? WHERE login = ?", (_sekarang_str(), r["login"]))
        conn.commit()
    resp = JSONResponse({"ok": True, "wajib_ganti": bool(r["wajib_ganti"]), "jenis": "pelanggan", "arah": "/portal"})
    https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
    resp.set_cookie(_COOKIE_PORTAL, token, httponly=True, samesite="strict", secure=https,
                    max_age=_PORTAL_SESI_HARI * 86400, path="/")
    return resp


@app.post("/api/portal/logout")
def portal_logout(request: Request):
    with db() as conn:
        conn.execute("DELETE FROM portal_sesi WHERE token_hash = ?",
                     (_hash_token(request.cookies.get(_COOKIE_PORTAL, "")),))
        conn.commit()
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(_COOKIE_PORTAL, path="/")
    return resp


@app.post("/api/portal/password")
def portal_ganti_password(d: GantiPasswordIn, request: Request):
    _cek_password_baru(d.baru)
    login = request.state.portal["login"]
    with db() as conn:
        r = conn.execute("SELECT password_hash FROM portal_akun WHERE login = ?", (login,)).fetchone()
        if not r or not _cek_password(d.lama, r["password_hash"]):
            raise HTTPException(status_code=400, detail="Password lama salah.")
        if d.baru == d.lama:
            raise HTTPException(status_code=400, detail="Password baru harus berbeda dari password lama.")
        conn.execute("UPDATE portal_akun SET password_hash = ?, sandi_awal = NULL, wajib_ganti = 0 WHERE login = ?",
                     (_hash_password(d.baru), login))
        conn.commit()
    _cabut_sesi_portal(login, kecuali=request.cookies.get(_COOKIE_PORTAL, ""))
    return {"ok": True}


def _cek_login_portal_bebas(conn, login: str, kecuali: Optional[str] = None) -> None:
    """Username portal harus unik di SATU PINTU MASUK: tidak sama dengan akun portal lain maupun akun staf
    (akun staf dicoba lebih dulu di /api/login, jadi nama yang sama membingungkan dan bisa menyamar sebagai petugas)."""
    if conn.execute("SELECT 1 FROM akun WHERE LOWER(username) = LOWER(?)", (login,)).fetchone() or \
            conn.execute("SELECT 1 FROM portal_akun WHERE login = ? AND login != ?", (login, kecuali or "")).fetchone():
        raise HTTPException(status_code=409, detail="Username sudah dipakai, pilih yang lain.")


class PortalLoginBaruIn(BaseModel):
    login: str
    password: str


_ganti_login_portal: dict = {}


@app.post("/api/portal/nama-login")
def portal_ganti_login(d: PortalLoginBaruIn, request: Request):
    """Pelanggan mengganti username (akun massal memakai ID pelanggan sebagai login). ID pelanggan tetap bisa
    dipakai masuk. Wajib password sekarang; sesi lain ikut pindah ke nama baru supaya tidak terputus."""
    lama, sekarang = request.state.portal["login"], datetime.now()
    baru = d.login.strip()
    if not _POLA_USERNAME.match(baru):
        raise HTTPException(status_code=400, detail="Username 3-32 karakter: huruf, angka, titik, minus, garis bawah.")
    if baru.startswith(_AWALAN_ID):
        raise HTTPException(status_code=400, detail="Username tidak boleh diawali nomor ID pelanggan. ID pelanggan Anda "
                                                    "tetap bisa dipakai untuk masuk tanpa diganti.")
    if baru == lama:
        raise HTTPException(status_code=400, detail="Username baru sama dengan yang sekarang.")
    riwayat = [t for t in _ganti_login_portal.get(lama.lower(), []) if sekarang - t < timedelta(days=1)]
    if len(riwayat) >= 3:
        raise HTTPException(status_code=429, detail="Username sudah diganti beberapa kali hari ini. Coba lagi besok.")
    with db() as conn:
        r = conn.execute("SELECT password_hash FROM portal_akun WHERE login = ?", (lama,)).fetchone()
        if not r or not _cek_password(d.password, r["password_hash"]):
            raise HTTPException(status_code=400, detail="Password salah.")
        # Beda huruf besar/kecil saja (budi -> Budi) boleh: login COLLATE NOCASE, jadi baris sendiri dikecualikan.
        _cek_login_portal_bebas(conn, baru, kecuali=lama)
        try:
            conn.execute("UPDATE portal_akun SET login = ? WHERE login = ?", (baru, lama))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Username sudah dipakai, pilih yang lain.")
        conn.execute("UPDATE portal_sesi SET login = ? WHERE login = ?", (baru, lama))
        conn.commit()
    _ganti_login_portal.pop(lama.lower(), None)
    _ganti_login_portal[baru.lower()] = riwayat + [sekarang]
    catat_aktivitas("portal:" + baru, "portal_akun", f"username diganti dari {lama} menjadi {baru}")
    return {"ok": True, "login": baru}


@app.get("/api/portal/saya")
def portal_saya(request: Request):
    u = request.state.portal["pelanggan"]
    _siapkan_tabel_isolir()
    with db() as conn:
        p = conn.execute(f"SELECT p.username, {_SQL_ID} AS id_pelanggan, p.nama, p.alamat, p.status, k.nama AS paket, "
                         "k.kecepatan_mbps FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id WHERE p.username = ?",
                         (u,)).fetchone()
        # 12 bulan terakhir + SEMUA yang belum lunas (walau lebih lama), supaya total belum dibayar sama dengan
        # jumlah yang ditagihkan QRIS / bukti bayar (keduanya mengambil semua tagihan belum lunas).
        tagihan = conn.execute("SELECT periode, jumlah, status, jatuh_tempo, tgl_bayar, metode_bayar FROM tagihan "
                               "WHERE username = ? AND (status != 'lunas' OR periode IN (SELECT periode FROM tagihan "
                               "WHERE username = ? ORDER BY periode DESC LIMIT 12)) ORDER BY periode DESC", (u, u)).fetchall()
        isolir = conn.execute("SELECT 1 FROM isolir WHERE username = ?", (u,)).fetchone() is not None
        dipantau = _dipantau(conn, u)
        voucher = voucher_portal(conn, u)
    if not p:
        raise HTTPException(status_code=404, detail="Data pelanggan tidak ditemukan. Hubungi admin.")
    sesi = next((x for x in (_latest_data.pppoe_users if _latest_data else []) if x.username == u), None)
    hari = datetime.now().strftime("%Y-%m-%d")
    daftar = [{"periode": t["periode"], "jumlah": t["jumlah"], "lunas": t["status"] == "lunas",
               "terlambat": t["status"] != "lunas" and t["jatuh_tempo"] < hari, "jatuh_tempo": t["jatuh_tempo"],
               "tgl_bayar": t["tgl_bayar"], "metode": _METODE_LABEL.get(t["metode_bayar"] or "", t["metode_bayar"])
               if t["status"] == "lunas" else None, "voucher": voucher["per_periode"].get(t["periode"], 0)} for t in tagihan]
    return {"login": request.state.portal["login"], "nama": p["nama"], "username": p["username"], "id_pelanggan": p["id_pelanggan"],
            "alamat": p["alamat"], "paket": p["paket"], "kecepatan_mbps": p["kecepatan_mbps"],
            "internet": {"diketahui": _latest_data is not None and dipantau, "dipantau": dipantau,
                         "online": sesi is not None, "uptime": sesi.uptime if sesi else None, "isolir": isolir},
            "berhenti": p["status"] == "berhenti", "voucher": voucher["tersedia"],
            "tagihan": daftar, "belum_bayar": sum(t["jumlah"] for t in daftar if not t["lunas"]),
            "usaha": CONFIG["NAMA_USAHA"], "info_bayar": CONFIG["INFO_BAYAR"],
            "gangguan": None if p["status"] == "berhenti" else _gangguan_portal(u),
            "pengumuman": _pengumuman_portal(),
            "wa": _wa_link(CONFIG.get("USAHA_WA") or ""), "wa_teks": CONFIG.get("USAHA_WA") or ""}


def _gangguan_portal(username: str, sekarang: Optional[datetime] = None) -> Optional[dict]:
    """Gangguan massal yang sedang berlangsung dan mengenai pelanggan ini, untuk spanduk di portal (supaya pelanggan
    tidak perlu melapor satu per satu). Dua sumber:
    - jalur PON yang sama: minimal PUTUS_MASSAL_MIN pelanggan di PON itu putus HAMPIR BERSAMAAN (selisih ≤ satu siklus
      pemantauan). Pelanggan yang memang sudah lama offline atau mematikan ONU satu per satu tidak membentuk gangguan;
    - MikroTik lokasinya: jumlah PPPoE aktif turun mendadak (indeso/link.py), hilang sendiri setelah pulih ≥90%."""
    sekarang = sekarang or datetime.now()
    pon = (_peta_onu.get(username) or (None,))[0]
    if pon is not None:
        jendela = timedelta(seconds=max(CONFIG["POLL_INTERVAL_SECONDS"], 60) + 60)
        mulai = sorted(st["mulai"] for u, st in list(_putus_aktif.items())
                       if not st.get("awal") and (_peta_onu.get(u) or (None,))[0] == pon)
        terbanyak, sejak = 0, None
        for i, m in enumerate(mulai):
            n = sum(1 for x in mulai[i:] if x - m <= jendela)
            if n > terbanyak:
                terbanyak, sejak = n, m
        if terbanyak >= CONFIG["PUTUS_MASSAL_MIN"]:
            return {"jenis": "jalur", "sejak": sejak.strftime("%H:%M"), "jumlah": terbanyak}
    try:
        from indeso import link
        lok = _lokasi_pengguna([username]).get(username, 1) or 1
        t = (link._pppoe.get(lok) or {}).get("turun")
    except Exception:
        t = None
    if t:
        return {"jenis": "jaringan", "sejak": t["pada"].strftime("%H:%M"), "jumlah": t["dari"] - t["min"]}
    return None


def _pengumuman_portal(sekarang: Optional[datetime] = None) -> Optional[str]:
    teks = (CONFIG.get("PORTAL_PENGUMUMAN") or "").strip()
    sampai = (CONFIG.get("PORTAL_PENGUMUMAN_SAMPAI") or "").strip()
    if not teks:
        return None
    if sampai and (sekarang or datetime.now()) >= datetime.strptime(sampai, "%Y-%m-%d %H:%M"):
        return None
    return teks


# QRIS & konfirmasi bukti bayar → indeso/qris_bayar.py (dimuat di akhir berkas ini).

def _kabar_owner(teks: str) -> None:
    """Ke grup utama, dan juga ke chat owner bila diisi (perubahan QRIS harus diketahui owner)."""
    try:
        send_telegram_message(teks)
        if CONFIG["TELEGRAM_ENABLED"]:
            for chat in _chat_owner():
                if chat != str(CONFIG["TELEGRAM_CHAT_ID"]):
                    requests.post(f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendMessage",
                                  data={"chat_id": chat, "text": teks, "parse_mode": "HTML"}, timeout=10)
    except Exception as e:
        logger.warning(f"Kabar owner gagal: {e}")


@app.get("/api/portal/info")
def portal_info():
    """Publik (sebelum masuk): nama usaha & kontak bantuan, mis. untuk lupa password."""
    return {"usaha": CONFIG["NAMA_USAHA"], "wa": _wa_link(CONFIG.get("USAHA_WA") or ""), "wa_teks": CONFIG.get("USAHA_WA") or ""}


_PESAN_BERHENTI = "Langganan Anda sudah berhenti. Hubungi admin untuk berlangganan lagi."


def _pelanggan_berhenti(username: str) -> bool:
    """Pelanggan berhenti tetap bisa melihat tagihan, membayar sisa tagihan, dan mengunduh kwitansi lewat portal,
    tetapi tidak lagi mengatur WiFi (ONU-nya bisa sudah dipasang di rumah lain) atau membuat laporan gangguan."""
    with db() as conn:
        r = conn.execute("SELECT status FROM pelanggan WHERE username = ?", (username,)).fetchone()
    return bool(r) and r["status"] == "berhenti"


@app.get("/api/portal/wifi")
def portal_wifi(request: Request):
    """Ringkas: nama WiFi, menyala/tidak, jumlah perangkat tersambung. Tanpa sandi, MAC, atau data teknis."""
    if _pelanggan_berhenti(request.state.portal["pelanggan"]):
        return {"tersedia": False, "pesan": _PESAN_BERHENTI}
    if not _acs_aktif():
        return {"tersedia": False, "pesan": "Pengaturan WiFi dari sini belum tersedia."}
    doc = _cari_perangkat(request.state.portal["pelanggan"])
    if not doc:
        return {"tersedia": False, "pesan": "Modem Anda belum terhubung ke sistem kami. Hubungi admin."}
    info = _ringkas_perangkat(doc)
    menit = _lapor_terakhir_menit(info["lapor_terakhir"])
    wifi = [{"index": w["index"], "nama": w["ssid"], "band": w["band"], "aktif": w["aktif"], "perangkat": w["klien"] or 0,
             "bisa_ganti_sandi": w["bisa_ganti_password"]} for w in info["wifi"] if not w["tambahan"]]
    return {"tersedia": True, "wifi": wifi, "perangkat": sum(w["perangkat"] for w in wifi if w["aktif"]),
            "menit_lalu": menit, "diam": menit is not None and menit > _batas_diam_menit()}


class PortalWifiIn(BaseModel):
    index: int
    nama: Optional[str] = None
    sandi: Optional[str] = None


@app.post("/api/portal/wifi")
def portal_ganti_wifi(d: PortalWifiIn, request: Request):
    u, sekarang = request.state.portal["pelanggan"], datetime.now()
    if _pelanggan_berhenti(u):
        raise HTTPException(status_code=403, detail=_PESAN_BERHENTI)
    riwayat = [t for t in _ganti_wifi_portal.get(u, []) if sekarang - t < timedelta(hours=1)]
    if len(riwayat) >= _BATAS_GANTI_WIFI:
        raise HTTPException(status_code=429, detail="Terlalu sering mengganti WiFi. Coba lagi satu jam lagi.")
    doc = _cari_perangkat(u)
    if doc and any(w["index"] == d.index and w["tambahan"] for w in _ringkas_perangkat(doc)["wifi"]):
        raise HTTPException(status_code=404, detail="WiFi tidak ditemukan.")
    hasil = _ganti_wifi(u, WifiIn(index=d.index, ssid=d.nama, password=d.sandi), _oleh(request))
    _ganti_wifi_portal[u] = riwayat + [sekarang]
    return hasil


@app.get("/api/portal/tiket")
def portal_tiket(request: Request):
    with db() as conn:
        rows = conn.execute("SELECT id, kategori, keterangan, status, dibuat_pada, selesai_pada, solusi FROM tiket "
                            "WHERE username = ? AND (status IN ('baru','dikerjakan') OR dibuat_pada >= ?) "
                            "ORDER BY id DESC LIMIT 20",
                            (request.state.portal["pelanggan"],
                             (datetime.now() - timedelta(days=90)).strftime("%Y-%m-%d %H:%M:%S"))).fetchall()
    # Catatan pembatalan bisa berisi catatan internal: pelanggan hanya melihat solusi tiket yang selesai.
    return {"kategori": list(_KATEGORI_TIKET),
            "tiket": [{**dict(r), "solusi": r["solusi"] if r["status"] == "selesai" else None} for r in rows]}


class PortalTiketIn(BaseModel):
    kategori: str
    keterangan: Optional[str] = None


@app.post("/api/portal/tiket")
def portal_lapor(d: PortalTiketIn, request: Request):
    u = request.state.portal["pelanggan"]
    if _pelanggan_berhenti(u):
        raise HTTPException(status_code=403, detail=_PESAN_BERHENTI)
    try:
        return _buat_tiket(TiketIn(username=u, kategori=d.kategori, keterangan=d.keterangan), _oleh(request))
    except HTTPException as e:
        m = re.search(r"#T(\d+)", str(e.detail)) if e.status_code == 409 else None
        if m:   # pesan untuk staf ("Tambahkan catatan di tiket itu") diganti bahasa pelanggan
            raise HTTPException(status_code=409, detail=f"Laporan Anda #T{m.group(1)} masih ditangani teknisi. Mohon "
                                                        "tunggu kabar dari kami; bila mendesak, hubungi admin lewat WhatsApp.")
        raise


# --- Kelola akun portal (admin) ---

@app.get("/api/portal-akun")
def list_portal_akun(request: Request):
    _wajib_admin(request)
    with db() as conn:
        rows = conn.execute("SELECT a.login, a.pelanggan, a.status, a.no_hp, a.dibuat, a.disetujui, a.login_terakhir, "
                            "a.wajib_ganti, CASE WHEN a.wajib_ganti = 1 THEN a.sandi_awal END AS sandi_awal, "
                            "p.nama, p.no_hp AS hp_pelanggan FROM portal_akun a LEFT JOIN pelanggan p ON p.username = a.pelanggan "
                            "ORDER BY CASE a.status WHEN 'menunggu' THEN 0 ELSE 1 END, a.dibuat DESC").fetchall()
        tanpa = conn.execute("SELECT COUNT(*) FROM pelanggan p WHERE p.status = 'aktif' AND p.username NOT IN "
                             "(SELECT pelanggan FROM portal_akun)").fetchone()[0]
    return {"akun": [dict(r) for r in rows], "pelanggan_tanpa_akun": tanpa}


def _login_portal_baku(teks: str) -> str:
    """ID pelanggan boleh diketik dengan spasi/titik/tanpa tanda (4633761 0001, 463376.1.0001) -> 463376-1-0001."""
    t = (teks or "").strip()
    m = re.fullmatch(rf"{_AWALAN_ID}\D*(\d)\D*(\d{{4}})", t)
    return f"{_AWALAN_ID}-{m.group(1)}-{m.group(2)}" if m else t


def _sandi_awal() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


@app.post("/api/portal-akun/massal")
def buat_portal_akun_massal(request: Request):
    """Akun portal untuk semua pelanggan aktif yang belum punya: login = ID pelanggan, sandi awal 6 angka acak
    BERBEDA per pelanggan (bukan sandi bersama), langsung aktif, wajib diganti saat pertama masuk."""
    _wajib_admin(request)
    sekarang = _sekarang_str()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        calon = conn.execute(f"SELECT p.username, {_SQL_ID} AS id_pelanggan, p.no_hp FROM pelanggan p WHERE p.status = 'aktif' "
                             "AND p.username NOT IN (SELECT pelanggan FROM portal_akun) AND p.no_urut IS NOT NULL").fetchall()
        dibuat, bentrok = 0, []
        for c in calon:
            if conn.execute("SELECT 1 FROM portal_akun WHERE login = ?", (c["id_pelanggan"],)).fetchone():
                bentrok.append(c["id_pelanggan"])
                continue
            sandi = _sandi_awal()
            conn.execute("INSERT INTO portal_akun (login, pelanggan, password_hash, status, no_hp, dibuat, disetujui, "
                         "sandi_awal, wajib_ganti) VALUES (?,?,?,'aktif',?,?,?,?,1)",
                         (c["id_pelanggan"], c["username"], _hash_password(sandi), c["no_hp"], sekarang,
                          f"{sekarang} dibuat {_oleh(request)}", sandi))
            dibuat += 1
        conn.commit()
    catat_aktivitas(_oleh(request), "portal_akun", f"akun portal dibuat massal: {dibuat} pelanggan (login = ID pelanggan)")
    return {"ok": True, "dibuat": dibuat, "bentrok": bentrok}


@app.post("/api/portal-akun/{login}/sandi-awal")
def buat_ulang_sandi_awal(login: str, request: Request):
    """Pelanggan lupa sandi: sandi awal baru (6 angka acak), wajib diganti lagi saat masuk; sesi lama dicabut."""
    _wajib_admin(request)
    sandi = _sandi_awal()
    with db() as conn:
        r = conn.execute("SELECT login FROM portal_akun WHERE login = ?", (login,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Akun portal tidak ditemukan.")
        conn.execute("UPDATE portal_akun SET password_hash = ?, sandi_awal = ?, wajib_ganti = 1, status = 'aktif' "
                     "WHERE login = ?", (_hash_password(sandi), sandi, r["login"]))
        conn.commit()
    _cabut_sesi_portal(r["login"])
    catat_aktivitas(_oleh(request), "portal_akun", f"{r['login']}: sandi awal dibuat ulang")
    return {"ok": True, "sandi_awal": sandi}


class PortalStatusIn(BaseModel):
    status: str


@app.post("/api/portal-akun/{login}/status")
def ubah_portal_akun(login: str, d: PortalStatusIn, request: Request):
    _wajib_admin(request)
    if d.status not in ("aktif", "nonaktif"):
        raise HTTPException(status_code=400, detail="Status harus aktif atau nonaktif.")
    with db() as conn:
        r = conn.execute("SELECT login, status, pelanggan FROM portal_akun WHERE login = ?", (login,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Akun portal tidak ditemukan.")
        setuju = r["status"] == "menunggu" and d.status == "aktif"
        conn.execute("UPDATE portal_akun SET status = ?" + (", disetujui = ?" if setuju else "") + " WHERE login = ?",
                     (d.status, f"{_sekarang_str()} oleh {_oleh(request)}", r["login"]) if setuju else (d.status, r["login"]))
        conn.commit()
    if d.status != "aktif":
        _cabut_sesi_portal(r["login"])
    catat_aktivitas(_oleh(request), "portal_akun", f"{r['login']} ({r['pelanggan']}): "
                    + ("disetujui" if setuju else d.status))
    return {"ok": True}


@app.post("/api/portal-akun/{login}/password")
def reset_portal_password(login: str, d: ResetPasswordIn, request: Request):
    _wajib_admin(request)
    _cek_password_baru(d.baru)
    with db() as conn:
        n = conn.execute("UPDATE portal_akun SET password_hash = ?, sandi_awal = NULL, wajib_ganti = 0 WHERE login = ?",
                         (_hash_password(d.baru), login)).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Akun portal tidak ditemukan.")
    _cabut_sesi_portal(login)
    catat_aktivitas(_oleh(request), "portal_akun", f"{login}: reset password")
    return {"ok": True}


@app.delete("/api/portal-akun/{login}")
def hapus_portal_akun(login: str, request: Request):
    _wajib_admin(request)
    with db() as conn:
        n = conn.execute("DELETE FROM portal_akun WHERE login = ?", (login,)).rowcount
        conn.execute("DELETE FROM portal_sesi WHERE login = ?", (login,))
        conn.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Akun portal tidak ditemukan.")
    catat_aktivitas(_oleh(request), "portal_akun", f"{login}: dihapus")
    return {"ok": True}


# --- Pengingat: tiket terbuka terlalu lama ---

def _tiket_terbuka(conn) -> list:
    return conn.execute(
        f"SELECT * FROM tiket WHERE status IN {_STATUS_TIKET_TERBUKA} "
        "ORDER BY CASE prioritas WHEN 'tinggi' THEN 0 ELSE 1 END, dibuat_pada").fetchall()


def proses_pengingat_tiket(sekarang=None) -> None:
    """Satu pengingat per tiket setiap TIKET_PENGINGAT_JAM selama tiket belum selesai."""
    sekarang = sekarang or datetime.now()
    jam = int(CONFIG.get("TIKET_PENGINGAT_JAM", 24) or 0)
    if jam <= 0:
        return
    batas = (sekarang - timedelta(hours=jam)).strftime("%Y-%m-%d %H:%M:%S")
    with db() as conn:
        lama = conn.execute(
            f"SELECT * FROM tiket WHERE status IN {_STATUS_TIKET_TERBUKA} AND dibuat_pada <= ? "
            "AND (diingatkan_pada IS NULL OR diingatkan_pada <= ?) ORDER BY dibuat_pada", (batas, batas)).fetchall()
        if not lama:
            return
        baris = [f"⏰ <b>{len(lama)} tiket belum selesai lebih dari {jam} jam</b>"]
        for t in lama[:15]:
            baris.append(f"- #T{t['id']} {_esc(t['nama'] or t['username'] or 'umum')} · {_esc(t['kategori'])} · "
                         f"{_durasi_teks(t['dibuat_pada'], sekarang.strftime('%Y-%m-%d %H:%M:%S'))} · "
                         f"{'teknisi ' + _esc(t['teknisi']) if t['teknisi'] else 'BELUM ADA TEKNISI'}")
        if len(lama) > 15:
            baris.append(f"… dan {len(lama) - 15} lainnya")
        if kirim_telegram_ke(str(CONFIG["TELEGRAM_CHAT_ID"]), "\n".join(baris)):
            conn.executemany("UPDATE tiket SET diingatkan_pada=? WHERE id=?",
                             [(sekarang.strftime("%Y-%m-%d %H:%M:%S"), t["id"]) for t in lama])
            conn.commit()


def _format_tiket_list() -> str:
    with db() as conn:
        rows = _tiket_terbuka(conn)
    if not rows:
        return "✅ Tidak ada tiket gangguan yang terbuka."
    baris = [f"🛠 <b>Tiket terbuka ({len(rows)})</b>"]
    for t in rows[:25]:
        baris.append(f"- #T{t['id']}{' 🔺' if t['prioritas'] == 'tinggi' else ''} {_esc(t['nama'] or t['username'] or 'umum')} · "
                     f"{_esc(t['kategori'])} · {_durasi_teks(t['dibuat_pada'])} · {_esc(t['teknisi'] or 'belum ada teknisi')}")
    return "\n".join(baris)


def _nilai_kesehatan(o, username, sinyal_rows, pakai_rows, total_snap):
    """Beri nilai kesehatan satu pelanggan dari kondisi sekarang + riwayat."""
    skor = 0
    alasan = []
    saran = []
    redaman_buruk = False

    # --- 1. Kondisi sekarang ---
    if not o.online:
        skor += 3
        alasan.append("ONU offline")
        ev = (o.last_event or "").lower()
        if "dying" in ev or "power" in ev:
            saran.append("Kemungkinan listrik atau adaptor pelanggan mati. Hubungi pelanggan, cek listrik dan adaptor ONT.")
        elif "los" in ev:
            saran.append("Sinyal hilang (LOS): cek kabel drop putus, konektor lepas, atau ONT tercabut.")
        else:
            saran.append("ONU tidak terbaca di OLT: cek listrik ONT, lalu kabel fiber ke pelanggan.")
    else:
        for nama, nilai in (("OLT RX", o.olt_rx_dbm), ("ONU RX", o.onu_rx_dbm)):
            if nilai is None:
                continue
            st = classify_rx_power(nilai)
            if st == "CRITICAL":
                skor += 3
                redaman_buruk = True
                alasan.append(f"Redaman {nama} {nilai:.1f} dBm (kritis)")
            elif st == "WARNING":
                skor += 1
                redaman_buruk = True
                alasan.append(f"Redaman {nama} {nilai:.1f} dBm (mendekati batas)")
        if redaman_buruk:
            saran.append("Redaman tinggi: bersihkan dan cek konektor, periksa kabel drop yang tertekuk atau terjepit.")

    # --- 2. Kestabilan sinyal ---
    nilai_olt = [r["olt_rx_dbm"] for r in sinyal_rows if r["olt_rx_dbm"] is not None]
    sinyal_min = sinyal_max = sinyal_rata = None
    if nilai_olt:
        sinyal_min, sinyal_max = min(nilai_olt), max(nilai_olt)
        sinyal_rata = sum(nilai_olt) / len(nilai_olt)
        selisih = sinyal_max - sinyal_min
        if len(nilai_olt) >= 6 and selisih >= 3.0:
            skor += 2 if selisih >= 5.0 else 1
            alasan.append(f"Sinyal naik-turun {selisih:.1f} dB")
            saran.append("Sinyal tidak stabil: curigai konektor longgar atau kabel yang bergoyang.")

    # --- 3. Reconnect PPPoE (uptime yang tiba-tiba turun) ---
    uptimes = [r["uptime_seconds"] for r in pakai_rows if r["uptime_seconds"] is not None]
    reconnect = sum(1 for a, b in zip(uptimes, uptimes[1:]) if b < a)
    if reconnect >= 5:
        skor += 3
    elif reconnect >= 2:
        skor += 1
    if reconnect >= 2:
        alasan.append(f"Reconnect {reconnect}x")
        if not redaman_buruk:
            saran.append("Sinyal fiber bagus tapi sering reconnect: cek adaptor ONT, kabel LAN, atau router pelanggan.")

    # --- 4. Ketersediaan ---
    tersedia = None
    if username and pakai_rows and total_snap:
        tersedia = min(100.0, len(pakai_rows) * 100.0 / total_snap)
        if tersedia < 90:
            skor += 2
            alasan.append(f"Tersedia hanya {tersedia:.0f}%")
        elif tersedia < 97:
            skor += 1
            alasan.append(f"Tersedia {tersedia:.0f}%")

    # --- 5. Hardware ONT ---
    if o.hardware_status == "PERLU_CEK":
        skor += 2
        alasan.extend(o.hardware_notes or ["Hardware ONT perlu dicek"])
        saran.append("Perangkat ONT atau adaptor mulai bermasalah: jadwalkan pengecekan atau penggantian.")

    # --- 6. ONU hidup tapi PPPoE tidak aktif ---
    if o.online and not o.pppoe_username:
        skor += 2
        alasan.append("ONU online tapi tidak ada PPPoE aktif")
        saran.append("Cek pengaturan PPPoE di router pelanggan (username dan password), atau apakah pelanggan sedang diisolir.")

    label = "BERMASALAH" if skor >= 3 else ("PANTAU" if skor >= 1 else "SEHAT")
    return {
        "label": label, "skor": skor, "alasan": alasan, "saran": saran,
        "reconnect": reconnect,
        "tersedia_persen": None if tersedia is None else round(tersedia, 1),
        "sinyal_min": sinyal_min, "sinyal_max": sinyal_max,
        "sinyal_rata": None if sinyal_rata is None else round(sinyal_rata, 2),
        "grafik": nilai_olt[::max(1, len(nilai_olt) // 48)][:48],
    }


@app.get("/api/kesehatan")
def get_kesehatan(jam: int = 24):
    data = _latest_data
    if data is None:
        raise HTTPException(status_code=503, detail="Data belum siap, coba lagi sebentar.")
    jam = max(1, min(jam, 168))
    batas = (datetime.now() - timedelta(hours=jam)).isoformat(timespec="seconds")

    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        sinyal = {}
        for r in conn.execute(
            "SELECT ts, pon, onu_id, olt_rx_dbm FROM onu_history WHERE ts >= ? ORDER BY ts", (batas,)
        ):
            sinyal.setdefault((r["pon"], r["onu_id"]), []).append(r)
        pakai = {}
        for r in conn.execute(
            "SELECT ts, username, uptime_seconds FROM usage_history WHERE ts >= ? ORDER BY ts", (batas,)
        ):
            pakai.setdefault(r["username"], []).append(r)
        total_snap = conn.execute(
            "SELECT COUNT(DISTINCT ts) FROM usage_history WHERE ts >= ?", (batas,)
        ).fetchone()[0]
        dikenal = {
            (r["pon"], r["onu_id"]): r["pppoe_username"]
            for r in conn.execute(
                "SELECT pon, onu_id, pppoe_username, MAX(ts) FROM onu_history "
                "WHERE pppoe_username IS NOT NULL AND pppoe_username != '' "
                "GROUP BY pon, onu_id"
            )
        }
    finally:
        conn.close()

    kontak = {}
    with db() as bconn:
        for r in bconn.execute("SELECT username, nama, alamat, no_hp FROM pelanggan"):
            kontak[r["username"]] = dict(r)

    hasil = []
    anonim = 0
    for o in data.onu_list:
        username = o.pppoe_username or dikenal.get((o.pon, o.onu_id))
        if not username:
            anonim += 1
            continue
        n = _nilai_kesehatan(
            o, username, sinyal.get((o.pon, o.onu_id), []), pakai.get(username, []), total_snap
        )
        k = kontak.get(username, {})
        n.update({
            "username": username, "nama": k.get("nama") or username,
            "alamat": k.get("alamat"), "no_hp": k.get("no_hp"),
            "pon": o.pon, "onu_id": o.onu_id, "online": o.online,
            "olt_rx_dbm": o.olt_rx_dbm, "onu_rx_dbm": o.onu_rx_dbm, "onu_tx_dbm": o.onu_tx_dbm,
            "suhu_c": o.temperature_c, "voltage_v": o.voltage_v,
            "last_event": o.last_event, "last_event_time": o.last_event_time,
        })
        hasil.append(n)

    hasil.sort(key=lambda x: (-x["skor"], x["nama"].lower()))
    hitung = lambda lb: sum(1 for x in hasil if x["label"] == lb)
    return {
        "jam": jam, "snapshot": total_snap,
        "ringkasan": {"total": len(hasil), "bermasalah": hitung("BERMASALAH"),
                      "pantau": hitung("PANTAU"), "sehat": hitung("SEHAT"),
                      "anonim_diabaikan": anonim},
        "pelanggan": hasil,
    }
def _bersih_event(teks):
    t = (teks or "").strip().strip('"').strip()
    return None if t in ("", "--") else t


@app.get("/api/kesehatan-jaringan")
def get_kesehatan_jaringan(jam: int = 24):
    data = _latest_data
    if data is None:
        raise HTTPException(status_code=503, detail="Data belum siap, coba lagi sebentar.")
    jam = max(1, min(jam, 168))
    batas = (datetime.now() - timedelta(hours=jam)).isoformat(timespec="seconds")

    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        sinyal = {}
        for r in conn.execute(
            "SELECT ts, pon, onu_id, olt_rx_dbm FROM onu_history WHERE ts >= ? ORDER BY ts", (batas,)
        ):
            sinyal.setdefault((r["pon"], r["onu_id"]), []).append(r)
        pakai = {}
        for r in conn.execute(
            "SELECT ts, username, uptime_seconds FROM usage_history WHERE ts >= ? ORDER BY ts", (batas,)
        ):
            pakai.setdefault(r["username"], []).append(r)
        total_snap = conn.execute(
            "SELECT COUNT(DISTINCT ts) FROM usage_history WHERE ts >= ?", (batas,)
        ).fetchone()[0]
        dikenal = {
            (r["pon"], r["onu_id"]): r["pppoe_username"]
            for r in conn.execute(
                "SELECT pon, onu_id, pppoe_username, MAX(ts) FROM onu_history "
                "WHERE pppoe_username IS NOT NULL AND pppoe_username != '' "
                "GROUP BY pon, onu_id"
            )
        }
    finally:
        conn.close()

    kontak = {}
    with db() as bconn:
        for r in bconn.execute("SELECT username, nama, alamat, no_hp FROM pelanggan"):
            kontak[r["username"]] = dict(r)

    identitas = [(o, o.pppoe_username or dikenal.get((o.pon, o.onu_id))) for o in data.onu_list]
    punya_onu_aktif = {u for o, u in identitas if u and o.online}

    hasil = []
    anonim = 0
    lama = 0
    for o, username in identitas:
        if not username:
            anonim += 1
            continue
        if not o.online and username in punya_onu_aktif:
            lama += 1   # ONU lama yang sudah diganti: pelanggannya aktif lewat ONU lain
            continue
        n = _nilai_kesehatan_v2(
            o, username, sinyal.get((o.pon, o.onu_id), []), pakai.get(username, []), total_snap
        )
        k = kontak.get(username, {})
        n.update({
            "username": username, "nama": k.get("nama") or username,
            "alamat": k.get("alamat"), "no_hp": k.get("no_hp"),
            "pon": o.pon, "onu_id": o.onu_id, "online": o.online,
            "olt_rx_dbm": o.olt_rx_dbm, "onu_rx_dbm": o.onu_rx_dbm, "onu_tx_dbm": o.onu_tx_dbm,
            "suhu_c": o.temperature_c if o.online else None,
            "voltage_v": o.voltage_v if o.online else None,
            "last_event": _bersih_event(o.last_event),
            "last_event_time": _bersih_event(o.last_event_time),
        })
        hasil.append(n)

    hasil.sort(key=lambda x: (-x["skor"], x["nama"].lower()))
    hitung = lambda lb: sum(1 for x in hasil if x["label"] == lb)
    return {
        "jam": jam, "snapshot": total_snap,
        "ringkasan": {"total": len(hasil), "bermasalah": hitung("BERMASALAH"),
                      "pantau": hitung("PANTAU"), "sehat": hitung("SEHAT"),
                      "anonim_diabaikan": anonim, "onu_lama_diabaikan": lama},
        "pelanggan": hasil,
    }

def _nilai_kesehatan_v2(o, username, sinyal_rows, pakai_rows, total_snap):
    """Beri nilai kesehatan satu pelanggan dari kondisi sekarang + riwayat
    (dipakai /api/kesehatan-jaringan)."""
    skor = 0
    alasan = []
    saran = []
    redaman_kritis = False
    redaman_agak = False
    saran_putus = False

    # Event terakhir dari OLT, dianggap "baru" kalau terjadi dalam 24 jam terakhir
    ev = (_bersih_event(o.last_event) or "").lower()
    ev_waktu = _bersih_event(o.last_event_time)
    ev_baru = False
    if ev and ev_waktu:
        try:
            ev_baru = datetime.strptime(ev_waktu, "%Y-%m-%d %H:%M:%S") >= datetime.now() - timedelta(hours=24)
        except ValueError:
            ev_baru = False

    # --- 1. Kondisi sekarang ---
    if not o.online:
        skor += 3
        alasan.append("ONU offline")
        if "dying" in ev or "power" in ev:
            saran.append("Kemungkinan listrik atau adaptor pelanggan mati. Hubungi pelanggan, cek listrik dan adaptor ONT.")
        elif "los" in ev:
            saran.append("Sinyal hilang (LOS): cek kabel drop putus, konektor lepas, atau ONT tercabut.")
        else:
            saran.append("ONU tidak terbaca di OLT: cek listrik ONT, lalu kabel fiber ke pelanggan.")
    else:
        for nama, nilai in (("OLT RX", o.olt_rx_dbm), ("ONU RX", o.onu_rx_dbm)):
            if nilai is None:
                continue
            st = classify_rx_power(nilai)
            if st == "CRITICAL":
                skor += 3
                redaman_kritis = True
                alasan.append(f"Redaman {nama} {nilai:.1f} dBm (kritis)")
            elif st == "WARNING":
                skor += 1
                redaman_agak = True
                alasan.append(f"Redaman {nama} {nilai:.1f} dBm (mendekati batas)")
        if redaman_kritis:
            saran.append("Redaman kritis, perlu dikunjungi: bersihkan dan cek konektor, periksa kabel drop yang tertekuk atau terjepit.")
        elif redaman_agak:
            saran.append("Redaman agak tinggi tapi masih bekerja: tidak mendesak, bersihkan konektor saat berkunjung berikutnya.")

    # --- 2. Kestabilan sinyal (selisih persentil 5-95, kebal terhadap satu titik nyasar) ---
    nilai_olt = [
        r["olt_rx_dbm"] for r in sinyal_rows
        if r["olt_rx_dbm"] is not None and -45.0 < r["olt_rx_dbm"] < -5.0
    ]
    sinyal_min = sinyal_max = sinyal_rata = None
    if nilai_olt:
        sinyal_min, sinyal_max = min(nilai_olt), max(nilai_olt)
        sinyal_rata = sum(nilai_olt) / len(nilai_olt)
        if len(nilai_olt) >= 12:
            urut = sorted(nilai_olt)
            n = len(urut)
            sebaran = urut[int(n * 0.95) - 1] - urut[int(n * 0.05)]
            if sebaran >= 2.0:
                skor += 2 if sebaran >= 4.0 else 1
                alasan.append(f"Sinyal naik-turun {sebaran:.1f} dB")
                saran.append("Sinyal tidak stabil: curigai konektor longgar atau kabel yang bergoyang.")

    # --- 3. Reconnect PPPoE (uptime yang tiba-tiba turun) ---
    uptimes = [r["uptime_seconds"] for r in pakai_rows if r["uptime_seconds"] is not None]
    reconnect = sum(1 for a, b in zip(uptimes, uptimes[1:]) if b < a)
    if reconnect >= 5:
        skor += 3
    elif reconnect >= 2:
        skor += 1
    if reconnect >= 2:
        alasan.append(f"Reconnect {reconnect}x")
        if not redaman_kritis:
            if ev_baru and "dying" in ev:
                saran.append(f"ONT kehilangan listrik pada {ev_waktu} (dying-gasp): cek adaptor, stop kontak, dan kabel adaptor yang longgar.")
            else:
                saran.append("Sinyal fiber bagus tapi sering reconnect: cek adaptor ONT, kabel LAN, atau router pelanggan.")
            saran_putus = True

    # --- 4. Ketersediaan ---
    tersedia = None
    if username and pakai_rows and total_snap:
        tersedia = min(100.0, len(pakai_rows) * 100.0 / total_snap)
        if tersedia < 90:
            skor += 3
            alasan.append(f"Tersedia hanya {tersedia:.0f}%")
        elif tersedia < 97:
            skor += 1
            alasan.append(f"Tersedia {tersedia:.0f}%")
        if tersedia < 97 and not saran_putus and not redaman_kritis:
            if ev_baru and "dying" in ev:
                saran.append(f"Sering mati: ONT kehilangan listrik pada {ev_waktu} (dying-gasp). Cek adaptor, stop kontak, dan kabel adaptor yang longgar.")
            else:
                saran.append("Sering terputus: cek listrik pelanggan (adaptor dan stop kontak), kabel fiber, dan konektor.")
            saran_putus = True

    # --- 5. Hardware ONT ---
    if o.online and o.hardware_status == "PERLU_CEK":
        skor += 2
        alasan.extend(o.hardware_notes or ["Hardware ONT perlu dicek"])
        saran.append("Perangkat ONT atau adaptor mulai bermasalah: jadwalkan pengecekan atau penggantian.")

    # --- 6. ONU hidup tapi PPPoE tidak aktif ---
    if o.online and not o.pppoe_username:
        skor += 2
        alasan.append("ONU online tapi tidak ada PPPoE aktif")
        saran.append("Cek pengaturan PPPoE di router pelanggan (username dan password), atau apakah pelanggan sedang diisolir.")

    label = "BERMASALAH" if skor >= 3 else ("PANTAU" if skor >= 1 else "SEHAT")
    return {
        "label": label, "skor": skor, "alasan": alasan, "saran": saran,
        "reconnect": reconnect, "event_24j": ev_baru,
        "tersedia_persen": None if tersedia is None else round(tersedia, 1),
        "sinyal_min": sinyal_min, "sinyal_max": sinyal_max,
        "sinyal_rata": None if sinyal_rata is None else round(sinyal_rata, 2),
        "grafik": nilai_olt[::max(1, len(nilai_olt) // 48)][:48],
    }
@app.get("/api/riwayat-putus/{username}")
def get_riwayat_putus(username: str, jam: int = 24):
    """Riwayat putus-sambung satu pelanggan dari catatan 5 menit.
    'kembali' akurat (dihitung dari uptime sesi). 'mulai' diperkirakan:
    paling lambat selisih satu interval catatan (5 menit)."""
    jam = max(1, min(jam, 168))
    sekarang = datetime.now()
    batas = (sekarang - timedelta(hours=jam)).isoformat(timespec="seconds")

    with db("riwayat", polos=True) as conn:
        semua_ts = [
            r[0] for r in conn.execute(
                "SELECT DISTINCT ts FROM usage_history WHERE ts >= ? ORDER BY ts", (batas,)
            )
        ]
        hadir = {
            r[0]: r[1] for r in conn.execute(
                "SELECT ts, uptime_seconds FROM usage_history WHERE username = ? AND ts >= ?",
                (username, batas),
            )
        }

    def _waktu(teks):
        return datetime.fromisoformat(teks)

    kejadian = []
    prev_ts = None
    prev_uptime = None
    hilang = False

    for ts in semua_ts:
        if ts in hadir:
            up = hadir[ts]
            kembali = _waktu(ts)
            if up is not None:
                mulai_sesi = kembali - timedelta(seconds=up)
                if prev_ts is None or mulai_sesi > _waktu(prev_ts):
                    kembali = mulai_sesi
            if hilang:
                mulai = _waktu(prev_ts) if prev_ts else None
                durasi = round((kembali - mulai).total_seconds() / 60) if mulai else None
                kejadian.append({
                    "jenis": "putus",
                    "mulai": mulai.strftime("%Y-%m-%d %H:%M:%S") if mulai else None,
                    "kembali": kembali.strftime("%Y-%m-%d %H:%M:%S"),
                    "durasi_menit": durasi, "berlangsung": False,
                })
                hilang = False
            elif prev_uptime is not None and up is not None and up < prev_uptime:
                kejadian.append({
                    "jenis": "putus_singkat", "mulai": None,
                    "kembali": kembali.strftime("%Y-%m-%d %H:%M:%S"),
                    "durasi_menit": None, "berlangsung": False,
                })
            prev_ts = ts
            prev_uptime = up
        else:
            hilang = True

    if hilang:
        mulai = _waktu(prev_ts) if prev_ts else None
        kejadian.append({
            "jenis": "putus",
            "mulai": mulai.strftime("%Y-%m-%d %H:%M:%S") if mulai else None,
            "kembali": None,
            "durasi_menit": round((sekarang - mulai).total_seconds() / 60) if mulai else None,
            "berlangsung": True,
        })

    kejadian.sort(key=lambda k: k["kembali"] or "9999", reverse=True)
    total = sum(k["durasi_menit"] or 0 for k in kejadian if k["jenis"] == "putus")
    return {"username": username, "jam": jam, "total_putus_menit": total, "kejadian": kejadian}
_putus_aktif: dict = {}      # username -> {"mulai": datetime, "alert": bool, "awal": bool}
_putus_siap = False          # False sampai siklus pertama selesai
_pernah_aktif: set = set()   # pelanggan yang pernah terlihat aktif
_peta_onu: dict = {}         # username -> (pon, onu_id) terakhir diketahui


def _siapkan_putus() -> None:
    """Muat data awal dari riwayat supaya pemantauan tidak mulai dari nol."""
    with db("riwayat", polos=True) as conn:
        for (u,) in conn.execute("SELECT DISTINCT username FROM usage_history"):
            _pernah_aktif.add(u)
        for pon, onu_id, u, _t in conn.execute(
            "SELECT pon, onu_id, pppoe_username, MAX(ts) AS t FROM onu_history "
            "WHERE pppoe_username IS NOT NULL AND pppoe_username != '' "
            "GROUP BY pon, onu_id ORDER BY t"
        ):
            _peta_onu[u] = (pon, onu_id)


def _data_pelanggan() -> dict:
    with db() as conn:
        return {
            r["username"]: dict(r)
            for r in conn.execute(f"SELECT username, nama, alamat, no_hp, lokasi FROM pelanggan p WHERE status = 'aktif' AND {_SQL_DIPANTAU}")
        }


def _dugaan_putus(username, onu_by_key, mulai):
    """Kembalikan (teks dugaan, kategori, 'PON x / ONU y')."""
    key = _peta_onu.get(username)
    o = onu_by_key.get(key) if key else None
    if o is None:
        return "ONU belum teridentifikasi, cek manual", "tak_tahu", "-"
    lokasi = f"PON {o.pon} / ONU {o.onu_id}"
    if o.online:
        return ("ONU masih hidup tapi PPPoE tidak aktif: cek router, kabel LAN pelanggan, "
                "atau status isolir"), "pppoe", lokasi
    ev = (o.last_event or "").strip().strip('"').lower()
    ev_waktu = (o.last_event_time or "").strip().strip('"')
    relevan = False
    try:
        relevan = datetime.strptime(ev_waktu, "%Y-%m-%d %H:%M:%S") >= mulai - timedelta(minutes=15)
    except ValueError:
        pass
    if relevan and "dying" in ev:
        return (f"ONU offline, dying-gasp pukul {ev_waktu[11:16]}: dugaan listrik atau "
                "adaptor pelanggan mati"), "dying", lokasi
    if relevan and "los" in ev:
        return (f"ONU offline, LOS pukul {ev_waktu[11:16]}: dugaan kabel fiber putus atau "
                "konektor lepas"), "los", lokasi
    return "ONU offline: cek listrik ONT, lalu kabel fiber", "offline", lokasi


_ALASAN_PPP = [
    ("peer is not responding", "ONU tidak menjawab MikroTik (ONU mati/hang, listrik padam, atau jalur fiber terganggu)"),
    ("hungup", "ONU sendiri yang memutus (restart, dial ulang, atau kabel LAN/WAN dicabut)"),
    ("hung up", "ONU sendiri yang memutus (restart, dial ulang, atau kabel LAN/WAN dicabut)"),
    ("user request", "ONU sendiri yang memutus (restart atau dial ulang)"),
    ("session timeout", "batas waktu sesi habis (pengaturan session-timeout MikroTik)"),
    ("admin", "diputus dari MikroTik (admin, isolir, atau ubah profil)"),
    ("no response", "ONU tidak menjawab MikroTik"),
]


def _alasan_putus_mikrotik(username: str, mulai: datetime, sekarang: datetime) -> Optional[str]:
    """Alasan putus menurut log PPPoE MikroTik (sudah tersimpan di tabel event) di sekitar waktu putus."""
    try:
        with db("riwayat", polos=True) as conn:
            r = conn.execute(
                "SELECT detail FROM event WHERE kategori='pppoe' AND pelanggan=? AND judul='PPPoE terputus' "
                "AND waktu BETWEEN ? AND ? ORDER BY waktu DESC LIMIT 1",
                (username, (mulai - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S"),
                 sekarang.strftime("%Y-%m-%d %H:%M:%S"))).fetchone()
    except sqlite3.Error:
        return None
    if not r:
        return None
    pesan = re.sub(r"\s*\[[^\]]*\]$", "", r[0] or "")
    rendah = pesan.lower()
    for kunci, arti in _ALASAN_PPP:
        if kunci in rendah:
            return arti
    m = re.search(r"terminating\.*\s*-\s*(.+)$", pesan)
    return m.group(1).strip() if m else None


def _jam_senyap(waktu: datetime) -> bool:
    m = re.fullmatch(r"\s*(\d{1,2})\s*-\s*(\d{1,2})\s*", str(CONFIG.get("PUTUS_SENYAP_MALAM") or ""))
    if not m:
        return False
    a, b, h = int(m.group(1)) % 24, int(m.group(2)) % 24, waktu.hour
    return (a <= h < b) if a < b else (h >= a or h < b)


_listrik_malam: list = []    # (username, mulai) listrik ONU mati di jam senyap, untuk laporan harian


def _ringkasan_listrik_malam(data: Optional[dict] = None) -> list[str]:
    if not _listrik_malam:
        return []
    data = data if data is not None else _data_pelanggan()
    baris = [f"🔌 <b>Listrik ONU mati di jam malam ({len(_listrik_malam)})</b> — tidak dikabarkan satu per satu:"]
    for u, mulai in _listrik_malam[:10]:
        baris.append(f"- {_esc(data.get(u, {}).get('nama') or u)} ±{mulai.strftime('%H:%M')}")
    if len(_listrik_malam) > 10:
        baris.append(f"… dan {len(_listrik_malam) - 10} lainnya")
    return baris


def _daftar_nama(users, data, batas=15):
    nama = [_esc(data.get(u, {}).get("nama") or u) for u in users[:batas]]
    sisa = len(users) - len(nama)
    return "\n".join(f"• {n}" for n in nama) + (f"\n… dan {sisa} lainnya" if sisa > 0 else "")


def _pesan_massal(users, data, onu_by_key, sekarang, tunggu):
    kategori = {}
    pon = {}
    for u in users:
        mulai_u = _putus_aktif.get(u, {}).get("mulai", sekarang)
        _teks, kat, lokasi = _dugaan_putus(u, onu_by_key, mulai_u)
        kategori[kat] = kategori.get(kat, 0) + 1
        if lokasi != "-":
            p = lokasi.split(" / ")[0]
            pon[p] = pon.get(p, 0) + 1
    utama = max(kategori, key=kategori.get)
    dugaan = {
        "dying": "banyak ONT kehilangan listrik: kemungkinan listrik area padam",
        "los": "banyak sinyal fiber hilang (LOS): kemungkinan kabel feeder atau splitter putus",
        "pppoe": "ONU masih hidup tapi PPPoE tidak aktif serentak: cek MikroTik atau PPPoE server",
        "offline": "banyak ONU offline: cek listrik area dan jalur fiber",
    }.get(utama, "penyebab belum bisa dipastikan, cek manual")
    pon_txt = ", ".join(f"{p} ({n})" for p, n in sorted(pon.items())) or "-"
    return (
        f"🔴 <b>GANGGUAN MASSAL</b>\n"
        f"{len(users)} pelanggan putus lebih dari {tunggu} menit:\n"
        f"{_daftar_nama(users, data)}\n\n"
        f"Dugaan: {dugaan}\nPON terdampak: {pon_txt}\n"
        f"Waktu: {sekarang.strftime('%H:%M')}"
    )


# --- Detektor "satu ONU, dua sesi PPPoE" ---
# Dua WAN PPPoE di satu ONU (mis. sisa dari OLT + dari web ONU) saling tendang sesi: IP berganti-ganti, game putus;
# bila akunnya berbeda, satu ONU login sebagai dua pelanggan. Sesi dikelompokkan per ONU asal: lewat tabel MAC OLT
# (semua MAC di belakang ONU), atau, tanpa OLT (mis. W2), MAC yang hanya beda di byte terakhir (WAN satu perangkat).
_ganda_hitung: dict[str, int] = {}
_ganda_dikabari: dict[str, str] = {}
_GANDA_PUTARAN = 2          # harus terlihat 2 putaran berturut-turut (sesi lama yang sedang tutup tidak dihitung)


def _kelompok_sesi_ganda(pppoe_users, onu_list) -> list[dict]:
    onu_by_key = {(o.pon, o.onu_id): o for o in onu_list}
    sesi = [u for u in pppoe_users if u.caller_id and u.caller_id != "-"]
    grup: dict = {}
    sisa = []
    for u in sesi:
        k = _MAC_ONU.get(u.caller_id.upper())
        if k:
            grup.setdefault(("onu",) + tuple(k), []).append(u)
        else:
            sisa.append(u)
    # Tanpa OLT: MAC yang sama 5 byte pertamanya dan beda byte terakhir <= 4 dianggap satu perangkat.
    sisa.sort(key=lambda u: _mac_int(u.caller_id) or 0)
    for u in sisa:
        m = _mac_int(u.caller_id)
        cocok = next((key for key, isi in grup.items() if key[0] == "mac" and m is not None
                      and any((_mac_int(x.caller_id) or -99) >> 8 == m >> 8 and abs((_mac_int(x.caller_id) or 0) - m) <= 4
                              for x in isi)), None)
        grup.setdefault(cocok or ("mac", u.caller_id.upper()), []).append(u)
    hasil = []
    for key, isi in grup.items():
        if len(isi) < 2:
            continue
        o = onu_by_key.get((key[1], key[2])) if key[0] == "onu" else None
        nama_onu = (f"PON {key[1]} ONU {key[2]}" + (f" ({o.serial_number})" if o and o.serial_number else "")) if key[0] == "onu" \
            else f"perangkat MAC {key[1]}"
        hasil.append({"kunci": "|".join(map(str, key)), "onu": nama_onu,
                      "akun": sorted({u.username for u in isi}), "sesi": len(isi),
                      "detail": [(u.username, u.caller_id, u.ip_address, u.uptime) for u in isi]})
    # Satu akun login dari dua perangkat berbeda (only-one tidak aktif di profil PPP).
    per_akun: dict = {}
    for u in sesi:
        per_akun.setdefault(u.username, []).append(u)
    for akun, isi in per_akun.items():
        perangkat = {x.caller_id.upper() for x in isi}
        if len(isi) >= 2 and len(perangkat) >= 2 and not any(akun in h["akun"] and h["sesi"] == len(isi) for h in hasil):
            hasil.append({"kunci": f"akun|{akun}", "onu": f"akun {akun}", "akun": [akun], "sesi": len(isi),
                          "detail": [(x.username, x.caller_id, x.ip_address, x.uptime) for x in isi], "dua_perangkat": True})
    return hasil


def proses_pppoe_ganda(pppoe_users, mikrotik_error, onu_list) -> None:
    if mikrotik_error is not None:
        return
    temuan = {h["kunci"]: h for h in _kelompok_sesi_ganda(pppoe_users, onu_list)}
    for k in list(_ganda_hitung):
        if k not in temuan:
            _ganda_hitung.pop(k, None)
            teks = _ganda_dikabari.pop(k, None)
            if teks:
                send_telegram_message(f"✅ <b>Sesi PPPoE ganda sudah beres</b>\n{_esc(teks)}")
    for k, h in temuan.items():
        _ganda_hitung[k] = _ganda_hitung.get(k, 0) + 1
        ringkas = f"{h['onu']}: {', '.join(h['akun'])}"
        if _ganda_hitung[k] < _GANDA_PUTARAN or _ganda_dikabari.get(k) == ringkas:
            continue
        _ganda_dikabari[k] = ringkas
        rinci = "\n".join(f"• {_esc(a)} · MAC {_esc(m)} · IP {_esc(ip)} · {_esc(up)}" for a, m, ip, up in h["detail"])
        if h.get("dua_perangkat"):
            judul = f"Akun {_esc(h['akun'][0])} login dari {h['sesi']} perangkat sekaligus"
            saran = "Kemungkinan akun dipakai di dua ONU/router. Aktifkan only-one di profil PPP atau cek perangkatnya."
        elif len(h["akun"]) > 1:
            judul = f"{_esc(h['onu'])} login dengan {len(h['akun'])} akun berbeda"
            saran = ("Kemungkinan sisa PPPoE akun lama dari OLT atau dari web ONU. Hapus WAN yang bukan milik pelanggan ini "
                     "(Diagnosa → WAN, atau bersihkan PPPoE di OLT).")
        else:
            judul = f"{_esc(h['onu'])} punya {h['sesi']} sesi PPPoE akun yang sama"
            saran = "Dua WAN PPPoE (mis. dari OLT dan dari web ONU) saling tendang: IP berganti-ganti, game putus. Sisakan satu WAN."
        send_telegram_message(f"⚠️ <b>{judul}</b>\n{rinci}\n{saran}")
        catat_aktivitas("sistem", "pppoe_ganda", f"{h['onu']}: {', '.join(h['akun'])} ({h['sesi']} sesi)")


def proses_putus_pelanggan(pppoe_users, mikrotik_error, onu_list, sekarang=None) -> None:
    """Peringatan putus dengan masa tunggu. Putus yang pulih sebelum masa tunggu
    habis tidak dikirim (tetap tercatat di riwayat). Kembali konek dikabarkan
    hanya kalau peringatan putusnya sudah terkirim."""
    global _putus_siap
    if mikrotik_error is not None:
        return  # data MikroTik tidak bisa dipercaya: jangan anggap semua pelanggan putus
    sekarang = sekarang or datetime.now()
    tunggu = CONFIG["PUTUS_TUNGGU_MENIT"]
    massal_min = CONFIG["PUTUS_MASSAL_MIN"]

    if not _putus_siap:
        _siapkan_putus()
    aktif = {u.username: u for u in pppoe_users}
    _pernah_aktif.update(aktif)
    for o in onu_list:
        if o.pppoe_username:
            _peta_onu[o.pppoe_username] = (o.pon, o.onu_id)
    onu_by_key = {(o.pon, o.onu_id): o for o in onu_list}

    data = _data_pelanggan()
    # Pelanggan lokasi yang MikroTik-nya sedang tak terbaca: datanya tidak bisa dipercaya, jangan dianggap putus.
    tak_terbaca = _lokasi_tak_terbaca()
    dipantau = {u for u in data if u in _pernah_aktif and (data[u].get("lokasi") or 1) not in tak_terbaca}
    putus_sekarang = [u for u in sorted(dipantau) if u not in aktif]

    # Siklus pertama setelah program dinyalakan: catat saja, satu pesan ringkasan
    if not _putus_siap:
        for u in putus_sekarang:
            _putus_aktif[u] = {"mulai": sekarang, "alert": True, "awal": True}
        if putus_sekarang:
            send_telegram_message(
                f"ℹ️ <b>Pemantauan dimulai</b>\n{len(putus_sekarang)} pelanggan sedang tidak terhubung:\n"
                f"{_daftar_nama(putus_sekarang, data)}"
            )
        _putus_siap = True
        return

    # Putus baru
    for u in putus_sekarang:
        if u not in _putus_aktif:
            _putus_aktif[u] = {"mulai": sekarang, "alert": False, "awal": False}

    # Kembali konek
    kembali = []
    for u in list(_putus_aktif):
        if u in aktif or u not in dipantau:
            st = _putus_aktif.pop(u)
            if st["alert"] is True and u in aktif:
                up = aktif[u].uptime_seconds
                waktu = sekarang - timedelta(seconds=up) if up is not None else sekarang
                kembali.append((u, st, max(waktu, st["mulai"])))
    if len(kembali) >= massal_min:
        send_telegram_message(
            f"✅ <b>KEMBALI MASSAL</b>\n{len(kembali)} pelanggan terhubung lagi:\n"
            f"{_daftar_nama([k[0] for k in kembali], data)}\nWaktu: {sekarang.strftime('%H:%M')}"
        )
    else:
        for u, st, waktu in kembali:
            d = data.get(u, {})
            lama = round((waktu - st["mulai"]).total_seconds() / 60)
            awal = "sebelum pemantauan dimulai ulang" if st["awal"] else f"±{st['mulai'].strftime('%H:%M')}"
            send_telegram_message(
                f"✅ <b>KEMBALI</b>\n{_esc(d.get('nama') or u)} ({_esc(u)})\n"
                f"Putus: {awal} → kembali {waktu.strftime('%H:%M')}"
                + ("" if st["awal"] else f" (±{lama} menit)"),
                senyap=st.get("jenis") == "dying",
            )

    # Peringatan putus yang masa tunggunya habis
    belum = [u for u, st in _putus_aktif.items() if not st["alert"]]
    jatuh = [
        u for u in belum
        if sekarang - _putus_aktif[u]["mulai"] >= timedelta(minutes=tunggu)
    ]
    if jatuh:
        if len(belum) >= massal_min:
            send_telegram_message(_pesan_massal(belum, data, onu_by_key, sekarang, tunggu))
            for u in belum:
                _putus_aktif[u]["alert"] = True
            logger.warning(f"Alert GANGGUAN MASSAL terkirim ({len(belum)} pelanggan)")
        else:
            for u in jatuh:
                d = data.get(u, {})
                st = _putus_aktif[u]
                mulai = st["mulai"]
                dugaan, kat, lokasi = _dugaan_putus(u, onu_by_key, mulai)
                st["jenis"] = kat
                if kat == "dying" and _jam_senyap(mulai):
                    # ONU dimatikan/listrik rumah padam di malam hari: masuk laporan pagi saja.
                    st["alert"] = "senyap"
                    _listrik_malam.append((u, mulai))
                    continue
                alasan = _alasan_putus_mikrotik(u, mulai, sekarang)
                durasi = round((sekarang - mulai).total_seconds() / 60)
                if kat == "dying":
                    judul = (f"🔌 <b>Listrik ONU mati</b> (sudah {durasi} menit)\n"
                             "<i>Biasanya ONU dicabut/dimatikan pelanggan atau listrik rumah padam, "
                             "bukan gangguan jaringan.</i>")
                else:
                    judul = f"🔴 <b>PUTUS lebih dari {tunggu} menit</b>"
                send_telegram_message(
                    f"{judul}\n"
                    f"{_esc(d.get('nama') or u)} ({_esc(u)})\n"
                    f"Mulai ±{mulai.strftime('%H:%M')} (sudah {durasi} menit)\n"
                    f"Dugaan: {dugaan}\n"
                    + (f"Log MikroTik: {_esc(alasan)}\n" if alasan else "")
                    + f"Alamat: {_esc(d.get('alamat') or '-')}\nHP: {_esc(d.get('no_hp') or '-')}\n"
                    f"{lokasi}",
                    senyap=kat == "dying",
                )
                st["alert"] = True
                logger.warning(f"Alert PUTUS terkirim untuk {u}")
def proses_lengkapi_tagihan(sekarang=None) -> None:
    """Sekali sehari: bila tagihan bulan berjalan sudah dibuat, lengkapi untuk pelanggan aktif yang belum punya
    (mis. ditambahkan atau diaktifkan lagi setelah tagihan bulanan dibuat). Tidak pernah menimpa tagihan yang ada;
    pelanggan gratis/berhenti tidak ditagih."""
    sekarang = sekarang or datetime.now()
    if sekarang.hour < CONFIG["TAGIHAN_JAM"]:
        return
    hari, periode = sekarang.strftime("%Y-%m-%d"), sekarang.strftime("%Y-%m")
    with db() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS otomasi_log (tanggal TEXT NOT NULL, jenis TEXT NOT NULL, "
                     "PRIMARY KEY (tanggal, jenis))")
        if conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='lengkapi'", (hari,)).fetchone():
            return
        ada = conn.execute("SELECT COUNT(*) FROM tagihan WHERE periode = ?", (periode,)).fetchone()[0]
        conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?, 'lengkapi')", (hari,))
        conn.commit()
    if not ada:
        return          # tagihan bulan ini belum dibuat sama sekali: urusan proses_tagihan_harian
    hasil = buat_tagihan(periode)
    if hasil["baru"]:
        catat_aktivitas("sistem", "tagihan_buat", f"otomatis melengkapi periode {periode}: {hasil['baru']} pelanggan")


def proses_tagihan_harian(sekarang=None) -> None:
    """Dipanggil tiap siklus pemantauan, tapi hanya bekerja di hari yang perlu
    dan sekali per hari (dicatat di tabel otomasi_log, jadi aman kalau program
    dinyalakan ulang):
    1. Hari terakhir bulan: buat tagihan bulan depan lalu kabari lewat Telegram.
       (Kalau terlewat, tanggal 1-3 dibuatkan tagihan bulan berjalan.)
    2. Pada tanggal di TAGIHAN_PENGINGAT_HARI: kirim daftar yang belum bayar."""
    sekarang = sekarang or datetime.now()
    if sekarang.hour < CONFIG["TAGIHAN_JAM"]:
        return
    akhir_bulan = (sekarang + timedelta(days=1)).day == 1
    if not (akhir_bulan or sekarang.day <= 3 or sekarang.day in CONFIG["TAGIHAN_PENGINGAT_HARI"]):
        return

    hari = sekarang.strftime("%Y-%m-%d")
    periode_ini = sekarang.strftime("%Y-%m")
    periode_depan = (sekarang.replace(day=1) + timedelta(days=32)).strftime("%Y-%m")
    jatuh_tempo = int(CONFIG["JATUH_TEMPO_TANGGAL"])

    with db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS otomasi_log ("
            "tanggal TEXT NOT NULL, jenis TEXT NOT NULL, PRIMARY KEY (tanggal, jenis))"
        )
        conn.commit()
        _tagihan_otomatis_buat(conn, sekarang, hari, periode_ini, periode_depan, jatuh_tempo, akhir_bulan)   # 1
        _tagihan_otomatis_ingatkan(conn, sekarang, hari, periode_ini, jatuh_tempo)                           # 2


def _otomasi_sudah(conn, hari: str, jenis: str) -> bool:
    """Pekerjaan otomatis `jenis` sudah dikerjakan pada `hari` (tabel otomasi_log)."""
    return conn.execute(
        "SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis=?", (hari, jenis)
    ).fetchone() is not None


def _otomasi_tandai(conn, hari: str, jenis: str) -> None:
    conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?,?)", (hari, jenis))
    conn.commit()


def _periode_tagihan_otomatis(conn, sekarang: datetime, akhir_bulan: bool, periode_ini: str,
                              periode_depan: str) -> tuple[Optional[str], bool]:
    """1. Periode yang perlu dibuat hari ini: bulan depan di hari terakhir bulan; bulan berjalan pada tanggal 1-3 bila
    belum ada satu pun tagihannya (terlambat). Selain itu None."""
    periode_buat, terlambat = None, False
    if akhir_bulan:
        periode_buat = periode_depan
    elif sekarang.day <= 3:
        ada = conn.execute(
            "SELECT COUNT(*) FROM tagihan WHERE periode=?", (periode_ini,)
        ).fetchone()[0]
        if ada == 0:
            periode_buat, terlambat = periode_ini, True
    return periode_buat, terlambat


def _tagihan_otomatis_buat(conn, sekarang: datetime, hari: str, periode_ini: str, periode_depan: str,
                           jatuh_tempo: int, akhir_bulan: bool) -> None:
    """1. Buat tagihan (sekali per hari), catat aktivitas, dan kabarkan ringkasannya ke Telegram."""
    periode_buat, terlambat = _periode_tagihan_otomatis(conn, sekarang, akhir_bulan, periode_ini, periode_depan)
    if periode_buat and not _otomasi_sudah(conn, hari, "buat"):
        hasil = buat_tagihan(periode_buat)
        catat_aktivitas("sistem", "tagihan_buat",
                        f"otomatis periode {periode_buat}: {hasil['baru']} baru, {hasil['sudah_ada']} sudah ada")
        _kabar_tagihan_dibuat(conn, periode_buat, hasil, terlambat, jatuh_tempo)
        _otomasi_tandai(conn, hari, "buat")
        logger.warning(f"Tagihan {periode_buat} dibuat otomatis: {hasil}")


def _kabar_tagihan_dibuat(conn, periode_buat: str, hasil: dict, terlambat: bool, jatuh_tempo: int) -> None:
    """1. Pesan "Tagihan <bulan> dibuat/diperbarui/sudah siap" + catatan yang perlu ditindaklanjuti pengurus."""
    jumlah, total = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(jumlah),0) FROM tagihan WHERE periode=?",
        (periode_buat,),
    ).fetchone()
    tanpa_hp = conn.execute(
        "SELECT COUNT(*) FROM tagihan t JOIN pelanggan p ON p.username=t.username "
        "WHERE t.periode=? AND (p.no_hp IS NULL OR p.no_hp='')",
        (periode_buat,),
    ).fetchone()[0]
    catatan = []
    if hasil.get("tanpa_paket"):
        catatan.append(f"{hasil['tanpa_paket']} pelanggan belum punya paket (tidak ditagih)")
    if tanpa_hp:
        catatan.append(f"{tanpa_hp} pelanggan belum punya nomor HP")
    if hasil.get("menunggu_pertama"):
        catatan.append(f"{hasil['menunggu_pertama']} pelanggan baru: tagihan bulan pertama belum dibuat "
                       "(Penagihan → Buat tagihan pertama)")
    if hasil["sudah_ada"] == 0:
        status = "dibuat (terlambat)" if terlambat else "dibuat"
    elif hasil["baru"] > 0:
        status = f"diperbarui (+{hasil['baru']} tagihan baru)"
    else:
        status = "sudah siap"
    send_telegram_message(
        f"🧾 <b>Tagihan {_nama_periode(periode_buat)} {status}</b>\n"
        f"{jumlah} tagihan, total {_rp(total)}\n"
        f"Jatuh tempo tanggal {jatuh_tempo}\n"
        + ("\n".join(f"• {c}" for c in catatan) + "\n" if catatan else "")
        + "Saatnya kirim pemberitahuan: dashboard → Penagihan → Ingatkan WA."
    )


def _judul_jatuh_tempo(selisih: int) -> str:
    """2. Judul pengingat menurut sisa hari ke jatuh tempo (negatif = sudah lewat)."""
    if selisih > 0:
        return f"⏰ <b>Jatuh tempo {selisih} hari lagi</b>"
    if selisih == 0:
        return "⏰ <b>Hari ini jatuh tempo</b>"
    return f"⚠️ <b>Lewat jatuh tempo {-selisih} hari</b>"


def _tagihan_otomatis_ingatkan(conn, sekarang: datetime, hari: str, periode_ini: str, jatuh_tempo: int) -> None:
    """2. Pada tanggal di TAGIHAN_PENGINGAT_HARI (sekali per hari): daftar yang belum bayar untuk pengurus, atau kabar
    "semua lunas" bila sudah lewat jatuh tempo dan tidak ada yang tersisa."""
    if sekarang.day in CONFIG["TAGIHAN_PENGINGAT_HARI"] and not _otomasi_sudah(conn, hari, "ingatkan"):
        rows = conn.execute(
            "SELECT p.nama, p.username, t.jumlah FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username "
            "WHERE t.periode=? AND t.status='belum' ORDER BY p.nama COLLATE NOCASE",
            (periode_ini,),
        ).fetchall()
        selisih = jatuh_tempo - sekarang.day
        if rows:
            judul = _judul_jatuh_tempo(selisih)
            total = sum(r["jumlah"] for r in rows)
            nama = [f"• {_esc(r['nama'] or r['username'])} ({_rp(r['jumlah'])})" for r in rows[:15]]
            sisa = len(rows) - len(nama)
            send_telegram_message(
                f"{judul}\nTagihan {_nama_periode(periode_ini)}: {len(rows)} belum bayar, "
                f"total {_rp(total)}\n" + "\n".join(nama)
                + (f"\n… dan {sisa} lainnya" if sisa > 0 else "")
                + "\nBuka dashboard → Penagihan untuk kirim pengingat WhatsApp."
            )
        elif sekarang.day >= jatuh_tempo:
            send_telegram_message(f"✅ Semua tagihan {_nama_periode(periode_ini)} sudah lunas.")
        _otomasi_tandai(conn, hari, "ingatkan")
def _siapkan_tabel_isolir() -> None:
    with db(polos=True) as conn:
        _skema_isolir(conn)


@_skema_sekali
def _skema_isolir(conn) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS isolir ("
        "username TEXT PRIMARY KEY, profile_asal TEXT, "
        "sejak TEXT NOT NULL, otomatis INTEGER NOT NULL DEFAULT 1)"
    )
    # buka_saat_lunas = 0: isolir manual tanpa tunggakan (mis. pelanggan gratis),
    # hanya bisa dibuka manual — otomasi tidak boleh membukanya.
    kolom = [r[1] for r in conn.execute("PRAGMA table_info(isolir)").fetchall()]
    if "buka_saat_lunas" not in kolom:
        conn.execute("ALTER TABLE isolir ADD COLUMN buka_saat_lunas INTEGER NOT NULL DEFAULT 1")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS otomasi_log ("
        "tanggal TEXT NOT NULL, jenis TEXT NOT NULL, PRIMARY KEY (tanggal, jenis))"
    )


_siapkan_tabel_isolir()
_isolir_gagal_terakhir = None   # supaya pesan gagal tidak dikirim tiap 2 menit


def _mikrotik_pool(lokasi: int = 1):
    """Koneksi API MikroTik. Lokasi 1 dari lingkungan (.env); lokasi lain dari pengaturan MikroTik lokasi itu
    (tabel lokasi: mt_host, mt_port, mt_user, mt_sandi), mis. MikroTik W2 di 10.97.0.2 lewat terowongan VPS."""
    if lokasi == 1:
        return routeros_api.RouterOsApiPool(
            CONFIG["MIKROTIK_HOST"],
            username=CONFIG["MIKROTIK_USER"],
            password=CONFIG["MIKROTIK_PASSWORD"],
            port=CONFIG["MIKROTIK_PORT"],
            use_ssl=CONFIG["MIKROTIK_USE_SSL"],
            ssl_verify=False,
            plaintext_login=True,
        )
    r = _mt_lokasi(lokasi)
    if not r or not r["mt_host"]:
        raise RuntimeError(f"MikroTik lokasi {lokasi} belum diatur")
    return _buat_pool_mt(r["mt_host"], int(r["mt_port"] or 8728), r["mt_user"] or "", r["mt_sandi"] or "")


def _buat_pool_mt(host: str, port: int, user: str, sandi: str):
    return routeros_api.RouterOsApiPool(host, username=user, password=sandi, port=port, use_ssl=False,
                                        ssl_verify=False, plaintext_login=True)


def _ganti_profil_mikrotik(perubahan: dict, hanya_dari=None) -> dict:
    """perubahan: {username: profil_baru}. Mengubah profil PPP secret lalu memutus
    sesi aktifnya supaya langsung berlaku. hanya_dari: kalau diisi, profil baru
    hanya dipasang bila profil sekarang sama dengan nilai ini.
    Hasil: {username: (berhasil, profil_lama atau pesan_error)}.
    Tiap pelanggan diubah di MikroTik lokasinya; MikroTik lokasi pertama (utama) yang tak terbaca menaikkan
    exception seperti sebelumnya, MikroTik lokasi lain yang tak terbaca hanya menggagalkan pelanggannya."""
    lok = _lokasi_pengguna(perubahan)
    hasil = {}
    for kode in sorted(set(lok.values())):
        bagian = {u: b for u, b in perubahan.items() if lok[u] == kode}
        if kode == 1:
            hasil.update(_ganti_profil_satu(_pool(1), bagian, hanya_dari))
            continue
        try:
            hasil.update(_ganti_profil_satu(_pool(kode), bagian, hanya_dari))
        except Exception as e:
            hasil.update({u: (False, f"MikroTik lokasi {kode} tidak terbaca: {e}") for u in bagian})
    return hasil


def _ganti_profil_satu(pool, perubahan: dict, hanya_dari=None) -> dict:
    hasil = {}
    try:
        api = pool.get_api()
        secret = api.get_resource("/ppp/secret")
        aktif = api.get_resource("/ppp/active")
        for u, baru in perubahan.items():
            try:
                rows = secret.get(name=u)
                if not rows:
                    hasil[u] = (False, "secret tidak ditemukan di MikroTik")
                    continue
                lama = rows[0].get("profile")
                if hanya_dari is not None and lama != hanya_dari:
                    hasil[u] = (True, lama)      # sudah bukan profil isolir, biarkan
                    continue
                if lama != baru:
                    secret.set(id=rows[0]["id"], profile=baru)
                for sesi in aktif.get(name=u):
                    aktif.remove(id=sesi["id"])
                hasil[u] = (True, lama)
            except Exception as e:
                hasil[u] = (False, str(e))
    finally:
        pool.disconnect()
    return hasil


def _profil_dari_paket(conn, username):
    r = conn.execute(
        "SELECT k.kecepatan_mbps FROM pelanggan p JOIN paket k ON k.id = p.paket_id "
        "WHERE p.username = ?", (username,)
    ).fetchone()
    return f"paket-{int(r['kecepatan_mbps'])}mbps" if r else None


def isolir_pelanggan(daftar, otomatis=True) -> dict:
    """Isolir sekumpulan pelanggan. Hasil: {username: (berhasil, keterangan)}."""
    if not daftar:
        return {}
    profil_isolir = CONFIG["ISOLIR_PROFILE"]
    try:
        hasil = _ganti_profil_mikrotik({u: profil_isolir for u in daftar})
    except Exception as e:
        return {u: (False, f"MikroTik tidak terbaca: {e}") for u in daftar}
    with db() as conn:
        punya_tunggakan = {
            r[0] for r in conn.execute(
                "SELECT DISTINCT t.username FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                "WHERE t.status = 'belum' AND p.gratis = 0"
            )
        }
        for u, (ok, ket) in hasil.items():
            if ok:
                asal = ket if ket and ket != profil_isolir else None
                # Isolir otomatis selalu karena tunggakan. Isolir manual hanya dibuka
                # otomatis kalau saat itu pelanggan memang punya tagihan belum bayar.
                buka_saat_lunas = 1 if (otomatis or u in punya_tunggakan) else 0
                conn.execute(
                    "INSERT OR IGNORE INTO isolir (username, profile_asal, sejak, otomatis, buka_saat_lunas) "
                    "VALUES (?,?,?,?,?)",
                    (u, asal, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), 1 if otomatis else 0,
                     buka_saat_lunas),
                )
        conn.commit()
    return hasil


def buka_isolir_pelanggan(daftar) -> dict:
    """Kembalikan profil asli pelanggan yang terisolir."""
    with db() as conn:
        asal = {r["username"]: r["profile_asal"] for r in conn.execute("SELECT username, profile_asal FROM isolir")}
        rencana, hasil = {}, {}
        for u in daftar:
            if u not in asal:
                continue
            profil = asal[u] or _profil_dari_paket(conn, u)
            if profil:
                rencana[u] = profil
            else:
                hasil[u] = (False, "profil asal tidak diketahui dan pelanggan belum punya paket")
    if rencana:
        try:
            hasil.update(_ganti_profil_mikrotik(rencana, hanya_dari=CONFIG["ISOLIR_PROFILE"]))
        except Exception as e:
            hasil.update({u: (False, f"MikroTik tidak terbaca: {e}") for u in rencana})
        with db() as conn:
            for u, (ok, _ket) in hasil.items():
                if ok:
                    conn.execute("DELETE FROM isolir WHERE username = ?", (u,))
            conn.commit()
    return hasil


def _batas_menunggak(sekarang) -> str:
    return (sekarang - timedelta(days=CONFIG["ISOLIR_TOLERANSI_HARI"])).strftime("%Y-%m-%d")


def _kabar_gagal(teks: str, sekarang) -> None:
    """Pesan gagal dibatasi satu kali per jam."""
    global _isolir_gagal_terakhir
    if _isolir_gagal_terakhir is None or sekarang - _isolir_gagal_terakhir >= timedelta(hours=1):
        send_telegram_message(teks)
        _isolir_gagal_terakhir = sekarang


def proses_isolir(sekarang=None) -> None:
    """Dipanggil tiap siklus pemantauan.
    A. Tiap siklus: pelanggan terisolir yang tagihannya sudah lunas dibuka isolirnya.
    B. Sekali per hari (setelah ISOLIR_JAM): pelanggan yang tagihannya lewat jatuh
       tempo diisolir. Mode "simulasi" hanya mengirim daftarnya ke Telegram."""
    sekarang = sekarang or datetime.now()
    batas = _batas_menunggak(sekarang)
    _isolir_buka_yang_lunas(batas, sekarang)                 # A
    if sekarang.hour < CONFIG["ISOLIR_JAM"]:
        return
    _isolir_harian(batas, sekarang)                          # B
    _isolir_ulang(batas, sekarang)                           # C. yang gagal tadi dicoba lagi tiap siklus hari itu


def _skema_isolir_ulang(conn) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS isolir_ulang (tanggal TEXT NOT NULL, username TEXT NOT NULL, "
                 "percobaan INTEGER NOT NULL DEFAULT 1, alasan TEXT, PRIMARY KEY (tanggal, username))")


def _batas_isolir_sekali(conn) -> int:
    """Pengaman isolir massal (mis. pembayaran belum ditandai lunas): ditahan bila kandidat melebihi angka ini."""
    n = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE status = 'aktif' AND gratis = 0").fetchone()[0]
    persen = int(CONFIG.get("ISOLIR_MAKS_PERSEN") or 0)
    return max(int(CONFIG["ISOLIR_MAKS_SEKALI"]), -(-n * persen // 100))


def _isolir_ulang(batas: str, sekarang: datetime) -> None:
    """C. Pelanggan yang tadi gagal diisolir (mis. MikroTik lokasinya sedang putus) dicoba lagi tiap siklus sampai
    berhasil, selama hari itu. Yang sudah bayar / sudah diisolir manual / dibebaskan dilewati."""
    hari = sekarang.strftime("%Y-%m-%d")
    with db() as conn:
        _skema_isolir_ulang(conn)
        antre = [r["username"] for r in conn.execute("SELECT username FROM isolir_ulang WHERE tanggal = ?", (hari,))]
        if not antre:
            return
        kandidat = {r["username"]: r for r in _isolir_kandidat(conn, batas)}
        lewat = [u for u in antre if u not in kandidat]
        conn.executemany("DELETE FROM isolir_ulang WHERE tanggal = ? AND username = ?", [(hari, u) for u in lewat])
        conn.commit()
    coba = [u for u in antre if u in kandidat]
    if not coba:
        return
    hasil = isolir_pelanggan(coba, otomatis=True)
    ok = [u for u in coba if hasil.get(u, (False,))[0]]
    with db() as conn:
        conn.executemany("DELETE FROM isolir_ulang WHERE tanggal = ? AND username = ?", [(hari, u) for u in ok])
        conn.executemany("UPDATE isolir_ulang SET percobaan = percobaan + 1, alasan = ? WHERE tanggal = ? AND username = ?",
                         [(str(hasil.get(u, (False, "?"))[1])[:200], hari, u) for u in coba if u not in ok])
        conn.commit()
    if ok:
        send_telegram_message("🔒 <b>Isolir susulan berhasil</b> (sebelumnya gagal):\n"
                              + "\n".join(f"• {_esc(kandidat[u]['nama'] or u)}: {_rp(kandidat[u]['total'])}" for u in ok))
        catat_aktivitas("sistem", "isolir", "otomatis susulan (menunggak): " + ", ".join(ok))


def _isolir_layak_dibuka(conn, batas: str) -> tuple[list, dict]:
    """A. Pelanggan terisolir yang boleh dibuka sekarang, dan {username: nama} untuk pesan.
    Isolir otomatis dibuka begitu tidak ada lagi tagihan lewat jatuh tempo.
    Isolir manual dibuka begitu semua tagihan lunas (termasuk yang belum jatuh
    tempo). Isolir manual tanpa tunggakan (buka_saat_lunas=0) tidak disentuh."""
    terisolir = conn.execute(
        "SELECT username, otomatis FROM isolir WHERE buka_saat_lunas = 1"
    ).fetchall()
    nama = {r["username"]: r["nama"] for r in conn.execute("SELECT username, nama FROM pelanggan")}
    layak = []
    if terisolir:
        masih_telat, masih_belum = set(), set()
        for r in conn.execute(
            "SELECT DISTINCT t.username, t.jatuh_tempo < ? AS telat FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username "
            "WHERE t.status = 'belum' AND p.gratis = 0", (batas,)
        ):
            masih_belum.add(r[0])
            if r[1]:
                masih_telat.add(r[0])
        layak = [
            r["username"] for r in terisolir
            if r["username"] not in (masih_telat if r["otomatis"] else masih_belum)
        ]
    return layak, nama


def _isolir_buka_yang_lunas(batas: str, sekarang: datetime) -> None:
    """A. Buka isolir pelanggan yang sudah lunas (tiap siklus), lalu kabarkan yang berhasil & gagal."""
    with db() as conn:
        layak, nama = _isolir_layak_dibuka(conn, batas)
    if not layak:
        return
    hasil = buka_isolir_pelanggan(layak)
    dibuka = [u for u, (ok, _k) in hasil.items() if ok]
    gagal = [u for u, (ok, _k) in hasil.items() if not ok]
    if dibuka:
        send_telegram_message(
            "🔓 <b>Isolir dibuka</b> (tagihan lunas atau pelanggan dibebaskan)\n"
            + "\n".join(f"• {_esc(nama.get(u) or u)}" for u in dibuka)
        )
        logger.warning(f"Isolir dibuka: {dibuka}")
        catat_aktivitas("sistem", "isolir_buka", "otomatis (lunas): " + ", ".join(dibuka))
    if gagal:
        _kabar_gagal(
            "⚠️ <b>Gagal membuka isolir</b>\n"
            + "\n".join(f"• {_esc(nama.get(u) or u)}: {_esc(str(hasil[u][1]))}" for u in gagal)
            + "\nAkan dicoba lagi otomatis.", sekarang
        )


def _isolir_kandidat(conn, batas: str) -> list:
    """B. Pelanggan menunggak yang diisolir otomatis: lewat jatuh tempo, tidak gratis, aktif, belum terisolir, dan
    jaringannya dikendalikan INDESO (PPPoE di lokasi yang dipantau)."""
    return conn.execute(
        "SELECT p.username, p.nama, COUNT(*) AS n, SUM(t.jumlah) AS total, MIN(t.jatuh_tempo) AS tertua "
        "FROM tagihan t JOIN pelanggan p ON p.username = t.username "
        "WHERE t.status = 'belum' AND t.jatuh_tempo < ? AND p.gratis = 0 AND p.status = 'aktif' "
        f"AND p.username NOT IN (SELECT username FROM isolir) AND {_SQL_DIPANTAU} "
        "AND p.lokasi NOT IN (SELECT kode FROM lokasi WHERE isolir_otomatis = 0) "
        "GROUP BY p.username ORDER BY p.nama COLLATE NOCASE", (batas,)
    ).fetchall()


def _kabar_isolir_manual(conn, batas: str, hari: str) -> None:
    """B. Pelanggan akses point / lokasi yang jaringannya belum tersambung ke INDESO: tidak diisolir otomatis, cukup
    dikabarkan sekali sehari supaya diisolir manual (di akses point / MikroTik lokasi itu)."""
    manual = conn.execute(
        "SELECT p.username, p.nama, p.lokasi, l.nama AS nama_lokasi, SUM(t.jumlah) AS total, MIN(t.jatuh_tempo) AS tertua "
        "FROM tagihan t JOIN pelanggan p ON p.username = t.username JOIN lokasi l ON l.kode = p.lokasi "
        "WHERE t.status = 'belum' AND t.jatuh_tempo < ? AND p.gratis = 0 AND p.status = 'aktif' "
        f"AND NOT {_SQL_DIPANTAU} "
        "GROUP BY p.username ORDER BY p.lokasi, p.nama COLLATE NOCASE", (batas,)).fetchall()
    if manual and not conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='isolir_manual'", (hari,)).fetchone():
        conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?,?)", (hari, "isolir_manual"))
        conn.commit()
        send_telegram_message(
            f"📋 <b>Perlu diisolir manual</b> (pelanggan akses point / lokasi yang jaringannya belum tersambung ke "
            f"INDESO): {len(manual)} pelanggan\n"
            + "\n".join(f"• {_esc(r['nama'] or r['username'])} ({_esc(r['username'])}, {_esc(r['nama_lokasi'])}): "
                        f"{_rp(r['total'])}, jatuh tempo {r['tertua'][8:10]}/{r['tertua'][5:7]}" for r in manual[:25])
            + (f"\n… dan {len(manual) - 25} lainnya" if len(manual) > 25 else ""))


def _teks_daftar_isolir(kandidat: list) -> str:
    """B. Daftar singkat (maks. 15 nama) untuk pesan simulasi / isolir ditahan."""
    return "\n".join(
        f"• {_esc(r['nama'] or r['username'])}: {_rp(r['total'])}, jatuh tempo {r['tertua'][8:10]}/{r['tertua'][5:7]}"
        for r in kandidat[:15]
    ) + (f"\n… dan {len(kandidat) - 15} lainnya" if len(kandidat) > 15 else "")


def _isolir_harian(batas: str, sekarang: datetime) -> None:
    """B. Isolir yang menunggak, sekali per hari. Urutan pengaman: sudah jalan hari ini? → kabar isolir manual →
    tidak ada kandidat? → mode simulasi? → terlalu banyak sekaligus (ISOLIR_MAKS_SEKALI)? → isolir."""
    hari = sekarang.strftime("%Y-%m-%d")
    with db() as conn:
        if conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='isolir'", (hari,)).fetchone():
            return
        kandidat = _isolir_kandidat(conn, batas)
        _kabar_isolir_manual(conn, batas, hari)

        def tandai():
            conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?,?)", (hari, "isolir"))
            conn.commit()

        if not kandidat:
            tandai()
            return
        daftar_teks = _teks_daftar_isolir(kandidat)

        if CONFIG["ISOLIR_MODE"] != "aktif":
            send_telegram_message(
                f"🧪 <b>SIMULASI isolir</b>: {len(kandidat)} pelanggan akan diisolir\n{daftar_teks}\n"
                "Mode simulasi aktif, belum ada yang diisolir."
            )
            tandai()
            return
        maks = _batas_isolir_sekali(conn)
        if len(kandidat) > maks:
            send_telegram_message(
                f"⛔ <b>Isolir ditahan</b>: {len(kandidat)} pelanggan menunggak, melebihi batas pengaman "
                f"{maks} sekali jalan ({CONFIG.get('ISOLIR_MAKS_PERSEN')}% pelanggan berbayar, min. "
                f"{CONFIG['ISOLIR_MAKS_SEKALI']}).\n{daftar_teks}\n"
                "Cek dulu apakah ada yang sudah bayar tapi belum ditandai lunas. "
                "Isolir manual per pelanggan lewat dashboard, atau naikkan batasnya di Pengaturan."
            )
            tandai()
            return
        _jalankan_isolir(kandidat, sekarang, tandai)


def _jalankan_isolir(kandidat: list, sekarang: datetime, tandai) -> None:
    """B. Isolir di MikroTik, kabarkan yang berhasil & gagal. Yang gagal masuk antrean isolir_ulang dan dicoba lagi tiap
    siklus hari itu (C); yang berhasil tidak diulang."""
    hasil = isolir_pelanggan([r["username"] for r in kandidat], otomatis=True)
    ok = [r for r in kandidat if hasil.get(r["username"], (False,))[0]]
    gagal = [r for r in kandidat if not hasil.get(r["username"], (False,))[0]]
    if ok:
        send_telegram_message(
            f"🔒 <b>ISOLIR otomatis: {len(ok)} pelanggan</b>\nTagihan lewat jatuh tempo:\n"
            + "\n".join(
                f"• {_esc(r['nama'] or r['username'])}: {_rp(r['total'])}, jatuh tempo {r['tertua'][8:10]}/{r['tertua'][5:7]}"
                for r in ok
            )
            + "\nIsolir dibuka otomatis begitu tagihannya ditandai lunas di dashboard."
        )
        logger.warning(f"Isolir otomatis: {[r['username'] for r in ok]}")
        catat_aktivitas("sistem", "isolir", "otomatis (menunggak): " + ", ".join(r["username"] for r in ok))
    if gagal:
        _kabar_gagal(
            "⚠️ <b>Gagal mengisolir</b>\n"
            + "\n".join(f"• {_esc(r['nama'] or r['username'])}: {_esc(str(hasil.get(r['username'], (False, '?'))[1]))}" for r in gagal)
            + "\nDicoba lagi otomatis tiap beberapa menit hari ini.",
            sekarang,
        )
        with db() as c2:
            _skema_isolir_ulang(c2)
            c2.executemany("INSERT OR IGNORE INTO isolir_ulang (tanggal, username, alasan) VALUES (?,?,?)",
                           [(sekarang.strftime("%Y-%m-%d"), r["username"],
                             str(hasil.get(r["username"], (False, "?"))[1])[:200]) for r in gagal])
            c2.commit()
    tandai()


@app.get("/api/isolir")
def get_isolir():
    with db() as conn:
        rows = conn.execute(
            "SELECT i.username, p.nama, i.sejak, i.otomatis, i.buka_saat_lunas FROM isolir i "
            "LEFT JOIN pelanggan p ON p.username = i.username ORDER BY i.sejak DESC"
        ).fetchall()
        return {"mode": CONFIG["ISOLIR_MODE"], "terisolir": [dict(r) for r in rows]}


@app.post("/api/isolir/{username}")
def isolir_manual(username: str, request: Request):
    with db() as conn:
        ada = conn.execute("SELECT 1 FROM pelanggan WHERE username=?", (username,)).fetchone()
        if ada and not _dipantau(conn, username):
            raise HTTPException(status_code=400, detail="Jaringan lokasi pelanggan ini belum tersambung ke INDESO: "
                                                        "isolir langsung di MikroTik lokasinya.")
    if not ada:
        raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
    ok, ket = isolir_pelanggan([username], otomatis=False)[username]
    if not ok:
        raise HTTPException(status_code=502, detail=f"Gagal mengisolir: {ket}")
    catat_aktivitas(_oleh(request), "isolir", f"manual: {username} (profil asal {ket or '-'})")
    return {"ok": True, "profil_asal": ket}


@app.post("/api/isolir/{username}/buka")
def buka_isolir_manual(username: str, request: Request):
    hasil = buka_isolir_pelanggan([username])
    if username not in hasil:
        raise HTTPException(status_code=404, detail="Pelanggan tidak sedang terisolir.")
    ok, ket = hasil[username]
    if not ok:
        raise HTTPException(status_code=502, detail=f"Gagal membuka isolir: {ket}")
    catat_aktivitas(_oleh(request), "isolir_buka", f"manual: {username}")
    return {"ok": True}
@app.get("/api/isolir-cek")
def cek_isolir():
    """Cek apakah profil isolir ada di MikroTik dan siapa yang sudah memakainya."""
    pool = _mikrotik_pool()
    try:
        api = pool.get_api()
        profil = [p.get("name") for p in api.get_resource("/ppp/profile").get()]
        secrets = api.get_resource("/ppp/secret").get()
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"MikroTik tidak terbaca: {e}")
    finally:
        pool.disconnect()
    nama = CONFIG["ISOLIR_PROFILE"]
    return {
        "profil_isolir": nama,
        "ada_di_mikrotik": nama in profil,
        "profil_tersedia": sorted(profil),
        "pelanggan_berprofil_isolir": sorted(s.get("name") for s in secrets if s.get("profile") == nama),
    }
def _folder_backup() -> str:
    folder = os.path.join(_env("INDESO_DATA_DIR", BASE_DIR), CONFIG["BACKUP_FOLDER"])
    os.makedirs(folder, exist_ok=True)
    return folder


def _daftar_backup(folder: str) -> list:
    return sorted(f for f in os.listdir(folder) if re.fullmatch(r"billing-\d{4}-\d{2}-\d{2}\.db", f))


def buat_backup(sekarang=None) -> dict:
    """Salinan konsisten billing.db lewat API backup SQLite (aman walau database
    sedang dipakai), lalu diperiksa keutuhannya dan backup lama dibuang."""
    sekarang = sekarang or datetime.now()
    folder = _folder_backup()
    tujuan = os.path.join(folder, f"billing-{sekarang.strftime('%Y-%m-%d')}.db")
    sumber = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    salinan = sqlite3.connect(tujuan)
    try:
        sumber.backup(salinan)
        salinan.execute("PRAGMA journal_mode=DELETE")
    finally:
        salinan.close()
        sumber.close()

    cek = sqlite3.connect(tujuan)
    try:
        integritas = cek.execute("PRAGMA integrity_check").fetchone()[0]
        jumlah = {
            t: cek.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("pelanggan", "paket", "tagihan", "transaksi")
            if cek.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,)).fetchone()
        }
    finally:
        cek.close()

    ukuran_kb = round(os.path.getsize(tujuan) / 1024, 1)
    for lama in _daftar_backup(folder)[:-CONFIG["BACKUP_SIMPAN"]]:
        if os.path.join(folder, lama) != tujuan:    # berkas yang baru dibuat tidak pernah dihapus
            os.remove(os.path.join(folder, lama))
    riwayat = _backup_riwayat(folder, sekarang)
    return {"berkas": tujuan, "ukuran_kb": ukuran_kb, "integritas": integritas, "jumlah": jumlah, "riwayat": riwayat}


def _backup_riwayat(folder: str, sekarang: datetime) -> Optional[dict]:
    """Salinan isp_history.db (catatan ONU baru/pemakai ONU, event, riwayat redaman & trafik 30 hari). Hanya disimpan
    di VPS (BACKUP_RIWAYAT_SIMPAN hari terakhir): ukurannya ratusan MB, melebihi batas kiriman Telegram (50 MB).
    Gagal di sini tidak menggagalkan backup billing.db."""
    simpan = int(CONFIG.get("BACKUP_RIWAYAT_SIMPAN", 3))
    if simpan <= 0 or not os.path.exists(CONFIG["HISTORY_DB_PATH"]):
        return None
    tujuan = os.path.join(folder, f"riwayat-{sekarang.strftime('%Y-%m-%d')}.db")
    try:
        sumber = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
        salinan = sqlite3.connect(tujuan)
        try:
            sumber.backup(salinan)
            salinan.execute("PRAGMA journal_mode=DELETE")
            cek = salinan.execute("PRAGMA quick_check").fetchone()[0]
        finally:
            salinan.close()
            sumber.close()
    except sqlite3.Error as e:
        logger.error(f"Backup isp_history.db gagal: {e}")
        return {"berkas": tujuan, "galat": str(e)}
    lama = sorted(f for f in os.listdir(folder) if re.fullmatch(r"riwayat-\d{4}-\d{2}-\d{2}\.db", f))
    for f in lama[:-simpan]:
        if os.path.join(folder, f) != tujuan:
            os.remove(os.path.join(folder, f))
    return {"berkas": tujuan, "ukuran_kb": round(os.path.getsize(tujuan) / 1024, 1), "integritas": cek}


def _buang_lama(folder: str, pola: str, simpan: int, kecuali: str) -> None:
    for f in sorted(f for f in os.listdir(folder) if re.fullmatch(pola, f))[:-simpan]:
        if os.path.join(folder, f) != kecuali:
            os.remove(os.path.join(folder, f))


# Baris export yang berisi rahasia. RouterOS 7 menyembunyikannya tanpa "show-sensitive", jadi seharusnya
# tidak pernah muncul; bila muncul (versi/izin lain), berkas hanya disimpan di VPS dan tidak dikirim ke luar.
_POLA_RAHASIA_EXPORT = re.compile(r"(?i)\b(password|private-key|secret|passphrase|authentication-key|wpa2?-pre-shared-key)=")


def _kunci_backup_mikrotik() -> str:
    return os.path.join(_env("INDESO_DATA_DIR", BASE_DIR), ".ssh", "mikrotik-backup")


def _backup_mikrotik(folder: str, sekarang: datetime) -> Optional[dict]:
    """Export config MikroTik ("/export terse", tanpa rahasia) lewat SSH kunci ke user baca-saja. Dilewati bila kunci
    belum disiapkan. "berubah" = isi berbeda dari export sebelumnya (baris jam/tanggal di atas diabaikan)."""
    kunci = _kunci_backup_mikrotik()
    if not os.path.isfile(kunci):
        return None
    tujuan = os.path.join(folder, f"mikrotik-{sekarang.strftime('%Y-%m-%d')}.rsc")
    perintah = ["ssh", "-i", kunci, "-p", str(CONFIG["BACKUP_MIKROTIK_SSH_PORT"]),
                "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kunci}.known_hosts",
                "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
                f"{CONFIG['BACKUP_MIKROTIK_USER']}@{CONFIG['MIKROTIK_HOST']}", "/export terse"]
    try:
        r = subprocess.run(perintah, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"berkas": tujuan, "galat": f"SSH ke MikroTik gagal: {e}"}
    isi = r.stdout.replace("\r\n", "\n")
    if r.returncode != 0 or "\n/" not in isi:
        alasan = (r.stderr or isi).strip().splitlines()[-1:] or ["tanpa keterangan"]
        return {"berkas": tujuan, "galat": f"export MikroTik gagal (kode {r.returncode}): {_samarkan(alasan[0])[:200]}"}
    badan = lambda t: "\n".join(b for b in t.splitlines() if not re.match(r"^# \S+ \S+ by RouterOS", b)).strip()
    lama = sorted(f for f in os.listdir(folder) if re.fullmatch(r"mikrotik-\d{4}-\d{2}-\d{2}\.rsc", f)
                  and os.path.join(folder, f) != tujuan)
    sebelumnya = None
    if lama:
        with open(os.path.join(folder, lama[-1]), encoding="utf-8", errors="replace") as f:
            sebelumnya = badan(f.read())
    with open(os.open(tujuan, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write(isi)
    _buang_lama(folder, r"mikrotik-\d{4}-\d{2}-\d{2}\.rsc", int(CONFIG["BACKUP_MIKROTIK_SIMPAN"]), tujuan)
    return {"berkas": tujuan, "ukuran_kb": round(os.path.getsize(tujuan) / 1024, 1), "baris": isi.count("\n"),
            "berubah": sebelumnya is not None and sebelumnya != badan(isi),
            "ada_rahasia": bool(_POLA_RAHASIA_EXPORT.search(isi))}


def _backup_acs(folder: str, sekarang: datetime) -> Optional[dict]:
    """Dump MongoDB GenieACS dengan mongodump (hanya bila GenieACS diatur dan mongodump ada di VPS ini).
    acs-*.archive.gz = penuh tanpa koleksi cache (berisi parameter ONU termasuk password WiFi: hanya di VPS).
    acs-pengaturan-*.archive.gz = presets, provisions, virtual parameters (tanpa data pelanggan: boleh dikirim)."""
    simpan = int(CONFIG.get("BACKUP_ACS_SIMPAN", 7))
    uri = CONFIG.get("BACKUP_ACS_MONGO") or ""
    if simpan <= 0 or not uri or not CONFIG.get("GENIEACS_URL"):
        return None
    tgl = sekarang.strftime("%Y-%m-%d")
    if not shutil.which("mongodump"):
        return {"berkas": "", "galat": "mongodump tidak ditemukan (paket mongodb-database-tools)"}
    db_acs = uri.rsplit("/", 1)[-1].split("?")[0] or "genieacs"
    hasil = {}
    for jenis, nama, tambahan in (
            ("penuh", f"acs-{tgl}.archive.gz", ["--excludeCollection=cache"]),
            ("pengaturan", f"acs-pengaturan-{tgl}.archive.gz",
             [f"--nsInclude={db_acs}.{k}" for k in ("presets", "provisions", "virtualParameters")])):
        tujuan = os.path.join(folder, nama)
        try:
            r = subprocess.run(["mongodump", f"--uri={uri}", f"--archive={tujuan}", "--gzip", "--quiet", *tambahan],
                               capture_output=True, text=True, timeout=300)
            ok = r.returncode == 0 and os.path.isfile(tujuan) and os.path.getsize(tujuan) > 0
            galat = None if ok else ((r.stderr or "").strip().splitlines()[-1:] or ["tanpa keterangan"])[0][:200]
        except (OSError, subprocess.TimeoutExpired) as e:
            ok, galat = False, str(e)
        if not ok:
            return {"berkas": tujuan, "galat": f"mongodump {jenis} gagal: {galat}"}
        os.chmod(tujuan, 0o600)
        hasil[jenis] = tujuan
    _buang_lama(folder, r"acs-\d{4}-\d{2}-\d{2}\.archive\.gz", simpan, hasil["penuh"])
    _buang_lama(folder, r"acs-pengaturan-\d{4}-\d{2}-\d{2}\.archive\.gz", simpan, hasil["pengaturan"])
    return {"berkas": hasil["penuh"], "pengaturan": hasil["pengaturan"],
            "ukuran_kb": round(os.path.getsize(hasil["penuh"]) / 1024, 1)}


def backup_perangkat(sekarang=None) -> dict:
    """Backup config MikroTik & GenieACS ke folder backup. Gagal di sini tidak pernah menggagalkan backup database.
    Berjalan di loop pemantauan, jadi batas waktunya pendek (SSH 90 detik, mongodump 2x300 detik; normalnya beberapa
    detik): perangkat yang tidak menjawab tidak menahan pemantauan lebih lama dari pemeriksaan /healthz (10 menit)."""
    sekarang = sekarang or datetime.now()
    folder = _folder_backup()
    hasil = {}
    for nama, fungsi in (("mikrotik", _backup_mikrotik), ("acs", _backup_acs)):
        try:
            hasil[nama] = fungsi(folder, sekarang)
        except Exception as e:                       # jangan sampai backup lain ikut gagal
            logger.error(f"Backup {nama} gagal: {e}")
            hasil[nama] = {"berkas": "", "galat": str(e)}
    return hasil


def _kirim_backup_perangkat(info: dict, mingguan: bool, senyap: bool) -> list[str]:
    """Kirim export MikroTik (bila berubah atau mingguan) dan pengaturan ACS (mingguan) ke tujuan owner.
    Mengembalikan daftar peringatan untuk dilaporkan."""
    peringatan = []
    mt, acs = info.get("mikrotik"), info.get("acs")
    for nama, x in (("config MikroTik", mt), ("GenieACS", acs)):
        if x and x.get("galat"):
            peringatan.append(f"Backup {nama} gagal: {x['galat']}")
    kirim = []
    if mt and not mt.get("galat"):
        if mt.get("ada_rahasia"):
            peringatan.append("Export MikroTik memuat baris rahasia (password/kunci): hanya disimpan di VPS, "
                              "tidak dikirim. Periksa izin user backup (tanpa 'sensitive').")
        elif mingguan or mt.get("berubah"):
            ket = "berubah sejak backup sebelumnya" if mt.get("berubah") else "mingguan"
            kirim.append((mt["berkas"], f"🛠 Config MikroTik {os.path.basename(mt['berkas'])[9:19]} ({ket}, "
                                        f"{mt['ukuran_kb']} KB, tanpa password)"))
    if acs and not acs.get("galat") and mingguan:
        kirim.append((acs["pengaturan"], "📡 Pengaturan GenieACS (presets, provisions, virtual parameters)"))
    for path, caption in kirim:
        try:
            if not all(kirim_dokumen_telegram(path, caption, cid, senyap=senyap) for cid in _tujuan_backup()):
                peringatan.append(f"{os.path.basename(path)} tersimpan di VPS, tapi gagal dikirim ke Telegram.")
        except RuntimeError as e:
            peringatan.append(f"{os.path.basename(path)} gagal dikirim ke Telegram: {e}")
    return peringatan


def kirim_dokumen_telegram(path: str, caption: str, chat_id: Optional[str] = None, senyap: bool = False) -> bool:
    url = f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendDocument"
    data = {"chat_id": chat_id or CONFIG["TELEGRAM_CHAT_ID"], "caption": caption}
    if senyap:
        data["disable_notification"] = "true"
    try:
        with open(path, "rb") as f:
            r = requests.post(url, data=data, files={"document": f}, timeout=60)
    except requests.RequestException as e:
        # Pesan error requests memuat URL lengkap (berisi token bot): samarkan sebelum naik.
        raise RuntimeError(_samarkan(str(e))) from None
    return r.ok


def kirim_berkas_telegram(chat_id: str, nama: str, isi: bytes, caption: str = "") -> bool:
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendDocument",
            data={"chat_id": chat_id, "caption": caption}, files={"document": (nama, isi)}, timeout=60,
        )
        return r.ok
    except Exception as e:
        logger.error(f"Gagal kirim berkas Telegram ke {chat_id}: {e}")
        return False


_backup_gagal_terakhir = None


def _hitung_nota_belum_backup() -> int:
    conn = sqlite3.connect(CONFIG["BILLING_DB_PATH"], timeout=15)
    try:
        return conn.execute("SELECT COUNT(*) FROM nota WHERE id > ?",
                            (int(_status_get("backup_nota_terakhir_id", "0") or 0),)).fetchone()[0]
    except sqlite3.OperationalError:
        return 0
    finally:
        conn.close()


def _tujuan_backup() -> list[str]:
    """Backup berisi data keuangan & hash password: kirim ke tujuan laporan owner
    (grup internal owner / chat pribadi). Grup operasional hanya cadangan bila belum diisi."""
    return _chat_owner() or [str(CONFIG["TELEGRAM_CHAT_ID"])]


def _status_get(kunci: str, bawaan: str = "") -> str:
    with db(polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS status_sistem (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        r = conn.execute("SELECT nilai FROM status_sistem WHERE kunci = ?", (kunci,)).fetchone()
        return r[0] if r else bawaan


def _status_set(kunci: str, nilai: str) -> None:
    with db(polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS status_sistem (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
        conn.execute("INSERT OR REPLACE INTO status_sistem (kunci, nilai) VALUES (?,?)", (kunci, nilai))
        conn.commit()


def _zip_nota(rows: list, tujuan_zip: str, bagian: int, total_bagian: int) -> None:
    """Satu ZIP: berkas nota (path sama dengan folder nota/, jadi tinggal diekstrak ke
    sana untuk memulihkan) + daftar-nota.csv yang mencocokkan berkas dengan transaksinya."""
    import csv
    import io
    import zipfile
    folder = _folder_nota()
    daftar = io.StringIO()
    w = csv.writer(daftar, delimiter=";")
    w.writerow(["nota_id", "berkas", "jenis", "kode", "tanggal", "kategori", "jumlah", "keterangan",
                "diunggah_oleh", "diunggah_pada", "status_nota"])
    with zipfile.ZipFile(tujuan_zip, "w") as z:
        for r in rows:
            path = os.path.join(folder, r["berkas"])
            if os.path.isfile(path):
                # Foto sudah terkompresi (JPEG/WEBP), simpan apa adanya; PDF/PNG dikompres
                metode = zipfile.ZIP_STORED if r["mime"] in ("image/jpeg", "image/webp") else zipfile.ZIP_DEFLATED
                z.write(path, arcname=r["berkas"], compress_type=metode)
            w.writerow([r["id"], r["berkas"], r["mime"], r["kode"], r["tanggal"] or "", r["kategori"] or "",
                        r["jumlah"] or "", r["keterangan"] or "", r["diunggah_oleh"], r["diunggah_pada"],
                        "dihapus" if r["dihapus_pada"] else ("ada" if os.path.isfile(path) else "berkas hilang")])
        z.writestr("daftar-nota.csv", "﻿" + daftar.getvalue(), compress_type=zipfile.ZIP_DEFLATED)
        z.writestr("CARA-PULIHKAN.txt",
                   f"Backup nota bagian {bagian}/{total_bagian}.\n"
                   "Ekstrak isi ZIP ini ke folder 'nota' di samping main.py (struktur folder per bulan dipertahankan).\n"
                   "daftar-nota.csv berisi pasangan berkas <-> transaksi.\n")


def kirim_backup_nota(semua: bool = False, oleh: str = "sistem") -> dict:
    """Kirim nota ke Telegram sebagai ZIP (dipecah per BACKUP_NOTA_MAKS_MB).
    semua=False: hanya nota baru sejak backup nota terakhir yang berhasil."""
    dari_id = 0 if semua else int(_status_get("backup_nota_terakhir_id", "0") or 0)
    with db() as conn:
        rows = conn.execute(
            "SELECT n.*, CASE n.pemilik WHEN 'utang' THEN '#U' || n.pemilik_id ELSE '#' || n.pemilik_id END AS kode, "
            "COALESCE(t.tanggal, u.tanggal) AS tanggal, COALESCE(kt.nama, ku.nama) AS kategori, "
            "COALESCE(t.jumlah, u.jumlah) AS jumlah, COALESCE(t.keterangan, u.pemasok) AS keterangan "
            "FROM nota n "
            "LEFT JOIN transaksi t ON n.pemilik='transaksi' AND t.id = n.pemilik_id "
            "LEFT JOIN kategori_kas kt ON kt.id = t.kategori_id "
            "LEFT JOIN utang u ON n.pemilik='utang' AND u.id = n.pemilik_id "
            "LEFT JOIN kategori_kas ku ON ku.id = u.kategori_id "
            "WHERE n.id > ? ORDER BY n.id", (dari_id,)
        ).fetchall()
    if not rows:
        return {"berkas": 0, "bagian": 0, "terkirim": True, "pesan": "Tidak ada nota baru."}

    # Bagi menjadi beberapa ZIP agar tiap berkas di bawah batas Telegram
    batas = CONFIG["BACKUP_NOTA_MAKS_MB"] * 1024 * 1024
    kelompok, isi, ukuran = [], [], 0
    for r in rows:
        if isi and ukuran + r["ukuran"] > batas:
            kelompok.append(isi)
            isi, ukuran = [], 0
        isi.append(r)
        ukuran += r["ukuran"]
    kelompok.append(isi)

    tujuan = _tujuan_backup()
    hari = datetime.now().strftime("%Y-%m-%d")
    sukses_sampai = dari_id
    terkirim_bagian = 0
    for i, grup in enumerate(kelompok, 1):
        nama = f"nota-{hari}-bagian{i}dari{len(kelompok)}.zip"
        path = os.path.join(_folder_backup(), nama)
        try:
            _zip_nota(grup, path, i, len(kelompok))
            mb = os.path.getsize(path) / 1048576
            caption = (f"🧾 Backup nota {hari} — bagian {i}/{len(kelompok)}\n"
                       f"{len(grup)} berkas ({mb:.1f} MB), nota #{grup[0]['id']}–#{grup[-1]['id']}"
                       + (" (arsip lengkap)" if semua else ""))
            ok = all(kirim_dokumen_telegram(path, caption, cid) for cid in tujuan)
        except Exception as e:
            logger.error(f"Backup nota bagian {i} gagal: {e}")
            ok = False
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        if not ok:
            break       # bagian berikutnya dicoba lagi di backup berikutnya, mulai dari yang gagal
        terkirim_bagian += 1
        sukses_sampai = grup[-1]["id"]
    if sukses_sampai > int(_status_get("backup_nota_terakhir_id", "0") or 0):
        _status_set("backup_nota_terakhir_id", str(sukses_sampai))
        _status_set("backup_nota_terakhir_pada", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    hasil = {"berkas": sum(len(g) for g in kelompok[:terkirim_bagian]), "bagian": terkirim_bagian,
             "total_bagian": len(kelompok), "terkirim": terkirim_bagian == len(kelompok)}
    catat_aktivitas(oleh, "backup_nota",
                    f"{'semua' if semua else 'baru'}: {hasil['berkas']} berkas, {terkirim_bagian}/{len(kelompok)} bagian terkirim")
    return hasil


@app.post("/api/backup/nota")
def backup_nota_sekarang(request: Request, semua: bool = False):
    _wajib_admin(request)
    if semua and request.state.peran != "owner":
        raise HTTPException(status_code=403, detail="Arsip lengkap nota hanya bisa diminta owner.")
    hasil = kirim_backup_nota(semua=semua, oleh=_oleh(request))
    if not hasil["terkirim"]:
        raise HTTPException(status_code=502, detail=f"Hanya {hasil['bagian']}/{hasil['total_bagian']} bagian terkirim. "
                            "Cek koneksi/bot Telegram; sisanya dikirim ulang pada backup berikutnya.")
    return hasil




def proses_backup_harian(sekarang=None) -> None:
    """Sekali per hari setelah BACKUP_JAM. Berkas dikirim ke Telegram pada hari
    BACKUP_HARI_KIRIM tiap pekan, dan juga pada backup pertama kali (untuk
    memastikan jalurnya berfungsi)."""
    global _backup_gagal_terakhir
    sekarang = sekarang or datetime.now()
    if sekarang.hour < CONFIG["BACKUP_JAM"]:
        return
    hari = sekarang.strftime("%Y-%m-%d")
    with db() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS otomasi_log ("
            "tanggal TEXT NOT NULL, jenis TEXT NOT NULL, PRIMARY KEY (tanggal, jenis))"
        )
        conn.commit()
        if conn.execute("SELECT 1 FROM otomasi_log WHERE tanggal=? AND jenis='backup'", (hari,)).fetchone():
            return

    try:
        pertama = not _daftar_backup(_folder_backup())
        info = buat_backup(sekarang)
    except Exception as e:
        if _backup_gagal_terakhir is None or sekarang - _backup_gagal_terakhir >= timedelta(hours=1):
            send_telegram_message(f"⚠️ <b>Backup database GAGAL</b>\n{_esc(str(e))}\nAkan dicoba lagi otomatis.")
            _backup_gagal_terakhir = sekarang
        return

    with db() as conn:
        conn.execute("INSERT OR IGNORE INTO otomasi_log VALUES (?,?)", (hari, "backup"))
        conn.commit()

    j = info["jumlah"]
    if info["integritas"] != "ok":
        send_telegram_message(f"⚠️ <b>Backup selesai tapi pemeriksaan keutuhan gagal</b>: {_esc(info['integritas'])}")
    mingguan = pertama or sekarang.weekday() == CONFIG["BACKUP_HARI_KIRIM"]
    if CONFIG["BACKUP_KIRIM_TELEGRAM"] and (mingguan or CONFIG["BACKUP_KIRIM_HARIAN"]):
        caption = (f"💾 Backup database {hari}\n{j['pelanggan']} pelanggan, {j['paket']} paket, "
                   f"{j['tagihan']} tagihan, {j.get('transaksi', 0)} transaksi ({info['ukuran_kb']} KB)")
        try:
            if not all(kirim_dokumen_telegram(info["berkas"], caption, cid, senyap=not mingguan)
                       for cid in _tujuan_backup()):
                send_telegram_message("⚠️ Backup tersimpan di HP, tapi gagal dikirim ke Telegram.")
        except Exception as e:
            send_telegram_message(f"⚠️ Backup tersimpan di HP, tapi gagal dikirim ke Telegram: {_esc(str(e))}")
        if CONFIG["BACKUP_NOTA_TELEGRAM"] and mingguan:
            try:
                hn = kirim_backup_nota()
                if not hn["terkirim"]:
                    send_telegram_message(f"⚠️ Backup nota baru terkirim {hn['bagian']}/{hn['total_bagian']} bagian; "
                                          "sisanya dicoba lagi minggu depan (atau kirim manual dari Pengaturan).")
            except Exception as e:
                logger.error(f"Backup nota gagal: {e}")
                send_telegram_message(f"⚠️ Backup nota gagal: {_esc(str(e))}")
    perangkat = backup_perangkat(sekarang)
    if CONFIG["BACKUP_KIRIM_TELEGRAM"]:
        peringatan = _kirim_backup_perangkat(perangkat, mingguan, senyap=not mingguan)
    else:
        peringatan = [f"Backup {n} gagal: {x['galat']}" for n, x in perangkat.items() if x and x.get("galat")]
    if peringatan:
        send_telegram_message("⚠️ <b>Backup perangkat</b>\n" + "\n".join(f"• {_esc(t)}" for t in peringatan))
    logger.warning(f"Backup database selesai: {info} | perangkat: {perangkat}")


@app.get("/healthz")
def healthz():
    """Untuk pemantau dari luar (mis. UptimeRobot): 200 bila loop pemantauan masih berputar,
    503 bila macet. Tanpa login dan tanpa data rahasia."""
    umur = time.monotonic() - _putaran["terakhir"]
    batas = max(3 * CONFIG["POLL_INTERVAL_SECONDS"], 600)
    if umur > batas:
        return JSONResponse({"ok": False, "masalah": "loop pemantauan macet", "detik_sejak_putaran": int(umur)},
                            status_code=503)
    return {"ok": True, "detik_sejak_putaran": int(umur), "putaran": _putaran["jumlah"]}


@app.post("/api/backup")
def backup_sekarang(request: Request, kirim: bool = False):
    """Buat backup sekarang juga. Tambahkan ?kirim=true untuk ikut mengirim ke Telegram."""
    _wajib_admin(request)
    try:
        info = buat_backup()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Backup gagal: {e}")
    info["perangkat"] = backup_perangkat()
    catat_aktivitas(_oleh(request), "backup", os.path.basename(info["berkas"]))
    if kirim:
        j = info["jumlah"]
        try:
            info["terkirim_telegram"] = all(kirim_dokumen_telegram(
                info["berkas"],
                f"💾 Backup manual oleh {_oleh(request)}\n{j['pelanggan']} pelanggan, {j['paket']} paket, "
                f"{j['tagihan']} tagihan, {j.get('transaksi', 0)} transaksi", cid,
            ) for cid in _tujuan_backup())
        except RuntimeError as e:
            info["terkirim_telegram"] = False
            info["galat_telegram"] = str(e)
        info["peringatan_perangkat"] = _kirim_backup_perangkat(info["perangkat"], mingguan=True, senyap=False)
    return info
  
@app.post("/api/test-telegram")
def test_telegram(request: Request):
    _wajib_admin(request)
    url = f"https://api.telegram.org/bot{CONFIG['TELEGRAM_BOT_TOKEN']}/sendMessage"
    try:
        r = requests.post(url, data={"chat_id": CONFIG["TELEGRAM_CHAT_ID"],
                                     "text": f"✅ Tes notifikasi dari dashboard oleh {request.state.user}."}, timeout=10)
        ok = r.ok and r.json().get("ok")
    except Exception as e:
        raise HTTPException(status_code=502, detail=_samarkan(f"Telegram tidak terjangkau: {e}"))
    if not ok:
        raise HTTPException(status_code=502, detail="Telegram menolak pesan. Cek TELEGRAM_BOT_TOKEN dan TELEGRAM_CHAT_ID.")
    return {"ok": True}



# ============================================================
# 9. PERANGKAT PELANGGAN (TR-069 lewat GenieACS) & DIAGNOSA
# ============================================================
# GenieACS berjalan di VPS. INDESO hanya memakai NBI (REST API, port 7557) yang
# dilindungi password lewat nginx — lihat docs/genieacs.md. ONU dicocokkan ke
# pelanggan lewat nomor seri GPON (sama dengan yang dibaca dari OLT) atau username
# PPPoE yang tersimpan di ONU. Password WiFi tidak pernah disimpan/dicatat di INDESO.

CONFIG.update({
    "GENIEACS_URL": _env("GENIEACS_URL", "").rstrip("/"),     # mis. https://acs.contoh.id/nbi
    "GENIEACS_USER": _env("GENIEACS_USER", ""),
    "GENIEACS_PASS": _env("GENIEACS_PASS", ""),
    "GENIEACS_TIMEOUT": int(_env("GENIEACS_TIMEOUT", "15")),
})

_KUNCI_WIFI = ("KeyPassphrase", "PreSharedKey.1.KeyPassphrase", "PreSharedKey.1.PreSharedKey")
# Huawei (HG8145V5) melaporkan KeyPassphrase tapi menolak diisi (9007 Invalid parameter value); password WPA-nya
# diterima di PreSharedKey.1.PreSharedKey.
_KUNCI_WIFI_HUAWEI = ("PreSharedKey.1.PreSharedKey", "PreSharedKey.1.KeyPassphrase", "KeyPassphrase")


def _boleh_tulis(doc: dict, path: str) -> bool:
    p = _param(doc, path)
    return "_value" in p and p.get("_writable") is not False


def _lengkapi_wifi_zte(doc: dict, indeks: list) -> dict:
    """ONU ZTE (mis. F670L V9) menyimpan nama WiFi yang dipakai saat menyala di WLANConfiguration.N.Name dan sandi WPA
    yang dipakai di PreSharedKey.1.KeyPassphrase. Mengubah SSID/KeyPassphrase saja diterima ("sukses") tetapi nama
    kembali ke nilai lama setelah ONU mati dan sandi tidak berubah sama sekali (ONU Astri, Nov 2026). Kedua kolom itu
    sering belum terbaca ACS: minta ONU melaporkannya dulu (hanya membaca), lalu ambil dokumen terbaru."""
    if not _zte(doc):
        return doc
    kurang = [i for i in indeks
              if not _ada(doc, f"{_IGD}.LANDevice.1.WLANConfiguration.{i}.Name")
              or not _ada(doc, f"{_IGD}.LANDevice.1.WLANConfiguration.{i}.PreSharedKey.1.KeyPassphrase")]
    for i in kurang:
        try:
            _tugas_acs(doc["_id"], {"name": "refreshObject", "objectName": f"{_IGD}.LANDevice.1.WLANConfiguration.{i}"})
        except HTTPException as e:
            logger.warning(f"Baca ulang WLAN {i} {doc['_id']} gagal: {e.detail}")
    if not kurang:
        return doc
    try:
        baru = _acs("GET", "/devices/", params={"query": json.dumps({"_id": doc["_id"]})}).json()
        return baru[0] if baru else doc
    except (HTTPException, ValueError, IndexError):
        return doc


def _nilai_nama_sandi(doc: dict, b: str, ssid: Optional[str], pw: Optional[str]) -> tuple[list, bool]:
    """Parameter setParameterValues untuk nama & sandi satu WiFi. Hasil kedua: sandi bisa diatur atau tidak.
    ZTE: nama juga ditulis ke .Name, sandi ke PreSharedKey.1.KeyPassphrase (dan KeyPassphrase bila ada)."""
    nilai = []
    if ssid:
        nilai.append([f"{b}.SSID", ssid, "xsd:string"])
        if _zte(doc) and _boleh_tulis(doc, f"{b}.Name"):
            nilai.append([f"{b}.Name", ssid, "xsd:string"])
    bisa = True
    if pw:
        if _zte(doc):
            kunci = [k for k in ("PreSharedKey.1.KeyPassphrase", "KeyPassphrase") if _boleh_tulis(doc, f"{b}.{k}")]
        else:
            k = _kunci_wifi(doc, b)
            kunci = [k] if k else []
        bisa = bool(kunci)
        nilai += [[f"{b}.{k}", pw, "xsd:string"] for k in kunci]
    return nilai, bisa


def _kunci_wifi(doc: dict, b: str) -> Optional[str]:
    """Parameter password WiFi untuk WLANConfiguration `b`, sesuai urutan yang diterima pabrikan ONU."""
    huawei = "huawei" in str((doc.get("_deviceId") or {}).get("_Manufacturer") or "").lower()
    return next((k for k in (_KUNCI_WIFI_HUAWEI if huawei else _KUNCI_WIFI) if _ada(doc, f"{b}.{k}")), None)


def _acs_aktif() -> bool:
    return bool(CONFIG["GENIEACS_URL"])


def _acs(method: str, path: str, **kw):
    if not _acs_aktif():
        raise HTTPException(status_code=503, detail="Server ACS (GenieACS) belum diatur. Isi GENIEACS_URL di .env — lihat docs/genieacs.md.")
    auth = (CONFIG["GENIEACS_USER"], CONFIG["GENIEACS_PASS"]) if CONFIG["GENIEACS_USER"] else None
    try:
        r = requests.request(method, CONFIG["GENIEACS_URL"] + path, auth=auth,
                             timeout=kw.pop("timeout", CONFIG["GENIEACS_TIMEOUT"]), **kw)
    except requests.RequestException as e:
        logger.error(f"GenieACS tidak terjangkau: {e}")
        raise HTTPException(status_code=502, detail="Server ACS tidak terjangkau. Cek VPS dan koneksi internet.")
    if r.status_code in (401, 403):
        raise HTTPException(status_code=502, detail="Server ACS menolak login. Cek GENIEACS_USER/GENIEACS_PASS di .env.")
    return r


def _nilai(doc: dict, path: str):
    """Ambil _value parameter dari dokumen perangkat GenieACS (path bertitik)."""
    cur = doc
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur.get("_value") if isinstance(cur, dict) else None


def _ada(doc: dict, path: str) -> bool:
    cur = doc
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return False
        cur = cur[p]
    return isinstance(cur, dict)


def _anak(doc: dict, path: str) -> list[str]:
    cur = doc
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return []
        cur = cur[p]
    return sorted((k for k in cur if k.isdigit()), key=int) if isinstance(cur, dict) else []


def _sn_onu(username: str) -> Optional[str]:
    if _latest_data is None:
        return None
    onu = next((o for o in _latest_data.onu_list if o.pppoe_username == username), None)
    return onu.serial_number if onu else None


_acs_onu_lama: dict = {}     # username -> ringkasan ONU lama yang tertolak (untuk pesan ke admin)


def _cari_perangkat(username: str) -> Optional[dict]:
    """Cari dokumen ONU di GenieACS: nomor seri GPON dari OLT → id tersimpan → username PPPoE.
    Nomor seri didahulukan: bila ONU pelanggan diganti, dokumen ONU lama masih ada di GenieACS
    (dengan id tersimpan & username PPPoE yang sama), jadi id tersimpan saja bisa salah ONU.
    Dokumen yang ternyata milik ONU lama (SN/merek beda dengan yang terbaca OLT) tidak dipakai."""
    with db() as conn:
        r = conn.execute("SELECT acs_id FROM pelanggan WHERE username=?", (username,)).fetchone()
    if r is None:
        raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
    queries = []
    sn = _sn_onu(username)
    if sn:
        queries.append(_query_sn(sn))
    if r["acs_id"]:
        queries.append({"_id": r["acs_id"]})
    queries.append(_query_pppoe(username))
    _acs_onu_lama.pop(username, None)
    for q in queries:
        res = _acs("GET", "/devices/", params={"query": json.dumps(q)})
        docs = [d for d in res.json() if not _dok_acs_milik_lain(d, username)] if res.ok else []
        if docs:
            # Beberapa dokumen cocok (mis. ONU lama & baru sama-sama menyimpan username PPPoE):
            # pakai yang paling baru melapor. ONU bekas yang kini di rumah pelanggan lain tidak dipakai.
            doc = max(docs, key=lambda d: str(d.get("_lastInform") or ""))
            if _onu_lama(doc, sn):
                di = doc.get("_deviceId") or {}
                _acs_onu_lama[username] = {"sn_olt": sn, "lama": f"{di.get('_Manufacturer') or ''} "
                                           f"{di.get('_ProductClass') or ''} ({di.get('_SerialNumber') or '-'})".strip()}
                continue
            if doc["_id"] != r["acs_id"]:
                with db() as conn:
                    conn.execute("UPDATE pelanggan SET acs_id=? WHERE username=?", (doc["_id"], username))
                    conn.commit()
            return doc
    return None


def _onu_diam_menit(lapor_terakhir: Optional[str]) -> Optional[int]:
    """Menit sejak ONU terakhir lapor bila sudah melewati batas 'berhenti lapor', selain itu None."""
    menit = _lapor_terakhir_menit(lapor_terakhir)
    return menit if menit is not None and menit > _batas_diam_menit() else None


def _pesan_onu_diam(menit: int) -> str:
    lama = f"{menit // 1440} hari" if menit >= 1440 else (f"{menit // 60} jam" if menit >= 60 else f"{menit} menit")
    return (f"ONU tidak lapor ke server ACS sejak {lama} lalu, jadi perintah tidak dikirim (supaya tidak menumpuk di "
            "antrean). Biasanya WAN PPPoE ONU tidak lagi membawa layanan TR069, mis. setelah akun atau WAN diganti. "
            "Perbaiki TR-069 ONU (layanan WAN berisi TR069, atau kirim TR-069 dari OLT), lalu coba lagi.")


def _tolak_bila_onu_diam(acs_id: str) -> None:
    """Perintah ke ONU yang berhenti lapor tidak pernah dijalankan dan hanya menumpuk di antrean GenieACS."""
    try:
        r = _acs("GET", "/devices/", params={"query": json.dumps({"_id": acs_id}), "projection": "_lastInform"}, timeout=10)
        lapor = ((r.json() if r.ok else []) or [{}])[0].get("_lastInform")
    except (HTTPException, ValueError, IndexError):
        return
    menit = _onu_diam_menit(lapor)
    if menit is not None:
        raise HTTPException(status_code=409, detail=_pesan_onu_diam(menit))


class KetukanGagal(HTTPException):
    """ACS tidak berhasil mengetuk ONU (offline, tidak terjangkau, atau kredensial ketukan berbeda). Perintahnya
    sudah dihapus dari GenieACS."""
    def __init__(self, detail: str):
        super().__init__(status_code=409, detail=detail)


class TugasDitolak(HTTPException):
    """ONU terhubung tapi menolak perintahnya (fault). Rinciannya di .fault (pesan, kode, parameter, sibuk);
    perintah & catatan fault-nya sudah dihapus dari GenieACS."""
    def __init__(self, fault: dict):
        super().__init__(status_code=409, detail=fault.get("pesan") or "ONU menolak perintah.")
        self.fault = fault


_TUNGGU_SELESAI_DETIK = 20   # tambahan menunggu ONU yang sudah diketuk tapi belum selesai menjalankan perintah


def _tugas_acs(acs_id: str, tugas: dict, tunggu: int = 20) -> dict:
    """Kirim perintah, ketuk ONU (connection request), lalu tunggu hasilnya. Tidak ada perintah antre: hasilnya
    hanya {"status": "selesai"}, atau gagal (KetukanGagal, TugasDitolak, 409 ONU berhenti lapor, 504 tidak selesai)
    dengan perintah & catatan fault-nya sudah dihapus dari GenieACS. Perintah yang gagal baru dikirim lagi bila
    admin mengulanginya, jadi tidak ada yang jalan belakangan tanpa ditunggui (reboot mendadak, hapus WAN yang
    nomornya sudah bergeser, tes kecepatan setelah jendela Diagnosa ditutup)."""
    from urllib.parse import quote
    _tolak_bila_onu_diam(acs_id)
    if "objectName" in tugas:
        # GenieACS menolak path berakhiran titik ("Invalid parameter path", fault script.Error).
        tugas = dict(tugas, objectName=str(tugas["objectName"]).rstrip("."))
    r = _acs("POST", f"/devices/{quote(acs_id, safe='')}/tasks",
             params={"connection_request": "", "timeout": str(tunggu * 1000)}, json=tugas, timeout=tunggu + 10)
    try:
        tid = (r.json() or {}).get("_id")
    except ValueError:
        tid = None
    alasan = str(getattr(r, "reason", "") or "")
    if r.status_code in (200, 202):
        try:
            with db("riwayat", polos=True) as conn:
                conn.execute("INSERT INTO acs_tugas VALUES (?,?,?,?,?)",
                             (datetime.now().isoformat(timespec="seconds"), acs_id, tugas.get("name"),
                              1 if r.status_code == 200 else 0, None if r.status_code == 200 else alasan[:200]))
                conn.commit()
        except sqlite3.Error as e:
            logger.warning(f"Gagal mencatat tugas ACS: {e}")
    if r.status_code == 200:
        return {"status": "selesai", "tugas_id": tid}
    if r.status_code != 202:
        raise HTTPException(status_code=502, detail=f"Server ACS menolak perintah (HTTP {r.status_code}): {r.text[:150]}")
    a = alasan.lower()
    if "offline" in a or "connection request" in a:
        # "Device is offline" / "Connection request error: …": ketukan gagal, ONU belum menerima apa pun.
        if tid:
            _hapus_tugas_acs(acs_id, tid)
        if "credential" in a:
            _pulihkan_ketukan(acs_id)
            raise KetukanGagal("ONU menolak ketukan ACS karena kredensialnya berubah (biasanya setelah ONU di-reset atau "
                               "pengaturan TR-069 dikirim ulang dari OLT). Perintah dibatalkan. Kredensial dipasang ulang "
                               "otomatis saat ONU lapor rutin berikutnya (paling lama ±15 menit); setelah itu ulangi perintah ini.")
        raise KetukanGagal("ONU tidak bisa diketuk langsung (ONU mati/offline, atau jalur ACS ke ONU terputus). "
                           "Perintah dibatalkan; ulangi setelah ONU online.")
    # ONU sudah tersambung ke ACS: perintahnya ditolak ("Task faulted") atau belum selesai saat batas waktu.
    st = _tunggu_tugas(acs_id, tid, _TUNGGU_SELESAI_DETIK) if tid else {"status": "selesai"}
    if st["status"] == "selesai":
        return {"status": "selesai", "tugas_id": tid}
    _hapus_tugas_acs(acs_id, tid)
    if st["status"] == "gagal":
        raise TugasDitolak(st)
    raise HTTPException(status_code=504, detail=f"ONU tidak menyelesaikan perintah dalam {tunggu + _TUNGGU_SELESAI_DETIK} "
                                                "detik, jadi perintah dibatalkan. ONU mungkin sudah menjalankan sebagian; "
                                                "periksa dulu sebelum mengulang.")


def _tunggu_tugas(acs_id: str, tid: str, detik: int) -> dict:
    """Status perintah yang ONU-nya sudah diketuk, ditunggu sampai selesai/ditolak atau `detik` habis."""
    batas = time.monotonic() + detik
    while True:
        st = _status_tugas(acs_id, tid)
        if st["status"] != "berjalan" or time.monotonic() >= batas:
            return st
        time.sleep(2)


_TAG_PULIHKAN = "pulihkan_ketukan"


def _pulihkan_ketukan(acs_id: str) -> bool:
    """GenieACS: "Incorrect connection request credentials". Kredensial ketukan di ONU berubah tanpa sepengetahuan
    ACS (setelah ONU di-reset atau TR-069 dikirim ulang dari OLT + restart; restart biasa tidak). Password tidak
    bisa dibaca balik dari ONU, jadi GenieACS mengira kredensialnya masih terpasang. Tanpa perintah antre: ONU
    diberi tanda (tag); provision indeso-default melihat tanda itu saat ONU lapor berikutnya, memasang ulang
    kredensial, lalu menghapus tandanya."""
    from urllib.parse import quote
    try:
        r = _acs("POST", f"/devices/{quote(acs_id, safe='')}/tags/{_TAG_PULIHKAN}", timeout=10)
    except HTTPException:
        return False
    if r.ok:
        logger.info(f"Ketukan ke {acs_id} ditolak (kredensial berubah): dipasang ulang saat ONU lapor berikutnya")
    return r.ok


def _param_ditolak(detail) -> list[str]:
    """Nama parameter yang ditolak ONU dari detail fault GenieACS (SetParameterValuesFault)."""
    hasil = []
    if isinstance(detail, dict):
        for k, v in detail.items():
            if k.lower() == "parametername" and isinstance(v, str):
                hasil.append(v)
            else:
                hasil += _param_ditolak(v)
    elif isinstance(detail, list):
        for v in detail:
            hasil += _param_ditolak(v)
    return hasil


def _rincian_fault(detail) -> list[str]:
    """'IPPingDiagnostics: Internal error (9002)' per kolom yang ditolak (SetParameterValuesFault)."""
    hasil = []
    if isinstance(detail, dict):
        nama = detail.get("parameterName") or detail.get("ParameterName")
        if isinstance(nama, str) and nama.strip():
            bagian = nama.rstrip(".").rsplit(".", 1)[-1]
            alasan = str(detail.get("faultString") or detail.get("FaultString") or "").strip()
            kode = str(detail.get("faultCode") or detail.get("FaultCode") or "").strip()
            hasil.append(bagian + (f": {alasan}" if alasan else "") + (f" ({kode})" if kode else ""))
        else:
            for v in detail.values():
                hasil += _rincian_fault(v)
    elif isinstance(detail, list):
        for v in detail:
            hasil += _rincian_fault(v)
    return hasil


def _status_tugas(acs_id: str, tid: str) -> dict:
    """berjalan = ONU sudah diketuk tapi belum selesai; gagal = ONU menolak (fault); selesai = sudah dijalankan."""
    q = json.dumps({"device": acs_id})
    r = _acs("GET", "/faults/", params={"query": q})
    for f in (r.json() if r.ok else []):
        if f.get("channel") == f"task_{tid}":
            ditolak = [p.rstrip(".").rsplit(".", 1)[-1] for p in _param_ditolak(f.get("detail")) if p.strip()]
            rinci = _rincian_fault(f.get("detail"))
            sibuk = any("internal error" in r.lower() or "(9002)" in r for r in rinci)
            return {"status": "gagal", "fault_id": f.get("_id"), "kode": f.get("code"), "parameter": ditolak,
                    "sibuk": sibuk,
                    "pesan": f"ONU menolak perintah ({f.get('code')}): {str(f.get('message') or '')[:200]}"
                             + (f" — {'; '.join(rinci[:4])}" if rinci else "")
                             + (". ONU sedang sibuk atau fitur diagnosanya macet: coba lagi 5–10 menit lagi, "
                                "atau Reboot ONU bila tetap gagal." if sibuk else "")}
    r = _acs("GET", "/tasks/", params={"query": q})
    if r.ok and any(str(t.get("_id")) == tid for t in r.json()):
        return {"status": "berjalan"}
    return {"status": "selesai"}


def _band_wifi(doc: dict, b: str, ssid: str) -> str:
    """2,4 / 5 GHz: dari channel, parameter band (nama berbeda per vendor), standar, atau nama SSID."""
    ch = str(_nilai(doc, f"{b}.Channel") or "")
    if ch.isdigit() and int(ch) > 0:
        return "5 GHz" if int(ch) > 14 else "2,4 GHz"
    cur = doc
    for p in b.split("."):
        cur = cur.get(p, {}) if isinstance(cur, dict) else {}
    for k, v in (cur.items() if isinstance(cur, dict) else []):
        # ZTE punya X_ZTE-COM_BandWidth (20/40 MHz) — itu lebar kanal, bukan frekuensi
        if "Width" in k or "Steering" in k:
            continue
        if ("Band" in k or "Frequency" in k) and isinstance(v, dict) and v.get("_value") not in (None, ""):
            return "5 GHz" if "5" in str(v["_value"]) else "2,4 GHz"
    std = str(_nilai(doc, f"{b}.Standard") or "").lower()
    if std and ("ac" in std or "ax" in std or std in ("a", "a,n", "an")):
        return "5 GHz"
    return "5 GHz" if re.search(r"5\s*g", ssid or "", re.I) else "2,4 GHz"


_POLA_WAN_PPP = re.compile(rf"^{_IGD}\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.WANPPPConnection\.\d+$")


def _daftar_wan_ppp(doc: dict) -> list[dict]:
    """Semua WAN di ONU: PPPoE (WANPPPConnection) dan IP/bridge (WANIPConnection), dengan username, IP, status,
    jenis layanan (bila dilaporkan)."""
    hasil = []
    for d in _anak(doc, f"{_IGD}.WANDevice"):
        for w in _anak(doc, f"{_IGD}.WANDevice.{d}.WANConnectionDevice"):
            for jenis, obj in (("pppoe", "WANPPPConnection"), ("ip", "WANIPConnection")):
                for p in _anak(doc, f"{_IGD}.WANDevice.{d}.WANConnectionDevice.{w}.{obj}"):
                    b = f"{_IGD}.WANDevice.{d}.WANConnectionDevice.{w}.{obj}.{p}"
                    ip = str(_nilai(doc, f"{b}.ExternalIPAddress") or "")
                    status = str(_nilai(doc, f"{b}.ConnectionStatus") or "")
                    layanan = next((str(v.get("_value")) for k, v in _param(doc, b).items()
                                    if "ServiceList" in k and isinstance(v, dict) and v.get("_value")), None)
                    hasil.append({"path": b, "jenis": jenis, "username": _nilai(doc, f"{b}.Username"),
                                  "ip": ip or None, "status": status or None, "layanan": layanan,
                                  "tipe": _nilai(doc, f"{b}.ConnectionType"), "nama": _nilai(doc, f"{b}.Name"),
                                  "tersambung": bool(ip and ip != "0.0.0.0") or status.lower() == "connected"})
    return hasil


def _boleh_hapus_wan(wan: list[dict], w: dict, username: str) -> tuple[bool, str]:
    """Aturan hapus WAN dari INDESO (sama untuk tombol & endpoint), beserta alasan bila tidak boleh."""
    if w.get("jenis") != "pppoe":
        return False, "WAN jenis IP/bridge (bisa untuk TR-069/IPTV): tidak dihapus dari INDESO"
    if w["tersambung"]:
        return False, "sedang tersambung"
    if str(w["username"] or "").lower() == username.lower():
        return False, "memakai akun PPPoE pelanggan ini"
    if not any(x["tersambung"] for x in wan if x["path"] != w["path"]):
        return False, "tidak ada WAN lain yang tersambung; dibiarkan supaya ONU tetap terjangkau ACS"
    return True, ""


_POLA_BACKHAUL = re.compile(r"(?i)^backhaul")
# Slot SSID tambahan bawaan firmware (mis. ZTE "Netsphere_…"): bukan WiFi pelanggan. Tidak ditampilkan di portal dan
# tidak dipilih sebagai WiFi utama; di dashboard tetap terlihat (terlipat) dan tetap ikut dicek kesehatan WiFi-nya.
_POLA_SLOT_TAMBAHAN = re.compile(r"(?i)^netsphere")


def _ringkas_perangkat(doc: dict) -> dict:
    di = doc.get("_deviceId", {})
    wlan = []
    mac_wifi = {}      # MAC perangkat yang sedang tersambung ke pemancar WiFi -> nama WiFi
    sinyal = {}        # MAC -> sinyal WiFi (dBm) bila ONU melaporkan (nama parameter beda per vendor)
    band_mac = {}
    for i in _anak(doc, f"{_IGD}.LANDevice.1.WLANConfiguration"):
        b = f"{_IGD}.LANDevice.1.WLANConfiguration.{i}"
        ssid = _nilai(doc, f"{b}.SSID")
        if ssid is None or _POLA_BACKHAUL.match(str(ssid)):
            continue      # backhaul mesh (Huawei "BackhaulSSID…"): bukan WiFi pelanggan, jangan diganti
        kunci = _kunci_wifi(doc, b)
        # Sebagian ONU (mis. Fiberhome) tidak mengisi TotalAssociations; pakai yang terbesar.
        total = _nilai(doc, f"{b}.TotalAssociations")
        klien = max(int(total) if str(total or "").isdigit() else 0, len(_anak(doc, f"{b}.AssociatedDevice")))
        band = _band_wifi(doc, b, ssid)
        for j in _anak(doc, f"{b}.AssociatedDevice"):
            mac = str(_nilai(doc, f"{b}.AssociatedDevice.{j}.AssociatedDeviceMACAddress") or "").upper()
            if mac:
                mac_wifi[mac] = ssid
                band_mac[mac] = band
                for k, v in _param(doc, f"{b}.AssociatedDevice.{j}").items():
                    if isinstance(v, dict) and re.search(r"rssi|signalstrength", k, re.I):
                        try:
                            dbm = float(v.get("_value"))
                        except (TypeError, ValueError):
                            continue
                        if -100 <= dbm < 0:
                            sinyal[mac] = dbm
                            break
        par_lebar, lebar = _lebar_kanal(doc, b)
        wlan.append({"index": int(i), "ssid": ssid, "aktif": _nilai(doc, f"{b}.Enable") in (True, "true", "1", 1),
                     "channel": _nilai(doc, f"{b}.Channel"), "standar": _nilai(doc, f"{b}.Standard"),
                     "band": band, "klien": klien, "bisa_ganti_password": kunci is not None,
                     "lebar": lebar, "pilihan_lebar": list(_PILIHAN_LEBAR.get(band, ())) if par_lebar else [],
                     "tambahan": bool(_POLA_SLOT_TAMBAHAN.match(str(ssid)))})
    host = []
    for i in _anak(doc, f"{_IGD}.LANDevice.1.Hosts.Host"):
        b = f"{_IGD}.LANDevice.1.Hosts.Host.{i}"
        aktif = _nilai(doc, f"{b}.Active")
        host.append({"nama": _nilai(doc, f"{b}.HostName") or "-", "ip": _nilai(doc, f"{b}.IPAddress"),
                     "mac": _nilai(doc, f"{b}.MACAddress"), "aktif": aktif in (True, "true", "1", 1),
                     "antarmuka": _nilai(doc, f"{b}.InterfaceType")})
    # Tabel host (DHCP) sering tetap "aktif" sampai sewa IP habis walau HP sudah pergi. Bila ONU memberi
    # daftar perangkat yang benar-benar tersambung ke WiFi, itu yang dipakai untuk perangkat WiFi.
    for h in host:
        mac = str(h["mac"] or "").upper()
        if mac in mac_wifi:
            h["wifi"] = mac_wifi[mac]
            h["band"] = band_mac.get(mac)
            h["sinyal_dbm"] = sinyal.get(mac)
            h["aktif"] = True
        elif mac_wifi and "802.11" in str(h["antarmuka"] or "") and h["aktif"]:
            h["aktif"] = False
            h["catatan"] = "tercatat di ONU, tidak sedang tersambung ke WiFi"
    host_wifi = sum(1 for h in host if h["aktif"] and "802.11" in str(h["antarmuka"] or ""))
    if host_wifi and not any(w["klien"] for w in wlan):
        for w in wlan:
            w["klien"] = None          # ONU tidak melaporkan jumlah klien per WiFi
    wan_ip = None
    for w in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice"):
        for p in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection"):
            ip = _nilai(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection.{p}.ExternalIPAddress")
            if ip and ip != "0.0.0.0":       # WAN sisa lama yang tidak tersambung melapor 0.0.0.0
                wan_ip = wan_ip or ip
    # Waktu data perangkat terakhir dibaca dari ONU (cap waktu terbaru di tabel host / daftar klien WiFi).
    waktu = []
    for h_i in _anak(doc, f"{_IGD}.LANDevice.1.Hosts.Host"):
        waktu.append(str(_param(doc, f"{_IGD}.LANDevice.1.Hosts.Host.{h_i}.Active").get("_timestamp") or ""))
    for w in wlan:
        waktu.append(str(_param(doc, f"{_IGD}.LANDevice.1.WLANConfiguration.{w['index']}.TotalAssociations").get("_timestamp") or ""))
    perangkat_waktu = max(waktu) if any(waktu) else None
    uptime = _nilai(doc, f"{_IGD}.DeviceInfo.UpTime")
    uptime = int(uptime) if str(uptime or "").isdigit() else None
    if uptime is not None:
        # UpTime hanya benar saat dibaca; tambahkan waktu sejak dibaca supaya tidak "berhenti" di angka lama.
        lalu = _lapor_terakhir_detik(_param(doc, f"{_IGD}.DeviceInfo.UpTime").get("_timestamp"))
        uptime += max(0, lalu or 0)
    return {
        "id": doc.get("_id"), "pabrikan": di.get("_Manufacturer"), "model": di.get("_ProductClass"),
        "serial": di.get("_SerialNumber"), "firmware": _nilai(doc, f"{_IGD}.DeviceInfo.SoftwareVersion"),
        "uptime_detik": uptime,
        "lapor_terakhir": doc.get("_lastInform"), "wan_ip": wan_ip,
        "wifi": wlan, "perangkat": host, "perangkat_aktif": sum(1 for h in host if h["aktif"]),
        "perangkat_wifi": host_wifi,
        "perangkat_menit_lalu": _lapor_terakhir_menit(perangkat_waktu),
        "wan": _daftar_wan_ppp(doc),
    }


def _lapor_terakhir_detik(teks: Optional[str]) -> Optional[int]:
    if not teks:
        return None
    try:
        t = datetime.fromisoformat(str(teks).replace("Z", "+00:00"))
        return int((datetime.now(t.tzinfo) - t).total_seconds())
    except ValueError:
        return None


def _lapor_terakhir_menit(teks: Optional[str]) -> Optional[int]:
    if not teks:
        return None
    try:
        t = datetime.fromisoformat(teks.replace("Z", "+00:00"))
        return int((datetime.now(t.tzinfo) - t).total_seconds() // 60)
    except ValueError:
        return None


def _segarkan_perangkat(doc: dict) -> dict:
    """Ambil ulang hanya yang berubah cepat: tabel host, klien tiap WiFi yang menyala, dan status SSID.
    Jauh lebih kecil dari refreshObject seluruh LANDevice (ZTE: 8 slot WLAN + host, bisa ±30 detik).
    Tugas kecil dititipkan dulu, lalu satu ketukan ONU menjalankan semuanya dalam satu sesi. Bila gagal, semuanya
    dihapus lagi (tanpa antre)."""
    from urllib.parse import quote
    menit = _onu_diam_menit(doc.get("_lastInform"))
    if menit is not None:
        return {"status": "diam", "pesan": _pesan_onu_diam(menit)}
    wlan = f"{_IGD}.LANDevice.1.WLANConfiguration"
    idx = _anak(doc, wlan)
    nyala = [i for i in idx if _nilai(doc, f"{wlan}.{i}.Enable") in (True, "true", "1", 1)] or idx[:1]
    tugas = [{"name": "refreshObject", "objectName": f"{wlan}.{i}.AssociatedDevice"} for i in nyala]
    tugas.append({"name": "refreshObject", "objectName": f"{_IGD}.WANDevice.1.WANConnectionDevice"})
    tugas.append({"name": "refreshObject", "objectName": f"{_IGD}.LANDevice.1.Hosts"})
    params = [f"{wlan}.{i}.{k}" for i in idx for k in ("SSID", "Enable", "Channel", "TotalAssociations")
              if _ada(doc, f"{wlan}.{i}.{k}")]
    if _ada(doc, f"{_IGD}.DeviceInfo.UpTime"):
        params.append(f"{_IGD}.DeviceInfo.UpTime")
    if params:
        tugas.insert(0, {"name": "getParameterValues", "parameterNames": params})
    _bersihkan_tertahan(doc["_id"])
    ids = []
    try:
        for t in tugas[:-1]:
            x = _acs("POST", f"/devices/{quote(doc['_id'], safe='')}/tasks", json=t, timeout=15)
            try:
                ids.append((x.json() or {}).get("_id"))
            except ValueError:
                pass
        hasil = _tugas_acs(doc["_id"], tugas[-1], tunggu=25)
    except HTTPException as e:
        pesan = str(e.detail)
        if not isinstance(e, KetukanGagal):
            # Bacaan sebelumnya yang ditolak ONU menahan bacaan terakhir: sebutkan alasan penolakannya.
            tolak = next((st for st in (_status_tugas(doc["_id"], t) for t in ids if t) if st["status"] == "gagal"), None)
            pesan = tolak["pesan"] if tolak else pesan
        hasil = {"status": "gagal", "pesan": pesan}
    for tid in ids:
        if tid:
            _hapus_tugas_acs(doc["_id"], tid)   # yang sudah dijalankan tidak ada lagi; sisanya dibuang (tanpa antre)
    return hasil


def _info_acs(username: str, segarkan: bool = False) -> dict:
    doc = _cari_perangkat(username)
    if not doc:
        lama = _acs_onu_lama.get(username)
        if lama:
            return {"terhubung": False, "diganti": True, "pesan": (
                f"ONU pelanggan ini sudah diganti: OLT membaca ONU baru {lama['sn_olt']}, sedangkan data di ACS masih "
                f"milik ONU lama {lama['lama']}. ONU baru belum lapor ke ACS. Kirim pengaturan TR-069 dari OLT di bawah; "
                "untuk ZTE pastikan juga WAN PPPoE-nya berjenis INTERNET_TR069, lalu reboot ONU.")}
        return {"terhubung": False, "pesan": "ONU pelanggan ini belum terdaftar di server ACS. Pastikan TR-069 di ONU sudah "
                                              "diarahkan ke server ACS (lihat docs/genieacs.md)."}
    hasil_segar = None
    if segarkan:
        hasil_segar = _segarkan_perangkat(doc)
        doc = _cari_perangkat(username) or doc
    info = _ringkas_perangkat(doc)
    info["lapor_menit_lalu"] = _lapor_terakhir_menit(info["lapor_terakhir"])
    for w in info["wan"]:
        w["hapus"], w["alasan"] = _boleh_hapus_wan(info["wan"], w, username)
    # ONU lapor rutin tiap ACS_ONU_INTERVAL. Lewat dari 3x itu (min. 45 menit) berarti ONU berhenti lapor,
    # mis. di-reset pabrik (pengaturan TR-069 hilang): data di bawahnya adalah laporan TERAKHIR, bukan keadaan sekarang.
    info["diam"] = info["lapor_menit_lalu"] is not None and info["lapor_menit_lalu"] > _batas_diam_menit()
    return {"terhubung": True, "perangkat": info, "segarkan": hasil_segar}


@app.get("/api/acs/status")
def acs_status(request: Request):
    _wajib_admin(request)
    if not _acs_aktif():
        return {"aktif": False}
    r = _acs("GET", "/devices/", params={"query": "{}", "projection": "_id"}, timeout=10)
    return {"aktif": True, "terjangkau": r.ok, "jumlah_perangkat": len(r.json()) if r.ok else None}


@app.get("/api/acs/{username}")
def acs_info(username: str, request: Request, segarkan: bool = False):
    _wajib_admin(request)
    return _info_acs(username, segarkan)


class WifiIn(BaseModel):
    index: int
    ssid: Optional[str] = None
    password: Optional[str] = None
    lebar: Optional[str] = None      # lebar kanal: 20MHz / 40MHz / 80MHz (80 hanya 5 GHz)


# Lebar kanal WiFi per merek: parameter -> kode per pilihan (None = nilainya ditulis apa adanya).
# ZTE F670L punya dua parameter bernilai teks ("20MHz"/"40MHz"/"80MHz"): keduanya diisi supaya tidak bertentangan.
# FiberHome HG6145D2 memakai kode angka (urutan pilihan di web ONU: Auto, 20, 40, 80; 3 = 80 MHz dicocokkan
# owner dengan web ONU SERVER).
_KODE_LEBAR_FH = {"20MHz": "1", "40MHz": "2", "80MHz": "3"}
_LEBAR_KANAL = (("X_ZTE-COM_OperatingChannelBandwidth", None), ("BandWidth", None), ("X_FH_ChannelWidth", _KODE_LEBAR_FH))
_PILIHAN_LEBAR = {"2,4 GHz": ("20MHz", "40MHz"), "5 GHz": ("20MHz", "40MHz", "80MHz")}


def _lebar_kanal(doc: dict, b: str) -> tuple[list[tuple[str, Optional[dict]]], Optional[str]]:
    """([(parameter lebar kanal yang bisa diubah, kode)], nilai sekarang dalam bentuk "20MHz"/"Auto") untuk `b`."""
    par = [(k, kode) for k, kode in _LEBAR_KANAL
           if _ada(doc, f"{b}.{k}") and _param(doc, f"{b}.{k}").get("_writable") is not False]
    if not par:
        return [], None
    k, kode = par[0]
    v = _nilai(doc, f"{b}.{k}")
    if kode:
        balik = {str(x): t for t, x in kode.items()}
        v = balik.get(str(v), "Auto" if str(v) == "0" else v)
    return par, v


@app.post("/api/acs/{username}/wifi")
def acs_ganti_wifi(username: str, d: WifiIn, request: Request):
    _wajib_admin(request)
    return _ganti_wifi(username, d, _oleh(request))


def _ganti_wifi(username: str, d: WifiIn, oleh: str) -> dict:
    """Ganti nama/password/lebar kanal satu WiFi lewat ACS (dipakai admin dan portal pelanggan)."""
    ssid = (d.ssid or "").strip()
    pw = d.password or ""
    lebar = (d.lebar or "").strip() or None
    if not ssid and not pw and not lebar:
        raise HTTPException(status_code=400, detail="Isi nama WiFi baru, password baru, atau lebar kanal.")
    if ssid and not (1 <= len(ssid) <= 32 and ssid.isprintable()):
        raise HTTPException(status_code=400, detail="Nama WiFi 1–32 karakter.")
    if pw and not (8 <= len(pw) <= 63 and all(32 <= ord(c) < 127 for c in pw)):
        raise HTTPException(status_code=400, detail="Password WiFi 8–63 karakter, huruf/angka/simbol biasa (tanpa emoji).")
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    b = f"{_IGD}.LANDevice.1.WLANConfiguration.{d.index}"
    if _nilai(doc, f"{b}.SSID") is None:
        raise HTTPException(status_code=404, detail="Jaringan WiFi itu tidak ditemukan di ONU.")
    if ssid or pw:
        doc = _lengkapi_wifi_zte(doc, [d.index])
    nilai, bisa = _nilai_nama_sandi(doc, b, ssid, pw)
    if pw and not bisa:
        raise HTTPException(status_code=400, detail="Model ONU ini tidak membuka pengaturan password WiFi lewat TR-069.")
    if lebar:
        par, _ = _lebar_kanal(doc, b)
        band = _band_wifi(doc, b, _nilai(doc, f"{b}.SSID"))
        if not par:
            raise HTTPException(status_code=400, detail="Model ONU ini tidak membuka pengaturan lebar kanal lewat TR-069.")
        if lebar not in _PILIHAN_LEBAR.get(band, ("20MHz", "40MHz")):
            raise HTTPException(status_code=400, detail=f"Lebar kanal {lebar} tidak tersedia untuk WiFi {band}.")
        for k, kode in par:
            tipe = _param(doc, f"{b}.{k}").get("_type") or "xsd:string"
            v = kode[lebar] if kode else lebar
            nilai.append([f"{b}.{k}", int(v) if kode and tipe in ("xsd:int", "xsd:unsignedInt") else v, tipe])
    _bersihkan_tertahan(doc["_id"])
    hasil = _tugas_acs(doc["_id"], {"name": "setParameterValues", "parameterValues": nilai})
    ubah = (["nama WiFi → " + ssid] if ssid else []) + (["password WiFi diganti"] if pw else []) \
        + ([f"lebar kanal → {lebar}"] if lebar else [])
    catat_aktivitas(oleh, "onu_wifi", f"{username} ({doc['_id']}) WiFi #{d.index}: {', '.join(ubah)}")
    return hasil


class HapusWanIn(BaseModel):
    path: str


@app.post("/api/acs/{username}/wan-hapus")
def acs_hapus_wan(username: str, d: HapusWanIn, request: Request):
    """Hapus WAN PPPoE sisa (tidak tersambung) dari ONU lewat TR-069 DeleteObject. Hanya WAN yang tidak
    tersambung, bukan akun PPPoE pelanggan ini, dan selama masih ada WAN lain yang tersambung (ONU tetap
    online & tetap terjangkau ACS)."""
    _wajib_admin(request)
    if not _POLA_WAN_PPP.match(d.path or ""):
        raise HTTPException(status_code=400, detail="Alamat WAN tidak valid.")
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    wan = _daftar_wan_ppp(doc)
    w = next((x for x in wan if x["path"] == d.path), None)
    if not w:
        raise HTTPException(status_code=404, detail="WAN itu tidak ada di ONU (mungkin sudah terhapus). Ambil data terbaru dulu.")
    boleh, alasan = _boleh_hapus_wan(wan, w, username)
    if not boleh:
        raise HTTPException(status_code=409, detail=f"WAN ini tidak dihapus: {alasan}.")
    _bersihkan_tertahan(doc["_id"])
    hasil = _tugas_acs(doc["_id"], {"name": "deleteObject", "objectName": d.path}, tunggu=25)
    catat_aktivitas(_oleh(request), "onu_hapus_wan",
                    f"{username} ({doc['_id']}) hapus WAN {d.path} (username {w['username'] or '-'})")
    return hasil


_PING_ONU = f"{_IGD}.IPPingDiagnostics"


class PingOnuIn(BaseModel):
    host: str = "google.com"
    jumlah: int = 10
    lewat_wan: bool = True      # arahkan ping lewat koneksi PPPoE (bukan jalur manajemen/LAN)
    minimal: bool = False       # hanya Host + jumlah + mulai (untuk ONU yang menolak Timeout/DataBlockSize)


def _wan_ppp_aktif(doc: dict) -> Optional[str]:
    """Path WANPPPConnection yang sedang tersambung (punya IP), untuk IPPingDiagnostics.Interface."""
    for w in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice"):
        for p in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection"):
            b = f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection.{p}"
            ip = str(_nilai(doc, f"{b}.ExternalIPAddress") or "")
            if ip and ip != "0.0.0.0":
                return b
    return None


def _param(doc: dict, path: str) -> dict:
    cur = doc
    for p in path.split("."):
        if not isinstance(cur, dict) or p not in cur:
            return {}
        cur = cur[p]
    return cur if isinstance(cur, dict) else {}


def _bersihkan_tugas_ping(acs_id: str) -> int:
    """Hapus perintah ping lama yang masih tertahan (mis. pernah ditolak ONU) beserta fault-nya.
    GenieACS mengirim ulang tugas yang tertahan setiap ONU lapor dan menggabungkannya dengan
    perintah baru dalam satu SetParameterValues, sehingga satu tugas rusak membuat semua ping
    berikutnya ikut ditolak (terjadi pada ZTE F609: 9003 terus-menerus)."""
    from urllib.parse import quote
    q = json.dumps({"device": acs_id})
    r = _acs("GET", "/tasks/", params={"query": q})
    n = 0
    for t in (r.json() if r.ok else []):
        pv = t.get("parameterValues") or []
        if t.get("name") == "setParameterValues" and any(str(p[0]).startswith(_PING_ONU) for p in pv if p):
            tid = str(t.get("_id"))
            _acs("DELETE", f"/tasks/{tid}")
            _acs("DELETE", f"/faults/{quote(acs_id + ':task_' + tid, safe='')}")
            n += 1
    if n:
        logger.info(f"{n} perintah ping lama yang tertahan dihapus untuk {acs_id}")
    return n


# Ping ONU tanpa coba-ulang otomatis: perintah yang ditolak langsung dihapus. ONU yang menolak cara
# "lewat WAN" diingat, sehingga permintaan ping berikutnya langsung memakai cara tanpa memilih WAN.
_ping_tugas: dict = {}          # id tugas -> (acs_id, lewat_wan, username, model)
_ping_tanpa_wan: set = set()    # acs_id yang menolak kolom Interface


def _cara_ping_model(model: str) -> Optional[str]:
    with db("riwayat", polos=True) as conn:
        r = conn.execute("SELECT cara FROM ping_cara2 WHERE model=?", (model,)).fetchone()
    return r[0] if r else None


def _catat_ping(asal, status: str, pesan: str = "", rata=None, hilang=None, belajar: bool = False) -> None:
    """Simpan hasil ping (sebelum tugas gagal dihapus dari ACS). belajar=True: model ONU ini menolak
    cara lewat WAN, jadi semua ONU bermodel sama langsung memakai cara tanpa WAN berikutnya."""
    acs_id, lewat_wan, username, model = (list(asal) + [None, None, None, None])[:4]
    with db("riwayat", polos=True) as conn:
        conn.execute("INSERT INTO ping_onu VALUES (?,?,?,?,?,?,?,?,?)",
                     (datetime.now().isoformat(timespec="seconds"), username, acs_id, model,
                      "wan" if lewat_wan else "tanpa_wan", status, (pesan or "")[:300], rata, hilang))
        if belajar and model:
            conn.execute("INSERT OR REPLACE INTO ping_cara2 VALUES (?,?,?)",
                         (model, "tanpa_wan", datetime.now().isoformat(timespec="seconds")))
        conn.commit()


def _bersihkan_tertahan(acs_id: str) -> int:
    """Hapus perintah yang ditolak ONU (fault) beserta tugasnya. GenieACS menjalankan perintah per ONU
    berurutan dan mengulang perintah yang gagal setiap ONU lapor; selama masih ada, perintah baru
    (mis. reboot) ikut tertahan di belakangnya dan tidak pernah jalan."""
    from urllib.parse import quote
    try:
        r = _acs("GET", "/faults/", params={"query": json.dumps({"device": acs_id})}, timeout=10)
    except HTTPException:
        return 0
    n = 0
    for f in (r.json() if r.ok else []):
        ch = str(f.get("channel") or "")
        if not ch.startswith("task_"):
            continue
        try:
            _acs("DELETE", f"/tasks/{ch[5:]}")
            _acs("DELETE", f"/faults/{quote(str(f.get('_id')), safe='')}")
            n += 1
        except HTTPException:
            pass
    if n:
        logger.info(f"{n} perintah tertahan dihapus untuk {acs_id} sebelum perintah baru")
    return n


def _hapus_tugas_acs(acs_id: str, tid: str) -> None:
    from urllib.parse import quote
    try:
        _acs("DELETE", f"/tasks/{tid}")
        _acs("DELETE", f"/faults/{quote(acs_id + ':task_' + tid, safe='')}")
    except HTTPException:
        pass


@app.post("/api/acs/{username}/ping")
def acs_ping_mulai(username: str, d: PingOnuIn, request: Request):
    """Suruh ONU pelanggan ping ke host (default google.com) lewat TR-069 IPPingDiagnostics.
    Hasilnya dibaca lewat GET /api/acs/{username}/ping setelah ONU selesai."""
    _wajib_admin(request)
    host = d.host.strip()
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
        raise HTTPException(status_code=400, detail="Alamat tujuan tidak valid (mis. google.com atau 8.8.8.8).")
    jumlah = max(3, min(d.jumlah, 30))
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    if not _ada(doc, _PING_ONU):
        raise HTTPException(status_code=400, detail="ONU ini tidak menyediakan tes ping lewat TR-069.")
    hasil = _mulai_ping(username, doc, host, jumlah, d.lewat_wan, d.minimal)
    catat_aktivitas(_oleh(request), "onu_ping", f"{username} ({doc['_id']}) ping {host} {jumlah}x")
    return hasil


def _mulai_ping(username: str, doc: dict, host: str, jumlah: int, lewat_wan: bool = True, minimal: bool = False) -> dict:
    _bersihkan_tugas_ping(doc["_id"])
    mulai = datetime.utcnow().isoformat(timespec="milliseconds") + "Z"
    # Tanpa Interface, sebagian ONU ping lewat jalur lain (mis. WAN manajemen/TR-069) yang
    # DNS-nya tidak jalan. Arahkan ke PPPoE internet pelanggan bila ONU menyediakan kolomnya.
    wan = _wan_ppp_aktif(doc) if lewat_wan and _ada(doc, f"{_PING_ONU}.Interface") else None
    model = _model_onu(doc)
    if minimal or doc["_id"] in _ping_tanpa_wan or _cara_ping_model(model) == "tanpa_wan":
        wan = None
    # Timeout/DataBlockSize sengaja tidak dikirim: bawaan ONU sudah wajar, dan makin sedikit
    # kolom makin kecil kemungkinan ditolak (teruji di ZTE F609 V7 & Fiberhome HG6145D2).
    nilai = ([[f"{_PING_ONU}.Interface", wan, "xsd:string"]] if wan else []) + [
             [f"{_PING_ONU}.Host", host, "xsd:string"],
             [f"{_PING_ONU}.NumberOfRepetitions", jumlah, "xsd:unsignedInt"],
             [f"{_PING_ONU}.DiagnosticsState", "Requested", "xsd:string"]]
    # Pakai tipe data yang dilaporkan ONU sendiri (mis. ZTE melaporkan NumberOfRepetitions
    # sebagai xsd:int): tipe yang tidak cocok dijawab sebagian ONU dengan 9003 Invalid arguments.
    # ONU yang belum pernah sukses ping sering belum punya tipe ini di ACS (hanya DiagnosticsState
    # yang terbaca), sehingga tipe bawaan yang salah terkirim dan ditolak terus (ZTEGD770288C).
    # Minta ONU melaporkan isi IPPingDiagnostics dulu.
    if any(not str(_param(doc, v[0]).get("_type") or "").startswith("xsd:") for v in nilai):
        try:
            _tugas_acs(doc["_id"], {"name": "refreshObject", "objectName": _PING_ONU}, tunggu=20)
            doc = _cari_perangkat(username) or doc
        except TugasDitolak as e:
            logger.warning(f"Gagal membaca tipe IPPingDiagnostics {doc['_id']}: {e.detail}")
    zte = "zte" in str((doc.get("_deviceId") or {}).get("_Manufacturer") or "").lower()
    for v in nilai:
        if zte and v[0].endswith(".NumberOfRepetitions") and not _param(doc, v[0]).get("_type"):
            v[2] = "xsd:int"          # tipe yang dilaporkan ZTE F609/F670L bila belum terbaca
    for v in nilai:
        tipe = _param(doc, v[0]).get("_type")
        if isinstance(tipe, str) and tipe.startswith("xsd:"):
            v[2] = tipe
    asal = (doc["_id"], bool(wan), username, model, host, jumlah)
    try:
        hasil = _tugas_acs(doc["_id"], {"name": "setParameterValues", "parameterValues": nilai})
    except TugasDitolak as e:
        return _ping_ditolak(username, doc, asal, e.fault)
    if hasil.get("tugas_id"):
        _ping_tugas[str(hasil["tugas_id"])] = asal
        while len(_ping_tugas) > 500:
            _ping_tugas.pop(next(iter(_ping_tugas)))
    return dict(hasil, mulai=mulai, host=host, jumlah=jumlah, lewat_wan=bool(wan), minimal=minimal)


def _ping_ditolak(username: str, doc: dict, asal: tuple, st: dict) -> dict:
    """ONU menolak perintah ping (fault). Perintahnya sudah dihapus dan tidak dicoba ulang otomatis, kecuali
    ping ke nama situs: ZTE menolaknya (9002 pada objek IPPingDiagnostics) dan di PITOYO (ZTEGD770288C) penolakan
    itu hilang setelah satu ping ke IP sukses (google.com kemudian 5/5, DNS WAN normal). Jadi bukan DNS rusak
    melainkan keadaan fitur diagnosa ONU: langsung diuji sekali dengan IP, memastikan koneksi ONU dan memulihkan
    fitur diagnosanya. Ditolak saat lewat WAN (kolom Interface): ONU ini memakai cara tanpa WAN berikutnya; seluruh
    model ONU ikut diganti bila ONU jelas menyebut kolom Interface (penolakan umum bisa karena hal lain)."""
    host_asal = asal[4]
    if host_asal and not re.fullmatch(r"[0-9.]+", host_asal):
        _catat_ping(asal, "nama_ditolak", f"Ping ke {host_asal} ditolak: {st['pesan']}")
        lanjut = _mulai_ping(username, doc, "8.8.8.8", asal[5], bool(asal[1]))
        return {"status": "nama_ditolak", "host": host_asal, "lanjut": lanjut,
                "pesan": f"ONU menolak ping ke {host_asal}. Sedang dicek dengan ping ke 8.8.8.8…"}
    ganti_cara = bool(asal[1])
    belajar_model = ganti_cara and "Interface" in (st.get("parameter") or [])
    pesan = st["pesan"]
    if ganti_cara:
        _ping_tanpa_wan.add(doc["_id"])
        pesan = (f"ONU menolak perintah ping lewat jalur WAN ({st.get('kode') or 'fault'}). Percobaan berikutnya "
                 "untuk ONU ini memakai cara tanpa memilih WAN; tekan Ping lagi.")
    _catat_ping(asal, "ditolak", st["pesan"], belajar=belajar_model)
    return {"status": "gagal", "pesan": pesan, "dihapus": True, "cara_berikutnya": "tanpa_wan" if ganti_cara else None}


@app.get("/api/acs/{username}/ping")
def acs_ping_hasil(username: str, request: Request, mulai: str, segarkan: bool = False, tugas: Optional[str] = None):
    """menunggu → ONU belum selesai / hasil belum terbaca; selesai → angka hasil ping. (Penolakan ONU sudah dijawab
    saat perintah dikirim.)"""
    _wajib_admin(request)
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    if segarkan:
        # Hasil belum masuk (ZTE tidak mengabari server saat ping selesai): baca langsung dari ONU. Bila gagal,
        # belum ada hasil; browser meminta lagi berikutnya.
        try:
            _tugas_acs(doc["_id"], {"name": "getParameterValues", "parameterNames": [
                f"{_PING_ONU}.{k}" for k in ("DiagnosticsState", "SuccessCount", "FailureCount",
                                             "AverageResponseTime", "MinimumResponseTime", "MaximumResponseTime")]}, tunggu=15)
            doc = _cari_perangkat(username) or doc
        except HTTPException as e:
            logger.info(f"Hasil ping {doc['_id']} belum terbaca: {e.detail}")
    st = _param(doc, f"{_PING_ONU}.DiagnosticsState")
    keadaan, waktu = st.get("_value"), str(st.get("_timestamp") or "")
    if not keadaan or keadaan in ("Requested", "None") or waktu < mulai:
        return {"status": "menunggu", "keadaan": keadaan}
    angka = lambda k: (lambda v: int(v) if str(v).lstrip("-").isdigit() else None)(_nilai(doc, f"{_PING_ONU}.{k}"))
    sukses, gagal = angka("SuccessCount"), angka("FailureCount")
    total = (sukses or 0) + (gagal or 0)
    hilang = round((gagal or 0) * 100 / total) if total else None
    asal = _ping_tugas.pop(tugas, None) if tugas else None
    if asal:
        _catat_ping(asal, "berhasil" if sukses else "tanpa_balasan", keadaan, angka("AverageResponseTime"), hilang)
    return {"status": "selesai", "keadaan": keadaan, "host": _nilai(doc, f"{_PING_ONU}.Host"),
            "sukses": sukses, "gagal": gagal,
            "hilang_persen": hilang,
            "rata_ms": angka("AverageResponseTime"), "min_ms": angka("MinimumResponseTime"),
            "maks_ms": angka("MaximumResponseTime")}


# ---- Speedtest dari ONU (TR-143 DownloadDiagnostics) ----
# Ping hanya paket kecil; keluhan "lemot tapi ping normal" butuh ukuran unduhan sungguhan dari rumah pelanggan.
_UNDUH_ONU = f"{_IGD}.DownloadDiagnostics"
_speed_tugas: dict = {}          # tugas_id -> (acs_id, username, model, url, lewat_wan, pemakaian sebelum tes, kecepatan tetap)
_speed_mulai_terakhir: dict = {}  # username -> waktu tes terakhir dimulai (tes beruntun mengotori angka pemakaian)
_speed_tanpa_wan: set = set()    # ONU yang menolak kolom Interface
_KEADAAN_UNDUH = {
    "Error_InitConnectionFailed": "ONU tidak bisa menghubungi server file uji (alamat salah / server mati / terblokir).",
    "Error_NoResponse": "Server file uji tidak menjawab.",
    "Error_TransferFailed": "Unduhan terputus di tengah jalan.",
    "Error_PasswordRequestFailed": "Server file uji meminta login.",
    "Error_LoginFailed": "Login ke server file uji ditolak.",
    "Error_NoTransferMode": "ONU tidak mendukung cara unduh ini.",
    "Error_NoPASV": "ONU tidak mendukung cara unduh ini.",
    "Error_IncorrectSize": "Ukuran file uji tidak sesuai.",
    "Error_Timeout": "Unduhan terlalu lama (jaringan sangat lambat atau file uji terlalu besar).",
}


def _url_speedtest() -> str:
    url = (CONFIG.get("SPEEDTEST_URL") or "").strip()
    if url:
        return url
    from urllib.parse import urlparse
    host = urlparse(CONFIG.get("ACS_ONU_URL") or "http://10.99.0.1:7547").hostname or "10.99.0.1"
    return f"http://{host}:7567/indeso-uji-20MB.bin"


def _catat_speedtest(asal, status: str, pesan: str, mbps=None, nbytes=None, detik=None) -> None:
    acs_id, username, model, url, _wan, pakai, tetap = asal
    paket = None
    try:
        with db() as conn:
            r = conn.execute("SELECT k.kecepatan_mbps FROM pelanggan p JOIN paket k ON k.id=p.paket_id WHERE p.username=?",
                             (username,)).fetchone()
            paket = r[0] if r else None
    except sqlite3.Error:
        pass
    try:
        with db("riwayat", polos=True) as conn:
            conn.execute("INSERT INTO speedtest_onu (ts, username, model, url, status, mbps, bytes, detik, paket_mbps, "
                         "pakai_mbps, pesan, tetap_mbps) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                         (datetime.now().isoformat(timespec="seconds"), username, model, url, status,
                          mbps, nbytes, detik, paket, pakai, (pesan or "")[:300], tetap))
            conn.commit()
    except sqlite3.Error as e:
        logger.warning(f"Gagal mencatat speedtest ONU: {e}")


def _kecepatan_tetap(username: str) -> Optional[float]:
    """Download tetap dari rate-limit profil PPP pelanggan: token pertama 'rx/tx' (sisi router), tx = download
    pelanggan. Mis. '10M/10M 15M/15M 9M/9M 38/38' → 10 (15 hanya burst sesaat). None bila tak terbaca."""
    try:
        pool = _mikrotik_pool()
        try:
            api = pool.get_api()
            s = api.get_resource("/ppp/secret").get(name=username)
            prof = api.get_resource("/ppp/profile").get(name=s[0].get("profile")) if s else []
        finally:
            pool.disconnect()
    except Exception:
        return None
    rl = str((prof[0].get("rate-limit") if prof else "") or "").split()
    if not rl:
        return None
    sisi = rl[0].split("/")
    return _parse_rate_token_to_mbps(sisi[1] if len(sisi) > 1 else sisi[0])


class SpeedtestIn(BaseModel):
    url: Optional[str] = None     # kosong = pengaturan SPEEDTEST_URL


@app.post("/api/acs/{username}/speedtest")
def acs_speedtest_mulai(username: str, d: SpeedtestIn, request: Request):
    """ONU mengunduh file uji (HTTP) lalu melaporkan byte & waktu; kecepatan dihitung dari situ."""
    _wajib_admin(request)
    url = (d.url or "").strip() or _url_speedtest()
    if not re.fullmatch(_PENGATURAN["SPEEDTEST_URL"]["pola"], url) or not url:
        raise HTTPException(status_code=400, detail="Alamat file uji harus http://… (ONU tidak bisa HTTPS).")
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    if not _ada(doc, _UNDUH_ONU) and not _ada(doc, _UNDUH_ONU + ".DiagnosticsState"):
        # Belum pernah terbaca: minta ONU melaporkan objeknya dulu (sekalian tahu didukung atau tidak).
        # Ketukan gagal (KetukanGagal) diteruskan apa adanya: belum bisa disimpulkan ONU tidak mendukung.
        try:
            _tugas_acs(doc["_id"], {"name": "refreshObject", "objectName": _UNDUH_ONU}, tunggu=20)
            doc = _cari_perangkat(username) or doc
        except TugasDitolak as e:
            logger.warning(f"ONU {doc['_id']} menolak membaca DownloadDiagnostics: {e.detail}")
        if not _ada(doc, _UNDUH_ONU):
            raise HTTPException(status_code=409, detail="ONU ini tidak menyediakan tes kecepatan lewat TR-069 "
                                                        "(DownloadDiagnostics). Uji dari HP pelanggan di dekat ONU.")
    _bersihkan_tertahan(doc["_id"])
    wan = (_wan_ppp_aktif(doc) if _ada(doc, f"{_UNDUH_ONU}.Interface") and doc["_id"] not in _speed_tanpa_wan else None)
    nilai = ([[f"{_UNDUH_ONU}.Interface", wan, "xsd:string"]] if wan else []) + [
        [f"{_UNDUH_ONU}.DownloadURL", url, "xsd:string"],
        [f"{_UNDUH_ONU}.DiagnosticsState", "Requested", "xsd:string"]]
    for v in nilai:
        tipe = _param(doc, v[0]).get("_type")
        if isinstance(tipe, str) and tipe.startswith("xsd:"):
            v[2] = tipe
    mulai = datetime.utcnow().isoformat(timespec="milliseconds") + "Z"
    # Pemakaian dicatat SEBELUM tes (data monitor terakhir), supaya unduhan tes sendiri tidak ikut terhitung.
    # Data monitor diperbarui ±2 menit sekali: bila ada tes lain dimulai < 3 menit lalu, angkanya bisa berisi
    # unduhan tes itu, jadi tidak dipakai (bukan bukti "kuota terbagi").
    u = next((x for x in (_latest_data.pppoe_users if _latest_data else []) if x.username == username), None)
    lalu = _speed_mulai_terakhir.get(username)
    pakai = None if u is None or (lalu and time.monotonic() - lalu < 180) else u.rx_mbps
    asal = (doc["_id"], username, _model_onu(doc), url, bool(wan), pakai, _kecepatan_tetap(username))
    try:
        hasil = _tugas_acs(doc["_id"], {"name": "setParameterValues", "parameterValues": nilai}, tunggu=25)
    except TugasDitolak as e:
        pesan = str(e.detail)
        if wan and "Interface" in (e.fault.get("parameter") or []):
            _speed_tanpa_wan.add(doc["_id"])
            pesan += " Percobaan berikutnya tanpa memilih WAN; tekan Tes lagi."
        _catat_speedtest(asal, "ditolak", str(e.detail))
        raise HTTPException(status_code=409, detail=pesan)
    _speed_mulai_terakhir[username] = time.monotonic()
    if hasil.get("tugas_id"):
        _speed_tugas[str(hasil["tugas_id"])] = asal
        while len(_speed_tugas) > 200:
            _speed_tugas.pop(next(iter(_speed_tugas)))
    catat_aktivitas(_oleh(request), "onu_speedtest", f"{username} ({doc['_id']}) unduh {url}")
    return dict(hasil, mulai=mulai, url=url, lewat_wan=bool(wan))


@app.get("/api/acs/{username}/speedtest")
def acs_speedtest_hasil(username: str, request: Request, mulai: str, segarkan: bool = False, tugas: Optional[str] = None):
    """menunggu / gagal (unduhan error) / selesai (Mbps). Penolakan ONU sudah dijawab saat perintah dikirim."""
    _wajib_admin(request)
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    asal = _speed_tugas.get(tugas) if tugas else None
    if segarkan:
        try:
            _tugas_acs(doc["_id"], {"name": "getParameterValues", "parameterNames": [
                f"{_UNDUH_ONU}.{k}" for k in ("DiagnosticsState", "BOMTime", "EOMTime", "TestBytesReceived",
                                              "TotalBytesReceived", "ROMTime")]}, tunggu=15)
            doc = _cari_perangkat(username) or doc
        except HTTPException as e:
            logger.info(f"Hasil tes kecepatan {doc['_id']} belum terbaca: {e.detail}")
    st = _param(doc, f"{_UNDUH_ONU}.DiagnosticsState")
    keadaan, waktu = st.get("_value"), str(st.get("_timestamp") or "")
    if not keadaan or keadaan in ("Requested", "None") or waktu < mulai:
        return {"status": "menunggu", "keadaan": keadaan}
    if tugas:
        _speed_tugas.pop(tugas, None)
    if keadaan != "Completed":
        pesan = _KEADAAN_UNDUH.get(keadaan, f"ONU melaporkan {keadaan}.")
        if asal:
            _catat_speedtest(asal, "error", f"{keadaan}: {pesan}")
        return {"status": "gagal", "keadaan": keadaan, "pesan": pesan}
    awal, akhir = _waktu_iso(_nilai(doc, f"{_UNDUH_ONU}.BOMTime")), _waktu_iso(_nilai(doc, f"{_UNDUH_ONU}.EOMTime"))
    angka = lambda k: (lambda v: int(v) if str(v).isdigit() else None)(_nilai(doc, f"{_UNDUH_ONU}.{k}"))
    nbytes = angka("TestBytesReceived") or angka("TotalBytesReceived")
    detik = (akhir - awal).total_seconds() if awal and akhir else None
    if not nbytes or not detik or detik <= 0:
        pesan = "ONU selesai mengunduh tapi tidak melaporkan waktu/ukuran yang bisa dihitung."
        if asal:
            _catat_speedtest(asal, "error", pesan)
        return {"status": "gagal", "keadaan": keadaan, "pesan": pesan}
    mbps = round(nbytes * 8 / detik / 1_000_000, 2)
    if asal:
        _catat_speedtest(asal, "berhasil", keadaan, mbps, nbytes, round(detik, 2))
    return {"status": "selesai", "mbps": mbps, "bytes": nbytes, "detik": round(detik, 2)}


@app.get("/api/speedtest-onu/{username}")   # bukan /api/acs/...: riwayat dari database, bukan dari ONU
def speedtest_riwayat(username: str, request: Request):
    _wajib_admin(request)
    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT ts, status, mbps, detik, paket_mbps, tetap_mbps, pakai_mbps, pesan, model FROM speedtest_onu "
                            "WHERE username=? ORDER BY ts DESC, rowid DESC LIMIT 10", (username,)).fetchall()
    finally:
        conn.close()
    return {"riwayat": [dict(r) for r in rows], "url": _url_speedtest()}


@app.get("/api/ping-onu/ringkasan")   # bukan /api/acs/...: akan tertangkap rute /api/acs/{username}
def acs_ping_ringkasan(request: Request, hari: int = 30):
    """Hasil ping ONU per model: berapa berhasil / ditolak, ONU mana yang menolak, cara yang dipakai."""
    _wajib_admin(request)
    hari = max(1, min(hari, 90))
    batas = (datetime.now() - timedelta(days=hari)).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        rows = conn.execute("SELECT ts, username, model, cara, status, pesan FROM ping_onu WHERE ts >= ? ORDER BY ts",
                            (batas,)).fetchall()
        cara = dict(conn.execute("SELECT model, cara FROM ping_cara2").fetchall())
    model: dict = {}
    for ts, u, m, c, st, pesan in rows:
        x = model.setdefault(m or "?", {"model": m or "?", "berhasil": 0, "ditolak": 0, "tanpa_balasan": 0,
                                        "cara": cara.get(m) or "wan", "onu": {}})
        x[st] = x.get(st, 0) + 1
        if st == "nama_ditolak":                  # disusul ping ke IP: catat terpisah supaya tidak tertimpa
            x.setdefault("nama", {})[u] = {"username": u, "waktu": ts}
            continue
        x["onu"][u] = {"username": u, "status": st, "pesan": pesan, "waktu": ts, "cara": c}   # hasil terakhir per ONU
    hasil = []
    for x in model.values():
        onu = list(x.pop("onu").values())
        x["onu_nama_ditolak"] = sorted(x.pop("nama", {}).values(), key=lambda o: o["username"] or "")
        x["onu_menolak"] = sorted((o for o in onu if o["status"] != "berhasil"), key=lambda o: o["username"] or "")
        x["jumlah_onu"] = len(onu)
        hasil.append(x)
    return {"hari": hari, "model": sorted(hasil, key=lambda x: -(x["ditolak"] + x["tanpa_balasan"]))}


# Pengamanan ONU lewat ACS. ZTE (F670L V9 milik Agus): password admin web, telnet, FTP, akses tamu Samba.
# FiberHome (HG6145D2): password super admin web, akses dari internet. Akun "user" pelanggan tidak diubah.
_AMANKAN_ZTE = (("X_ZTE-COM_Telnet.Enable", "telnet dimatikan"), ("X_ZTE-COM_FTP.Enable", "FTP dimatikan"),
                ("X_ZTE-COM_Samba.AnonymousEnable", "akses tamu Samba dimatikan"))


@app.post("/api/acs/{username}/amankan")
def acs_amankan(username: str, request: Request):
    _wajib_owner(request, "Mengamankan ONU hanya bisa dilakukan owner.")
    sandi = CONFIG.get("ONU_SANDI_ADMIN") or ""
    if not sandi:
        raise HTTPException(status_code=400, detail="Isi dulu Pengaturan → Password admin web ONU.")
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    pabrik = str((doc.get("_deviceId") or {}).get("_Manufacturer") or "").lower()
    if "zte" in pabrik:
        bagian = ("User", "X_ZTE-COM_Telnet", "X_ZTE-COM_FTP", "X_ZTE-COM_Samba")
    elif "fiberhome" in pabrik:
        bagian = ("DeviceInfo.X_FH_Account", "X_FH_FireWall")
    else:
        raise HTTPException(status_code=400, detail="Saat ini tersedia untuk ONU ZTE dan FiberHome.")
    # Bagian ini tidak dibaca rutin oleh provision: minta ONU melaporkannya dulu bila belum ada.
    kurang = [o for o in bagian if not _ada(doc, f"{_IGD}.{o}")]
    for o in kurang:
        try:
            _tugas_acs(doc["_id"], {"name": "refreshObject", "objectName": f"{_IGD}.{o}"}, tunggu=20)
        except TugasDitolak:
            pass                 # bagian ini tidak ada di firmware ONU ini
    if kurang:
        doc = _cari_perangkat(username) or doc
    nilai, langkah = [], []
    if "zte" in pabrik:
        admin = next((i for i in _anak(doc, f"{_IGD}.User")
                      if str(_nilai(doc, f"{_IGD}.User.{i}.Username") or "").lower() == "admin"), None)
        if admin and _ada(doc, f"{_IGD}.User.{admin}.Password"):
            nilai.append([f"{_IGD}.User.{admin}.Password", sandi, "xsd:string"])
            langkah.append("password admin web diganti")
        for par, ket in _AMANKAN_ZTE:
            if _ada(doc, f"{_IGD}.{par}"):
                nilai.append([f"{_IGD}.{par}", False, "xsd:boolean"])
                langkah.append(ket)
    else:
        # FiberHome HG6145D2 (RP4437): super admin web + akses dari arah internet. Telnet/SSH tidak dibuka lewat
        # TR-069 di firmware ini. Password akun "user" (WebPassword) sengaja tidak diubah.
        akun = f"{_IGD}.DeviceInfo.X_FH_Account.X_FH_WebUserInfo"
        if _ada(doc, f"{akun}.WebSuperPassword"):
            nilai.append([f"{akun}.WebSuperPassword", sandi, "xsd:string"])
            langkah.append(f"password super admin web ({_nilai(doc, f'{akun}.WebSuperUsername') or 'admin'}) diganti")
        if _ada(doc, f"{_IGD}.X_FH_FireWall.REMOTEACCEnable"):
            nilai.append([f"{_IGD}.X_FH_FireWall.REMOTEACCEnable", False, "xsd:boolean"])
            langkah.append("akses dari internet dimatikan")
    if not nilai:
        raise HTTPException(status_code=409, detail="ONU tidak melaporkan pengaturan akun/layanan yang bisa diamankan.")
    _bersihkan_tertahan(doc["_id"])
    hasil = _tugas_acs(doc["_id"], {"name": "setParameterValues", "parameterValues": nilai})
    catat_aktivitas(_oleh(request), "onu_amankan", f"{username} ({doc['_id']}): {', '.join(langkah)}")
    return dict(hasil, langkah=langkah)


@app.post("/api/acs/{username}/reboot")
def acs_reboot(username: str, request: Request):
    _wajib_admin(request)
    doc = _cari_perangkat(username)
    if not doc:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terdaftar di server ACS.")
    _bersihkan_tertahan(doc["_id"])
    _bersihkan_tugas_ping(doc["_id"])     # ping yang belum jalan tidak berguna lagi setelah restart
    try:
        hasil = _tugas_acs(doc["_id"], {"name": "reboot"})
    except KetukanGagal as e:
        raise KetukanGagal(e.detail + " Atau pakai Restart lewat OLT.")
    catat_aktivitas(_oleh(request), "onu_reboot", f"{username} ({doc['_id']})")
    return hasil


# --- Diagnosa pelanggan: "internetnya lemot" ---

def _mikrotik_lalu_lintas(username: str) -> Optional[dict]:
    """rx/tx sesaat dari interface PPPoE pelanggan (<pppoe-username>). rx di router =
    upload pelanggan, tx = download pelanggan."""
    try:
        pool = _pool(_lokasi_pengguna([username])[username])
    except Exception as e:
        logger.warning(f"monitor-traffic {username} gagal: {e}")
        return None
    try:
        api = pool.get_api()
        r = api.get_resource("/interface").call("monitor-traffic", {"interface": f"<pppoe-{username}>", "once": ""})
    except Exception as e:
        logger.warning(f"monitor-traffic {username} gagal: {e}")
        return None
    finally:
        try:
            pool.disconnect()
        except Exception:
            pass
    if not r:
        return None
    x = r[0]
    def mbps(k):
        try:
            return round(int(x.get(k, 0)) / 1_000_000, 2)
        except (TypeError, ValueError):
            return None
    return {"download_mbps": mbps("tx-bits-per-second"), "upload_mbps": mbps("rx-bits-per-second")}


def _mikrotik_ping(ip: str, jumlah: int = 10, lokasi: int = 1) -> dict:
    pool = None
    try:
        pool = _pool(lokasi)
        api = pool.get_api()
        hasil = api.get_resource("/").call("ping", {"address": ip, "count": str(jumlah), "interval": "0.2"})
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Ping lewat MikroTik gagal: {e}")
    finally:
        try:
            pool.disconnect() if pool else None
        except Exception:
            pass
    waktu = [w for w in (_ms(h.get("time")) for h in hasil or [] if h.get("status") != "timeout") if w is not None]
    akhir = (hasil or [{}])[-1]
    if akhir.get("sent"):
        # RouterOS menyertakan statistik kumulatif di setiap baris; baris terakhir = ringkasan.
        terkirim, diterima = int(akhir["sent"]), int(akhir.get("received", 0))
        rata, mn, mx = _ms(akhir.get("avg-rtt")), _ms(akhir.get("min-rtt")), _ms(akhir.get("max-rtt"))
    else:
        terkirim, diterima = max(jumlah, len(hasil or [])), len(waktu)
        rata = round(sum(waktu) / len(waktu), 1) if waktu else None
        mn, mx = (min(waktu), max(waktu)) if waktu else (None, None)
    hilang = round((terkirim - diterima) * 100 / terkirim) if terkirim else 100
    return {"ip": ip, "terkirim": terkirim, "diterima": diterima, "hilang_persen": hilang,
            "rata_ms": rata, "min_ms": mn, "maks_ms": mx}


# ============================================================
# Pantau internet pusat: ping dari MikroTik ke gateway ISP & internet, beban WAN
# ============================================================

_upstream: dict = {"terakhir": None, "wan": None, "gateway": None, "buruk": 0, "lambat": 0, "penuh": 0,
                   "alert_buruk": False, "alert_penuh": False, "mulai_buruk": None}


def _rute_utama(r: dict) -> bool:
    """Route milik tabel utama. Default route di tabel lain (mis. via-myrep untuk policy routing failover "kembali
    halus") selalu aktif walau bukan jalur internet yang sedang dipakai, jadi tidak boleh dianggap WAN utama."""
    if r.get("routing-mark"):                                   # RouterOS 6
        return False
    return str(r.get("routing-table") or "main") == "main"     # RouterOS 7


def _deteksi_wan(api) -> tuple[Optional[str], Optional[str]]:
    """(interface WAN, IP gateway ISP) dari default route yang aktif di tabel utama.

    Route nonaktif (disabled) bisa datang TANPA kolom "active", jadi tidak boleh dianggap aktif. Kejadian 10–12 Des:
    route lama "FAILOVER utama Linkbit" (disabled, gateway 9.9.9.9) terbaca sebagai WAN, laporan bandwidth mengukur
    port Linkbit yang mati -> 2 hari tercatat 0 Mbps. Bila MikroTik sama sekali tidak mengirim kolom "active",
    dipakai route hidup dengan distance terkecil (dynamic didahulukan)."""
    try:
        rute = api.get_resource("/ip/route").get()
    except Exception:
        return None, None
    ya = lambda v: str(v).lower() in ("true", "yes")
    calon = [r for r in rute if r.get("dst-address") == "0.0.0.0/0" and _rute_utama(r) and not ya(r.get("disabled"))
             and not ya(r.get("inactive")) and not ya(r.get("blackhole"))]
    if any("active" in r for r in rute):
        calon = [r for r in calon if ya(r.get("active"))]
    else:
        def jarak(r):
            try:
                return int(r.get("distance") or 1)
            except ValueError:
                return 255
        calon.sort(key=lambda r: (jarak(r), not ya(r.get("dynamic"))))
    for r in calon:
        gw = str(r.get("gateway") or "")
        iface, ip = None, None
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)(?:%(.+))?$", gw)
        if m:
            ip, iface = m.group(1), m.group(2)
        elif gw:
            iface = gw                                     # mis. pppoe-out1
        ig = str(r.get("immediate-gw") or "")
        if "%" in ig:
            iface = iface or ig.split("%", 1)[1]
            ip = ip or ig.split("%", 1)[0]
        return iface, ip
    return None, None
    for r in rute:
        # Route nonaktif (disabled) di RouterOS 7 bisa datang TANPA kolom "active": jangan dianggap aktif. Kejadian
        # 10–12 Des: route lama "FAILOVER utama Linkbit" (disabled, gateway 9.9.9.9) terbaca sebagai WAN, laporan
        # bandwidth mengukur port Linkbit yang mati -> 2 hari tercatat 0 Mbps.
        if r.get("dst-address") != "0.0.0.0/0" or str(r.get("active", "false")).lower() not in ("true", "yes"):
            continue
        if str(r.get("disabled", "false")).lower() in ("true", "yes") or not _rute_utama(r):
            continue
        gw = str(r.get("gateway") or "")
        iface, ip = None, None
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)(?:%(.+))?$", gw)
        if m:
            ip, iface = m.group(1), m.group(2)
        elif gw:
            iface = gw                                     # mis. pppoe-out1
        ig = str(r.get("immediate-gw") or "")
        if "%" in ig:
            iface = iface or ig.split("%", 1)[1]
            ip = ip or ig.split("%", 1)[0]
        return iface, ip
    return None, None


def _semua_wan(api) -> list[str]:
    """Semua interface WAN (ISP): interface tiap default route di tabel utama, yang aktif maupun cadangan, ditambah
    DHCP client yang memasang default route. Yang aktif di urutan pertama. Dengan failover Metro/MyRep, pemakaian
    bandwidth harus dijumlah dari semua WAN: saat failover trafik pindah ke WAN cadangan."""
    try:
        rute = api.get_resource("/ip/route").get()
    except Exception:
        rute = []
    jaringan = []
    try:
        for a in api.get_resource("/ip/address").get():
            try:
                jaringan.append((ipaddress.ip_interface(a.get("address") or "").network, a.get("interface")))
            except ValueError:
                continue
    except Exception:
        pass

    def iface_dari(r: dict) -> Optional[str]:
        gw, ig = str(r.get("gateway") or ""), str(r.get("immediate-gw") or "")
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)(?:%(.+))?$", gw)
        if m and m.group(2):
            return m.group(2)
        if "%" in ig:
            return ig.split("%", 1)[1]
        if m:
            ip = ipaddress.ip_address(m.group(1))
            return next((i for net, i in jaringan if ip in net), None)
        return gw or None

    ya = lambda v: str(v).lower() in ("true", "yes")
    bawaan = [r for r in rute if r.get("dst-address") == "0.0.0.0/0" and _rute_utama(r) and not ya(r.get("disabled"))
              and not ya(r.get("blackhole")) and r.get("type") not in ("blackhole", "unreachable", "prohibit")]
    bawaan.sort(key=lambda r: not ya(r.get("active")))
    hasil: list[str] = []
    for r in bawaan:
        i = iface_dari(r)
        if i and i not in hasil:
            hasil.append(i)
    try:
        for d in api.get_resource("/ip/dhcp-client").get():
            i = d.get("interface")
            if i and i not in hasil and not ya(d.get("disabled")) and str(d.get("add-default-route") or "yes") != "no":
                hasil.append(i)
    except Exception:
        pass
    return hasil


def _tujuan_upstream(gateway: Optional[str]) -> list[tuple[str, str]]:
    tujuan = [("gateway", gateway)] if gateway else []
    for t in str(CONFIG["UPSTREAM_TUJUAN"] or "").split(","):
        t = t.strip()
        if t and re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", t):
            tujuan.append(("internet", t))
    return tujuan


def _interface_pelanggan(api) -> list:
    """Interface tempat server PPPoE pelanggan berjalan (jalur ke OLT): semua trafik pelanggan lewat sini,
    lewat WAN/ISP mana pun keluarnya. Dipakai bila UPSTREAM_TRAFIK_IF kosong."""
    pilihan = [x for x in re.split(r"\s*,\s*", str(CONFIG.get("UPSTREAM_TRAFIK_IF") or "").strip()) if x]
    if pilihan:
        return pilihan
    try:
        server = api.get_resource("/interface/pppoe-server/server").get()
    except Exception:
        return []
    return list(dict.fromkeys(s.get("interface") for s in server
                              if s.get("interface") and str(s.get("disabled", "false")).lower() not in ("true", "yes")))


_ctr_upstream: dict = {}       # interface -> (monotonic, rx_byte, tx_byte)


def _laju_counter_upstream(api, ifaces: list, mono: float) -> tuple[Optional[float], Optional[float]]:
    """(bit/detik masuk, bit/detik keluar) rata-rata sejak pembacaan sebelumnya, dijumlah semua interface; (None, None)
    bila ada interface yang belum punya patokan, counter mundur, atau jeda di luar 30 detik–15 menit."""
    res, masuk, keluar, sah = api.get_resource("/interface"), 0.0, 0.0, True
    for nama in ifaces:
        rows = res.get(name=nama)
        if not rows:
            return None, None
        rx, tx = int(rows[0].get("rx-byte") or 0), int(rows[0].get("tx-byte") or 0)
        lama = _ctr_upstream.get(nama)
        _ctr_upstream[nama] = (mono, rx, tx)
        if not lama or not 30 <= mono - lama[0] <= 900 or rx < lama[1] or tx < lama[2]:
            sah = False
            continue
        masuk += (rx - lama[1]) * 8 / (mono - lama[0])
        keluar += (tx - lama[2]) * 8 / (mono - lama[0])
    return (masuk, keluar) if sah else (None, None)


def ukur_upstream(sekarang: Optional[datetime] = None) -> Optional[dict]:
    """Satu kali pengukuran. Kembalikan ringkasan, atau None bila MikroTik tidak terhubung."""
    sekarang = sekarang or datetime.now()
    pool = _mikrotik_pool()
    try:
        api = pool.get_api()
        wan, gateway = _deteksi_wan(api)
        wan = str(CONFIG["UPSTREAM_WAN"] or "").strip() or wan
        rx = tx = None
        # Trafik diukur di jalur ke OLT (total pelanggan) bila ada; dengan 2 WAN / load balance, satu WAN
        # saja tidak mewakili pemakaian. Di sisi pelanggan arah dibalik: tx router = download pelanggan.
        lan = _interface_pelanggan(api)
        sisi, trafik_if = ("pelanggan", lan) if lan else ("wan", [wan] if wan else [])
        if trafik_if:
            # Utama: rata-rata sejak pengukuran sebelumnya dari counter byte (tidak tertipu sampel 1 detik yang kebetulan
            # jatuh saat sepi/lonjakan). Cadangan (pengukuran pertama / jeda tak wajar): monitor-traffic sesaat.
            try:
                masuk, keluar = _laju_counter_upstream(api, trafik_if, time.monotonic())
            except Exception as e:
                masuk = keluar = None
                logger.warning(f"Counter {','.join(trafik_if)} gagal dibaca: {e}")
            try:
                if masuk is None:
                    baris = api.get_resource("/interface").call(
                        "monitor-traffic", {"interface": ",".join(trafik_if), "once": ""}) or []
                    masuk = sum(int(b.get("rx-bits-per-second", 0) or 0) for b in baris)
                    keluar = sum(int(b.get("tx-bits-per-second", 0) or 0) for b in baris)
                unduh, unggah = (keluar, masuk) if sisi == "pelanggan" else (masuk, keluar)
                rx, tx = round(unduh / 1e6, 2), round(unggah / 1e6, 2)
            except Exception as e:
                logger.warning(f"monitor-traffic {','.join(trafik_if)} gagal: {e}")
        ping = []
        for jenis, alamat in _tujuan_upstream(gateway):
            try:
                h = api.get_resource("/").call("ping", {"address": alamat, "count": "5", "interval": "0.3"})
            except Exception as e:
                logger.warning(f"Ping upstream {alamat} gagal: {e}")
                h = []
            waktu = [w for w in (_ms(x.get("time")) for x in h or [] if x.get("status") != "timeout") if w is not None]
            akhir = (h or [{}])[-1]
            terkirim = int(akhir.get("sent") or 0) or max(5, len(h or []))
            diterima = int(akhir.get("received") or 0) if akhir.get("sent") else len(waktu)
            ping.append({"jenis": jenis, "tujuan": alamat,
                         "hilang_persen": round((terkirim - diterima) * 100 / terkirim) if terkirim else 100,
                         "rata_ms": _ms(akhir.get("avg-rtt")) if akhir.get("sent") else
                         (round(sum(waktu) / len(waktu), 1) if waktu else None),
                         "maks_ms": max(waktu) if waktu else None})
    except Exception as e:
        logger.warning(f"Pantau internet pusat: MikroTik tidak terhubung ({e})")
        return None
    finally:
        try:
            pool.disconnect()
        except Exception:
            pass
    ts = sekarang.isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        conn.executemany("INSERT INTO upstream_history VALUES (?,?,?,?,?,?)",
                         [(ts, p["jenis"], p["tujuan"], p["rata_ms"], p["maks_ms"], p["hilang_persen"]) for p in ping])
        if rx is not None:
            conn.execute("INSERT INTO upstream_trafik (ts, rx_mbps, tx_mbps, sisi) VALUES (?,?,?,?)", (ts, rx, tx, sisi))
        conn.commit()
    hasil = {"waktu": ts, "wan": wan, "gateway": gateway, "rx_mbps": rx, "tx_mbps": tx, "ping": ping,
             "trafik_if": trafik_if, "trafik_sisi": sisi}
    _upstream.update(terakhir=hasil, wan=wan, gateway=gateway, trafik_if=trafik_if, trafik_sisi=sisi)
    return hasil


def _nilai_upstream(h: dict) -> dict:
    """Kondisi dari satu pengukuran: internet putus/bermasalah, lambat, WAN penuh."""
    net = [p for p in h["ping"] if p["jenis"] == "internet"]
    gw = next((p for p in h["ping"] if p["jenis"] == "gateway"), None)
    loss = min((p["hilang_persen"] for p in net), default=0)
    rata = [p["rata_ms"] for p in net if p["rata_ms"] is not None]
    kap = float(CONFIG["UPSTREAM_KAPASITAS_MBPS"] or 0)
    pakai = round(h["rx_mbps"] * 100 / kap) if kap and h.get("rx_mbps") is not None else None
    return {"loss": loss, "buruk": bool(net) and loss >= CONFIG["UPSTREAM_LOSS_PERSEN"],
            "gateway_buruk": bool(gw) and gw["hilang_persen"] >= CONFIG["UPSTREAM_LOSS_PERSEN"],
            "rata_ms": round(min(rata), 1) if rata else None,
            "lambat": bool(rata) and min(rata) >= CONFIG["UPSTREAM_LATENSI_MS"],
            "pakai_persen": pakai, "penuh": pakai is not None and pakai >= CONFIG["UPSTREAM_PENUH_PERSEN"]}


def proses_upstream(h: Optional[dict], sekarang: Optional[datetime] = None) -> None:
    """Alert Telegram dengan konfirmasi 2-3 pengukuran berturut-turut, dan kabar saat pulih."""
    if not h:
        return
    sekarang = sekarang or datetime.now()
    n = _nilai_upstream(h)
    st = _upstream
    st["buruk"] = st["buruk"] + 1 if (n["buruk"] or n["lambat"]) else 0
    st["penuh"] = st["penuh"] + 1 if n["penuh"] else 0
    if st["buruk"] == 1:
        st["mulai_buruk"] = sekarang
    if st["buruk"] >= 2 and not st["alert_buruk"]:
        st["alert_buruk"] = True
        if n["buruk"] and n["gateway_buruk"]:
            dugaan = "Ping ke gateway ISP juga gagal: masalah di jalur/modem ISP atau kabel WAN MikroTik."
        elif n["buruk"]:
            dugaan = "Gateway ISP menjawab normal: gangguan di jaringan ISP ke internet."
        elif n["penuh"]:
            dugaan = "Bandwidth WAN sedang penuh: antrean panjang membuat latensi naik."
        else:
            dugaan = "Latensi tinggi tanpa bandwidth penuh: kemungkinan jaringan ISP padat."
        rinci = "\n".join(f"• {p['tujuan']}{' (gateway)' if p['jenis'] == 'gateway' else ''}: "
                          f"loss {p['hilang_persen']}%, {p['rata_ms'] if p['rata_ms'] is not None else '-'} ms"
                          for p in h["ping"])
        send_telegram_message(
            f"🌐 <b>Internet pusat {'bermasalah' if n['buruk'] else 'lambat'}</b>\n{rinci}\n"
            + (f"Pemakaian: unduh {h['rx_mbps']} / unggah {h['tx_mbps']} Mbps"
               + (f" ({n['pakai_persen']}% kapasitas)" if n["pakai_persen"] is not None else "") + "\n"
               if h.get("rx_mbps") is not None else "")
            + f"Dugaan: {dugaan}\nSemua pelanggan ikut terdampak. Sejak ±{st['mulai_buruk'].strftime('%H:%M')}")
    elif st["buruk"] == 0 and st["alert_buruk"]:
        st["alert_buruk"] = False
        lama = round((sekarang - st["mulai_buruk"]).total_seconds() / 60) if st["mulai_buruk"] else None
        send_telegram_message(f"✅ <b>Internet pusat normal kembali</b>"
                              + (f" (±{lama} menit)" if lama is not None else "")
                              + (f"\nLatensi {n['rata_ms']} ms" if n["rata_ms"] is not None else ""))
    if st["penuh"] >= 3 and not st["alert_penuh"]:
        st["alert_penuh"] = True
        send_telegram_message(
            f"📶 <b>Pemakaian internet pusat hampir penuh</b>\nUnduh {h['rx_mbps']} Mbps dari {CONFIG['UPSTREAM_KAPASITAS_MBPS']} Mbps "
            f"({n['pakai_persen']}%) selama ±{st['penuh'] * CONFIG['UPSTREAM_INTERVAL_DETIK'] // 60} menit.\n"
            "Pelanggan akan merasa lemot di jam ini. Pertimbangkan tambah kapasitas atau atur antrean (queue).")
    elif st["penuh"] == 0 and st["alert_penuh"] and (n["pakai_persen"] or 0) < CONFIG["UPSTREAM_PENUH_PERSEN"] - 10:
        st["alert_penuh"] = False


async def upstream_loop():
    await asyncio.sleep(30)
    while True:
        try:
            if CONFIG["UPSTREAM_AKTIF"] and CONFIG.get("UPSTREAM_PANTAU") == "ya":
                h = await asyncio.to_thread(ukur_upstream)
                await asyncio.to_thread(proses_upstream, h)
        except Exception as e:
            logger.error(f"Error pantau internet pusat: {e}")
        await asyncio.sleep(max(30, int(CONFIG["UPSTREAM_INTERVAL_DETIK"])))


def _statistik_trafik(rows: list, kapasitas: float) -> Optional[dict]:
    """Tolok ukur upgrade dari download total (Mbps) per pengukuran: rata-rata, puncak, P95, profil per
    jam, jam tersibuk, dan saran. Keputusan upgrade dilihat dari jam sibuk, bukan rata-rata harian."""
    data = [(ts, rx) for ts, rx in rows if rx is not None]
    if not data:
        return None

    def p95(xs):                     # nearest-rank: nilai ke-⌈0,95·n⌉ (sampel sedikit = mendekati puncak)
        xs = sorted(xs)
        return round(xs[max(0, math.ceil(len(xs) * 0.95) - 1)], 1)
    nilai = [rx for _, rx in data]
    per_jam: dict = {}
    for ts, rx in data:
        per_jam.setdefault(int(ts[11:13]), []).append(rx)
    rata_jam = {j: sum(v) / len(v) for j, v in per_jam.items()}
    sibuk = sorted(rata_jam, key=lambda j: -rata_jam[j])[:3]
    nilai_sibuk = [rx for ts, rx in data if int(ts[11:13]) in sibuk]
    hari = (datetime.fromisoformat(data[-1][0]) - datetime.fromisoformat(data[0][0])).total_seconds() / 86400
    st = {"jumlah": len(data), "hari_data": round(hari, 1),
          "rata": round(sum(nilai) / len(nilai), 1), "puncak": round(max(nilai), 1), "p95": p95(nilai),
          "jam_sibuk": sorted(sibuk), "rata_jam_sibuk": round(sum(nilai_sibuk) / len(nilai_sibuk), 1),
          "p95_jam_sibuk": p95(nilai_sibuk),
          "per_jam": [round(rata_jam[j], 1) if j in rata_jam else None for j in range(24)],
          "kapasitas": kapasitas or None}
    if kapasitas:
        st["persen_waktu_80"] = round(sum(1 for x in nilai if x >= 0.8 * kapasitas) * 100 / len(nilai), 1)
        pakai = st["p95_jam_sibuk"] * 100 / kapasitas
        st["persen_p95_sibuk"] = round(pakai)
        if pakai >= 80:
            st["saran"], st["tingkat"] = ("Sudah saatnya upgrade: di jam sibuk pemakaian sering mendekati penuh "
                                          "(pelanggan mulai merasa lemot)."), "upgrade"
        elif pakai >= 60:
            st["saran"], st["tingkat"] = ("Mulai siapkan upgrade: jam sibuk sudah memakai lebih dari separuh "
                                          "kapasitas; pantau 1–2 minggu ke depan atau saat pelanggan bertambah."), "siapkan"
        else:
            st["saran"], st["tingkat"] = "Kapasitas masih longgar untuk jumlah pelanggan sekarang.", "aman"
        if hari < 7:
            st["saran"] += f" (Data baru {st['hari_data']} hari; keputusan sebaiknya dari minimal 7 hari.)"
    return st


def _ringkas_titik(baris: list, maks: int = 720) -> list:
    """Kurangi jumlah titik grafik (rentang 30 hari = ±21 ribu pengukuran): rata-rata per kelompok,
    kecuali kolom *_maks yang diambil nilai terbesarnya."""
    if len(baris) <= maks:
        return baris
    n = -(-len(baris) // maks)
    hasil = []
    for i in range(0, len(baris), n):
        grup = baris[i:i + n]
        t = {"ts": grup[0]["ts"]}
        for k in grup[0]:
            if k == "ts":
                continue
            v = [g[k] for g in grup if g.get(k) is not None]
            t[k] = (max(v) if k.endswith("_maks") or k == "hilang_persen" else round(sum(v) / len(v), 2)) if v else None
        hasil.append(t)
    return hasil


@app.get("/api/upstream")
def get_upstream(request: Request, jam: int = 24):
    """Kondisi & riwayat internet pusat untuk grafik."""
    _wajib_admin(request)
    jam = max(1, min(jam, 24 * 30))
    batas = (datetime.now() - timedelta(hours=jam)).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        ping = conn.execute("SELECT ts, jenis, rata_ms, maks_ms, hilang_persen FROM upstream_history "
                            "WHERE ts >= ? ORDER BY ts", (batas,)).fetchall()
        # Hanya data dari sisi pengukuran yang sekarang (data lama satu-WAN tidak dicampur ke total pelanggan).
        sisi = _upstream.get("trafik_sisi")
        trafik = conn.execute("SELECT ts, rx_mbps, tx_mbps FROM upstream_trafik WHERE ts >= ?"
                              + (" AND sisi = ?" if sisi else "") + " ORDER BY ts",
                              (batas, sisi) if sisi else (batas,)).fetchall()
    # Satu titik per pengukuran: latensi = tujuan internet tercepat, loss = tujuan internet terbaik.
    gw = _upstream.get("gateway")
    titik: dict = {}
    for ts, jenis, rata, maks, hilang in ping:
        t = titik.setdefault(ts, {"ts": ts, "rata_ms": None, "hilang_persen": None, "gateway_ms": None})
        if jenis == "gateway":
            t["gateway_ms"] = rata
            continue
        if rata is not None and (t["rata_ms"] is None or rata < t["rata_ms"]):
            t["rata_ms"] = rata
        if t["hilang_persen"] is None or hilang < t["hilang_persen"]:
            t["hilang_persen"] = hilang
    kini = _upstream.get("terakhir")
    return {"aktif": bool(CONFIG["UPSTREAM_AKTIF"]), "pantau_otomatis": CONFIG.get("UPSTREAM_PANTAU") == "ya",
            "wan": _upstream.get("wan"), "gateway": gw,
            "trafik_if": _upstream.get("trafik_if") or [], "trafik_sisi": _upstream.get("trafik_sisi"),
            "kapasitas_mbps": CONFIG["UPSTREAM_KAPASITAS_MBPS"] or None,
            "batas": {"loss": CONFIG["UPSTREAM_LOSS_PERSEN"], "latensi": CONFIG["UPSTREAM_LATENSI_MS"],
                      "penuh": CONFIG["UPSTREAM_PENUH_PERSEN"]},
            "sekarang": dict(kini, **_nilai_upstream(kini)) if kini else None,
            "ping": _ringkas_titik(list(titik.values())),
            "trafik": _ringkas_titik([{"ts": ts, "rx_mbps": rx, "tx_mbps": tx, "rx_maks": rx} for ts, rx, tx in trafik]),
            "statistik": _statistik_trafik([(ts, rx) for ts, rx, _ in trafik],
                                           float(CONFIG["UPSTREAM_KAPASITAS_MBPS"] or 0))}


@app.post("/api/upstream/ukur")
def ukur_upstream_sekarang(request: Request):
    _wajib_admin(request)
    h = ukur_upstream()
    if h is None:
        raise HTTPException(status_code=502, detail="MikroTik tidak bisa dihubungi.")
    return dict(h, **_nilai_upstream(h))


def _tren_optik(username: str, jam: int = 72) -> dict:
    batas = (datetime.now() - timedelta(hours=jam)).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        r = conn.execute("SELECT MIN(onu_rx_dbm), AVG(onu_rx_dbm), MAX(onu_rx_dbm), COUNT(*) FROM onu_history "
                         "WHERE pppoe_username=? AND ts>=? AND onu_rx_dbm IS NOT NULL", (username, batas)).fetchone()
        u = conn.execute("SELECT AVG(COALESCE(MAX(rx_rata_mbps, tx_rata_mbps), MAX(rx_mbps, tx_mbps))), "
                         "MAX(MAX(COALESCE(rx_mbps, 0), COALESCE(tx_mbps, 0), COALESCE(rx_rata_mbps, 0), "
                         "COALESCE(tx_rata_mbps, 0))), AVG(rate_limit_mbps), COUNT(*) "
                         "FROM usage_history WHERE username=? AND ts>=? AND (rx_mbps IS NOT NULL OR rx_rata_mbps IS NOT NULL)",
                         (username, (datetime.now() - timedelta(hours=24)).isoformat(timespec="seconds"))).fetchone()
        try:
            k = conn.execute("SELECT SUM(CASE WHEN jam >= ? THEN unduh_mb END), SUM(unduh_mb), SUM(unggah_mb) "
                             "FROM usage_kuota WHERE username = ? AND jam >= ?",
                             ((datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%dT%H:00"), username,
                              (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%dT%H:00"))).fetchone()
        except sqlite3.OperationalError:
            k = (None, None, None)                  # tabel kuota belum ada (belum pernah diukur)
    return {"onu_rx_min": r[0], "onu_rx_rata": round(r[1], 1) if r[1] is not None else None, "onu_rx_maks": r[2],
            "sampel_optik": r[3], "pakai_rata_mbps": round(u[0], 2) if u[0] is not None else None,
            "pakai_puncak_mbps": round(u[1], 2) if u[1] is not None else None,
            "limit_mbps": u[2], "sampel_pakai": u[3],
            "kuota_24jam_gb": round(k[0] / 1000, 2) if k[0] is not None else None,
            "kuota_30hari_gb": round(k[1] / 1000, 1) if k[1] is not None else None,
            "kuota_unggah_30hari_gb": round(k[2] / 1000, 1) if k[2] is not None else None}


def _kesimpulan(d: dict) -> list[dict]:
    """Aturan sederhana untuk menunjuk penyebab paling mungkin. tingkat: bad/warn/ok/info."""
    k = []
    if d["terisolir"]:
        k.append({"tingkat": "bad", "teks": "Pelanggan sedang DIISOLIR (tunggakan). Internet dibatasi karena itu, bukan gangguan."})
    if not d["pppoe"]["online"]:
        k.append({"tingkat": "bad", "teks": "PPPoE pelanggan tidak online. Cek ONU menyala/LOS, kabel, atau login PPPoE."})
    onu = d.get("onu")
    rx = onu.get("onu_rx_dbm") if onu else None
    if rx is not None:
        if rx < -27:
            k.append({"tingkat": "bad", "teks": f"Redaman ONU {rx} dBm (buruk). Cek konektor/kabel drop, sambungan di ODP, atau tekukan kabel."})
        elif rx < -25:
            k.append({"tingkat": "warn", "teks": f"Redaman ONU {rx} dBm (mendekati batas). Bisa menyebabkan lemot/putus saat cuaca buruk."})
    t = d.get("tren") or {}
    if t.get("onu_rx_min") is not None and rx is not None and t["onu_rx_min"] < rx - 2:
        k.append({"tingkat": "warn", "teks": f"Redaman sempat turun ke {t['onu_rx_min']} dBm dalam 3 hari terakhir (naik-turun) — kabel/konektor mungkin longgar."})
    limit = d["pppoe"].get("limit_mbps")
    live = d.get("lalu_lintas") or {}
    pakai = max(live.get("download_mbps") or 0, live.get("upload_mbps") or 0)
    if limit and pakai >= 0.9 * limit:
        k.append({"tingkat": "warn", "teks": f"Pemakaian sekarang {pakai} Mbps dari paket {limit} Mbps (penuh). Lemot karena kuota dipakai banyak perangkat/unduhan — sarankan upgrade paket."})
    elif limit and t.get("pakai_rata_mbps") and t["pakai_rata_mbps"] >= 0.7 * limit:
        k.append({"tingkat": "warn", "teks": f"Rata-rata pemakaian 24 jam {t['pakai_rata_mbps']} Mbps dari {limit} Mbps — sering mendekati batas paket."})
    if d.get("putus_24jam", 0) >= 3:
        k.append({"tingkat": "warn", "teks": f"Putus-sambung {d['putus_24jam']} kali dalam 24 jam terakhir."})
    acs = (d.get("acs") or {}).get("perangkat")
    if acs:
        if acs["perangkat_aktif"] >= 10:
            k.append({"tingkat": "warn", "teks": f"{acs['perangkat_aktif']} perangkat terhubung ke ONU. Banyak perangkat berbagi bandwidth paket."})
        if acs.get("uptime_detik") is not None and acs["uptime_detik"] < 1800:
            k.append({"tingkat": "info", "teks": "ONU baru menyala/restart kurang dari 30 menit lalu."})
    if not [x for x in k if x["tingkat"] in ("bad", "warn")]:
        k.append({"tingkat": "ok", "teks": "Jaringan sampai ONU terlihat normal. Kemungkinan dari sisi WiFi di rumah: jarak/tembok, "
                                           "sinyal lemah, channel bertabrakan, atau perangkat pelanggan. Coba tes ping, cek perangkat terhubung, atau reboot ONU."})
    return k


def _onu_diagnosa(onu: Optional[ONUStatus]) -> Optional[dict]:
    """Data ONU untuk Diagnosa: dibaca langsung dari OLT bila bisa, selain itu data pemantauan terakhir."""
    if not onu:
        return None
    data = onu.model_dump() if hasattr(onu, "model_dump") else onu.dict()
    baru = baca_onu_langsung(onu) if CONFIG.get("OLT_HOST") else None
    if baru:
        data.update(baru)
        for k, v in baru.items():           # ikut memperbarui daftar ONU yang sedang tampil
            setattr(onu, k, v)
    data["dibaca"] = "langsung" if baru else "pantauan"
    data["dibaca_pada"] = datetime.now().strftime("%H:%M:%S") if baru else (
        _latest_data.timestamp[11:19] if _latest_data and _latest_data.timestamp else None)
    return data


def _pppoe_langsung(username: str) -> Optional[PPPoEUser]:
    """Sesi PPPoE satu pelanggan, dibaca langsung dari MikroTik (data pemantauan bisa berumur sampai satu
    putaran, mis. pelanggan baru tersambung ulang). Bila MikroTik tak terjangkau, pakai data pemantauan."""
    langsung, err = fetch_pppoe_active(nama=username)
    if err is None:
        return next((x for x in langsung if x.username == username), None)
    return next((x for x in _latest_data.pppoe_users if x.username == username), None) if _latest_data else None


def _onu_pelanggan(username: str, u: Optional[PPPoEUser]) -> Optional[ONUStatus]:
    """ONU pelanggan dari daftar pemantauan. Pemetaan ONU <-> pelanggan memakai MAC sesi PPPoE dan baru
    diperbarui tiap putaran; bila belum terpetakan (baru tersambung ulang / akun baru), cocokkan langsung
    dengan MAC sesi yang sedang aktif."""
    if not _latest_data:
        return None
    onu = next((o for o in _latest_data.onu_list if o.pppoe_username == username), None)
    if onu is None and u and u.caller_id and u.caller_id != "-":
        onu = next((o for o in _latest_data.onu_list
                    if o.mac_address and o.mac_address.upper() == u.caller_id.upper()), None)
    return onu


@app.get("/api/diagnosa/{username}")
def diagnosa(username: str, request: Request):
    _wajib_admin(request)
    with db() as conn:
        p = conn.execute("SELECT p.username, p.nama, p.alamat, p.no_hp, p.status, k.nama AS paket, k.kecepatan_mbps "
                         "FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id WHERE p.username=?", (username,)).fetchone()
        if not p:
            raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
        terisolir = conn.execute("SELECT 1 FROM isolir WHERE username=?", (username,)).fetchone() is not None
        tunggak = conn.execute("SELECT COUNT(*), COALESCE(SUM(jumlah),0) FROM tagihan WHERE username=? AND status='belum'",
                               (username,)).fetchone()
        tiket = conn.execute(f"SELECT id, kategori, status FROM tiket WHERE username=? AND status IN {_STATUS_TIKET_TERBUKA}",
                             (username,)).fetchone()
        dipantau = _dipantau(conn, username)
    if not dipantau:
        # Jaringan lokasi ini belum tersambung ke INDESO: MikroTik/OLT utama tidak tahu apa-apa tentang pelanggan ini.
        return {"pelanggan": dict(p), "terisolir": terisolir, "tunggakan": {"jumlah": tunggak[0], "total": tunggak[1]},
                "tiket_terbuka": dict(tiket) if tiket else None, "data_monitoring": False, "dipantau": False,
                "pppoe": {"online": None}, "onu": None, "lalu_lintas": None, "tren": None,
                "kesimpulan": [{"tingkat": "info", "teks": "Jaringan lokasi pelanggan ini belum tersambung ke INDESO: "
                                "cek status internetnya langsung di MikroTik lokasi itu."}]}
    u = _pppoe_langsung(username)
    onu = _onu_pelanggan(username, u)
    hasil = {
        "pelanggan": dict(p), "terisolir": terisolir, "tunggakan": {"jumlah": tunggak[0], "total": tunggak[1]},
        "tiket_terbuka": dict(tiket) if tiket else None, "data_monitoring": _latest_data is not None,
        "pppoe": {"online": u is not None, "ip": u.ip_address if u else None, "uptime": u.uptime if u else None,
                  "limit_mbps": (u.rate_limit_mbps if u else None) or p["kecepatan_mbps"], "mac": u.caller_id if u else None},
        "onu": _onu_diagnosa(onu),
        "lalu_lintas": _mikrotik_lalu_lintas(username) if u else None,
        "tren": _tren_optik(username),
    }
    try:
        hasil["putus_24jam"] = sum(1 for k in get_riwayat_putus(username, 24)["kejadian"] if k["jenis"] == "putus")
    except Exception as e:
        logger.warning(f"Riwayat putus {username} gagal: {e}")
        hasil["putus_24jam"] = 0
    if _acs_aktif():
        try:
            hasil["acs"] = _info_acs(username)
        except HTTPException as e:
            hasil["acs"] = {"terhubung": False, "pesan": e.detail}
    else:
        hasil["acs"] = None
    hasil["kesimpulan"] = _kesimpulan(hasil)
    return hasil


@app.get("/api/mikrotik/cek-dns-mtu")
def mikrotik_cek_dns_mtu(request: Request):
    """Baca pengaturan DNS, profil PPPoE, aturan MSS, dan server PPPoE dari MikroTik, lalu beri
    kesimpulan & perintah perbaikan untuk disalin. Tidak mengubah apa pun di MikroTik."""
    _wajib_admin(request)
    pool = _mikrotik_pool()
    try:
        api = pool.get_api()
        baca = lambda path: api.get_resource(path).get()
        dns = (baca("/ip/dns") or [{}])[0]
        profil = baca("/ppp/profile")
        secret = baca("/ppp/secret")
        try:
            mangle = baca("/ip/firewall/mangle")
        except Exception:
            mangle = []
        try:
            server = baca("/interface/pppoe-server/server")
        except Exception:
            server = []
        resolve = None
        try:
            r = api.get_resource("/").call("resolve", {"domain-name": "google.com"})
            # Hasil `resolve` dikirim RouterOS di pesan !done (bukan baris !re), jadi baris balasannya kosong.
            resolve = (getattr(r, "done_message", None) or {}).get("ret") or (r[0].get("ret") if r else None)
        except Exception as e:
            resolve = None
            resolve_galat = str(e)[:120]
        else:
            resolve_galat = None
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Gagal membaca MikroTik: {e}")
    finally:
        try:
            pool.disconnect()
        except Exception:
            pass

    cek = []
    tambah = lambda tingkat, judul, ket, perintah=None: cek.append(
        {"tingkat": tingkat, "judul": judul, "keterangan": ket, "perintah": perintah})

    # 1. DNS MikroTik sendiri
    servers = ",".join(x for x in (dns.get("servers"), dns.get("dynamic-servers")) if x)
    remote = _ya(dns.get("allow-remote-requests"))
    if not servers:
        tambah("buruk", "MikroTik tidak punya server DNS", "MikroTik sendiri tidak bisa mencari alamat situs.",
               "/ip dns set servers=8.8.8.8,1.1.1.1")
    else:
        tambah("baik", "Server DNS MikroTik", f"{servers} · allow-remote-requests={'yes' if remote else 'no'}")
    if resolve:
        tambah("baik", "Uji DNS dari MikroTik", f"google.com → {resolve}")
    elif not resolve_galat or re.search(r"(?i)no such command|unknown|not supported", resolve_galat):
        tambah("info", "Uji DNS dari MikroTik tidak terbaca lewat API",
               "Uji manual di Winbox → New Terminal dengan perintah di bawah.", ":put [:resolve google.com]")
    else:
        tambah("buruk", "Uji DNS dari MikroTik gagal", "MikroTik tidak bisa menerjemahkan google.com"
               + (f" ({resolve_galat})" if resolve_galat else "") + ". Periksa server DNS / koneksi upstream.",
               "/ip dns set servers=8.8.8.8,1.1.1.1")

    # 2. Profil PPPoE yang dipakai pelanggan
    pakai = {}
    for x in secret:
        pakai[x.get("profile") or "default"] = pakai.get(x.get("profile") or "default", 0) + 1
    by_nama = {p.get("name"): p for p in profil}
    mss_bawaan = _ya((by_nama.get("default") or {}).get("change-tcp-mss"))
    mangle_mss = [m for m in mangle if m.get("action") == "change-mss" and _ya(m.get("disabled")) is not True]
    hasil_profil = []
    for nama, n in sorted(pakai.items(), key=lambda x: -x[1]):
        p = by_nama.get(nama, {})
        dns_p = p.get("dns-server") or ""
        mss_v = str(p.get("change-tcp-mss") or "default").lower()
        mss = mss_bawaan if mss_v == "default" else _ya(mss_v)
        hasil_profil.append({"profil": nama, "pelanggan": n, "dns_server": dns_p, "change_tcp_mss": mss_v,
                             "mss_efektif": mss, "local_address": p.get("local-address") or ""})
        if not dns_p:
            tujuan = (p.get("local-address") if remote and p.get("local-address") else "8.8.8.8,1.1.1.1")
            tambah("buruk" if nama != CONFIG["ISOLIR_PROFILE"] else "info",
                   f"Profil '{nama}' tidak membagikan DNS ({n} pelanggan)",
                   "Pelanggan di profil ini tidak menerima alamat DNS dari PPPoE. Gejala: WA chat jalan, tapi "
                   "status WA, Facebook, dan situs lain tidak terbuka. Berlaku setelah pelanggan tersambung ulang.",
                   f'/ppp profile set [find name="{nama}"] dns-server={tujuan}')
        if not mss and not mangle_mss:
            tambah("buruk" if nama != CONFIG["ISOLIR_PROFILE"] else "info",
                   f"Profil '{nama}': penyesuaian MSS mati ({n} pelanggan)",
                   "Paket data besar (gambar, video, halaman web) bisa tersangkut di PPPoE, sedangkan chat kecil tetap "
                   "jalan. Aktifkan change-tcp-mss.",
                   f'/ppp profile set [find name="{nama}"] change-tcp-mss=yes')
    if hasil_profil and not any(c["judul"].startswith("Profil") for c in cek):
        tambah("baik", "Profil PPPoE", "Semua profil yang dipakai pelanggan membagikan DNS dan menyesuaikan MSS.")
    if mangle_mss:
        tambah("baik", "Aturan MSS di firewall mangle", f"{len(mangle_mss)} aturan change-mss aktif.")

    # 3. MTU server PPPoE
    for sv in server:
        try:
            mtu = int(str(sv.get("max-mtu") or "0").split()[0] or 0)
        except ValueError:
            mtu = 0
        nama = sv.get("service-name") or sv.get("interface") or "?"
        if mtu > 1492:
            tambah("buruk", f"MTU server PPPoE '{nama}' {mtu}",
                   "PPPoE memakan 8 byte; MTU di atas 1492 membuat paket besar terpotong.",
                   f'/interface pppoe-server server set [find interface="{sv.get("interface")}"] max-mtu=1480 max-mru=1480')
        elif mtu:
            tambah("baik", f"MTU server PPPoE '{nama}'", f"max-mtu {mtu}")

    buruk = sum(1 for c in cek if c["tingkat"] == "buruk")
    catat_aktivitas(_oleh(request), "mikrotik_cek", f"Cek DNS & MTU: {buruk} masalah")
    return {"masalah": buruk, "cek": cek, "profil": hasil_profil}


@app.post("/api/diagnosa/{username}/ping")
def diagnosa_ping(username: str, request: Request):
    _wajib_admin(request)
    u = _pppoe_langsung(username)
    if not u:
        raise HTTPException(status_code=400, detail="Pelanggan sedang tidak online, tidak bisa di-ping.")
    return _mikrotik_ping(u.ip_address, lokasi=_lokasi_pengguna([username])[username])


# ============================================================
# 13. KIRIM PENGATURAN TR-069 KE ONU LEWAT OLT (telnet, C-Data FD16xx)
# ============================================================
# OLT meneruskan ACS URL/login ke ONU lewat OMCI, sama seperti menu "TR-069 Service
# Configuration" di web OLT. Perintah CLI-nya (dibaca dari show current-config):
#   interface gpon 0/0
#    ont tr069 <port> <onu> tr069-management enable
#    ont tr069 <port> <onu> acs-url <url>  acs-username <user> acs-password <sandi>
#    ont tr069 <port> <onu> inform enable interval 300
# Lapor ke ACS lewat WAN PPPoE dari OLT (`ont ipconfig`): `ont tr069 <port> <onu> ip-index 0` mengikat TR-069 ke WAN itu.

CONFIG.update({
    "OLT_TELNET_PORT": int(_env("OLT_TELNET_PORT", "23")),
    "OLT_TELNET_USER": _env("OLT_TELNET_USER", ""),
    "OLT_TELNET_PASS": _env("OLT_TELNET_PASS", ""),
    "OLT_SIMPAN_PERINTAH": _env("OLT_SIMPAN_PERINTAH", "save"),   # simpan permanen setelah berubah
    "OLT_JEDA_DETIK": float(_env("OLT_JEDA_DETIK", "5")),          # jeda antartahap ip-index/restart (OMCI butuh waktu)
    # VLAN PPPoE yang dikirim OLT ke ONU (ont ipconfig ... vlan N). Jaringan tanpa tag: 1 (teruji di ZTE F670L).
    "OLT_PPPOE_VLAN": int(_env("OLT_PPPOE_VLAN", "1")),
    "ACS_ONU_URL": _env("ACS_ONU_URL", "http://10.99.0.1:7547"),
    "ACS_ONU_USER": _env("ACS_ONU_USER", ""),
    "ACS_ONU_PASS": _env("ACS_ONU_PASS", ""),
    "ACS_ONU_INTERVAL": int(_env("ACS_ONU_INTERVAL", "900")),
    # ONU yang mati >= ONU_BEKAS_JAM lalu menyala tanpa PPPoE akun lamanya selama ONU_BEKAS_MENIT dianggap ONU bekas
    # yang dipasang di tempat lain: catatan akun lamanya dilepas dan ONU muncul lagi di daftar ONU Baru.
    "ONU_BEKAS_JAM": float(_env("ONU_BEKAS_JAM", "6")),
    "ONU_BEKAS_MENIT": float(_env("ONU_BEKAS_MENIT", "10")),
})

_POLA_AMAN = re.compile(r"^[A-Za-z0-9._:/@+=~-]{1,128}$")   # tanpa spasi/baris baru: tidak bisa menyisipkan perintah


def _olt_telnet_aktif() -> bool:
    return bool(CONFIG["OLT_TELNET_USER"] and CONFIG["OLT_TELNET_PASS"] and CONFIG["ACS_ONU_USER"] and CONFIG["ACS_ONU_PASS"])


# Prompt CLI utuh di awal baris, mis. "FD1602S-B1#" atau "FD1602S-B1(config-gpon-0/0)#". Lebih ketat
# dari sekadar "#" di akhir: isi show current-config punya baris diawali "#" yang bisa terpotong.
_POLA_PROMPT = r"(?:^|\n)[^\s#>]+(?:\([^)]*\))?[>#] ?$"


class _TelnetOLT:
    """Klien telnet kecil (telnetlib sudah dihapus di Python 3.13). Menolak semua opsi telnet
    kecuali echo/suppress-go-ahead, cukup untuk CLI OLT."""
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self, host: str, port: int, timeout: float = 45.0):   # OLT bisa lambat saat menunggu jawaban ONU
        import socket
        self.timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buf = b""
        self.terakhir = "(login)"

    def _terima(self) -> None:
        try:
            data = self.sock.recv(4096)
        except TimeoutError:
            raise
        except OSError as e:
            # mis. koneksi direset OLT (sesi telnet penuh / OLT sibuk menyimpan)
            raise ConnectionError(f"koneksi telnet diputus OLT ({e.__class__.__name__}: {e})") from None
        if not data:
            raise ConnectionError("koneksi ditutup OLT")
        out, i = bytearray(), 0
        while i < len(data):
            b = data[i]
            if b == self.IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (self.DO, self.DONT, self.WILL, self.WONT) and i + 2 < len(data):
                    opt = data[i + 2]
                    if cmd == self.DO:
                        self.sock.sendall(bytes([self.IAC, self.WONT, opt]))
                    elif cmd == self.WILL:
                        self.sock.sendall(bytes([self.IAC, self.DO if opt in (1, 3) else self.DONT, opt]))
                    i += 3
                    continue
                if cmd == self.SB:
                    akhir = data.find(bytes([self.IAC, self.SE]), i)
                    i = len(data) if akhir < 0 else akhir + 2
                    continue
                if cmd == self.IAC:
                    out.append(255)
                i += 2
                continue
            out.append(b)
            i += 1
        self.buf += bytes(out)

    def tunggu(self, pola: str) -> str:
        """Baca sampai regex `pola` cocok di akhir keluaran; '--More--' dilewati otomatis."""
        batas = time.monotonic() + self.timeout
        rx = re.compile(pola)
        while True:
            teks = self.buf.decode("utf-8", "replace")
            if "--More" in teks[-60:]:
                self.buf = self.buf.replace(b"--More", b"")
                self.sock.sendall(b" ")
            elif rx.search(teks):
                self.buf = b""
                return teks
            if time.monotonic() > batas:
                raise TimeoutError(f"OLT tidak membalas {int(self.timeout)} detik setelah perintah "
                                   f"'{_samarkan(self.terakhir)}'. Tulisan terakhir dari OLT: {_samarkan(teks[-200:])!r}")
            self.sock.settimeout(max(0.1, batas - time.monotonic()))
            try:
                self._terima()
            except TimeoutError:
                batas = 0      # putaran berikutnya melapor dengan konteks lengkap

    def kirim(self, baris: str, pola: str = _POLA_PROMPT) -> str:
        self.terakhir = baris
        self.sock.sendall(baris.encode() + b"\r\n")
        return self.tunggu(pola)

    def tutup(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


_POLA_KONFIRMASI = r"(?i)(y/n|yes/no)[^\n]*$"   # pertanyaan konfirmasi di baris terakhir, mis. "(y/n) [n]:"


def _simpan_olt(t: "_TelnetOLT") -> bool:
    """Simpan konfigurasi OLT secara permanen. Dicoba di mode config dulu, lalu di mode enable,
    dengan beberapa nama perintah yang umum dipakai firmware C-Data. Pertanyaan (y/n) dijawab y."""
    lama, t.timeout = t.timeout, 90.0          # menulis flash bisa butuh beberapa detik
    try:
        def coba(perintah: str) -> bool:
            out = t.kirim(perintah, r"(?i)[>#]\s*$|" + _POLA_KONFIRMASI[4:])
            if re.search(_POLA_KONFIRMASI, out):
                out = t.kirim("y")
            return _galat_cli(out) is None
        utama = CONFIG["OLT_SIMPAN_PERINTAH"] or "save"
        if coba(utama):
            return True
        t.kirim("end")
        for perintah in dict.fromkeys([utama, "save", "write", "write memory", "copy running-config startup-config"]):
            if coba(perintah):
                return True
        logger.error("OLT: konfigurasi TIDAK tersimpan permanen — tidak ada perintah simpan yang diterima.")
        return False
    finally:
        t.timeout = lama


def _galat_cli(keluaran: str) -> Optional[str]:
    for baris in keluaran.splitlines():
        b = baris.strip()
        if b.startswith("%") or re.match(r"(?i)^(error|failure|failed)\b", b):
            return b
    return None


def _ulang_jalur_tr069(t: "_TelnetOLT", onus: list, hasil: list) -> None:
    """ZTE F609 dkk. (WAN bawaan 'TR-069' yang kosong) baru melapor ke ACS lewat WAN internet setelah
    urutan yang terbukti manual di ONU Gunawan (1/23) & Endah (1/9): `ip-index 0`, `ip-index unbind`,
    `ont reboot`, dengan jeda antarperintah seperti saat diketik tangan. Tanpa jeda, unbind tiba
    sebelum ONU menerima ikatannya lewat OMCI dan tidak ada yang berubah. Dikerjakan per tahap untuk
    semua ONU sekaligus supaya jeda tidak dikalikan jumlah ONU. Konfigurasi akhir tanpa ip-index, kecuali ONU
    yang WAN-nya dibuat OLT (`show ont info` berisi config type PPPoE/DHCP/static): ONU itu (mis. Huawei HG8145V5) hanya
    melapor lewat WAN tersebut, jadi ikatan `ip-index 0` dibiarkan. Tanpa ikatan itu Huawei diam sama sekali."""
    if not onus:
        return
    jeda = max(0.0, float(CONFIG.get("OLT_JEDA_DETIK", 5)))
    catatan: dict = {}

    def tahap(perintah_fn, nama):
        for port, onu_id, pon in onus:
            out = t.kirim(perintah_fn(port, onu_id), r"(?i)[>#]\s*$|" + _POLA_KONFIRMASI[4:])
            if re.search(_POLA_KONFIRMASI, out):
                out = t.kirim("y")
            galat = _galat_cli(out)
            if galat:
                catatan.setdefault((pon, onu_id), []).append(f"{nama}: {galat}")
            if nama == "restart":
                for h in hasil:
                    if h["pon"] == pon and h["onu_id"] == onu_id:
                        h["reboot"] = galat is None

    time.sleep(jeda)
    tahap(lambda p, o: f"ont tr069 {p} {o} ip-index 0", "ip-index 0")
    lepas = [x for x in onus if not _wan_dari_olt(t, x[0], x[1])]
    time.sleep(jeda)
    for h in hasil:
        if any(h["pon"] == pon and h["onu_id"] == onu_id for _, onu_id, pon in onus) and \
                not any(h["pon"] == pon and h["onu_id"] == onu_id for _, onu_id, pon in lepas):
            h["pesan"] += " TR-069 diikat ke WAN PPPoE dari OLT (ip-index 0)."
    for port, onu_id, pon in lepas:
        out = t.kirim(f"ont tr069 {port} {onu_id} ip-index unbind")
        galat = _galat_cli(out)
        if galat:
            catatan.setdefault((pon, onu_id), []).append(f"unbind: {galat}")
    time.sleep(jeda)
    # Selalu satu ONU (port & nomor dari angka tervalidasi), tidak pernah "all".
    tahap(lambda p, o: f"ont reboot {p} {o}", "restart")
    for h in hasil:
        if "reboot" not in h:
            continue
        cat = catatan.get((h["pon"], h["onu_id"]))
        h["pesan"] += (" ONU di-restart, internet pelanggan kembali ±2 menit." if h["reboot"]
                       else " Restart ONU gagal.") + (f" Catatan OLT: {'; '.join(cat)}" if cat else "")


_POLA_WAN_OLT = re.compile(r"(?i)config type\s*:\s*(pppoe|dhcp|static)")


def _wan_dari_olt(t: "_TelnetOLT", port: int, onu_id: int) -> bool:
    """True bila OLT menyimpan WAN (ont ipconfig ip-index 0) untuk ONU ini. Dibaca dari `show ont info` (bagian
    "ONT config type"), bukan `show ont ipconfig`: untuk ONU offline yang terakhir menjawab "The ONT does not configure
    IP information" walau OLT menyimpan PPPoE-nya (ONU uji 2/6, 27 Okt 2026)."""
    return bool(_POLA_WAN_OLT.search(t.kirim(f"show ont info {port} {onu_id}")))


def _olt_masuk(t: "_TelnetOLT") -> None:
    """Login telnet OLT sampai mode config."""
    t.tunggu(r"(?i)(user ?name|login)\s*:\s*$")
    t.kirim(CONFIG["OLT_TELNET_USER"], r"(?i)password\s*:\s*$")
    masuk = t.kirim(CONFIG["OLT_TELNET_PASS"], r"(?i)([>#]\s*$|user ?name\s*:\s*$|fail|incorrect|invalid)")
    if not re.search(r"[>#]\s*$", masuk):
        raise HTTPException(status_code=502, detail="Login telnet OLT ditolak. Periksa OLT_TELNET_USER/OLT_TELNET_PASS.")
    if masuk.rstrip().endswith(">"):
        out = t.kirim("enable", r"(?i)(#\s*$|password\s*:\s*$)")
        if not out.rstrip().endswith("#"):
            t.kirim(CONFIG["OLT_TELNET_PASS"], r"#\s*$")
    t.kirim("config")


def olt_reboot_onu(pon: str, onu_id: int) -> None:
    """Restart satu ONU lewat OLT (`ont reboot P O`), tidak bergantung pada ACS. Tidak ada konfigurasi
    yang berubah, jadi tidak perlu save. Tidak pernah 'all'."""
    if not (CONFIG.get("OLT_TELNET_USER") and CONFIG.get("OLT_TELNET_PASS")):
        raise HTTPException(status_code=503, detail="Login telnet OLT belum diisi di .env (OLT_TELNET_USER, OLT_TELNET_PASS).")
    m = re.fullmatch(r"(\d{1,2}/\d{1,2})/(\d{1,2})", str(pon))
    if not m or not 1 <= int(onu_id) <= 256:
        raise HTTPException(status_code=400, detail=f"Alamat ONU tidak valid: {pon} {onu_id}")
    try:
        t = _TelnetOLT(CONFIG["OLT_HOST"], CONFIG["OLT_TELNET_PORT"])
    except OSError as e:
        raise HTTPException(status_code=502, detail=f"Tidak bisa telnet ke OLT {CONFIG['OLT_HOST']}: {e}")
    try:
        _olt_masuk(t)
        galat = _galat_cli(t.kirim(f"interface gpon {m.group(1)}"))
        if not galat:
            out = t.kirim(f"ont reboot {int(m.group(2))} {int(onu_id)}", r"(?i)[>#]\s*$|" + _POLA_KONFIRMASI[4:])
            if re.search(_POLA_KONFIRMASI, out):
                out = t.kirim("y")
            galat = _galat_cli(out)
            t.kirim("exit")
        t.kirim("end")
    except (OSError, TimeoutError, ConnectionError) as e:
        raise HTTPException(status_code=502, detail=f"Sesi telnet OLT terputus: {e}")
    finally:
        t.tutup()
    if galat:
        raise HTTPException(status_code=502, detail=f"OLT menolak restart ONU: {galat}")


def olt_kirim_tr069(daftar: list, reboot: bool = False) -> dict:
    """daftar = [("0/0/1", 3), ...]. Satu sesi telnet untuk semua ONU. Kembalikan hasil per ONU.
    reboot=True: ONU yang berhasil dikirimi menjalani `_ulang_jalur_tr069` (ip-index 0 → unbind → reboot,
    berjeda), lalu konfigurasi disimpan."""
    if not _olt_telnet_aktif():
        raise HTTPException(status_code=503, detail="Login telnet OLT / login ACS ONU belum diisi di .env "
                                                    "(OLT_TELNET_USER, OLT_TELNET_PASS, ACS_ONU_USER, ACS_ONU_PASS).")
    url, user, sandi = CONFIG["ACS_ONU_URL"], CONFIG["ACS_ONU_USER"], CONFIG["ACS_ONU_PASS"]
    if not all(_POLA_AMAN.match(x) for x in (url, user, sandi)):
        raise HTTPException(status_code=500, detail="ACS_ONU_URL/USER/PASS di .env berisi spasi atau karakter yang tidak didukung.")
    interval = max(60, min(int(CONFIG["ACS_ONU_INTERVAL"]), 86400))
    per_if: dict = {}
    for pon, onu_id in daftar:
        m = re.fullmatch(r"(\d{1,2}/\d{1,2})/(\d{1,2})", str(pon))
        if not m or not 1 <= int(onu_id) <= 256:
            raise HTTPException(status_code=400, detail=f"Alamat ONU tidak valid: {pon} {onu_id}")
        per_if.setdefault(m.group(1), []).append((int(m.group(2)), int(onu_id), pon))
    hasil = []
    try:
        t = _TelnetOLT(CONFIG["OLT_HOST"], CONFIG["OLT_TELNET_PORT"])
    except OSError as e:
        raise HTTPException(status_code=502, detail=f"Tidak bisa telnet ke OLT {CONFIG['OLT_HOST']}: {e}")
    try:
        _olt_masuk(t)
        for antarmuka, onus in per_if.items():
            out = t.kirim(f"interface gpon {antarmuka}")
            if _galat_cli(out):
                for port, onu_id, pon in onus:
                    hasil.append({"pon": pon, "onu_id": onu_id, "ok": False, "pesan": _galat_cli(out)})
                continue
            for port, onu_id, pon in onus:
                galat = None
                for perintah in (f"ont tr069 {port} {onu_id} tr069-management enable",
                                 f"ont tr069 {port} {onu_id} acs-url {url} acs-username {user} acs-password {sandi}",
                                 f"ont tr069 {port} {onu_id} inform enable interval {interval}"):
                    galat = _galat_cli(t.kirim(perintah))
                    if galat:
                        break
                hasil.append({"pon": pon, "onu_id": onu_id, "ok": galat is None,
                              "pesan": galat or "Pengaturan TR-069 terkirim ke ONU."})
            if reboot:
                _ulang_jalur_tr069(t, [(port, onu_id, pon) for port, onu_id, pon in onus
                                       if any(h["ok"] and h["pon"] == pon and h["onu_id"] == onu_id for h in hasil)],
                                   hasil)
            t.kirim("exit")
        tersimpan = None
        if any(h["ok"] for h in hasil):
            # Wajib: tanpa save, perubahan hilang saat OLT restart.
            tersimpan = _simpan_olt(t)
        t.kirim("end")
    except (OSError, TimeoutError, ConnectionError) as e:
        raise HTTPException(status_code=502, detail=f"Sesi telnet OLT terputus: {e}")
    finally:
        t.tutup()
    return {"hasil": hasil, "tersimpan": tersimpan}


def _sn_terdaftar_acs() -> Optional[set]:
    if not _acs_aktif():
        return None
    try:
        r = _acs("GET", "/devices/", params={"query": "{}", "projection": "_deviceId._SerialNumber"}, timeout=10)
    except HTTPException:
        return None
    if not r.ok:
        return None
    return {_sn_gpon((d.get("_deviceId") or {}).get("_SerialNumber")) for d in r.json()}


def _batas_diam_menit() -> int:
    """ONU lapor rutin tiap ACS_ONU_INTERVAL; lewat 3x itu berarti berhenti lapor. Minimal 45 menit:
    provision indeso-default memasang lapor tiap 15 menit, walau .env lama masih berisi 300."""
    return max(45, 3 * int(CONFIG.get("ACS_ONU_INTERVAL") or 900) // 60)


def _onu_di_acs() -> Optional[dict]:
    """Penanda ONU yang ada di GenieACS: nomor seri, username PPPoE, dan id dokumen.
    Nomor seri saja tidak cukup: sebagian ONU (ZTE/Fiberhome) melapor ke ACS dengan nomor seri
    yang berbeda dari SN GPON di OLT."""
    if not _acs_aktif():
        return None
    jalur = [f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection.{p}.Username"
             for w in range(1, 11) for p in range(1, 6)]
    try:
        r = _acs("GET", "/devices/", params={"query": "{}", "projection": ",".join(
            ["_id", "_lastInform", "_deviceId", "VirtualParameters.pppoeUsername"] + jalur)}, timeout=15)
    except HTTPException:
        return None
    if not r.ok:
        return None
    sn, user, ids = set(), {}, {}
    for d in r.json():
        ids[d.get("_id")] = d
        sn.add(_sn_gpon((d.get("_deviceId") or {}).get("_SerialNumber")))
        for j in ["VirtualParameters.pppoeUsername"] + jalur:
            u = _nilai(d, j)
            if u:
                user.setdefault(str(u), []).append(d)
    return {"sn": sn, "user": user, "id": ids, "docs": list(ids.values())}


@app.get("/api/olt/tr069")
def olt_tr069_daftar(request: Request):
    """ONU yang terbaca dari OLT beserta status terdaftar di ACS, untuk dipilih."""
    _wajib_admin(request)
    return {"aktif": _olt_telnet_aktif(), "acs_url": CONFIG["ACS_ONU_URL"], "onu": _onu_olt_vs_acs(_onu_di_acs())}


def _onu_olt_vs_acs(acs: Optional[dict]) -> list:
    """ONU dari data OLT terakhir + terdaftar_acs (True/False, None bila ACS tidak terjangkau)."""
    nama, acs_id = {}, {}
    with db() as conn:
        for p in conn.execute("SELECT username, nama, acs_id FROM pelanggan").fetchall():
            nama[p["username"]], acs_id[p["username"]] = p["nama"], p["acs_id"]
    onu = []
    for o in (_latest_data.onu_list if _latest_data else []):
        sn, u = (o.serial_number or "").upper(), o.pppoe_username
        ada = None
        if acs is not None and (sn or u):
            # Lewat PPPoE / id tersimpan hanya dihitung bila dokumennya bukan milik ONU lama yang sudah diganti.
            calon = (acs["user"].get(u, []) + ([acs["id"][acs_id[u]]] if acs_id.get(u) in acs["id"] else [])) if u else []
            ada = bool((sn and sn in acs["sn"]) or any(not _onu_lama(d, sn) for d in calon))
        onu.append({"pon": o.pon, "onu_id": o.onu_id, "sn": o.serial_number, "vendor": o.vendor, "model": o.model,
                    "online": o.online, "pppoe_username": u, "nama": nama.get(u), "terdaftar_acs": ada})
    onu.sort(key=lambda x: (x["terdaftar_acs"] is True, x["pon"], x["onu_id"]))
    return onu


def _saran_onu_tanpa_acs(o: dict) -> str:
    model, sn = (o.get("model") or "").upper(), (o.get("sn") or "").upper()
    if not o.get("online"):
        return "ONU offline: cek setelah menyala"
    if "F609" in model:
        return "ZTE F609: Kirim TR-069 dari OLT + restart ONU"
    if sn.startswith("ZTEG"):
        return "ZTE: Kirim TR-069 dari OLT + restart; bila tetap belum lapor, pastikan WAN PPPoE di ONU membawa TR-069"
    return "Bukan ZTE: Kirim TR-069 dari OLT + restart; pastikan WAN PPPoE di ONU membawa TR-069"


@app.get("/api/acs-kesehatan")   # bukan /api/acs/...: akan tertangkap rute /api/acs/{username}
def acs_kesehatan(request: Request, hari: int = 7):
    """Ringkasan kesehatan ACS: ONU konek vs belum (beserta saran), ONU yang berhenti lapor,
    perintah yang langsung jalan vs antre (ketukan ACS), dan fault yang tertahan."""
    _wajib_admin(request)
    if not _acs_aktif():
        return {"aktif": False}
    acs = _onu_di_acs()
    if acs is None:
        raise HTTPException(status_code=502, detail="Server ACS tidak terjangkau.")
    onu = _onu_olt_vs_acs(acs)
    online = [o for o in onu if o["online"]]
    belum = [dict(o, saran=_saran_onu_tanpa_acs(o)) for o in onu if o["terdaftar_acs"] is False]
    sekarang = datetime.now(timezone.utc)
    diam = []
    for d in acs["docs"]:
        try:
            t = datetime.fromisoformat(str(d.get("_lastInform") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        menit = int((sekarang - t).total_seconds() // 60)
        if menit > _batas_diam_menit():
            di = d.get("_deviceId") or {}
            diam.append({"id": d.get("_id"), "model": f"{di.get('_Manufacturer') or ''} {di.get('_ProductClass') or ''}".strip(),
                         "sn": di.get("_SerialNumber"), "menit": menit})
    lapor_baru = sum(1 for d in acs["docs"] if d.get("_lastInform")) - len(diam)
    hari = max(1, min(hari, 30))
    batas = (datetime.now() - timedelta(days=hari)).isoformat(timespec="seconds")
    with db("riwayat", polos=True) as conn:
        # 202 "Task faulted" = ONU terhubung tapi menolak perintahnya (ketukan berhasil); hanya 202 lain
        # (mis. "Device is offline", connection request error) yang berarti ACS gagal mengetuk ONU.
        langsung, antre, ditolak = conn.execute(
            "SELECT COALESCE(SUM(langsung),0), "
            "COALESCE(SUM(CASE WHEN langsung=0 AND LOWER(COALESCE(alasan,'')) NOT LIKE '%fault%' THEN 1 ELSE 0 END),0), "
            "COALESCE(SUM(CASE WHEN langsung=0 AND LOWER(COALESCE(alasan,'')) LIKE '%fault%' THEN 1 ELSE 0 END),0) "
            "FROM acs_tugas WHERE ts >= ?", (batas,)).fetchone()
        alasan = conn.execute("SELECT alasan, COUNT(*) FROM acs_tugas WHERE ts >= ? AND langsung=0 "
                              "AND LOWER(COALESCE(alasan,'')) NOT LIKE '%fault%' "
                              "GROUP BY alasan ORDER BY 2 DESC LIMIT 5", (batas,)).fetchall()
    r = _acs("GET", "/faults/", timeout=10)
    faults = [{"id": f.get("_id"), "device": f.get("device"), "kode": f.get("code"),
               "pesan": str(f.get("message") or "")[:160], "ulang": f.get("retries"), "waktu": f.get("timestamp")}
              for f in (r.json() if r.ok else [])]
    r = _acs("GET", "/tasks/", params={"projection": "_id,device,name,timestamp"}, timeout=10)
    tugas = r.json() if r.ok else []
    return {"aktif": True,
            "onu": {"total_olt": len(onu), "online": len(online), "di_acs": sum(1 for o in onu if o["terdaftar_acs"]),
                    "belum": belum},
            "acs": {"perangkat": len(acs["docs"]), "lapor_1jam": lapor_baru,
                    "diam": sorted(diam, key=lambda x: -x["menit"])[:30]},
            "ketukan": {"hari": hari, "langsung": langsung + ditolak, "antre": antre, "ditolak_onu": ditolak,
                        "persen_langsung": round((langsung + ditolak) * 100 / (langsung + ditolak + antre))
                        if langsung + ditolak + antre else None,
                        "alasan_antre": [{"alasan": a or "-", "jumlah": n} for a, n in alasan]},
            "faults": faults, "tugas_antre": len(tugas)}


@app.post("/api/acs-kesehatan/bersihkan")
def acs_bersihkan_fault(request: Request):
    """Hapus semua fault tertahan beserta tugas penyebabnya, supaya GenieACS berhenti mengulanginya
    setiap ONU lapor (fault yang terus diulang membuat sesi ONU lambat)."""
    _wajib_admin(request)
    from urllib.parse import quote
    r = _acs("GET", "/faults/", timeout=10)
    n = 0
    for f in (r.json() if r.ok else []):
        ch = str(f.get("channel") or "")
        if ch.startswith("task_"):
            _acs("DELETE", f"/tasks/{ch[5:]}")
        if _acs("DELETE", f"/faults/{quote(str(f.get('_id')), safe='')}").ok:
            n += 1
    catat_aktivitas(_oleh(request), "acs_bersih_fault", f"{n} fault ACS dihapus")
    return {"dihapus": n}


class Tr069OnuIn(BaseModel):
    onu: list
    reboot: bool = False


@app.post("/api/olt/tr069")
def olt_tr069_kirim(d: Tr069OnuIn, request: Request):
    _wajib_admin(request)
    if not d.onu or len(d.onu) > 128:
        raise HTTPException(status_code=400, detail="Pilih 1–128 ONU.")
    try:
        daftar = [(str(x["pon"]), int(x["onu_id"])) for x in d.onu]
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Format ONU tidak valid.")
    hasil = olt_kirim_tr069(daftar, reboot=d.reboot)
    ok = sum(1 for h in hasil["hasil"] if h["ok"])
    catat_aktivitas(_oleh(request), "olt_tr069",
                    f"Kirim TR-069 lewat OLT ke {len(daftar)} ONU: {ok} berhasil"
                    + (f", {sum(1 for h in hasil['hasil'] if h.get('reboot'))} di-restart" if d.reboot else "")
                    + ("" if hasil["tersimpan"] is not False else " (belum tersimpan permanen di OLT)"))
    return hasil


@app.post("/api/olt/reboot/pelanggan/{username}")
def olt_reboot_pelanggan(username: str, request: Request):
    _wajib_admin(request)
    onu = next((o for o in (_latest_data.onu_list if _latest_data else []) if o.pppoe_username == username), None)
    if not onu:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terbaca dari OLT (offline atau MAC belum cocok).")
    olt_reboot_onu(onu.pon, onu.onu_id)
    _buang_reboot_antre(username)
    catat_aktivitas(_oleh(request), "onu_reboot", f"{username} ({onu.pon} onu {onu.onu_id}) lewat OLT")
    return {"ok": True, "pon": onu.pon, "onu_id": onu.onu_id}


def _buang_reboot_antre(username: str) -> int:
    """Reboot lewat ACS yang masih antre dijalankan GenieACS saat ONU lapor berikutnya, yaitu tepat setelah ONU
    menyala dari restart lewat OLT: ONU restart dua kali. Dihapus begitu ONU di-restart lewat OLT."""
    if not _acs_aktif():
        return 0
    with db() as conn:
        r = conn.execute("SELECT acs_id FROM pelanggan WHERE username=?", (username,)).fetchone()
    if not r or not r["acs_id"]:
        return 0
    n = 0
    try:
        t = _acs("GET", "/tasks/", params={"query": json.dumps({"device": r["acs_id"], "name": "reboot"}),
                                            "projection": "_id"}, timeout=10)
        for x in (t.json() if t.ok else []):
            _hapus_tugas_acs(r["acs_id"], str(x.get("_id")))
            n += 1
    except HTTPException:
        return n
    if n:
        logger.info(f"{n} reboot ACS yang antre untuk {username} dihapus (ONU sudah di-restart lewat OLT)")
    return n


# ============================================================
# BERSIHKAN ONU MATI — hapus pendaftaran ONU offline yang sudah tidak dipakai dari OLT (`ont delete P O`)
# ============================================================

ONU_MATI_HARI = 3     # ONU tanpa pemakai yang diketahui baru boleh dihapus setelah offline selama ini


def _kandidat_onu_mati() -> list[dict]:
    """ONU offline di OLT beserta alasan boleh/tidak dihapus. Pengaman utama: ONU pelanggan yang hanya
    mati listrik juga offline. ONU itu baru boleh dihapus bila pemakai terakhirnya kini online lewat ONU lain
    (ganti ONU), pelanggannya berhenti, atau tanpa pemakai yang diketahui dan sudah offline >= ONU_MATI_HARI."""
    onus = _latest_data.onu_list if _latest_data else []
    online_user = {str(o.pppoe_username).lower(): o for o in onus if o.online and o.pppoe_username}
    with db("riwayat") as conn:
        pengguna_sn = {r[0]: r[1] for r in conn.execute("SELECT sn, pengguna FROM onu_baru WHERE pengguna IS NOT NULL")}
        hasil = []
        for o in onus:
            if o.online or not o.serial_number:
                continue
            sn = o.serial_number.upper()
            r = conn.execute("SELECT MAX(ts) FROM onu_history WHERE pon=? AND onu_id=? AND olt_rx_dbm IS NOT NULL",
                             (o.pon, o.onu_id)).fetchone()
            terakhir = r[0] if r else None
            u = pengguna_sn.get(sn)
            if not u:
                r = conn.execute("SELECT pppoe_username FROM onu_history WHERE pon=? AND onu_id=? AND pppoe_username "
                                 "IS NOT NULL ORDER BY ts DESC LIMIT 1", (o.pon, o.onu_id)).fetchone()
                u = r[0] if r else None
            hasil.append({"pon": o.pon, "onu_id": o.onu_id, "sn": sn, "model": o.model, "pengguna": u,
                          "terakhir_online": terakhir})
    berhenti = set()
    with db() as c2:
        berhenti = {str(r[0]).lower() for r in c2.execute("SELECT username FROM pelanggan WHERE status='berhenti'")}
    batas = (datetime.now() - timedelta(days=ONU_MATI_HARI)).isoformat(timespec="seconds")
    for x in hasil:
        u = (x["pengguna"] or "").lower()
        if u and u in online_user:
            lain = online_user[u]
            x["boleh"], x["alasan"] = True, f"{x['pengguna']} kini online lewat ONU {lain.pon}/{lain.onu_id} (ganti ONU)"
        elif u and u in berhenti:
            x["boleh"], x["alasan"] = True, f"pelanggan {x['pengguna']} sudah berhenti"
        elif u:
            x["boleh"], x["alasan"] = False, (f"terakhir dipakai {x['pengguna']} yang belum online lewat ONU lain: "
                                              "mungkin hanya mati listrik")
        elif x["terakhir_online"] and x["terakhir_online"] > batas:
            x["boleh"], x["alasan"] = False, f"baru offline (< {ONU_MATI_HARI} hari)"
        else:
            x["boleh"], x["alasan"] = True, (f"tanpa pemakai, offline ≥ {ONU_MATI_HARI} hari" if x["terakhir_online"]
                                             else "tanpa pemakai, tidak pernah terlihat online")
    return sorted(hasil, key=lambda x: (not x["boleh"], x["pon"], x["onu_id"]))


@app.get("/api/olt/onu-mati")
def olt_onu_mati(request: Request):
    _wajib_owner(request, "Membersihkan ONU dari OLT hanya bisa dilakukan owner.")
    return {"onu": _kandidat_onu_mati(), "hari": ONU_MATI_HARI,
            "olt_telnet": bool(CONFIG.get("OLT_TELNET_USER") and CONFIG.get("OLT_TELNET_PASS"))}


class HapusOnuItem(BaseModel):
    pon: str
    onu_id: int
    sn: str


class HapusOnuIn(BaseModel):
    onu: list[HapusOnuItem]
    paksa: bool = False      # tombol Hapus manual (owner): lewati aturan pemakai/3 hari, tetap wajib offline & SN cocok


@app.post("/api/olt/onu-mati/hapus")
def olt_onu_mati_hapus(d: HapusOnuIn, request: Request):
    """Hapus pendaftaran ONU mati dari OLT, satu per satu (`ont delete P O`, tidak pernah all/offline-list),
    lalu save. Setiap ONU dicek ulang terhadap data OLT terbaru: alamat & SN harus cocok dan masih boleh dihapus."""
    _wajib_owner(request, "Membersihkan ONU dari OLT hanya bisa dilakukan owner.")
    if not (CONFIG.get("OLT_TELNET_USER") and CONFIG.get("OLT_TELNET_PASS")):
        raise HTTPException(status_code=503, detail="Login telnet OLT belum diisi di .env (OLT_TELNET_USER, OLT_TELNET_PASS).")
    if not d.onu or len(d.onu) > 50:
        raise HTTPException(status_code=400, detail="Pilih 1–50 ONU.")
    kandidat = {(x["pon"], x["onu_id"], x["sn"]): x for x in _kandidat_onu_mati()}
    hasil, per_if = [], {}
    for it in d.onu:
        x = kandidat.get((it.pon, int(it.onu_id), it.sn.upper()))
        m = re.fullmatch(r"(\d{1,2}/\d{1,2})/(\d{1,2})", it.pon)
        if not x or not m or not 1 <= int(it.onu_id) <= 128:
            hasil.append({"pon": it.pon, "onu_id": it.onu_id, "sn": it.sn, "ok": False,
                          "pesan": "Tidak lagi offline / alamat atau SN berubah. Muat ulang daftar."})
        elif not x["boleh"] and not d.paksa:
            hasil.append({"pon": it.pon, "onu_id": it.onu_id, "sn": it.sn, "ok": False, "pesan": x["alasan"]})
        else:
            per_if.setdefault(m.group(1), []).append((int(m.group(2)), int(it.onu_id), x))
    tersimpan = None
    if per_if:
        try:
            t = _TelnetOLT(CONFIG["OLT_HOST"], CONFIG["OLT_TELNET_PORT"])
        except OSError as e:
            raise HTTPException(status_code=502, detail=f"Tidak bisa telnet ke OLT {CONFIG['OLT_HOST']}: {e}")
        try:
            _olt_masuk(t)
            for antarmuka, daftar in per_if.items():
                galat_if = _galat_cli(t.kirim(f"interface gpon {antarmuka}"))
                for port, onu_id, x in daftar:
                    galat = galat_if
                    if not galat:
                        # Selalu satu ONU (angka tervalidasi), tidak pernah "all" / "offline-list".
                        out = t.kirim(f"ont delete {port} {onu_id}", r"(?i)[>#]\s*$|" + _POLA_KONFIRMASI[4:])
                        if re.search(_POLA_KONFIRMASI, out):
                            out = t.kirim("y")
                        galat = _galat_cli(out)
                    hasil.append({"pon": x["pon"], "onu_id": onu_id, "sn": x["sn"], "ok": galat is None,
                                  "pesan": galat or "dihapus dari OLT"})
                if not galat_if:
                    t.kirim("exit")
            if any(h["ok"] for h in hasil):
                tersimpan = _simpan_olt(t)
            t.kirim("end")
        except (OSError, TimeoutError, ConnectionError) as e:
            raise HTTPException(status_code=502, detail=f"Sesi telnet OLT terputus: {e}")
        finally:
            t.tutup()
    terhapus = [h for h in hasil if h["ok"]]
    if terhapus:
        with db("riwayat") as conn:
            # Bila ONU itu menyala lagi, OLT mendaftarkannya ulang dan INDESO mencatatnya sebagai ONU baru.
            conn.executemany("DELETE FROM onu_baru WHERE sn=?", [(h["sn"],) for h in terhapus])
            conn.commit()
        catat_aktivitas(_oleh(request), "olt_hapus_onu", f"Hapus ONU mati dari OLT{' (manual)' if d.paksa else ''}: " + ", ".join(
            f"{h['pon']}/{h['onu_id']} {h['sn']}" for h in terhapus) + ("" if tersimpan is not False else " (belum tersimpan)"))
    return {"hasil": hasil, "tersimpan": tersimpan}


@app.post("/api/olt/tr069/pelanggan/{username}")
def olt_tr069_pelanggan(username: str, request: Request, reboot: bool = False):
    _wajib_admin(request)
    onu = next((o for o in (_latest_data.onu_list if _latest_data else []) if o.pppoe_username == username), None)
    if not onu:
        raise HTTPException(status_code=404, detail="ONU pelanggan ini belum terbaca dari OLT (offline atau MAC belum cocok).")
    hasil = olt_kirim_tr069([(onu.pon, onu.onu_id)], reboot=reboot)
    h = hasil["hasil"][0]
    catat_aktivitas(_oleh(request), "olt_tr069", f"Kirim TR-069 lewat OLT ke ONU {username} ({onu.pon} onu {onu.onu_id}): "
                    + (("berhasil" + (", ONU di-restart" if h.get("reboot") else "")) if h["ok"] else h["pesan"]))
    return hasil



# ============================================================
# KESEHATAN WIFI — sapu semua ONU di ACS: keamanan, nama bawaan, terlalu ramai, channel, mode lama
# ============================================================

_SSID_BAWAAN = re.compile(r"^(ZTE[-_]|ZTE$|FH_|fh_|FiberHome|HUAWEI[-_]|HG8|TP-?LINK|CDATA|C-DATA|ALCL|Nokia|"
                          r"ChinaNet-|CMCC-|XPON|GPON|EPON|ONT[-_]|ONU[-_])", re.I)
WIFI_RAMAI = 15          # perangkat tersambung pada satu pemancar WiFi


def _masalah_wifi(doc: dict, b: str, w: dict) -> list[dict]:
    """Temuan untuk satu WiFi (WLANConfiguration) yang aktif."""
    hasil = []
    tipe = str(_nilai(doc, f"{b}.BeaconType") or "")
    dasar = str(_nilai(doc, f"{b}.BasicEncryptionModes") or "")
    if tipe.lower() == "none" or (tipe.lower() == "basic" and dasar.lower() in ("", "none")):
        hasil.append({"tingkat": "kritis", "kode": "terbuka", "judul": "WiFi tanpa password",
                      "saran": "Siapa pun bisa ikut memakai kuota pelanggan. Pasang password lewat Diagnosa → WiFi."})
    elif tipe.lower() == "basic" and "wep" in dasar.lower():
        hasil.append({"tingkat": "kritis", "kode": "wep", "judul": "Keamanan WEP (mudah dibobol)",
                      "saran": "Ganti password lewat Diagnosa → WiFi. Ubah keamanan ke WPA2 lewat ACS belum ada tombolnya "
                               "(menyusul)."})
    elif tipe.upper() == "WPA":
        hasil.append({"tingkat": "perhatian", "kode": "wpa_lama", "judul": "Masih WPA lama",
                      "saran": "WPA2 lebih aman dan lebih cepat. Ubah lewat ACS belum ada tombolnya (menyusul)."})
    if _SSID_BAWAAN.match(w["ssid"] or ""):
        hasil.append({"tingkat": "perhatian", "kode": "bawaan", "judul": "Nama WiFi masih bawaan pabrik",
                      "saran": "Password-nya kemungkinan juga bawaan (tertera di stiker ONU, mudah ditebak). "
                               "Ganti nama & password lewat Diagnosa → WiFi."})
    if (w["klien"] or 0) >= WIFI_RAMAI:
        hasil.append({"tingkat": "perhatian", "kode": "ramai", "judul": f"{w['klien']} perangkat di satu WiFi",
                      "saran": "WiFi berdesakan → lambat. Arahkan HP yang mendukung ke 5 GHz, atau tawarkan paket lebih besar."})
    ch = str(w["channel"] or "")
    otomatis = _nilai(doc, f"{b}.AutoChannelEnable") in (True, "true", "1", 1)
    if w["band"] == "2,4 GHz" and ch.isdigit() and int(ch) not in (0, 1, 6, 11) and not otomatis:
        hasil.append({"tingkat": "perhatian", "kode": "channel", "judul": f"Channel {ch} bertumpuk dengan tetangga",
                      "saran": "Channel 2,4 GHz yang tidak saling ganggu hanya 1, 6, 11 (atau otomatis). Atur channel lewat "
                               "ACS belum ada tombolnya (menyusul)."})
    std = str(w["standar"] or "").lower().replace(" ", "")
    if w["band"] == "2,4 GHz" and std in ("b", "g", "b,g", "bg", "802.11b", "802.11g", "802.11bg"):
        hasil.append({"tingkat": "info", "kode": "mode_lama", "judul": f"Mode WiFi lama ({w['standar']})",
                      "saran": "Tanpa 802.11n kecepatan WiFi maksimal ±20 Mbps. Ubah ke b/g/n lewat ACS belum ada "
                               "tombolnya (menyusul)."})
    return hasil


def _kesehatan_wifi_onu(doc: dict, sekarang: datetime) -> dict:
    wlan = []
    for i in _anak(doc, f"{_IGD}.LANDevice.1.WLANConfiguration"):
        b = f"{_IGD}.LANDevice.1.WLANConfiguration.{i}"
        ssid = _nilai(doc, f"{b}.SSID")
        if ssid is None:
            continue
        total = _nilai(doc, f"{b}.TotalAssociations")
        klien = max(int(total) if str(total or "").isdigit() else 0, len(_anak(doc, f"{b}.AssociatedDevice")))
        wlan.append({"index": int(i), "b": b, "ssid": ssid, "aktif": _nilai(doc, f"{b}.Enable") in (True, "true", "1", 1),
                     "channel": _nilai(doc, f"{b}.Channel"), "standar": _nilai(doc, f"{b}.Standard"),
                     "band": _band_wifi(doc, b, ssid), "klien": klien})
    aktif = [w for w in wlan if w["aktif"]]
    masalah = []
    for w in aktif:
        for m in _masalah_wifi(doc, w["b"], w):
            masalah.append(dict(m, ssid=w["ssid"], band=w["band"]))
    if wlan and not aktif:
        masalah.append({"tingkat": "info", "kode": "mati", "judul": "Semua WiFi dimatikan", "ssid": None, "band": None,
                        "saran": "Wajar bila pelanggan memakai router sendiri. Bila tidak, nyalakan lewat ONU Baru → "
                                 "Atur WiFi (ACS)."})
    ada_5g = [w for w in wlan if w["band"] == "5 GHz"]
    if any(m["kode"] == "ramai" for m in masalah) and ada_5g and not any(w["aktif"] for w in ada_5g):
        masalah.append({"tingkat": "perhatian", "kode": "5g_mati", "judul": "WiFi 5 GHz tersedia tapi mati",
                        "ssid": ada_5g[0]["ssid"], "band": "5 GHz",
                        "saran": "Nyalakan 5 GHz lewat ONU Baru → Atur WiFi (ACS) supaya perangkat terbagi ke dua pemancar."})
    menit = _lapor_terakhir_menit(doc.get("_lastInform"))
    username = _nilai(doc, "VirtualParameters.pppoeUsername")
    if not username:
        for w in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice"):
            for p in _anak(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection"):
                username = username or _nilai(doc, f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection.{p}.Username")
    di = doc.get("_deviceId") or {}
    urut = {"kritis": 0, "perhatian": 1, "info": 2}
    masalah.sort(key=lambda m: urut[m["tingkat"]])
    return {"id": doc.get("_id"), "username": username, "sn": di.get("_SerialNumber"),
            "model": f"{di.get('_Manufacturer') or ''} {di.get('_ProductClass') or ''}".strip(),
            "lapor_menit_lalu": menit, "data_lama": menit is None or menit > 24 * 60,
            "wifi": [{k: w[k] for k in ("ssid", "aktif", "band", "channel", "klien")} for w in wlan],
            "klien": sum(w["klien"] or 0 for w in aktif), "masalah": masalah,
            "tingkat": masalah[0]["tingkat"] if masalah else "sehat"}


@app.get("/api/wifi-kesehatan")   # bukan /api/acs/...: akan tertangkap rute /api/acs/{username}
def wifi_kesehatan(request: Request):
    """Sapu WiFi semua ONU yang terdaftar di ACS, dari data laporan terakhir masing-masing ONU."""
    _wajib_admin(request)
    if not _acs_aktif():
        return {"aktif": False}
    jalur = [f"{_IGD}.WANDevice.1.WANConnectionDevice.{w}.WANPPPConnection.{p}.Username"
             for w in range(1, 11) for p in range(1, 6)]
    r = _acs("GET", "/devices/", params={"query": "{}", "projection": ",".join(
        ["_id", "_lastInform", "_deviceId", "VirtualParameters.pppoeUsername",
         f"{_IGD}.LANDevice.1.WLANConfiguration"] + jalur)}, timeout=30)
    if not r.ok:
        raise HTTPException(status_code=502, detail=f"Server ACS menolak permintaan (HTTP {r.status_code}).")
    nama = {}
    with db() as conn:
        for p in conn.execute("SELECT username, nama FROM pelanggan").fetchall():
            nama[p["username"]] = p["nama"] or p["username"]
    sekarang = datetime.now(timezone.utc)
    onu = []
    for d in r.json():
        h = _kesehatan_wifi_onu(d, sekarang)
        if not h["wifi"]:
            continue          # ONU tanpa data WiFi di ACS (mis. baru lapor sekali, belum dibaca)
        h["nama"] = nama.get(h["username"]) if h["username"] else None
        onu.append(h)
    urut = {"kritis": 0, "perhatian": 1, "info": 2, "sehat": 3}
    onu.sort(key=lambda h: (urut[h["tingkat"]], -(h["klien"] or 0)))
    jumlah: dict = {}
    for h in onu:
        for m in h["masalah"]:
            jumlah[m["kode"]] = jumlah.get(m["kode"], 0) + 1
    return {"aktif": True, "onu": onu, "ringkas": {
        "total": len(onu), "kritis": sum(1 for h in onu if h["tingkat"] == "kritis"),
        "perhatian": sum(1 for h in onu if h["tingkat"] == "perhatian"),
        "sehat": sum(1 for h in onu if h["tingkat"] in ("sehat", "info")),
        "data_lama": sum(1 for h in onu if h["data_lama"]), "per_masalah": jumlah}, "ambang_ramai": WIFI_RAMAI}


class SegarWifiIn(BaseModel):
    id: str


@app.post("/api/wifi-kesehatan/segarkan")
def wifi_kesehatan_segarkan(d: SegarWifiIn, request: Request):
    """Baca ulang data WiFi SATU ONU, langsung (diketuk). Halaman memanggilnya satu per satu untuk semua ONU, jadi
    tidak ada perintah antre dan ACS tidak dibanjiri: per ONU berhasil atau gagal beserta alasannya."""
    _wajib_admin(request)
    r = _acs("GET", "/devices/", params={"query": json.dumps({"_id": d.id}), "projection": "_id"}, timeout=10)
    if not (r.ok and r.json()):
        raise HTTPException(status_code=404, detail="ONU tidak ditemukan di server ACS.")
    _tugas_acs(d.id, {"name": "refreshObject", "objectName": f"{_IGD}.LANDevice.1.WLANConfiguration"}, tunggu=25)
    return {"status": "selesai"}

# ============================================================
# ONU BARU — deteksi ONU yang baru dicolok + aktivasi (TR-069, WiFi)
# ============================================================

_POLA_SN = re.compile(r"^[A-Za-z0-9]{8,16}$")


def _history_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(CONFIG["HISTORY_DB_PATH"], timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


_onu_online_lalu: dict = {}     # sn -> online pada putaran sebelumnya (kosong lagi setelah INDESO dinyalakan ulang)


def _ubah_onu_bekas(o, sn, pengguna, st, p_lama, untuk, on_akhir, bekas_dari, calon, sekarang, jeda, tunggu,
                    bekas: list, pindah: list, kembali: list, pppoe_terbaca: bool = True) -> dict:
    """Kolom onu_baru yang berubah karena ONU berpindah tangan. Tiga keadaan:
    - pindah: ONU online dengan akun PPPoE lain dari yang tercatat (ONU bekas A kini dipakai B);
    - bekas: ONU yang >= jeda tidak tersambung dengan akun lamanya, lalu menyala dari mati dan tetap tanpa PPPoE
      akun itu selama `tunggu` (direset & dipasang di rumah lain, belum diaktifkan). Menunggu dulu supaya pelanggan
      lama yang ONU-nya baru menyala tidak salah dilepas; keputusan hanya diambil saat PPPoE MikroTik terbaca;
    - dilepas lalu menyala: akun lamanya sudah dilepas (pelanggan berhenti/dihapus) dan ONU itu menyala lagi.
    Dalam ketiganya catatan akun lama (pengguna, untuk, WiFi yang dikirim) dilepas dan ONU kembali ke daftar ONU Baru."""
    ubah: dict = {}
    sama = lambda a, b: bool(a and b and a.lower() == b.lower())
    lepas = lambda lama: {"bekas_dari": lama, "wifi": None, "wifi_ssid": None, "calon_bekas": None,
                          **({"untuk": None} if sama(untuk, lama) else {}),
                          **({"status": "baru", "selesai": None, "oleh": None} if st != "baru" else {})}
    if not o.online:
        return {"calon_bekas": None} if calon else {}       # mati lagi sebelum terbukti bekas
    lalu = _onu_online_lalu.get(sn)
    if pengguna:
        if p_lama and not sama(p_lama, pengguna):
            ubah.update(lepas(p_lama))
            pindah.append((sn, p_lama, pengguna, o))
        elif not p_lama and sama(bekas_dari, pengguna):
            ubah["bekas_dari"] = None                        # ternyata masih pelanggan lama
            kembali.append((sn, pengguna))
        elif calon:
            ubah["calon_bekas"] = None
    elif p_lama:
        if not calon:
            # Hanya saat ONU baru menyala dari mati (atau INDESO baru dinyalakan ulang): ONU pelanggan sendiri yang terus
            # menyala tapi PPPoE-nya putus bukan ONU bekas.
            try:
                lama_mati = bool(on_akhir) and sekarang - datetime.fromisoformat(on_akhir) >= jeda
            except ValueError:
                lama_mati = False
            # online_terakhir belum pernah tercatat (data lama): cukup terlihat baru menyala dari mati.
            if lalu is not True and (lama_mati or (not on_akhir and lalu is False)):
                ubah["calon_bekas"] = sekarang.isoformat(timespec="seconds")
        elif pppoe_terbaca:
            try:
                terbukti = sekarang - datetime.fromisoformat(calon) >= tunggu
            except ValueError:
                terbukti = True
            if terbukti:
                ubah.update(lepas(p_lama), pengguna=None)
                bekas.append((sn, p_lama, o))
    elif bekas_dari and st != "baru" and lalu is False:
        ubah.update(status="baru", selesai=None, oleh=None)
        bekas.append((sn, bekas_dari, o))
    return ubah


def _lepas_onu_pelanggan(username: str, alasan: str, oleh: str) -> list:
    """Pelanggan berhenti/dihapus: ONU yang tercatat miliknya dilepas dari akunnya, supaya bila ONU itu dipasang di
    pelanggan lain tidak membawa data pelanggan lama (dan muncul lagi di ONU Baru saat menyala)."""
    with db("riwayat") as conn:
        syarat = "lower(COALESCE(pengguna,''))=lower(?) OR lower(COALESCE(untuk,''))=lower(?)"
        sns = [r[0] for r in conn.execute(f"SELECT sn FROM onu_baru WHERE {syarat}", (username, username))]
        if sns:
            conn.execute(f"UPDATE onu_baru SET bekas_dari=?, pengguna=NULL, untuk=NULL, wifi=NULL, wifi_ssid=NULL, "
                         f"calon_bekas=NULL WHERE {syarat}", (username, username, username))
            conn.commit()
    if sns:
        catat_aktivitas(oleh, "onu_dilepas", f"{username} {alasan}: ONU {', '.join(sns)} dilepas dari akun ini. Bila "
                                             "dipasang di pelanggan lain, ONU muncul di ONU Baru.")
    return sns


def _dok_acs_milik_lain(doc: dict, username: str) -> bool:
    """True bila dokumen ACS ini milik ONU yang kini dipakai pelanggan lain, atau ONU bekas yang sudah dilepas dari
    `username`. Dokumen ONU bekas masih menyimpan username PPPoE & id lama pelanggan sebelumnya; tanpa pemeriksaan ini
    halaman/portal pelanggan lama bisa membaca dan MENGUBAH WiFi di rumah pelanggan baru."""
    sn = _sn_gpon((doc.get("_deviceId") or {}).get("_SerialNumber"))
    if not sn:
        return False
    u = username.lower()
    o = _onu_live(sn)
    if o and o.online and o.pppoe_username and o.pppoe_username.lower() != u:
        return True
    with db("riwayat") as conn:
        r = conn.execute("SELECT pengguna, bekas_dari FROM onu_baru WHERE sn=?", (sn,)).fetchone()
    if not r:
        return False
    pengguna, bekas_dari = (x.lower() if x else None for x in r)
    if pengguna and pengguna != u:
        return True
    return bekas_dari == u and pengguna != u


def catat_onu_baru(onu_list: list[ONUStatus], sekarang: Optional[datetime] = None,
                   pppoe_terbaca: bool = True) -> list[dict]:
    """Catat nomor seri ONU yang belum pernah terlihat. Saat pertama kali dijalankan, semua ONU yang
    sudah ada dicatat sebagai 'awal' (bukan baru) supaya tidak membanjiri daftar & Telegram.
    Kembalikan ONU yang baru terdeteksi pada putaran ini.

    Pelanggan ganti ONU: bila akun PPPoE-nya kini lewat SN lain dan SN lamanya offline, SN lama dilepas dari
    catatan. Bila SN itu kelak online lagi (mis. ONU bekas dipasang di rumah lain), ia tercatat sebagai ONU baru,
    bukan "ONU pelanggan lama yang offline". SN asing yang offline tidak dicatat sampai benar-benar online."""
    daftar = [o for o in onu_list if o.serial_number]
    if not daftar:
        return []           # OLT tidak terbaca: jangan simpulkan apa pun
    waktu_dt = sekarang or datetime.now()
    waktu = waktu_dt.isoformat(timespec="seconds")
    jeda_bekas = timedelta(hours=CONFIG["ONU_BEKAS_JAM"])
    tunggu_bekas = timedelta(minutes=CONFIG["ONU_BEKAS_MENIT"])
    # MikroTik tidak terbaca = semua ONU tampak "tanpa PPPoE": jangan simpulkan ONU bekas dari keadaan itu.
    pppoe_terbaca = pppoe_terbaca and any(o.pppoe_username for o in daftar if o.online)
    conn = _history_conn()
    baru, dilepas, bekas, pindah, kembali = [], [], [], [], []
    try:
        awal = conn.execute("SELECT COUNT(*) FROM onu_baru").fetchone()[0] == 0
        online = {o.serial_number.upper() for o in daftar if o.online}
        for o in daftar:
            sn = o.serial_number.upper()
            pengguna = o.pppoe_username if o.online else None
            if pengguna:
                lama = conn.execute("SELECT sn FROM onu_baru WHERE lower(pengguna)=lower(?) AND sn<>?",
                                    (pengguna, sn)).fetchall()
                for (sn_lama,) in lama:
                    if sn_lama not in online:
                        conn.execute("DELETE FROM onu_baru WHERE sn=?", (sn_lama,))
                        dilepas.append((sn_lama, pengguna, sn))
            ada = conn.execute("SELECT status, pengguna, untuk, online_terakhir, bekas_dari, calon_bekas "
                               "FROM onu_baru WHERE sn=?", (sn,)).fetchone()
            if ada:
                st, p_lama, untuk, on_akhir, bekas_dari, calon = ada
                ubah = _ubah_onu_bekas(o, sn, pengguna, st, p_lama, untuk, on_akhir, bekas_dari, calon,
                                       waktu_dt, jeda_bekas, tunggu_bekas, bekas, pindah, kembali, pppoe_terbaca)
                if o.online and (pengguna or not p_lama):
                    ubah["online_terakhir"] = waktu      # terakhir online bersama akunnya (ONU tak terpetakan: online)
                conn.execute("UPDATE onu_baru SET terakhir=?, pon=?, onu_id=?, vendor=COALESCE(?,vendor), "
                             "model=COALESCE(?,model), pengguna=COALESCE(?,pengguna) WHERE sn=?",
                             (waktu, o.pon, o.onu_id, o.vendor, o.model, pengguna, sn))
                if ubah:
                    conn.execute(f"UPDATE onu_baru SET {', '.join(k + '=?' for k in ubah)} WHERE sn=?",
                                 (*ubah.values(), sn))
                continue
            if not awal and not o.online:
                continue        # SN asing yang offline (mis. ONU bekas belum menyala): catat saat online
            conn.execute("INSERT INTO onu_baru (sn, pertama, terakhir, pon, onu_id, vendor, model, status, pengguna, "
                         "online_terakhir) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (sn, waktu, waktu, o.pon, o.onu_id, o.vendor, o.model, "awal" if awal else "baru", pengguna,
                          waktu if o.online else None))
            if not awal:
                baru.append({"sn": sn, "pon": o.pon, "onu_id": o.onu_id, "model": o.model, "vendor": o.vendor,
                             "olt_rx": o.olt_rx_dbm})
        conn.commit()
    finally:
        conn.close()
    _onu_online_lalu.clear()
    _onu_online_lalu.update({o.serial_number.upper(): o.online for o in daftar})
    for sn_lama, pengguna, sn in dilepas:
        catat_aktivitas("sistem", "onu_dilepas", f"{pengguna} ganti ONU: {sn_lama} → {sn}. SN lama dilepas; bila online "
                                                 "lagi, tercatat sebagai ONU baru.")
        logger.info(f"ONU {sn_lama} dilepas: {pengguna} kini lewat {sn}")
    for sn, p_lama, p_baru, o in pindah:
        catat_aktivitas("sistem", "onu_pindah", f"ONU {sn} dulu dipakai {p_lama}, kini tersambung dengan akun {p_baru}. "
                                                f"Catatan {p_lama} dilepas dari ONU ini.")
        send_telegram_message(f"♻️ <b>ONU pindah pemakai</b>\n<code>{sn}</code> · PON {o.pon} · ONU {o.onu_id}\n"
                              f"Dulu: {_esc(p_lama)} → kini: {_esc(p_baru)}\nCek WiFi-nya di menu <b>ONU Baru</b>.")
    for sn, p_lama, o in bekas:
        catat_aktivitas("sistem", "onu_bekas", f"ONU {sn} (dulu dipakai {p_lama}) menyala lagi tanpa PPPoE {p_lama}: "
                                               "dianggap ONU bekas, catatan akun lama dilepas, masuk ONU Baru.")
        send_telegram_message(f"♻️ <b>ONU bekas menyala lagi</b>\n<code>{sn}</code> · PON {o.pon} · ONU {o.onu_id}\n"
                              f"Dulu dipakai: {_esc(p_lama)}. Catatan akun lama sudah dilepas.\n"
                              "Pastikan ONU sudah direset pabrik, lalu aktifkan dari menu <b>ONU Baru</b>.")
    for sn, user in kembali:
        catat_aktivitas("sistem", "onu_bekas_batal", f"ONU {sn} tersambung lagi dengan akun lamanya {user}: "
                                                     "bukan ONU bekas, catatan dikembalikan.")
    if baru:
        baris = []
        for b in baru[:10]:
            sinyal = f" · sinyal {b['olt_rx']:.1f} dBm" if b["olt_rx"] is not None else ""
            baris.append(f"• {_esc(' '.join(x for x in (b['vendor'], b['model']) if x) or 'ONU')} "
                         f"<code>{b['sn']}</code>\n  PON {b['pon']} · ONU {b['onu_id']}{sinyal}")
        lebih = f"\n…dan {len(baru) - 10} lainnya" if len(baru) > 10 else ""
        send_telegram_message(f"🆕 <b>ONU baru terdeteksi di OLT</b> ({len(baru)})\n\n" + "\n".join(baris) + lebih
                              + "\n\nAktifkan dari INDESO: menu <b>ONU Baru</b>.")
        logger.info(f"ONU baru terdeteksi: {', '.join(b['sn'] for b in baru)}")
    return baru


def _onu_live(sn: str) -> Optional[ONUStatus]:
    sn = sn.upper()
    return next((o for o in (_latest_data.onu_list if _latest_data else [])
                 if (o.serial_number or "").upper() == sn), None)


def _baris_onu_baru(sn: str) -> sqlite3.Row:
    if not _POLA_SN.match(sn or ""):
        raise HTTPException(status_code=400, detail="Nomor seri ONU tidak valid.")
    with db("riwayat") as conn:
        r = conn.execute("SELECT * FROM onu_baru WHERE sn=?", (sn.upper(),)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="ONU ini tidak ada di daftar ONU baru.")
    return r


def _ubah_onu_baru(sn: str, **kolom) -> None:
    with db("riwayat") as conn:
        conn.execute(f"UPDATE onu_baru SET {', '.join(k + '=?' for k in kolom)} WHERE sn=?",
                     (*kolom.values(), sn.upper()))
        conn.commit()


def _doc_acs_onu(sn: str, username: Optional[str]) -> Optional[dict]:
    """Dokumen GenieACS ONU ini: lewat nomor seri, lalu lewat username PPPoE (sebagian ZTE melapor
    ke ACS dengan nomor seri yang berbeda dari SN GPON). Dokumen milik ONU lain tidak dipakai."""
    queries = [_query_sn(sn)]
    if username:
        queries.append(_query_pppoe(username))
    for q in queries:
        r = _acs("GET", "/devices/", params={"query": json.dumps(q)})
        if r.ok and r.json():
            cocok = [d for d in r.json() if not _onu_lama(d, sn)]
            if cocok:
                return max(cocok, key=lambda d: str(d.get("_lastInform") or ""))
    return None


def _ringkas_onu_baru(r: sqlite3.Row, acs: Optional[dict], nama: dict) -> dict:
    o = _onu_live(r["sn"])
    user = o.pppoe_username if o else None
    di_acs = None
    if acs is not None:
        # Hanya laporan yang masih berjalan: ONU bekas yang direset pabrik meninggalkan dokumen lama di ACS
        # (mis. F609 bekas Agus), padahal ONU-nya sudah tidak lapor.
        docs = [d for d in acs["docs"] if _sn_gpon((d.get("_deviceId") or {}).get("_SerialNumber")) == r["sn"].upper()]
        docs += [d for d in (acs["user"].get(user, []) if user else []) if not _onu_lama(d, r["sn"])]
        menit = [_lapor_terakhir_menit(d.get("_lastInform")) for d in docs]
        di_acs = any(m is not None and m <= _batas_diam_menit() for m in menit)
    sinyal_ok = bool(o and o.online and o.status in ("OK", "WARNING"))
    wifi_ok = bool(r["wifi"])
    if r["wifi_ssid"] and di_acs:
        # Dicek dari laporan ONU: perintah diterima OLT/ACS belum tentu dijalankan ONU (Huawei mengabaikan WiFi dari OLT).
        try:
            doc = _doc_acs_onu(r["sn"], user)
        except HTTPException:
            doc = None
        if doc:
            wifi = _ringkas_perangkat(doc)["wifi"]
            ts = max((str(_param(doc, f"{_IGD}.LANDevice.1.WLANConfiguration.{w['index']}.SSID").get("_timestamp") or "")
                      for w in wifi), default="")
            if any(w["ssid"] == r["wifi_ssid"] and w["aktif"] for w in wifi):
                wifi_ok = True
            elif ts and _waktu_iso(ts) and _waktu_iso(ts) >= datetime.fromisoformat(r["wifi"]).astimezone(timezone.utc):
                wifi_ok = False        # data WiFi sudah dibaca setelah perintah dikirim, tapi SSID itu tidak menyala
            else:
                wifi_ok = None         # belum terbaca sejak perintah dikirim
    langkah = {
        "olt": True,
        "sinyal": sinyal_ok,
        "internet": bool(user),
        "pelanggan": bool(user and user in nama),
        "acs": di_acs,
        "wifi": wifi_ok,
    }
    return {
        "sn": r["sn"], "pertama": r["pertama"], "terakhir": r["terakhir"], "status": r["status"],
        "pon": o.pon if o else r["pon"], "onu_id": o.onu_id if o else r["onu_id"],
        "vendor": (o.vendor if o else None) or r["vendor"], "model": (o.model if o else None) or r["model"],
        "online": bool(o and o.online), "terbaca": o is not None,
        "olt_rx": o.olt_rx_dbm if o else None, "onu_rx": o.onu_rx_dbm if o else None,
        "redaman": o.status if o else None,
        "pppoe_username": user, "nama": nama.get(user) if user else None,
        "untuk": r["untuk"], "nama_untuk": nama.get(r["untuk"]) if r["untuk"] else None,
        "bekas_dari": r["bekas_dari"], "nama_bekas": nama.get(r["bekas_dari"]) if r["bekas_dari"] else None,
        # Akun terakhir yang tercatat lewat ONU ini, saat ONU belum tersambung PPPoE (bisa sisa pemakai lama).
        "tercatat": r["pengguna"] if not user else None,
        "nama_tercatat": nama.get(r["pengguna"]) if r["pengguna"] and not user else None,
        "tr069": r["tr069"], "wifi": r["wifi"], "selesai": r["selesai"], "oleh": r["oleh"],
        "langkah": langkah, "saran": _saran_onu_baru(o, langkah, r),
    }


def _saran_onu_baru(o: Optional[ONUStatus], langkah: dict, r: sqlite3.Row) -> str:
    if o is None:
        return "ONU tidak terbaca di OLT saat ini (dicabut / mati). Nyalakan ONU dulu."
    if not o.online:
        return "ONU offline: cek listrik ONU dan kabel fiber."
    if not langkah["sinyal"]:
        return "Redaman buruk: periksa konektor / sambungan fiber sebelum aktivasi."
    if not langkah["internet"]:
        if r["untuk"]:
            return (f"PPPoE belum tersambung: isi PPPoE akun {r['untuk']} di ONU ini, lalu tunggu ±2 menit dan tekan "
                    "Muat ulang.")
        return ("PPPoE belum tersambung. Pilih pelanggannya di kolom 'Dipasang untuk pelanggan' di bawah (belum ada? "
                "tekan + Tambah pelanggan), isi PPPoE-nya di ONU ini, lalu tunggu ±2 menit dan tekan Muat ulang.")
    if not langkah["pelanggan"]:
        return "PPPoE sudah tersambung tapi belum ada di data pelanggan: Impor dari MikroTik / Tambah pelanggan."
    if langkah["acs"] is False:
        sn = (r["sn"] or "").upper()
        if "F609" in (o.model or "").upper() or sn.startswith("ZTEG"):
            return "Kirim TR-069 dari OLT + restart ONU, lalu tunggu ±3 menit sampai ONU lapor ke ACS."
        return ("Kirim TR-069 dari OLT + restart ONU. Bila tetap tidak lapor, pastikan WAN PPPoE di ONU ikut membawa "
                "TR-069.")
    if langkah["acs"] and langkah["wifi"] is False:
        return (f"WiFi '{r['wifi_ssid']}' belum memancar di ONU. Atur ulang lewat tombol Atur WiFi (jalur ACS), "
                "yang juga menyalakan WiFi bila mati.")
    if langkah["acs"] and langkah["wifi"] is None and r["wifi"]:
        return "Buka Atur WiFi untuk membaca ulang WiFi di ONU dan memastikan WiFi sudah memancar."
    if langkah["acs"] and not langkah["wifi"]:
        return "Atur nama & password WiFi pelanggan di bawah."
    if langkah["acs"] is None:
        return "Server ACS tidak terjangkau: status TR-069 belum bisa dicek."
    return "Semua langkah beres. Tandai selesai."


@app.get("/api/onu-baru")
def onu_baru_daftar(request: Request, riwayat: bool = False):
    _wajib_admin(request)
    with db("riwayat") as conn:
        if riwayat:
            batas = (datetime.now() - timedelta(days=30)).isoformat(timespec="seconds")
            rows = conn.execute("SELECT * FROM onu_baru WHERE status IN ('selesai','abaikan') AND COALESCE(selesai,'') >= ? "
                                "ORDER BY selesai DESC LIMIT 100", (batas,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM onu_baru WHERE status='baru' ORDER BY pertama DESC LIMIT 100").fetchall()
        dipantau = conn.execute("SELECT COUNT(*) FROM onu_baru").fetchone()[0]
    nama = {}
    with db() as c2:
        for p in c2.execute("SELECT username, nama FROM pelanggan").fetchall():
            nama[p["username"]] = p["nama"] or p["username"]
    acs = _onu_di_acs() if rows and not riwayat else None
    return {"onu": [_ringkas_onu_baru(r, acs, nama) for r in rows], "dipantau": dipantau,
            "acs_aktif": _acs_aktif(), "acs_terjangkau": acs is not None if rows and not riwayat else None,
            "olt_telnet": bool(CONFIG.get("OLT_TELNET_USER") and CONFIG.get("OLT_TELNET_PASS")),
            "tr069_siap": _olt_telnet_aktif()}


@app.get("/api/onu-baru/jumlah")
def onu_baru_jumlah(request: Request):
    _wajib_admin(request)
    with db("riwayat") as conn:
        return {"baru": conn.execute("SELECT COUNT(*) FROM onu_baru WHERE status='baru'").fetchone()[0]}


def _alamat_onu_baru(sn: str) -> ONUStatus:
    o = _onu_live(sn)
    if not o:
        raise HTTPException(status_code=409, detail="ONU ini sedang tidak terbaca di OLT. Pastikan ONU menyala.")
    return o


@app.post("/api/onu-baru/{sn}/tr069")
def onu_baru_tr069(sn: str, request: Request, reboot: bool = True):
    _wajib_admin(request)
    _baris_onu_baru(sn)
    o = _alamat_onu_baru(sn)
    hasil = olt_kirim_tr069([(o.pon, o.onu_id)], reboot=reboot)
    h = hasil["hasil"][0]
    if h["ok"]:
        _ubah_onu_baru(sn, tr069=datetime.now().isoformat(timespec="seconds"))
    catat_aktivitas(_oleh(request), "olt_tr069", f"ONU baru {sn.upper()} ({o.pon} onu {o.onu_id}): "
                    + (("TR-069 terkirim" + (", ONU di-restart" if h.get("reboot") else "")) if h["ok"] else h["pesan"]))
    return hasil


@app.post("/api/onu-baru/{sn}/restart")
def onu_baru_restart(sn: str, request: Request):
    _wajib_admin(request)
    _baris_onu_baru(sn)
    o = _alamat_onu_baru(sn)
    olt_reboot_onu(o.pon, o.onu_id)
    catat_aktivitas(_oleh(request), "onu_reboot", f"ONU baru {sn.upper()} ({o.pon} onu {o.onu_id}) lewat OLT")
    return {"ok": True}


def _baca_akun_mikrotik(user: str) -> tuple[list, list]:
    """(secret, sesi aktif) satu akun PPPoE, langsung dari MikroTik."""
    try:
        pool = _mikrotik_pool()
        try:
            api = pool.get_api()
            secret = api.get_resource("/ppp/secret").get(name=user)
            aktif = api.get_resource("/ppp/active").get(name=user)
        finally:
            pool.disconnect()
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"MikroTik tidak terbaca: {e}")
    return secret, aktif


def _peta_pemakai_onu() -> dict:
    """username (huruf kecil) -> ONU terdaftar di OLT yang memakai akun itu: yang sedang online dengannya (MAC ONU =
    caller-id PPPoE) atau yang terakhir terlihat memakainya (onu_baru.pengguna), termasuk yang sedang offline."""
    onus = {o.serial_number.upper(): o for o in (_latest_data.onu_list if _latest_data else []) if o.serial_number}
    peta: dict = {}

    def tambah(u: str, o: ONUStatus, sumber: str) -> None:
        daftar = peta.setdefault(u.lower(), [])
        if not any(x["sn"] == o.serial_number.upper() for x in daftar):
            daftar.append({"sn": o.serial_number.upper(), "pon": o.pon, "onu_id": o.onu_id, "online": o.online,
                           "model": o.model, "mac": o.mac_address, "sumber": sumber})
    for o in onus.values():
        if o.online and o.pppoe_username:
            tambah(o.pppoe_username, o, "online")
    with db("riwayat") as conn:
        for sn, u in conn.execute("SELECT sn, pengguna FROM onu_baru WHERE pengguna IS NOT NULL").fetchall():
            o = onus.get(sn)
            # ONU yang kini online dengan akun lain sudah bukan milik akun lama.
            if o and not (o.online and o.pppoe_username and o.pppoe_username.lower() != u.lower()):
                tambah(u, o, "catatan")
    return peta


def _impor_akun(user: str, profil: Optional[str], sn: str, oleh: str) -> bool:
    """Akun PPPoE yang belum ada di data pelanggan INDESO diimpor saat dipakai aktivasi."""
    with db() as conn:
        baru, _, _ = _simpan_secret_pelanggan(conn, [{"name": user, "profile": profil}])
        conn.commit()
    if baru:
        catat_aktivitas(oleh, "impor_pelanggan", f"{user} diimpor otomatis dari MikroTik saat aktivasi ONU {sn.upper()}")
    return bool(baru)


@app.get("/api/onu-baru/akun")
def onu_baru_akun(request: Request):
    """Pilihan akun PPPoE saat aktivasi, dibaca langsung dari MikroTik setiap kali (secret yang baru dibuat langsung
    muncul), digabung dengan data pelanggan INDESO. Pelanggan berhenti tidak ditampilkan. Password tidak pernah ikut."""
    _wajib_admin(request)
    pel = {}
    with db() as conn:
        for r in conn.execute("SELECT username, nama, status FROM pelanggan").fetchall():
            pel[r["username"]] = {"nama": r["nama"], "status": r["status"]}
    pemakai = _peta_pemakai_onu()
    try:
        pool = _mikrotik_pool()
        try:
            api = pool.get_api()
            secret = api.get_resource("/ppp/secret").get()
            aktif = api.get_resource("/ppp/active").get()
        finally:
            pool.disconnect()
    except Exception as e:
        akun = [{"username": u, "nama": p["nama"] or u, "profil": None, "di_indeso": True, "nonaktif": None,
                 "online": None, "onu": pemakai.get(u.lower(), [])} for u, p in pel.items() if p["status"] != "berhenti"]
        akun.sort(key=lambda a: a["nama"].lower())
        return {"mikrotik": False, "pesan": f"MikroTik tidak terbaca ({e}): daftar dari data pelanggan INDESO saja.",
                "akun": akun, "baru": 0}
    online = {a.get("name") for a in aktif}
    akun = []
    for x in secret:
        u = x.get("name")
        p = pel.get(u)
        if not u or (p and p["status"] == "berhenti"):
            continue
        akun.append({"username": u, "nama": (p or {}).get("nama") or u, "profil": x.get("profile"), "di_indeso": bool(p),
                     "nonaktif": str(x.get("disabled", "no")).lower() in ("yes", "true"), "online": u in online,
                     "onu": pemakai.get(u.lower(), [])})
    akun.sort(key=lambda a: (a["di_indeso"], a["nama"].lower()))
    return {"mikrotik": True, "akun": akun, "baru": sum(1 for a in akun if not a["di_indeso"])}


class AmbilOnuIn(BaseModel):
    cari: str      # username PPPoE atau nomor seri ONU


@app.post("/api/onu-baru/ambil")
def onu_baru_ambil(d: AmbilOnuIn, request: Request):
    """Masukkan ONU pelanggan lama (mis. PPPoE diisi di web ONU, belum lapor ACS) ke daftar ONU Baru supaya
    bisa dikirimi TR-069 / diatur WiFi-nya dari daftar itu."""
    _wajib_admin(request)
    cari = (d.cari or "").strip().lower()
    o = next((x for x in (_latest_data.onu_list if _latest_data else [])
              if cari and cari in ((x.pppoe_username or "").lower(), (x.serial_number or "").lower())), None)
    if not o or not o.serial_number:
        raise HTTPException(status_code=404, detail="ONU dengan username / nomor seri itu tidak terbaca di OLT saat ini.")
    sn, sekarang = o.serial_number.upper(), datetime.now().isoformat(timespec="seconds")
    with db("riwayat") as conn:
        if conn.execute("SELECT 1 FROM onu_baru WHERE sn=?", (sn,)).fetchone():
            conn.execute("UPDATE onu_baru SET status='baru', selesai=NULL, oleh=NULL, untuk=COALESCE(?, untuk), "
                         "terakhir=?, pon=?, onu_id=? WHERE sn=?", (o.pppoe_username, sekarang, o.pon, o.onu_id, sn))
        else:
            conn.execute("INSERT INTO onu_baru (sn, pertama, terakhir, pon, onu_id, vendor, model, status, untuk) "
                         "VALUES (?,?,?,?,?,?,?,'baru',?)",
                         (sn, sekarang, sekarang, o.pon, o.onu_id, o.vendor, o.model, o.pppoe_username))
        conn.commit()
    catat_aktivitas(_oleh(request), "onu_baru_ambil", f"ONU {sn} ({o.pon} onu {o.onu_id}"
                    + (f", {o.pppoe_username}" if o.pppoe_username else "") + ") dimasukkan ke ONU Baru")
    return {"sn": sn, "username": o.pppoe_username}


@app.get("/api/onu-baru/{sn}/wifi")
def onu_baru_wifi_info(sn: str, request: Request):
    _wajib_admin(request)
    _baris_onu_baru(sn)
    o = _onu_live(sn)
    doc = _doc_acs_onu(sn, o.pppoe_username if o else None)
    if not doc:
        return {"terhubung": False}
    # Baca ulang status WiFi dari ONU supaya yang tampil keadaan sekarang (mis. setelah perintah WiFi dari OLT).
    try:
        _segarkan_perangkat(doc)
        doc = _doc_acs_onu(sn, o.pppoe_username if o else None) or doc
    except HTTPException as e:
        logger.warning(f"Gagal menyegarkan WiFi ONU baru {sn}: {e.detail}")
    info = _ringkas_perangkat(doc)
    return {"terhubung": True, "wifi": info["wifi"], "model": info["model"],
            "lapor_menit_lalu": _lapor_terakhir_menit(info["lapor_terakhir"])}


def _wifi_utama(wlan: list[dict]) -> list[dict]:
    """Satu WiFi utama per band: yang menyala dengan nomor terkecil, atau nomor terkecil bila semua di band itu mati
    (slot SSID tambahan/bawaan seperti 'Netsphere_...' tidak ikut diganti namanya)."""
    hasil = []
    for band in ("2,4 GHz", "5 GHz"):
        calon = sorted((w for w in wlan if w["band"] == band and not w.get("tambahan")), key=lambda w: (not w["aktif"], w["index"]))
        if calon:
            hasil.append(calon[0])
    return hasil


class WifiBaruIn(BaseModel):
    ssid: str
    password: str
    akhiran_5g: str = "-5G"     # nama WiFi 5 GHz = nama + akhiran (kosong = sama persis)


def _cek_wifi_acs(ssid: str, pw: str, akhir: str) -> None:
    """Batas WiFi lewat ACS (lebih longgar dari OLT: spasi & simbol boleh)."""
    if not (1 <= len(ssid) <= 32 and ssid.isprintable()) or len(ssid + akhir) > 32 or not akhir.isprintable():
        raise HTTPException(status_code=400, detail="Nama WiFi 1–32 karakter (termasuk akhiran 5 GHz).")
    if not (8 <= len(pw) <= 63 and all(32 <= ord(c) < 127 for c in pw)):
        raise HTTPException(status_code=400, detail="Password WiFi 8–63 karakter, huruf/angka/simbol biasa (tanpa emoji).")


def _nilai_wifi_utama(doc: dict, ssid: str, pw: str, akhir: str) -> tuple[list, list]:
    """Parameter setParameterValues untuk WiFi utama tiap band (nama, nyalakan bila mati, password)."""
    wlan = _ringkas_perangkat(doc)["wifi"]
    target = _wifi_utama(wlan)
    if not target:
        raise HTTPException(status_code=404, detail="ONU tidak melaporkan jaringan WiFi apa pun.")
    doc = _lengkapi_wifi_zte(doc, [w["index"] for w in target])
    nilai, diatur = [], []
    for w in target:
        b = f"{_IGD}.LANDevice.1.WLANConfiguration.{w['index']}"
        nama = ssid + akhir if w["band"] == "5 GHz" and akhir else ssid
        isi, bisa = _nilai_nama_sandi(doc, b, nama, pw)
        nilai += isi
        if not w["aktif"] and _ada(doc, f"{b}.Enable"):
            # ONU baru (mis. Huawei) bisa memancar mati: nyalakan juga, bukan hanya ganti nama.
            nilai.append([f"{b}.Enable", True, _param(doc, f"{b}.Enable").get("_type") or "xsd:boolean"])
        diatur.append(f"{nama} ({w['band']}{'' if bisa else ', password tidak bisa diatur lewat TR-069'})")
    return nilai, diatur


@app.post("/api/onu-baru/{sn}/wifi")
def onu_baru_wifi(sn: str, d: WifiBaruIn, request: Request):
    """Atur nama & password semua WiFi yang aktif di ONU sekaligus (2,4 GHz dan 5 GHz)."""
    _wajib_admin(request)
    _baris_onu_baru(sn)
    ssid, pw, akhir = (d.ssid or "").strip(), d.password or "", (d.akhiran_5g or "").rstrip()
    _cek_wifi_acs(ssid, pw, akhir)
    o = _onu_live(sn)
    doc = _doc_acs_onu(sn, o.pppoe_username if o else None)
    if not doc:
        raise HTTPException(status_code=409, detail="ONU belum lapor ke server ACS. Kirim TR-069 dari OLT dulu.")
    nilai, diatur = _nilai_wifi_utama(doc, ssid, pw, akhir)
    _bersihkan_tertahan(doc["_id"])
    hasil = _tugas_acs(doc["_id"], {"name": "setParameterValues", "parameterValues": nilai})
    _ubah_onu_baru(sn, wifi=datetime.now().isoformat(timespec="seconds"), wifi_ssid=ssid)
    catat_aktivitas(_oleh(request), "onu_wifi", f"ONU baru {sn.upper()} ({doc['_id']}) WiFi: {', '.join(diatur)}")
    return dict(hasil, diatur=diatur)


class OnuBaruUntukIn(BaseModel):
    username: Optional[str] = None


@app.post("/api/onu-baru/{sn}/untuk")
def onu_baru_untuk(sn: str, d: OnuBaruUntukIn, request: Request):
    """Catat ONU ini dipasang untuk pelanggan siapa (sebelum PPPoE-nya tersambung)."""
    _wajib_admin(request)
    _baris_onu_baru(sn)
    u = (d.username or "").strip() or None
    if u:
        with db() as conn:
            ada = conn.execute("SELECT 1 FROM pelanggan WHERE username=?", (u,)).fetchone()
        if not ada:
            # Secret yang baru dibuat di MikroTik (belum diimpor): ikut diimpor, sama seperti saat aktivasi.
            secret, _ = _baca_akun_mikrotik(u)
            if not secret:
                raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan di INDESO maupun MikroTik.")
            _impor_akun(u, secret[0].get("profile"), sn, _oleh(request))
    _ubah_onu_baru(sn, untuk=u)
    return {"ok": True}


@app.post("/api/onu-baru/{sn}/{aksi}")
def onu_baru_tandai(sn: str, aksi: str, request: Request):
    """selesai / abaikan (keluar dari daftar aktif), buka (kembali ke daftar aktif), atau lepas (lupakan akun
    pemakai lama ONU ini, mis. ONU bekas yang dipasang di pelanggan baru)."""
    _wajib_admin(request)
    if aksi not in ("selesai", "abaikan", "buka", "lepas"):
        raise HTTPException(status_code=404, detail="Aksi tidak dikenal.")
    r = _baris_onu_baru(sn)
    if aksi == "lepas":
        o = _onu_live(sn)
        if o and o.online and o.pppoe_username:
            raise HTTPException(status_code=409, detail=f"ONU ini sedang tersambung dengan akun {o.pppoe_username}, "
                                "jadi tidak bisa dilepas. Reset pabrik ONU-nya dulu bila memang dipindah.")
        lama = r["pengguna"] or r["untuk"]
        if not lama:
            raise HTTPException(status_code=409, detail="ONU ini tidak tercatat milik akun mana pun.")
        _ubah_onu_baru(sn, bekas_dari=lama, pengguna=None, untuk=None, wifi=None, wifi_ssid=None, calon_bekas=None,
                       status="baru", selesai=None, oleh=None)
        catat_aktivitas(_oleh(request), "onu_dilepas", f"ONU {sn.upper()} dilepas dari akun {lama} (manual)")
        return {"ok": True, "dilepas": lama}
    if aksi == "buka":
        _ubah_onu_baru(sn, status="baru", selesai=None, oleh=None)
    else:
        _ubah_onu_baru(sn, status=aksi, selesai=datetime.now().isoformat(timespec="seconds"), oleh=_oleh(request))
    catat_aktivitas(_oleh(request), "onu_baru_" + aksi, sn.upper())
    return {"ok": True}


# QRIS & konfirmasi bukti bayar — dipindah ke indeso/qris_bayar.py (dimuat paling akhir: modul itu memakai pembantu di atas).
from indeso.qris_bayar import router as _router_qris_bayar  # noqa: E402
from indeso.qris_bayar import _siapkan_qris, _qris_aktif, _tagihan_belum, _tagihan_menunggu, QrisIn, PeriksaKonfirmasiIn  # noqa: E402,F401
app.include_router(_router_qris_bayar)


# Warehouse (gudang) & permintaan material — dipindah ke indeso/gudang.py (dimuat paling akhir: modul itu memakai pembantu di atas).
from indeso.gudang import router as _router_gudang  # noqa: E402
from indeso.gudang import _siapkan_gudang, _siapkan_material, _SQL_STOK, _stok_barang, _gudang_keluar, _kabar_stok_menipis, _versi_gudang  # noqa: E402,F401
from indeso.gudang import _gudang_masuk_pembelian, _batal_masuk_pembelian  # noqa: E402,F401
app.include_router(_router_gudang)


# Hotspot (voucher WiFi) & reseller — dipindah ke indeso/hotspot.py (dimuat paling akhir: modul itu memakai pembantu di atas).
from indeso.hotspot import router as _router_hotspot  # noqa: E402
from indeso.hotspot import _KAT_HOTSPOT, _skema_hotspot, _siapkan_hotspot, _waktu_mikrotik, _rate_mikrotik, _kode_voucher_baru  # noqa: E402,F401
app.include_router(_router_hotspot)


# Admin wilayah — dipindah ke indeso/wilayah.py (dimuat paling akhir: modul itu memakai pembantu di atas).
from indeso.wilayah import router as _router_wilayah  # noqa: E402
from indeso.wilayah import _lokasi_wilayah, _pelanggan_wilayah, TambahWilayahIn  # noqa: E402,F401
app.include_router(_router_wilayah)


# Pemasangan (provisioning): catatan pasang + material per pelanggan — indeso/pemasangan.py.
from indeso.pemasangan import router as _router_pemasangan  # noqa: E402
from indeso.pemasangan import _skema_pemasangan  # noqa: E402,F401
app.include_router(_router_pemasangan)


# Pencairan (redeem) komisi mitra sesuai kebutuhan, disetujui owner — indeso/redeem.py.
from indeso.redeem import router as _router_redeem  # noqa: E402
from indeso.redeem import _skema_redeem  # noqa: E402,F401
app.include_router(_router_redeem)


# Laporan bandwidth WAN (bahan negosiasi tagihan bandwidth) — indeso/bandwidth.py.
from indeso.bandwidth import router as _router_bandwidth  # noqa: E402
from indeso.bandwidth import bw_loop, ukur_bw  # noqa: E402,F401
app.include_router(_router_bandwidth)

# Alert link port turun-naik & PPPoE aktif turun mendadak — indeso/link.py.
from indeso.link import link_loop  # noqa: E402,F401

from indeso.kepatuhan import router as _router_kepatuhan  # noqa: E402
app.include_router(_router_kepatuhan)

# WhatsApp admin INDESO (gateway GOWA di VPS, antrean anti-blokir, balas otomatis) — indeso/wa.py.
from indeso.wa import router as _router_wa  # noqa: E402
from indeso.wa import _skema_wa, wa_loop  # noqa: E402,F401
app.include_router(_router_wa)

# Voucher promo pelanggan (potongan tagihan Rp25.000 / Rp50.000) dari profil pelanggan — indeso/voucher.py.
from indeso.voucher import router as _router_voucher  # noqa: E402
from indeso.voucher import _skema_voucher, terapkan_voucher, potongan_voucher, lepas_voucher_tagihan, voucher_portal  # noqa: E402,F401
app.include_router(_router_voucher)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)
