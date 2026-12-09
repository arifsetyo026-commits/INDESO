"""WhatsApp admin INDESO: nomor WA khusus yang tersambung ke INDESO lewat gateway GOWA
(go-whatsapp-web-multidevice) di VPS sendiri — lihat deploy/wa/install.sh dan docs/whatsapp.md.

Yang dikerjakan:
- Kabar tagihan baru, pengingat jatuh tempo (H-3, hari H, lewat jatuh tempo), terima kasih saat lunas, dan kabar
  tiket gangguan selesai, dikirim otomatis ke nomor HP pelanggan.
- Pesan masuk: perintah TAGIHAN, LAPOR <keterangan>, MENU, BERHENTI/MULAI dibalas otomatis; pesan lain diteruskan ke
  grup Telegram dan dibalas admin dari menu WhatsApp di dashboard.

Supaya nomor tidak diblokir WhatsApp (nomor admin tidak gonta-ganti), semua pesan keluar lewat SATU antrean:
- Pesan otomatis hanya ke pelanggan yang PERNAH CHAT ke nomor ini (bawaan; bisa dilonggarkan setelah nomor matang).
  Sebab blokir paling umum: pesan ke orang yang tidak menyimpan nomor kita (kode 101) dan larangan memulai chat baru.
- Pemanasan nomor baru: batas harian naik bertahap (20 → 40 → 80 → batas penuh dalam 4 minggu), batas per jam,
  jeda acak 40–120 detik antarpesan + istirahat panjang tiap 10 pesan, indikator "mengetik" sebelum mengirim.
- Hanya di jam kirim (bawaan 08–20), paling banyak satu pesan tagihan/pengingat per pelanggan per 2 hari, isi pesan
  selalu berbeda per orang (nama, ID, rincian), nomor dicek terdaftar di WhatsApp dulu, dan BERHENTI dihormati.
- Begitu WhatsApp mengirim tanda bahaya (larangan sementara, batas chat baru, keluar paksa), pengiriman otomatis
  langsung berhenti, owner dikabari lewat Telegram, dan pemanasan diulang dari awal.
Balasan untuk pelanggan yang baru saja chat (percakapan yang mereka mulai) tetap jalan cepat.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import random
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urlparse

import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from indeso import inti
from indeso.format import _nama_periode, _rp

router = APIRouter()
logger = logging.getLogger("isp-dashboard")

PERANGKAT = "indeso"            # device_id di gateway GOWA
_FMT = "%Y-%m-%d %H:%M:%S"

# Prioritas antrean: 0 = balasan percakapan yang dimulai pelanggan, 1 = pesan admin / kabar peristiwa (lunas, tiket),
# 2 = tagihan baru & pengingat (massal).
P_BALAS, P_PENTING, P_MASSAL = 0, 1, 2
JEDA_MIN, JEDA_MAKS = 40, 120           # detik antarpesan otomatis
ISTIRAHAT_TIAP = 10                     # tiap sekian pesan otomatis: istirahat 5–10 menit
BALASAN_BASI_JAM = 24                   # balasan yang tertahan lebih lama dari ini dibatalkan
MAKS_COBA = 3

SETELAN_BAWAAN = {
    "aktif": "tidak",               # kirim otomatis (tagihan baru, pengingat, lunas, tiket)
    "tagihan_baru": "ya",
    "pengingat": "ya",
    "hari_pengingat": "-3,0,3,7",   # relatif terhadap jatuh tempo tertua yang belum dibayar
    "ulang_hari": "7",              # setelah hari terakhir di atas: ulangi tiap N hari (0 = tidak)
    "kabar_lunas": "ya",
    "kabar_tiket": "ya",
    "balas_otomatis": "ya",
    "teruskan_telegram": "ya",
    "hanya_kenal": "ya",            # otomatis hanya ke nomor yang pernah chat ke nomor ini
    "jam": "8-20",
    "batas_harian": "150",
    "lokasi": "semua",
    "portal_url": "",
    "template_baru": ("Halo {nama} 👋\n\nTagihan internet {usaha} bulan *{periode}* sudah terbit:\n{rincian}\n"
                      "*Total: {total}*\n\n{cara_bayar}\nCek & bayar: {portal}\n\n"
                      "Balas *TAGIHAN* untuk cek tagihan, *LAPOR* bila ada gangguan."),
    "template_ingat": ("Halo {nama},\n\nMengingatkan tagihan internet {usaha} (ID {id}) yang {keadaan}:\n{rincian}\n"
                       "*Total: {total}*\n\n{cara_bayar}\nCek & bayar: {portal}\n\n"
                       "Bila sudah membayar, mohon abaikan pesan ini. Terima kasih 🙏"),
    "template_lunas": ("Terima kasih {nama} 🙏\n\nPembayaran internet {usaha} sudah kami terima:\n{rincian}\n"
                       "*Total: {total}*\n\n{sisa}"),
    "template_tiket": ("Halo {nama}, laporan gangguan *#T{tiket}* sudah selesai ditangani.\n{solusi}\n\n"
                       "Bila masih ada kendala, balas *LAPOR* disertai keterangannya. Terima kasih."),
}
_PILIHAN_YA = ("aktif", "tagihan_baru", "pengingat", "kabar_lunas", "kabar_tiket", "balas_otomatis",
               "teruskan_telegram", "hanya_kenal")
_PENANDA = ("nama", "id", "usaha", "periode", "rincian", "total", "cara_bayar", "portal", "keadaan", "sisa",
            "tiket", "solusi")

_kunci = threading.Lock()
_skema_siap = False
_berikut_otomatis = 0.0         # time.monotonic(): pesan otomatis berikutnya paling cepat
_berikut_balas = 0.0
_otomatis_beruntun = 0          # untuk istirahat panjang tiap ISTIRAHAT_TIAP pesan
_gagal_beruntun = 0
_status_cache: dict = {"waktu": 0.0, "data": None}


# ------------------------------------------------------------------ skema & setelan

def _skema_wa(conn) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS wa_setelan (kunci TEXT PRIMARY KEY, nilai TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS wa_keluar (id INTEGER PRIMARY KEY AUTOINCREMENT, tujuan TEXT NOT NULL, "
                 "no TEXT, username TEXT, jenis TEXT NOT NULL, teks TEXT NOT NULL, prioritas INTEGER NOT NULL, "
                 "status TEXT NOT NULL DEFAULT 'antri', dibuat TEXT NOT NULL, terkirim TEXT, coba INTEGER NOT NULL "
                 "DEFAULT 0, galat TEXT, wa_id TEXT, oleh TEXT)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_wa_keluar_status ON wa_keluar(status, prioritas, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_wa_keluar_no ON wa_keluar(no, id)")
    conn.execute("CREATE TABLE IF NOT EXISTS wa_masuk (id INTEGER PRIMARY KEY AUTOINCREMENT, wa_id TEXT UNIQUE, "
                 "tujuan TEXT NOT NULL, no TEXT, nama_wa TEXT, username TEXT, teks TEXT, waktu TEXT NOT NULL, "
                 "dibaca INTEGER NOT NULL DEFAULT 0)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_wa_masuk_no ON wa_masuk(no, id)")
    # kenal = pernah chat ke nomor ini; ada_wa NULL = belum dicek; otomatis_pada = pesan otomatis pertama (catatan
    # BERHENTI hanya ditambahkan sekali); menu_pada / terima_pada = balasan otomatis terakhir (tidak berulang-ulang).
    conn.execute("CREATE TABLE IF NOT EXISTS wa_kontak (no TEXT PRIMARY KEY, kenal INTEGER NOT NULL DEFAULT 0, "
                 "berhenti INTEGER NOT NULL DEFAULT 0, ada_wa INTEGER, dicek TEXT, otomatis_pada TEXT, menu_pada TEXT, "
                 "terima_pada TEXT)")
    conn.execute("CREATE TABLE IF NOT EXISTS wa_tanda (kunci TEXT PRIMARY KEY, waktu TEXT NOT NULL)")


def _siapkan() -> None:
    global _skema_siap
    if _skema_siap:
        return
    with inti.db() as conn:
        _skema_wa(conn)
        conn.commit()
    _skema_siap = True


def _setelan(conn) -> dict:
    s = dict(SETELAN_BAWAAN)
    s.update({k: v for k, v in conn.execute("SELECT kunci, nilai FROM wa_setelan").fetchall()})
    return s


def _simpan_setelan(conn, nilai: dict) -> None:
    conn.executemany("INSERT OR REPLACE INTO wa_setelan (kunci, nilai) VALUES (?,?)",
                     [(k, str(v)) for k, v in nilai.items()])


def _sekarang(sekarang: Optional[datetime] = None) -> datetime:
    return sekarang or datetime.now()


def _jam_kirim(s: dict) -> tuple[int, int]:
    m = re.fullmatch(r"\s*(\d{1,2})\s*-\s*(\d{1,2})\s*", s.get("jam") or "")
    a, b = (int(m.group(1)), int(m.group(2))) if m else (8, 20)
    return (a, b) if 0 <= a < b <= 24 else (8, 20)


def _dalam_jam(s: dict, sekarang: datetime) -> bool:
    a, b = _jam_kirim(s)
    return a <= sekarang.hour < b


def _batas_efektif(s: dict, sekarang: datetime) -> int:
    """Pemanasan nomor: minggu 1 = 20, minggu 2 = 40, minggu 3–4 = 80, lalu batas harian penuh."""
    try:
        penuh = max(5, min(1000, int(s.get("batas_harian") or 150)))
    except ValueError:
        penuh = 150
    try:
        mulai = datetime.strptime(s.get("pemanasan_mulai") or "", _FMT)
    except ValueError:
        return min(penuh, 20)
    hari = (sekarang - mulai).days
    tahap = 20 if hari < 7 else 40 if hari < 14 else 80 if hari < 28 else penuh
    return min(penuh, tahap)


def _jeda_aktif(s: dict, sekarang: datetime) -> Optional[str]:
    """Alasan pengiriman otomatis sedang ditahan (tanda bahaya dari WhatsApp / galat beruntun), atau None."""
    sampai = s.get("jeda_sampai") or ""
    if sampai and sampai > sekarang.strftime(_FMT):
        return f"{s.get('jeda_alasan') or 'ditahan'} (sampai {sampai[:16]})"
    return None


# ------------------------------------------------------------------ nomor

def no62(hp: Optional[str]) -> Optional[str]:
    """08xx / +62 8xx / 628xx -> 628xx; None bila bukan nomor HP Indonesia yang wajar."""
    n = re.sub(r"\D", "", hp or "")
    if n.startswith("0"):
        n = "62" + n[1:]
    elif n.startswith("8"):
        n = "62" + n
    return n if re.fullmatch(r"628\d{7,12}", n) else None


def _no_dari_jid(jid: str) -> Optional[str]:
    if not jid.endswith("@s.whatsapp.net"):
        return None
    return no62(jid.split("@", 1)[0].split(":", 1)[0])


def _pelanggan_dengan_no(conn, no: Optional[str]) -> list:
    if not no:
        return []
    rows = conn.execute("SELECT p.username, p.nama, p.no_hp, p.status, p.lokasi, p.gratis, "
                        f"{inti._SQL_ID} AS id_pelanggan FROM pelanggan p WHERE COALESCE(p.no_hp, '') != ''").fetchall()
    cocok = [r for r in rows if no62(r["no_hp"]) == no]
    return sorted(cocok, key=lambda r: (r["status"] != "aktif", r["username"]))


def _kontak(conn, no: str):
    conn.execute("INSERT OR IGNORE INTO wa_kontak (no) VALUES (?)", (no,))
    return conn.execute("SELECT * FROM wa_kontak WHERE no = ?", (no,)).fetchone()


# ------------------------------------------------------------------ gateway

def _gateway() -> tuple[str, Optional[tuple]]:
    url = (os.environ.get("WA_GATEWAY_URL") or "").strip().rstrip("/")
    auth = (os.environ.get("WA_GATEWAY_AUTH") or "").strip()
    return url, (tuple(auth.split(":", 1)) if ":" in auth else None)


def gateway_terpasang() -> bool:
    return bool(_gateway()[0])


def _http(metode: str, jalur: str, *, json_=None, params=None, waktu: int = 20, mentah: bool = False):
    """Panggil API gateway GOWA. Mengembalikan (kode_http, isi). Galat jaringan -> (0, {'message': ...})."""
    url, auth = _gateway()
    if not url:
        return 0, {"message": "Gateway WA belum dipasang (jalankan deploy/wa/install.sh)."}
    try:
        r = requests.request(metode, url + jalur, json=json_, params=params, auth=auth, timeout=waktu,
                             headers={"X-Device-Id": PERANGKAT})
    except Exception as e:
        return 0, {"message": f"Gateway WA tidak bisa dihubungi: {type(e).__name__}"}
    if mentah:
        return r.status_code, r.content
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"message": (r.text or "")[:200]}


def _pastikan_perangkat() -> None:
    kode, isi = _http("GET", "/app/status")
    if kode == 404 or (isinstance(isi, dict) and isi.get("code") == "DEVICE_NOT_FOUND"):
        kode, isi = _http("POST", "/devices", json_={"device_id": PERANGKAT})
        if kode != 200:
            raise HTTPException(status_code=502, detail="Gagal menyiapkan perangkat di gateway WA: "
                                                        + str((isi or {}).get("message", ""))[:160])


def status_gateway(paksa: bool = False) -> dict:
    """{'terpasang', 'tersambung', 'masuk', 'nomor', 'pesan'}; disimpan 60 detik supaya gateway tidak dibanjiri."""
    if not paksa and _status_cache["data"] is not None and time.monotonic() - _status_cache["waktu"] < 60:
        return _status_cache["data"]
    if not gateway_terpasang():
        d = {"terpasang": False, "tersambung": False, "masuk": False, "nomor": None,
             "pesan": "Gateway WA belum dipasang di VPS."}
    else:
        kode, isi = _http("GET", "/app/status", waktu=10)
        hasil = (isi or {}).get("results") or {} if isinstance(isi, dict) else {}
        if kode == 200:
            jid = hasil.get("jid") or ""
            d = {"terpasang": True, "tersambung": bool(hasil.get("is_connected")), "masuk": bool(hasil.get("is_logged_in")),
                 "nomor": jid.split("@")[0].split(":")[0] or None, "pesan": None}
        elif kode == 404:
            d = {"terpasang": True, "tersambung": False, "masuk": False, "nomor": None,
                 "pesan": "Nomor WA belum disambungkan."}
        else:
            d = {"terpasang": True, "tersambung": False, "masuk": False, "nomor": None,
                 "pesan": str((isi or {}).get("message") or f"HTTP {kode}")[:200]}
    _status_cache.update(waktu=time.monotonic(), data=d)
    return d


def _kirim_gateway(tujuan: str, teks: str, mengetik: bool = True) -> tuple[bool, str, Optional[str]]:
    """Kirim satu pesan teks. Mengembalikan (berhasil, galat, wa_id)."""
    if mengetik:
        _http("POST", "/send/chat-presence", json_={"phone": tujuan, "action": "start"}, waktu=10)
        time.sleep(min(8.0, max(2.0, len(teks) / 40)))
    kode, isi = _http("POST", "/send/message", json_={"phone": tujuan, "message": teks}, waktu=45)
    if mengetik:
        _http("POST", "/send/chat-presence", json_={"phone": tujuan, "action": "stop"}, waktu=10)
    if kode == 200 and isinstance(isi, dict) and (isi.get("code") in (None, "SUCCESS")):
        return True, "", ((isi.get("results") or {}).get("message_id"))
    pesan = str((isi or {}).get("message") if isinstance(isi, dict) else isi or "")[:300] or f"HTTP {kode}"
    return False, pesan, None


def _cek_ada_wa(conn, no: str) -> Optional[bool]:
    """Nomor terdaftar di WhatsApp? Hasil disimpan 30 hari. None = tidak bisa dicek sekarang."""
    k = _kontak(conn, no)
    if k["ada_wa"] is not None and k["dicek"] and k["dicek"] > (datetime.now() - timedelta(days=30)).strftime(_FMT):
        return bool(k["ada_wa"])
    kode, isi = _http("GET", "/user/check", params={"phone": no}, waktu=15)
    if kode != 200 or not isinstance(isi, dict):
        return None
    ada = bool((isi.get("results") or {}).get("is_on_whatsapp"))
    conn.execute("UPDATE wa_kontak SET ada_wa = ?, dicek = ? WHERE no = ?", (1 if ada else 0, datetime.now().strftime(_FMT), no))
    return ada


# ------------------------------------------------------------------ antrean

def antre(conn, tujuan: str, teks: str, jenis: str, prioritas: int, username: Optional[str] = None,
          oleh: Optional[str] = None, sekarang: Optional[datetime] = None) -> int:
    no = no62(tujuan) if "@" not in tujuan else _no_dari_jid(tujuan)
    return conn.execute("INSERT INTO wa_keluar (tujuan, no, username, jenis, teks, prioritas, dibuat, oleh) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (tujuan, no, username, jenis, teks[:4000], prioritas, _sekarang(sekarang).strftime(_FMT),
                         oleh)).lastrowid


def _tandai(conn, kunci: str, sekarang: datetime) -> bool:
    """True bila kunci baru ditandai (belum pernah diproses)."""
    return conn.execute("INSERT OR IGNORE INTO wa_tanda (kunci, waktu) VALUES (?,?)",
                        (kunci, sekarang.strftime(_FMT))).rowcount == 1


def _kabari_owner(teks: str) -> None:
    try:
        tujuan = inti._chat_owner()
        if tujuan:
            for chat in tujuan:
                inti.kirim_telegram_ke(chat, teks)
        else:
            inti.send_telegram_message(teks)
    except Exception as e:
        logger.error(f"WA: gagal kabari owner: {e}")


def _tahan(conn, alasan: str, sampai: datetime, ulang_pemanasan: bool, sekarang: datetime) -> None:
    nilai = {"jeda_sampai": sampai.strftime(_FMT), "jeda_alasan": alasan}
    if ulang_pemanasan:
        nilai["pemanasan_mulai"] = sekarang.strftime(_FMT)
    _simpan_setelan(conn, nilai)


def kirim_satu(sekarang: Optional[datetime] = None) -> Optional[str]:
    """Kirim paling banyak SATU pesan dari antrean bila aturan anti-blokir mengizinkan. Mengembalikan status singkat."""
    global _berikut_otomatis, _berikut_balas, _otomatis_beruntun, _gagal_beruntun
    _siapkan()
    sekarang = _sekarang(sekarang)
    mono = time.monotonic()
    if not gateway_terpasang() or not status_gateway().get("masuk"):
        return None
    with _kunci, inti.db() as conn:
        s = _setelan(conn)
        basi = (sekarang - timedelta(hours=BALASAN_BASI_JAM)).strftime(_FMT)
        conn.execute("UPDATE wa_keluar SET status = 'batal', galat = 'terlalu lama tertahan' WHERE status = 'antri' "
                     "AND prioritas = ? AND dibuat < ?", (P_BALAS, basi))
        conn.commit()
        m = None
        if mono >= _berikut_balas:
            m = conn.execute("SELECT * FROM wa_keluar WHERE status = 'antri' AND prioritas = ? ORDER BY id LIMIT 1",
                             (P_BALAS,)).fetchone()
        if m is None:
            if mono < _berikut_otomatis or not _dalam_jam(s, sekarang) or _jeda_aktif(s, sekarang):
                return None
            hari_ini = sekarang.strftime("%Y-%m-%d")
            jam_lalu = (sekarang - timedelta(hours=1)).strftime(_FMT)
            n_hari, n_jam = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(terkirim >= ?), 0) FROM wa_keluar WHERE status = 'terkirim' "
                "AND prioritas > ? AND terkirim >= ?", (jam_lalu, P_BALAS, hari_ini)).fetchone()
            batas = _batas_efektif(s, sekarang)
            if n_hari >= batas or n_jam >= max(8, batas // 6):
                return None
            # Pesan otomatis menunggu selama WA otomatis dimatikan; pesan admin (manual) tetap jalan.
            m = conn.execute("SELECT * FROM wa_keluar WHERE status = 'antri' AND prioritas > ? "
                             "AND (jenis = 'manual' OR ? = 'ya') ORDER BY prioritas, id LIMIT 1",
                             (P_BALAS, s.get("aktif"))).fetchone()
            if m is None:
                return None
        otomatis = m["prioritas"] > P_BALAS and m["jenis"] != "manual"
        # Pemeriksaan terakhir tepat sebelum mengirim.
        alasan_batal = None
        if m["no"]:
            k = _kontak(conn, m["no"])
            if otomatis and k["berhenti"]:
                alasan_batal = "pelanggan minta berhenti (BERHENTI)"
            elif otomatis and s.get("hanya_kenal") == "ya" and not k["kenal"]:
                alasan_batal = "belum pernah chat ke nomor ini"
            elif m["prioritas"] > P_BALAS:
                ada = _cek_ada_wa(conn, m["no"])
                if ada is False:
                    alasan_batal = "nomor tidak terdaftar di WhatsApp"
        if not alasan_batal and m["jenis"] == "ingat" and m["username"] and not conn.execute(
                "SELECT 1 FROM tagihan WHERE username = ? AND status != 'lunas'", (m["username"],)).fetchone():
            alasan_batal = "tagihan sudah lunas"
        if alasan_batal:
            conn.execute("UPDATE wa_keluar SET status = 'batal', galat = ? WHERE id = ?", (alasan_batal, m["id"]))
            conn.commit()
            return "batal"
        teks = m["teks"]
        if otomatis and m["no"] and not _kontak(conn, m["no"])["otomatis_pada"]:
            teks += "\n\n_Balas BERHENTI bila tidak ingin menerima pesan otomatis._"
        conn.commit()
    ok, galat, wa_id = _kirim_gateway(m["tujuan"], teks, mengetik=True)
    with _kunci, inti.db() as conn:
        waktu = _sekarang().strftime(_FMT)
        if ok:
            _gagal_beruntun = 0
            conn.execute("UPDATE wa_keluar SET status = 'terkirim', terkirim = ?, wa_id = ?, teks = ?, galat = NULL "
                         "WHERE id = ?", (waktu, wa_id, teks, m["id"]))
            if otomatis and m["no"]:
                conn.execute("UPDATE wa_kontak SET otomatis_pada = COALESCE(otomatis_pada, ?) WHERE no = ?", (waktu, m["no"]))
            if m["jenis"] == "ingat" and m["username"]:
                n, total = conn.execute("SELECT COUNT(*), COALESCE(SUM(jumlah), 0) FROM tagihan WHERE username = ? "
                                        "AND status != 'lunas'", (m["username"],)).fetchone()
                conn.execute("INSERT INTO pengingat (username, waktu, oleh, total, bulan) VALUES (?,?,?,?,?)",
                             (m["username"], waktu, "WA otomatis", total, n))
        else:
            _gagal_beruntun += 1
            coba = m["coba"] + 1
            conn.execute("UPDATE wa_keluar SET coba = ?, galat = ?, status = ? WHERE id = ?",
                         (coba, galat, "gagal" if coba >= MAKS_COBA or "not on whatsapp" in galat.lower() else "antri",
                          m["id"]))
            if "463" in galat:
                _tahan(conn, "WhatsApp membatasi chat baru", sekarang + timedelta(hours=12), True, sekarang)
                _kabari_owner("⚠️ WA INDESO: WhatsApp membatasi nomor ini memulai chat baru. Pesan otomatis ditahan "
                              "12 jam dan pemanasan nomor diulang. Balasan ke pelanggan yang chat duluan tetap jalan.")
            elif _gagal_beruntun >= 5:
                _tahan(conn, "5 kali gagal kirim berturut-turut", sekarang + timedelta(minutes=30), False, sekarang)
                _kabari_owner(f"⚠️ WA INDESO: 5 kali gagal kirim berturut-turut ({galat[:120]}). Pesan otomatis "
                              "ditahan 30 menit. Cek menu WhatsApp di dashboard.")
                _gagal_beruntun = 0
        conn.commit()
    mono = time.monotonic()
    if m["prioritas"] == P_BALAS:
        _berikut_balas = mono + random.uniform(3, 8)
    else:
        _otomatis_beruntun += 1
        jeda = random.uniform(JEDA_MIN, JEDA_MAKS)
        if _otomatis_beruntun % ISTIRAHAT_TIAP == 0:
            jeda += random.uniform(300, 600)
        _berikut_otomatis = mono + jeda
    return "terkirim" if ok else "gagal"


# ------------------------------------------------------------------ isi pesan

def _isi(template: str, nilai: dict) -> str:
    baris = []
    for b in template.split("\n"):
        if "{portal}" in b and not nilai.get("portal"):
            continue                                    # alamat portal belum diisi: barisnya dibuang
        baris.append(re.sub(r"\{(" + "|".join(_PENANDA) + r")\}", lambda m: str(nilai.get(m.group(1), "")), b))
    return re.sub(r"\n{3,}", "\n\n", "\n".join(baris)).strip()


def _rincian(rows) -> str:
    return "\n".join(f"- {_nama_periode(r['periode'])}: {_rp(r['jumlah'])} (jatuh tempo {_tgl(r['jatuh_tempo'])})"
                     for r in rows)


def _tgl(iso: str) -> str:
    try:
        d = datetime.strptime(iso[:10], "%Y-%m-%d")
    except (TypeError, ValueError):
        return iso or "-"
    return f"{d.day} {_nama_periode(d.strftime('%Y-%m')).split()[0][:3]} {d.year}"


def _nilai_dasar(s: dict, p) -> dict:
    return {"nama": p["nama"] or p["username"], "id": p["id_pelanggan"] or p["username"],
            "usaha": inti.CONFIG.get("NAMA_USAHA") or "Internet Desa",
            "cara_bayar": inti.CONFIG.get("INFO_BAYAR") or "", "portal": (s.get("portal_url") or "").strip()}


def _belum_lunas(conn, username: str) -> list:
    return conn.execute("SELECT id, periode, jumlah, jatuh_tempo FROM tagihan WHERE username = ? AND status != 'lunas' "
                        "ORDER BY periode", (username,)).fetchall()


def _lokasi_ikut(s: dict, lokasi) -> bool:
    v = (s.get("lokasi") or "semua").strip().lower()
    if v in ("", "semua"):
        return True
    return str(lokasi or 1) in {x.strip() for x in v.split(",")}


def _boleh_otomatis(conn, s: dict, p) -> Optional[str]:
    """Nomor tujuan pesan otomatis untuk pelanggan ini, atau None bila tidak boleh dikirimi."""
    no = no62(p["no_hp"])
    if not no or not _lokasi_ikut(s, p["lokasi"]):
        return None
    k = _kontak(conn, no)
    if k["berhenti"] or (s.get("hanya_kenal") == "ya" and not k["kenal"]) or k["ada_wa"] == 0:
        return None
    return no


def _sudah_dikabari(conn, username: str, jenis: tuple, sejak: datetime) -> bool:
    tanda = ",".join("?" * len(jenis))
    return conn.execute(f"SELECT 1 FROM wa_keluar WHERE username = ? AND jenis IN ({tanda}) AND status IN "
                        "('antri','terkirim') AND dibuat >= ? LIMIT 1",
                        (username, *jenis, sejak.strftime(_FMT))).fetchone() is not None


_SQL_PELANGGAN = ("SELECT p.username, p.nama, p.no_hp, p.lokasi, p.status, p.gratis, {id} AS id_pelanggan "
                  "FROM pelanggan p WHERE p.username = ?")


def _pelanggan(conn, username: str):
    return conn.execute(_SQL_PELANGGAN.format(id=inti._SQL_ID), (username,)).fetchone()


def pindai(sekarang: Optional[datetime] = None) -> dict:
    """Masukkan kabar otomatis baru ke antrean: tagihan baru, lunas, tiket selesai, dan pengingat harian."""
    _siapkan()
    sekarang = _sekarang(sekarang)
    hasil = {"baru": 0, "lunas": 0, "tiket": 0, "ingat": 0}
    with _kunci, inti.db() as conn:
        s = _setelan(conn)
        if s.get("aktif") != "ya" or not s.get("aktif_sejak"):
            return hasil
        sejak = s["aktif_sejak"]
        dua_hari = (sekarang - timedelta(days=2)).strftime(_FMT)
        batas_waktu = max(sejak, dua_hari)

        # 1. Tagihan baru (dibuat setelah WA otomatis dinyalakan). Satu pesan per pelanggan.
        if s.get("tagihan_baru") == "ya":
            rows = conn.execute(
                "SELECT t.id, t.username FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                "WHERE t.id > ? AND t.status != 'lunas' AND p.status = 'aktif' AND p.gratis = 0 "
                "AND NOT EXISTS (SELECT 1 FROM wa_tanda w WHERE w.kunci = 'baru:' || t.id) ORDER BY t.id",
                (int(s.get("tagihan_sejak") or 0),)).fetchall()
            per = {}
            for r in rows:
                per.setdefault(r["username"], []).append(r["id"])
            for username, ids in per.items():
                for i in ids:
                    _tandai(conn, f"baru:{i}", sekarang)
                p = _pelanggan(conn, username)
                no = _boleh_otomatis(conn, s, p) if p else None
                if not no:
                    continue
                belum = _belum_lunas(conn, username)
                baru = [r for r in belum if r["id"] in ids]
                if not baru:
                    continue
                nilai = _nilai_dasar(s, p) | {"periode": ", ".join(_nama_periode(r["periode"]) for r in baru),
                                              "rincian": _rincian(belum), "total": _rp(sum(r["jumlah"] for r in belum))}
                antre(conn, no, _isi(s["template_baru"], nilai), "baru", P_MASSAL, username, "otomatis", sekarang)
                hasil["baru"] += 1

        # 2. Terima kasih saat lunas (dicatat lunas setelah WA otomatis dinyalakan, paling lama 2 hari lalu).
        if s.get("kabar_lunas") == "ya":
            rows = conn.execute(
                "SELECT t.id, t.username, t.periode, t.jumlah, t.jatuh_tempo FROM tagihan t "
                "JOIN pelanggan p ON p.username = t.username WHERE t.status = 'lunas' AND t.lunas_pada >= ? "
                "AND NOT EXISTS (SELECT 1 FROM wa_tanda w WHERE w.kunci = 'lunas:' || t.id) ORDER BY t.id",
                (batas_waktu,)).fetchall()
            per = {}
            for r in rows:
                per.setdefault(r["username"], []).append(r)
            for username, lunas in per.items():
                for r in lunas:
                    _tandai(conn, f"lunas:{r['id']}", sekarang)
                p = _pelanggan(conn, username)
                no = _boleh_otomatis(conn, s, p) if p else None
                if not no:
                    continue
                sisa = _belum_lunas(conn, username)
                teks_sisa = ("Masih ada tagihan lain:\n" + _rincian(sisa) + f"\nTotal: {_rp(sum(r['jumlah'] for r in sisa))}"
                             if sisa else "Semua tagihan Anda sudah lunas. 👍")
                nilai = _nilai_dasar(s, p) | {"rincian": _rincian(lunas), "total": _rp(sum(r["jumlah"] for r in lunas)),
                                              "sisa": teks_sisa}
                antre(conn, no, _isi(s["template_lunas"], nilai), "lunas", P_PENTING, username, "otomatis", sekarang)
                hasil["lunas"] += 1

        # 3. Tiket gangguan selesai.
        if s.get("kabar_tiket") == "ya":
            rows = conn.execute(
                "SELECT id, username, solusi FROM tiket WHERE status = 'selesai' AND username IS NOT NULL "
                "AND selesai_pada >= ? AND NOT EXISTS (SELECT 1 FROM wa_tanda w WHERE w.kunci = 'tiket:' || tiket.id) "
                "ORDER BY id", (batas_waktu,)).fetchall()
            for r in rows:
                _tandai(conn, f"tiket:{r['id']}", sekarang)
                p = _pelanggan(conn, r["username"])
                no = _boleh_otomatis(conn, s, p) if p else None
                if not no:
                    continue
                nilai = _nilai_dasar(s, p) | {"tiket": r["id"],
                                              "solusi": f"Penanganan: {r['solusi']}" if r["solusi"] else ""}
                antre(conn, no, _isi(s["template_tiket"], nilai), "tiket", P_PENTING, r["username"], "otomatis",
                      sekarang)
                hasil["tiket"] += 1

        # 4. Pengingat jatuh tempo: sekali sehari, setelah jam kirim dimulai.
        hari_ini = sekarang.strftime("%Y-%m-%d")
        if s.get("pengingat") == "ya" and s.get("ingat_tanggal") != hari_ini and _dalam_jam(s, sekarang):
            _simpan_setelan(conn, {"ingat_tanggal": hari_ini})
            hasil["ingat"] = _pengingat_harian(conn, s, sekarang)
        conn.commit()
    return hasil


def _hari_pengingat(s: dict) -> list[int]:
    hari = set()
    for x in (s.get("hari_pengingat") or "").split(","):
        try:
            hari.add(int(x.strip()))
        except ValueError:
            pass
    return sorted(h for h in hari if -15 <= h <= 60)


def _keadaan(selisih: int) -> str:
    if selisih < 0:
        return f"akan jatuh tempo {-selisih} hari lagi"
    if selisih == 0:
        return "jatuh tempo *hari ini*"
    return f"sudah lewat jatuh tempo {selisih} hari"


def _pengingat_harian(conn, s: dict, sekarang: datetime) -> int:
    daftar = _hari_pengingat(s)
    if not daftar:
        return 0
    try:
        ulang = max(0, int(s.get("ulang_hari") or 0))
    except ValueError:
        ulang = 0
    jeda_manual = int(inti.CONFIG.get("PENGINGAT_JEDA_HARI") or 0)
    rows = conn.execute(
        "SELECT t.username, MIN(t.jatuh_tempo) AS tertua FROM tagihan t JOIN pelanggan p ON p.username = t.username "
        "WHERE t.status != 'lunas' AND p.status = 'aktif' AND p.gratis = 0 GROUP BY t.username").fetchall()
    n = 0
    for r in rows:
        try:
            selisih = (sekarang.date() - datetime.strptime(r["tertua"][:10], "%Y-%m-%d").date()).days
        except ValueError:
            continue
        akhir = daftar[-1]
        if selisih not in daftar and not (ulang and selisih > akhir and (selisih - akhir) % ulang == 0):
            continue
        if not _tandai(conn, f"ingat:{r['username']}:{sekarang.strftime('%Y-%m-%d')}", sekarang):
            continue
        if _sudah_dikabari(conn, r["username"], ("baru", "ingat"), sekarang - timedelta(days=2)):
            continue
        if jeda_manual and conn.execute("SELECT 1 FROM pengingat WHERE username = ? AND waktu >= ?",
                                        (r["username"], (sekarang - timedelta(days=jeda_manual)).strftime(_FMT))).fetchone():
            continue                                        # baru diingatkan admin / WA dalam beberapa hari ini
        p = _pelanggan(conn, r["username"])
        no = _boleh_otomatis(conn, s, p) if p else None
        if not no:
            continue
        belum = _belum_lunas(conn, r["username"])
        nilai = _nilai_dasar(s, p) | {"rincian": _rincian(belum), "total": _rp(sum(x["jumlah"] for x in belum)),
                                      "keadaan": _keadaan(selisih)}
        antre(conn, no, _isi(s["template_ingat"], nilai), "ingat", P_MASSAL, r["username"], "otomatis", sekarang)
        n += 1
    return n


# ------------------------------------------------------------------ pesan masuk

_KATEGORI_KATA = (
    (r"\b(lambat|lemot|lelet|lemah|ngelag|lag)\b", "Internet lambat"),
    (r"\b(putus|putus-putus|nyambung)\b", "Putus-putus"),
    (r"\b(kabel|onu|modem|router|rusak|patah|los|merah)\b", "Kabel / ONU rusak"),
    (r"\b(tagihan|bayar|transfer|lunas)\b", "Tagihan / pembayaran"),
    (r"\b(pindah|pasang)\b", "Pindah / pasang baru"),
    (r"\b(mati|tidak bisa|ga bisa|gak bisa|nggak bisa|tdk bisa|no internet|offline)\b", "Internet mati"),
)


def _kategori(teks: str) -> str:
    t = teks.lower()
    for pola, kat in _KATEGORI_KATA:
        if re.search(pola, t):
            return kat
    return "Lainnya"


def _menu(s: dict) -> str:
    usaha = inti.CONFIG.get("NAMA_USAHA") or "Internet Desa"
    return (f"Halo, ini layanan WhatsApp *{usaha}* 👋\n\nKetik:\n"
            "*TAGIHAN* — cek tagihan & cara bayar\n"
            "*LAPOR* lalu keterangan — lapor gangguan (contoh: LAPOR internet mati sejak pagi)\n"
            "*BERHENTI* — tidak menerima pengingat otomatis\n\n"
            "Pesan lain akan dibalas admin" + (f" pada jam layanan ({inti.CONFIG.get('USAHA_JAM')})."
                                               if inti.CONFIG.get("USAHA_JAM") else "."))


def _balas_tagihan(conn, s: dict, pelanggan: list) -> str:
    bagian = []
    for p in pelanggan:
        belum = _belum_lunas(conn, p["username"])
        kepala = f"*{p['nama'] or p['username']}* (ID {p['id_pelanggan']})"
        if belum:
            bagian.append(f"{kepala}\n{_rincian(belum)}\n*Total: {_rp(sum(r['jumlah'] for r in belum))}*")
        else:
            bagian.append(f"{kepala}\nTidak ada tagihan yang belum dibayar. Terima kasih 🙏")
    teks = "\n\n".join(bagian)
    if any(_belum_lunas(conn, p["username"]) for p in pelanggan):
        teks += "\n\n" + (inti.CONFIG.get("INFO_BAYAR") or "")
        if (s.get("portal_url") or "").strip():
            teks += f"\nCek & bayar: {s['portal_url'].strip()}"
    return teks.strip()


def _lapor(pelanggan: list, isi: str, no: str) -> str:
    """Buat tiket dari pesan LAPOR. Dipanggil di luar koneksi (_buat_tiket membuka koneksi sendiri)."""
    aktif = [p for p in pelanggan if p["status"] == "aktif"]
    if not aktif:
        return "Mohon maaf, layanan untuk nomor ini sudah berhenti. Silakan hubungi admin."
    pilih = aktif[0]
    if len(aktif) > 1:
        cocok = [p for p in aktif if p["id_pelanggan"] and p["id_pelanggan"].replace("-", "") in re.sub(r"\D", "", isi)]
        if len(cocok) != 1:
            daftar = "\n".join(f"- {p['nama'] or p['username']}: ID {p['id_pelanggan']}" for p in aktif)
            return ("Nomor ini terdaftar untuk beberapa sambungan:\n" + daftar +
                    "\n\nKetik LAPOR, ID pelanggan, lalu keterangannya. Contoh: LAPOR " + aktif[0]["id_pelanggan"] +
                    " internet mati")
        pilih = cocok[0]
    try:
        hasil = inti._buat_tiket(inti.TiketIn(username=pilih["username"], kategori=_kategori(isi),
                                              keterangan=f"[WA] {isi}"), f"wa:{no}")
        return (f"Laporan Anda sudah kami terima dengan nomor *#T{hasil['id']}* ✅\n"
                "Teknisi kami akan segera menangani. Kabar berikutnya dikirim lewat WhatsApp ini.")
    except HTTPException as e:
        m = re.search(r"#T(\d+)", str(e.detail)) if e.status_code == 409 else None
        if m:
            with inti.db() as conn:
                inti._log_tiket(conn, int(m.group(1)), f"wa:{no}", "catatan", f"[WA] {isi}"[:1000])
                conn.commit()
            return (f"Laporan Anda *#T{m.group(1)}* masih ditangani teknisi. Keterangan tambahan Anda sudah kami "
                    "catat. Mohon ditunggu 🙏")
        return "Maaf, laporan belum bisa dicatat. Admin akan menghubungi Anda."


def proses_event(data: dict, sekarang: Optional[datetime] = None) -> None:
    """Event dari gateway (webhook): pesan masuk dan tanda bahaya akun."""
    _siapkan()
    sekarang = _sekarang(sekarang)
    event = str(data.get("event") or "")
    isi = data.get("payload") or {}
    if event == "device.temporary_ban":
        detik = int(isi.get("expires_in_seconds") or 86400)
        with _kunci, inti.db() as conn:
            _tahan(conn, "WhatsApp melarang sementara", sekarang + timedelta(seconds=max(detik, 3600)) + timedelta(hours=24),
                   True, sekarang)
            conn.commit()
        _status_cache["data"] = None
        _kabari_owner(f"🚫 WA INDESO dilarang sementara oleh WhatsApp: {str(isi.get('reason') or '')[:160]}.\n"
                      "Semua pesan otomatis ditahan sampai 1 hari setelah larangan berakhir, lalu pemanasan diulang. "
                      "Jangan login ulang atau ganti nomor; tunggu saja.")
        return
    if event == "device.reachout_timelock":
        if isi.get("is_active"):
            with _kunci, inti.db() as conn:
                _tahan(conn, "WhatsApp membatasi chat baru", sekarang + timedelta(hours=24), True, sekarang)
                conn.commit()
            _kabari_owner("⚠️ WA INDESO: WhatsApp membatasi nomor ini memulai chat baru. Pesan otomatis ditahan 24 jam "
                          "dan pemanasan diulang. Balasan ke pelanggan yang chat duluan tetap jalan.")
        return
    if event == "device.logged_out":
        _status_cache["data"] = None
        _kabari_owner(f"⚠️ WA INDESO terputus (keluar dari perangkat tertaut): {str(isi.get('reason') or '')[:120]}. "
                      "Sambungkan lagi di dashboard → WhatsApp.")
        return
    if event != "message" or isi.get("is_from_me"):
        return
    tujuan = str(isi.get("chat_id") or isi.get("from") or "")
    if not tujuan or not (tujuan.endswith("@s.whatsapp.net") or tujuan.endswith("@lid")):
        return                                              # grup, status, saluran: abaikan
    teks = str(isi.get("body") or "").strip()
    if not teks:
        teks = "[media / stiker]"
    no = _no_dari_jid(str(isi.get("from") or "")) or _no_dari_jid(tujuan)
    wa_id = str(isi.get("id") or "") or None
    with _kunci, inti.db() as conn:
        s = _setelan(conn)
        pelanggan = _pelanggan_dengan_no(conn, no)
        try:
            conn.execute("INSERT INTO wa_masuk (wa_id, tujuan, no, nama_wa, username, teks, waktu) VALUES (?,?,?,?,?,?,?)",
                         (wa_id, tujuan, no, str(isi.get("from_name") or "")[:80] or None,
                          pelanggan[0]["username"] if pelanggan else None, teks[:4000], sekarang.strftime(_FMT)))
        except sqlite3.IntegrityError:
            return                                          # pesan yang sama dikirim ulang gateway
        if no:
            _kontak(conn, no)
            conn.execute("UPDATE wa_kontak SET kenal = 1 WHERE no = ?", (no,))
        conn.commit()
    perintah, _, sisa = teks.partition(" ")
    perintah = perintah.lower().strip(".,!?")
    balasan = None
    teruskan = False
    with _kunci, inti.db() as conn:
        k = _kontak(conn, no) if no else None
        if perintah in ("berhenti", "stop", "unsubscribe") and no:
            conn.execute("UPDATE wa_kontak SET berhenti = 1 WHERE no = ?", (no,))
            balasan = ("Baik, nomor ini tidak akan menerima pesan otomatis lagi (tagihan & pengingat). "
                       "Ketik *MULAI* bila ingin menerimanya lagi.")
        elif perintah in ("mulai", "start") and no:
            conn.execute("UPDATE wa_kontak SET berhenti = 0 WHERE no = ?", (no,))
            balasan = "Terima kasih, pesan otomatis (tagihan & pengingat) aktif lagi untuk nomor ini. 👍"
        elif s.get("balas_otomatis") != "ya":
            teruskan = True
        elif perintah in ("tagihan", "cek", "cektagihan", "bayar", "tagihanku") or teks.lower().startswith("cek tagihan"):
            balasan = (_balas_tagihan(conn, s, pelanggan) if pelanggan else
                       "Nomor ini belum terdaftar di data pelanggan kami. Admin akan membalas pesan Anda.")
            teruskan = not pelanggan
        elif perintah in ("menu", "bantuan", "help", "info"):
            balasan = _menu(s)
            conn.execute("UPDATE wa_kontak SET menu_pada = ? WHERE no = ?", (sekarang.strftime(_FMT), no))
        elif perintah in ("lapor", "gangguan", "komplain"):
            if not pelanggan:
                balasan = "Nomor ini belum terdaftar di data pelanggan kami. Admin akan membalas laporan Anda."
                teruskan = True
            elif not sisa.strip():
                balasan = "Silakan ketik *LAPOR* lalu jelaskan masalahnya. Contoh: LAPOR internet mati sejak pagi"
            else:
                balasan = ("lapor", sisa.strip())
        else:
            teruskan = True
            # Pesan bebas: balasan "diterima" paling sering sekali per 12 jam per nomor.
            if k is not None and (not k["terima_pada"] or
                                  k["terima_pada"] < (sekarang - timedelta(hours=12)).strftime(_FMT)):
                conn.execute("UPDATE wa_kontak SET terima_pada = ? WHERE no = ?", (sekarang.strftime(_FMT), no))
                balasan = ("Terima kasih, pesan Anda sudah kami terima dan akan dibalas admin. "
                           "Ketik *MENU* untuk cek tagihan atau lapor gangguan.")
        conn.commit()
    if isinstance(balasan, tuple):
        balasan = _lapor(pelanggan, balasan[1], no or tujuan)
    if balasan:
        with _kunci, inti.db() as conn:
            antre(conn, tujuan, balasan, "balasan", P_BALAS, pelanggan[0]["username"] if pelanggan else None,
                  "otomatis", sekarang)
            conn.commit()
    if teruskan and s.get("teruskan_telegram") == "ya":
        siapa = (f"{pelanggan[0]['nama'] or pelanggan[0]['username']} (ID {pelanggan[0]['id_pelanggan']})"
                 if pelanggan else (str(isi.get("from_name") or "") or "tidak dikenal"))
        try:
            inti.send_telegram_message(f"💬 <b>WA masuk</b> dari {inti._esc(siapa)} — {inti._esc(no or '-')}\n"
                                       f"{inti._esc(teks[:600])}\n\nBalas di dashboard → WhatsApp.")
        except Exception as e:
            logger.error(f"WA: gagal teruskan ke Telegram: {e}")


# ------------------------------------------------------------------ loop latar

async def wa_loop():
    await asyncio.sleep(30)
    terakhir_pindai = 0.0
    while True:
        try:
            if gateway_terpasang():
                if time.monotonic() - terakhir_pindai > 300:
                    terakhir_pindai = time.monotonic()
                    await asyncio.to_thread(pindai)
                await asyncio.to_thread(kirim_satu)
        except Exception as e:
            logger.error(f"WA: galat loop: {e}")
        await asyncio.sleep(5)


# ------------------------------------------------------------------ API

@router.post("/api/wa/webhook")
async def wa_webhook(request: Request):
    """Dipanggil gateway GOWA di VPS yang sama. Wajib bertanda tangan HMAC; permintaan lewat nginx (publik) ditolak."""
    rahasia = (os.environ.get("WA_WEBHOOK_SECRET") or "").strip()
    if not rahasia:
        raise HTTPException(status_code=503, detail="WA belum dipasang.")
    if request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip"):
        raise HTTPException(status_code=403, detail="Ditolak.")
    mentah = await request.body()
    tanda = (request.headers.get("x-hub-signature-256") or "").removeprefix("sha256=")
    harus = hmac.new(rahasia.encode(), mentah, hashlib.sha256).hexdigest()
    if not tanda or not hmac.compare_digest(tanda, harus):
        raise HTTPException(status_code=401, detail="Tanda tangan tidak sah.")
    try:
        data = json.loads(mentah)
    except ValueError:
        raise HTTPException(status_code=400, detail="Bukan JSON.")
    if isinstance(data, dict):
        await asyncio.to_thread(proses_event, data)
    return {"ok": True}


@router.get("/api/wa/status")
def wa_status(request: Request):
    inti._wajib_admin(request)
    _siapkan()
    st = status_gateway(paksa=True)
    sekarang = datetime.now()
    with inti.db() as conn:
        s = _setelan(conn)
        hari_ini = sekarang.strftime("%Y-%m-%d")
        terkirim = conn.execute("SELECT COUNT(*) FROM wa_keluar WHERE status = 'terkirim' AND prioritas > ? "
                                "AND terkirim >= ?", (P_BALAS, hari_ini)).fetchone()[0]
        antri = conn.execute("SELECT COUNT(*) FROM wa_keluar WHERE status = 'antri'").fetchone()[0]
        belum_dibaca = conn.execute("SELECT COUNT(*) FROM wa_masuk WHERE dibaca = 0").fetchone()[0]
        kenal = conn.execute("SELECT COUNT(*) FROM wa_kontak WHERE kenal = 1").fetchone()[0]
        berhenti = conn.execute("SELECT COUNT(*) FROM wa_kontak WHERE berhenti = 1").fetchone()[0]
        aktif_pel = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE status = 'aktif' AND gratis = 0").fetchone()[0]
    rahasia = {"jeda_sampai", "jeda_alasan", "ingat_tanggal", "tagihan_sejak"}
    return {"gateway": st, "peran": request.state.peran,
            "setelan": {k: v for k, v in s.items() if k not in rahasia},
            "hari_ini": {"terkirim": terkirim, "batas": _batas_efektif(s, sekarang), "antri": antri,
                         "dalam_jam": _dalam_jam(s, sekarang)},
            "jeda": _jeda_aktif(s, sekarang), "belum_dibaca": belum_dibaca, "kontak_kenal": kenal,
            "kontak_berhenti": berhenti, "pelanggan_aktif": aktif_pel}


@router.get("/api/wa/ringkas")
def wa_ringkas(request: Request):
    """Untuk lencana menu (tanpa menghubungi gateway)."""
    inti._wajib_admin(request)
    _siapkan()
    with inti.db() as conn:
        return {"belum_dibaca": conn.execute("SELECT COUNT(*) FROM wa_masuk WHERE dibaca = 0").fetchone()[0]}


class SetelanIn(BaseModel):
    nilai: dict


@router.put("/api/wa/setelan")
def wa_ubah_setelan(d: SetelanIn, request: Request):
    inti._wajib_owner(request, "Pengaturan WhatsApp hanya bisa diubah owner.")
    _siapkan()
    baru = {}
    for k, v in d.nilai.items():
        if k not in SETELAN_BAWAAN:
            raise HTTPException(status_code=400, detail=f"Pengaturan {k} tidak dikenal.")
        v = str(v if v is not None else "").replace("\r\n", "\n").strip()
        if k in _PILIHAN_YA and v not in ("ya", "tidak"):
            raise HTTPException(status_code=400, detail=f"{k} harus ya/tidak.")
        if k == "hari_pengingat" and not re.fullmatch(r"(-?\d{1,2})(\s*,\s*-?\d{1,2}){0,7}", v):
            raise HTTPException(status_code=400, detail="Hari pengingat: angka dipisah koma, mis. -3,0,3,7.")
        if k == "ulang_hari" and not (v.isdigit() and 0 <= int(v) <= 30):
            raise HTTPException(status_code=400, detail="Ulangi tiap: 0–30 hari.")
        if k == "jam" and not (re.fullmatch(r"\d{1,2}-\d{1,2}", v) and 0 <= int(v.split("-")[0]) < int(v.split("-")[1]) <= 24):
            raise HTTPException(status_code=400, detail="Jam kirim: mis. 8-20 (jam selesai tidak termasuk).")
        if k == "batas_harian" and not (v.isdigit() and 5 <= int(v) <= 300):
            raise HTTPException(status_code=400, detail="Batas harian: 5–300 pesan. Di atas itu berisiko diblokir.")
        if k == "lokasi" and not re.fullmatch(r"semua|\d{1,3}(\s*,\s*\d{1,3})*", v.lower()):
            raise HTTPException(status_code=400, detail="Lokasi: 'semua' atau nomor lokasi dipisah koma, mis. 1,2.")
        if k == "portal_url" and v and not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?/[A-Za-z0-9._~/\-]*", v):
            raise HTTPException(status_code=400, detail="Alamat portal tidak valid, mis. https://domain-anda/portal.")
        if k.startswith("template_"):
            if not v or len(v) > 1500:
                raise HTTPException(status_code=400, detail="Teks pesan wajib diisi, maksimal 1500 huruf.")
            if "{nama}" not in v:
                raise HTTPException(status_code=400, detail="Teks pesan wajib memuat {nama} supaya tiap pesan berbeda "
                                                            "(pesan sama ke banyak orang memicu blokir).")
        baru[k] = v
    with _kunci, inti.db() as conn:
        lama = _setelan(conn)
        if baru.get("aktif") == "ya" and lama.get("aktif") != "ya":
            # Dinyalakan: hanya tagihan/lunas/tiket SETELAH saat ini yang dikabari (tidak membanjiri tagihan lama).
            maks = conn.execute("SELECT COALESCE(MAX(id), 0) FROM tagihan").fetchone()[0]
            baru.update(aktif_sejak=datetime.now().strftime(_FMT), tagihan_sejak=maks)
            if not lama.get("pemanasan_mulai"):
                baru["pemanasan_mulai"] = datetime.now().strftime(_FMT)
        _simpan_setelan(conn, baru)
        conn.commit()
    berubah = [k for k in d.nilai if str(lama.get(k)) != baru.get(k)]
    if berubah:
        inti.catat_aktivitas(inti._oleh(request), "wa_setelan", "ubah: " + ", ".join(berubah))
    return {"ok": True}


class SambungIn(BaseModel):
    cara: str = "kode"          # kode (pairing code di HP) | qr
    nomor: Optional[str] = None


_qr_terakhir: dict = {"jalur": None}


@router.post("/api/wa/sambung")
def wa_sambung(d: SambungIn, request: Request):
    inti._wajib_owner(request, "Menyambungkan nomor WhatsApp hanya bisa dilakukan owner.")
    if not gateway_terpasang():
        raise HTTPException(status_code=400, detail="Gateway WA belum dipasang. Jalankan: sudo bash "
                                                    "/opt/indeso/deploy/wa/install.sh")
    _pastikan_perangkat()
    if d.cara == "kode":
        no = no62(d.nomor)
        if not no:
            raise HTTPException(status_code=400, detail="Isi nomor WA admin yang akan disambungkan, mis. 0812xxxx.")
        kode, isi = _http("GET", "/app/login-with-code", params={"phone": no}, waktu=60)
        if kode != 200:
            raise HTTPException(status_code=502, detail="Gagal minta kode: " + str((isi or {}).get("message", ""))[:200])
        inti.catat_aktivitas(inti._oleh(request), "wa_sambung", f"minta kode tautan untuk {no[:5]}…{no[-3:]}")
        return {"kode": ((isi.get("results") or {}).get("pair_code"))}
    kode, isi = _http("GET", "/app/login", waktu=90)
    if kode != 200:
        raise HTTPException(status_code=502, detail="Gagal membuat QR: " + str((isi or {}).get("message", ""))[:200])
    jalur = urlparse(((isi.get("results") or {}).get("qr_link")) or "").path
    if not jalur.startswith("/statics/"):
        raise HTTPException(status_code=502, detail="Gateway tidak mengirim QR.")
    _qr_terakhir["jalur"] = jalur
    inti.catat_aktivitas(inti._oleh(request), "wa_sambung", "buat QR tautan")
    return {"qr": f"/api/wa/qr?t={int(time.time())}", "detik": (isi.get("results") or {}).get("qr_duration")}


@router.get("/api/wa/qr")
def wa_qr(request: Request):
    inti._wajib_owner(request, "Khusus owner.")
    if not _qr_terakhir["jalur"]:
        raise HTTPException(status_code=404, detail="QR belum dibuat.")
    kode, isi = _http("GET", _qr_terakhir["jalur"], waktu=15, mentah=True)
    if kode != 200:
        raise HTTPException(status_code=410, detail="QR kedaluwarsa, buat ulang.")
    return Response(content=isi, media_type="image/png", headers={"Cache-Control": "no-store"})


@router.post("/api/wa/putus")
def wa_putus(request: Request):
    inti._wajib_owner(request, "Memutus nomor WhatsApp hanya bisa dilakukan owner.")
    kode, isi = _http("GET", "/app/logout", waktu=30)
    _status_cache["data"] = None
    if kode != 200:
        raise HTTPException(status_code=502, detail="Gagal memutus: " + str((isi or {}).get("message", ""))[:200])
    inti.catat_aktivitas(inti._oleh(request), "wa_putus", "nomor WA INDESO diputus dari gateway")
    return {"ok": True}


@router.get("/api/wa/percakapan")
def wa_percakapan(request: Request):
    """Daftar percakapan (pesan masuk terbaru per nomor) untuk kotak masuk admin."""
    inti._wajib_admin(request)
    _siapkan()
    with inti.db() as conn:
        rows = conn.execute(
            "SELECT m.tujuan, m.no, m.nama_wa, m.username, m.teks, m.waktu, p.nama, "
            "(SELECT COUNT(*) FROM wa_masuk x WHERE x.tujuan = m.tujuan AND x.dibaca = 0) AS belum "
            "FROM wa_masuk m LEFT JOIN pelanggan p ON p.username = m.username "
            "WHERE m.id = (SELECT MAX(id) FROM wa_masuk y WHERE y.tujuan = m.tujuan) ORDER BY m.id DESC LIMIT 100"
        ).fetchall()
    return {"percakapan": [dict(r) for r in rows]}


@router.get("/api/wa/percakapan/isi")
def wa_isi_percakapan(tujuan: str, request: Request):
    inti._wajib_admin(request)
    _siapkan()
    with inti.db() as conn:
        masuk = conn.execute("SELECT 'masuk' AS arah, teks, waktu, NULL AS status, NULL AS galat FROM wa_masuk "
                             "WHERE tujuan = ? ORDER BY id DESC LIMIT 100", (tujuan,)).fetchall()
        no = _no_dari_jid(tujuan)
        keluar = conn.execute("SELECT 'keluar' AS arah, teks, COALESCE(terkirim, dibuat) AS waktu, status, galat "
                              "FROM wa_keluar WHERE tujuan = ? OR (no IS NOT NULL AND no = ?) ORDER BY id DESC LIMIT 100",
                              (tujuan, no or "-")).fetchall()
        conn.execute("UPDATE wa_masuk SET dibaca = 1 WHERE tujuan = ?", (tujuan,))
        conn.commit()
    pesan = sorted([dict(r) for r in masuk] + [dict(r) for r in keluar], key=lambda x: x["waktu"] or "")
    return {"pesan": pesan[-150:]}


class BalasIn(BaseModel):
    tujuan: Optional[str] = None
    username: Optional[str] = None
    teks: str


@router.post("/api/wa/kirim")
def wa_kirim(d: BalasIn, request: Request):
    """Admin membalas / mengirim pesan. Balasan ke percakapan 24 jam terakhir dikirim cepat; selain itu ikut antrean."""
    inti._wajib_admin(request)
    _siapkan()
    teks = (d.teks or "").strip()
    if not teks or len(teks) > 3000:
        raise HTTPException(status_code=400, detail="Isi pesan 1–3000 huruf.")
    with _kunci, inti.db() as conn:
        tujuan, username = (d.tujuan or "").strip(), d.username
        if not tujuan and username:
            p = conn.execute("SELECT no_hp FROM pelanggan WHERE username = ?", (username,)).fetchone()
            tujuan = no62(p["no_hp"]) if p else None
            if not tujuan:
                raise HTTPException(status_code=400, detail="Nomor HP pelanggan belum diisi / tidak valid.")
        elif tujuan and "@" not in tujuan:
            tujuan = no62(tujuan)
        if not tujuan or not re.fullmatch(r"[0-9]{6,20}(@s\.whatsapp\.net|@lid)?", tujuan):
            raise HTTPException(status_code=400, detail="Tujuan tidak valid.")
        baru_chat = conn.execute("SELECT 1 FROM wa_masuk WHERE tujuan = ? AND waktu >= ?",
                                 (tujuan, (datetime.now() - timedelta(hours=24)).strftime(_FMT))).fetchone()
        if not baru_chat and "@" not in tujuan:
            baru_chat = conn.execute("SELECT 1 FROM wa_masuk WHERE no = ? AND waktu >= ?",
                                     (tujuan, (datetime.now() - timedelta(hours=24)).strftime(_FMT))).fetchone()
        id_ = antre(conn, tujuan, teks, "manual", P_BALAS if baru_chat else P_PENTING, username, inti._oleh(request))
        conn.execute("UPDATE wa_masuk SET dibaca = 1 WHERE tujuan = ?", (tujuan,))
        conn.commit()
    return {"ok": True, "id": id_, "cepat": bool(baru_chat)}


@router.get("/api/wa/antrean")
def wa_antrean(request: Request, status: str = "semua", limit: int = 100):
    inti._wajib_admin(request)
    _siapkan()
    where, arg = "", []
    if status in ("antri", "terkirim", "gagal", "batal"):
        where, arg = "WHERE k.status = ?", [status]
    with inti.db() as conn:
        rows = conn.execute(
            f"SELECT k.id, k.no, k.username, k.jenis, k.teks, k.status, k.dibuat, k.terkirim, k.galat, k.oleh, p.nama "
            f"FROM wa_keluar k LEFT JOIN pelanggan p ON p.username = k.username {where} ORDER BY k.id DESC LIMIT ?",
            (*arg, max(1, min(limit, 500)))).fetchall()
    return {"pesan": [dict(r) for r in rows]}


@router.post("/api/wa/antrean/{mid}/batal")
def wa_batal(mid: int, request: Request):
    inti._wajib_admin(request)
    _siapkan()
    with _kunci, inti.db() as conn:
        n = conn.execute("UPDATE wa_keluar SET status = 'batal', galat = ? WHERE id = ? AND status = 'antri'",
                         (f"dibatalkan {inti._oleh(request)}", mid)).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=404, detail="Pesan tidak ada di antrean.")
    return {"ok": True}


@router.post("/api/wa/antrean/batal-semua")
def wa_batal_semua(request: Request):
    inti._wajib_owner(request, "Khusus owner.")
    _siapkan()
    with _kunci, inti.db() as conn:
        n = conn.execute("UPDATE wa_keluar SET status = 'batal', galat = ? WHERE status = 'antri'",
                         (f"dibatalkan semua oleh {inti._oleh(request)}",)).rowcount
        conn.commit()
    inti.catat_aktivitas(inti._oleh(request), "wa_batal_semua", f"{n} pesan antrean dibatalkan")
    return {"ok": True, "dibatalkan": n}


@router.post("/api/wa/jeda/lepas")
def wa_lepas_jeda(request: Request):
    """Owner melepas penahanan pengiriman (mis. setelah memeriksa penyebab galat beruntun)."""
    inti._wajib_owner(request, "Khusus owner.")
    _siapkan()
    with _kunci, inti.db() as conn:
        s = _setelan(conn)
        if (s.get("jeda_sampai") or "") > datetime.now().strftime(_FMT) and "WhatsApp" in (s.get("jeda_alasan") or ""):
            raise HTTPException(status_code=409, detail="Penahanan ini dari WhatsApp sendiri (larangan / batas chat baru). "
                                                        "Melepasnya lebih awal berisiko nomor diblokir permanen. Tunggu "
                                                        "sampai waktunya habis.")
        _simpan_setelan(conn, {"jeda_sampai": "", "jeda_alasan": ""})
        conn.commit()
    inti.catat_aktivitas(inti._oleh(request), "wa_lepas_jeda", "penahanan pesan otomatis WA dilepas")
    return {"ok": True}
