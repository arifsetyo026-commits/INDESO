"""Kepatuhan ISP (khusus owner): bahan yang biasa diminta saat mengurus izin penyelenggaraan jasa akses internet,
Uji Laik Operasi (ULO), dan pelaporan rutin setelah berizin.

- Pendapatan kotor jasa telekomunikasi per bulan & tahun, beserta perkiraan BHP Telekomunikasi (0,5%) dan Kontribusi
  KPU/USO (1,25%) dari pendapatan kotor (Permenkominfo 17/2016). Persentase bisa diubah bila aturannya berubah.
- Laporan kualitas layanan per bulan dari data yang sudah ada: pelanggan ditagih, pasang baru, tiket gangguan & keluhan
  tagihan (waktu respons/selesai terhadap target internal), dan ketersediaan jaringan dari pantauan internet Pusat.
- Checklist kesiapan: sebagian diperiksa otomatis dari sistem, sebagian dicentang owner (dokumen/izin di luar sistem).

Angka di sini adalah bahan kerja internal, bukan laporan resmi; cek ulang dengan aturan terbaru di JDIH Komdigi.
"""
import csv
import io
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from indeso import inti
from indeso.format import _geser_periode, _sekarang_str

router = APIRouter()

BHP_PERSEN_BAWAAN = 0.5
KPU_PERSEN_BAWAAN = 1.25
TARGET_RESPON_JAM = 2         # target internal: tiket mulai ditangani teknisi
TARGET_SELESAI_JAM = 24       # target internal: gangguan selesai
KAT_TAGIHAN = "Tagihan / pembayaran"
_BUKAN_GANGGUAN = (KAT_TAGIHAN, "Pindah / pasang baru", "Lainnya")

# Persyaratan di luar sistem: owner yang mencentang (beserta catatan, mis. nomor izin / tanggal).
CHECKLIST_MANUAL = [
    ("nib", "Badan usaha & NIB di OSS dengan izin penyelenggaraan jasa akses internet"),
    ("ulo", "Uji Laik Operasi (ULO) selesai & Surat Keterangan Laik Operasi diterima"),
    ("upstream", "Upstream/bandwidth dari penyelenggara berizin, dengan kontrak & SLA tertulis"),
    ("trustpositif", "Pemblokiran konten negatif (daftar TrustPositif) aktif di DNS semua pelanggan"),
    ("ip", "Alokasi IP publik / ASN tercatat atas nama badan usaha (bila punya)"),
    ("pdp", "Kebijakan & petugas perlindungan data pribadi pelanggan (UU 27/2022) ditetapkan"),
    ("kontrak", "Formulir berlangganan / persetujuan syarat layanan ditandatangani pelanggan"),
    ("bhp", "BHP Telekomunikasi & Kontribusi KPU/USO tahun lalu sudah dilaporkan & dibayar"),
    ("noc", "Petugas jaga gangguan & nomor pengaduan aktif (jam layanan diumumkan)"),
]


def _persen(kunci: str, bawaan: float) -> float:
    try:
        return float(inti.CONFIG.get(kunci, bawaan))
    except (TypeError, ValueError):
        return bawaan


def _jam(a: Optional[str], b: Optional[str]) -> Optional[float]:
    if not a or not b:
        return None
    try:
        return (datetime.fromisoformat(b[:19]) - datetime.fromisoformat(a[:19])).total_seconds() / 3600
    except ValueError:
        return None


def rekap_ketersediaan(sebelum: Optional[str] = None) -> None:
    """Ringkas pantauan ping internet Pusat (disimpan 30 hari) menjadi rekap harian yang disimpan permanen.
    Satu sampel dianggap 'naik' bila minimal satu tujuan ping terjawab. Hari ini belum direkap (belum lengkap)."""
    sebelum = sebelum or datetime.now().strftime("%Y-%m-%d")
    with inti.db("riwayat", polos=True) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS ketersediaan_harian (tanggal TEXT PRIMARY KEY, sampel INTEGER NOT NULL, "
                     "naik INTEGER NOT NULL)")
        try:
            rows = conn.execute("SELECT substr(ts, 1, 10) AS tgl, COUNT(*) AS sampel, SUM(naik) AS naik FROM ("
                                "SELECT ts, MIN(hilang_persen) < 100 AS naik FROM upstream_history WHERE ts < ? GROUP BY ts) "
                                "GROUP BY tgl", (sebelum,)).fetchall()
        except sqlite3.OperationalError:
            rows = []
        conn.executemany("INSERT OR REPLACE INTO ketersediaan_harian (tanggal, sampel, naik) VALUES (?,?,?)",
                         [(r[0], r[1], r[2] or 0) for r in rows])
        conn.commit()


def _ketersediaan(periode: str) -> Optional[dict]:
    a, b = inti._batas_periode(periode)
    with inti.db("riwayat") as conn:
        try:
            r = conn.execute("SELECT COALESCE(SUM(sampel), 0) AS sampel, COALESCE(SUM(naik), 0) AS naik, COUNT(*) AS hari "
                             "FROM ketersediaan_harian WHERE tanggal >= ? AND tanggal < ?", (a, b)).fetchone()
        except sqlite3.OperationalError:
            return None
    if not r["sampel"]:
        return None
    return {"persen": round(r["naik"] * 100 / r["sampel"], 2), "sampel": r["sampel"], "hari_terpantau": r["hari"]}


def _qos_bulan(conn, periode: str) -> dict:
    a, b = inti._batas_periode(periode)
    ditagih = conn.execute("SELECT COUNT(DISTINCT t.username) FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                           "WHERE t.periode = ? AND p.gratis = 0", (periode,)).fetchone()[0]
    pasang = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE tgl_pasang >= ? AND tgl_pasang < ?", (a, b)).fetchone()[0]
    berhenti = conn.execute("SELECT COUNT(*) FROM pelanggan WHERE status = 'berhenti' AND berhenti_sejak >= ? "
                            "AND berhenti_sejak < ?", (a, b)).fetchone()[0]
    try:
        tiket = [dict(r) for r in conn.execute("SELECT kategori, status, dibuat_pada, diambil_pada, selesai_pada FROM tiket "
                                               "WHERE dibuat_pada >= ? AND dibuat_pada < ?", (a, b))]
    except sqlite3.OperationalError:
        tiket = []
    target_r = _persen("KEPATUHAN_TARGET_RESPON_JAM", TARGET_RESPON_JAM)
    target_s = _persen("KEPATUHAN_TARGET_SELESAI_JAM", TARGET_SELESAI_JAM)

    def ukur(daftar: list) -> dict:
        respon = [j for j in (_jam(t["dibuat_pada"], t["diambil_pada"] or t["selesai_pada"]) for t in daftar) if j is not None]
        selesai = [j for j in (_jam(t["dibuat_pada"], t["selesai_pada"]) for t in daftar) if j is not None]
        n = len(daftar)
        return {"n": n, "selesai": len(selesai), "terbuka": n - len(selesai),
                "rata_respon_jam": round(sum(respon) / len(respon), 1) if respon else None,
                "rata_selesai_jam": round(sum(selesai) / len(selesai), 1) if selesai else None,
                "persen_respon_tepat": round(sum(j <= target_r for j in respon) * 100 / n, 1) if n else None,
                "persen_selesai_tepat": round(sum(j <= target_s for j in selesai) * 100 / n, 1) if n else None}

    gangguan = [t for t in tiket if t["kategori"] not in _BUKAN_GANGGUAN]
    tagihan = [t for t in tiket if t["kategori"] == KAT_TAGIHAN]
    g = ukur(gangguan)
    return {"periode": periode, "pelanggan_ditagih": ditagih, "pasang_baru": pasang, "berhenti": berhenti,
            "tiket_total": len(tiket), "gangguan": g, "keluhan_tagihan": ukur(tagihan),
            "gangguan_per_100": round(g["n"] * 100 / ditagih, 2) if ditagih else None,
            "ketersediaan": _ketersediaan(periode)}


def _pendapatan_bulan(conn, periode: str) -> dict:
    r = inti._ringkas_periode(conn, periode)
    return {"periode": periode, "langganan": r["pendapatan_langganan"], "lain": r["pendapatan_lain"],
            "kotor": r["pendapatan"]}


def _skema_manual(conn) -> None:
    conn.execute("CREATE TABLE IF NOT EXISTS kepatuhan_manual (id TEXT PRIMARY KEY, ok INTEGER NOT NULL, catatan TEXT, "
                 "oleh TEXT, pada TEXT)")


def _manual(conn) -> dict:
    _skema_manual(conn)
    return {r[0]: {"ok": bool(r[1]), "catatan": r[2], "oleh": r[3], "pada": r[4]}
            for r in conn.execute("SELECT id, ok, catatan, oleh, pada FROM kepatuhan_manual")}


def _checklist(conn, request: Request) -> list[dict]:
    hari = datetime.now()
    folder = inti._folder_backup()
    backup = inti._daftar_backup(folder)
    terakhir = backup[-1][8:18] if backup else None
    try:
        tutup = conn.execute("SELECT MAX(periode) FROM tutup_buku").fetchone()[0]
    except sqlite3.OperationalError:
        tutup = None
    bln_lalu = _geser_periode(hari.strftime("%Y-%m"), -1)
    try:
        tiket90 = conn.execute("SELECT COUNT(*) FROM tiket WHERE dibuat_pada >= ?",
                               ((hari - timedelta(days=90)).strftime("%Y-%m-%d"),)).fetchone()[0]
    except sqlite3.OperationalError:
        tiket90 = 0
    try:
        paket = conn.execute("SELECT COUNT(*) FROM paket").fetchone()[0]
    except sqlite3.OperationalError:
        paket = 0
    https = (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"
    cfg = inti.CONFIG
    otomatis = [
        ("backup", "Backup database harian berjalan (≤ 2 hari terakhir) & dikirim ke luar server",
         bool(terakhir and terakhir >= (hari - timedelta(days=2)).strftime("%Y-%m-%d")),
         f"backup terakhir {terakhir}" if terakhir else "belum ada backup"),
        ("https", "Dashboard & portal pelanggan memakai HTTPS", https, "diakses lewat HTTPS" if https else "bukan HTTPS"),
        ("kebijakan", "Syarat layanan, kebijakan privasi & pengembalian dana dipublikasikan", True,
         "/syarat-ketentuan · /kebijakan-privasi · /kebijakan-pengembalian-dana"),
        ("kontak", "Nomor pengaduan pelanggan diumumkan (WA usaha)", bool((cfg.get("USAHA_WA") or "").strip()),
         cfg.get("USAHA_WA") or "isi di Pengaturan → WA usaha"),
        ("tarif", "Daftar paket & tarif tercatat (transparansi harga)", paket > 0, f"{paket} paket"),
        ("pengaduan", "Pengaduan & gangguan dicatat sebagai tiket (ada jejak waktu respons/selesai)", tiket90 > 0,
         f"{tiket90} tiket dalam 90 hari"),
        ("tutup_buku", "Pembukuan rapi: buku bulan lalu sudah ditutup", bool(tutup and tutup >= bln_lalu),
         f"terakhir ditutup {tutup}" if tutup else "belum pernah tutup buku"),
        ("pantau", "Pemantauan jaringan otomatis (pelanggan online, ONU, internet Pusat)", True,
         "berjalan tiap siklus pemantauan"),
        ("log", "Jejak aktivitas petugas tercatat (log aktivitas)", True, "menu Log Aktivitas"),
    ]
    manual = _manual(conn)
    hasil = [{"id": k, "judul": j, "otomatis": True, "ok": ok, "catatan": c} for k, j, ok, c in otomatis]
    for k, j in CHECKLIST_MANUAL:
        m = manual.get(k) or {}
        hasil.append({"id": k, "judul": j, "otomatis": False, "ok": bool(m.get("ok")), "catatan": m.get("catatan") or "",
                      "oleh": m.get("oleh"), "pada": m.get("pada")})
    return hasil


@router.get("/api/kepatuhan")
def kepatuhan(request: Request, tahun: Optional[int] = None):
    inti._wajib_owner(request, "Menu Kepatuhan ISP khusus owner.")
    sekarang = datetime.now()
    tahun = tahun or sekarang.year
    if not 2000 <= tahun <= sekarang.year:
        raise HTTPException(status_code=400, detail="Tahun tidak valid.")
    try:
        rekap_ketersediaan()
    except Exception as e:
        inti.logger.warning(f"Rekap ketersediaan gagal: {e}")
    akhir = min(f"{tahun}-12", sekarang.strftime("%Y-%m"))
    bulan = []
    p = f"{tahun}-01"
    while p <= akhir:
        bulan.append(p)
        p = _geser_periode(p, 1)
    bhp, kpu = _persen("KEPATUHAN_BHP_PERSEN", BHP_PERSEN_BAWAAN), _persen("KEPATUHAN_KPU_PERSEN", KPU_PERSEN_BAWAAN)
    with inti.db() as conn:
        pend = [_pendapatan_bulan(conn, p) for p in bulan]
        qos = [_qos_bulan(conn, p) for p in bulan]
        cek = _checklist(conn, request)
    kotor = sum(x["kotor"] for x in pend)
    for x in pend:
        x["bhp"], x["kpu"] = round(x["kotor"] * bhp / 100), round(x["kotor"] * kpu / 100)
    return {"tahun": tahun, "persen": {"bhp": bhp, "kpu": kpu},
            "target": {"respon_jam": _persen("KEPATUHAN_TARGET_RESPON_JAM", TARGET_RESPON_JAM),
                       "selesai_jam": _persen("KEPATUHAN_TARGET_SELESAI_JAM", TARGET_SELESAI_JAM)},
            "pendapatan": pend, "total": {"kotor": kotor, "bhp": round(kotor * bhp / 100), "kpu": round(kotor * kpu / 100)},
            "qos": qos, "checklist": cek,
            "siap": {"ok": sum(c["ok"] for c in cek), "total": len(cek)}}


class ManualIn(BaseModel):
    id: str
    ok: bool
    catatan: Optional[str] = None


@router.put("/api/kepatuhan/checklist")
def kepatuhan_centang(d: ManualIn, request: Request):
    inti._wajib_owner(request, "Menu Kepatuhan ISP khusus owner.")
    judul = dict(CHECKLIST_MANUAL).get(d.id)
    if not judul:
        raise HTTPException(status_code=400, detail="Butir checklist tidak dikenal.")
    with inti.db() as conn:
        _skema_manual(conn)
        conn.execute("INSERT OR REPLACE INTO kepatuhan_manual (id, ok, catatan, oleh, pada) VALUES (?,?,?,?,?)",
                     (d.id, int(d.ok), (d.catatan or "").strip()[:300], inti._oleh(request), _sekarang_str()))
        conn.commit()
    inti.catat_aktivitas(inti._oleh(request), "kepatuhan", f"{'✓' if d.ok else '✗'} {judul}"
                         + (f" · {d.catatan.strip()[:120]}" if d.catatan and d.catatan.strip() else ""))
    return {"ok": True}


@router.get("/api/kepatuhan/ekspor")
def kepatuhan_ekspor(request: Request, tahun: Optional[int] = None):
    d = kepatuhan(request, tahun)
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["Periode", "Pendapatan langganan", "Pendapatan lain", "Pendapatan kotor", f"BHP {d['persen']['bhp']}%",
                f"KPU/USO {d['persen']['kpu']}%", "Pelanggan ditagih", "Pasang baru", "Berhenti", "Tiket gangguan",
                "Gangguan per 100 pelanggan", f"% gangguan direspons <= {d['target']['respon_jam']} jam",
                f"% gangguan selesai <= {d['target']['selesai_jam']} jam", "Rata-rata selesai (jam)", "Keluhan tagihan",
                "Keluhan tagihan selesai", "Ketersediaan jaringan (%)"])
    for p, q in zip(d["pendapatan"], d["qos"]):
        g, kt = q["gangguan"], q["keluhan_tagihan"]
        w.writerow([p["periode"], p["langganan"], p["lain"], p["kotor"], p["bhp"], p["kpu"], q["pelanggan_ditagih"],
                    q["pasang_baru"], q["berhenti"], g["n"], q["gangguan_per_100"], g["persen_respon_tepat"],
                    g["persen_selesai_tepat"], g["rata_selesai_jam"], kt["n"], kt["selesai"],
                    (q["ketersediaan"] or {}).get("persen")])
    w.writerow(["TOTAL", "", "", d["total"]["kotor"], d["total"]["bhp"], d["total"]["kpu"]])
    return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="kepatuhan-isp-{d["tahun"]}.csv"'})
