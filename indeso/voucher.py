"""Voucher promo pelanggan (potongan tagihan Rp25.000 / Rp50.000) yang diberikan admin dari profil pelanggan.

- Admin/owner membuka data pelanggan → bagian "Voucher promo" → pilih nominal (Rp25.000 atau Rp50.000) + catatan
  (mis. "promo ajak tetangga"). Setiap pemberian & pembatalan tercatat di log aktivitas.
- Voucher LANGSUNG memotong tagihan belum bayar yang paling lama (jumlah tagihan dikurangi nominal voucher, catatan
  tagihan menyebut vouchernya). Bila belum ada tagihan yang bisa dipotong, voucher menunggu dan otomatis dipakai
  saat tagihan berikutnya dibuat.
- Satu voucher hanya memotong satu tagihan, utuh (tidak dipecah). Tagihan yang jumlahnya tidak lebih besar dari
  nominal voucher, dan tagihan yang bukti bayarnya sedang diperiksa, dilewati.
- Tagihan yang dipotong lalu dihapus (mis. pelanggan berhenti) mengembalikan vouchernya ke status tersedia.
- Voucher bisa dibatalkan selama tagihannya belum lunas: potongannya dikembalikan ke tagihan.
- Pendapatan di keuangan otomatis mengikuti jumlah tagihan yang dibayar (sudah dipotong voucher).
- Pelanggan melihat vouchernya di portal.
"""
import re
import sqlite3
from datetime import datetime
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from indeso import inti
from indeso.format import _rp

router = APIRouter()

NOMINAL_VOUCHER = (25_000, 50_000)


@inti._skema_sekali
def _skema_voucher(conn) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS voucher_promo (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, nominal INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'tersedia', catatan TEXT, diberikan_oleh TEXT NOT NULL, diberikan_pada TEXT NOT NULL,
        tagihan_id INTEGER, periode TEXT, dipakai_pada TEXT, dibatalkan_oleh TEXT, dibatalkan_pada TEXT, alasan_batal TEXT)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_voucher_promo_user ON voucher_promo(username, status)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_voucher_promo_tagihan ON voucher_promo(tagihan_id)")


def _sekarang() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _label(v) -> str:
    return f"voucher promo {_rp(v['nominal'])} (#{v['id']})"


def _tagihan_menunggu_cek(conn, username: str) -> set:
    menunggu = set()
    try:
        for k in conn.execute("SELECT tagihan_ids FROM konfirmasi_bayar WHERE username = ? AND status = 'menunggu'", (username,)):
            menunggu |= {int(x) for x in re.findall(r"\d+", k["tagihan_ids"] or "")}
    except sqlite3.OperationalError:
        pass                                    # tabel konfirmasi belum ada = tidak ada yang menunggu
    return menunggu


def potongan_voucher(conn, tagihan_id: int) -> int:
    """Jumlah potongan voucher yang sedang menempel di satu tagihan."""
    _skema_voucher(conn)
    return conn.execute("SELECT COALESCE(SUM(nominal), 0) FROM voucher_promo WHERE tagihan_id = ? AND status = 'dipakai'",
                        (tagihan_id,)).fetchone()[0]


def lepas_voucher_tagihan(conn, tagihan_id: int) -> int:
    """Lepaskan voucher dari tagihan (kembali tersedia) TANPA mengubah jumlah tagihan; pemanggil yang menghitung ulang."""
    _skema_voucher(conn)
    return conn.execute("UPDATE voucher_promo SET status = 'tersedia', tagihan_id = NULL, periode = NULL, dipakai_pada = NULL "
                        "WHERE tagihan_id = ? AND status = 'dipakai'", (tagihan_id,)).rowcount


def terapkan_voucher(conn, username: str) -> list:
    """Pakai voucher yang masih tersedia ke tagihan belum bayar tertua. Dipanggil di dalam transaksi pemanggil (tidak
    commit sendiri). Kembalikan daftar {id, nominal, periode} yang baru dipakai."""
    _skema_voucher(conn)
    # Tagihan yang dipotong sudah tidak ada (dihapus): voucher kembali tersedia.
    conn.execute("UPDATE voucher_promo SET status = 'tersedia', tagihan_id = NULL, periode = NULL, dipakai_pada = NULL "
                 "WHERE username = ? AND status = 'dipakai' AND tagihan_id NOT IN (SELECT id FROM tagihan)", (username,))
    voucher = conn.execute("SELECT * FROM voucher_promo WHERE username = ? AND status = 'tersedia' ORDER BY id",
                           (username,)).fetchall()
    if not voucher:
        return []
    menunggu = _tagihan_menunggu_cek(conn, username)
    tagihan = [dict(t) for t in conn.execute("SELECT id, periode, jumlah, catatan FROM tagihan WHERE username = ? "
                                             "AND status != 'lunas' ORDER BY periode, id", (username,)).fetchall()
               if t["id"] not in menunggu]
    dipakai = []
    for v in voucher:
        t = next((t for t in tagihan if t["jumlah"] > v["nominal"]), None)
        if not t:
            continue
        t["jumlah"] -= v["nominal"]
        t["catatan"] = "; ".join(x for x in (t["catatan"], f"dipotong {_label(v)}") if x)[:500]
        if conn.execute("UPDATE tagihan SET jumlah = ?, catatan = ? WHERE id = ? AND status != 'lunas'",
                        (t["jumlah"], t["catatan"], t["id"])).rowcount:
            conn.execute("UPDATE voucher_promo SET status = 'dipakai', tagihan_id = ?, periode = ?, dipakai_pada = ? WHERE id = ?",
                         (t["id"], t["periode"], _sekarang(), v["id"]))
            dipakai.append({"id": v["id"], "nominal": v["nominal"], "periode": t["periode"]})
    return dipakai


def _baris(r) -> dict:
    d = dict(r)
    d.pop("tagihan_status", None)
    d["tagihan_lunas"] = r["tagihan_status"] == "lunas"
    return d


def daftar_voucher(conn, username: str) -> list:
    _skema_voucher(conn)
    return [_baris(r) for r in conn.execute(
        "SELECT v.*, t.status AS tagihan_status FROM voucher_promo v LEFT JOIN tagihan t ON t.id = v.tagihan_id "
        "WHERE v.username = ? ORDER BY v.id DESC", (username,)).fetchall()]


def _ringkasan(daftar: list) -> dict:
    return {"tersedia": sum(v["nominal"] for v in daftar if v["status"] == "tersedia"),
            "dipakai": sum(v["nominal"] for v in daftar if v["status"] == "dipakai"),
            "nominal": list(NOMINAL_VOUCHER)}


def _pelanggan(conn, username: str):
    p = conn.execute("SELECT username, nama, status, gratis FROM pelanggan WHERE username = ?", (username,)).fetchone()
    if not p:
        raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan.")
    return p


@router.get("/api/voucher-promo/{username}")
def lihat_voucher(username: str, request: Request):
    inti._wajib_admin(request)
    with inti.db() as conn:
        _pelanggan(conn, username)
        daftar = daftar_voucher(conn, username)
        conn.commit()
    return {"voucher": daftar, **_ringkasan(daftar)}


class BeriVoucherIn(BaseModel):
    nominal: int
    catatan: Optional[str] = None


@router.post("/api/voucher-promo/{username}")
def beri_voucher(username: str, d: BeriVoucherIn, request: Request):
    """Admin memberikan voucher promo ke pelanggan; langsung dipakai ke tagihan belum bayar bila ada."""
    inti._wajib_admin(request)
    if d.nominal not in NOMINAL_VOUCHER:
        raise HTTPException(status_code=400, detail="Nominal voucher hanya Rp25.000 atau Rp50.000.")
    catatan = (d.catatan or "").strip()[:150] or None
    oleh = inti._oleh(request)
    with inti.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _skema_voucher(conn)
        p = _pelanggan(conn, username)
        if p["status"] != "aktif":
            raise HTTPException(status_code=400, detail="Pelanggan berhenti tidak bisa diberi voucher.")
        if p["gratis"]:
            raise HTTPException(status_code=400, detail="Pelanggan gratis tidak punya tagihan untuk dipotong voucher.")
        vid = conn.execute("INSERT INTO voucher_promo (username, nominal, catatan, diberikan_oleh, diberikan_pada) "
                           "VALUES (?,?,?,?,?)", (username, d.nominal, catatan, oleh, _sekarang())).lastrowid
        dipakai = terapkan_voucher(conn, username)
        conn.commit()
        daftar = daftar_voucher(conn, username)
    pakai = next((x for x in dipakai if x["id"] == vid), None)
    inti.catat_aktivitas(oleh, "voucher_beri",
                         f"{username} ({p['nama']}): voucher promo {_rp(d.nominal)} #{vid}"
                         + (f" · memotong tagihan {pakai['periode']}" if pakai else " · menunggu tagihan berikutnya")
                         + (f" · {catatan}" if catatan else ""))
    return {"ok": True, "id": vid, "memotong": pakai, "voucher": daftar, **_ringkasan(daftar)}


class BatalVoucherIn(BaseModel):
    alasan: str


@router.post("/api/voucher-promo/batal/{voucher_id}")
def batal_voucher(voucher_id: int, d: BatalVoucherIn, request: Request):
    """Batalkan voucher. Yang sudah memotong tagihan belum lunas: potongannya dikembalikan ke tagihan."""
    inti._wajib_admin(request)
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan voucher.")
    oleh = inti._oleh(request)
    with inti.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        _skema_voucher(conn)
        v = conn.execute("SELECT * FROM voucher_promo WHERE id = ?", (voucher_id,)).fetchone()
        if not v:
            raise HTTPException(status_code=404, detail="Voucher tidak ditemukan.")
        if v["status"] == "dibatalkan":
            raise HTTPException(status_code=400, detail="Voucher sudah dibatalkan.")
        kembali = None
        if v["status"] == "dipakai":
            t = conn.execute("SELECT * FROM tagihan WHERE id = ?", (v["tagihan_id"],)).fetchone()
            if t and t["status"] == "lunas":
                raise HTTPException(status_code=400, detail=f"Tagihan {t['periode']} yang dipotong voucher ini sudah lunas. "
                                                            "Batalkan pelunasannya dulu bila voucher memang harus ditarik.")
            if t:
                catatan = "; ".join(x for x in (t["catatan"], f"{_label(v)} dibatalkan oleh {oleh}, potongan dikembalikan") if x)
                conn.execute("UPDATE tagihan SET jumlah = jumlah + ?, catatan = ? WHERE id = ? AND status != 'lunas'",
                             (v["nominal"], catatan[:500], t["id"]))
                kembali = t["periode"]
        conn.execute("UPDATE voucher_promo SET status = 'dibatalkan', dibatalkan_oleh = ?, dibatalkan_pada = ?, alasan_batal = ? "
                     "WHERE id = ?", (oleh, _sekarang(), alasan[:150], voucher_id))
        conn.commit()
        daftar = daftar_voucher(conn, v["username"])
    inti.catat_aktivitas(oleh, "voucher_batal", f"{v['username']}: voucher promo {_rp(v['nominal'])} #{voucher_id} dibatalkan"
                         + (f" · tagihan {kembali} kembali +{_rp(v['nominal'])}" if kembali else "") + f" ({alasan[:120]})")
    return {"ok": True, "tagihan_kembali": kembali, "voucher": daftar, **_ringkasan(daftar)}


def voucher_portal(conn, username: str) -> dict:
    """Ringkasan untuk portal pelanggan: voucher yang masih menunggu + potongan per periode tagihan."""
    daftar = daftar_voucher(conn, username)
    per_periode: dict = {}
    for v in daftar:
        if v["status"] == "dipakai" and v["periode"]:
            per_periode[v["periode"]] = per_periode.get(v["periode"], 0) + v["nominal"]
    return {"tersedia": [{"nominal": v["nominal"], "catatan": v["catatan"]} for v in daftar if v["status"] == "tersedia"],
            "per_periode": per_periode}
