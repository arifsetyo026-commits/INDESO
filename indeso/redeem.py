"""Pencairan (redeem) komisi mitra sesuai kebutuhan.

Mitra tidak lagi harus menerima seluruh komisinya sekaligus: komisi menumpuk sebagai SALDO, dan mitra mengajukan
pencairan sebesar yang ia perlukan. Owner menyetujui (lalu mentransfer) atau menolak.

- Saldo = komisi terhitung − sudah dibayar, untuk semua bulan tagihan s/d bulan berjalan (bulan tagihan yang sudah
  dibuat lebih dulu untuk bulan depan belum dihitung). Komisi per lokasi (setiap lokasi punya mitranya).
- Tersedia = saldo − pencairan yang masih menunggu. Jumlah permintaan tidak boleh melebihi angka ini; saat disetujui
  saldo dicek ULANG (bisa berubah, mis. pelunasan tagihan dibatalkan).
- Satu mitra hanya punya satu permintaan menunggu sekaligus; mitra bisa membatalkannya sendiri.
- Disetujui = dicatat sebagai pembayaran komisi biasa (transaksi kas keluar kategori komisi mitra), dibagi ke bulan
  komisi TERLAMA yang masih bersisa lebih dulu. Jadi rekap Komisi Mitra, laporan, dan saldo kas tetap cocok.
- Permintaan baru dikabarkan ke Telegram owner.
"""
import json
from datetime import datetime
from html import escape as _esc
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from indeso import inti
from indeso.format import _rp

router = APIRouter()


@inti._skema_sekali
def _skema_redeem(conn) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS redeem_komisi (
        id INTEGER PRIMARY KEY AUTOINCREMENT, lokasi INTEGER NOT NULL, mitra TEXT NOT NULL, jumlah INTEGER NOT NULL,
        catatan TEXT, status TEXT NOT NULL DEFAULT 'menunggu', dibuat_pada TEXT NOT NULL, diproses_oleh TEXT,
        diproses_pada TEXT, alasan TEXT, tanggal_bayar TEXT, metode TEXT, transaksi_ids TEXT)""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_redeem_status ON redeem_komisi(status, lokasi)")


def _saldo(conn, lokasi: int) -> dict:
    bulan_ini = datetime.now().strftime("%Y-%m")
    rekap = [b for b in inti._rekap_insentif(conn, bulan_ini, lokasi=lokasi) if b["periode"] <= bulan_ini]
    saldo = max(0, sum(b["terhitung"] - b["dibayar"] for b in rekap))
    menunggu = conn.execute("SELECT COALESCE(SUM(jumlah),0) FROM redeem_komisi WHERE lokasi = ? AND status = 'menunggu'",
                            (lokasi,)).fetchone()[0]
    return {"saldo": saldo, "menunggu": menunggu, "tersedia": max(0, saldo - menunggu),
            "bulan": [{"periode": b["periode"], "sisa": b["sisa"]} for b in rekap if b["sisa"] > 0]}


def _baris(r) -> dict:
    d = dict(r)
    d["transaksi_ids"] = json.loads(d["transaksi_ids"] or "[]")
    return d


def _kabari_owner(teks: str) -> None:
    owner = inti._chat_owner()
    if owner:
        for chat in owner:
            inti.kirim_telegram_ke(chat, teks)
    else:
        inti.send_telegram_message(teks)


# ---------------- Mitra ----------------

def _wajib_mitra(request: Request) -> None:
    if request.state.peran != "mitra":
        raise HTTPException(status_code=403, detail="Pencairan komisi diajukan dari akun mitra.")


@router.get("/api/mitra/redeem")
def mitra_redeem(request: Request):
    lokasi = inti._lokasi_mitra(request) if request.state.peran == "mitra" else 1
    with inti.db() as conn:
        _skema_redeem(conn)
        s = _saldo(conn, lokasi)
        riwayat = [_baris(r) for r in conn.execute(
            "SELECT id, mitra, jumlah, catatan, status, dibuat_pada, diproses_pada, alasan, tanggal_bayar, metode, "
            "transaksi_ids FROM redeem_komisi WHERE lokasi = ? ORDER BY id DESC LIMIT 30", (lokasi,))]
    return {**s, "riwayat": riwayat, "boleh_ajukan": request.state.peran == "mitra"}


class RedeemIn(BaseModel):
    jumlah: int
    catatan: Optional[str] = None      # mis. rekening tujuan / keperluan


@router.post("/api/mitra/redeem")
def mitra_ajukan_redeem(d: RedeemIn, request: Request):
    _wajib_mitra(request)
    if d.jumlah <= 0:
        raise HTTPException(status_code=400, detail="Isi jumlah yang ingin dicairkan.")
    mitra, lokasi = inti._oleh(request), inti._lokasi_mitra(request)
    catatan = (d.catatan or "").strip()[:200] or None
    with inti.db() as conn:
        _skema_redeem(conn)
        conn.execute("BEGIN IMMEDIATE")          # dua permintaan bersamaan tidak bisa melebihi saldo
        if conn.execute("SELECT 1 FROM redeem_komisi WHERE mitra = ? AND status = 'menunggu'", (mitra,)).fetchone():
            raise HTTPException(status_code=409, detail="Masih ada permintaan pencairan yang menunggu persetujuan. "
                                                        "Tunggu diproses atau batalkan dulu.")
        s = _saldo(conn, lokasi)
        if d.jumlah > s["tersedia"]:
            raise HTTPException(status_code=400, detail=f"Jumlah melebihi saldo komisi yang bisa dicairkan "
                                                        f"({_rp(s['tersedia'])}).")
        rid = conn.execute("INSERT INTO redeem_komisi (lokasi, mitra, jumlah, catatan, dibuat_pada) VALUES (?,?,?,?,?)",
                           (lokasi, mitra, d.jumlah, catatan, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))).lastrowid
        nama_lok = (conn.execute("SELECT nama FROM lokasi WHERE kode = ?", (lokasi,)).fetchone() or [str(lokasi)])[0]
        conn.commit()
    inti.catat_aktivitas(mitra, "redeem_ajukan", f"#R{rid} ajukan pencairan komisi {_rp(d.jumlah)} (saldo {_rp(s['saldo'])})"
                         + (f" · {catatan}" if catatan else ""))
    _kabari_owner(f"💸 <b>Permintaan pencairan komisi</b> #R{rid}\n\nMitra: <b>{_esc(mitra)}</b> ({_esc(nama_lok)})\n"
                  f"Jumlah: <b>{_rp(d.jumlah)}</b>\nSaldo komisi: {_rp(s['saldo'])}"
                  + (f"\nCatatan: {_esc(catatan)}" if catatan else "")
                  + "\n\nSetujui atau tolak di dashboard → Keuangan → Komisi Mitra.")
    return {"ok": True, "id": rid, "tersedia": s["tersedia"] - d.jumlah}


@router.post("/api/mitra/redeem/{rid}/batal")
def mitra_batal_redeem(rid: int, request: Request):
    _wajib_mitra(request)
    with inti.db() as conn:
        _skema_redeem(conn)
        n = conn.execute("UPDATE redeem_komisi SET status = 'dibatalkan', diproses_oleh = ?, diproses_pada = ? "
                         "WHERE id = ? AND mitra = ? AND status = 'menunggu'",
                         (inti._oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), rid, inti._oleh(request))).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=409, detail="Permintaan ini sudah diproses atau bukan milik Anda.")
    inti.catat_aktivitas(inti._oleh(request), "redeem_batal", f"#R{rid} dibatalkan mitra")
    return {"ok": True}


# ---------------- Owner ----------------

@router.get("/api/keuangan/redeem")
def keuangan_redeem(request: Request):
    inti._wajib_admin(request)
    with inti.db() as conn:
        _skema_redeem(conn)
        lok = {r["kode"]: r["nama"] for r in conn.execute("SELECT kode, nama FROM lokasi")}
        daftar = [_baris(r) for r in conn.execute(
            "SELECT * FROM redeem_komisi ORDER BY status = 'menunggu' DESC, id DESC LIMIT 50")]
        saldo = {k: _saldo(conn, k) for k in {x["lokasi"] for x in daftar if x["status"] == "menunggu"}}
    for x in daftar:
        x["nama_lokasi"] = lok.get(x["lokasi"], str(x["lokasi"]))
        if x["status"] == "menunggu":
            x["saldo"] = saldo[x["lokasi"]]["saldo"]
    return {"redeem": daftar, "menunggu": sum(1 for x in daftar if x["status"] == "menunggu"),
            "boleh_proses": request.state.peran == "owner"}


class SetujuiRedeemIn(BaseModel):
    tanggal: Optional[str] = None      # tanggal transfer; kosong = hari ini
    metode: str = "transfer"


@router.post("/api/keuangan/redeem/{rid}/setujui")
def keuangan_setujui_redeem(rid: int, d: SetujuiRedeemIn, request: Request):
    inti._wajib_owner(request, "Hanya owner yang bisa menyetujui pencairan komisi.")
    tanggal = d.tanggal or datetime.now().strftime("%Y-%m-%d")
    inti._cek_tanggal_lalu(tanggal)
    if d.metode not in inti._METODE:
        raise HTTPException(status_code=400, detail="Metode tidak valid.")
    oleh = inti._oleh(request)
    with inti.db() as conn:
        _skema_redeem(conn)
        conn.execute("BEGIN IMMEDIATE")
        r = conn.execute("SELECT * FROM redeem_komisi WHERE id = ?", (rid,)).fetchone()
        if not r:
            raise HTTPException(status_code=404, detail="Permintaan tidak ditemukan.")
        if r["status"] != "menunggu":
            raise HTTPException(status_code=409, detail="Permintaan ini sudah diproses.")
        inti._wajib_buku_terbuka(conn, tanggal)
        s = _saldo(conn, r["lokasi"])
        if r["jumlah"] > s["saldo"]:
            raise HTTPException(status_code=409, detail=f"Saldo komisi sekarang {_rp(s['saldo'])}, kurang dari jumlah yang "
                                                        f"diminta. Tolak permintaan ini; mitra bisa mengajukan ulang.")
        kid = conn.execute("SELECT id FROM kategori_kas WHERE nama = ? AND jenis = 'keluar'", (inti._KAT_INSENTIF,)).fetchone()
        if not kid:
            kid = (conn.execute("INSERT INTO kategori_kas (nama, jenis, pengaruh_laba) VALUES (?, 'keluar', 1)",
                                (inti._KAT_INSENTIF,)).lastrowid,)
        sisa, ids, rinci = r["jumlah"], [], []
        waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        for b in s["bulan"]:                       # bulan komisi terlama dulu
            if sisa <= 0:
                break
            if b["periode"] > tanggal[:7]:
                raise HTTPException(status_code=400, detail="Tanggal transfer tidak boleh sebelum bulan komisinya.")
            ambil = min(sisa, b["sisa"])
            cur = conn.execute(
                "INSERT INTO transaksi (tanggal, jenis, kategori_id, jumlah, metode, keterangan, dicatat_oleh, dicatat_pada, "
                "insentif_periode, insentif_lokasi) VALUES (?, 'keluar', ?, ?, ?, ?, ?, ?, ?, ?)",
                (tanggal, kid[0], ambil, d.metode, f"Pencairan komisi #R{rid} untuk {r['mitra']} · {inti._nama_kerja(b['periode'])}",
                 oleh, waktu, b["periode"], r["lokasi"]))
            nomor = inti._beri_nomor(conn, cur.lastrowid)
            ids.append(cur.lastrowid)
            rinci.append(f"{nomor} {inti._nama_kerja(b['periode'])} {_rp(ambil)}")
            sisa -= ambil
        if sisa > 0:                               # saldo (setelah lebih bayar) sudah dicek; ini hanya pengaman
            raise HTTPException(status_code=409, detail="Sisa komisi per bulan tidak cukup untuk jumlah ini.")
        conn.execute("UPDATE redeem_komisi SET status = 'disetujui', diproses_oleh = ?, diproses_pada = ?, tanggal_bayar = ?, "
                     "metode = ?, transaksi_ids = ? WHERE id = ?", (oleh, waktu, tanggal, d.metode, json.dumps(ids), rid))
        conn.commit()
    inti.catat_aktivitas(oleh, "redeem_setujui", f"#R{rid} {r['mitra']}: pencairan {_rp(r['jumlah'])} ({d.metode}, {tanggal}) · "
                         + "; ".join(rinci))
    return {"ok": True, "transaksi_ids": ids, "saldo": s["saldo"] - r["jumlah"]}


class TolakRedeemIn(BaseModel):
    alasan: str


@router.post("/api/keuangan/redeem/{rid}/tolak")
def keuangan_tolak_redeem(rid: int, d: TolakRedeemIn, request: Request):
    inti._wajib_owner(request, "Hanya owner yang bisa menolak pencairan komisi.")
    alasan = d.alasan.strip()
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan penolakan (akan dilihat mitra).")
    with inti.db() as conn:
        _skema_redeem(conn)
        r = conn.execute("SELECT mitra, jumlah FROM redeem_komisi WHERE id = ?", (rid,)).fetchone()
        n = conn.execute("UPDATE redeem_komisi SET status = 'ditolak', alasan = ?, diproses_oleh = ?, diproses_pada = ? "
                         "WHERE id = ? AND status = 'menunggu'",
                         (alasan[:200], inti._oleh(request), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), rid)).rowcount
        conn.commit()
    if not n:
        raise HTTPException(status_code=409, detail="Permintaan ini sudah diproses.")
    inti.catat_aktivitas(inti._oleh(request), "redeem_tolak", f"#R{rid} {r['mitra']} {_rp(r['jumlah'])} ditolak: {alasan[:120]}")
    return {"ok": True}
