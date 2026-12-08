"""Admin wilayah (peran "wilayah"): mengurus pelanggan SATU lokasi dan melihat keuangannya tanpa bisa mengubah.

Bisa: tambah pelanggan, hapus salah input yang baru dicatat (maks. 30 hari, tanpa tagihan bulan lain), lihat keuangan.
Admin pemegang kas juga bisa mencatat pembayaran TUNAI yang ia terima (uang dipegang wilayah, masuk wajib setor), supaya
pelanggan yang sudah bayar tidak terisolir menunggu Pusat. Berhenti/aktif, isolir, & pembuatan tagihan hanya oleh Pusat (supaya pelanggan yang menunggak tidak bisa diaktifkan atau dihapus
tunggakannya dari wilayah). Middleware main.py hanya membuka /api/wilayah/* untuk peran ini, dan setiap jalur di sini
menyaring ke lokasi akunnya, jadi data lokasi lain, pengaturan, akun, MikroTik/OLT, dan keuangan Pusat tidak terjangkau.
Permintaan material wilayah ada di indeso/gudang.py.

Dipindah dari main.py (Tahap 4, docs/rencana-perbaikan.md). Pembantu inti dipanggil lewat `inti.<nama>`;
jalur API didaftarkan main.py lewat `app.include_router(router)`.
"""
import sqlite3
import threading
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from indeso import inti
from indeso.format import _geser_periode

router = APIRouter()


def _lokasi_wilayah(request: Request) -> dict:
    if request.state.peran != "wilayah":
        raise HTTPException(status_code=403, detail="Khusus akun admin wilayah.")
    kode = inti._lokasi_mitra(request)
    with inti.db() as conn:
        r = conn.execute("SELECT kode, nama FROM lokasi WHERE kode = ?", (kode,)).fetchone()
    if not r:
        raise HTTPException(status_code=403, detail="Lokasi akun ini sudah tidak ada. Hubungi Pusat.")
    return dict(r)


def _pelanggan_wilayah(conn, username: str, lokasi: int) -> sqlite3.Row:
    r = conn.execute("SELECT * FROM pelanggan WHERE username = ? AND COALESCE(lokasi, 1) = ?", (username, lokasi)).fetchone()
    if not r:
        raise HTTPException(status_code=404, detail="Pelanggan tidak ditemukan di wilayah Anda.")
    return r


@router.get("/api/wilayah/data")
def wilayah_data(request: Request):
    lok = _lokasi_wilayah(request)
    bln = datetime.now().strftime("%Y-%m")
    online = {(u.username or "").lower() for u in (inti._latest_data.pppoe_users if inti._latest_data else [])}
    with inti.db() as conn:
        paket = [dict(r) for r in conn.execute("SELECT id, nama, kecepatan_mbps, harga FROM paket ORDER BY harga, nama")]
        pj = conn.execute("SELECT pj_kas FROM lokasi WHERE kode = ?", (lok["kode"],)).fetchone()
        try:
            isolir = {r[0].lower() for r in conn.execute("SELECT username FROM isolir")}
        except sqlite3.OperationalError:
            isolir = set()
        rows = conn.execute(
            f"SELECT p.username, p.nama, p.alamat, p.no_hp, p.status, p.tgl_pasang, p.berhenti_sejak, p.gratis, "
            f"COALESCE(p.koneksi, 'pppoe') AS koneksi, k.nama AS paket, k.harga, {inti._SQL_ID} AS id_pelanggan, "
            f"(SELECT t.status FROM tagihan t WHERE t.username = p.username AND t.periode = ?) AS tagihan_bulan_ini, "
            f"(SELECT COUNT(*) FROM tagihan t WHERE t.username = p.username AND t.status = 'belum') AS n_tunggak, "
            f"(SELECT COALESCE(SUM(t.jumlah), 0) FROM tagihan t WHERE t.username = p.username AND t.status = 'belum') AS tunggak, "
            f"(SELECT COUNT(*) FROM tagihan t WHERE t.username = p.username "
            f"AND t.periode != substr(COALESCE(p.tgl_pasang, ''), 1, 7)) AS n_tagihan_lain "
            f"FROM pelanggan p LEFT JOIN paket k ON k.id = p.paket_id WHERE COALESCE(p.lokasi, 1) = ? "
            f"ORDER BY p.status, p.nama COLLATE NOCASE", (bln, lok["kode"])).fetchall()
    pel = [dict(r, online=r["username"].lower() in online, isolir=r["username"].lower() in isolir) for r in rows]
    return {"akun": request.state.user, "lokasi": lok, "periode": bln, "paket": paket, "pelanggan": pel,
            "pemegang_kas": bool(pj and pj[0] == request.state.user)}


class TambahWilayahIn(BaseModel):
    username: str
    nama: str
    alamat: Optional[str] = None
    no_hp: Optional[str] = None
    paket_id: int
    tgl_pasang: str
    koneksi: str = "pppoe"


@router.post("/api/wilayah/pelanggan")
def wilayah_tambah(d: TambahWilayahIn, request: Request):
    """Pelanggan baru selalu masuk lokasi akun ini. Tagihan bulan pertama dihitung prorata seperti biasa; bila perlu
    diubah (diskon, gratis, tagihan penuh) diurus Pusat."""
    lok = _lokasi_wilayah(request)
    return inti._tambah_pelanggan(inti.TambahPelangganIn(**d.model_dump(), lokasi=lok["kode"]), request)


@router.delete("/api/wilayah/pelanggan/{username}")
def wilayah_hapus(username: str, request: Request, hapus_secret: bool = False):
    """Hapus pelanggan SALAH INPUT wilayah ini: hanya yang dicatat <= 30 hari lalu dan tagihannya cuma tagihan bulan
    pasang (belum dibayar). Menghapus pelanggan ikut menghapus tagihan belum bayarnya, jadi pelanggan lama / yang
    menunggak hanya bisa dihapus atau diberhentikan oleh Pusat (supaya tunggakan tidak bisa dihapus dari wilayah)."""
    lok = _lokasi_wilayah(request)
    with inti.db() as conn:
        p = _pelanggan_wilayah(conn, username, lok["kode"])
        tgl = p["tgl_pasang"] or ""
        baru = bool(tgl) and tgl >= (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d")
        lain = conn.execute("SELECT COUNT(*) FROM tagihan WHERE username = ? AND periode != ?",
                            (username, tgl[:7])).fetchone()[0]
    if p["status"] != "aktif" or not baru or lain:
        raise HTTPException(status_code=403, detail="Hanya pelanggan salah input yang baru dicatat (maks. 30 hari, tanpa "
                            "tagihan bulan lain) yang bisa dihapus dari wilayah. Untuk memberhentikan atau menghapus "
                            "pelanggan lain, hubungi Pusat.")
    return inti._hapus_pelanggan(username, request, hapus_secret)


@router.get("/api/wilayah/keuangan")
def wilayah_keuangan(request: Request, bulan: int = 12):
    """Keuangan wilayah ini (lihat saja): tagihan per bulan, uang masuk, tunggakan per pelanggan, transaksi kas wilayah."""
    lok = _lokasi_wilayah(request)
    kode = lok["kode"]
    n = max(1, min(int(bulan), 24))
    akhir = datetime.now().strftime("%Y-%m")
    periode = [_geser_periode(akhir, -i) for i in range(n)]
    awal = periode[-1]
    with inti.db() as conn:
        tag = {r["periode"]: dict(r) for r in conn.execute(
            "SELECT t.periode, COUNT(*) AS n, COALESCE(SUM(t.jumlah), 0) AS ditagih, "
            "COALESCE(SUM(t.status = 'lunas'), 0) AS n_lunas, "
            "COALESCE(SUM(CASE WHEN t.status = 'lunas' THEN t.jumlah END), 0) AS lunas, "
            "COALESCE(SUM(t.status = 'belum'), 0) AS n_belum, "
            "COALESCE(SUM(CASE WHEN t.status = 'belum' THEN t.jumlah END), 0) AS belum "
            "FROM tagihan t JOIN pelanggan p ON p.username = t.username "
            "WHERE COALESCE(p.lokasi, 1) = ? AND t.periode >= ? GROUP BY t.periode", (kode, awal))}
        masuk = dict(conn.execute(
            "SELECT substr(t.tgl_bayar, 1, 7), COALESCE(SUM(t.jumlah), 0) FROM tagihan t "
            "JOIN pelanggan p ON p.username = t.username WHERE t.status = 'lunas' AND COALESCE(p.lokasi, 1) = ? "
            "AND t.tgl_bayar >= ? GROUP BY 1", (kode, f"{awal}-01")).fetchall())
        tunggakan = [dict(r) for r in conn.execute(
            f"SELECT p.username, p.nama, {inti._SQL_ID} AS id_pelanggan, COUNT(*) AS n, COALESCE(SUM(t.jumlah), 0) AS jumlah, "
            "MIN(t.periode) AS sejak FROM tagihan t JOIN pelanggan p ON p.username = t.username "
            "WHERE t.status = 'belum' AND COALESCE(p.lokasi, 1) = ? GROUP BY p.username ORDER BY jumlah DESC, p.nama",
            (kode,))]
        transaksi = [dict(r) for r in conn.execute(
            "SELECT t.tanggal, t.jenis, k.nama AS kategori, t.jumlah, t.keterangan FROM transaksi t "
            "LEFT JOIN kategori_kas k ON k.id = t.kategori_id WHERE t.status = 'aktif' AND t.lokasi = ? "
            "ORDER BY t.tanggal DESC, t.id DESC LIMIT 50", (kode,))]
        # Pengeluaran yang dibayar Pusat lalu DIBEBANKAN ke wilayah ini (mis. bandwidth/Starlink): uangnya keluar dari kas
        # Pusat, tapi mengurangi laba wilayah (bagi hasil). Aset dibebankan lewat penyusutan per bulan.
        beban_pusat = [dict(r) for r in conn.execute(
            "SELECT t.tanggal, k.nama AS kategori, t.jumlah, t.keterangan, COALESCE(k.umur_bulan, 0) > 0 AS aset FROM transaksi t "
            "LEFT JOIN kategori_kas k ON k.id = t.kategori_id WHERE t.status = 'aktif' AND t.jenis = 'keluar' "
            "AND t.lokasi IS NULL AND t.beban_lokasi = ? ORDER BY t.tanggal DESC, t.id DESC LIMIT 50", (kode,))]
        bln = datetime.now().strftime("%Y-%m")
        beban_pusat_bulan_ini = sum(x["jumlah"] for x in beban_pusat if x["tanggal"][:7] == bln and not x["aset"])
        kas = inti._posisi_kas_wilayah(conn, kode)
    kosong = {"n": 0, "ditagih": 0, "n_lunas": 0, "lunas": 0, "n_belum": 0, "belum": 0}
    per_bulan = [{**kosong, **tag.get(p, {}), "periode": p, "uang_masuk": masuk.get(p, 0)} for p in periode]
    return {"lokasi": lok, "per_bulan": per_bulan, "tunggakan": tunggakan,
            "total_tunggakan": sum(x["jumlah"] for x in tunggakan), "transaksi": transaksi, "kas": kas,
            "beban_pusat": beban_pusat, "beban_pusat_bulan_ini": beban_pusat_bulan_ini}


# --- Kas wilayah: admin wilayah yang ditunjuk owner sebagai pemegang kas mencatat setoran ke Pusat (+ bukti) ---

class SetoranAdminWilayahIn(BaseModel):
    jumlah: int
    tanggal: str
    metode: str = "transfer"
    catatan: Optional[str] = None


@router.get("/api/wilayah/kas")
def wilayah_kas(request: Request):
    """Posisi kas (termasuk bagi hasil) & riwayat setoran. Hanya untuk admin wilayah pemegang kas lokasinya."""
    kode = _lokasi_wilayah(request)["kode"]
    inti._boleh_lokasi_kas(request, kode)
    with inti.db() as conn:
        return {"posisi": inti._posisi_kas_wilayah(conn, kode), "setoran": inti._daftar_setoran(conn, kode, limit=20)}


@router.post("/api/wilayah/kas/setoran")
def wilayah_kas_setor(d: SetoranAdminWilayahIn, request: Request):
    return inti._catat_setoran(inti.SetoranWilayahIn(lokasi=_lokasi_wilayah(request)["kode"], **d.model_dump()), request)


@router.post("/api/wilayah/kas/setoran/{sid}/bukti")
async def wilayah_kas_bukti(sid: int, request: Request):
    return await inti._unggah_bukti_setoran(sid, request)


@router.post("/api/wilayah/pinjaman")
def wilayah_ajukan_pinjaman(d: inti.PinjamanIn, request: Request):
    """Admin wilayah (pemegang kas) mengajukan pinjaman ke Pusat saat kas wilayah tidak cukup menutup beban."""
    return inti._ajukan_pinjaman(_lokasi_wilayah(request)["kode"], d, request)


@router.post("/api/wilayah/pinjaman/{pid}/batal")
def wilayah_batal_pinjaman(pid: int, request: Request):
    return inti._batal_pinjaman(_lokasi_wilayah(request)["kode"], pid, request)


@router.get("/api/wilayah/kas/setoran/{sid}/bukti")
def wilayah_kas_lihat_bukti(sid: int, request: Request):
    return inti.kas_wilayah_lihat_bukti(sid, request)


# --- Admin wilayah (pemegang kas) mencatat pembayaran tunai yang ia terima ---

@router.get("/api/wilayah/pelanggan/{username}/tagihan")
def wilayah_tagihan_pelanggan(username: str, request: Request):
    """Tagihan belum lunas pelanggan ini (terlama dulu) + pembayaran yang dicatat akun ini hari ini (bisa dibatalkan)."""
    kode = _lokasi_wilayah(request)["kode"]
    hari = datetime.now().strftime("%Y-%m-%d")
    with inti.db() as conn:
        p = _pelanggan_wilayah(conn, username, kode)
        belum = [dict(r) for r in conn.execute("SELECT id, periode, jumlah, jatuh_tempo FROM tagihan WHERE username = ? "
                                               "AND status = 'belum' ORDER BY periode", (p["username"],))]
        hari_ini = [dict(r) for r in conn.execute(
            "SELECT id, periode, jumlah, tgl_bayar FROM tagihan WHERE username = ? AND status = 'lunas' AND lunas_oleh = ? "
            "AND uang_di = 'wilayah' AND substr(lunas_pada, 1, 10) = ? ORDER BY periode", (p["username"], request.state.user, hari))]
    return {"username": p["username"], "nama": p["nama"], "belum": belum, "dicatat_hari_ini": hari_ini}


class BayarWilayahIn(BaseModel):
    tagihan_ids: list[int]
    tanggal: Optional[str] = None       # tanggal uang diterima; kosong = hari ini (maks. 7 hari lalu)


def _buka_isolir_segera() -> None:
    """Buka isolir pelanggan yang sudah lunas tanpa menunggu siklus pemantauan berikutnya."""
    try:
        sekarang = datetime.now()
        inti._isolir_buka_yang_lunas(inti._batas_menunggak(sekarang), sekarang)
    except Exception as e:
        inti.logger.warning(f"Buka isolir setelah bayar di wilayah gagal: {e}")


@router.post("/api/wilayah/tagihan/bayar")
def wilayah_terima_bayar(d: BayarWilayahIn, request: Request):
    lok = _lokasi_wilayah(request)
    kode = lok["kode"]
    inti._boleh_lokasi_kas(request, kode)
    hari = datetime.now().strftime("%Y-%m-%d")
    tanggal = d.tanggal or hari
    inti._cek_tanggal_lalu(tanggal, "Tanggal bayar")
    if tanggal > hari:
        raise HTTPException(status_code=400, detail="Tanggal bayar tidak boleh di masa depan.")
    if tanggal < (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d"):
        raise HTTPException(status_code=400, detail="Pembayaran lebih dari 7 hari lalu dicatat oleh Pusat.")
    ids = sorted(set(d.tagihan_ids))
    if not ids or len(ids) > 24:
        raise HTTPException(status_code=400, detail="Pilih tagihan yang dibayar.")
    oleh, sekarang = request.state.user, inti._sekarang_str()
    with inti.db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(f"SELECT t.id, t.username, t.periode, t.jumlah, t.status, p.nama, COALESCE(p.lokasi, 1) AS lokasi "
                            f"FROM tagihan t JOIN pelanggan p ON p.username = t.username "
                            f"WHERE t.id IN ({','.join('?' * len(ids))})", ids).fetchall()
        if len(rows) != len(ids) or any(r["lokasi"] != kode for r in rows):
            raise HTTPException(status_code=404, detail="Tagihan tidak ditemukan di wilayah Anda.")
        if len({r["username"] for r in rows}) != 1:
            raise HTTPException(status_code=400, detail="Catat pembayaran satu pelanggan sekali simpan.")
        if any(r["status"] != "belum" for r in rows):
            raise HTTPException(status_code=409, detail="Sebagian tagihan sudah lunas. Muat ulang halaman.")
        inti._wajib_buku_terbuka(conn, tanggal)
        for r in rows:
            conn.execute("UPDATE tagihan SET status='lunas', tgl_bayar=?, metode_bayar='tunai', lunas_oleh=?, lunas_pada=?, "
                         "lokasi_kas=?, uang_di='wilayah' WHERE id=? AND status='belum'", (tanggal, oleh, sekarang, kode, r["id"]))
        terisolir = conn.execute("SELECT 1 FROM isolir WHERE username = ?", (rows[0]["username"],)).fetchone() \
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'isolir'").fetchone() else None
        conn.commit()
    total = sum(r["jumlah"] for r in rows)
    bulan = ", ".join(inti._nama_periode(r["periode"]) for r in rows)
    inti.catat_aktivitas(oleh, "tagihan_lunas", f"{rows[0]['username']} {bulan} {inti._rp(total)} · tunai diterima admin "
                         f"wilayah {lok['nama']} ({tanggal})")
    inti._kabar_owner(f"💵 <b>Bayar tunai di wilayah</b>\n\nWilayah: <b>{inti._esc(lok['nama'])}</b> (dicatat {inti._esc(oleh)})\n"
                      f"Pelanggan: {inti._esc(rows[0]['nama'] or rows[0]['username'])}\nTagihan: {inti._esc(bulan)}\n"
                      f"Jumlah: <b>{inti._rp(total)}</b> (uang dipegang admin wilayah, masuk wajib setor)")
    if terisolir:
        threading.Thread(target=_buka_isolir_segera, daemon=True).start()
    return {"ok": True, "jumlah": total, "n": len(rows), "buka_isolir": bool(terisolir)}


class BatalBayarWilayahIn(BaseModel):
    alasan: str


@router.post("/api/wilayah/tagihan/{tid}/batal-bayar")
def wilayah_batal_bayar(tid: int, d: BatalBayarWilayahIn, request: Request):
    """Betulkan salah catat: hanya pembayaran tunai yang dicatat akun ini HARI INI. Selebihnya lewat Pusat."""
    lok = _lokasi_wilayah(request)
    inti._boleh_lokasi_kas(request, lok["kode"])
    alasan = " ".join(d.alasan.split())[:150]
    if len(alasan) < 3:
        raise HTTPException(status_code=400, detail="Tuliskan alasan pembatalan.")
    hari = datetime.now().strftime("%Y-%m-%d")
    with inti.db() as conn:
        t = conn.execute("SELECT * FROM tagihan WHERE id = ?", (tid,)).fetchone()
        if (not t or t["status"] != "lunas" or t["lunas_oleh"] != request.state.user or t["uang_di"] != "wilayah"
                or (t["lunas_pada"] or "")[:10] != hari or t["lokasi_kas"] != lok["kode"]):
            raise HTTPException(status_code=403, detail="Hanya pembayaran yang Anda catat hari ini yang bisa dibatalkan. "
                                                        "Selebihnya hubungi Pusat.")
        inti._wajib_buku_terbuka(conn, t["tgl_bayar"])
        conn.execute("UPDATE tagihan SET status='belum', tgl_bayar=NULL, metode_bayar=NULL, lunas_oleh=NULL, lunas_pada=NULL, "
                     "lokasi_kas=NULL, uang_di=NULL WHERE id=? AND status='lunas'", (tid,))
        conn.commit()
    inti.catat_aktivitas(request.state.user, "tagihan_batal_lunas", f"{t['username']} {t['periode']} {inti._rp(t['jumlah'])} · "
                         f"bayar tunai di wilayah {lok['nama']} dibatalkan: {alasan}")
    inti._kabar_owner(f"↩️ Pembayaran tunai {inti._esc(t['username'])} {inti._esc(inti._nama_periode(t['periode']))} "
                      f"{inti._rp(t['jumlah'])} di wilayah {inti._esc(lok['nama'])} dibatalkan oleh {inti._esc(request.state.user)}: "
                      f"{inti._esc(alasan)}")
    return {"ok": True}
