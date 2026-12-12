"""Laporan pemakaian bandwidth pelanggan untuk bahan negosiasi tagihan bandwidth ISP induk.

Cara mengukur (standar penagihan bandwidth "95th percentile"):
- Diukur di JALUR KE OLT (interface server PPPoE, mis. "SFP OLT"), bukan di WAN: semua trafik pelanggan pasti lewat
  sini, WAN mana pun yang sedang dipakai (Metro atau cadangan MyRep). Pengaturan BW_IF mengganti interface-nya.
- Tiap 5 menit counter byte interface itu (rx-byte/tx-byte) dibaca. Selisihnya dibagi lama jeda = RATA-RATA Mbps
  selama 5 menit itu. Lebih jujur daripada sampel sesaat: spike beberapa detik tidak menggelembungkan angka, tapi
  tetap ikut terhitung di rata-ratanya.
- Arah: di jalur ke OLT tx router = unduh pelanggan. Bila yang diukur ternyata interface WAN (default route), arahnya
  dibalik otomatis (rx = unduh).
- Laporan per bulan: rata-rata & P95 di JAM PADAT (pengaturan BW_JAM_PADAT, mis. 19-23), P95 seharian, puncak
  5 menit (beserta waktunya), total kuota (GB), dan cakupan data. P95 = 95% waktu pemakaian di bawah angka ini;
  5% sisanya (spike) dibuang — dasar yang wajar untuk membayar "sesuai pemakaian", bukan sesuai spike sesaat.
- Lebih dari satu interface: dijumlah, bagian tiap interface disimpan (tabel bw_wan_iface). Interface yang dipakai
  tercatat di tiap baris (kolom iface), jadi laporan bisa menunjukkan bila satu bulan berisi data dari sumber berbeda.
Data disimpan 400 hari di isp_history.db (tabel bw_wan, bw_wan_iface).
"""
import asyncio
import calendar
import math
import re
import time
from datetime import datetime, timedelta
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response

from indeso import inti

router = APIRouter()

_JEDA_DETIK = 300
_SIMPAN_HARI = 400
_terakhir: dict = {}            # iface -> (monotonic, rx_byte, tx_byte)
_deteksi: dict = {"iface": [], "pada": 0.0}     # hasil deteksi WAN otomatis, disimpan 1 jam (tabel route tidak dibaca tiap 5 menit)
_status: dict = {"ok": None, "pesan": "Belum mengukur sejak INDESO menyala.", "pada": None}
# Pengaman data tagihan: kejadian 10–12 Des, pengaturan menunjuk port WAN lama yang sudah mati -> 2 hari tercatat
# 0 Mbps tanpa ada yang tahu. Kondisi yang membuat data tidak masuk akal dikabarkan ke Telegram, sekali per kejadian.
_NOL_BERUNTUN = 6               # 30 menit berturut-turut unduh ~0
_TERBALIK_BERUNTUN = 12         # 1 jam berturut-turut unggah > unduh (arah kemungkinan tertukar)
_jaga: dict = {"nol": 0, "terbalik": 0, "kabar": set()}


def _kabar_sekali(kunci: str, pesan: str) -> None:
    if kunci not in _jaga["kabar"]:
        _jaga["kabar"].add(kunci)
        inti.send_telegram_message(pesan)
        inti.logger.warning(pesan.replace("<b>", "").replace("</b>", "").split("\n")[0])


def _pulih(kunci: str) -> None:
    _jaga["kabar"].discard(kunci)


def _periksa_wajar(baris: dict, mati: list) -> None:
    """Data yang tidak masuk akal untuk tagihan: interface tidak running, unduh 0 terus, arah tertukar."""
    if mati:
        _kabar_sekali("mati", f"⚠️ <b>Pencatatan bandwidth: interface {inti._esc(', '.join(mati))} tidak hidup</b>\n"
                              f"Data yang tercatat 0 Mbps. Bila memang bukan gangguan, periksa Pengaturan → Interface "
                              f"pengukuran bandwidth.")
    else:
        _pulih("mati")
    _jaga["nol"] = _jaga["nol"] + 1 if baris["unduh_mbps"] < 0.05 else 0
    if _jaga["nol"] >= _NOL_BERUNTUN:
        _kabar_sekali("nol", f"⚠️ <b>Pencatatan bandwidth: unduh 0 Mbps selama {_NOL_BERUNTUN * 5} menit</b>\n"
                             f"Diukur di {inti._esc(baris['iface'])}. Bila pelanggan sedang online, interface yang "
                             f"diukur salah: periksa Pengaturan → Interface pengukuran bandwidth.")
    elif _jaga["nol"] == 0:
        _pulih("nol")
    terbalik = baris["unggah_mbps"] > baris["unduh_mbps"] and baris["unggah_mbps"] >= 1
    _jaga["terbalik"] = _jaga["terbalik"] + 1 if terbalik else 0
    if _jaga["terbalik"] >= _TERBALIK_BERUNTUN:
        _kabar_sekali("terbalik", f"⚠️ <b>Pencatatan bandwidth: unggah lebih besar dari unduh selama 1 jam</b>\n"
                                  f"Diukur di {inti._esc(baris['iface'])}. Arah unduh/unggah kemungkinan tertukar "
                                  f"(interface WAN dikira jalur ke OLT atau sebaliknya).")
    elif _jaga["terbalik"] == 0:
        _pulih("terbalik")


@inti._skema_sekali
def _skema_bw(conn) -> None:
    conn.execute("""CREATE TABLE IF NOT EXISTS bw_wan (ts TEXT PRIMARY KEY, detik INTEGER NOT NULL,
        unduh_mbps REAL NOT NULL, unggah_mbps REAL NOT NULL, iface TEXT)""")
    conn.execute("""CREATE TABLE IF NOT EXISTS bw_wan_iface (ts TEXT NOT NULL, iface TEXT NOT NULL,
        unduh_mbps REAL NOT NULL, unggah_mbps REAL NOT NULL, PRIMARY KEY (ts, iface))""")


def _jam_padat() -> list[int]:
    """'19-23' -> [19, 20, 21, 22] (jam akhir tidak termasuk); boleh lewat tengah malam, mis. '22-2'."""
    m = re.fullmatch(r"\s*(\d{1,2})\s*-\s*(\d{1,2})\s*", str(inti.CONFIG.get("BW_JAM_PADAT") or "19-23"))
    a, b = (int(m.group(1)) % 24, int(m.group(2)) % 24) if m else (19, 23)
    jam, j = [], a
    while j != b and len(jam) < 24:
        jam.append(j)
        j = (j + 1) % 24
    return jam or [19, 20, 21, 22]


def _iface_ukur(api) -> list[str]:
    """Interface yang diukur: pengaturan BW_IF, atau jalur pelanggan (UPSTREAM_TRAFIK_IF / interface server PPPoE)."""
    pilihan = str(inti.CONFIG.get("BW_IF") or "").strip()
    if pilihan:
        return [x for x in re.split(r"\s*,\s*", pilihan) if x]
    return list(inti._interface_pelanggan(api))


def _wan(api) -> set:
    """Interface WAN (untuk menentukan arah unduh), disimpan 1 jam supaya tabel route tidak dibaca tiap 5 menit."""
    if _deteksi["pada"] and time.monotonic() - _deteksi["pada"] < 3600:
        return set(_deteksi["iface"])
    try:
        wan = inti._semua_wan(api)
    except Exception:
        wan = []
    _deteksi.update(iface=wan, pada=time.monotonic())
    return set(wan)


def _catat_status(ok: bool, pesan: str) -> None:
    """Status pengukuran terakhir (tampil di laporan). Galat yang sama tidak ditulis ulang ke log tiap 5 menit."""
    if not ok and (_status["ok"] is not False or _status["pesan"] != pesan):
        inti.logger.warning(f"Laporan bandwidth: {pesan}")
    _status.update(ok=ok, pesan=pesan, pada=datetime.now().isoformat(timespec="seconds"))


def ukur_bw(sekarang: Optional[datetime] = None, mono: Optional[float] = None) -> Optional[dict]:
    """Baca counter interface yang diukur sekali. Menyimpan satu baris rata-rata sejak pembacaan sebelumnya (pembacaan
    pertama hanya menjadi patokan). Counter yang mundur (MikroTik restart) atau jeda yang tidak wajar dilewati. Dengan
    beberapa interface, baris hanya disimpan bila SEMUANYA terbaca (supaya total tidak kurang). Waktu baris = AWAL jeda 5 menit itu, jadi
    19:00–19:05 masuk jam 19 (jam padat), bukan 18:55–19:00."""
    sekarang, mono = sekarang or datetime.now(), time.monotonic() if mono is None else mono
    try:
        pool = inti._mikrotik_pool()
        try:
            api = pool.get_api()
            ifaces = _iface_ukur(api)
            wan = _wan(api) if ifaces else set()
            res = api.get_resource("/interface")
            baca, mati, tanpa_counter = {}, [], []
            for nama in ifaces:
                rows = res.get(name=nama)
                if not rows:
                    continue
                if rows[0].get("rx-byte") is None or rows[0].get("tx-byte") is None:
                    tanpa_counter.append(nama)          # tanpa counter = jangan dianggap 0 (data palsu)
                    continue
                if str(rows[0].get("running", "true")).lower() not in ("true", "yes"):
                    mati.append(nama)
                rx, tx = int(rows[0]["rx-byte"]), int(rows[0]["tx-byte"])
                baca[nama] = (rx, tx) if nama in wan else (tx, rx)           # (unduh, unggah) pelanggan
        finally:
            try:
                pool.disconnect()
            except Exception:
                pass
    except Exception as e:
        _catat_status(False, f"MikroTik pusat tidak bisa dibaca ({str(e)[:120]})")
        return None
    if not ifaces:
        _catat_status(False, "Interface jalur ke OLT tidak terdeteksi (server PPPoE tidak terbaca). Isi Pengaturan → "
                             "Interface pengukuran bandwidth (mis. SFP OLT).")
        return None
    if tanpa_counter:
        _catat_status(False, f"Interface {', '.join(tanpa_counter)} tidak memberi counter byte (rx-byte/tx-byte); "
                             f"tidak dicatat.")
        return None
    hilang = [n for n in ifaces if n not in baca]
    if hilang:
        _catat_status(False, f"Interface {', '.join(hilang)} tidak ada di MikroTik. Periksa Pengaturan → Interface "
                             f"pengukuran bandwidth.")
        return None
    rx = tx = 0.0
    jeda, per_iface = [], {}
    for nama, (r, t) in baca.items():
        lama = _terakhir.get(nama)
        _terakhir[nama] = (mono, r, t)
        if not lama:
            continue
        detik = mono - lama[0]
        if detik < 60 or detik > 3 * _JEDA_DETIK or r < lama[1] or t < lama[2]:
            continue                                  # terlalu dekat / terputus lama / counter reset
        un, ug = (r - lama[1]) * 8 / detik / 1e6, (t - lama[2]) * 8 / detik / 1e6
        rx += un
        tx += ug
        per_iface[nama] = (round(un, 2), round(ug, 2))
        jeda.append(detik)
    if len(jeda) != len(baca):
        _catat_status(True, f"Patokan counter {', '.join(baca)} diambil; angka pertama tersimpan 5 menit lagi.")
        return None
    detik_pakai = sum(jeda) / len(jeda)
    awal = sekarang - timedelta(seconds=detik_pakai)
    baris = {"ts": awal.isoformat(timespec="seconds"), "detik": int(round(detik_pakai)),
             "unduh_mbps": round(rx, 2), "unggah_mbps": round(tx, 2), "iface": ",".join(baca)}
    with inti.db("riwayat", polos=True) as conn:
        _skema_bw(conn)
        conn.execute("INSERT OR REPLACE INTO bw_wan (ts, detik, unduh_mbps, unggah_mbps, iface) VALUES (?,?,?,?,?)",
                     tuple(baris.values()))
        if len(per_iface) > 1:
            conn.executemany("INSERT OR REPLACE INTO bw_wan_iface (ts, iface, unduh_mbps, unggah_mbps) VALUES (?,?,?,?)",
                             [(baris["ts"], i, u, g) for i, (u, g) in per_iface.items()])
        batas = (sekarang - timedelta(days=_SIMPAN_HARI)).isoformat(timespec="seconds")
        conn.execute("DELETE FROM bw_wan WHERE ts < ?", (batas,))
        conn.execute("DELETE FROM bw_wan_iface WHERE ts < ?", (batas,))
        conn.commit()
    _catat_status(True, f"Terakhir tercatat: unduh {baris['unduh_mbps']} Mbps, unggah {baris['unggah_mbps']} Mbps "
                        f"({baris['iface']})." + (f" Interface {', '.join(mati)} tidak hidup." if mati else ""))
    try:
        _periksa_wajar(baris, mati)
    except Exception as e:
        inti.logger.warning(f"Pemeriksaan kewajaran bandwidth gagal: {e}")
    return baris


async def bw_loop():
    await asyncio.sleep(45)
    while True:
        try:
            if inti.CONFIG.get("BW_PANTAU", "ya") == "ya":
                await asyncio.to_thread(ukur_bw)
        except Exception as e:
            _catat_status(False, f"gagal mencatat ({str(e)[:120]})")
        await asyncio.sleep(_JEDA_DETIK)


def _p95(xs: list) -> Optional[float]:
    """Persentil ke-95 (nearest-rank): nilai ke-⌈0,95·n⌉ dari yang terkecil. 5% sampel tertinggi (spike) dibuang."""
    if not xs:
        return None
    xs = sorted(xs)
    return round(xs[max(0, math.ceil(len(xs) * 0.95) - 1)], 1)


def _rata(xs: list) -> Optional[float]:
    return round(sum(xs) / len(xs), 1) if xs else None


def _laporan(rows: list, periode: str, jam: list[int], sekarang: Optional[datetime] = None) -> dict:
    """rows: (ts, detik, unduh, unggah). Ringkasan bulan + per hari + profil per jam."""
    sekarang = sekarang or datetime.now()
    tahun, bulan = map(int, periode.split("-"))
    n_hari = calendar.monthrange(tahun, bulan)[1]
    awal = datetime(tahun, bulan, 1)
    akhir = min(sekarang, awal + timedelta(days=n_hari))
    harap = max(1, int((akhir - awal).total_seconds() // _JEDA_DETIK)) if akhir > awal else 1
    padat = [r for r in rows if int(r[0][11:13]) in jam]
    un, un_padat, up_padat = [r[2] for r in rows], [r[2] for r in padat], [r[3] for r in padat]
    puncak = max(rows, key=lambda r: r[2]) if rows else None
    gb = lambda rs, i: round(sum(r[i] * r[1] for r in rs) / 8 / 1000, 1)       # Mbps x detik -> GB
    ringkas = {
        "sampel": len(rows), "cakupan_persen": min(100, round(len(rows) * 100 / harap)),
        "rata_padat": _rata(un_padat), "p95_padat": _p95(un_padat), "rata_24jam": _rata(un), "p95_24jam": _p95(un),
        "puncak": round(puncak[2], 1) if puncak else None, "puncak_waktu": puncak[0] if puncak else None,
        "unggah_rata_padat": _rata(up_padat), "unggah_p95_padat": _p95(up_padat),
        "kuota_unduh_gb": gb(rows, 2), "kuota_unggah_gb": gb(rows, 3),
    }
    if un_padat and ringkas["p95_padat"]:
        ringkas["persen_waktu_di_atas_p95"] = round(sum(1 for x in un_padat if x > ringkas["p95_padat"]) * 100 / len(un_padat), 1)
    harian: dict = {}
    for r in rows:
        harian.setdefault(r[0][:10], []).append(r)
    hari = []
    for tgl in sorted(harian):
        rs = harian[tgl]
        pd = [r[2] for r in rs if int(r[0][11:13]) in jam]
        pk = max(rs, key=lambda r: r[2])
        hari.append({"tanggal": tgl, "sampel": len(rs), "rata_padat": _rata(pd), "p95_padat": _p95(pd),
                     "puncak": round(pk[2], 1), "puncak_jam": pk[0][11:16], "rata_24jam": _rata([r[2] for r in rs]),
                     "kuota_gb": gb(rs, 2)})
    per_jam: dict = {}
    for r in rows:
        per_jam.setdefault(int(r[0][11:13]), []).append(r[2])
    return {"periode": periode, "jam_padat": jam, "ringkas": ringkas, "harian": hari,
            "per_jam": [_rata(per_jam.get(j, [])) for j in range(24)]}


def _per_wan(periode: str, jam: list[int]) -> list[dict]:
    """Ringkasan per interface (hanya bila lebih dari satu interface diukur): jam padat rata/P95, kuota, porsi."""
    tahun, bulan = map(int, periode.split("-"))
    awal = f"{periode}-01T00:00:00"
    akhir = (datetime(tahun, bulan, 1) + timedelta(days=calendar.monthrange(tahun, bulan)[1])).isoformat(timespec="seconds")
    with inti.db("riwayat", polos=True) as conn:
        _skema_bw(conn)
        rows = conn.execute("SELECT i.ts, b.detik, i.iface, i.unduh_mbps, i.unggah_mbps FROM bw_wan_iface i "
                            "JOIN bw_wan b ON b.ts = i.ts WHERE i.ts >= ? AND i.ts < ? ORDER BY i.ts",
                            (awal, akhir)).fetchall()
    per: dict = {}
    for ts, detik, iface, un, ug in rows:
        per.setdefault(iface, []).append((ts, detik, un, ug))
    total_gb = sum(r[1] * r[2] for rs in per.values() for r in rs) / 8 / 1000 or 0
    hasil = []
    for iface, rs in per.items():
        padat = [r[2] for r in rs if int(r[0][11:13]) in jam]
        gb = sum(r[1] * r[2] for r in rs) / 8 / 1000
        hasil.append({"iface": iface, "rata_padat": _rata(padat), "p95_padat": _p95(padat),
                      "puncak": round(max(r[2] for r in rs), 1), "kuota_unduh_gb": round(gb, 1),
                      "kuota_unggah_gb": round(sum(r[1] * r[3] for r in rs) / 8 / 1000, 1),
                      "porsi_persen": round(gb * 100 / total_gb) if total_gb else None})
    return sorted(hasil, key=lambda x: -x["kuota_unduh_gb"])


def _sumber(periode: str) -> list[dict]:
    """Interface asal data per baris dalam periode ini. Lebih dari satu = bulan ini berisi data dari sumber berbeda
    (mis. dulu WAN, sekarang jalur ke OLT): angkanya tidak setara, laporan memberi peringatan."""
    tahun, bulan = map(int, periode.split("-"))
    awal = f"{periode}-01T00:00:00"
    akhir = (datetime(tahun, bulan, 1) + timedelta(days=calendar.monthrange(tahun, bulan)[1])).isoformat(timespec="seconds")
    with inti.db("riwayat", polos=True) as conn:
        _skema_bw(conn)
        rows = conn.execute("SELECT COALESCE(iface, ''), COUNT(*), MIN(ts), MAX(ts) FROM bw_wan WHERE ts >= ? AND ts < ? "
                            "GROUP BY COALESCE(iface, '') ORDER BY MIN(ts)", (awal, akhir)).fetchall()
    return [{"iface": r[0] or "?", "sampel": r[1], "dari": r[2], "sampai": r[3]} for r in rows]


def _ambil(periode: str) -> list:
    tahun, bulan = map(int, periode.split("-"))
    awal = f"{periode}-01T00:00:00"
    akhir = (datetime(tahun, bulan, 1) + timedelta(days=calendar.monthrange(tahun, bulan)[1])).isoformat(timespec="seconds")
    with inti.db("riwayat", polos=True) as conn:
        _skema_bw(conn)
        return [tuple(r) for r in conn.execute("SELECT ts, detik, unduh_mbps, unggah_mbps FROM bw_wan WHERE ts >= ? AND ts < ? "
                                               "ORDER BY ts", (awal, akhir))]


def _cek_periode(periode: Optional[str]) -> str:
    periode = periode or datetime.now().strftime("%Y-%m")
    if not inti._periode_valid(periode):
        raise HTTPException(status_code=400, detail="Format periode harus YYYY-MM.")
    return periode


@router.get("/api/bandwidth")
def bw_laporan(request: Request, periode: Optional[str] = None):
    inti._wajib_owner(request, "Laporan bandwidth hanya untuk owner.")
    periode = _cek_periode(periode)
    lap = _laporan(_ambil(periode), periode, _jam_padat())
    lap["per_wan"] = _per_wan(periode, _jam_padat())
    lap["sumber"] = _sumber(periode)
    lap["pantau"] = inti.CONFIG.get("BW_PANTAU", "ya") == "ya"
    terakhir = lap["sumber"][-1]["iface"] if lap["sumber"] else None
    lap["wan"] = (str(inti.CONFIG.get("BW_IF") or "").strip()
                  or ("otomatis: jalur ke OLT" + (f" ({terakhir})" if terakhir else " (interface server PPPoE)")))
    lap["kapasitas_mbps"] = inti.CONFIG.get("UPSTREAM_KAPASITAS_MBPS") or None
    lap["status"] = dict(_status)
    return lap


@router.get("/api/bandwidth/ekspor")
def bw_ekspor(request: Request, periode: Optional[str] = None):
    inti._wajib_owner(request, "Laporan bandwidth hanya untuk owner.")
    periode = _cek_periode(periode)
    jam = _jam_padat()
    lap = _laporan(_ambil(periode), periode, jam)
    r = lap["ringkas"]
    teks_jam = f"{jam[0]:02d}:00–{(jam[-1] + 1) % 24:02d}:00"
    f = lambda x: "" if x is None else x
    baris = [[f"Laporan pemakaian bandwidth pelanggan · {inti._nama_periode(periode)}"],
             [f"Diukur tiap 5 menit dari counter interface jalur ke OLT MikroTik (rata-rata per 5 menit). Jam padat "
              f"{teks_jam}."]] + [[f"Sumber data: {x['iface']} ({x['sampel']} sampel, {x['dari'][:16]} s.d. "
                                   f"{x['sampai'][:16]})"] for x in _sumber(periode)] + [
             [],
             ["Ringkasan", "Mbps / GB"],
             ["Rata-rata unduh jam padat (Mbps)", f(r["rata_padat"])],
             ["P95 unduh jam padat (Mbps)", f(r["p95_padat"])],
             ["Rata-rata unduh 24 jam (Mbps)", f(r["rata_24jam"])],
             ["P95 unduh 24 jam (Mbps)", f(r["p95_24jam"])],
             ["Puncak 5 menit (Mbps)", f(r["puncak"])],
             ["Waktu puncak", f(r["puncak_waktu"])],
             ["Rata-rata unggah jam padat (Mbps)", f(r["unggah_rata_padat"])],
             ["Kuota unduh (GB)", r["kuota_unduh_gb"]],
             ["Kuota unggah (GB)", r["kuota_unggah_gb"]],
             ["Cakupan data (%)", r["cakupan_persen"]],
             []]
    tebal = {0, next(i for i, b in enumerate(baris) if b[:1] == ["Ringkasan"])}
    per_wan = _per_wan(periode, jam)
    if per_wan:
        tebal.add(len(baris))
        baris.append(["Per interface", "Rata jam padat", "P95 jam padat", "Puncak", "Kuota unduh (GB)", "Porsi (%)"])
        for w in per_wan:
            baris.append([w["iface"], f(w["rata_padat"]), f(w["p95_padat"]), w["puncak"], w["kuota_unduh_gb"],
                          f(w["porsi_persen"])])
        baris.append([])
    baris += [
             ["Tanggal", "Rata jam padat", "P95 jam padat", "Puncak", "Jam puncak", "Rata 24 jam", "Kuota unduh (GB)",
              "Jumlah sampel"]]
    awal_tabel = len(baris) - 1
    tebal.add(awal_tabel)
    for h in lap["harian"]:
        baris.append([h["tanggal"], f(h["rata_padat"]), f(h["p95_padat"]), h["puncak"], h["puncak_jam"], f(h["rata_24jam"]),
                      h["kuota_gb"], h["sampel"]])
    inti.catat_aktivitas(inti._oleh(request), "ekspor", f"Excel laporan bandwidth {periode}")
    isi = inti._xlsx(baris, [34, 15, 15, 10, 11, 12, 16, 14], tebal)
    return Response(isi, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="bandwidth-{periode}.xlsx"'})
