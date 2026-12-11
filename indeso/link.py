"""Alert Telegram gangguan singkat yang tidak tertangkap alert putus pelanggan.

Alert putus pelanggan menunggu PUTUS_TUNGGU_MENIT supaya putus sesaat tidak berisik. Akibatnya gangguan singkat tapi
berbahaya lolos: port SFP ke OLT turun-naik 1 detik memutus SEMUA PPPoE, pelanggan login ulang dalam semenit, tidak
ada yang dikabarkan. Modul ini membaca MikroTik tiap 30 detik (ringan: daftar interface + jumlah PPPoE aktif):

1. Link port fisik (ethernet/SFP) turun-naik: counter `link-downs` bertambah. Dikabarkan paling sering sekali per
   10 menit per port; kejadian di sela jeda itu dijumlahkan ke pesan berikutnya. Port yang masih mati dikabarkan
   hidup lagi beserta lamanya. Port yang memang tidak dipakai (tidak pernah running) tidak dikabarkan.
2. Jumlah PPPoE aktif turun mendadak: turun minimal PPPOE_TURUN_MIN sesi dan 30% dari jumlah tertinggi 3 menit
   terakhir. Dikabarkan sekali, lalu kabar pulih saat jumlahnya kembali ≥90% (dengan titik terendahnya).

Counter yang mundur (MikroTik restart) hanya menjadi patokan baru. MikroTik yang tidak terbaca dilewati: datanya tidak
dipakai untuk menyimpulkan apa pun.
"""
import asyncio
import math
import time
from datetime import datetime, timedelta
from typing import Optional

from indeso import inti

_JEDA_DETIK = 30
_JEDA_KABAR_PORT = timedelta(minutes=10)
_JENDELA_PATOKAN = 180          # detik: patokan jumlah PPPoE = tertinggi dalam 3 menit terakhir
_LUPA_TURUN = timedelta(hours=2)

_port: dict = {}                # (lokasi, nama) -> status port
_pppoe: dict = {}               # lokasi -> {"riwayat": [(mono, n)], "turun": None | dict}


def _ya(v) -> bool:
    return str(v).lower() in ("true", "yes")


def _nama_lokasi(lokasi: int) -> str:
    try:
        r = inti._mt_lokasi(lokasi)
    except Exception:
        r = None
    return (r["nama"] if r and r["nama"] else None) or ("Pusat" if lokasi == 1 else f"Lokasi {lokasi}")


def _baca(lokasi: int) -> Optional[tuple[list, int]]:
    """(port fisik [(nama, link_downs, running)], jumlah PPPoE aktif), atau None bila MikroTik tidak terbaca."""
    try:
        pool = inti._pool(lokasi)
        try:
            api = pool.get_api()
            rows = api.get_resource("/interface").get()
            n = len(api.get_resource("/ppp/active").get())
        finally:
            try:
                pool.disconnect()
            except Exception:
                pass
    except Exception as e:
        inti.logger.warning(f"Pantau link lokasi {lokasi}: MikroTik tidak terbaca ({str(e)[:120]})")
        return None
    port = []
    for r in rows:
        if r.get("type") != "ether" or _ya(r.get("disabled")) or r.get("link-downs") is None:
            continue
        try:
            port.append((r.get("name") or "", int(r.get("link-downs")), _ya(r.get("running"))))
        except (TypeError, ValueError):
            continue
    return port, n


def _durasi(d: timedelta) -> str:
    s = int(d.total_seconds())
    if s < 60:
        return f"{s} detik"
    if s < 3600:
        return f"{s // 60} menit"
    return f"{s // 3600} jam {s % 3600 // 60} menit"


def _proses_port(lokasi: int, port: list, n_pppoe: int, sekarang: datetime) -> list[str]:
    pesan, lok = [], inti._esc(_nama_lokasi(lokasi))
    for nama, downs, jalan in port:
        k = (lokasi, nama)
        st = _port.get(k)
        if st is None or downs < st["downs"]:
            # Pertama kali dibaca, atau counter mundur (MikroTik restart): jadikan patokan.
            _port[k] = {"downs": downs, "jalan": jalan, "pernah_jalan": jalan, "tertunda": 0, "kabar": None,
                        "mati_sejak": None if jalan else (sekarang if st else None), "mati_dikabari": False}
            continue
        tambah = downs - st["downs"]
        st["downs"] = downs
        st["pernah_jalan"] = st["pernah_jalan"] or jalan or tambah > 0
        if tambah:
            st["tertunda"] += tambah
        if not jalan and st["jalan"] and st["mati_sejak"] is None:
            st["mati_sejak"] = sekarang
        if st["tertunda"] and (st["kabar"] is None or sekarang - st["kabar"] >= _JEDA_KABAR_PORT):
            jeda = "" if st["kabar"] is None else f" sejak kabar terakhir ({st['kabar'].strftime('%H:%M')})"
            keadaan = "✅ sudah hidup lagi" if jalan else "❌ <b>masih MATI</b>"
            pesan.append(f"🔌 <b>Link {inti._esc(nama)} turun-naik {st['tertunda']}×</b>{jeda}\n"
                         f"MikroTik {lok} · {sekarang.strftime('%H:%M:%S')}\nSekarang: {keadaan} · PPPoE aktif {n_pppoe}\n"
                         f"Total sejak MikroTik menyala: {downs}× · cek kabel/SFP/patch cord port ini.")
            st.update(tertunda=0, kabar=sekarang)
            if not jalan:
                st["mati_dikabari"] = True
        if jalan and st["mati_sejak"] is not None:
            if st["mati_dikabari"]:
                pesan.append(f"✅ <b>Link {inti._esc(nama)} hidup lagi</b> (MikroTik {lok})\n"
                             f"Mati ±{_durasi(sekarang - st['mati_sejak'])} · PPPoE aktif {n_pppoe}")
            st.update(mati_sejak=None, mati_dikabari=False)
        st["jalan"] = jalan
    return pesan


def _proses_pppoe(lokasi: int, n: int, sekarang: datetime, mono: float, flap: bool) -> list[str]:
    s = _pppoe.setdefault(lokasi, {"riwayat": [], "turun": None})
    s["riwayat"] = [(t, x) for t, x in s["riwayat"] if mono - t <= _JENDELA_PATOKAN]
    patokan = max((x for _, x in s["riwayat"]), default=None)
    s["riwayat"].append((mono, n))
    lok, pesan, t = inti._esc(_nama_lokasi(lokasi)), [], s["turun"]
    if t:
        t["min"] = min(t["min"], n)
        if n >= math.ceil(t["dari"] * 0.9):
            pesan.append(f"📈 <b>PPPoE pulih</b> (MikroTik {lok}): {n} aktif dari {t['dari']} sebelum gangguan\n"
                         f"Titik terendah {t['min']} · turun {t['pada'].strftime('%H:%M:%S')}, pulih ±"
                         f"{_durasi(sekarang - t['pada'])}")
            s["turun"] = None
        elif sekarang - t["pada"] >= _LUPA_TURUN:
            s["turun"] = None           # jumlah normal sudah berubah; alert putus pelanggan yang mengurus sisanya
        return pesan
    if patokan is None:
        return pesan
    turun = patokan - n
    if turun >= max(int(inti.CONFIG.get("PPPOE_TURUN_MIN", 5)), math.ceil(patokan * 0.3)):
        s["turun"] = {"dari": patokan, "pada": sekarang, "min": n}
        sebab = ("Bersamaan dengan link port turun-naik (lihat pesan 🔌)." if flap else
                 "Tidak ada port MikroTik yang turun-naik: cek OLT/PON, listrik di jalur, atau MikroTik.")
        pesan.append(f"📉 <b>PPPoE aktif turun mendadak</b> (MikroTik {lok}): {patokan} → {n} "
                     f"({sekarang.strftime('%H:%M:%S')})\n{sebab}")
    return pesan


def pantau_link(sekarang: Optional[datetime] = None, mono: Optional[float] = None) -> list[str]:
    """Satu putaran pemantauan semua MikroTik yang dipantau. Mengembalikan pesan yang dikirim (untuk tes)."""
    sekarang, mono = sekarang or datetime.now(), time.monotonic() if mono is None else mono
    terkirim = []
    for lokasi in [1] + list(inti._lokasi_mt_lain()):
        hasil = _baca(lokasi)
        if hasil is None:
            _pppoe.pop(lokasi, None)        # data terputus: patokan lama tidak dipakai
            continue
        port, n = hasil
        downs_lama = {nama: _port[(lokasi, nama)]["downs"] for nama, _, _ in port if (lokasi, nama) in _port}
        pesan_port = _proses_port(lokasi, port, n, sekarang)
        flap = any(nama in downs_lama and d > downs_lama[nama] for nama, d, _ in port)
        pesan = pesan_port + _proses_pppoe(lokasi, n, sekarang, mono, flap)
        for p in pesan:
            inti.send_telegram_message(p)
            inti.logger.warning(p.replace("<b>", "").replace("</b>", "").split("\n")[0])
        terkirim += pesan
    return terkirim


async def link_loop():
    await asyncio.sleep(20)
    while True:
        try:
            if inti.CONFIG.get("LINK_ALERT", "ya") == "ya":
                await asyncio.to_thread(pantau_link)
        except Exception as e:
            inti.logger.error(f"Error saat pantau link/PPPoE: {e}")
        await asyncio.sleep(_JEDA_DETIK)
