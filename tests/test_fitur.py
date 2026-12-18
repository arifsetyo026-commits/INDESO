"""Tes menyeluruh semua fitur dengan MikroTik, OLT, dan Telegram tiruan.

Jalankan dari folder project:
    pip install pytest httpx
    python -m pytest -q tests/

Setiap tes memakai folder sementara (database, backup, nota) sendiri, jadi data
asli di billing.db / isp_history.db tidak tersentuh.
"""

import importlib
import io
import os
import subprocess
import re
import sqlite3
import sys
import time
import zipfile
from datetime import datetime, timedelta

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


# ------------------------------------------------------------------
# Perangkat tiruan
# ------------------------------------------------------------------

class FakeRes:
    def __init__(self, mt, path):
        self.mt, self.path = mt, path

    def get(self, **kw):
        hs = getattr(self.mt, "hs", None)
        if hs is not None and self.path in hs:          # /ip/hotspot... : tabel umum, saring per kolom
            return [dict(r) for r in hs[self.path] if all(r.get(k) == v for k, v in kw.items())]
        if self.path == "/ppp/secret":
            rows = [dict(v, name=k) for k, v in self.mt.secret.items()]
        elif self.path == "/ppp/active":
            rows = [dict(v, name=k) for k, vs in self.mt.active.items() for v in vs]
        elif self.path == "/ppp/profile":
            rows = [dict(getattr(self.mt, "profil_detail", {}).get(p, {}), name=p) for p in self.mt.profiles]
        elif self.path == "/ip/dns":
            rows = [dict(getattr(self.mt, "dns", {}))]
        elif self.path == "/ip/firewall/mangle":
            rows = list(getattr(self.mt, "mangle", []))
        elif self.path == "/interface/pppoe-server/server":
            rows = list(getattr(self.mt, "pppoe_server", []))
        elif self.path == "/interface":
            rows = list(getattr(self.mt, "interfaces", []))
        elif self.path == "/ip/route":
            rows = list(getattr(self.mt, "route", []))
        elif self.path == "/log":
            rows = list(self.mt.log)
        elif self.path == "/system/resource":
            rows = [dict(self.mt.resource)]
        elif self.path == "/system/identity":
            rows = [{"name": getattr(self.mt, "identitas", "MikroTik")}]
        elif self.path == "/queue/simple":
            rows = list(getattr(self.mt, "queue", []))
        elif self.path == "/system/script/environment":
            rows = list(getattr(self.mt, "env", []))
        elif self.path == "/system/script":
            rows = list(getattr(self.mt, "script", []))
        else:
            rows = []
        if "name" in kw:
            rows = [r for r in rows if r.get("name") == kw["name"]]
        return rows

    def add(self, **kw):
        hs = getattr(self.mt, "hs", None)
        if hs is not None and self.path in hs:
            if self.mt.hs_tolak and self.path == "/ip/hotspot/user" and len(hs[self.path]) >= self.mt.hs_tolak:
                raise Exception("failure: tolak uji")
            hs[self.path].append(dict(kw, id=f"*H{len(hs[self.path]) + 100}"))
            return
        if self.path == "/ppp/secret":
            self.mt.secret[kw["name"]] = dict({k: v for k, v in kw.items() if k != "name"}, id=f"*{len(self.mt.secret) + 10}",
                                              disabled="no")

    def set(self, id, **kw):
        hs = getattr(self.mt, "hs", None)
        if hs is not None and self.path in hs:
            for r in hs[self.path]:
                if r["id"] == id:
                    r.update(kw)
            return
        for v in self.mt.secret.values():
            if v["id"] == id:
                v.update(kw)

    def remove(self, id):
        hs = getattr(self.mt, "hs", None)
        if hs is not None and self.path in hs:
            hs[self.path] = [r for r in hs[self.path] if r["id"] != id]
            return
        if self.path == "/ppp/secret":
            for k in [k for k, v in self.mt.secret.items() if v["id"] == id]:
                del self.mt.secret[k]
            return
        for k in list(self.mt.active):
            self.mt.active[k] = [x for x in self.mt.active[k] if x["id"] != id]

    def call(self, perintah, arg=None, *a, **k):
        if perintah == "monitor-traffic":
            return [dict(self.mt.traffic)] if getattr(self.mt, "traffic", None) else []
        if perintah == "ping":
            if getattr(self.mt, "ping_per", None) is not None:
                return list(self.mt.ping_per.get((arg or {}).get("address"), []))
            return list(getattr(self.mt, "ping", []))
        if perintah == "resolve":
            if not getattr(self.mt, "resolve", None):
                raise Exception("failure: dns server failure")
            balas = type("Balas", (list,), {})()              # seperti routeros_api: ret ada di done_message
            balas.done_message = {"ret": self.mt.resolve}
            return balas
        return []


class FakeMikroTik:
    def __init__(self):
        self.mati = False
        self.secret = {
            "budi": {"id": "*1", "profile": "paket-10mbps", "disabled": "no"},
            "ani": {"id": "*2", "profile": "paket-20mbps", "disabled": "no"},
            "server": {"id": "*3", "profile": "default", "disabled": "no"},
            "dwi": {"id": "*4", "profile": "paket-10mbps", "disabled": "no"},
        }
        self.active = {"budi": [{"id": "*A1", "address": "10.0.0.2", "uptime": "1h", "caller-id": "AA:BB:CC:00:00:01"}]}
        self.profiles = ["default", "paket-10mbps", "paket-20mbps", "ISOLIR"]
        self.log = []
        self.resource = {"cpu-load": "10", "free-memory": "80000000", "total-memory": "100000000",
                         "uptime": "3d", "version": "7.14", "board-name": "RB4011"}
        self.hs = {"/ip/hotspot": [], "/ip/hotspot/user": [], "/ip/hotspot/user/profile": [], "/ip/hotspot/active": []}
        self.hs_tolak = 0                                 # >0: user hotspot ke-N berikutnya ditolak (uji batal utuh)
        self.lain = {}

    def pool(self, lokasi=1):
        mt = self if lokasi == 1 else self.lain[lokasi]       # MikroTik lokasi lain (mis. W2)

        class Pool:
            def get_api(self_):
                if mt.mati:
                    raise ConnectionError("timeout")

                class Api:
                    def get_resource(self__, path):
                        return FakeRes(mt, path)
                return Api()

            def disconnect(self_):
                pass
        return Pool()


class FakeResp:
    def __init__(self, ok=True, data=None):
        self.ok = ok
        self._d = data if data is not None else {"ok": ok, "result": []}
        self.text = str(self._d)
        self.status_code = 200 if ok else 400

    def json(self):
        return self._d


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("INDESO_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MIKROTIK_PASSWORD", "x")
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "x")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "111111")
    for k in ("DASHBOARD_PASSWORD", "DASHBOARD_USERS", "MITRA_USERS", "TELEGRAM_OWNER_CHAT_ID"):
        monkeypatch.delenv(k, raising=False)
    sys.modules.pop("main", None)
    main = importlib.import_module("main")
    mt = FakeMikroTik()
    main._mikrotik_pool = mt.pool
    main.fetch_ppp_secrets = lambda: [{"name": k, "profile": v["profile"]} for k, v in mt.secret.items()]
    terkirim = []

    def fake_post(url, data=None, files=None, timeout=None, **kw):
        terkirim.append({"url": url.rsplit("/", 1)[-1], "data": data or {}, "files": files})
        return FakeResp(True)
    monkeypatch.setattr(main.requests, "post", fake_post)
    monkeypatch.setattr(main.requests, "get", lambda *a, **k: FakeResp(True, {"ok": True, "result": []}))
    for f in (main.init_history_db, main.init_event_db, main.init_billing_db, main.init_akun_db,
              main.init_keuangan_db, main.init_nota_db, main.init_tiket_db, main._muat_pengaturan):
        f()
    main._mt = mt
    main._terkirim = terkirim
    return main


def klien(main, user=None, pw=None):
    from fastapi.testclient import TestClient
    c = TestClient(main.app)
    if user:
        r = c.post("/api/login", json={"username": user, "password": pw})
        assert r.status_code == 200, r.text
    return c


@pytest.fixture()
def siap(app):
    """Owner + admin + mitra, paket, pelanggan hasil impor."""
    main = app
    o = klien(main)
    assert o.post("/api/setup", json={"username": "owner", "password": "rahasia123"}).json()["peran"] == "owner"
    assert o.post("/api/akun", json={"username": "kasir", "password": "kasirpass1", "peran": "admin"}).status_code == 200
    assert o.post("/api/akun", json={"username": "joko", "password": "mitrapass1", "peran": "mitra"}).status_code == 200
    assert o.post("/api/paket", json={"nama": "10M", "kecepatan_mbps": 10, "harga": 150000}).status_code == 200
    assert o.post("/api/paket", json={"nama": "20M", "kecepatan_mbps": 20, "harga": 200000}).status_code == 200
    imp = o.post("/api/impor-pelanggan").json()
    assert imp["baru"] == 4
    o.put("/api/data-pelanggan/server", json={"nama": "Server", "paket_id": 1, "gratis": True, "status": "aktif",
                                              "tampil_mitra": False, "atur_secret": False})
    return main, o, klien(main, "kasir", "kasirpass1"), klien(main, "joko", "mitrapass1")


# ------------------------------------------------------------------
# Login, akun, keamanan
# ------------------------------------------------------------------

def test_halaman_dan_login(app):
    main = app
    c = klien(main)
    c.follow_redirects = False
    # tanpa login: beranda publik (bukan dashboard), dengan tautan masuk petugas
    assert c.get("/").status_code == 200 and 'href="/login"' in c.get("/").text and "Keuangan" not in c.get("/").text
    assert c.get("/login").status_code == 200
    # SATU pintu masuk mudah ditemukan: kotak "Masuk ke akun" paling atas (sebelum isi lain) + menu + alamat pendek
    b = c.get("/").text
    i_masuk, i_layanan = b.index("Masuk ke akun"), b.index("Layanan kami")
    assert i_masuk < i_layanan and 'href="/login"' in b[i_masuk:i_layanan] and 'href="/portal#daftar"' in b[i_masuk:i_layanan]
    assert 'class="masuk" href="/login"' in b
    for pendek in ("/masuk", "/petugas", "/pelanggan"):
        r = c.get(pendek)
        assert r.status_code == 302 and r.headers["location"] == "/login", pendek
    assert 'href="/portal#daftar"' in c.get("/login").text and 'href="/login"' in c.get("/portal").text
    assert c.get("/api/status").status_code == 401
    assert c.get("/api/setup-status").json()["perlu_setup"] is True
    assert c.post("/api/setup", json={"username": "owner", "password": "pendek"}).status_code == 400
    r = c.post("/api/setup", json={"username": "owner", "password": "rahasia123"})
    assert r.status_code == 200
    assert "HttpOnly" in r.headers["set-cookie"] and "SameSite=strict" in r.headers["set-cookie"]
    assert klien(main).post("/api/setup", json={"username": "penyusup", "password": "rahasia123"}).status_code == 409
    assert c.get("/api/me").json() == {"username": "owner", "peran": "owner"}
    h = c.get("/api/me").headers
    assert h["x-frame-options"] == "DENY" and "default-src 'self'" in h["content-security-policy"]
    assert c.post("/api/logout").status_code == 200 and c.get("/api/me").status_code == 401


def test_brute_force_dan_csrf(siap):
    main, o, k, m = siap
    x = klien(main)
    kode = [x.post("/api/login", json={"username": "kasir", "password": "salah"}).status_code for _ in range(6)]
    assert kode[:5] == [401] * 5 and kode[5] == 429
    main._gagal_login.clear()
    r = o.post("/api/paket", json={"nama": "X", "kecepatan_mbps": 1, "harga": 1}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_peran_mitra_dibatasi(siap):
    main, o, k, m = siap
    for p in ("/api/status", "/api/tagihan?periode=2026-10", "/api/data-pelanggan", "/api/aktivitas",
              "/api/keuangan/ringkasan?periode=2026-10", "/api/akun", "/api/pengaturan", "/api/event"):
        assert m.get(p).status_code == 403, p
    assert m.post("/api/isolir/budi").status_code == 403
    assert "Mitra" in m.get("/").text[:400]
    assert m.get("/api/mitra/pelanggan?periode=2026-10").status_code == 200


def test_kelola_akun_dan_owner(siap):
    main, o, k, m = siap
    assert k.put("/api/akun/kasir", json={"peran": "owner"}).status_code == 403
    assert k.post("/api/akun/owner/password", json={"baru": "xxxxxxxx1"}).status_code == 403
    assert o.put("/api/akun/owner", json={"aktif": False}).status_code == 400
    assert o.delete("/api/akun/owner").status_code == 400
    assert o.put("/api/akun/kasir", json={"aktif": False}).status_code == 200
    assert k.get("/api/me").status_code == 401                                   # sesi langsung dicabut
    o.put("/api/akun/kasir", json={"aktif": True})
    k2 = klien(main, "kasir", "kasirpass1")
    assert k2.post("/api/akun/saya/password", json={"lama": "salah", "baru": "abcdefgh1"}).status_code == 400
    assert k2.post("/api/akun/saya/password", json={"lama": "kasirpass1", "baru": "abcdefgh1"}).status_code == 200
    # sesi kedaluwarsa
    c = sqlite3.connect("billing.db")
    c.execute("UPDATE sesi SET terakhir_aktif=?", ((datetime.now() - timedelta(hours=13)).isoformat(timespec="seconds"),))
    c.commit()
    assert o.get("/api/me").status_code == 401


def test_migrasi_akun_dari_env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for k, v in {"INDESO_DATA_DIR": str(tmp_path), "MIKROTIK_PASSWORD": "x", "TELEGRAM_BOT_TOKEN": "x", "TELEGRAM_CHAT_ID": "1",
                 "DASHBOARD_USERS": "pemilik:lama12345", "MITRA_USERS": "joko:mitra12345"}.items():
        monkeypatch.setenv(k, v)
    sys.modules.pop("main", None)
    main = importlib.import_module("main")
    main.init_billing_db()
    main.init_akun_db()
    c = klien(main, "pemilik", "lama12345")
    assert {a["username"]: a["peran"] for a in c.get("/api/akun").json()["akun"]} == {"pemilik": "admin", "joko": "mitra"}


# ------------------------------------------------------------------
# Pelanggan, paket, billing, isolir
# ------------------------------------------------------------------

def test_paket_dan_pelanggan(siap):
    main, o, k, m = siap
    pk = {p["nama"]: p for p in o.get("/api/paket").json()["paket"]}
    assert pk["10M"]["jumlah_pelanggan"] == 3          # budi, dwi, server (paket-10mbps / diisi manual)
    assert o.delete(f"/api/paket/{pk['10M']['id']}").status_code == 409
    assert o.put(f"/api/paket/{pk['20M']['id']}", json={"nama": "20M", "kecepatan_mbps": 20, "harga": 250000}).status_code == 200
    data = {p["username"]: p for p in o.get("/api/data-pelanggan").json()["pelanggan"]}
    assert data["server"]["gratis"] == 1 and data["server"]["tampil_mitra"] == 0
    main._mt.secret.pop("dwi")
    hilang = o.post("/api/impor-pelanggan").json()["tidak_ada_di_mikrotik"]
    assert [h["username"] for h in hilang] == ["dwi"]


def test_berhenti_nonaktifkan_secret(siap):
    main, o, k, m = siap
    mt = main._mt
    r = o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "berhenti"}).json()
    assert r["secret"]["ok"] and mt.secret["budi"]["disabled"] == "yes" and mt.active["budi"] == []
    r = o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif"}).json()
    assert r["secret"]["ok"] and mt.secret["budi"]["disabled"] == "no"
    mt.mati = True
    r = o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 2, "status": "berhenti"}).json()
    assert r["secret"]["tertunda"]
    main.proses_sinkron_secret()
    assert mt.secret["ani"]["disabled"] == "no"
    mt.mati = False
    main.proses_sinkron_secret()
    assert mt.secret["ani"]["disabled"] == "yes"


def test_tagihan_isolir(siap):
    main, o, k, m = siap
    hasil = o.post("/api/tagihan/buat?periode=2026-10").json()
    assert hasil["baru"] == 3                              # server gratis tidak ditagih
    t = o.get("/api/tagihan?periode=2026-10").json()
    assert {x["username"] for x in t["tagihan"]} == {"budi", "ani", "dwi"}
    assert [x["username"] for x in t["tanpa_tagihan"]] == ["server"]
    # isolir otomatis (lewat jatuh tempo 5 Okt)
    main.proses_isolir(datetime(2026, 10, 11, 9))
    iso = {x["username"] for x in o.get("/api/isolir").json()["terisolir"]}
    assert iso == {"budi", "ani", "dwi"}
    assert main._mt.secret["budi"]["profile"] == "ISOLIR"
    # lunas -> buka otomatis
    tid = [x["id"] for x in t["tagihan"] if x["username"] == "budi"][0]
    assert o.post(f"/api/tagihan/{tid}/lunas").status_code == 200
    main.proses_isolir(datetime(2026, 10, 11, 10))
    assert main._mt.secret["budi"]["profile"] == "paket-10mbps"
    # isolir manual pelanggan gratis tidak dibuka otomatis
    assert o.post("/api/isolir/server").status_code == 200
    main.proses_isolir(datetime(2026, 10, 11, 11))
    assert "server" in {x["username"] for x in o.get("/api/isolir").json()["terisolir"]}
    assert o.post("/api/isolir/server/buka").status_code == 200


def test_tagihan_otomatis_akhir_bulan(siap):
    main, o, k, m = siap
    main.proses_tagihan_harian(datetime(2026, 10, 31, 9))
    assert len(o.get("/api/tagihan?periode=2026-11").json()["tagihan"]) == 3
    assert any("Tagihan November 2026" in (x["data"].get("text") or "") for x in main._terkirim)


# ------------------------------------------------------------------
# Mitra & insentif
# ------------------------------------------------------------------

def test_mitra_dan_insentif(siap):
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-10")
    for t in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]:
        if t["username"] in ("budi", "ani"):
            o.post(f"/api/tagihan/{t['id']}/lunas")
    d = m.get("/api/mitra/pelanggan?periode=2026-10").json()
    assert "server" not in {p["username"] for p in d["pelanggan"]}
    assert d["insentif"]["total"] == 20000 and d["insentif"]["sisa"] == 20000
    assert m.put("/api/mitra/pelanggan/budi", json={"nama": "Budi S", "no_hp": "0812"}).status_code == 200
    assert m.put("/api/mitra/pelanggan/server", json={"nama": "x"}).status_code == 404
    # gratis yang tetap dihitung insentif
    o.put("/api/data-pelanggan/server", json={"nama": "Server", "paket_id": 1, "gratis": True, "status": "aktif",
                                              "insentif_gratis": True, "atur_secret": False})
    d = m.get("/api/mitra/pelanggan?periode=2026-10").json()
    assert d["insentif"]["total"] == 30000
    # di HP mitra tampil seperti pelanggan biasa: lunas tgl 1, tanpa tanda gratis, rumus 3 lunas + 0 gratis
    sv = next(p for p in d["pelanggan"] if p["username"] == "server")
    assert sv["status_bayar"] == "lunas" and sv["tgl_bayar"] == "2026-10-01" and sv["gratis"] == 0
    assert "insentif_gratis" not in sv
    assert d["insentif"]["jumlah_lunas"] == 3 and d["insentif"]["jumlah_gratis"] == 0
    depan = m.get("/api/mitra/pelanggan?periode=2999-01").json()
    assert next(p for p in depan["pelanggan"] if p["username"] == "server")["status_bayar"] is None
    # gratis baru dihitung komisi mulai tanggal 1 bulan tagihannya (sama dengan yang tampil di HP mitra)
    assert depan["insentif"]["total"] == 0 and depan["insentif"]["jumlah_lunas"] == 0
    # bayar insentif, terikat ke periode walau dibayar bulan berikutnya
    hari = datetime.now().strftime("%Y-%m-%d")
    assert o.post("/api/keuangan/insentif/2026-10/bayar", json={"tanggal": hari, "jumlah": 99999999}).status_code == 400
    r = k.post("/api/keuangan/insentif/2026-10/bayar", json={"tanggal": hari, "jumlah": 10000, "metode": "transfer"}).json()
    assert r["sisa"] == 20000
    rek = {b["periode"]: b for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"]}
    assert rek["2026-10"]["status"] == "sebagian"
    assert m.get("/api/mitra/pelanggan?periode=2026-10").json()["insentif"]["pembayaran"][0]["jumlah"] == 10000


def test_mitra_ekspor_excel(siap):
    """Ekspor Excel di menu mitra: .xlsx asli berisi pelanggan bulan itu + ringkasan komisi, sama dengan tampilan HP
    mitra (pelanggan gratis yang dihitung komisi tampil lunas, tanpa kata 'gratis'); teks '=...' tidak jadi rumus."""
    import io, zipfile, re as _re
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-10")
    for t in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]:
        if t["username"] == "budi":
            o.post(f"/api/tagihan/{t['id']}/lunas")
    o.put("/api/data-pelanggan/server", json={"nama": "Server", "paket_id": 1, "gratis": True, "status": "aktif",
                                              "insentif_gratis": True, "atur_secret": False})
    assert m.put("/api/mitra/pelanggan/ani", json={"nama": "Ani", "alamat": "=HYPERLINK(\"x\")"}).status_code == 200
    r = m.get("/api/mitra/ekspor?periode=2026-10")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert 'filename="pelanggan-mitra-2026-10.xlsx"' in r.headers["content-disposition"]
    z = zipfile.ZipFile(io.BytesIO(r.content))
    lembar = z.read("xl/worksheets/sheet1.xml").decode()
    teks = " ".join(_re.findall(r"<t[^>]*>([^<]*)</t>", lembar))
    assert "budi" in teks and "Lunas" in teks and "Terlambat" in teks          # Oktober sudah lewat jatuh tempo
    assert "Server" in teks and "gratis" not in teks.lower()          # tetap rahasia seperti di HP mitra
    assert "<f>" not in lembar and "=HYPERLINK" in teks                # disimpan sebagai teks, bukan rumus
    assert "Ringkasan" in teks and "<v>20000</v>" in lembar            # komisi: budi + server (gratis dihitung)
    assert "ekspor" in o.get("/api/aktivitas").text
    assert m.get("/api/mitra/ekspor?periode=2026-13").status_code == 400
    # pelanggan yang belum punya tagihan bulan itu tidak ikut diekspor (jumlah baris = sudah + belum bayar)
    k.post("/api/data-pelanggan", json={"username": "baru", "nama": "Pelanggan Baru", "paket_id": 1,
                                         "tgl_pasang": "2026-10-20", "tagih_bulan_ini": False})
    lembar = zipfile.ZipFile(io.BytesIO(m.get("/api/mitra/ekspor?periode=2026-10").content)).read("xl/worksheets/sheet1.xml").decode()
    teks = " ".join(_re.findall(r"<t[^>]*>([^<]*)</t>", lembar))
    assert "Pelanggan Baru" not in teks and "Belum ada tagihan" not in teks and "budi" in teks


# ------------------------------------------------------------------
# Keuangan
# ------------------------------------------------------------------

def _kat(o):
    return {x["nama"]: x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"]}


def test_keuangan_lengkap(siap):
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    o.post(f"/api/tagihan/buat?periode={per}")
    t = o.get(f"/api/tagihan?periode={per}").json()["tagihan"]
    o.post(f"/api/tagihan/{t[0]['id']}/lunas")
    lunas = t[0]["jumlah"]
    trx = lambda c, jenis, nama, jml: c.post("/api/keuangan/transaksi", json={
        "tanggal": hari, "jenis": jenis, "kategori_id": kat[nama], "jumlah": jml}).json()
    trx(o, "masuk", "Setoran modal", 1_000_000)
    t1 = trx(k, "keluar", "Beban listrik", 200_000)["id"]
    trx(o, "masuk", "Pendapatan jasa pemasangan", 100_000)
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2099-01-01", "jenis": "keluar",
                                                    "kategori_id": kat["Beban listrik"], "jumlah": 1}).status_code == 400
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar",
                                                    "kategori_id": kat["Beban komisi mitra"], "jumlah": 1}).status_code == 400
    # utang kredit
    u = k.post("/api/keuangan/utang", json={"tanggal": hari, "pemasok": "Toko A", "jumlah": 600_000, "uang_muka": 100_000,
                                            "kategori_id": kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"]}).json()["id"]
    assert k.post(f"/api/keuangan/utang/{u}/bayar", json={"tanggal": hari, "jumlah": 600_000}).status_code == 400
    assert k.post(f"/api/keuangan/utang/{u}/bayar", json={"tanggal": hari, "jumlah": 200_000}).json()["sisa"] == 300_000
    r = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert r["pendapatan"] == lunas + 100_000
    assert r["beban"] == 200_000 + 600_000 and r["beban_kredit"] == 600_000
    assert r["laba"] == lunas + 100_000 - 800_000
    assert r["saldo_akhir"] == lunas + 1_000_000 + 100_000 - 200_000 - 100_000 - 200_000
    assert r["utang"]["sisa"] == 300_000
    # admin tidak boleh mengubah catatan owner; batal wajib alasan
    milik_owner = [x for x in o.get(f"/api/keuangan/transaksi?periode={per}").json()["transaksi"]
                   if x["dicatat_oleh"] == "owner"][0]["id"]
    assert k.post(f"/api/keuangan/transaksi/{milik_owner}/batal", json={"alasan": "coba"}).status_code == 403
    assert o.post(f"/api/keuangan/transaksi/{t1}/batal", json={"alasan": ""}).status_code == 400
    assert o.post(f"/api/keuangan/transaksi/{t1}/batal", json={"alasan": "salah input"}).status_code == 200
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["beban"] == 600_000
    # nota
    jpg = b"\xff\xd8\xff\xe0" + b"0" * 500
    hdr = {"Content-Type": "image/jpeg", "X-Nama-Berkas": "nota.jpg"}
    nid = k.post(f"/api/keuangan/utang/{u}/nota", content=jpg, headers=hdr).json()["id"]
    assert k.post(f"/api/keuangan/utang/{u}/nota", content=b"<html>", headers=hdr).status_code == 415
    assert m.get(f"/api/keuangan/nota/{nid}").status_code == 403
    assert o.get(f"/api/keuangan/nota/{nid}").content == jpg
    # ekspor CSV + formula injection
    tx = o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kat["Beban listrik"],
                                                 "jumlah": 5000, "keterangan": "=HYPERLINK(1)"})
    assert tx.status_code == 200
    csv = o.get(f"/api/keuangan/ekspor?periode={per}").text
    assert "'=HYPERLINK(1)" in csv and "kredit (liabilitas)" in csv


def test_laporan_bulanan_dan_backup(siap):
    main, o, k, m = siap
    main.CONFIG["TELEGRAM_OWNER_CHAT_ID"] = "222222,-1003333333"
    teks = main.susun_laporan_bulanan("2026-10")
    assert "Laporan Keuangan Oktober 2026" in teks and len(teks) < 4096
    # pemasukan & pengeluaran dirinci per kategori (bukan hanya 3 terbesar)
    kat = _kat(o)
    for jenis, nama, jml in (("masuk", "Pendapatan jasa pemasangan", 250000), ("keluar", "Beban listrik", 120000),
                             ("keluar", "Beban listrik", 30000), ("keluar", "Beban bahan habis pakai (konektor, pigtail, isolasi)", 80000)):
        assert o.post("/api/keuangan/transaksi", json={"tanggal": "2026-10-15", "jenis": jenis, "kategori_id": kat[nama],
                                                      "jumlah": jml}).status_code == 200
    teks = main.susun_laporan_bulanan("2026-10")
    assert "<b>Pemasukan</b>" in teks and "<b>Pengeluaran</b>" in teks
    assert "Pendapatan jasa pemasangan: Rp" in teks and "250.000" in teks
    assert "Beban listrik: Rp" in teks and "(2x)" in teks and "Beban bahan habis pakai" in teks
    main._terkirim.clear()
    main.proses_laporan_bulanan(datetime(2026, 11, 1, 9))
    tujuan = [x["data"].get("chat_id") for x in main._terkirim]
    assert tujuan.count("222222") == 2 and tujuan.count("-1003333333") == 2     # teks + CSV ke tiap chat
    main._terkirim.clear()
    main.proses_laporan_bulanan(datetime(2026, 11, 2, 9))
    assert main._terkirim == []                                                 # tidak dobel
    assert k.put("/api/pengaturan", json={"nilai": {"TELEGRAM_OWNER_CHAT_ID": "999999"}}).status_code == 403
    # backup database + nota ZIP ke tujuan owner
    kat = _kat(o)
    tid = o.post("/api/keuangan/transaksi", json={"tanggal": datetime.now().strftime("%Y-%m-%d"), "jenis": "keluar",
                                                  "kategori_id": kat["Beban listrik"], "jumlah": 150000}).json()["id"]
    o.post(f"/api/keuangan/transaksi/{tid}/nota", content=b"%PDF-1.4 x", headers={"Content-Type": "application/pdf"})
    main._terkirim.clear()
    zip_isi = []
    asli = main.kirim_dokumen_telegram

    def tangkap(path, caption, chat_id=None, **kw):
        if path.endswith(".zip"):
            zip_isi.append(zipfile.ZipFile(io.BytesIO(open(path, "rb").read())).namelist())
        return asli(path, caption, chat_id, **kw)
    main.kirim_dokumen_telegram = tangkap
    minggu = datetime(2026, 10, 11, 3)
    assert minggu.weekday() == main.CONFIG["BACKUP_HARI_KIRIM"]
    main.proses_backup_harian(minggu)
    assert {x["data"]["chat_id"] for x in main._terkirim} == {"222222", "-1003333333"}
    assert zip_isi and "daftar-nota.csv" in zip_isi[0]
    assert main._hitung_nota_belum_backup() == 0


# ------------------------------------------------------------------
# Monitoring, Alert & Event, Telegram
# ------------------------------------------------------------------

def test_alert_dan_event(siap):
    main, o, k, m = siap
    sekarang = datetime.now()
    assert main._waktu_log_ros("oct/10 22:00:00", sekarang) is not None
    assert main._klasifikasi_log_ros("system,error,critical", "login failure for user admin from 1.2.3.4 via winbox")[0] == "kritis"
    main._mt.log = [{"time": sekarang.strftime("%H:%M:%S"), "topics": "interface,info", "message": "ether2 link down"}]

    def onu(i, online=True, status="OK", user=None):
        return main.ONUStatus(pon="0/0/1", onu_id=i, snmp_index=i, olt_rx_dbm=-20.0 if online else None,
                              online=online, status=status, pppoe_username=user)
    main.proses_event([onu(1, user="budi"), onu(2)], None)
    main.proses_event([onu(1, online=False), onu(2, status="CRITICAL")], None)
    main.proses_event([], "[ConnectionError] timeout")
    main.proses_event([], "[ConnectionError] timeout")      # OLT baru dianggap tidak merespons setelah 2 siklus
    ev = o.get("/api/event?jam=24").json()
    judul = {e["judul"] for e in ev["event"]}
    assert {"Interface link down", "ONU offline", "Redaman kritis", "OLT tidak merespons SNMP",
            "API MikroTik tidak terhubung"} <= judul
    main._latest_data = main._build_dashboard([], "[x] down", [onu(2, status="CRITICAL")])
    al = o.get("/api/alert").json()
    assert al["ringkasan"]["kritis"] >= 2
    assert o.get("/api/status").status_code == 200
    assert o.get("/api/kesehatan-jaringan").status_code == 200
    assert o.get("/api/riwayat-putus/budi").status_code == 200
    assert o.get("/api/boncos").status_code == 200 and o.get("/api/putus").status_code == 200


def test_perintah_telegram(siap):
    main, o, k, m = siap
    main._latest_data = main._build_dashboard([], None, [])
    main.CONFIG["TELEGRAM_OWNER_CHAT_ID"] = "222222"
    for cmd in ("/help", "/masalah", "/boncos", "/putus", "/cek budi", "/cek", "/tidakada", "/cek@NamaBot budi"):
        main._terkirim.clear()
        main._handle_telegram_command(cmd)
        assert main._terkirim, cmd
    main._terkirim.clear()
    assert main._handle_perintah_owner("222222", "/laporan 2026-10") is True
    assert any(x["data"].get("chat_id") == "222222" for x in main._terkirim)
    assert main._handle_perintah_owner("222222", "/cek budi") is False


def test_siklus_otomasi_tanpa_error(siap, caplog):
    """Semua proses di loop pemantauan berjalan tanpa exception, baik MikroTik hidup maupun mati."""
    main, o, k, m = siap
    caplog.set_level("ERROR")
    for mati in (False, True):
        main._mt.mati = mati
        users, err = main.fetch_pppoe_active()
        assert (err is None) == (not mati)
        main.check_and_send_onu_alerts([])
        main.proses_event([], err)
        main.proses_putus_pelanggan(users, err, [])
        main.proses_sinkron_secret()
        main.proses_tagihan_harian(datetime(2026, 10, 31, 9))
        main.proses_isolir(datetime(2026, 10, 11, 9))
        main.proses_laporan_bulanan(datetime(2026, 11, 1, 9))
        main.proses_pengingat_utang(datetime(2026, 10, 11, 9))
        main.proses_backup_harian(datetime(2026, 10, 11, 3))
        main.log_history_snapshot(main._build_dashboard(users, err, []))
        main._build_daily_report_text()
    tak_terduga = [r for r in caplog.records if "Traceback" in r.getMessage()]
    assert not tak_terduga


def test_pengaturan(siap):
    main, o, k, m = siap
    assert o.put("/api/pengaturan", json={"nilai": {"JATUH_TEMPO_TANGGAL": 31}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"MIKROTIK_PASSWORD": "x"}}).status_code == 400
    assert k.put("/api/pengaturan", json={"nilai": {"ISOLIR_MODE": "simulasi"}}).status_code == 200
    main.CONFIG["ISOLIR_MODE"] = "aktif"
    main._muat_pengaturan()
    assert main.CONFIG["ISOLIR_MODE"] == "simulasi"
    s = o.get("/api/pengaturan").json()["sistem"]
    assert "backup_ke" in s and "nota_mb" in s
    assert o.post("/api/backup").json()["integritas"] == "ok"


def test_token_tidak_bocor_ke_log(app, caplog):
    main = app
    main.CONFIG["TELEGRAM_BOT_TOKEN"] = "123456789:AAH-rahasiaSekaliTokenBot_abcdefghij"
    caplog.set_level("ERROR")
    main.logger.error("Gagal: Max retries exceeded with url: /bot123456789:AAH-rahasiaSekaliTokenBot_abcdefghij/sendMessage")
    teks = " ".join(r.getMessage() for r in caplog.records)
    assert "rahasiaSekali" not in teks and "bot***" in teks


def test_laporan_harian_tidak_hilang_saat_telegram_gagal(app, monkeypatch):
    import asyncio
    main = app
    monkeypatch.setattr(main, "kirim_telegram_ke", lambda cid, t: False)
    main.CONFIG["DAILY_REPORT_HOUR"], main.CONFIG["DAILY_REPORT_MINUTE"] = 0, 0

    async def satu_putaran():
        tugas = asyncio.ensure_future(main.daily_report_loop())
        await asyncio.sleep(0.5)
        tugas.cancel()
    asyncio.run(satu_putaran())
    assert not main._laporan_sudah_terkirim(datetime.now().strftime("%Y-%m-%d"))


def test_utang_cicilan_bulanan(siap):
    """PayLater: harga 1.200.000, uang muka 0, 3x cicilan 420.000 (bunga 60.000)."""
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now()
    tgl = hari.strftime("%Y-%m-%d")
    per = tgl[:7]
    pertama = (hari - timedelta(days=40)).strftime("%Y-%m-%d")      # cicilan pertama sudah lewat
    body = {"tanggal": (hari - timedelta(days=45)).strftime("%Y-%m-%d"), "pemasok": "Shopee PayLater",
            "kategori_id": kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"], "jumlah": 1_200_000,
            "jatuh_tempo": pertama, "tenor": 3, "cicilan": 420_000}
    assert k.post("/api/keuangan/utang", json={**body, "cicilan": 100_000}).status_code == 400   # kurang dari harga
    assert k.post("/api/keuangan/utang", json={**body, "tenor": 1}).status_code == 400
    r = k.post("/api/keuangan/utang", json=body).json()
    assert r["total"] == 1_260_000
    u = [x for x in o.get("/api/keuangan/utang?status=semua").json()["utang"] if x["id"] == r["id"]][0]
    assert [c["jatuh_tempo"] for c in u["jadwal"]] == [pertama, main._tambah_bulan(pertama, 1), main._tambah_bulan(pertama, 2)]
    assert u["bunga"] == 60_000 and u["cicilan_ke"] == 1 and u["tagihan_berikut"] == 420_000
    assert u["lewat_tempo"] and u["tertunggak"] >= 420_000
    # bayar cicilan pertama -> berikutnya ke-2
    k.post(f"/api/keuangan/utang/{r['id']}/bayar", json={"tanggal": tgl, "jumlah": 420_000})
    u = [x for x in o.get("/api/keuangan/utang?status=semua").json()["utang"] if x["id"] == r["id"]][0]
    assert u["cicilan_ke"] == 2 and u["cicilan_lunas"] == 1 and u["sisa"] == 840_000
    # laba: pokok di kategori perangkat + bunga di kategori bunga, pada bulan pembelian
    per_beli = body["tanggal"][:7]
    rk = {x["nama"]: x["total"] for x in o.get(f"/api/keuangan/ringkasan?periode={per_beli}").json()["per_kategori"]}
    assert rk["Beban bahan habis pakai (konektor, pigtail, isolasi)"] == 1_200_000
    # bunga 60.000 diakui 20.000 per cicilan, di bulan jatuh tempo masing-masing (akrual)
    jadwal_bln = [c["jatuh_tempo"][:7] for c in u["jadwal"]]
    for p in sorted(set(jadwal_bln)):
        rkp = {x["nama"]: x["total"] for x in o.get(f"/api/keuangan/ringkasan?periode={p}").json()["per_kategori"]}
        assert rkp.get("Beban bunga & biaya angsuran", 0) == 20_000 * jadwal_bln.count(p)
    if per_beli not in jadwal_bln:
        assert "Beban bunga & biaya angsuran" not in rk
    # kas hanya berkurang sebesar cicilan yang dibayar
    rs = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert rs["bayar_utang"] == 420_000
    # tanggal akhir bulan
    assert main._tambah_bulan("2026-01-31", 1) == "2026-02-28" and main._tambah_bulan("2026-12-15", 1) == "2027-01-15"


def test_hapus_transaksi_dan_utang(siap):
    main, o, k, m = siap
    kat = _kat(o)
    tgl = datetime.now().strftime("%Y-%m-%d")
    per = tgl[:7]
    kid = kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"]
    tid = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kid,
                                                  "jumlah": 50_000, "metode": "tunai"}).json()["id"]
    # hapus permanen hanya untuk transaksi yang sudah dihapus, dan hanya owner
    assert o.delete(f"/api/keuangan/transaksi/{tid}").status_code == 400
    assert k.post(f"/api/keuangan/transaksi/{tid}/batal", json={"alasan": "salah input"}).status_code == 200
    ids = [t["id"] for t in o.get(f"/api/keuangan/transaksi?periode={per}").json()["transaksi"]]
    assert tid not in ids                                           # tidak tampil di daftar biasa
    d = o.get(f"/api/keuangan/transaksi?periode={per}&batal=true").json()
    assert tid in [t["id"] for t in d["transaksi"]] and d["ringkasan"]["dibatalkan"] == 1
    assert k.delete(f"/api/keuangan/transaksi/{tid}").status_code == 403
    assert o.delete(f"/api/keuangan/transaksi/{tid}").status_code == 200
    assert tid not in [t["id"] for t in o.get(f"/api/keuangan/transaksi?periode={per}&batal=true").json()["transaksi"]]

    # utang yang sudah ada pembayarannya tetap bisa dihapus, pembayarannya ikut terhapus
    uid = k.post("/api/keuangan/utang", json={"tanggal": tgl, "pemasok": "Toko", "kategori_id": kid,
                                              "jumlah": 300_000, "uang_muka": 100_000}).json()["id"]
    k.post(f"/api/keuangan/utang/{uid}/bayar", json={"tanggal": tgl, "jumlah": 50_000})
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["bayar_utang"] > 0
    r = k.post(f"/api/keuangan/utang/{uid}/batal", json={"alasan": "salah input"}).json()
    assert r["pembayaran_ikut_dihapus"] >= 1
    rs = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert rs["bayar_utang"] == 0 and rs["beban"] == 0 and rs["arus_kas"] == 0
    assert uid not in [u["id"] for u in o.get("/api/keuangan/utang?status=semua").json()["utang"]]
    assert uid in [u["id"] for u in o.get("/api/keuangan/utang?status=dihapus").json()["utang"]]
    assert k.delete(f"/api/keuangan/utang/{uid}").status_code == 403
    assert o.delete(f"/api/keuangan/utang/{uid}").status_code == 200
    assert uid not in [u["id"] for u in o.get("/api/keuangan/utang?status=dihapus").json()["utang"]]


def test_tiket_gangguan(siap):
    main, o, k, m = siap
    main._terkirim.clear()
    # mitra melapor untuk pelanggannya; server (tidak tampil ke mitra) ditolak
    assert m.post("/api/mitra/tiket", json={"username": "server", "kategori": "Internet mati"}).status_code == 404
    assert m.post("/api/mitra/tiket", json={"username": "budi", "kategori": "Ngawur"}).status_code == 400
    r = m.post("/api/mitra/tiket", json={"username": "budi", "kategori": "Internet mati", "keterangan": "LOS merah"})
    assert r.status_code == 200, r.text
    tid = r.json()["id"]
    assert any("Tiket baru" in x["data"].get("text", "") for x in main._terkirim)
    # satu pelanggan satu tiket terbuka
    assert k.post("/api/tiket", json={"username": "budi", "kategori": "Internet lambat"}).status_code == 409
    # mitra tidak bisa memakai API admin
    assert m.get("/api/tiket").status_code == 403
    d = k.get("/api/tiket").json()
    assert d["ringkasan"]["baru"] == 1 and d["tiket"][0]["id"] == tid and set(d["teknisi"]) == {"owner", "kasir"}
    det = k.get(f"/api/tiket/{tid}").json()
    assert det["diagnosa"] is not None and det["log"][0]["aksi"] == "buat"
    # ambil, tugaskan, selesai tanpa solusi ditolak, lalu selesai
    assert k.post(f"/api/tiket/{tid}/aksi", json={"aksi": "ambil"}).status_code == 200
    assert k.post(f"/api/tiket/{tid}/aksi", json={"aksi": "tugaskan", "teknisi": "joko"}).status_code == 400  # mitra bukan teknisi
    assert k.post(f"/api/tiket/{tid}/aksi", json={"aksi": "tugaskan", "teknisi": "owner"}).status_code == 200
    assert k.get("/api/tiket?status=saya").json()["tiket"] == []
    assert o.get("/api/tiket?status=saya").json()["tiket"][0]["id"] == tid
    assert o.post(f"/api/tiket/{tid}/aksi", json={"aksi": "selesai"}).status_code == 400
    main._terkirim.clear()
    assert o.post(f"/api/tiket/{tid}/aksi", json={"aksi": "selesai", "catatan": "Konektor ODP diganti"}).status_code == 200
    assert any("selesai" in x["data"].get("text", "") for x in main._terkirim)
    t = [x for x in m.get("/api/mitra/tiket").json()["tiket"] if x["id"] == tid][0]
    assert t["status"] == "selesai" and t["solusi"] == "Konektor ODP diganti" and t["teknisi"] == "owner"
    assert k.get("/api/tiket?status=terbuka").json()["ringkasan"]["selesai_30hari"] == 1
    # buka lagi, lalu batal
    assert k.post(f"/api/tiket/{tid}/aksi", json={"aksi": "buka", "catatan": "masih mati"}).status_code == 200
    assert k.post(f"/api/tiket/{tid}/aksi", json={"aksi": "batal", "catatan": "dobel"}).status_code == 200
    # tiket umum harus ada keterangan
    assert k.post("/api/tiket", json={"kategori": "Lainnya"}).status_code == 400
    t2 = k.post("/api/tiket", json={"kategori": "Kabel / ONU rusak", "keterangan": "Tiang roboh di RT 3",
                                   "prioritas": "tinggi", "teknisi": "kasir"}).json()["id"]
    assert k.get(f"/api/tiket/{t2}").json()["tiket"]["status"] == "dikerjakan"
    # pengingat: tiket lama diingatkan sekali per periode
    conn = main._billing_conn()
    conn.execute("UPDATE tiket SET dibuat_pada='2020-01-01 08:00:00' WHERE id=?", (t2,))
    conn.commit(); conn.close()
    main._terkirim.clear()
    main.proses_pengingat_tiket()
    main.proses_pengingat_tiket()
    assert sum("belum selesai" in x["data"].get("text", "") for x in main._terkirim) == 1
    assert "#T" in main._format_tiket_list()
    assert "Tiket gangguan terbuka" in main._build_daily_report_text()


def test_keuangan_sejak_awal(siap):
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now()
    lalu = (hari.replace(day=1) - timedelta(days=40)).strftime("%Y-%m-%d")   # ~2 bulan lalu
    tgl = hari.strftime("%Y-%m-%d")
    trx = lambda t, jenis, nama, jml: k.post("/api/keuangan/transaksi", json={
        "tanggal": t, "jenis": jenis, "kategori_id": kat[nama], "jumlah": jml}).json()
    trx(lalu, "masuk", "Setoran modal", 2_000_000)
    trx(lalu, "keluar", "Beban listrik", 300_000)
    trx(tgl, "masuk", "Pendapatan jasa pemasangan", 150_000)
    trx(tgl, "keluar", "Beban listrik", 100_000)
    assert m.get("/api/keuangan/keseluruhan").status_code == 403
    d = k.get("/api/keuangan/keseluruhan").json()
    assert d["mulai"] == lalu[:7] and d["sampai"] == tgl[:7] and d["jumlah_bulan"] >= 2
    assert d["total"]["modal_masuk"] == 2_000_000 and d["total"]["beban"] == 400_000
    assert d["total"]["laba"] == 150_000 - 400_000
    assert d["saldo_kas"] == 2_000_000 - 300_000 + 150_000 - 100_000 == d["bulanan"][-1]["saldo_akhir"]
    assert d["bulanan"][-1]["laba_kumulatif"] == d["total"]["laba"]
    assert {x["nama"]: x["total"] for x in d["per_kategori"]}["Beban listrik"] == 400_000
    assert d["terburuk"] == lalu[:7] and d["modal_kembali_persen"] == round(-250_000 * 100 / 2_000_000)


def test_riwayat_transaksi_lengkap(siap):
    """Tab Transaksi memuat juga pembayaran langganan dan pembelian kredit bulan itu."""
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    o.post(f"/api/tagihan/buat?periode={per}")
    t = o.get(f"/api/tagihan?periode={per}").json()["tagihan"][0]
    o.post(f"/api/tagihan/{t['id']}/lunas")
    k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 100_000})
    k.post("/api/keuangan/utang", json={"tanggal": hari, "pemasok": "Toko Fiber", "jumlah": 500_000,
                                        "kategori_id": kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"]})
    d = k.get(f"/api/keuangan/transaksi?periode={per}").json()
    sumber = sorted(x["sumber"] for x in d["transaksi"])
    assert sumber == ["kredit", "langganan", "manual"]
    r = d["ringkasan"]
    assert r["masuk"] == t["jumlah"] and r["langganan"] == t["jumlah"] and r["keluar"] == 100_000 and r["kredit"] == 500_000
    assert [x["sumber"] for x in k.get(f"/api/keuangan/transaksi?periode={per}&jenis=langganan").json()["transaksi"]] == ["langganan"]
    assert [x["sumber"] for x in k.get(f"/api/keuangan/transaksi?periode={per}&jenis=kredit").json()["transaksi"]] == ["kredit"]
    assert {x["sumber"] for x in k.get(f"/api/keuangan/transaksi?periode={per}&jenis=keluar").json()["transaksi"]} == {"manual", "kredit"}
    assert [x["sumber"] for x in k.get(f"/api/keuangan/transaksi?periode={per}&cari=Fiber").json()["transaksi"]] == ["kredit"]
    nama = t.get("nama") or t["username"]
    assert any(x["sumber"] == "langganan" for x in k.get(f"/api/keuangan/transaksi?periode={per}&cari={nama}").json()["transaksi"])
    # tampilan yang dihapus tidak memuat baris otomatis
    assert all(x["sumber"] == "manual" for x in k.get(f"/api/keuangan/transaksi?periode={per}&batal=true").json()["transaksi"])


def test_qty_transaksi(siap):
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    kp = kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"]
    base = {"tanggal": hari, "jenis": "keluar", "kategori_id": kp, "jumlah": 2_500_000}
    assert k.post("/api/keuangan/transaksi", json={**base, "qty": -1}).status_code == 400
    tid = k.post("/api/keuangan/transaksi", json={**base, "qty": 10}).json()["id"]              # satuan bawaan pcs
    t2 = k.post("/api/keuangan/transaksi", json={**base, "jumlah": 300_000, "qty": 150.5, "satuan": "meter"}).json()["id"]
    t3 = k.post("/api/keuangan/transaksi", json=base).json()["id"]                             # qty opsional
    rows = {x["id"]: x for x in k.get(f"/api/keuangan/transaksi?periode={per}&jenis=keluar").json()["transaksi"] if x["sumber"] == "manual"}
    assert (rows[tid]["qty"], rows[tid]["satuan"]) == (10, "pcs")
    assert (rows[t2]["qty"], rows[t2]["satuan"]) == (150.5, "meter")
    assert rows[t3]["qty"] is None and rows[t3]["satuan"] is None
    # ubah: qty ikut tersimpan dan tercatat di log
    assert k.put(f"/api/keuangan/transaksi/{tid}", json={**base, "qty": 12, "satuan": "unit"}).status_code == 200
    r = [x for x in k.get(f"/api/keuangan/transaksi?periode={per}").json()["transaksi"] if x["sumber"] == "manual" and x["id"] == tid][0]
    assert (r["qty"], r["satuan"]) == (12, "unit")
    assert any("qty: 10 pcs → 12 unit" in (a["detail"] or "") for a in o.get("/api/aktivitas").json()["aktivitas"])
    # kredit
    uid = k.post("/api/keuangan/utang", json={"tanggal": hari, "pemasok": "Toko", "kategori_id": kp, "jumlah": 900_000,
                                              "qty": 3}).json()["id"]
    u = [x for x in k.get("/api/keuangan/utang?status=semua").json()["utang"] if x["id"] == uid][0]
    assert (u["qty"], u["satuan"]) == (3, "pcs")
    csv = k.get(f"/api/keuangan/ekspor?periode={per}").text
    assert ";Qty;Satuan;" in csv and ";150.5;meter;" in csv and ";3;pcs;" in csv


def test_sop_keuangan(siap):
    """Pelunasan, tutup buku, nomor bukti, neraca seimbang, jejak hapus permanen."""
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now()
    tgl, per = hari.strftime("%Y-%m-%d"), hari.strftime("%Y-%m")
    kemarin = max(f"{per}-01", (hari - timedelta(days=1)).strftime("%Y-%m-%d"))   # tetap di bulan yang sama (tgl 1)
    # --- pelunasan: tanggal & metode, tidak menimpa tanggal lama, batal wajib alasan
    o.post(f"/api/tagihan/buat?periode={per}")
    t = o.get(f"/api/tagihan?periode={per}").json()["tagihan"][0]
    assert k.post(f"/api/tagihan/{t['id']}/lunas", json={"tanggal": "2999-01-01", "metode": "tunai"}).status_code == 400
    assert k.post(f"/api/tagihan/{t['id']}/lunas", json={"tanggal": kemarin, "metode": "transfer"}).status_code == 200
    assert k.post(f"/api/tagihan/{t['id']}/lunas").json().get("sudah_lunas")
    t2 = [x for x in o.get(f"/api/tagihan?periode={per}").json()["tagihan"] if x["id"] == t["id"]][0]
    assert (t2["tgl_bayar"], t2["metode_bayar"], t2["lunas_oleh"]) == (kemarin, "transfer", "kasir")
    assert k.post(f"/api/tagihan/{t['id']}/batal", json={"alasan": ""}).status_code == 400
    # --- nomor bukti berurutan per jenis & bulan
    a = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "masuk", "kategori_id": kat["Setoran modal"], "jumlah": 5_000_000}).json()
    b = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 200_000}).json()
    c = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 50_000}).json()
    yymm = per[2:4] + per[5:7]
    assert a["nomor"] == f"BKM-{yymm}-0001" and b["nomor"] == f"BKK-{yymm}-0001" and c["nomor"] == f"BKK-{yymm}-0002"
    k.post("/api/keuangan/utang", json={"tanggal": tgl, "pemasok": "Toko", "kategori_id": kat["Beban jasa & pemeliharaan"],
                                        "jumlah": 600_000, "jatuh_tempo": "2099-01-01"})
    # --- neraca seimbang: kas = utang + modal - prive + laba
    d = o.get("/api/keuangan/keseluruhan").json()
    n = d["neraca"]
    assert n["seimbang"] and n["total_aset"] == n["total_pasiva"] and n["kewajiban"]["utang_usaha"] == 600_000
    assert n["aset"]["kas"] == t["jumlah"] + 5_000_000 - 250_000
    # --- tutup buku: hanya owner; setelah ditutup semua perubahan bulan itu ditolak
    assert k.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 403
    assert o.post("/api/keuangan/tutup-buku/2999-01", json={}).status_code == 400
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={"catatan": "sudah dicek"}).status_code == 200
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["tutup_buku"]["oleh"] == "owner"
    body = {"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 1000}
    assert k.post("/api/keuangan/transaksi", json=body).status_code == 409
    assert o.post("/api/keuangan/transaksi", json=body).status_code == 409          # owner pun harus buka buku dulu
    assert k.put(f"/api/keuangan/transaksi/{b['id']}", json={**body, "jumlah": 300_000}).status_code == 409
    assert k.post(f"/api/keuangan/transaksi/{b['id']}/batal", json={"alasan": "salah"}).status_code == 409
    assert k.post(f"/api/tagihan/{t['id']}/batal", json={"alasan": "salah input"}).status_code == 409
    assert k.post("/api/keuangan/utang", json={"tanggal": tgl, "pemasok": "X", "kategori_id": kat["Beban listrik"], "jumlah": 1}).status_code == 409
    # buka kembali wajib alasan, lalu bisa dikoreksi lagi
    assert o.post(f"/api/keuangan/tutup-buku/{per}/buka", json={"alasan": ""}).status_code == 400
    assert o.post(f"/api/keuangan/tutup-buku/{per}/buka", json={"alasan": "koreksi listrik"}).status_code == 200
    assert k.post(f"/api/keuangan/transaksi/{c['id']}/batal", json={"alasan": "dobel"}).status_code == 200
    # --- hapus permanen menyimpan salinan lengkap di log
    assert o.delete(f"/api/keuangan/transaksi/{c['id']}").status_code == 200
    log = [x["detail"] for x in o.get("/api/aktivitas").json()["aktivitas"] if x["aksi"] == "kas_hapus_permanen"][0]
    assert "salinan data" in log and f"BKK-{yymm}-0002" in log
    aksi = [x["aksi"] for x in o.get("/api/aktivitas").json()["aktivitas"]]
    assert "tutup_buku" in aksi and "buka_buku" in aksi


def test_riwayat_semua_waktu(siap):
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now()
    lama = (hari.replace(day=1) - timedelta(days=70)).strftime("%Y-%m-%d")
    tgl = hari.strftime("%Y-%m-%d")
    a = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 1000}).json()["id"]
    b = k.post("/api/keuangan/transaksi", json={"tanggal": lama, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 2000}).json()["id"]
    assert o.get("/api/keuangan/transaksi?periode=ngawur").status_code == 400
    d = k.get("/api/keuangan/transaksi?periode=semua").json()
    ids = [x["id"] for x in d["transaksi"] if x["sumber"] == "manual"]
    assert ids == [a, b] and d["ringkasan"]["keluar"] == 3000                    # urut tanggal terbaru dulu
    d = k.get("/api/keuangan/transaksi?periode=semua&urut=dicatat").json()
    assert [x["id"] for x in d["transaksi"] if x["sumber"] == "manual"] == [b, a]  # yang terakhir diinput di atas
    assert k.get(f"/api/keuangan/transaksi?periode={tgl[:7]}").json()["ringkasan"]["keluar"] == 1000
    csv = k.get("/api/keuangan/ekspor?periode=semua").text
    assert lama in csv and tgl in csv


class FakeACS:
    """GenieACS NBI tiruan: cukup untuk query perangkat dan tugas."""
    def __init__(self):
        wlan = {"1": {"SSID": {"_value": "RUMAH_BUDI"}, "Enable": {"_value": True}, "Channel": {"_value": 6},
                      "TotalAssociations": {"_value": 3}, "PreSharedKey": {"1": {"KeyPassphrase": {"_value": ""}}}},
                "5": {"SSID": {"_value": "RUMAH_BUDI_5G"}, "Enable": {"_value": True}, "Channel": {"_value": 149},
                      "KeyPassphrase": {"_value": ""}}}
        hosts = {str(i): {"HostName": {"_value": f"hp{i}"}, "IPAddress": {"_value": f"192.168.1.{i + 1}"},
                          "MACAddress": {"_value": "aa"}, "Active": {"_value": True}} for i in range(1, 13)}
        self.dev = {"ZTEGC1234567": {
            "_id": "ZTE-F609-ZTEGC1234567",
            "_lastInform": __import__("datetime").datetime.utcnow().isoformat(timespec="milliseconds") + "Z",
            "_deviceId": {"_Manufacturer": "ZTE", "_ProductClass": "F609", "_SerialNumber": "ZTEGC1234567"},
            "InternetGatewayDevice": {
                "DeviceInfo": {"SoftwareVersion": {"_value": "V9.0"}, "UpTime": {"_value": 600}},
                "LANDevice": {"1": {"WLANConfiguration": wlan, "Hosts": {"Host": hosts}}},
                "WANDevice": {"1": {"WANConnectionDevice": {"1": {"WANPPPConnection": {"1": {
                    "Username": {"_value": "budi"}, "ExternalIPAddress": {"_value": "10.0.0.2"}}}}}}}}}}
        self.tugas, self.antre = [], False
        self.antrean, self.faults = {}, []
        self.alasan = "Device is offline"           # alasan 202 dari GenieACS saat ketukan gagal
        self.tags = set()                            # (id perangkat, tag)
        self.sisa_fault = None                       # "Task faulted" hanya sebanyak ini, setelahnya berhasil

    def _cocok(self, doc, q):
        if "$or" in q:
            return any(self._cocok(doc, x) for x in q["$or"])
        for jalur, nilai in q.items():
            cur = doc
            for p in jalur.split("."):
                cur = cur.get(p) if isinstance(cur, dict) else None
            if cur != nilai:
                return False
        return True

    def request(self, method, url, params=None, json=None, auth=None, timeout=None):
        import json as js
        if url.endswith("/devices/") and method == "GET":
            q = js.loads((params or {}).get("query", "{}"))
            return FakeResp(True, [d for d in self.dev.values() if self._cocok(d, q)])
        if "/tasks" in url and method == "POST":
            # Seperti GenieACS asli: path berakhiran titik membuat tugas gagal ("Invalid parameter path").
            assert not str((json or {}).get("objectName") or "x").endswith("."), f"path tidak valid: {json}"
            self.tugas.append(json)
            tid = f"{len(self.tugas):024x}"
            antre = self.antre
            if antre and self.alasan == "Task faulted" and self.sisa_fault is not None and "connection_request" in (params or {}):
                antre = self.sisa_fault > 0
                self.sisa_fault = max(0, self.sisa_fault - 1)
            if antre:
                self.antrean[tid] = json
            r = FakeResp(True, dict(json, _id=tid))
            r.status_code = 202 if antre else 200
            if antre and "connection_request" in (params or {}):
                r.reason = self.alasan
                if self.alasan == "Task faulted":    # ONU tersambung tapi menolak: GenieACS mencatat fault
                    dev = __import__("urllib.parse").parse.unquote(url.split("/devices/")[1].split("/tasks")[0])
                    self.faults.append({"_id": f"{dev}:task_{tid}", "channel": f"task_{tid}", "device": dev,
                                        "code": "cwmp.9003", "message": "Invalid arguments",
                                        "detail": getattr(self, "fault_detail", None)})
            return r
        if "/tags/" in url and method == "POST":
            dev, tag = url.split("/devices/")[1].split("/tags/")
            self.tags.add((__import__("urllib.parse").parse.unquote(dev), tag))
            return FakeResp(True, {})
        if url.endswith("/tasks/") and method == "GET":
            # Saringan sederhana seperti query NBI (kolom yang tidak dicatat tiruan ini dianggap cocok).
            q = js.loads((params or {}).get("query", "{}"))
            return FakeResp(True, [dict(t, _id=k) for k, t in self.antrean.items()
                                   if all(t.get(f, nilai) == nilai for f, nilai in q.items())])
        if url.endswith("/faults/") and method == "GET":
            return FakeResp(True, list(self.faults))
        if method == "DELETE" and "/devices/" in url and "/tasks" not in url and "/tags/" not in url:
            dev = __import__("urllib.parse").parse.unquote(url.split("/devices/")[1])
            self.dev = {k: v for k, v in self.dev.items() if v["_id"] != dev}
            self.dihapus = getattr(self, "dihapus", []) + [dev]
            return FakeResp(True, {})
        if method == "DELETE":
            tid = url.rsplit("/", 1)[-1]
            self.antrean.pop(tid, None)
            self.faults = [f for f in self.faults if not url.endswith(f["_id"].replace(":", "%3A"))]
            return FakeResp(True, {})
        r = FakeResp(False, {})
        r.status_code = 404
        return r


def test_acs_dan_diagnosa(siap, monkeypatch):
    main, o, k, m = siap
    for r in (k.get("/api/acs/budi"), k.post("/api/acs/budi/reboot")):
        assert r.status_code == 503                                  # belum diatur
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    assert m.get("/api/acs/budi").status_code == 403                 # mitra tidak boleh
    # ONU ditemukan lewat username PPPoE (belum ada data OLT), id tersimpan
    d = k.get("/api/acs/budi").json()
    p = d["perangkat"]
    assert d["terhubung"] and p["model"] == "F609" and p["perangkat_aktif"] == 12
    assert [(w["index"], w["band"], w["bisa_ganti_password"]) for w in p["wifi"]] == [(1, "2,4 GHz", True), (5, "5 GHz", True)]
    conn = main._billing_conn()
    assert conn.execute("SELECT acs_id FROM pelanggan WHERE username='budi'").fetchone()[0] == "ZTE-F609-ZTEGC1234567"
    conn.close()
    assert k.get("/api/acs/ani").json()["terhubung"] is False
    # ganti WiFi: validasi, parameter yang benar per model, password tidak masuk log
    assert k.post("/api/acs/budi/wifi", json={"index": 1, "password": "pendek"}).status_code == 400
    assert k.post("/api/acs/budi/wifi", json={"index": 9, "password": "rahasia123"}).status_code == 404
    assert k.post("/api/acs/budi/wifi", json={"index": 1, "ssid": "BUDI_BARU", "password": "rahasia123"}).json()["status"] == "selesai"
    assert acs.tugas[-1]["parameterValues"] == [
        ["InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.SSID", "BUDI_BARU", "xsd:string"],
        ["InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.PreSharedKey.1.KeyPassphrase", "rahasia123", "xsd:string"]]
    k.post("/api/acs/budi/wifi", json={"index": 5, "password": "rahasia123"})
    assert acs.tugas[-1]["parameterValues"][0][0].endswith("WLANConfiguration.5.KeyPassphrase")
    # ZTE F670L V9: nama yang dipakai saat menyala ada di .Name dan sandi WPA di PreSharedKey.1.KeyPassphrase (ONU juga
    # punya KeyPassphrase yang diterima tapi diabaikan). Kolom yang belum terbaca ACS diminta dilaporkan dulu.
    wl = acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["LANDevice"]["1"]["WLANConfiguration"]
    wl["1"]["KeyPassphrase"] = {"_value": "", "_writable": True}
    wl["5"]["Name"] = {"_value": "ZTE5G", "_writable": True}
    wl["5"]["PreSharedKey"] = {"1": {"KeyPassphrase": {"_value": "", "_writable": True}}}
    acs.tugas.clear()
    assert k.post("/api/acs/budi/wifi", json={"index": 1, "ssid": "AS3", "password": "rahasia123"}).json()["status"] == "selesai"
    assert acs.tugas[0] == {"name": "refreshObject", "objectName": "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1"}
    assert [x[0].rsplit("WLANConfiguration.1.", 1)[1] for x in acs.tugas[-1]["parameterValues"]] == [
        "SSID", "PreSharedKey.1.KeyPassphrase", "KeyPassphrase"]              # .Name tidak dilaporkan ONU ini: dilewati
    acs.tugas.clear()
    k.post("/api/acs/budi/wifi", json={"index": 5, "ssid": "AS3_5G", "password": "rahasia123"})
    assert acs.tugas[0]["name"] == "setParameterValues"                      # .Name & PreSharedKey sudah ada: tanpa baca ulang
    assert [x[0].rsplit("WLANConfiguration.5.", 1)[1] for x in acs.tugas[-1]["parameterValues"]] == [
        "SSID", "Name", "PreSharedKey.1.KeyPassphrase", "KeyPassphrase"]
    log = " ".join(x["detail"] for x in o.get("/api/aktivitas").json()["aktivitas"])
    assert "password WiFi diganti" in log and "rahasia123" not in log
    acs.antre = True
    r = k.post("/api/acs/budi/reboot")              # ketukan gagal: reboot tidak diantrekan
    assert r.status_code == 409 and "Restart lewat OLT" in r.json()["detail"]
    assert acs.tugas[-1] == {"name": "reboot"} and {"name": "reboot"} not in acs.antrean.values()
    # diagnosa: online, pemakaian penuh, banyak perangkat, ONU baru restart
    main._latest_data = main._build_dashboard(main.fetch_pppoe_active()[0], None, [])
    main._mt.traffic = {"tx-bits-per-second": "9800000", "rx-bits-per-second": "500000"}
    dg = k.get("/api/diagnosa/budi").json()
    assert dg["pppoe"]["online"] and dg["lalu_lintas"]["download_mbps"] == 9.8
    teks = " ".join(x["teks"] for x in dg["kesimpulan"])
    assert "penuh" in teks and "12 perangkat" in teks and "restart" in teks
    main._mt.ping = [{"time": "2ms500us", "sent": "1", "received": "1"},
                     {"status": "timeout", "sent": "2", "received": "1", "packet-loss": "50", "avg-rtt": "2ms500us",
                      "min-rtt": "2ms500us", "max-rtt": "2ms500us"}]
    pg = k.post("/api/diagnosa/budi/ping").json()
    assert pg["hilang_persen"] == 50 and pg["rata_ms"] == 2.5
    assert k.post("/api/diagnosa/ani/ping").status_code == 400     # tidak online
    dg = k.get("/api/diagnosa/ani").json()
    assert not dg["pppoe"]["online"] and "tidak online" in dg["kesimpulan"][0]["teks"]
    assert k.get("/api/diagnosa/tidakada").status_code == 404


def test_keamanan_dasar(siap):
    main, o, k, m = siap
    # dokumentasi API otomatis tidak tersedia
    for p in ("/docs", "/redoc", "/openapi.json"):
        assert o.get(p).status_code == 404
    # hash password lama (iterasi lebih kecil) di-upgrade saat login
    conn = main._billing_conn()
    import hashlib, secrets
    g = secrets.token_hex(16)
    lama = f"pbkdf2_sha256$200000${g}${hashlib.pbkdf2_hmac('sha256', b'kasirpass1', bytes.fromhex(g), 200000).hex()}"
    conn.execute("UPDATE akun SET password_hash=? WHERE username='kasir'", (lama,))
    conn.commit()
    assert klien(main, "kasir", "kasirpass1")
    baru = conn.execute("SELECT password_hash FROM akun WHERE username='kasir'").fetchone()[0]
    conn.close()
    assert baru.startswith(f"pbkdf2_sha256${main._PBKDF2_ITERASI}$") and main._cek_password("kasirpass1", baru)
    # pembatas login: catatan kedaluwarsa dibersihkan
    from datetime import datetime, timedelta
    lama_t = datetime.now() - timedelta(hours=1)
    for i in range(5001):
        main._gagal_login[f"ip:x{i}"] = [lama_t]
    main._catat_gagal("ip:baru", datetime.now())
    assert len(main._gagal_login) < 100


def test_ringkas_perangkat_fiberhome(app):
    """Slot WiFi nonaktif tanpa channel tetap dikenali band-nya; jumlah klien tidak dilaporkan → None."""
    main = app
    v = lambda x: {"_value": x}
    doc = {"_id": "000AC2-HG6145D2-FHTT9D2674A0",
           "_deviceId": {"_Manufacturer": "FiberHome", "_ProductClass": "HG6145D2", "_SerialNumber": "FHTT9D2674A0"},
           "InternetGatewayDevice": {"LANDevice": {"1": {
               "WLANConfiguration": {
                   "1": {"SSID": v("Awas ada SULE"), "Enable": v(True), "Channel": v(6), "TotalAssociations": v(0),
                         "PreSharedKey": {"1": {"KeyPassphrase": v("")}}},
                   "6": {"SSID": v("fh_5G_ssid2"), "Enable": v(False)},
                   "5": {"SSID": v("KANJENG MAMI"), "Enable": v(True), "X_FH_Band": v("5G")}},
               "Hosts": {"Host": {"1": {"HostName": v("hp"), "Active": v(True), "InterfaceType": v("802.11")}}}}}}}
    r = main._ringkas_perangkat(doc)
    w = {x["ssid"]: x for x in r["wifi"]}
    assert w["fh_5G_ssid2"]["band"] == "5 GHz" and w["KANJENG MAMI"]["band"] == "5 GHz"
    assert w["Awas ada SULE"]["band"] == "2,4 GHz"
    assert r["perangkat_wifi"] == 1 and all(x["klien"] is None for x in r["wifi"])


def test_ringkas_perangkat_zte(app):
    """ZTE: X_ZTE-COM_BandWidth (lebar kanal) tidak boleh dikira frekuensi; channel 153 = 5 GHz."""
    main = app
    v = lambda x: {"_value": x}
    doc = {"_id": "B08B92-F670L-ZTEGD08EDDF5",
           "_deviceId": {"_Manufacturer": "ZTE", "_ProductClass": "F670L", "_SerialNumber": "ZTEGD08EDDF5"},
           "InternetGatewayDevice": {"LANDevice": {"1": {"WLANConfiguration": {
               "1": {"SSID": v("GHARIL"), "Enable": v(True), "Channel": v(4), "X_ZTE-COM_BandWidth": v("Auto")},
               "5": {"SSID": v("ZTE_5G_2zNUEZ"), "Enable": v(True), "Channel": v(153),
                     "X_ZTE-COM_BandWidth": v("20MHz/40MHz/80MHz")},
               "6": {"SSID": v("Tamu"), "Enable": v(True), "Channel": v(0), "X_ZTE-COM_WlanStandard": v("a,n,ac"),
                     "Standard": v("ac")}}}}}}
    w = {x["ssid"]: x["band"] for x in main._ringkas_perangkat(doc)["wifi"]}
    assert w == {"GHARIL": "2,4 GHz", "ZTE_5G_2zNUEZ": "5 GHz", "Tamu": "5 GHz"}


def test_acs_tanpa_antre(siap, monkeypatch):
    """Tidak ada perintah antre: setiap perintah ke ONU hanya berhasil atau gagal. Gagal (ketukan gagal, ONU menolak,
    atau tidak selesai) → perintah & fault-nya dihapus dari GenieACS dan alasannya disampaikan; admin mengulang sendiri.
    Kredensial ketukan yang berubah dipulihkan lewat tag (bukan perintah antre)."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    monkeypatch.setattr(main, "_TUNGGU_SELESAI_DETIK", 0)
    wifi = lambda pw: k.post("/api/acs/budi/wifi", json={"index": 1, "password": pw})
    r = wifi("rahasia123").json()
    assert r["status"] == "selesai" and len(r["tugas_id"]) == 24
    acs.antre = True
    r = wifi("rahasia456")                                       # ONU offline
    assert r.status_code == 409 and "tidak bisa diketuk" in r.json()["detail"] and not acs.antrean
    acs.alasan = "Connection request error: Incorrect connection request credentials"
    r = wifi("rahasia456")                                       # kredensial ketukan berubah
    assert r.status_code == 409 and "kredensial" in r.json()["detail"] and not acs.antrean
    assert acs.tags == {("ZTE-F609-ZTEGC1234567", "pulihkan_ketukan")}
    acs.alasan = "Task faulted"                                  # ONU tersambung tapi menolak
    r = wifi("rahasia456")
    assert r.status_code == 409 and "9003" in r.json()["detail"] and not acs.antrean and not acs.faults
    acs.alasan = "Task queued but not processed"                 # diketuk tapi tidak selesai
    r = wifi("rahasia456")
    assert r.status_code == 504 and "dibatalkan" in r.json()["detail"] and not acs.antrean
    log = " ".join(x["detail"] for x in o.get("/api/aktivitas").json()["aktivitas"])
    assert log.count("password WiFi diganti") == 1               # hanya yang berhasil tercatat
    assert k.get(f"/api/acs/budi/tugas/{'a' * 24}").status_code in (404, 405)   # tidak ada lagi pantau antrean


def test_acs_ping_dari_onu(siap, monkeypatch):
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    # ONU tanpa IPPingDiagnostics -> ditolak dengan pesan jelas
    assert k.post("/api/acs/budi/ping", json={}).status_code == 400
    igd = acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]
    igd["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None", "_timestamp": "2020-01-01T00:00:00.000Z"}}
    assert k.post("/api/acs/budi/ping", json={"host": "google.com; rm -rf /"}).status_code == 400
    r = k.post("/api/acs/budi/ping", json={"jumlah": 99}).json()
    assert r["jumlah"] == 30 and r["host"] == "google.com"
    nilai = {p[0].rsplit(".", 1)[-1]: p[1] for p in acs.tugas[-1]["parameterValues"]}
    assert nilai["Host"] == "google.com" and nilai["DiagnosticsState"] == "Requested"
    assert m.get(f"/api/acs/budi/ping?mulai={r['mulai']}").status_code == 403
    assert k.get(f"/api/acs/budi/ping?mulai={r['mulai']}").json()["status"] == "menunggu"
    # ONU selesai: nilai diagnostik baru masuk
    baru = "2999-01-01T00:00:00.000Z"
    igd["IPPingDiagnostics"].update({
        "DiagnosticsState": {"_value": "Complete", "_timestamp": baru}, "Host": {"_value": "google.com"},
        "SuccessCount": {"_value": 9}, "FailureCount": {"_value": 1}, "AverageResponseTime": {"_value": 23},
        "MinimumResponseTime": {"_value": 18}, "MaximumResponseTime": {"_value": 41}})
    h = k.get(f"/api/acs/budi/ping?mulai={r['mulai']}&segarkan=true").json()
    assert h["status"] == "selesai" and h["hilang_persen"] == 10 and h["rata_ms"] == 23
    assert acs.tugas[-1]["name"] == "getParameterValues"


def test_koreksi_jam_olt(app):
    """Jam OLT maju 2 jam 24 menit: waktu dying-gasp dikoreksi ke jam server."""
    main = app
    from datetime import datetime, timedelta
    geser = timedelta(hours=2, minutes=24)
    t0 = datetime(2026, 10, 12, 12, 50)

    def onu(i, online, ev_waktu):
        return main.ONUStatus(pon="0/0/1", onu_id=i, snmp_index=i, olt_rx_dbm=-20.0 if online else None,
                              online=online, status="OK", last_event="DyingGasp",
                              last_event_time=f'"{ev_waktu}"' if ev_waktu else None)

    lama = (t0 - timedelta(days=3) + geser).strftime("%Y-%m-%d %H:%M:%S")
    main._koreksi_jam_olt([onu(1, True, lama), onu(2, True, lama)], sekarang=t0)
    assert main._jam_olt_geser == timedelta(0)       # event lama, belum ada bukti selisih
    # ONU 1 baru saja mati pukul 12:59 (jam OLT: 15:23)
    t1 = t0 + timedelta(minutes=9)
    daftar = [onu(1, False, (t1 + geser).strftime("%Y-%m-%d %H:%M:%S")), onu(2, True, lama)]
    main._koreksi_jam_olt(daftar, sekarang=t1 + timedelta(seconds=40))
    assert abs(main._jam_olt_geser - geser) <= timedelta(minutes=1)   # meleset ≤ 1 siklus pemantauan
    putus = datetime.strptime(daftar[0].last_event_time, "%Y-%m-%d %H:%M:%S")
    assert abs(putus - t1) <= timedelta(minutes=1)
    # Siklus berikutnya: tetap terkoreksi, tanpa sampel baru
    d2 = [onu(1, False, (t1 + geser).strftime("%Y-%m-%d %H:%M:%S"))]
    main._koreksi_jam_olt(d2, sekarang=t1 + timedelta(minutes=2))
    assert d2[0].last_event_time == daftar[0].last_event_time


def test_aset_tetap_dan_laporan(siap):
    """Pembelian aset tidak langsung jadi beban: disusutkan garis lurus; laporan standar seimbang."""
    main, o, k, m = siap
    kat = _kat(o)
    ka = kat["Aset: perangkat jaringan (OLT, router, switch, ONU, AP)"]
    kb = kat["Aset: kabel fiber & instalasi (tiang, ODP, ODC, splitter)"]
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2026-01-05", "jenis": "masuk",
                  "kategori_id": kat["Setoran modal"], "jumlah": 20_000_000}).status_code == 200
    # OLT 4.800.050 tunai (umur 48 bln -> 100.001/bln, sisa 2 di bulan terakhir)
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2026-01-10", "jenis": "keluar", "kategori_id": ka,
                  "jumlah": 4_800_050, "keterangan": "OLT 4 port"}).status_code == 200
    # Kabel fiber kredit 9.600.000 dengan cicilan 3x 3.300.000 (bunga 300.000)
    assert k.post("/api/keuangan/utang", json={"tanggal": "2026-02-01", "pemasok": "Toko Fiber", "kategori_id": kb,
                  "jumlah": 9_600_000, "jatuh_tempo": "2026-03-01", "tenor": 3, "cicilan": 3_300_000}).status_code == 200
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2026-02-03", "jenis": "keluar", "kategori_id": kat["Beban listrik"],
                  "jumlah": 200_000}).status_code == 200

    jan = o.get("/api/keuangan/ringkasan?periode=2026-01").json()
    assert jan["beban"] == 100_001 and jan["beli_aset"] == 4_800_050 and jan["laba"] == -100_001
    assert jan["arus_kas"] == 20_000_000 - 4_800_050
    feb = o.get("/api/keuangan/ringkasan?periode=2026-02").json()
    assert feb["penyusutan"] == 100_001 + 100_000 and feb["beli_aset_kredit"] == 9_600_000
    assert feb["beban"] == 200_000 + 200_001 and feb["beban_kredit"] == 0

    lap = o.get("/api/keuangan/laporan?periode=2026-03").json()
    lr = lap["laba_rugi"]
    nama = {x["nama"]: x["jumlah"] for x in lr["beban_usaha"]}
    assert nama["Beban penyusutan aset tetap"] == 200_001
    assert lr["total_beban_lain"] == 100_000          # bunga cicilan ke-1 jatuh tempo Maret
    ak = lap["arus_kas"]
    assert ak["cocok"] and ak["bersih"]["investasi"] == 0 and ak["bersih"]["operasi"] == 0   # cicilan belum dibayar
    p = lap["posisi"]
    assert p["seimbang"], p
    assert p["aset"]["aset_tetap"] == 4_800_050 + 9_600_000
    assert p["aset"]["akumulasi_penyusutan"] == -(3 * 100_001 + 2 * 100_000)
    assert p["kewajiban"]["utang_usaha"] == 9_600_000 + 100_000      # pokok + bunga yang sudah jatuh tempo
    # Bayar cicilan pertama -> arus kas investasi
    u = o.get("/api/keuangan/utang?status=belum").json()["utang"][0]
    assert k.post(f"/api/keuangan/utang/{u['id']}/bayar", json={"tanggal": "2026-03-01", "jumlah": 3_300_000}).status_code == 200
    lap = o.get("/api/keuangan/laporan?periode=2026-03").json()
    assert lap["arus_kas"]["bersih"]["investasi"] == -3_300_000 and lap["arus_kas"]["cocok"] and lap["posisi"]["seimbang"]
    th = o.get("/api/keuangan/laporan?periode=2026").json()
    assert th["posisi"]["seimbang"] and th["arus_kas"]["cocok"]
    assert len(th["aset_tetap"]["daftar"]) == 2
    assert o.get("/api/keuangan/keseluruhan").json()["neraca"]["seimbang"]
    assert m.get("/api/keuangan/laporan?periode=2026-03").status_code == 403
    assert o.get("/api/keuangan/laporan?periode=x").status_code == 400


def test_kosongkan_keuangan(siap):
    """Owner bisa mengosongkan catatan kas & utang; cadangan dibuat dulu; billing tidak tersentuh."""
    main, o, k, m = siap
    import os, sqlite3
    kat = _kat(o)
    per = datetime.now().strftime("%Y-%m")
    tgl = datetime.now().strftime("%Y-%m-%d")
    o.post(f"/api/tagihan/buat?periode={per}")
    t = o.get(f"/api/tagihan?periode={per}").json()["tagihan"][0]
    k.post(f"/api/tagihan/{t['id']}/lunas", json={"tanggal": tgl, "metode": "tunai"})
    k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 50_000})
    k.post("/api/keuangan/utang", json={"tanggal": tgl, "pemasok": "Toko", "kategori_id": kat["Beban listrik"], "jumlah": 90_000,
                                        "uang_muka": 10_000})
    o.post(f"/api/keuangan/tutup-buku/{per}", json={})
    body = {"password": "rahasia123", "konfirmasi": "HAPUS DATA KEUANGAN"}
    assert k.post("/api/keuangan/kosongkan", json=body).status_code == 403
    assert o.post("/api/keuangan/kosongkan", json={**body, "konfirmasi": "hapus"}).status_code == 400
    assert o.post("/api/keuangan/kosongkan", json={**body, "password": "salah"}).status_code == 400
    r = o.post("/api/keuangan/kosongkan", json=body).json()
    assert r["dihapus"] == {"transaksi": 2, "utang": 1, "tutup_buku": 1}
    cad = os.path.join(main._folder_backup(), r["cadangan"])
    c = sqlite3.connect(cad)
    assert c.execute("SELECT COUNT(*) FROM transaksi").fetchone()[0] == 2
    c.close()
    rk = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert rk["beban"] == 0 and rk["utang"]["sisa"] == 0 and rk["tutup_buku"] is None
    assert rk["pendapatan_langganan"] == t["jumlah"]          # pembayaran pelanggan tetap
    # bisa langsung dicatat ulang, nomor bukti mulai dari 0001 lagi
    x = k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 1}).json()
    assert x["nomor"].endswith("-0001")


def test_nama_kategori_baku(app):
    """Database lama dengan nama kategori tidak baku diganti nama otomatis; id & transaksi tetap."""
    main = app
    import sqlite3
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
    c.execute("UPDATE kategori_kas SET nama='Listrik' WHERE nama='Beban listrik'")
    c.execute("UPDATE kategori_kas SET nama='Pembayaran utang' WHERE nama='Pelunasan liabilitas'")
    kid = c.execute("SELECT id FROM kategori_kas WHERE nama='Listrik'").fetchone()[0]
    c.commit(); c.close()
    main.init_keuangan_db()
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
    nama = {r[0] for r in c.execute("SELECT nama FROM kategori_kas")}
    assert c.execute("SELECT nama FROM kategori_kas WHERE id=?", (kid,)).fetchone()[0] == "Beban listrik"
    c.close()
    assert "Pelunasan liabilitas" in nama and "Pembayaran utang" not in nama and "Listrik" not in nama
    assert not any("utang" in n.lower() or "cicilan" in n.lower() for n in nama)


def test_acs_onu_diganti_dan_ping_lewat_wan(siap, monkeypatch):
    """ONU pelanggan diganti: nomor seri dari OLT menang atas id lama. Ping diarahkan ke PPPoE;
    bila ONU menolak perintahnya, status 'gagal' langsung dilaporkan."""
    import copy
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    assert k.get("/api/acs/budi").json()["perangkat"]["id"] == "ZTE-F609-ZTEGC1234567"   # id tersimpan
    baru = copy.deepcopy(acs.dev["ZTEGC1234567"])
    baru.update(_id="ZTE-F670L-ZTEGDBARU0001", _lastInform=datetime.utcnow().isoformat(timespec="milliseconds") + "Z",
                _deviceId={"_Manufacturer": "ZTE", "_ProductClass": "F670L", "_SerialNumber": "ZTEGDBARU0001"})
    acs.dev["ZTEGDBARU0001"] = baru
    # Belum ada data OLT: dua ONU sama-sama menyimpan username budi -> id tersimpan (ONU lama) dipakai
    assert k.get("/api/acs/budi").json()["perangkat"]["id"] == "ZTE-F609-ZTEGC1234567"
    # OLT kini melihat ONU baru untuk budi -> ONU baru yang dipakai dan id tersimpan diperbarui
    onu = main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK",
                         serial_number="ZTEGDBARU0001", pppoe_username="budi")
    main._latest_data = main._build_dashboard([], None, [onu])
    assert k.get("/api/acs/budi").json()["perangkat"]["id"] == "ZTE-F670L-ZTEGDBARU0001"
    main._latest_data = None
    assert k.get("/api/acs/budi").json()["perangkat"]["id"] == "ZTE-F670L-ZTEGDBARU0001"

    igd = baru["InternetGatewayDevice"]
    igd["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}, "Interface": {"_value": ""}}
    r = k.post("/api/acs/budi/ping", json={}).json()
    nilai = {p[0].rsplit(".", 1)[-1]: p[1] for p in acs.tugas[-1]["parameterValues"]}
    assert r["lewat_wan"] and nilai["Interface"] == "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1"
    r2 = k.post("/api/acs/budi/ping", json={"lewat_wan": False}).json()
    assert not r2["lewat_wan"] and "Interface" not in {p[0].rsplit(".", 1)[-1] for p in acs.tugas[-1]["parameterValues"]}
    # ONU menolak (fault) -> langsung gagal, perintah & fault dihapus (tidak menunggu, tidak antre)
    acs.antre, acs.alasan = True, "Task faulted"
    r3 = k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()
    assert r3["status"] == "gagal" and "9003" in r3["pesan"] and not acs.antrean and not acs.faults


def test_acs_ping_minimal_dan_detail_fault(siap, monkeypatch):
    """ZTE F609 menolak ping (9003): mode minimal hanya mengirim Host/jumlah/mulai; kolom yang ditolak disebut."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}}
    r = k.post("/api/acs/budi/ping", json={"minimal": True}).json()
    assert r["minimal"] and [p[0].rsplit(".", 1)[-1] for p in acs.tugas[-1]["parameterValues"]] == [
        "Host", "NumberOfRepetitions", "DiagnosticsState"]
    acs.antre, acs.alasan = True, "Task faulted"
    acs.fault_detail = {"faultCode": "9003", "setParameterValuesFault": [
        {"parameterName": "InternetGatewayDevice.IPPingDiagnostics.DataBlockSize", "faultCode": "9007"}]}
    r = k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()
    assert r["status"] == "gagal" and "DataBlockSize" in r["pesan"] and not acs.antrean and not acs.faults


def test_acs_ping_ikut_tipe_onu(siap, monkeypatch):
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {
        "DiagnosticsState": {"_value": "None", "_type": "xsd:string"},
        "NumberOfRepetitions": {"_value": 1, "_type": "xsd:int"}}
    k.post("/api/acs/budi/ping", json={"minimal": True})
    tipe = {p[0].rsplit(".", 1)[-1]: p[2] for p in acs.tugas[-1]["parameterValues"]}
    assert tipe == {"Host": "xsd:string", "NumberOfRepetitions": "xsd:int", "DiagnosticsState": "xsd:string"}


def test_acs_ping_bersihkan_tugas_tertahan(siap, monkeypatch):
    """Perintah ping lama yang tertahan (fault 9003) dihapus sebelum ping baru dikirim."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}}
    lama = "a" * 24
    acs.antrean[lama] = {"name": "setParameterValues", "parameterValues": [
        ["InternetGatewayDevice.IPPingDiagnostics.Host", "google.com", "xsd:string"]]}
    acs.antrean["b" * 24] = {"name": "reboot"}
    acs.faults.append({"_id": f"ZTE-F609-ZTEGC1234567:task_{lama}", "channel": f"task_{lama}",
                       "device": "ZTE-F609-ZTEGC1234567", "code": "cwmp.9003", "message": "Invalid arguments"})
    r = k.post("/api/acs/budi/ping", json={}).json()
    assert r["status"] == "selesai"
    assert lama not in acs.antrean and "b" * 24 in acs.antrean and not acs.faults   # tugas lain tidak disentuh
    kolom = [p[0].rsplit(".", 1)[-1] for p in acs.tugas[-1]["parameterValues"]]
    assert "Timeout" not in kolom and "DataBlockSize" not in kolom and kolom[-1] == "DiagnosticsState"


def test_acs_ping_segarkan_tidak_menumpuk(siap, monkeypatch):
    """Permintaan hasil ping diulang berkala dari browser; bila ONU tidak bisa diketuk, tidak ada perintah yang
    tertinggal (setiap permintaan berhasil atau dihapus lagi)."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}}
    r = k.post("/api/acs/budi/ping", json={}).json()
    acs.antre = True
    for _ in range(3):
        assert k.get(f"/api/acs/budi/ping?mulai={r['mulai']}&segarkan=true").json()["status"] == "menunggu"
    assert not acs.antrean


def test_kelola_kategori(siap):
    """Kategori buatan sendiri: bisa aset tetap; owner bisa menghapus & memindahkan catatannya."""
    main, o, k, m = siap
    kat = _kat(o)
    r = k.post("/api/keuangan/kategori", json={"nama": "OLT C DATA", "jenis": "keluar"}).json()
    salah = r["id"]
    a = k.post("/api/keuangan/kategori", json={"nama": "perangkat server", "jenis": "keluar", "umur_bulan": 48}).json()
    assert a["nama"] == "Aset: perangkat server"
    assert k.post("/api/keuangan/kategori", json={"nama": "x", "jenis": "masuk", "umur_bulan": 48}).status_code == 400
    assert k.post("/api/keuangan/kategori", json={"nama": "y", "jenis": "keluar", "umur_bulan": 12}).status_code == 400
    t = k.post("/api/keuangan/transaksi", json={"tanggal": "2026-10-05", "jenis": "keluar", "kategori_id": salah,
                                                "jumlah": 6_500_000, "keterangan": "OLT C-Data 4 port"}).json()
    assert o.get("/api/keuangan/ringkasan?periode=2026-10").json()["beban"] == 6_500_000   # salah: jadi beban
    daftar = {x["nama"]: x for x in o.get("/api/keuangan/kategori").json()["kategori"]}
    assert daftar["OLT C DATA"]["dipakai"] == 1 and not daftar["OLT C DATA"]["bawaan"] and daftar["Beban listrik"]["bawaan"]
    aset = kat["Aset: perangkat jaringan (OLT, router, switch, ONU, AP)"]
    assert k.delete(f"/api/keuangan/kategori/{salah}?pindah_ke={aset}").status_code == 403          # admin
    assert o.delete(f"/api/keuangan/kategori/{salah}").status_code == 400                            # dipakai
    assert o.delete(f"/api/keuangan/kategori/{salah}?pindah_ke={kat['Setoran modal']}").status_code == 400  # beda jenis
    assert o.delete(f"/api/keuangan/kategori/{kat['Beban listrik']}").status_code == 400             # bawaan
    assert o.delete(f"/api/keuangan/kategori/{salah}?pindah_ke={aset}").json()["dipindah"] == 1
    rk = o.get("/api/keuangan/ringkasan?periode=2026-10").json()
    assert rk["beli_aset"] == 6_500_000 and rk["beban"] == 6_500_000 // 48
    assert "OLT C DATA" not in _kat(o)
    assert o.delete(f"/api/keuangan/kategori/{a['id']}").json()["dipindah"] == 0


def test_transaksi_kembar_ditolak(siap):
    """Tombol Simpan tertekan dua kali: kiriman kedua yang persis sama ditolak, bukan dicatat dobel."""
    main, o, k, m = siap
    kat = _kat(o)
    body = {"tanggal": "2026-10-05", "jenis": "keluar", "kategori_id": kat["Beban listrik"], "jumlah": 50_000,
            "keterangan": "token"}
    assert k.post("/api/keuangan/transaksi", json=body).status_code == 200
    r = k.post("/api/keuangan/transaksi", json=body)
    assert r.status_code == 409 and "baru saja tercatat" in r.json()["detail"]
    assert k.post("/api/keuangan/transaksi", json={**body, "jumlah": 50_001}).status_code == 200   # beda nominal: boleh
    assert o.post("/api/keuangan/transaksi", json=body).status_code == 200                        # beda pencatat: boleh
    n = len([t for t in o.get("/api/keuangan/transaksi?periode=2026-10").json()["transaksi"] if t["sumber"] == "manual"])
    assert n == 3


def test_riwayat_transaksi_filter(siap):
    """Riwayat transaksi: rentang tanggal, metode, kategori, dan urutan terlama/terbaru."""
    main, o, k, m = siap
    kat = _kat(o)
    for tgl, jml, met in [("2026-08-02", 10_000, "tunai"), ("2026-09-15", 20_000, "transfer"), ("2026-10-01", 30_000, "tunai"),
                          ("2026-10-09", 40_000, "qris")]:
        assert k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": "keluar", "kategori_id": kat["Beban listrik"],
                                                       "jumlah": jml, "metode": met}).status_code == 200
    k.post("/api/keuangan/transaksi", json={"tanggal": "2026-09-20", "jenis": "keluar", "kategori_id": kat["Beban gaji & upah"],
                                            "jumlah": 99_000})
    jml = lambda **q: [t["jumlah"] for t in o.get("/api/keuangan/transaksi", params=q).json()["transaksi"] if t["sumber"] == "manual"]
    assert jml() == [40_000, 30_000, 99_000, 20_000, 10_000]                       # bawaan: semua waktu, terbaru dulu
    assert jml(urut="lama") == [10_000, 20_000, 99_000, 30_000, 40_000]
    assert jml(dari="2026-09-01", sampai="2026-10-01") == [30_000, 99_000, 20_000]
    assert jml(sampai="2026-09-30", dari="2026-09-16") == [99_000]
    assert jml(metode="tunai") == [30_000, 99_000, 10_000]          # 99.000: metode bawaan tunai
    assert jml(kategori_id=kat["Beban listrik"], metode="qris") == [40_000]
    r = o.get("/api/keuangan/transaksi", params={"dari": "2026-10-01"}).json()
    assert r["ringkasan"]["keluar"] == 70_000
    assert o.get("/api/keuangan/transaksi", params={"dari": "2026-13-01"}).status_code == 400


def test_dana_talangan_pemilik(siap):
    """Uang pribadi pemilik yang dipinjamkan ke usaha: kas & neraca benar, bukan modal/pendapatan;
    saldo kas terendah harian menunjukkan kapan kas sempat minus."""
    main, o, k, m = siap
    kat = _kat(o)
    t = lambda tgl, j, n, x: k.post("/api/keuangan/transaksi", json={"tanggal": tgl, "jenis": j, "kategori_id": kat[n], "jumlah": x})
    assert t("2026-08-01", "masuk", "Setoran modal", 1_000_000).status_code == 200
    assert t("2026-08-05", "keluar", "Beban bandwidth (upstream)", 1_500_000).status_code == 200    # kas sempat -500 rb
    rk = o.get("/api/keuangan/ringkasan?periode=2026-08").json()
    assert rk["kas_negatif"] and rk["kas_terendah"] == {"tanggal": "2026-08-05", "saldo": -500_000}
    # catat talangan pemilik di tanggal yang sama -> kas tidak lagi minus
    assert t("2026-08-05", "masuk", "Dana talangan pemilik (pinjaman)", 600_000).status_code == 200
    rk = o.get("/api/keuangan/ringkasan?periode=2026-08").json()
    assert not rk["kas_negatif"] and rk["saldo_akhir"] == 100_000
    assert rk["talangan_masuk"] == 600_000 and rk["modal_masuk"] == 1_000_000 and rk["pendapatan"] == 0
    assert rk["talangan_sisa"] == 600_000
    # dikembalikan sebagian bulan berikutnya
    assert t("2026-09-02", "masuk", "Pendapatan jasa pemasangan", 900_000).status_code == 200
    assert t("2026-09-03", "keluar", "Pengembalian dana talangan pemilik", 400_000).status_code == 200
    rk = o.get("/api/keuangan/ringkasan?periode=2026-09").json()
    assert rk["prive"] == 0 and rk["talangan_kembali"] == 400_000 and rk["talangan_sisa"] == 200_000
    assert rk["laba"] == 900_000 and rk["saldo_akhir"] == 100_000 + 900_000 - 400_000
    lap = o.get("/api/keuangan/laporan?periode=2026-09").json()
    p = lap["posisi"]
    assert p["seimbang"] and p["kewajiban"]["utang_pemilik"] == 200_000 and p["ekuitas"]["modal_disetor"] == 1_000_000
    assert lap["arus_kas"]["cocok"] and lap["arus_kas"]["bersih"]["pendanaan"] == -400_000
    assert o.get("/api/keuangan/keseluruhan").json()["neraca"]["seimbang"]


def test_valuasi(siap):
    """Bahan valuasi: MRR dari pelanggan aktif berbayar, nilai buku dari neraca, EBITDA bulan lengkap."""
    main, o, k, m = siap
    assert k.get("/api/keuangan/valuasi").status_code == 403          # admin tidak boleh
    v = o.get("/api/keuangan/valuasi").json()
    assert v["pelanggan_berbayar"] >= 1 and v["mrr"] > 0 and v["arr"] == v["mrr"] * 12
    assert v["arpu"] == round(v["mrr"] / v["pelanggan_berbayar"])
    assert v["nilai_buku"] == v["kas"] + v["aset_tetap_buku"] - v["utang"]
    assert len(v["bulan_dihitung"]) >= 1 and v["ebitda_tahunan"] == v["rata_bulanan"]["ebitda"] * 12
    assert not v["ttm"] and set(v["kualitas"]) >= {"churn_bulanan", "tingkat_tagih", "pertumbuhan_6_bulan",
                                                     "margin_ebitda", "bulan_data"}
    # MRR bersih: diskon pelanggan mengurangi pendapatan berulang
    p = next(x for x in o.get("/api/data-pelanggan").json()["pelanggan"] if x["status"] == "aktif" and not x["gratis"])
    o.put(f"/api/data-pelanggan/{p['username']}", json={"nama": p["nama"], "paket_id": p["paket_id"], "gratis": False,
                                                       "status": "aktif", "atur_secret": False, "diskon": 25000})
    v2 = o.get("/api/keuangan/valuasi").json()
    assert v2["mrr"] == v["mrr"] - 25000 and v2["mrr_kotor"] == v["mrr_kotor"]
    # ebitda = laba + penyusutan + bunga - bagian admin wilayah
    assert all(b["ebitda"] == b["laba"] + b["penyusutan"] + b["bunga"] - (b["bagian_admin_wilayah"] - b["bagian_admin_tercatat"])
               for b in v2["bulan_dihitung"])


def test_keandalan_backup_harian_healthz_dan_bayar_ganda(siap):
    main, o, k, m = siap
    main.CONFIG["TELEGRAM_OWNER_CHAT_ID"] = "222222"
    # database memakai WAL; salinan backup berupa satu berkas biasa
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
    assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    c.close()
    main.proses_backup_harian(datetime(2026, 10, 11, 3))          # Minggu: berbunyi + nota
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 12, 3))          # Senin: tetap dikirim, senyap
    dok = [x["data"] for x in main._terkirim if "caption" in x["data"]]
    assert dok and all(d.get("disable_notification") == "true" for d in dok)
    b = sqlite3.connect(os.path.join(main._folder_backup(), "billing-2026-10-12.db"))
    assert b.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    b.close()
    main.CONFIG["BACKUP_KIRIM_HARIAN"] = False
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 13, 3))
    assert not [x for x in main._terkirim if "caption" in x["data"]]
    # /healthz publik: sehat setelah putaran, 503 bila loop macet
    x = klien(main)
    main._tandai_putaran()
    assert x.get("/healthz").json()["ok"] is True
    main._putaran["terakhir"] -= 3600
    assert x.get("/healthz").status_code == 503
    main._tandai_putaran()
    # tandai lunas dua kali: tanggal bayar pertama tidak tertimpa
    o.post("/api/tagihan/buat?periode=2026-10")
    tid = o.get("/api/tagihan?periode=2026-10").json()["tagihan"][0]["id"]
    assert o.post(f"/api/tagihan/{tid}/lunas", json={"tanggal": "2026-10-05", "metode": "tunai"}).json() == {"ok": True}
    r = o.post(f"/api/tagihan/{tid}/lunas", json={"tanggal": "2026-10-06", "metode": "qris"}).json()
    assert r.get("sudah_lunas") is True
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
    assert c.execute("SELECT tgl_bayar, metode_bayar FROM tagihan WHERE id=?", (tid,)).fetchone() == ("2026-10-05", "tunai")
    c.close()


def test_tunggakan_dan_kwitansi(siap):
    main, o, k, m = siap
    for per in ("2026-08", "2026-09", "2026-10"):
        assert o.post(f"/api/tagihan/buat?periode={per}").status_code == 200
    t10 = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    t08 = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-08").json()["tagihan"]}
    # ani bayar Agustus; budi bayar semuanya
    o.post(f"/api/tagihan/{t08['ani']['id']}/lunas", json={"tanggal": "2026-08-03", "metode": "transfer"})
    for per in ("2026-08", "2026-09", "2026-10"):
        b = next(x for x in o.get(f"/api/tagihan?periode={per}").json()["tagihan"] if x["username"] == "budi")
        o.post(f"/api/tagihan/{b['id']}/lunas", json={"tanggal": "2026-10-01", "metode": "tunai"})
    d = k.get("/api/tagihan/tunggakan").json()
    per = {g["username"]: g for g in d["pelanggan"]}
    assert "budi" not in per and "server" not in per
    assert per["ani"]["bulan"] == 2 and per["dwi"]["bulan"] == 3
    assert per["dwi"]["total"] == sum(t["jumlah"] for t in per["dwi"]["tagihan"])
    assert per["dwi"]["hari_telat"] >= per["ani"]["hari_telat"]          # umur dari jatuh tempo tertua
    assert d["pelanggan"][0]["username"] == "dwi"                         # paling lama di atas
    assert d["total"] == per["ani"]["total"] + per["dwi"]["total"]
    assert sum(v["pelanggan"] for v in d["kelompok"].values()) == 2
    assert m.get("/api/tagihan/tunggakan").status_code == 403             # mitra tidak boleh
    # kwitansi: hanya untuk yang lunas
    assert o.get(f"/api/tagihan/{t10['ani']['id']}/kwitansi").status_code == 400
    kw = o.get(f"/api/tagihan/{t08['ani']['id']}/kwitansi").json()
    assert kw["nomor"] == f"KW/202608/{t08['ani']['id']:05d}" and kw["metode_bayar"] == "transfer"
    assert kw["sisa_bulan"] == 2 and kw["sisa_total"] == per["ani"]["total"]
    h = o.get(f"/kwitansi/{t08['ani']['id']}")
    assert h.status_code == 200 and "KWITANSI" in h.text and "Agustus 2026" in h.text and "LUNAS" in h.text
    x = klien(main)
    x.follow_redirects = False
    assert x.get(f"/kwitansi/{t08['ani']['id']}").status_code == 303     # wajib login
    assert m.get(f"/api/tagihan/{t08['ani']['id']}/kwitansi").status_code == 403


def test_pengingat_wa_massal(siap):
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-09")
    # pengaturan teks pesan
    r = o.put("/api/pengaturan", json={"nilai": {"NAMA_USAHA": "Indeso Net",
                                                 "INFO_BAYAR": "Transfer BRI 1234 a.n. Arif\nKirim bukti ke nomor ini.",
                                                 "TEMPLATE_PENGINGAT": "Halo {nama}, tagihan {usaha}:\n{rincian}\nTotal {total}\n{cara_bayar}"}})
    assert r.json()["berubah"] == 3
    assert o.put("/api/pengaturan", json={"nilai": {"INFO_BAYAR": "   "}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"NAMA_USAHA": "x" * 61}}).status_code == 400
    p = k.get("/api/pesan-wa").json()
    assert p == {"usaha": "Indeso Net", "cara_bayar": "Transfer BRI 1234 a.n. Arif\nKirim bukti ke nomor ini.",
                 "template": "Halo {nama}, tagihan {usaha}:\n{rincian}\nTotal {total}\n{cara_bayar}", "qris": False}
    assert m.get("/api/pesan-wa").status_code == 403
    # tersimpan permanen (dimuat ulang saat restart)
    main.CONFIG["NAMA_USAHA"] = "lain"
    main._muat_pengaturan()
    assert main.CONFIG["NAMA_USAHA"] == "Indeso Net"
    # catatan pengingat muncul di tunggakan
    d = o.get("/api/tagihan/tunggakan").json()
    assert d["jeda_pengingat_hari"] == 3 and all(g["diingatkan"] is None for g in d["pelanggan"])
    assert k.post("/api/tagihan/pengingat", json={"username": "ani", "total": 150000, "bulan": 1}).status_code == 200
    assert k.post("/api/tagihan/pengingat", json={"username": "tidakada"}).status_code == 404
    assert m.post("/api/tagihan/pengingat", json={"username": "ani"}).status_code == 403
    per = {g["username"]: g for g in o.get("/api/tagihan/tunggakan").json()["pelanggan"]}
    assert per["ani"]["diingatkan"] and per["dwi"]["diingatkan"] is None


def test_abaikan_peringatan_kas_minus(siap):
    main, o, k, m = siap
    kat = _kat(o)
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2026-08-05", "jenis": "keluar",
                                                     "kategori_id": kat["Beban bandwidth (upstream)"], "jumlah": 500_000}).status_code == 200
    assert o.get("/api/keuangan/ringkasan?periode=2026-08").json()["kas_negatif"]       # untuk cek saat tutup buku
    # buku masih terbuka: belum diperingatkan di ikhtisar kumulatif
    assert not any("negatif" in p for p in o.get("/api/keuangan/keseluruhan").json()["peringatan"])
    assert o.post("/api/keuangan/tutup-buku/2026-08", json={"catatan": ""}).status_code == 200
    assert any("Agustus 2026" in p for p in o.get("/api/keuangan/keseluruhan").json()["peringatan"])
    assert k.post("/api/keuangan/abaikan-kas-minus", json={"periode": "2026-08"}).status_code == 403   # hanya owner
    assert o.post("/api/keuangan/abaikan-kas-minus", json={"periode": "2999-01"}).status_code == 400
    assert o.post("/api/keuangan/abaikan-kas-minus", json={"periode": "2026-08"}).status_code == 200
    rk = o.get("/api/keuangan/ringkasan?periode=2026-08").json()
    assert not rk["kas_negatif"] and rk["kas_negatif_diabaikan"] and rk["saldo_akhir"] == -500_000   # angka tetap
    assert not any("Agustus 2026" in p for p in o.get("/api/keuangan/keseluruhan").json()["peringatan"])
    # bulan sesudahnya tetap diperingatkan
    assert o.get("/api/keuangan/ringkasan?periode=2026-09").json()["kas_negatif"]
    assert o.post("/api/keuangan/abaikan-kas-minus", json={"periode": ""}).status_code == 200
    assert o.get("/api/keuangan/ringkasan?periode=2026-08").json()["kas_negatif"]


class FakeOLTTelnet:
    """Server telnet tiruan mirip CLI C-Data FD1602S-B1: catat perintah yang diterima."""
    def __init__(self, tolak_onu=None, save_di_enable=False, tolak_awalan=(), wan_olt=(), sn=None, mati_setelah=1,
                 hapus_gagal=False, offline=(), tanpa_run=False, akun_olt=None):
        import socket, threading
        self.perintah, self.tolak_onu, self.save_di_enable = [], tolak_onu, save_di_enable
        self.wan_olt = set(wan_olt)          # {"2 5", ...}: ONU yang WAN PPPoE-nya disimpan OLT
        self.akun_olt = dict(akun_olt or {})  # {"2 5": "budi"}: akun PPPoE yang disimpan OLT (show ont info)
        # Seperti hasil aktivasi dari OLT: index 0 dipakai jalur internet & TR-069, jadi `no ont ipconfig` ditolak
        # ("The IP interface has been used") sampai keduanya dilepas (teruji di FD1602S-B1, ONU 2/6).
        self.inet, self.tr069_ip = set(wan_olt), set(wan_olt)
        self.tolak_awalan = tuple(tolak_awalan)
        self.sn = dict(sn or {})             # {"1 1": "ZTEG..."}: SN yang tercantum di show ont info
        self.mati_setelah = mati_setelah     # setelah restore-factory: N kali show ont info masih Online, lalu Offline
        self.hapus_gagal = hapus_gagal       # `no ont ipconfig` diterima tapi WAN tetap ada
        self.offline, self.hitung_reset, self.terhapus = set(offline), {}, set()
        self.tanpa_run = tanpa_run           # firmware yang show ont info-nya tanpa "Run state"
        self.srv = socket.socket(); self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0)); self.srv.listen(1); self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._layani, daemon=True).start()

    def _layani(self):
        while True:
            c, _ = self.srv.accept()
            try:
                self._sesi(c)
            except SystemExit:
                pass
            finally:
                c.close()

    def _sesi(self, c):
        f = c.makefile("rb")
        kirim = lambda t: c.sendall(t.encode())
        c.sendall(bytes([255, 251, 1, 255, 251, 3]) + b"User Access Verification\r\n\r\nUser name:")
        def baris():
            b = f.readline()
            if not b:
                raise SystemExit
            while b and b[:1] == b"\xff":
                b = b[3:]
            return b.decode(errors="replace").strip()
        baris(); kirim("Password:")
        if baris() != "rahasiaOLT":
            kirim("\r\n% Authentication failed.\r\nUser name:"); c.close(); return
        prompt = "FD1602S-B1>"
        kirim("\r\n" + prompt)
        while True:
            b = baris()
            if not b and f.closed:
                return
            self.perintah.append(b)
            out = ""
            if b == "enable": prompt = "FD1602S-B1#"
            elif b == "config": prompt = "FD1602S-B1(config)#"
            elif b.startswith("interface gpon"): prompt = "FD1602S-B1(config-interface-gpon-0/0)#"
            elif b == "exit": prompt = "FD1602S-B1(config)#"
            elif b == "end": prompt = "FD1602S-B1#"
            elif b == "save" and self.save_di_enable and prompt != "FD1602S-B1#": out = "% Unknown command.\r\n"
            elif b == "save":
                kirim("\r\nAre you sure to save the configuration? (y/n):")
                self.perintah.append(baris()); out = "Saving current configuration...\r\n--More ( Press 'Q' to quit )--"
            elif self.tolak_onu and b.startswith(f"ont tr069 {self.tolak_onu}"): out = "% ONT does not exist.\r\n"
            elif self.tolak_awalan and b.startswith(self.tolak_awalan): out = "% Unknown command.\r\n"
            elif b.startswith("show ont ipconfig "):
                # OLT asli: ONU offline selalu "does not configure", walau PPPoE-nya tersimpan (ONU 2/6).
                kk = b[len("show ont ipconfig "):]
                out = ("-" * 40 + "\r\n  ONT IP host index        : 0\r\n  ONT config type          : PPPOE\r\n"
                       if kk in self.wan_olt and kk not in self.offline else "  Error: The ONT does not configure IP information\r\n")
            elif re.match(r"no ont ipconfig \d+ \d+ ip-index 0$", b):
                kk = " ".join(b.split()[3:5])
                if kk in self.inet or kk in self.tr069_ip:
                    out = "Error: The IP interface has been used.\r\n"
                elif not self.hapus_gagal:
                    self.wan_olt.discard(kk)
                    self.akun_olt.pop(kk, None)
            elif re.match(r"no ont internet-config \d+ \d+$", b):
                self.inet.discard(" ".join(b.split()[3:5]))
            elif re.match(r"ont tr069 \d+ \d+ ip-index unbind$", b):
                self.tr069_ip.discard(" ".join(b.split()[2:4]))
            elif re.match(r"ont tr069 \d+ \d+ ip-index 0$", b):
                self.tr069_ip.add(" ".join(b.split()[2:4]))
            elif re.match(r"ont internet-config \d+ \d+ ip-index 0$", b):
                self.inet.add(" ".join(b.split()[2:4]))
            elif re.match(r"ont ipconfig \d+ \d+ ip-index 0 pppoe ", b):
                self.wan_olt.add(" ".join(b.split()[2:4]))
                self.akun_olt[" ".join(b.split()[2:4])] = b.split()[7]
            elif b.startswith("ont delete"):
                kirim("\r\nAre you sure to delete the ONT? (y/n):")
                self.perintah.append(baris())
                self.terhapus.add(" ".join(b.split()[2:4]))
            elif b.startswith("ont restore-factory"):
                kirim("\r\nAre you sure to restore the ONT factory configuration? (y/n):")
                self.perintah.append(baris())
                self.hitung_reset[" ".join(b.split()[2:4])] = self.mati_setelah
            elif b.startswith("ont reboot"):
                kirim("\r\nAre you sure to reboot the ONT? (y/n):")
                self.perintah.append(baris())
            elif b == "show current-config":
                out = ("Current configuration:\r\n!\r\nont-line-profile gpon profile-id 0 profile-name line-profile_0\r\n #tcont 0 dba-profile-id 0\r\n"
                       "  commit\r\n exit\r\n!\r\n--More ( Press 'Q' to quit )--")
                kirim("\r\n" + out); f.read(1)
                out = ("#dot1p-mapping-table table-id 0\r\ninterface gpon 0/0\r\n"
                       ' ont add 1 1 sn-auth "ZTEGD33C6275" ont-lineprofile-id 0 ont-srvprofile-id 0\r\n'
                       "  ont tr069 1 1 tr069-management enable\r\n"
                       "  ont tr069 1 1 acs-url http://10.99.0.1:7547  acs-username X acs-password Y\r\n"
                       ' ont add 1 2 sn-auth "ZTEGD5D276C6" mult-srv-profile profile-id 0\r\n'
                       ' ont add 2 1 sn-auth "FHTT9D2674A0" mult-srv-profile profile-id 0\r\n'
                       ' ont add 2 2 sn-auth "ZTEGD08EDDF5" mult-srv-profile profile-id 0\r\n'
                       "exit\r\n!\r\ninterface vlanif 1\r\n ip address 192.168.2.100 24\r\nexit\r\nend\r\n")
            elif b.startswith("show ont info"):
                kk = " ".join(b.split()[3:5])
                if kk in self.terhapus:
                    out = "% The ONT does not exist.\r\n"
                else:
                    n = self.hitung_reset.get(kk)
                    if n is not None:
                        self.hitung_reset[kk] = n - 1
                    run = "Offline" if kk in self.offline or (n is not None and n <= 0) else "Online"
                    sn = f"  SN                   : {self.sn[kk]} ({self.sn[kk][:4]}-{self.sn[kk][4:]})\r\n" if kk in self.sn else ""
                    wan = ("  ONT IP host index        : 0\r\n  ONT config type          : PPPOE\r\n"
                           f"  PPPOE username           : {self.akun_olt.get(kk, 'X')}\r\n"
                           "  PPPOE password           : RahasiaPPPoE\r\n" if kk in self.wan_olt else "")
                    out = (("" if self.tanpa_run else f"  Run state            : {run}\r\n") + "  Config state         : success\r\n"
                           + sn + "  Authentic mode       : sn-auth\r\n" + "-" * 60 + "\r\n" + wan + "-" * 60 + "\r\n")
            if "--More" in out:
                kirim("\r\n" + out); f.read(1); out = "OK\r\n"
            try:
                kirim("\r\n" + out + prompt)
            except OSError:
                return


def test_olt_kirim_tr069(siap):
    main, o, k, m = siap
    assert o.get("/api/olt/tr069").json()["aktif"] is False
    assert o.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 3}]}).status_code == 503
    olt = FakeOLTTelnet(tolak_onu="1 5")
    main.CONFIG.update(OLT_HOST="127.0.0.1", OLT_TELNET_PORT=olt.port, OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT",
                       ACS_ONU_USER="INDESO", ACS_ONU_PASS="Sandi26")
    r = k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 3}, {"pon": "0/0/1", "onu_id": 5},
                                               {"pon": "0/0/2", "onu_id": 1}]})
    assert r.status_code == 200, r.text
    d = r.json()
    assert [h["ok"] for h in d["hasil"]] == [True, False, True] and "does not exist" in d["hasil"][1]["pesan"]
    assert d["tersimpan"] is True
    p = olt.perintah
    assert p[:3] == ["enable", "config", "interface gpon 0/0"]
    assert "ont tr069 1 3 tr069-management enable" in p
    assert "ont tr069 1 3 acs-url http://10.99.0.1:7547 acs-username INDESO acs-password Sandi26" in p
    assert "ont tr069 2 1 inform enable interval 900" in p
    assert not any(x.startswith("ont tr069 1 5 acs-url") for x in p)      # berhenti setelah ditolak
    assert p[-3:] == ["save", "y", "end"]                                 # selalu disimpan, konfirmasi dijawab
    # firmware yang menerima save hanya di mode enable: dicoba ulang setelah end
    olt3 = FakeOLTTelnet(save_di_enable=True)
    main.CONFIG.update(OLT_TELNET_PORT=olt3.port)
    d = k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 3}]}).json()
    assert d["tersimpan"] is True and olt3.perintah[-5:] == ["save", "end", "save", "y", "end"]
    # alamat aneh ditolak sebelum telnet (tidak bisa menyisipkan perintah)
    assert k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1\nreboot", "onu_id": 3}]}).status_code == 400
    assert m.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 3}]}).status_code == 403
    # sandi telnet salah
    olt2 = FakeOLTTelnet()
    main.CONFIG.update(OLT_TELNET_PORT=olt2.port, OLT_TELNET_PASS="salah")
    r = k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 3}]})
    assert r.status_code == 502 and "ditolak" in r.json()["detail"]



def test_skrip_push_tr069_semua_onu(tmp_path):
    """deploy/indeso/push-tr069.py: baca ONU dari show current-config, lewati yang sudah ada / bukan ZTE,
    kirim, save, lalu cek Config state. Tanpa --kirim tidak mengubah apa pun."""
    import subprocess
    skrip = os.path.join(ROOT, "deploy", "indeso", "push-tr069.py")
    env = dict(os.environ, MIKROTIK_PASSWORD="x", TELEGRAM_BOT_TOKEN="x", TELEGRAM_CHAT_ID="1", OLT_HOST="127.0.0.1",
               OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT", ACS_ONU_USER="INDESO", ACS_ONU_PASS="Sandi26",
               GENIEACS_URL="")
    olt = FakeOLTTelnet()
    env["OLT_TELNET_PORT"] = str(olt.port)
    r = subprocess.run([sys.executable, skrip], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "4 ONU di OLT · 2 akan dikirim" in r.stdout and "dilewati (sudah ada)" in r.stdout and "bukan ZTE" in r.stdout
    assert not any(p.startswith("ont tr069") for p in olt.perintah)          # tanpa --kirim: hanya membaca
    olt.perintah.clear()
    r = subprocess.run([sys.executable, skrip, "--kirim"], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    p = olt.perintah
    assert "ont tr069 1 2 acs-url http://10.99.0.1:7547 acs-username INDESO acs-password Sandi26" in p
    assert "ont tr069 2 2 inform enable interval 900" in p
    assert not any(x.startswith("ont tr069 1 1 ") or x.startswith("ont tr069 2 1 ") for x in p)   # sudah ada / Fiberhome
    assert "save" in p and "show ont info 1 2" in p and "show ont info 2 2" in p
    assert "2 dari 2 berhasil" in r.stdout and "TERSIMPAN" in r.stdout and "config success" in r.stdout
    # hanya satu ONU tertentu
    olt.perintah.clear()
    r = subprocess.run([sys.executable, skrip, "--kirim", "--onu", "2/1"], env=env, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert "1 akan dikirim" in r.stdout and any(x.startswith("ont tr069 2 1 acs-url") for x in olt.perintah)


def test_ekspor_csv_pelanggan_tagihan_tunggakan(siap):
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-09")
    o.post("/api/tagihan/buat?periode=2026-10")
    o.put("/api/data-pelanggan/ani", json={"nama": "=HYPERLINK(\"x\")", "paket_id": 1, "status": "aktif", "atur_secret": False})
    r = k.get("/api/ekspor/pelanggan")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    teks = r.content.decode("utf-8-sig")
    baris = teks.splitlines()
    assert baris[0].startswith("ID pelanggan;Username;Nama;Alamat;No. HP;Paket")
    import csv as _csv
    ani = next(x[1:] for x in _csv.reader(baris, delimiter=";") if x[1] == "ani")
    assert ani[1] == "'=HYPERLINK(\"x\")"                                 # formula dinetralkan
    assert any(";budi;" in b and b.startswith("463376-1-") and b.endswith(";2;300000") for b in baris)
    t = k.get("/api/ekspor/tagihan?periode=2026-10").content.decode("utf-8-sig").splitlines()
    assert t[0].startswith("ID pelanggan;Username;Nama;No. HP;Periode;Jumlah") and len(t) == 4
    assert k.get("/api/ekspor/tagihan?periode=salah").status_code == 400
    g = k.get("/api/ekspor/tunggakan").content.decode("utf-8-sig").splitlines()
    assert g[0].startswith("ID pelanggan;Username;Nama") and any(";2026-09, 2026-10;" in b for b in g)
    for url in ("/api/ekspor/pelanggan", "/api/ekspor/tagihan?periode=2026-10", "/api/ekspor/tunggakan"):
        assert m.get(url).status_code == 403



def test_prorata_diskon_dan_pasang_baru(siap):
    main, o, k, m = siap
    h = main._hitung_tagihan
    assert h(150000, 0, None, "2026-10") == (150000, "2026-10-05", None)
    assert h(150000, 0, "2026-10-01", "2026-10")[0] == 150000                      # pasang tgl 1 = penuh
    j, jt, cat = h(150000, 0, "2026-10-20", "2026-10")                              # 12 dari 31 hari
    assert j == 58000 and jt == "2026-10-27" and "prorata 12/31" in cat
    assert h(150000, 10000, "2026-10-20", "2026-11") == (140000, "2026-11-05", "diskon Rp 10.000")
    assert h(150000, 0, "2026-11-03", "2026-10") is None                            # belum berlangganan
    assert h(150000, 150000, None, "2026-10") is None                               # diskon penuh
    # diskon & tanggal pasang lewat ubah pelanggan
    assert o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "diskon": 25000, "tgl_pasang": "2026-08-15",
                                                   "atur_secret": False}).status_code == 200
    o.post("/api/tagihan/buat?periode=2026-10")
    tb = next(t for t in o.get("/api/tagihan?periode=2026-10").json()["tagihan"] if t["username"] == "budi")
    assert tb["jumlah"] == 125000 and tb["catatan"] == "diskon Rp 25.000"
    assert o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "diskon": -5, "atur_secret": False}).status_code == 400
    # tambah pelanggan (data saja): tagihan prorata; tidak menyentuh MikroTik maupun Keuangan
    hari = datetime.now()
    tgl = hari.strftime("%Y-%m-%d")
    r = k.post("/api/data-pelanggan", json={"username": "eko", "nama": "Eko Baru", "no_hp": "0812", "paket_id": 2,
                                            "tgl_pasang": tgl})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["id_pelanggan"].startswith("463376-1-") and "eko" not in main._mt.secret
    if hari.day > 1:
        assert d["tagihan"] and "prorata" in d["tagihan"]["catatan"] and d["tagihan"]["jumlah"] < 200000
    assert not o.get("/api/keuangan/transaksi?periode=" + tgl[:7]).json()["transaksi"]
    assert "eko" in o.get("/api/aktivitas").text
    # ditolak: username sudah ada (juga beda huruf besar/kecil), tanggal masa depan, username tidak sah, mitra
    assert k.post("/api/data-pelanggan", json={"username": "EKO", "nama": "X", "paket_id": 1, "tgl_pasang": tgl}).status_code == 409
    besok = (hari + timedelta(days=1)).strftime("%Y-%m-%d")
    assert k.post("/api/data-pelanggan", json={"username": "fani", "nama": "X", "paket_id": 1, "tgl_pasang": besok}).status_code == 400
    assert k.post("/api/data-pelanggan", json={"username": "a b", "nama": "X", "paket_id": 1, "tgl_pasang": tgl}).status_code == 400
    assert m.post("/api/data-pelanggan", json={"username": "gani", "nama": "X", "paket_id": 1, "tgl_pasang": tgl}).status_code == 403
    assert k.post("/api/pasang-baru", json={"username": "gani", "nama": "X", "paket_id": 1, "tgl_pasang": tgl}).status_code in (404, 405)
    assert k.get("/api/mikrotik/profil").json()["profil"][1] == {"nama": "paket-10mbps", "mbps": 10.0}


def test_perangkat_wifi_dicocokkan_dengan_mac_tersambung(app):
    """Fiberhome: tabel host (DHCP) masih 'aktif' untuk HP yang sudah pergi; yang dihitung tersambung
    hanya MAC yang ada di daftar AssociatedDevice WiFi."""
    main = app
    v = lambda x: {"_value": x}
    igd = {"LANDevice": {"1": {
        "WLANConfiguration": {
            "1": {"SSID": v("Awas ada JULE"), "Enable": v(True), "TotalAssociations": v("0"), "AssociatedDevice": {}},
            "5": {"SSID": v("KANJENG MAMI"), "Enable": v(True), "TotalAssociations": v("1"),
                  "AssociatedDevice": {"1": {"AssociatedDeviceMACAddress": v("2e:77:f7:b0:08:08")}}}},
        "Hosts": {"Host": {
            "1": {"HostName": v("realme-C11"), "IPAddress": v("192.168.1.2"), "MACAddress": v("9A:0F:D3:C1:45:29"),
                  "Active": v(True), "InterfaceType": v("802.11")},
            "2": {"HostName": v("OPPO-A57"), "IPAddress": v("192.168.1.9"), "MACAddress": v("2E:77:F7:B0:08:08"),
                  "Active": v(True), "InterfaceType": v("802.11")},
            "3": {"HostName": v("PC"), "IPAddress": v("192.168.1.5"), "MACAddress": v("AA:AA:AA:AA:AA:AA"),
                  "Active": v(True), "InterfaceType": v("Ethernet")}}}}}}
    r = main._ringkas_perangkat({"_id": "x", "_deviceId": {}, "InternetGatewayDevice": igd})
    per = {h["nama"]: h for h in r["perangkat"]}
    assert per["OPPO-A57"]["aktif"] and per["OPPO-A57"]["wifi"] == "KANJENG MAMI"
    assert not per["realme-C11"]["aktif"] and "tidak sedang tersambung" in per["realme-C11"]["catatan"]
    assert per["PC"]["aktif"]                                  # kabel tidak terpengaruh
    assert r["perangkat_aktif"] == 2 and r["perangkat_wifi"] == 1
    # ONU yang tidak memberi daftar MAC WiFi: tetap memakai status dari tabel host
    for w in igd["LANDevice"]["1"]["WLANConfiguration"].values():
        w["AssociatedDevice"] = {}
    r = main._ringkas_perangkat({"_id": "x", "_deviceId": {}, "InternetGatewayDevice": igd})
    assert r["perangkat_aktif"] == 3


def test_kunci_komisi_mitra(siap):
    """Tagihan bulan X = hasil kerja bulan X-1 (pelanggan membayar di muka), dibayar awal X; terkunci saat tutup
    buku X-1 atau manual oleh owner."""
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-09")
    tg = {t["username"]: t["id"] for t in o.get("/api/tagihan?periode=2026-09").json()["tagihan"]}
    o.post(f"/api/tagihan/{tg['budi']}/lunas", json={"tanggal": "2026-09-05", "metode": "tunai"})
    assert m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]["total"] == 10000
    # owner kunci manual dengan angka disepakati; admin & mitra tidak boleh
    assert k.post("/api/keuangan/insentif/2026-09/kunci", json={"total": 260000}).status_code == 403
    assert o.post("/api/keuangan/insentif/2999-01/kunci", json={}).status_code == 400
    assert o.post("/api/keuangan/insentif/2026-09/kunci", json={"total": 260000}).json()["total"] == 260000
    # pembayaran susulan tidak mengubah komisi yang sudah dikunci
    o.post(f"/api/tagihan/{tg['ani']}/lunas", json={"tanggal": "2026-09-20", "metode": "tunai"})
    d = m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]
    assert d["total"] == 260000 and d["final"] is True and d["dibayar_bulan"] == "2026-09" and "pelanggan" not in d
    assert d["kerja_bulan"] == "2026-08"
    rk = next(b for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"] if b["periode"] == "2026-09")
    assert rk["terhitung"] == 260000 and rk["terkunci"]["sumber"] == "manual"
    # buka kunci -> dihitung ulang (budi + ani lunas = 20.000)
    assert o.delete("/api/keuangan/insentif/2026-09/kunci").status_code == 200
    assert m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]["total"] == 20000
    # tutup buku Agustus (bulan kerjanya) mengunci otomatis tagihan September; tutup buku September tidak
    assert o.post("/api/keuangan/tutup-buku/2026-09", json={"catatan": ""}).status_code == 200
    assert m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]["final"] is False
    assert o.post("/api/keuangan/tutup-buku/2026-08", json={"catatan": ""}).status_code == 200
    o.post(f"/api/tagihan/{tg['dwi']}/lunas", json={"tanggal": "2026-10-02", "metode": "tunai"})
    ins = m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]
    assert ins["total"] == 20000 and ins["final"]
    assert o.post("/api/keuangan/tutup-buku/2026-08/buka", json={"alasan": "koreksi"}).status_code == 200
    assert m.get("/api/mitra/pelanggan?periode=2026-09").json()["insentif"]["total"] == 30000
    # akun mitra: bulan sebelum tagihan pertama (September) tidak ditampilkan
    d = m.get("/api/mitra/pelanggan?periode=2026-07").json()
    assert d["periode"] == "2026-09" and d["awal"] == "2026-09"
    assert "hasil kerja Agustus 2026" in o.get("/api/aktivitas").text


def test_komisi_bulan_sebelum_penagihan(siap):
    """Data nyata: Penagihan baru dipakai (hanya ada tagihan bulan depan), transaksi keuangan sudah sejak
    September. Daftar komisi tetap menampilkan September s/d bulan tagihan; tutup buku bulan tanpa
    tagihan tidak mengunci di Rp0; owner kunci manual Rp260.000."""
    main, o, k, m = siap
    kat = _kat(o)
    assert k.post("/api/keuangan/transaksi", json={"tanggal": "2026-09-03", "jenis": "masuk", "kategori_id": kat["Setoran modal"],
                                                     "jumlah": 1_000_000}).status_code == 200
    o.post("/api/tagihan/buat?periode=2026-11")
    rk = {b["periode"]: b for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"]}
    assert {"2026-09", "2026-10", "2026-11"} <= set(rk)
    assert rk["2026-09"]["ada_tagihan"] is False and rk["2026-11"]["ada_tagihan"] is True
    assert o.post("/api/keuangan/tutup-buku/2026-09", json={"catatan": ""}).status_code == 200
    rk = {b["periode"]: b for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"]}
    assert rk["2026-09"]["terkunci"] is None                       # tidak terkunci otomatis di Rp0
    assert o.post("/api/keuangan/insentif/2026-09/kunci", json={"total": 260000}).status_code == 200
    rk = {b["periode"]: b for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"]}
    assert rk["2026-09"]["terhitung"] == 260000 and rk["2026-09"]["sisa"] == 260000


def test_komisi_mulai_bulan(siap):
    main, o, k, m = siap
    kat = _kat(o)
    k.post("/api/keuangan/transaksi", json={"tanggal": "2026-08-03", "jenis": "masuk", "kategori_id": kat["Setoran modal"], "jumlah": 5000})
    o.post("/api/tagihan/buat?periode=2026-11")
    per = lambda: [b["periode"] for b in o.get("/api/keuangan/insentif?sampai=2026-10").json()["rekap"]]
    assert "2026-08" in per()
    assert k.post("/api/keuangan/insentif/2026-10/mulai").status_code == 403
    assert o.post("/api/keuangan/insentif/2026-10/mulai").status_code == 200
    assert per() == ["2026-11", "2026-10"]
    o.post("/api/keuangan/insentif/2026-10/kunci", json={"total": 260000})
    d = o.get("/api/keuangan/insentif?sampai=2026-10").json()
    assert d["ringkasan"]["tertunggak"] == 260000 + next(b["sisa"] for b in d["rekap"] if b["periode"] == "2026-11")
    # tersimpan permanen & bisa dikosongkan lagi lewat Pengaturan
    main.CONFIG["KOMISI_MULAI"] = ""
    main._muat_pengaturan()
    assert main.CONFIG["KOMISI_MULAI"] == "2026-10"
    assert o.put("/api/pengaturan", json={"nilai": {"KOMISI_MULAI": "2026-13"}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"KOMISI_MULAI": ""}}).status_code == 200
    assert "2026-08" in per()


def test_acs_ping_tertahan_dibersihkan_berkala_dan_pesan_jelas(siap, monkeypatch):
    """Tanpa antre: sisa perintah apa pun di GenieACS yang lebih tua dari 3 menit (dari web GenieACS / versi lama)
    dihapus berkala beserta fault-nya; perintah yang baru saja dibuat dibiarkan. Pesan gagal menyebut bagian &
    alasannya."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    detail = {"faultCode": "9003", "faultString": "Invalid arguments", "setParameterValuesFault": [
        {"parameterName": "InternetGatewayDevice.IPPingDiagnostics.", "faultCode": "9002", "faultString": "Internal error"}]}
    assert main._rincian_fault(detail) == ["IPPingDiagnostics: Internal error (9002)"]
    lama, baru = "c" * 24, "d" * 24
    jam_lalu = (datetime.utcnow() - timedelta(hours=1)).isoformat() + "Z"
    pv = [["InternetGatewayDevice.IPPingDiagnostics.DiagnosticsState", "Requested", "xsd:string"]]
    acs.antrean[lama] = {"name": "setParameterValues", "parameterValues": pv, "device": "DEV1", "timestamp": jam_lalu}
    acs.antrean[baru] = {"name": "setParameterValues", "parameterValues": pv, "device": "DEV1",
                         "timestamp": datetime.utcnow().isoformat() + "Z"}
    acs.antrean["e" * 24] = {"name": "reboot", "device": "DEV1", "timestamp": jam_lalu}
    acs.antrean["7" * 24] = {"name": "setParameterValues", "device": "DEV1", "timestamp": jam_lalu, "parameterValues":
                             [["InternetGatewayDevice.DownloadDiagnostics.DiagnosticsState", "Requested", "xsd:string"]]}
    acs.antrean["8" * 24] = {"name": "setParameterValues", "parameterValues": pv, "device": "DEV1",
                             "timestamp": (datetime.utcnow() - timedelta(minutes=12)).isoformat() + "Z"}
    acs.faults.append({"_id": f"DEV1:task_{lama}", "channel": f"task_{lama}", "device": "DEV1", "code": "cwmp.9003",
                       "message": "Invalid arguments", "detail": detail})
    main._bersih_tugas["terakhir"] = None
    assert main.proses_bersih_tugas_tertahan() == 4
    assert set(acs.antrean) == {baru} and not acs.faults
    assert main.proses_bersih_tugas_tertahan() == 0           # dibatasi sekali per putaran
    # pesan gagal saat tugas ditolak
    acs.faults.append({"_id": f"DEV1:task_{baru}", "channel": f"task_{baru}", "device": "DEV1", "code": "cwmp.9003",
                       "message": "Invalid arguments", "detail": detail})
    st = main._status_tugas("DEV1", baru)
    assert st["status"] == "gagal" and st["sibuk"] and "IPPingDiagnostics: Internal error (9002)" in st["pesan"]
    assert "Reboot ONU" in st["pesan"]



def test_cek_dns_mtu_mikrotik(siap):
    main, o, k, m = siap
    mt = main._mt
    mt.dns = {"servers": "", "dynamic-servers": "", "allow-remote-requests": "true"}
    mt.profil_detail = {"default": {"change-tcp-mss": "yes"},
                        "paket-10mbps": {"local-address": "10.10.0.1", "change-tcp-mss": "default"},
                        "paket-20mbps": {"dns-server": "8.8.8.8", "change-tcp-mss": "no"}}
    mt.pppoe_server = [{"service-name": "desa", "interface": "ether2", "max-mtu": "1500"}]
    d = k.get("/api/mikrotik/cek-dns-mtu").json()
    judul = {c["judul"]: c for c in d["cek"]}
    assert judul["MikroTik tidak punya server DNS"]["perintah"] == "/ip dns set servers=8.8.8.8,1.1.1.1"
    assert "Uji DNS dari MikroTik gagal" in judul
    p10 = judul["Profil 'paket-10mbps' tidak membagikan DNS (2 pelanggan)"]
    assert p10["perintah"] == '/ppp profile set [find name="paket-10mbps"] dns-server=10.10.0.1'
    assert "Profil 'paket-20mbps': penyesuaian MSS mati (1 pelanggan)" in judul
    assert not any("paket-10mbps': penyesuaian" in j for j in judul)        # default profil = yes
    assert "max-mtu=1480" in judul["MTU server PPPoE 'desa' 1500"]["perintah"]
    assert d["masalah"] >= 5
    # setelah diperbaiki: normal
    mt.dns = {"servers": "8.8.8.8", "allow-remote-requests": "true"}
    mt.resolve = "142.250.4.100"
    mt.profil_detail["paket-10mbps"]["dns-server"] = "10.10.0.1"
    mt.profil_detail["paket-20mbps"]["change-tcp-mss"] = "yes"
    mt.profil_detail["default"]["dns-server"] = "8.8.8.8"
    mt.pppoe_server[0]["max-mtu"] = "1480"
    d = k.get("/api/mikrotik/cek-dns-mtu").json()
    assert d["masalah"] == 0, d
    assert m.get("/api/mikrotik/cek-dns-mtu").status_code == 403


def test_acs_ping_gagal_langsung_dihapus_tanpa_ulang(siap, monkeypatch):
    """Ping yang ditolak ONU langsung dihapus (tugas + fault) supaya tidak menumpuk; ping berikutnya
    untuk ONU itu otomatis memakai cara tanpa memilih WAN."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    dev["InternetGatewayDevice"]["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"},
                                                         "Interface": {"_value": ""}}
    main._ping_tanpa_wan.discard(dev["_id"])
    acs.antre, acs.alasan = True, "Task faulted"
    h = k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()
    assert h["status"] == "gagal" and h["dihapus"] and h["cara_berikutnya"] == "tanpa_wan"
    assert not acs.antrean and not acs.faults
    acs.antre = False
    spv = lambda: sum(1 for t in acs.tugas if t["name"] == "setParameterValues")
    jumlah = spv()
    r2 = k.post("/api/acs/budi/ping", json={}).json()          # hanya bila diminta lagi
    assert spv() == jumlah + 1 and not r2["lewat_wan"]
    assert "Interface" not in {p[0].rsplit(".", 1)[-1] for p in acs.tugas[-1]["parameterValues"]}
    main._ping_tanpa_wan.discard(dev["_id"])


def test_olt_tr069_daftar_cocok_lewat_pppoe(siap, monkeypatch):
    """ONU yang melapor ke ACS dengan nomor seri berbeda dari SN di OLT tetap terbaca 'sudah di ACS'
    lewat username PPPoE-nya."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["_deviceId"]["_SerialNumber"] = "ZTEEQJNQ1F19726"     # SN versi TR-069
    onu = [main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK",
                          serial_number="ZTEGC1234567", pppoe_username="budi"),
           main.ONUStatus(pon="0/0/1", onu_id=2, snmp_index=2, olt_rx_dbm=-20.0, online=True, status="OK",
                          serial_number="ZTEGD0000002", pppoe_username="ani")]
    main._latest_data = main._build_dashboard([], None, onu)
    try:
        d = {x["onu_id"]: x["terdaftar_acs"] for x in k.get("/api/olt/tr069").json()["onu"]}
    finally:
        main._latest_data = None
    assert d == {1: True, 2: False}


def test_sambung_ulang_dihitung_per_sesi(siap):
    """Satu sambung ulang yang terekam di dua snapshot (uptime 2 & 7 menit) dihitung sekali."""
    main, o, k, m = siap
    t = datetime(2026, 10, 19, 10, 0)
    baris = [("budi", (t + timedelta(minutes=2)).isoformat(), 120), ("budi", (t + timedelta(minutes=7)).isoformat(), 420),
             ("budi", (t + timedelta(hours=3, minutes=1)).isoformat(), 60), ("ani", t.isoformat(), 30)]
    assert main._hitung_sambung_ulang(baris) == {"budi": 2, "ani": 1}


def test_alert_putus_jenis_dan_alasan(siap, monkeypatch):
    """Listrik ONU mati: senyap di siang hari, tidak dikabarkan di jam malam (masuk laporan harian).
    Putus lain menyertakan alasan dari log PPPoE MikroTik."""
    main, o, k, m = siap
    main.CONFIG.update(PUTUS_TUNGGU_MENIT=10, PUTUS_MASSAL_MIN=5, PUTUS_SENYAP_MALAM="21-06")
    data = main._data_pelanggan()
    a, b = sorted(data)[:2]
    for x in (main._putus_aktif, main._pernah_aktif, main._peta_onu):
        x.clear()
    main._listrik_malam.clear()
    monkeypatch.setattr(main, "_putus_siap", True)
    main._pernah_aktif.update({a, b})

    def onu(i, user, online, ev=None, waktu=None):
        return main.ONUStatus(pon="0/0/1", onu_id=i, snmp_index=i, olt_rx_dbm=-20.0, online=online, status="OK",
                              pppoe_username=user, last_event=ev, last_event_time=waktu and waktu.strftime("%Y-%m-%d %H:%M:%S"))

    def jalan(t0):
        main._terkirim.clear()
        main._putus_aktif.clear()
        onus = [onu(1, a, False, "DyingGasp", t0), onu(2, b, True)]
        main.simpan_event([main._ev("mikrotik", "info", "pppoe", "PPPoE terputus",
                                    f"<pppoe-{b}>: terminating... - peer is not responding [pppoe,ppp,info]",
                                    pelanggan=b, waktu=t0.strftime("%Y-%m-%d %H:%M:%S"))])
        main.proses_putus_pelanggan([], None, onus, t0)
        main.proses_putus_pelanggan([], None, onus, t0 + timedelta(minutes=11))
        return [x["data"] for x in main._terkirim]

    siang = jalan(datetime(2026, 10, 19, 14, 0))
    listrik = [d for d in siang if "Listrik ONU mati" in d["text"]]
    putus = [d for d in siang if "PUTUS lebih dari" in d["text"]]
    assert len(listrik) == 1 and listrik[0].get("disable_notification") == "true"
    assert len(putus) == 1 and "ONU tidak menjawab MikroTik" in putus[0]["text"] and "disable_notification" not in putus[0]

    malam = jalan(datetime(2026, 10, 19, 23, 0))
    assert not any("Listrik ONU mati" in d["text"] for d in malam)
    assert [u for u, _ in main._listrik_malam] == [a]
    assert "Listrik ONU mati di jam malam (1)" in main._build_daily_report_text()
    main._terkirim.clear()
    main.proses_putus_pelanggan([main.PPPoEUser(username=a, ip_address="10.0.0.9", uptime="1m", uptime_seconds=60),
                                 main.PPPoEUser(username=b, ip_address="10.0.0.8", uptime="1m", uptime_seconds=60)],
                                None, [], datetime(2026, 10, 20, 6, 0))
    kembali = [x["data"]["text"] for x in main._terkirim]
    assert len(kembali) == 1 and b in kembali[0]           # yang senyap tidak dikabari kembali
    for x in (main._putus_aktif, main._pernah_aktif, main._peta_onu):
        x.clear()
    main._listrik_malam.clear()


def test_pantau_internet_pusat(siap):
    """Ping dari MikroTik ke gateway ISP & internet + beban WAN; alert setelah 2x berturut-turut, kabar pulih."""
    main, o, k, m = siap
    mt = main._mt
    mt.route = [{"dst-address": "0.0.0.0/0", "gateway": "192.168.1.1", "immediate-gw": "192.168.1.1%ether1",
                 "active": "true"}]
    mt.traffic = {"rx-bits-per-second": "95000000", "tx-bits-per-second": "12000000"}

    def ping(hilang, ms="20ms"):
        return [{"seq": "4", "sent": "5", "received": str(5 - hilang), "avg-rtt": ms, "max-rtt": ms}]
    baik = {"192.168.1.1": ping(0, "2ms"), "8.8.8.8": ping(0), "1.1.1.1": ping(0, "18ms")}
    mt.ping_per = dict(baik)
    main.CONFIG.update(UPSTREAM_KAPASITAS_MBPS=100, UPSTREAM_WAN="", UPSTREAM_TUJUAN="8.8.8.8,1.1.1.1")
    main._upstream.update(buruk=0, penuh=0, alert_buruk=False, alert_penuh=False)
    # Relatif terhadap hari ini: API grafik membaca riwayat N jam terakhir dari jam sekarang.
    t = (datetime.now() - timedelta(days=1)).replace(hour=20, minute=0, second=0, microsecond=0)
    main._terkirim.clear()
    h = main.ukur_upstream(t)
    assert h["wan"] == "ether1" and h["gateway"] == "192.168.1.1" and h["rx_mbps"] == 95.0
    assert [p["jenis"] for p in h["ping"]] == ["gateway", "internet", "internet"]
    n = main._nilai_upstream(h)
    assert n["rata_ms"] == 18.0 and not n["buruk"] and n["pakai_persen"] == 95 and n["penuh"]
    main.proses_upstream(h, t)
    assert not main._terkirim                                  # satu kali belum cukup
    # Internet putus (gateway normal) dua kali berturut-turut -> satu alert
    mt.ping_per = {"192.168.1.1": ping(0, "2ms"), "8.8.8.8": ping(5), "1.1.1.1": ping(4)}
    for i in (1, 2, 3):
        main.proses_upstream(main.ukur_upstream(t + timedelta(minutes=2 * i)), t + timedelta(minutes=2 * i))
    teks = [x["data"]["text"] for x in main._terkirim]
    assert sum("Internet pusat bermasalah" in x for x in teks) == 1
    assert any("gangguan di jaringan ISP" in x for x in teks)
    assert sum("Pemakaian internet pusat hampir penuh" in x for x in teks) == 1
    main._terkirim.clear()
    mt.ping_per = dict(baik)
    main.proses_upstream(main.ukur_upstream(t + timedelta(minutes=10)), t + timedelta(minutes=10))
    assert any("normal kembali" in x["data"]["text"] for x in main._terkirim)
    # API grafik
    d = o.get("/api/upstream?jam=168").json()
    assert d["wan"] == "ether1" and d["kapasitas_mbps"] == 100 and d["trafik"]
    assert any(p["hilang_persen"] == 80 for p in d["ping"]) and all(p["gateway_ms"] == 2.0 for p in d["ping"])
    assert o.post("/api/upstream/ukur").status_code == 200
    assert m.get("/api/upstream").status_code == 403
    mt.ping_per = None


def test_acs_onu_diganti_belum_lapor(siap, monkeypatch):
    """ONU pelanggan diganti (OLT membaca SN baru), ONU baru belum lapor ke ACS: data ONU lama tidak dipakai
    untuk Diagnosa/ping, dan daftar TR-069 OLT menandai ONU baru 'belum di ACS'."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["_deviceId"].update(_Manufacturer="FiberHome", _ProductClass="HG6145D2",
                                                _SerialNumber="FHTT9A8B7C6D")
    onu = main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK",
                         serial_number="ZTEGCF052DDB", pppoe_username="budi")
    main._latest_data = main._build_dashboard([], None, [onu])
    try:
        a = k.get("/api/acs/budi").json()
        assert a["terhubung"] is False and a["diganti"] and "ZTEGCF052DDB" in a["pesan"] and "HG6145D2" in a["pesan"]
        assert k.post("/api/acs/budi/ping", json={}).status_code == 404
        assert k.get("/api/olt/tr069").json()["onu"][0]["terdaftar_acs"] is False
        assert main._onu_lama({"_deviceId": {"_Manufacturer": "ZTE", "_SerialNumber": "ZTEEQJNQ1F19726"}}, "ZTEGD5D276C6") is False
        assert main._onu_lama({"_deviceId": {"_Manufacturer": "ZTE", "_SerialNumber": "ZTEGD0000001"}}, "ZTEGD5D276C6") is True
    finally:
        main._latest_data = None


def test_sn_huawei_heksadesimal(siap, monkeypatch):
    """Huawei melapor ke ACS dengan SN '4857544398B2DFBA' (HWTC dalam hex); INDESO harus menyamakannya dengan 'HWTC98B2DFBA'."""
    main, o, k, m = siap
    assert main._sn_gpon("4857544398B2DFBA") == "HWTC98B2DFBA"
    assert main._sn_gpon("hwtc98b2dfba") == "HWTC98B2DFBA"
    assert main._sn_gpon("ZTEEQJNQ1F19726") == "ZTEEQJNQ1F19726"
    assert main._sn_gpon("0000000000000001") == "0000000000000001"
    assert {"_deviceId._SerialNumber": "4857544398B2DFBA"} in main._query_sn("HWTC98B2DFBA")["$or"]
    huawei = {"_deviceId": {"_Manufacturer": "Huawei Technologies Co., Ltd", "_SerialNumber": "4857544398B2DFBA"}}
    assert main._onu_lama(huawei, "HWTC98B2DFBA") is False
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["_deviceId"].update(_Manufacturer="Huawei", _ProductClass="HG8145V5",
                                                _SerialNumber="4857544398B2DFBA")
    assert "HWTC98B2DFBA" in main._sn_terdaftar_acs()
    assert main._doc_acs_onu("HWTC98B2DFBA", None) is not None


def test_olt_kirim_tr069_dengan_reboot(siap):
    """reboot=True: setelah tersimpan, hanya ONU yang berhasil dikirimi yang di-restart (satu per satu, dijawab y)."""
    main, o, k, m = siap
    olt = FakeOLTTelnet(tolak_onu="1 5", wan_olt={"1 7"})
    main.CONFIG.update(OLT_HOST="127.0.0.1", OLT_TELNET_PORT=olt.port, OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT",
                       ACS_ONU_USER="INDESO", ACS_ONU_PASS="Sandi26", OLT_JEDA_DETIK=0.3)
    import time as _t
    mulai = _t.monotonic()
    d = k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 23}, {"pon": "0/0/1", "onu_id": 5},
                                               {"pon": "0/0/1", "onu_id": 7}], "reboot": True}).json()
    assert _t.monotonic() - mulai >= 0.9                            # ada jeda antartahap (seperti diketik tangan)
    hasil = {h["onu_id"]: h for h in d["hasil"]}
    assert hasil[23]["ok"] and hasil[23]["reboot"] is True and "di-restart" in hasil[23]["pesan"]
    assert not hasil[5]["ok"] and "reboot" not in hasil[5]
    p = olt.perintah
    assert "ont reboot 1 23" in p and p[p.index("ont reboot 1 23") + 1] == "y"
    assert not any(x.startswith("ont reboot 1 5") or "all" in x for x in p if x.startswith("ont reboot"))
    # urutan uji manual yang berhasil (Endah 1/9): ip-index 0 → unbind → reboot, lalu save
    assert (p.index("ont tr069 1 23 inform enable interval 900") < p.index("ont tr069 1 23 ip-index 0")
            < p.index("ont tr069 1 23 ip-index unbind") < p.index("ont reboot 1 23") < p.index("save"))
    # WAN PPPoE dibuat OLT (Huawei HG8145V5): ikatan ip-index 0 dibiarkan, tanpa unbind
    assert "ont tr069 1 7 ip-index 0" in p and "ont tr069 1 7 ip-index unbind" not in p and "ont reboot 1 7" in p
    assert "diikat ke WAN PPPoE" in hasil[7]["pesan"] and "diikat" not in hasil[23]["pesan"]
    assert not any(x.startswith("ont tr069 1 5 ip-index") for x in p)   # ONU yang ditolak tidak disentuh
    # tanpa reboot: tidak ada perintah restart
    olt.perintah.clear()
    k.post("/api/olt/tr069", json={"onu": [{"pon": "0/0/1", "onu_id": 23}]})
    assert not any(x.startswith("ont reboot") or "ip-index" in x for x in olt.perintah)


def test_ping_onu_dicatat_dan_cara_per_model_diingat(siap, monkeypatch):
    """Hasil ping disimpan; model ONU yang menolak kolom Interface diingat permanen (tidak hilang saat
    INDESO restart) sehingga ONU lain bermodel sama langsung memakai cara tanpa WAN."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    dev["_deviceId"]["_ProductClass"] = "F670LV9.0"
    igd = dev["InternetGatewayDevice"]
    igd["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}, "Interface": {"_value": ""}}
    acs.antre, acs.alasan = True, "Task faulted"
    # Jawaban F670L sungguhan (ZTEGD770288C): 9002 Internal error pada objek IPPingDiagnostics.
    acs.fault_detail = {"faultCode": "9003", "setParameterValuesFault": [
        {"parameterName": "InternetGatewayDevice.IPPingDiagnostics.", "faultCode": "9002", "faultString": "Internal error"}]}
    g = k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()
    assert g["status"] == "gagal" and g["cara_berikutnya"] == "tanpa_wan" and "tanpa memilih WAN" in g["pesan"]
    # penolakan umum (9002 pada objek) hanya mengganti cara untuk ONU ini, bukan seluruh model
    assert k.get("/api/ping-onu/ringkasan").json()["model"][0]["cara"] == "wan"
    main._ping_tanpa_wan.clear()
    # ONU menyebut kolom Interface yang ditolak -> seluruh model memakai cara tanpa WAN, juga setelah restart
    acs.fault_detail = {"faultCode": "9003", "setParameterValuesFault": [
        {"parameterName": "InternetGatewayDevice.IPPingDiagnostics.Interface", "faultCode": "9007"}]}
    assert k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()["status"] == "gagal"
    main._ping_tanpa_wan.clear()                                   # seperti INDESO baru dinyalakan ulang
    acs.antre = False
    r2 = k.post("/api/acs/budi/ping", json={"host": "8.8.8.8"}).json()
    assert not r2["lewat_wan"]
    assert "Interface" not in {p[0].rsplit(".", 1)[-1] for p in acs.tugas[-1]["parameterValues"]}
    igd["IPPingDiagnostics"].update({
        "DiagnosticsState": {"_value": "Complete", "_timestamp": "2999-01-01T00:00:00.000Z"},
        "SuccessCount": {"_value": 10}, "FailureCount": {"_value": 0}, "AverageResponseTime": {"_value": 21}})
    h = k.get(f"/api/acs/budi/ping?mulai={r2['mulai']}&tugas={r2['tugas_id']}").json()
    assert h["status"] == "selesai"
    k.get(f"/api/acs/budi/ping?mulai={r2['mulai']}&tugas={r2['tugas_id']}")   # dibaca ulang: tidak dicatat dobel
    d = k.get("/api/ping-onu/ringkasan").json()["model"]
    assert len(d) == 1 and d[0]["model"] == "ZTE F670LV9.0" and d[0]["cara"] == "tanpa_wan"
    assert d[0]["ditolak"] == 2 and d[0]["berhasil"] == 1 and d[0]["onu_menolak"] == []
    assert m.get("/api/ping-onu/ringkasan").status_code == 403


def test_kesehatan_acs(siap, monkeypatch):
    """Panel kesehatan ACS: ONU belum di ACS beserta saran, ketukan berhasil vs gagal (dibatalkan), fault sisa
    perintah lama dan tombol bersihkan."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    dev["_lastInform"] = datetime.utcnow().isoformat() + "Z"
    dev["InternetGatewayDevice"]["IPPingDiagnostics"] = {     # tipe sudah diketahui: 1 perintah per ping
        k_: {"_value": "", "_type": t} for k_, t in (("DiagnosticsState", "xsd:string"), ("Host", "xsd:string"),
                                                      ("NumberOfRepetitions", "xsd:int"), ("Interface", "xsd:string"))}
    onu = [main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK",
                          serial_number="ZTEGC1234567", pppoe_username="budi", model="F609V5.3"),
           main.ONUStatus(pon="0/0/1", onu_id=2, snmp_index=2, olt_rx_dbm=-20.0, online=True, status="OK",
                          serial_number="ZTEGC0000002", pppoe_username="ani", model='"F609V5.3"'),
           main.ONUStatus(pon="0/0/2", onu_id=1, snmp_index=3, olt_rx_dbm=-20.0, online=True, status="OK",
                          serial_number="FHTT00000003", pppoe_username="dwi", model="HG6145D2")]
    main._latest_data = main._build_dashboard([], None, onu)
    try:
        k.post("/api/acs/budi/ping", json={})                      # langsung (200)
        acs.antre = True
        assert k.post("/api/acs/budi/ping", json={}).status_code == 409   # ketukan gagal: dibatalkan, tidak antre
        assert not acs.antrean
        acs.antre = False
        tid = "f" * 24                                             # sisa perintah lama (mis. dari web GenieACS)
        acs.antrean[tid] = {"name": "setParameterValues", "device": dev["_id"], "parameterValues": []}
        acs.faults.append({"_id": f"{dev['_id']}:task_{tid}", "channel": f"task_{tid}", "device": dev["_id"],
                           "code": "cwmp.9003", "message": "Invalid arguments", "retries": 9})
        import sqlite3 as _sq
        c = _sq.connect(main.CONFIG["HISTORY_DB_PATH"])
        c.execute("INSERT INTO acs_tugas VALUES (?,?,?,?,?)", (datetime.now().isoformat(), "x", "reboot", 0, "Task faulted"))
        c.commit(); c.close()
        d = k.get("/api/acs-kesehatan").json()
        assert d["ketukan"]["ditolak_onu"] == 1 and d["ketukan"]["langsung"] == 2   # 'Task faulted' = ONU terjangkau
        assert d["onu"]["total_olt"] == 3 and d["onu"]["di_acs"] == 1
        saran = {b["pppoe_username"]: b["saran"] for b in d["onu"]["belum"]}
        assert "F609" in saran["ani"] and "Bukan ZTE" in saran["dwi"]
        assert d["ketukan"]["antre"] == 1 and d["ketukan"]["persen_langsung"] == 67
        assert d["acs"]["lapor_1jam"] == 1 and len(d["faults"]) == 1 and d["faults"][0]["ulang"] == 9
        assert m.get("/api/acs-kesehatan").status_code == 403
        assert k.post("/api/acs-kesehatan/bersihkan").json()["dihapus"] == 1
        assert not acs.faults and tid not in acs.antrean
    finally:
        main._latest_data = None


def test_reboot_onu_tidak_tertahan_dan_lewat_olt(siap, monkeypatch):
    """Reboot lewat ACS: perintah ping yang tertahan (fault) dihapus dulu supaya reboot tidak ikut tertahan.
    Restart lewat OLT: 'ont reboot P O' untuk ONU pelanggan, dijawab y, tanpa 'all'; reboot ACS yang masih antre dibuang."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    lama = "f" * 24
    acs.antrean[lama] = {"name": "setParameterValues", "device": dev["_id"], "parameterValues": [
        ["InternetGatewayDevice.IPPingDiagnostics.DiagnosticsState", "Requested", "xsd:string"]]}
    acs.faults.append({"_id": f"{dev['_id']}:task_{lama}", "channel": f"task_{lama}", "device": dev["_id"],
                       "code": "cwmp.9003", "message": "Invalid arguments", "retries": 9})
    assert k.post("/api/acs/budi/reboot").status_code == 200
    assert lama not in acs.antrean and not acs.faults and acs.tugas[-1]["name"] == "reboot"
    # lewat OLT
    olt = FakeOLTTelnet()
    main.CONFIG.update(OLT_HOST="127.0.0.1", OLT_TELNET_PORT=olt.port, OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT")
    onu = main.ONUStatus(pon="0/0/1", onu_id=21, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK",
                         serial_number="ZTEGD770288C", pppoe_username="budi")
    main._latest_data = main._build_dashboard([], None, [onu])
    acs.antrean["a" * 24] = {"name": "reboot", "device": dev["_id"]}          # sisa reboot ACS yang antre
    acs.antrean["b" * 24] = {"name": "setParameterValues", "device": dev["_id"], "parameterValues": []}
    try:
        r = k.post("/api/olt/reboot/pelanggan/budi").json()
        assert r["ok"] and r["onu_id"] == 21
        assert "a" * 24 not in acs.antrean and "b" * 24 in acs.antrean     # ONU tidak restart dua kali
        p = olt.perintah
        assert "ont reboot 1 21" in p and p[p.index("ont reboot 1 21") + 1] == "y"
        assert not any("all" in x for x in p if x.startswith("ont reboot")) and "save" not in p
        assert k.post("/api/olt/reboot/pelanggan/ani").status_code == 404
        assert m.post("/api/olt/reboot/pelanggan/budi").status_code == 403
    finally:
        main._latest_data = None


def test_ping_onu_baca_tipe_dulu_bila_belum_diketahui(siap, monkeypatch):
    """ONU yang belum pernah sukses ping (tipe kolom IPPingDiagnostics belum ada di ACS): INDESO meminta
    ONU melaporkannya dulu (refreshObject) sebelum mengirim perintah ping; ZTE memakai xsd:int bila
    tetap belum terbaca."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {"DiagnosticsState": {"_value": "None"}}
    k.post("/api/acs/budi/ping", json={"minimal": True})
    nama = [t["name"] for t in acs.tugas]
    assert nama[-2:] == ["refreshObject", "setParameterValues"]
    assert acs.tugas[-2]["objectName"] == "InternetGatewayDevice.IPPingDiagnostics"   # tanpa titik akhir (GenieACS menolak)
    tipe = {p[0].rsplit(".", 1)[-1]: p[2] for p in acs.tugas[-1]["parameterValues"]}
    assert tipe["NumberOfRepetitions"] == "xsd:int"
    # tipe sudah diketahui: tidak perlu membaca dulu
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["IPPingDiagnostics"] = {
        "DiagnosticsState": {"_value": "None", "_type": "xsd:string"}, "Host": {"_value": "", "_type": "xsd:string"},
        "NumberOfRepetitions": {"_value": 1, "_type": "xsd:unsignedInt"}}
    n = len(acs.tugas)
    k.post("/api/acs/budi/ping", json={"minimal": True})
    assert [t["name"] for t in acs.tugas[n:]] == ["setParameterValues"]


def test_ping_onu_nama_situs_ditolak_uji_ip(siap, monkeypatch):
    """Ping ke nama situs ditolak (9002): INDESO langsung menguji sekali dengan ping ke 8.8.8.8 (di PITOYO
    ping IP sukses dan setelahnya google.com pulih), mencatatnya, dan tidak mengganti cara ping."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    igd = dev["InternetGatewayDevice"]
    igd["IPPingDiagnostics"] = {k_: {"_value": "", "_type": "xsd:string"} for k_ in ("DiagnosticsState", "Host", "Interface")}
    igd["IPPingDiagnostics"]["NumberOfRepetitions"] = {"_value": 1, "_type": "xsd:unsignedInt"}
    acs.antre, acs.alasan, acs.sisa_fault = True, "Task faulted", 1    # google.com ditolak, 8.8.8.8 diterima
    acs.fault_detail = {"faultCode": "9003", "setParameterValuesFault": [
        {"parameterName": "InternetGatewayDevice.IPPingDiagnostics.", "faultCode": "9002"}]}
    h = k.post("/api/acs/budi/ping", json={}).json()
    assert h["status"] == "nama_ditolak" and "8.8.8.8" in h["pesan"] and h["lanjut"]["host"] == "8.8.8.8"
    assert not acs.antrean and not acs.faults
    host = {p[0].rsplit(".", 1)[-1]: p[1] for p in acs.tugas[-1]["parameterValues"]}["Host"]
    assert host == "8.8.8.8" and h["lanjut"]["status"] == "selesai"
    assert dev["_id"] not in main._ping_tanpa_wan                 # bukan alasan ganti cara ping
    d = k.get("/api/ping-onu/ringkasan").json()["model"][0]
    assert [o_["username"] for o_ in d["onu_nama_ditolak"]] == ["budi"] and d["cara"] == "wan"


def test_internet_pusat_trafik_dari_jalur_olt(siap):
    """Dengan 2 WAN, trafik total pelanggan diukur di interface server PPPoE (jalur ke OLT); arah dibalik:
    tx router = download pelanggan. Bisa juga diisi manual (UPSTREAM_TRAFIK_IF)."""
    main, o, k, m = siap
    mt = main._mt
    mt.route = [{"dst-address": "0.0.0.0/0", "gateway": "100.64.0.1", "immediate-gw": "100.64.0.1%WAN STARLINK ETH4",
                 "active": "true"}]
    mt.pppoe_server = [{"service-name": "OLT", "interface": "sfp-sfpplus1", "disabled": "false"}]
    mt.traffic = {"rx-bits-per-second": "9000000", "tx-bits-per-second": "84000000"}
    mt.ping_per = {}
    main.CONFIG.update(UPSTREAM_WAN="", UPSTREAM_TRAFIK_IF="")
    h = main.ukur_upstream()
    assert h["wan"] == "WAN STARLINK ETH4" and h["trafik_if"] == ["sfp-sfpplus1"] and h["trafik_sisi"] == "pelanggan"
    assert h["rx_mbps"] == 84.0 and h["tx_mbps"] == 9.0
    main.CONFIG["UPSTREAM_TRAFIK_IF"] = "ether2"
    assert main.ukur_upstream()["trafik_if"] == ["ether2"]
    d = o.get("/api/upstream").json()
    assert d["trafik_if"] == ["ether2"] and d["trafik_sisi"] == "pelanggan"
    mt.ping_per = None


def test_pilihan_interface_dari_mikrotik(siap):
    """Interface WAN / ke OLT dipilih dari daftar MikroTik (nama persis, termasuk spasi); nama yang tidak
    ada ditolak; interface PPPoE pelanggan tidak ikut di daftar."""
    main, o, k, m = siap
    main._mt.interfaces = [
        {"name": "WAN STARLINK ETH4", "type": "ether", "running": "true", "disabled": "false", "comment": "Starlink"},
        {"name": "sfp-sfpplus1", "type": "ether", "running": "true", "disabled": "false"},
        {"name": "ether5", "type": "ether", "running": "false", "disabled": "true"},
        {"name": "<pppoe-budi>", "type": "pppoe-in", "running": "true"}]
    d = k.get("/api/mikrotik/interface").json()["interface"]
    assert [i["nama"] for i in d] == ["sfp-sfpplus1", "WAN STARLINK ETH4", "ether5"]
    assert d[2]["mati"] and d[1]["komentar"] == "Starlink"
    r = o.put("/api/pengaturan", json={"nilai": {"UPSTREAM_TRAFIK_IF": "sfp-sfpplus"}})
    assert r.status_code == 400 and "tidak ada di MikroTik" in r.json()["detail"]
    assert o.put("/api/pengaturan", json={"nilai": {"UPSTREAM_WAN": "WAN STARLINK ETH4",
                                                    "UPSTREAM_TRAFIK_IF": "sfp-sfpplus1"}}).status_code == 200
    assert main.CONFIG["UPSTREAM_WAN"] == "WAN STARLINK ETH4" and main.CONFIG["UPSTREAM_TRAFIK_IF"] == "sfp-sfpplus1"
    assert o.put("/api/pengaturan", json={"nilai": {"UPSTREAM_TRAFIK_IF": ""}}).status_code == 200   # kembali Otomatis
    assert m.get("/api/mikrotik/interface").status_code == 403


def test_statistik_trafik_untuk_upgrade(siap):
    """Tolok ukur upgrade: rata-rata, P95 jam sibuk, profil per jam, saran sesuai kapasitas; data lama
    dari sisi lain (satu WAN) tidak dicampur."""
    main, o, k, m = siap
    import sqlite3 as _sq
    c = _sq.connect(main.CONFIG["HISTORY_DB_PATH"])
    t0 = datetime.now().replace(minute=0, second=0, microsecond=0) - timedelta(days=8)
    baris = []
    for i in range(8 * 24 * 6):                                     # tiap 10 menit selama 8 hari
        t = t0 + timedelta(minutes=10 * i)
        rx = 85.0 if t.hour in (19, 20, 21) else 20.0
        baris.append((t.isoformat(timespec="seconds"), rx, rx / 10, "pelanggan"))
    baris.append((datetime.now().isoformat(timespec="seconds"), 0.0, 0.0, "wan"))       # data lama satu WAN
    c.executemany("INSERT INTO upstream_trafik (ts, rx_mbps, tx_mbps, sisi) VALUES (?,?,?,?)", baris)
    c.commit(); c.close()
    main._upstream["trafik_sisi"] = "pelanggan"
    main.CONFIG["UPSTREAM_KAPASITAS_MBPS"] = 100
    try:
        st = o.get("/api/upstream?jam=720").json()["statistik"]
        assert st["jam_sibuk"] == [19, 20, 21] and st["rata_jam_sibuk"] == 85.0 and st["p95_jam_sibuk"] == 85.0
        assert st["per_jam"][20] == 85.0 and st["per_jam"][3] == 20.0 and st["puncak"] == 85.0
        assert st["tingkat"] == "upgrade" and st["persen_p95_sibuk"] == 85 and st["persen_waktu_80"] == 12.5
        assert "minimal 7 hari" not in st["saran"]
        d = o.get("/api/upstream?jam=720").json()
        assert len(d["trafik"]) <= 720                               # titik grafik diringkas
        main.CONFIG["UPSTREAM_KAPASITAS_MBPS"] = 200
        assert o.get("/api/upstream?jam=720").json()["statistik"]["tingkat"] == "aman"
    finally:
        main._upstream["trafik_sisi"] = None


def test_redaman_tanpa_bacaan_bukan_kritis(siap, monkeypatch):
    """OLT-RX 0.0 dBm / ONU-RX -40 dBm = OLT tidak punya bacaan dari ONU (mis. baru menyala): bukan
    'Redaman Kritis'. Redaman buruk sungguhan tetap kritis."""
    main, o, k, m = siap
    import asyncio
    data = {
        main.CONFIG["OID_LOCATION"]: {"1": ("s", '"0/0/1 onu 17"'), "2": ("s", '"0/0/1 onu 18"')},
        main.CONFIG["OID_OLT_RX"]: {"1": ("i", "0"), "2": ("i", "-2850")},
        main.CONFIG["OID_ONU_OPTICAL"]: {"4.1.0.0": ("i", "-4000"), "4.2.0.0": ("i", "-2900")},
        main.CONFIG["OID_MAC_TABLE"]: {"200.76.120.26.158.250.1": ("i", "1"), "1.2.3.4.5.6.1": ("i", "2")},
    }

    async def walk(oid):
        return data.get(oid, {})
    monkeypatch.setattr(main, "snmp_walk", walk)
    onu = {x.onu_id: x for x in asyncio.run(main.fetch_all_onu())}
    assert onu[17].status == "UNKNOWN" and not onu[17].online and onu[17].olt_rx_dbm is None and onu[17].onu_rx_dbm is None
    assert onu[18].status == "CRITICAL" and onu[18].online
    main._terkirim.clear()
    main.check_and_send_onu_alerts(list(onu.values()))
    teks = [x["data"]["text"] for x in main._terkirim]
    assert sum("Redaman Kritis" in t for t in teks) == 1 and not any("ONU 17" in t for t in teks)


def test_pengingat_liabilitas_tanpa_backslash_n(siap):
    main, o, k, m = siap
    kat = _kat(o)
    hari = datetime.now()
    k.post("/api/keuangan/utang", json={"tanggal": hari.strftime("%Y-%m-%d"), "pemasok": "Shopee paylater",
                                        "kategori_id": kat["Beban bahan habis pakai (konektor, pigtail, isolasi)"],
                                        "jumlah": 600_000, "jatuh_tempo": (hari + timedelta(days=2)).strftime("%Y-%m-%d"),
                                        "tenor": 3, "cicilan": 210_000})
    main._terkirim.clear()
    main.proses_pengingat_utang(hari.replace(hour=9))
    teks = [x["data"]["text"] for x in main._terkirim if "Liabilitas" in x["data"].get("text", "")]
    assert teks and "\\n" not in teks[0] and "\n• Shopee paylater" in teks[0]


def test_onu_baru_deteksi_dan_aktivasi(siap, monkeypatch):
    """ONU yang sudah ada saat fitur pertama jalan tidak dianggap baru; SN baru dicatat + dikabarkan
    sekali; langkah aktivasi (TR-069 lewat OLT, WiFi 2,4 & 5 GHz lewat ACS, tandai selesai)."""
    main, o, k, m = siap
    O = main.ONUStatus

    def onu(i, sn, user=None, online=True, model="F670LV9.0"):
        return O(pon="0/0/1", onu_id=i, snmp_index=i, serial_number=sn, vendor="ZTE", model=model,
                 olt_rx_dbm=-21.0 if online else None, onu_rx_dbm=-19.5 if online else None,
                 online=online, status="OK" if online else "UNKNOWN", pppoe_username=user)
    lama = [onu(1, "ZTEGC1234567", "budi"), onu(2, "FHTT11112222", "ani")]
    main._terkirim.clear()
    assert main.catat_onu_baru([]) == []                                    # OLT tidak terbaca: tidak menyimpulkan apa pun
    assert main.catat_onu_baru(lama) == []                                  # putaran pertama: semua dianggap lama
    assert k.get("/api/onu-baru").json()["onu"] == [] and k.get("/api/onu-baru/jumlah").json()["baru"] == 0
    assert not main._terkirim
    baru = onu(23, "ZTEGD08EDD99")
    hasil = main.catat_onu_baru(lama + [baru])
    assert [b["sn"] for b in hasil] == ["ZTEGD08EDD99"]
    pesan = [x["data"]["text"] for x in main._terkirim if "ONU baru" in x["data"].get("text", "")]
    assert len(pesan) == 1 and "ZTEGD08EDD99" in pesan[0] and "PON 0/0/1 · ONU 23" in pesan[0]
    assert main.catat_onu_baru(lama + [baru]) == []                         # tidak dikabarkan ulang
    assert k.get("/api/onu-baru/jumlah").json()["baru"] == 1
    assert m.get("/api/onu-baru").status_code == 403                        # mitra tidak boleh

    main._latest_data = main._build_dashboard([], None, lama + [baru])
    d = k.get("/api/onu-baru").json()
    (x,) = d["onu"]
    assert x["sn"] == "ZTEGD08EDD99" and x["online"] and x["langkah"]["sinyal"] and not x["langkah"]["internet"]
    assert x["langkah"]["acs"] is None and "PPPoE belum tersambung" in x["saran"]   # ACS belum diatur
    assert k.post("/api/onu-baru/ZTEGD08EDD99/untuk", json={"username": "dwi"}).status_code == 200
    assert k.post("/api/onu-baru/ZTEGD08EDD99/untuk", json={"username": "hantu"}).status_code == 404
    assert k.get("/api/onu-baru").json()["onu"][0]["untuk"] == "dwi"
    assert k.post("/api/onu-baru/ZTEGXXX/selesai").status_code == 400
    assert k.post("/api/onu-baru/ZTEGC1234567/selesai").status_code == 200   # ONU lama pun bisa dibuka lewat SN

    # PPPoE tersambung (cocok MAC) → internet & pelanggan tercentang; TR-069 lewat OLT dengan restart
    baru = onu(23, "ZTEGD08EDD99", "dwi")
    main._latest_data = main._build_dashboard([], None, lama + [baru])
    olt = FakeOLTTelnet()
    main.CONFIG.update(OLT_HOST="127.0.0.1", OLT_TELNET_PORT=olt.port, OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT",
                       ACS_ONU_USER="INDESO", ACS_ONU_PASS="Sandi26", OLT_JEDA_DETIK=0)
    r = k.post("/api/onu-baru/ZTEGD08EDD99/tr069?reboot=1").json()
    assert r["hasil"][0]["ok"] and "ont reboot 1 23" in olt.perintah and "ont tr069 1 23 ip-index 0" in olt.perintah
    assert not any(p.startswith("ont reboot") and p != "ont reboot 1 23" for p in olt.perintah)

    # ONU lapor ke ACS dengan SN TR-069 yang berbeda: tetap ketemu lewat username PPPoE
    acs = FakeACS()
    doc = acs.dev.pop("ZTEGC1234567")
    doc["_id"], doc["_deviceId"]["_SerialNumber"] = "ZTE-F670L-ZTE0QHEQ1234", "ZTE0QHEQ1234"
    doc["InternetGatewayDevice"]["WANDevice"]["1"]["WANConnectionDevice"]["1"]["WANPPPConnection"]["1"]["Username"]["_value"] = "dwi"
    acs.dev["x"] = doc
    main.CONFIG.update(GENIEACS_URL="http://acs.test:7557")
    monkeypatch.setattr(main.requests, "request", acs.request)
    x = k.get("/api/onu-baru").json()["onu"][0]
    assert x["langkah"]["internet"] and x["langkah"]["pelanggan"] and x["langkah"]["acs"] is True and x["tr069"]
    assert "WiFi" in x["saran"]
    w = k.get("/api/onu-baru/ZTEGD08EDD99/wifi").json()
    assert w["terhubung"] and {v["band"] for v in w["wifi"]} == {"2,4 GHz", "5 GHz"}
    assert k.post("/api/onu-baru/ZTEGD08EDD99/wifi", json={"ssid": "DWI", "password": "pendek"}).status_code == 400
    r = k.post("/api/onu-baru/ZTEGD08EDD99/wifi", json={"ssid": "DWI", "password": "rahasia123"}).json()
    assert r["status"] == "selesai"
    nilai = {p[0].rsplit("WLANConfiguration.", 1)[1]: p[1] for p in acs.tugas[-1]["parameterValues"]}
    assert nilai == {"1.SSID": "DWI", "1.PreSharedKey.1.KeyPassphrase": "rahasia123",
                     "5.SSID": "DWI-5G", "5.KeyPassphrase": "rahasia123"}
    log = o.get("/api/aktivitas")
    assert log.status_code == 200 and "DWI-5G" in log.text and "rahasia123" not in log.text   # password tidak dicatat
    # WiFi baru dianggap beres bila ONU benar-benar melaporkan SSID itu menyala (bukan sekadar perintah diterima)
    x = k.get("/api/onu-baru").json()["onu"][0]
    assert x["langkah"]["wifi"] is None and "Atur WiFi" in x["saran"]
    wl = doc["InternetGatewayDevice"]["LANDevice"]["1"]["WLANConfiguration"]
    baru = (datetime.now(main.timezone.utc) + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    wl["1"]["SSID"] = {"_value": "RUMAH_LAMA", "_timestamp": baru}         # dibaca ulang, tapi SSID tidak berubah
    x = k.get("/api/onu-baru").json()["onu"][0]
    assert x["langkah"]["wifi"] is False and "belum memancar" in x["saran"]
    wl["1"]["SSID"] = {"_value": "DWI", "_timestamp": baru}
    x = k.get("/api/onu-baru").json()["onu"][0]
    assert all(x["langkah"].values()) and "selesai" in x["saran"].lower()
    # ONU yang WiFi 2,4 GHz-nya mati (mis. Huawei baru): Atur WiFi juga menyalakannya; slot tambahan tidak ikut
    wl["1"]["Enable"] = {"_value": False, "_type": "xsd:boolean"}
    wl["6"] = {"SSID": {"_value": "Netsphere_X"}, "Enable": {"_value": True}, "Channel": {"_value": 149}}
    k.post("/api/onu-baru/ZTEGD08EDD99/wifi", json={"ssid": "DWI", "password": "rahasia123"})
    nilai = {p[0].rsplit("WLANConfiguration.", 1)[1]: p[1] for p in acs.tugas[-1]["parameterValues"]}
    assert nilai["1.Enable"] is True and nilai["1.SSID"] == "DWI" and "6.SSID" not in nilai and nilai["5.SSID"] == "DWI-5G"

    # selesai → pindah ke riwayat; buka → kembali
    assert k.post("/api/onu-baru/ZTEGD08EDD99/selesai").status_code == 200
    assert k.get("/api/onu-baru").json()["onu"] == []
    rw = k.get("/api/onu-baru?riwayat=1").json()["onu"]
    assert {y["sn"]: y["oleh"] for y in rw}["ZTEGD08EDD99"] == "kasir"
    assert k.post("/api/onu-baru/ZTEGD08EDD99/buka").status_code == 200
    assert k.get("/api/onu-baru/jumlah").json()["baru"] == 1


def test_kesehatan_wifi(siap, monkeypatch):
    """Sapu WiFi semua ONU: tanpa password (kritis), nama bawaan, terlalu ramai + 5 GHz mati, channel bertumpuk;
    ONU sehat tidak ditandai; baca ulang per ONU langsung (diketuk), gagal = dibatalkan, tidak ada yang antre."""
    main, o, k, m = siap
    acs = FakeACS()
    assert k.get("/api/wifi-kesehatan").json() == {"aktif": False}
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    import copy
    sehat = acs.dev["ZTEGC1234567"]
    w = sehat["InternetGatewayDevice"]["LANDevice"]["1"]["WLANConfiguration"]
    w["1"].update(BeaconType={"_value": "11i"}, AutoChannelEnable={"_value": True})
    w["5"]["BeaconType"] = {"_value": "11i"}
    sakit = copy.deepcopy(sehat)
    sakit["_id"], sakit["_deviceId"]["_SerialNumber"] = "ZTE-F609-ZTEGC7654321", "ZTEGC7654321"
    sakit["InternetGatewayDevice"]["WANDevice"]["1"]["WANConnectionDevice"]["1"]["WANPPPConnection"]["1"]["Username"]["_value"] = "ani"
    w2 = sakit["InternetGatewayDevice"]["LANDevice"]["1"]["WLANConfiguration"]
    w2["1"].update(SSID={"_value": "ZTE-a1b2c3"}, BeaconType={"_value": "None"}, Channel={"_value": 3},
                   AutoChannelEnable={"_value": False}, TotalAssociations={"_value": 18})
    w2["5"]["Enable"] = {"_value": False}
    acs.dev["sakit"] = sakit
    d = k.get("/api/wifi-kesehatan").json()
    assert d["aktif"] and d["ringkas"]["total"] == 2 and d["ringkas"]["kritis"] == 1
    a, b = d["onu"]
    assert a["username"] == "ani" and a["tingkat"] == "kritis" and a["masalah"][0]["kode"] == "terbuka"
    assert {"terbuka", "bawaan", "ramai", "channel", "5g_mati"} <= {x["kode"] for x in a["masalah"]}
    assert b["username"] == "budi" and b["tingkat"] == "sehat" and b["masalah"] == []
    assert m.get("/api/wifi-kesehatan").status_code == 403
    assert k.post("/api/wifi-kesehatan/segarkan", json={"id": a["id"]}).json()["status"] == "selesai"
    assert acs.tugas[-1] == {"name": "refreshObject", "objectName": "InternetGatewayDevice.LANDevice.1.WLANConfiguration"}
    assert k.post("/api/wifi-kesehatan/segarkan", json={"id": "tidak-ada"}).status_code == 404
    acs.antre = True
    assert k.post("/api/wifi-kesehatan/segarkan", json={"id": b["id"]}).status_code == 409 and not acs.antrean


def test_speedtest_dari_onu(siap, monkeypatch):
    """TR-143 DownloadDiagnostics: URL bawaan = file di GenieACS FS; Mbps dihitung dari byte & BOM/EOM;
    error ONU dijelaskan; ONU tanpa DownloadDiagnostics ditolak jelas; riwayat tercatat dengan paket & pemakaian."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    U = main.PPPoEUser
    main._latest_data = main._build_dashboard(
        [U(username="budi", ip_address="10.0.0.2", uptime="1h", rx_mbps=1.5, tx_mbps=0.2)],
        None, [main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, serial_number="ZTEGC1234567", olt_rx_dbm=-20.0,
                              online=True, status="OK", pppoe_username="budi")])
    main._mt.profil_detail = {"paket-10mbps": {"rate-limit": "4M/8M 12M/12M 6M/6M 38/38"}}
    main._speed_mulai_terakhir.clear()
    dev = acs.dev["ZTEGC1234567"]
    assert k.post("/api/acs/budi/speedtest", json={}).status_code == 409          # ONU tanpa DownloadDiagnostics
    dd = {"DiagnosticsState": {"_value": "None", "_type": "xsd:string", "_timestamp": "2020-01-01T00:00:00.000Z"},
          "DownloadURL": {"_value": "", "_type": "xsd:string"}, "Interface": {"_value": "", "_type": "xsd:string"}}
    dev["InternetGatewayDevice"]["DownloadDiagnostics"] = dd
    assert k.post("/api/acs/budi/speedtest", json={"url": "https://x.test/a.bin"}).status_code == 400   # HTTPS ditolak
    r = k.post("/api/acs/budi/speedtest", json={}).json()
    assert r["url"] == "http://10.99.0.1:7567/indeso-uji-20MB.bin" and r["lewat_wan"] and r["status"] == "selesai"
    nilai = {p[0].rsplit(".", 1)[1]: p[1] for p in acs.tugas[-1]["parameterValues"]}
    assert nilai["DownloadURL"] == r["url"] and nilai["DiagnosticsState"] == "Requested"
    assert nilai["Interface"].endswith("WANPPPConnection.1")
    q = {"mulai": r["mulai"], "tugas": r["tugas_id"]}
    assert k.get("/api/acs/budi/speedtest", params=q).json()["status"] == "menunggu"
    # ONU selesai: 20 MB dalam 8,5 detik → 18,82 Mbps
    dd["DiagnosticsState"] = {"_value": "Completed", "_timestamp": "2099-01-01T00:00:00.000Z"}
    dd["BOMTime"] = {"_value": "2026-10-22T08:00:01.250000Z"}
    dd["EOMTime"] = {"_value": "2026-10-22T08:00:09.750000Z"}
    dd["TestBytesReceived"] = {"_value": 20_000_000}
    h = k.get("/api/acs/budi/speedtest", params=q).json()
    assert h == {"status": "selesai", "mbps": 18.82, "bytes": 20_000_000, "detik": 8.5}
    # error dari ONU
    r = k.post("/api/acs/budi/speedtest", json={"url": "http://mirror.test/uji.bin"}).json()
    dd["DiagnosticsState"] = {"_value": "Error_InitConnectionFailed", "_timestamp": "2099-01-02T00:00:00.000Z"}
    h = k.get("/api/acs/budi/speedtest", params={"mulai": r["mulai"], "tugas": r["tugas_id"]}).json()
    assert h["status"] == "gagal" and "tidak bisa menghubungi" in h["pesan"]
    rw = k.get("/api/speedtest-onu/budi").json()["riwayat"]
    assert [x["status"] for x in rw] == ["error", "berhasil"]
    assert rw[1]["mbps"] == 18.82 and rw[1]["paket_mbps"] == 10 and rw[1]["pakai_mbps"] == 1.5
    assert rw[1]["tetap_mbps"] == 8          # dari rate-limit profil "4M/8M 12M/12M ..." (download = sisi kedua)
    assert rw[0]["pakai_mbps"] is None       # tes kedua < 3 menit setelah tes pertama: pemakaian tidak dipakai
    assert m.post("/api/acs/budi/speedtest", json={}).status_code == 403
    # pengaturan URL: hanya http
    assert o.put("/api/pengaturan", json={"nilai": {"SPEEDTEST_URL": "https://a.test/x"}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"SPEEDTEST_URL": "http://mirror.test:8080/uji-25MB.bin"}}).status_code == 200
    assert k.get("/api/speedtest-onu/budi").json()["url"] == "http://mirror.test:8080/uji-25MB.bin"


def test_speedtest_onu_ketukan_gagal_atau_ditolak(siap, monkeypatch):
    """Tes kecepatan tanpa antre. Ketukan gagal: belum terbacanya DownloadDiagnostics tidak dianggap 'tidak
    mendukung', alasannya disampaikan, tidak ada perintah tersisa. ONU menolak perintahnya: gagal langsung, dicatat."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.antre, acs.alasan = True, "Connection request error: Incorrect connection request credentials"
    r = k.post("/api/acs/budi/speedtest", json={})
    assert r.status_code == 409 and "kredensial" in r.json()["detail"]
    assert "tidak menyediakan" not in r.json()["detail"] and not acs.antrean
    acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["DownloadDiagnostics"] = {
        "DiagnosticsState": {"_value": "None", "_type": "xsd:string", "_timestamp": "2020-01-01T00:00:00.000Z"},
        "DownloadURL": {"_value": "", "_type": "xsd:string"}}
    r = k.post("/api/acs/budi/speedtest", json={})
    assert r.status_code == 409 and "kredensial" in r.json()["detail"] and not acs.antrean
    acs.alasan = "Task faulted"
    r = k.post("/api/acs/budi/speedtest", json={})
    assert r.status_code == 409 and "9003" in r.json()["detail"] and not acs.antrean and not acs.faults
    assert k.get("/api/speedtest-onu/budi").json()["riwayat"][0]["status"] == "ditolak"


def test_acs_onu_berhenti_lapor_ditandai(siap, monkeypatch):
    """ONU yang di-reset pabrik berhenti lapor: data ACS-nya laporan lama → ditandai 'diam' (tombol TR-069 muncul)."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    sekarang = datetime.now(main.timezone.utc)
    dev["_lastInform"] = (sekarang - timedelta(minutes=52)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    p = k.get("/api/acs/budi").json()["perangkat"]
    assert 51 <= p["lapor_menit_lalu"] <= 53 and p["diam"] is True
    # ONU lapor tiap 15 menit (provision indeso-default): 37 menit belum berarti berhenti lapor
    dev["_lastInform"] = (sekarang - timedelta(minutes=37)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    assert k.get("/api/acs/budi").json()["perangkat"]["diam"] is False


def test_acs_cocok_lewat_wan_pppoe_index_tinggi(siap, monkeypatch):
    """Kasus KEMAT (ZTE F609 V2): SN TR-069 beda dengan SN GPON, WAN pertama sisa lama ('Gagal', 0.0.0.0),
    WAN yang tersambung di index tinggi. ONU tetap dikenali lewat username PPPoE."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev.pop("ZTEGC1234567")
    dev["_id"], dev["_deviceId"]["_SerialNumber"] = "74B57E-F609-ZTEAQFGH4P10867", "ZTEAQFGH4P10867"
    dev["VirtualParameters"] = {"pppoeUsername": {"_value": "Gagal"}}
    wcd = dev["InternetGatewayDevice"]["WANDevice"]["1"]["WANConnectionDevice"]
    wcd["1"]["WANPPPConnection"]["1"] = {"Username": {"_value": "Gagal"}, "ExternalIPAddress": {"_value": "0.0.0.0"}}
    wcd["7"] = {"WANPPPConnection": {"3": {"Username": {"_value": "dwi"}, "ExternalIPAddress": {"_value": "172.20.52.212"}}}}
    acs.dev["x"] = dev
    main._latest_data = main._build_dashboard([], None, [main.ONUStatus(
        pon="0/0/1", onu_id=33, snmp_index=33, serial_number="ZTEGC6BF128D", model="F609V2.0", olt_rx_dbm=-21.9,
        online=True, status="OK", pppoe_username="dwi")])
    d = k.get("/api/acs/dwi").json()
    assert d["terhubung"] and d["perangkat"]["id"] == "74B57E-F609-ZTEAQFGH4P10867"
    assert d["perangkat"]["wan_ip"] == "172.20.52.212"


def test_hapus_wan_sisa_lewat_acs(siap, monkeypatch):
    """Hanya WAN yang tidak tersambung, bukan akun pelanggan sendiri, dan selama ada WAN lain yang tersambung."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    wcd = dev["InternetGatewayDevice"]["WANDevice"]["1"]["WANConnectionDevice"]
    wcd["2"] = {"WANPPPConnection": {"1": {"Username": {"_value": "Gagal"}, "ExternalIPAddress": {"_value": "0.0.0.0"},
                                           "ConnectionStatus": {"_value": "Disconnected"}}}}
    wcd["3"] = {"WANPPPConnection": {"1": {"Username": {"_value": "budi"}, "ExternalIPAddress": {"_value": ""}}}}
    jalur = lambda n: f"InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{n}.WANPPPConnection.1"
    wan = {w["path"]: w for w in k.get("/api/acs/budi").json()["perangkat"]["wan"]}
    assert wan[jalur(1)]["tersambung"] and not wan[jalur(2)]["tersambung"] and not wan[jalur(3)]["tersambung"]
    assert wan[jalur(2)]["username"] == "Gagal" and wan[jalur(2)]["status"] == "Disconnected"
    hapus = lambda pth: k.post("/api/acs/budi/wan-hapus", json={"path": pth})
    assert hapus("InternetGatewayDevice.X; reboot").status_code == 400
    assert hapus(jalur(9)).status_code == 404
    assert hapus(jalur(1)).status_code == 409                       # sedang tersambung
    assert "akun PPPoE pelanggan" in hapus(jalur(3)).json()["detail"]  # username pelanggan sendiri
    r = hapus(jalur(2)).json()
    assert r["status"] == "selesai" and acs.tugas[-1] == {"name": "deleteObject", "objectName": jalur(2)}
    # tanpa WAN lain yang tersambung: ditolak
    wcd["1"]["WANPPPConnection"]["1"]["ExternalIPAddress"]["_value"] = "0.0.0.0"
    assert "tidak ada WAN lain" in hapus(jalur(2)).json()["detail"]
    assert m.post("/api/acs/budi/wan-hapus", json={"path": jalur(2)}).status_code == 403
    # WAN IP/bridge ikut ditampilkan (dengan alasan) tapi tidak bisa dihapus dari INDESO
    wcd["1"]["WANPPPConnection"]["1"]["ExternalIPAddress"]["_value"] = "10.0.0.2"
    wcd["4"] = {"WANIPConnection": {"1": {"ConnectionType": {"_value": "IP_Bridged"}, "ExternalIPAddress": {"_value": ""}}}}
    wan = {w["path"]: w for w in k.get("/api/acs/budi").json()["perangkat"]["wan"]}
    ipw = wan["InternetGatewayDevice.WANDevice.1.WANConnectionDevice.4.WANIPConnection.1"]
    assert ipw["jenis"] == "ip" and ipw["tipe"] == "IP_Bridged" and not ipw["hapus"] and "bridge" in ipw["alasan"]
    assert wan[jalur(2)]["hapus"] and not wan[jalur(1)]["hapus"] and wan[jalur(3)]["alasan"].startswith("memakai akun")
    assert k.post("/api/acs/budi/wan-hapus", json={
        "path": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.4.WANIPConnection.1"}).status_code == 400
    assert "hapus WAN" in o.get("/api/aktivitas").text



def test_saran_tanpa_web_onu(siap):
    """Saran ONU Baru, ONU tanpa ACS, dan kesehatan WiFi tidak lagi menyuruh membuka web ONU."""
    main, o, k, m = siap
    O = main.ONUStatus
    for model, sn in (("F609", "ZTEGC0000001"), ("F670L", "ZTEGC0000002"), ("HG8145V5", "HWTC00000001"), ("AN5506", "FHTT00000001")):
        assert "web ONU" not in main._saran_onu_tanpa_acs({"online": True, "model": model, "sn": sn})
        onu = O(pon="0/0/1", onu_id=1, snmp_index=1, serial_number=sn, model=model, olt_rx_dbm=-20.0, online=True, status="OK")
        r = {"sn": sn, "wifi_ssid": "X", "wifi": None, "untuk": None}
        for langkah in ({"sinyal": True, "internet": False}, {"sinyal": True, "internet": True, "pelanggan": True, "acs": False},
                        {"sinyal": True, "internet": True, "pelanggan": True, "acs": True, "wifi": False}):
            assert "web ONU" not in main._saran_onu_baru(onu, langkah, r)
    # PPPoE diisi di luar INDESO: saran menunjuk pelanggannya, tanpa aktivasi dari OLT
    belum = {"sinyal": True, "internet": False}
    assert "Dipasang untuk pelanggan" in main._saran_onu_baru(onu, belum, r)
    assert "isi PPPoE akun ARGA" in main._saran_onu_baru(onu, belum, dict(r, untuk="ARGA"))
    assert "OLT" not in main._saran_onu_baru(onu, belum, r)
    w = {"ssid": "ZTE-abc", "klien": 20, "channel": 3, "band": "2,4 GHz", "standar": "g"}
    b = "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1"
    for tipe, dasar in (("Basic", "WEP"), ("WPA", "")):
        doc = {"InternetGatewayDevice": {"LANDevice": {"1": {"WLANConfiguration": {"1": {
            "BeaconType": {"_value": tipe}, "BasicEncryptionModes": {"_value": dasar}}}}}}}
        for x in main._masalah_wifi(doc, b, w):
            assert "web ONU" not in x["saran"], x


def test_perangkat_terhubung_segar_dan_sinyal(siap, monkeypatch):
    """Segarkan perangkat hanya mengambil yang berubah cepat (host, klien WiFi aktif, status SSID), bukan seluruh
    LANDevice; sinyal WiFi per perangkat (parameter RSSI vendor) & waktu data ditampilkan."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    dev = acs.dev["ZTEGC1234567"]
    lan = dev["InternetGatewayDevice"]["LANDevice"]["1"]
    lan["WLANConfiguration"]["2"] = {"SSID": {"_value": "SLOT2"}, "Enable": {"_value": False}}
    lan["WLANConfiguration"]["1"]["AssociatedDevice"] = {"1": {
        "AssociatedDeviceMACAddress": {"_value": "AA:BB:CC:00:00:01"}, "X_ZTE-COM_RSSI": {"_value": "-78"}}}
    lan["WLANConfiguration"]["1"]["TotalAssociations"]["_timestamp"] = "2026-10-23T05:50:00.000Z"
    lan["Hosts"]["Host"]["1"].update(MACAddress={"_value": "aa:bb:cc:00:00:01"}, InterfaceType={"_value": "802.11"})
    p = k.get("/api/acs/budi").json()["perangkat"]
    h = next(x for x in p["perangkat"] if x["mac"] == "aa:bb:cc:00:00:01")
    assert h["wifi"] == "RUMAH_BUDI" and h["band"] == "2,4 GHz" and h["sinyal_dbm"] == -78
    assert p["perangkat_menit_lalu"] is not None
    acs.tugas.clear()
    r = k.get("/api/acs/budi?segarkan=true").json()
    assert r["segarkan"]["status"] == "selesai"
    nama = [(t["name"], t.get("objectName")) for t in acs.tugas]
    assert nama[0][0] == "getParameterValues" and nama[-1] == ("refreshObject", "InternetGatewayDevice.LANDevice.1.Hosts")
    obj = {n for _, n in nama if n}
    W = "InternetGatewayDevice.LANDevice.1.WLANConfiguration"
    assert {f"{W}.1.AssociatedDevice", f"{W}.5.AssociatedDevice"} <= obj
    assert f"{W}.2.AssociatedDevice" not in obj and "InternetGatewayDevice.LANDevice.1" not in obj
    assert f"{W}.1.SSID" in acs.tugas[0]["parameterNames"]
    assert "InternetGatewayDevice.WANDevice.1.WANConnectionDevice" in obj          # WAN ikut dibaca ulang


def test_backhaul_mesh_disembunyikan(siap):
    """Huawei melaporkan SSID backhaul mesh ('BackhaulSSID…'): bukan WiFi pelanggan, tidak tampil & tidak diganti."""
    main, o, k, m = siap
    w = lambda ssid, ch: {"SSID": {"_value": ssid}, "Enable": {"_value": True}, "Channel": {"_value": ch},
                          "TotalAssociations": {"_value": 0}}
    doc = {"_id": "x", "_deviceId": {}, "InternetGatewayDevice": {"LANDevice": {"1": {"WLANConfiguration": {
        "1": w("HUAWEI-2.4G-3mJ9", 6), "5": w("HUAWEI-5G-3mJ9", 161), "6": w("BackhaulSSIDcb9ee7ec", 161)}}}}}
    ssid = [x["ssid"] for x in main._ringkas_perangkat(doc)["wifi"]]
    assert ssid == ["HUAWEI-2.4G-3mJ9", "HUAWEI-5G-3mJ9"]


def test_password_wifi_huawei(siap):
    """Huawei menolak KeyPassphrase (9007); password WiFi-nya lewat PreSharedKey.1.PreSharedKey. ZTE tetap KeyPassphrase."""
    main, o, k, m = siap
    b = "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1"
    wl = {"SSID": {"_value": "X"}, "KeyPassphrase": {"_value": ""},
          "PreSharedKey": {"1": {"PreSharedKey": {"_value": ""}, "KeyPassphrase": {"_value": ""}}}}
    doc = lambda pabrik: {"_deviceId": {"_Manufacturer": pabrik},
                          "InternetGatewayDevice": {"LANDevice": {"1": {"WLANConfiguration": {"1": wl}}}}}
    assert main._kunci_wifi(doc("Huawei Technologies Co., Ltd"), b) == "PreSharedKey.1.PreSharedKey"
    assert main._kunci_wifi(doc("ZTE"), b) == "KeyPassphrase"


def test_uptime_onu_berjalan(siap):
    """UpTime ONU ditambah waktu sejak terakhir dibaca, supaya tidak berhenti di angka lama."""
    main, o, k, m = siap
    from datetime import datetime, timedelta, timezone
    ts = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    doc = {"_id": "x", "_deviceId": {}, "InternetGatewayDevice": {"DeviceInfo": {
        "UpTime": {"_value": 1140, "_timestamp": ts}}}}
    assert 1140 + 595 <= main._ringkas_perangkat(doc)["uptime_detik"] <= 1140 + 610


def test_ganti_onu_sn_lama_dilepas(siap):
    """Pelanggan ganti ONU: SN lama (offline) dilepas; bila kelak online lagi tercatat sebagai ONU baru.
    SN asing yang offline tidak dicatat sampai online."""
    main, o, k, m = siap
    O = main.ONUStatus
    onu = lambda sn, online, user=None, i=1: O(pon="0/0/1", onu_id=i, snmp_index=i, serial_number=sn, olt_rx_dbm=-20.0,
                                              online=online, status="OK" if online else "OFFLINE", pppoe_username=user)
    main.catat_onu_baru([onu("ZTEGCAGUS0001", True, "agus", 7)])                         # isi awal
    status = lambda sn: (lambda r: r[0] if r else None)(
        main._history_conn().execute("SELECT status FROM onu_baru WHERE sn=?", (sn,)).fetchone())
    assert status("ZTEGCAGUS0001") == "awal"
    main.catat_onu_baru([onu("ZTEGCAGUS0001", True, "agus", 7)])                         # catat pengguna
    # SN asing yang offline: tidak dicatat
    assert main.catat_onu_baru([onu("ZTEGCAGUS0001", True, "agus", 7), onu("ZTEGCASING01", False, None, 9)]) == []
    assert status("ZTEGCASING01") is None
    # Agus ganti ONU: ONU lama offline, akun agus lewat SN baru → SN lama dilepas
    baru = main.catat_onu_baru([onu("ZTEGCAGUS0001", False, None, 7), onu("ZTEGCAGUS0002", True, "agus", 8)])
    assert [b["sn"] for b in baru] == ["ZTEGCAGUS0002"] and status("ZTEGCAGUS0001") is None
    assert "agus ganti ONU: ZTEGCAGUS0001 → ZTEGCAGUS0002" in o.get("/api/aktivitas").text
    # ONU lama tetap terdaftar di OLT (offline): tidak muncul lagi sebagai baru selama offline
    assert main.catat_onu_baru([onu("ZTEGCAGUS0001", False, None, 7), onu("ZTEGCAGUS0002", True, "agus", 8)]) == []
    # ONU lama direset & dipasang lagi: online → ONU baru
    baru = main.catat_onu_baru([onu("ZTEGCAGUS0001", True, None, 7), onu("ZTEGCAGUS0002", True, "agus", 8)])
    assert [b["sn"] for b in baru] == ["ZTEGCAGUS0001"] and status("ZTEGCAGUS0001") == "baru"


def test_onu_bekas_tidak_membawa_data_pelanggan_lama(siap, monkeypatch):
    """ONU bekas budi dipasang di rumah lain: catatan akun budi dilepas, ONU muncul lagi di ONU Baru, dan
    halaman/portal budi tidak lagi membaca (atau mengubah WiFi) ONU yang kini di rumah pelanggan lain."""
    main, o, k, m = siap
    from datetime import datetime, timedelta
    O = main.ONUStatus
    onu = lambda sn, online, user=None, i=7: O(pon="0/0/1", onu_id=i, snmp_index=i, serial_number=sn, olt_rx_dbm=-20.0,
                                              online=online, status="OK" if online else "OFFLINE", pppoe_username=user)
    kol = lambda sn: dict(main._history_conn().execute(
        "SELECT status, pengguna, untuk, bekas_dari, calon_bekas FROM onu_baru WHERE sn=?", (sn,)).fetchone())
    t0 = datetime(2026, 11, 1, 8, 0)
    SN = "ZTEGC1234567"
    main.catat_onu_baru([onu(SN, True, "budi")], t0)                              # isi awal
    main.catat_onu_baru([onu(SN, True, "budi")], t0 + timedelta(minutes=1))
    main._ubah_onu_baru(SN, status="selesai", untuk="budi", wifi="2026-11-01T08:00:00", wifi_ssid="RUMAH_BUDI")
    assert kol(SN)["pengguna"] == "budi"

    # 1) Mati sebentar lalu menyala tanpa PPPoE, budi tersambung lagi sebelum batas tunggu: tidak dilepas
    main.catat_onu_baru([onu(SN, False)], t0 + timedelta(hours=1))
    main.catat_onu_baru([onu(SN, True), onu("ZTEGCLAIN0001", True, "ani", 9)], t0 + timedelta(hours=8))  # mati 7 jam
    assert kol(SN)["calon_bekas"] and kol(SN)["pengguna"] == "budi" and kol(SN)["status"] == "selesai"
    main.catat_onu_baru([onu(SN, True, "budi")], t0 + timedelta(hours=8, minutes=3))
    assert kol(SN)["calon_bekas"] is None and kol(SN)["pengguna"] == "budi" and kol(SN)["status"] == "selesai"

    # 2) Mati lama, direset, dipasang di rumah lain: menyala tanpa PPPoE >= 10 menit -> ONU bekas
    main.catat_onu_baru([onu(SN, False)], t0 + timedelta(hours=9))
    lain = onu("ZTEGCLAIN0001", True, "ani", 9)                                   # ONU lain: bukti PPPoE terbaca
    main.catat_onu_baru([onu(SN, True), lain], t0 + timedelta(days=3), False)     # MikroTik tak terbaca
    main.catat_onu_baru([onu(SN, True), lain], t0 + timedelta(days=3, minutes=30), False)
    assert kol(SN)["calon_bekas"] and kol(SN)["pengguna"] == "budi"               # belum diputuskan
    main.catat_onu_baru([onu(SN, True), lain], t0 + timedelta(days=3, minutes=31))
    r = kol(SN)
    assert (r["status"], r["pengguna"], r["untuk"], r["bekas_dari"]) == ("baru", None, None, "budi")
    assert "dianggap ONU bekas" in o.get("/api/aktivitas").text
    obj = next(x for x in k.get("/api/onu-baru").json()["onu"] if x["sn"] == SN)
    assert obj["bekas_dari"] == "budi" and obj["untuk"] is None and obj["tercatat"] is None
    assert main._peta_pemakai_onu().get("budi") is None                         # tidak lagi tampil sebagai ONU budi

    # 3) ACS: dokumen ONU bekas masih berisi username PPPoE & id lama budi -> tidak dipakai untuk budi
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    conn = main._billing_conn()
    conn.execute("UPDATE pelanggan SET acs_id='ZTE-F609-ZTEGC1234567' WHERE username='budi'")
    conn.commit(); conn.close()
    assert main._cari_perangkat("budi") is None
    assert main._dok_acs_milik_lain(acs.dev[SN], "ani") is False

    # 4) Pelanggan baru (ani) tersambung lewat ONU itu: pindah tercatat, budi tetap tidak bisa membacanya
    main.catat_onu_baru([onu(SN, True, "ani")], t0 + timedelta(days=3, minutes=20))
    assert kol(SN)["pengguna"] == "ani"
    assert main._cari_perangkat("budi") is None

    # 5) ONU yang tercatat dipakai ani langsung tersambung dengan akun lain (tanpa jeda): pindah pemakai
    main.catat_onu_baru([onu(SN, True, "server")], t0 + timedelta(days=4))
    r = kol(SN)
    assert (r["pengguna"], r["bekas_dari"]) == ("server", "ani")
    assert "kini tersambung dengan akun server" in o.get("/api/aktivitas").text


def test_onu_dilepas_saat_pelanggan_berhenti(siap):
    """Pelanggan berhenti: ONU-nya dilepas dari akunnya; saat ONU itu menyala lagi (dipasang di tempat lain) ia
    kembali ke daftar ONU Baru. Tombol Lepas manual menolak ONU yang sedang tersambung PPPoE."""
    main, o, k, m = siap
    from datetime import datetime, timedelta
    O = main.ONUStatus
    onu = lambda sn, online, user=None: O(pon="0/0/1", onu_id=3, snmp_index=3, serial_number=sn, olt_rx_dbm=-20.0,
                                         online=online, status="OK" if online else "OFFLINE", pppoe_username=user)
    t0 = datetime(2026, 11, 1, 8, 0)
    SN = "ZTEGCANI00001"
    main.catat_onu_baru([onu(SN, True, "ani")], t0)
    main.catat_onu_baru([onu(SN, True, "ani")], t0 + timedelta(minutes=1))
    main._ubah_onu_baru(SN, status="selesai")
    # Tombol lepas: ONU sedang tersambung akun ani -> ditolak
    main._latest_data = main._build_dashboard([], None, [onu(SN, True, "ani")])
    assert k.post(f"/api/onu-baru/{SN}/lepas").status_code == 409
    main._latest_data = main._build_dashboard([], None, [onu(SN, False)])
    assert o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "berhenti",
                                                    "atur_secret": False}).status_code == 200
    st = lambda: tuple(main._history_conn().execute("SELECT status, pengguna, bekas_dari FROM onu_baru WHERE sn=?",
                                                      (SN,)).fetchone())
    assert st() == ("selesai", None, "ani")
    assert "ani berhenti: ONU ZTEGCANI00001 dilepas" in o.get("/api/aktivitas").text
    main.catat_onu_baru([onu(SN, False)], t0 + timedelta(days=1))
    main.catat_onu_baru([onu(SN, True)], t0 + timedelta(days=5))                 # dipasang di rumah lain
    assert st() == ("baru", None, "ani")
    # Lepas manual: ONU dengan catatan pemakai lama (tanpa PPPoE) -> dilepas
    SN2 = "ZTEGCBUDI0009"
    main.catat_onu_baru([onu(SN2, True, "budi")], t0)
    main._latest_data = main._build_dashboard([], None, [onu(SN2, True)])
    r = k.post(f"/api/onu-baru/{SN2}/lepas")
    assert r.status_code == 200 and r.json()["dilepas"] == "budi"
    assert tuple(main._history_conn().execute("SELECT pengguna, bekas_dari, status FROM onu_baru WHERE sn=?",
                                              (SN2,)).fetchone()) == (None, "budi", "baru")


def test_bersihkan_onu_mati(siap):
    """Hapus pendaftaran ONU mati dari OLT: hanya owner; ONU pelanggan yang mungkin hanya mati listrik tidak boleh;
    satu per satu (`ont delete P O`, tidak pernah all/offline-list), lalu save; catatan ONU Baru ikut dilepas."""
    main, o, k, m = siap
    from datetime import datetime, timedelta
    O = main.ONUStatus
    onu = lambda sn, i, online, user=None: O(pon="0/0/1", onu_id=i, snmp_index=i, serial_number=sn,
                                            olt_rx_dbm=-20.0 if online else None, online=online,
                                            status="OK" if online else "OFFLINE", pppoe_username=user)
    main.catat_onu_baru([onu("ZTEGCAGUS0001", 7, True, "agus")])
    main.catat_onu_baru([onu("ZTEGCAGUS0001", 7, True, "agus")])            # pengguna SN lama = agus
    daftar = [onu("ZTEGCAGUS0002", 8, True, "agus"),                      # agus ganti ONU
              onu("ZTEGCAGUS0001", 7, False),                             # ONU lama agus: boleh
              onu("ZTEGCBUDI0001", 9, False),                             # budi mati listrik: tidak boleh
              onu("ZTEGCLAMA0001", 10, False),                            # tanpa pemakai, 10 hari: boleh
              onu("ZTEGCBARU0001", 11, False)]                            # tanpa pemakai, baru offline: tidak boleh
    main._latest_data = main._build_dashboard([], None, daftar)
    conn = main._history_conn()
    t = lambda **kw: (datetime.now() - timedelta(**kw)).isoformat(timespec="seconds")
    conn.executemany("INSERT INTO onu_history (ts, pon, onu_id, pppoe_username, olt_rx_dbm, onu_rx_dbm, status) "
                     "VALUES (?,?,?,?,?,?,?)", [(t(hours=2), "0/0/1", 9, "budi", -20.0, -18.0, "OK"),
                                               (t(days=10), "0/0/1", 10, None, -21.0, -18.0, "OK"),
                                               (t(hours=1), "0/0/1", 11, None, -21.0, -18.0, "OK")])
    conn.commit(); conn.close()
    assert k.get("/api/olt/onu-mati").status_code == 403                  # admin bukan owner
    d = {x["onu_id"]: x for x in o.get("/api/olt/onu-mati").json()["onu"]}
    assert set(d) == {7, 9, 10, 11}
    assert d[7]["boleh"] and "ganti ONU" in d[7]["alasan"] and d[10]["boleh"]
    assert not d[9]["boleh"] and "mati listrik" in d[9]["alasan"] and not d[11]["boleh"]
    olt = FakeOLTTelnet()
    main.CONFIG.update(OLT_HOST="127.0.0.1", OLT_TELNET_PORT=olt.port, OLT_TELNET_USER="root", OLT_TELNET_PASS="rahasiaOLT")
    r = o.post("/api/olt/onu-mati/hapus", json={"onu": [
        {"pon": "0/0/1", "onu_id": 7, "sn": "ZTEGCAGUS0001"}, {"pon": "0/0/1", "onu_id": 9, "sn": "ZTEGCBUDI0001"},
        {"pon": "0/0/1", "onu_id": 10, "sn": "ZTEGCLAMA0001"}, {"pon": "0/0/1", "onu_id": 8, "sn": "ZTEGCAGUS0002"},
        {"pon": "0/0/1", "onu_id": 10, "sn": "ZTEGCSALAH01"}]}).json()
    h = {(x["onu_id"], x["sn"]): x for x in r["hasil"]}
    assert h[(7, "ZTEGCAGUS0001")]["ok"] and h[(10, "ZTEGCLAMA0001")]["ok"] and r["tersimpan"] is True
    assert not h[(9, "ZTEGCBUDI0001")]["ok"] and not h[(8, "ZTEGCAGUS0002")]["ok"] and not h[(10, "ZTEGCSALAH01")]["ok"]
    p = olt.perintah
    assert [c for c in p if c.startswith("ont delete")] == ["ont delete 1 7", "ont delete 1 10"]
    assert p[p.index("ont delete 1 7") + 1] == "y" and p.index("ont delete 1 10") < p.index("save")
    assert main._history_conn().execute("SELECT 1 FROM onu_baru WHERE sn='ZTEGCAGUS0001'").fetchone() is None
    assert "Hapus ONU mati dari OLT: 0/0/1/7 ZTEGCAGUS0001, 0/0/1/10 ZTEGCLAMA0001" in o.get("/api/aktivitas").text
    # tombol Hapus manual (paksa): ONU baru offline tanpa pemakai bisa dihapus; ONU online tetap ditolak
    r = o.post("/api/olt/onu-mati/hapus", json={"paksa": True, "onu": [
        {"pon": "0/0/1", "onu_id": 11, "sn": "ZTEGCBARU0001"}, {"pon": "0/0/1", "onu_id": 8, "sn": "ZTEGCAGUS0002"}]}).json()
    h = {x["onu_id"]: x for x in r["hasil"]}
    assert h[11]["ok"] and not h[8]["ok"] and "ont delete 1 11" in olt.perintah and "ont delete 1 8" not in olt.perintah
    assert "Hapus ONU mati dari OLT (manual): 0/0/1/11 ZTEGCBARU0001" in o.get("/api/aktivitas").text
    assert k.post("/api/olt/onu-mati/hapus", json={"paksa": True, "onu": [
        {"pon": "0/0/1", "onu_id": 9, "sn": "ZTEGCBUDI0001"}]}).status_code == 403


def test_gudang(siap):
    """Gudang: stok dari riwayat mutasi; owner & admin berbagi data; stok tidak bisa minus; pakai beberapa barang
    sekaligus (semua atau tidak sama sekali); pasang baru mengurangi stok; opname; batal; mitra tidak boleh."""
    main, o, k, m = siap
    from datetime import datetime
    hari = datetime.now().strftime("%Y-%m-%d")
    assert m.get("/api/gudang").status_code == 403
    v0 = k.get("/api/gudang/versi").json()["versi"]
    onu = k.post("/api/gudang/barang", json={"nama": "ONU F670L", "satuan": "unit", "kategori": "ONU", "stok_min": 2,
                                             "stok_awal": 3}).json()["id"]
    kabel = o.post("/api/gudang/barang", json={"nama": "Kabel dropcore", "satuan": "meter", "stok_awal": 500}).json()["id"]
    assert k.post("/api/gudang/barang", json={"nama": "onu f670l"}).status_code == 409        # nama tidak boleh ganda
    assert k.get("/api/gudang/versi").json()["versi"] != v0                                  # layar lain tahu ada perubahan
    stok = lambda: {b["nama"]: b["stok"] for b in o.get("/api/gudang").json()["barang"]}
    assert stok() == {"ONU F670L": 3, "Kabel dropcore": 500}
    # pakai beberapa barang sekaligus; stok kurang = tidak ada yang tercatat
    r = k.post("/api/gudang/pakai", json={"item": [{"barang_id": onu, "jumlah": 1}, {"barang_id": kabel, "jumlah": 600}]})
    assert r.status_code == 409 and "Kabel dropcore" in r.json()["detail"] and stok()["ONU F670L"] == 3
    assert k.post("/api/gudang/pakai", json={"username": "hantu", "item": [{"barang_id": onu, "jumlah": 1}]}).status_code == 404
    r = k.post("/api/gudang/pakai", json={"username": "budi", "keterangan": "ganti ONU rusak",
                                         "item": [{"barang_id": onu, "jumlah": 1}, {"barang_id": kabel, "jumlah": 75.5}]})
    assert r.status_code == 200 and stok() == {"ONU F670L": 2, "Kabel dropcore": 424.5}
    assert k.post("/api/gudang/mutasi", json={"barang_id": onu, "jenis": "keluar", "jumlah": 5}).status_code == 409
    assert k.post("/api/gudang/mutasi", json={"barang_id": onu, "jenis": "masuk", "jumlah": 0}).status_code == 400
    assert k.post("/api/gudang/mutasi", json={"barang_id": onu, "jenis": "masuk", "jumlah": 4, "tanggal": "2999-01-01"}).status_code == 400
    assert o.post("/api/gudang/mutasi", json={"barang_id": onu, "jenis": "masuk", "jumlah": 4,
                                              "keterangan": "beli 4"}).json()["stok"] == 6
    # pemakaian untuk pelanggan baru (dicatat manual di Warehouse)
    assert k.post("/api/data-pelanggan", json={"username": "gita", "nama": "Gita", "paket_id": 1, "tgl_pasang": hari}).status_code == 200
    r = k.post("/api/gudang/pakai", json={"username": "gita", "keterangan": "Pasang baru",
                                         "item": [{"barang_id": onu, "jumlah": 1}, {"barang_id": kabel, "jumlah": 120}]})
    assert r.status_code == 200 and stok() == {"ONU F670L": 5, "Kabel dropcore": 304.5}
    riw = o.get("/api/gudang?username=gita").json()["mutasi"]
    assert {(x["nama"], x["jumlah"], x["keterangan"]) for x in riw} == {("ONU F670L", 1, "Pasang baru"), ("Kabel dropcore", 120, "Pasang baru")}
    # hitung fisik: selisih dicatat sebagai koreksi
    assert o.post("/api/gudang/opname", json={"barang_id": kabel, "stok_fisik": 300, "keterangan": "gulungan"}).json()["selisih"] == -4.5
    assert stok()["Kabel dropcore"] == 300
    # batal: admin hanya catatannya sendiri; owner boleh; batal yang membuat stok minus ditolak
    mut = o.get("/api/gudang").json()["mutasi"]
    beli = next(x for x in mut if x["keterangan"] == "beli 4")                     # dicatat owner
    assert k.post(f"/api/gudang/mutasi/{beli['id']}/batal", json={"alasan": "salah"}).status_code == 403
    assert o.post(f"/api/gudang/mutasi/{beli['id']}/batal", json={"alasan": "x"}).status_code == 400
    assert o.post(f"/api/gudang/mutasi/{beli['id']}/batal", json={"alasan": "salah input"}).status_code == 200
    assert stok()["ONU F670L"] == 1
    awal = next(x for x in mut if x["nama"] == "ONU F670L" and x["keterangan"] == "Stok awal")
    assert "terpakai" in o.post(f"/api/gudang/mutasi/{awal['id']}/batal", json={"alasan": "uji"}).json()["detail"]
    pakai_budi = next(x for x in mut if x["username"] == "budi" and x["nama"] == "ONU F670L")
    assert k.post(f"/api/gudang/mutasi/{pakai_budi['id']}/batal", json={"alasan": "tidak jadi"}).status_code == 200
    assert stok()["ONU F670L"] == 2
    # ubah & nonaktifkan barang; barang nonaktif tidak bisa dipakai
    assert k.put(f"/api/gudang/barang/{onu}", json={"nama": "ONU ZTE F670L", "satuan": "unit", "stok_min": 1,
                                                    "aktif": False}).status_code == 200
    assert k.post("/api/gudang/pakai", json={"item": [{"barang_id": onu, "jumlah": 1}]}).status_code == 404
    log = o.get("/api/aktivitas").text
    assert "Pakai ONU F670L 1 unit, Kabel dropcore 75.5 meter untuk budi" in log and "Hitung fisik Kabel dropcore" in log


def test_amankan_onu(siap, monkeypatch):
    """Amankan ONU ZTE (owner): password admin web dari pengaturan rahasia (tidak pernah dikirim ke browser/log),
    telnet, FTP, dan akses tamu Samba dimatikan; akun 'user' pelanggan tidak diubah."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    igd = acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]
    igd["User"] = {"1": {"Username": {"_value": "admin"}, "Password": {"_value": ""}},
                   "2": {"Username": {"_value": "user"}, "Password": {"_value": ""}}}
    igd["X_ZTE-COM_Telnet"] = {"Enable": {"_value": False}}
    igd["X_ZTE-COM_FTP"] = {"Enable": {"_value": False}}
    igd["X_ZTE-COM_Samba"] = {"AnonymousEnable": {"_value": True}}
    assert k.post("/api/acs/budi/amankan").status_code == 403                     # admin bukan owner
    assert "Pengaturan" in o.post("/api/acs/budi/amankan").json()["detail"]        # password belum diisi
    # pengaturan rahasia: hanya owner, divalidasi, tidak pernah dikirim balik, tidak tercatat
    assert k.put("/api/pengaturan", json={"nilai": {"ONU_SANDI_ADMIN": "Rahasia#2026"}}).status_code == 403
    assert o.put("/api/pengaturan", json={"nilai": {"ONU_SANDI_ADMIN": "pendek"}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"ONU_SANDI_ADMIN": "Rahasia#2026"}}).status_code == 200
    st = next(p for p in o.get("/api/pengaturan").json()["pengaturan"] if p["kunci"] == "ONU_SANDI_ADMIN")
    assert st["nilai"] == "" and st["terisi"] is True and "Rahasia#2026" not in o.get("/api/pengaturan").text
    assert o.put("/api/pengaturan", json={"nilai": {"ONU_SANDI_ADMIN": ""}}).json()["berubah"] == 0   # kosong = tetap
    r = o.post("/api/acs/budi/amankan").json()
    assert r["status"] == "selesai" and "password admin web diganti" in r["langkah"]
    b = "InternetGatewayDevice."
    assert acs.tugas[-1]["parameterValues"] == [[b + "User.1.Password", "Rahasia#2026", "xsd:string"],
                                               [b + "X_ZTE-COM_Telnet.Enable", False, "xsd:boolean"],
                                               [b + "X_ZTE-COM_FTP.Enable", False, "xsd:boolean"],
                                               [b + "X_ZTE-COM_Samba.AnonymousEnable", False, "xsd:boolean"]]
    log = o.get("/api/aktivitas").text
    assert "Rahasia#2026" not in log and "Password admin web ONU" in log and "akses tamu Samba dimatikan" in log
    # FiberHome HG6145D2: super admin web + akses dari internet; akun user tidak diubah
    acs.dev["ZTEGC1234567"]["_deviceId"]["_Manufacturer"] = "FiberHome"
    igd["DeviceInfo"]["X_FH_Account"] = {"X_FH_WebUserInfo": {"WebSuperUsername": {"_value": "admin"},
                                                              "WebSuperPassword": {"_value": "lama"}, "WebPassword": {"_value": "x"}}}
    igd["X_FH_FireWall"] = {"REMOTEACCEnable": {"_value": False}}
    r = o.post("/api/acs/budi/amankan").json()
    assert r["langkah"] == ["password super admin web (admin) diganti", "akses dari internet dimatikan"]
    assert acs.tugas[-1]["parameterValues"] == [
        [b + "DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperPassword", "Rahasia#2026", "xsd:string"],
        [b + "X_FH_FireWall.REMOTEACCEnable", False, "xsd:boolean"]]
    acs.dev["ZTEGC1234567"]["_deviceId"]["_Manufacturer"] = "Huawei"
    assert o.post("/api/acs/budi/amankan").status_code == 400


def test_diagnosa_baca_onu_langsung(siap, monkeypatch):
    """Diagnosa membaca ONU pelanggan langsung dari OLT lewat SNMP (bukan data pantauan yang bisa berumur 1 siklus);
    bila OLT tidak menjawab, tetap memakai data pantauan terakhir."""
    main, o, k, m = siap
    O = main.ONUStatus
    onu = O(pon="0/0/1", onu_id=35, snmp_index=1035, serial_number="ZTEGCF052DDB", olt_rx_dbm=-20.27,
            onu_rx_dbm=-14.96, online=True, status="OK", pppoe_username="budi")
    main._latest_data = main._build_dashboard(main.fetch_pppoe_active()[0], None, [onu])
    main.CONFIG["OLT_HOST"] = "10.0.0.2"
    panggilan = []
    def palsu(args):
        panggilan.append(args)
        oid = args[-1]
        if args[0] == "snmpget":
            return f".{oid} = INTEGER: -2911\n"                 # OLT-RX memburuk sejak data pantauan
        nilai = {"4": "-2654", "5": "245", "6": "1200", "7": "330", "8": "4110"}[oid.split(".")[-2]]
        return f".{oid}.0.0 = INTEGER: {nilai}\n"
    monkeypatch.setattr(main, "_snmp_jalankan", palsu)
    d = k.get("/api/diagnosa/budi").json()["onu"]
    assert d["dibaca"] == "langsung" and d["olt_rx_dbm"] == -29.11 and d["onu_rx_dbm"] == -26.54
    assert d["temperature_c"] == 41.1 and d["voltage_v"] == 3.3 and d["status"] in ("WARNING", "CRITICAL")
    assert onu.olt_rx_dbm == -29.11                                       # daftar ONU ikut diperbarui
    assert all(a[0] in ("snmpget", "snmpwalk") and "telnet" not in " ".join(a) for a in panggilan)
    assert any(a[-1] == main.CONFIG["OID_OLT_RX"] + ".1035" for a in panggilan)
    monkeypatch.setattr(main, "_snmp_jalankan", lambda args: "")         # OLT tidak menjawab
    d = k.get("/api/diagnosa/budi").json()["onu"]
    assert d["dibaca"] == "pantauan" and d["olt_rx_dbm"] == -29.11
    # jeda baca semua pelanggan bisa diatur (30–600 detik)
    assert o.put("/api/pengaturan", json={"nilai": {"POLL_INTERVAL_SECONDS": 10}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"POLL_INTERVAL_SECONDS": 45}}).status_code == 200
    assert main.CONFIG["POLL_INTERVAL_SECONDS"] == 45


def test_batas_paket_dari_antrean(app):
    main = app
    main._mt.queue = [{"name": "<pppoe-budi>", "max-limit": "10000000/10000000"},
                      {"name": "manual", "max-limit": "1000000/1000000"}]
    users, err = main.fetch_pppoe_active()
    assert err is None
    budi = [u for u in users if u.username == "budi"][0]
    assert budi.rate_limit_raw == "10M/10M" and budi.rate_limit_mbps == 10.0
    assert main._ringkas_limit("1500000/512k") == "1.5M/512k"
    main._mt.queue = []


def test_pemantauan_ringan_diagnosa_langsung(siap):
    """Bandwidth & batas paket semua pelanggan tidak dibaca tiap putaran; Diagnosa membaca satu pelanggan langsung."""
    main, o, k, m = siap
    mt = main._mt
    mt.queue = [{"name": "<pppoe-budi>", "max-limit": "10000000/10000000"}]
    mt.traffic = {"name": "<pppoe-budi>", "tx-bits-per-second": "4000000", "rx-bits-per-second": "1000000"}
    users, err = main.fetch_pppoe_active(True)
    assert err is None and users[0].rx_mbps == 4.0 and users[0].rate_limit_raw == "10M/10M"
    # putaran tanpa trafik: monitor-traffic & queue tidak dipanggil, nilai terakhir dipakai ulang
    panggil = []
    asli = main._mikrotik_pool

    def pool_hitung(*a):
        p = asli(*a)
        api = p.get_api()

        class Api:
            def get_resource(self, path):
                panggil.append(path)
                return api.get_resource(path)
        p.get_api = lambda: Api()
        return p
    main._mikrotik_pool = pool_hitung
    try:
        users, err = main.fetch_pppoe_active(False)
        assert err is None and users[0].rx_mbps == 4.0 and users[0].rate_limit_raw == "10M/10M"
        assert panggil == ["/ppp/active"]
        # Diagnosa: hanya pelanggan itu, dengan bandwidth langsung
        panggil.clear()
        mt.traffic = {"name": "<pppoe-budi>", "tx-bits-per-second": "7000000", "rx-bits-per-second": "1000000"}
        d = k.get("/api/diagnosa/budi").json()
        assert d["pppoe"]["online"] is True
        assert "/ppp/active" in panggil and "/queue/simple" in panggil
        assert main._trafik["bw"]["budi"][0] == 7.0
    finally:
        main._mikrotik_pool = asli
        mt.queue = []
    # pantau internet pusat otomatis mati bawaan, bisa dinyalakan dari Pengaturan
    assert main.CONFIG["UPSTREAM_PANTAU"] == "tidak"
    assert k.get("/api/upstream?jam=1").json()["pantau_otomatis"] is False
    assert o.put("/api/pengaturan", json={"nilai": {"UPSTREAM_PANTAU": "ya"}}).status_code == 200
    assert main.CONFIG["UPSTREAM_PANTAU"] == "ya"


def test_diagnosa_baru_tersambung_ulang(siap):
    """Pelanggan baru tersambung ulang / akun baru: data pemantauan (tiap 5 menit) belum memuat sesinya dan
    ONU belum terpetakan. Diagnosa & tes ping membaca sesi langsung dan memetakan ONU lewat MAC sesi."""
    main, o, k, m = siap
    mt = main._mt
    mt.ping = [{"seq": "9", "sent": "10", "received": "10", "avg-rtt": "3ms", "max-rtt": "5ms", "min-rtt": "2ms"}]
    onu = main.ONUStatus(pon="0/0/1", onu_id=7, snmp_index=7, olt_rx_dbm=-20.5, online=True, status="OK",
                         serial_number="FHTT9D2674A0", mac_address="aa:bb:cc:00:00:01")
    main._latest_data = main._build_dashboard([], None, [onu])     # putaran lalu: budi belum tersambung
    try:
        d = k.get("/api/diagnosa/budi").json()
        assert d["pppoe"]["online"] is True and d["pppoe"]["ip"] == "10.0.0.2"
        assert d["onu"] and d["onu"]["serial_number"] == "FHTT9D2674A0"
        r = k.post("/api/diagnosa/budi/ping")
        assert r.status_code == 200
        mt.mati = True                                               # MikroTik tak terjangkau: pakai data pemantauan
        assert k.post("/api/diagnosa/budi/ping").status_code == 400
    finally:
        mt.mati = False
        mt.ping = []
        main._latest_data = None


def test_segarkan_onu_tidak_menumpuk(siap, monkeypatch):
    """ONU yang tidak menjawab ketukan: 'Ambil data terbaru' gagal dengan alasan jelas dan kelima perintah bacanya
    dihapus lagi (tidak ada yang antre, tidak menumpuk). Sisa perintah lain tidak disentuh di sini (disapu berkala)."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.antre = True
    acs.antrean["ping1"] = {"name": "getParameterValues",
                            "parameterNames": ["InternetGatewayDevice.IPPingDiagnostics.DiagnosticsState"]}
    for _ in range(3):
        a = k.get("/api/acs/budi?segarkan=true").json()
        assert a["segarkan"]["status"] == "gagal" and "tidak bisa diketuk" in a["segarkan"]["pesan"]
    assert set(acs.antrean) == {"ping1"} and len(acs.tugas) == 15     # 3 x 5 bacaan, semuanya dihapus lagi


def test_ketukan_ditolak_kredensial_dipulihkan(siap, monkeypatch):
    """Kredensial ketukan di ONU berubah (mis. FiberHome setelah TR-069 dikirim ulang dari OLT + restart): GenieACS menjawab
    "Incorrect connection request credentials". Perintahnya dibatalkan, dan ONU diberi tanda (tag) supaya provision
    memasang ulang kredensial saat ONU lapor berikutnya; tanda, bukan perintah antre. ONU yang sekadar offline
    tidak memicunya."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.antre = True
    wifi = lambda: k.post("/api/acs/budi/wifi", json={"index": 1, "ssid": "BUDI2"})
    assert wifi().status_code == 409 and not acs.tags                 # offline biasa
    acs.alasan = "Connection request error: Incorrect connection request credentials"
    r = wifi()
    assert r.status_code == 409 and "kredensial" in r.json()["detail"] and "ulangi" in r.json()["detail"]
    tanda = {("ZTE-F609-ZTEGC1234567", main._TAG_PULIHKAN)}
    assert acs.tags == tanda and not acs.antrean
    r = k.post("/api/acs/budi/reboot")
    assert r.status_code == 409 and "kredensial" in r.json()["detail"] and "Restart lewat OLT" in r.json()["detail"]
    assert k.get("/api/acs/budi?segarkan=true").json()["segarkan"]["status"] == "gagal"
    assert acs.tags == tanda and not acs.antrean


def test_perintah_berisiko_tidak_diantrekan(siap, monkeypatch):
    """Reboot dan hapus WAN (dan perintah lain) tidak pernah diantrekan: ketukan gagal atau ONU menolak → perintah &
    fault dihapus dan alasannya disampaikan. Tidak ada yang jalan belakangan tanpa ditunggui (reboot mendadak, hapus
    WAN dengan nomor yang sudah bergeser)."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.antre = True
    r = k.post("/api/acs/budi/reboot")
    assert r.status_code == 409 and "Restart lewat OLT" in r.json()["detail"] and not acs.antrean
    wan = acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["WANDevice"]["1"]["WANConnectionDevice"]
    wan["2"] = {"WANPPPConnection": {"1": {"Username": {"_value": "lama"}, "ExternalIPAddress": {"_value": ""},
                                           "ConnectionStatus": {"_value": "Disconnected"}}}}
    jalur = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANPPPConnection.1"
    r = k.post("/api/acs/budi/wan-hapus", json={"path": jalur})
    assert r.status_code == 409 and not acs.antrean and acs.tugas[-1] == {"name": "deleteObject", "objectName": jalur}
    acs.alasan = "Task faulted"
    r = k.post("/api/acs/budi/reboot")
    assert r.status_code == 409 and "9003" in r.json()["detail"] and not acs.antrean and not acs.faults
    log = o.get("/api/aktivitas").text
    assert "onu_reboot" not in log and "onu_hapus_wan" not in log          # yang gagal tidak dicatat sebagai terjadi


def test_onu_berhenti_lapor_tidak_diantrekan(siap, monkeypatch):
    """ONU yang berhenti lapor (mis. WAN TR-069 hilang setelah akun diganti): perintah ditolak 409 dengan pesan
    jelas tanpa mengirim apa pun; 'Ambil data terbaru' dan baca ulang WiFi juga."""
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    acs.antre = True
    dev = acs.dev["ZTEGC1234567"]
    dev["_lastInform"] = (datetime.now(main.timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    r = k.post("/api/acs/budi/reboot")
    assert r.status_code == 409 and "2 hari" in r.json()["detail"] and "TR069" in r.json()["detail"]
    a = k.get("/api/acs/budi?segarkan=true").json()
    assert a["segarkan"]["status"] == "diam" and a["perangkat"]["diam"] is True
    r = o.post("/api/wifi-kesehatan/segarkan", json={"id": dev["_id"]})
    assert r.status_code == 409 and "tidak lapor" in r.json()["detail"]
    assert not acs.antrean and not acs.tugas


def test_portal_pelanggan(siap, monkeypatch):
    """Portal pelanggan: daftar sendiri (ID + no. HP tercatat) → admin menyetujui → masuk. Sesi portal terpisah
    dari staf, hanya melihat data sendiri; WiFi tanpa sandi tapi bisa diganti; lapor gangguan masuk Tiket."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    acs = FakeACS()
    main.CONFIG["GENIEACS_URL"] = "http://acs.test/nbi"
    monkeypatch.setattr(main.requests, "request", acs.request)
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "0812-3456-7890"})
    o.post("/api/tagihan/buat?periode=2026-10")
    p = TestClient(main.app)
    assert p.get("/portal").status_code == 200
    assert p.get("/api/portal/saya").status_code == 401
    daftar = lambda **kw: p.post("/api/portal/daftar", json={"no_hp": "+62 812 3456 7890",
                                                             "login": "budisaja", "password": "rahasia123", **kw})
    assert daftar(no_hp="0899").status_code == 400 and daftar(no_hp="").status_code == 400   # tidak tercatat
    # satu nomor untuk dua sambungan: tidak bisa daftar sendiri (admin yang tahu sambungan mana)
    o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                           "no_hp": "081234567890"})
    assert daftar().status_code == 409
    o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                           "no_hp": "0857"})
    assert daftar().status_code == 200
    assert daftar(login="budi2").status_code == 409                       # satu akun per pelanggan
    assert "Pendaftaran akun portal" in str(main._terkirim[-1]["data"])
    # belum disetujui: belum bisa masuk; staf/mitra tidak bisa membuka API portal maupun sebaliknya
    assert p.post("/api/portal/login", json={"username": "budisaja", "password": "rahasia123"}).status_code == 403
    assert m.get("/api/portal-akun").status_code == 403 and o.get("/api/portal/saya").status_code == 401
    a = o.get("/api/portal-akun").json()["akun"][0]
    assert a["status"] == "menunggu" and a["pelanggan"] == "budi" and a["nama"] == "Budi"
    assert o.post("/api/portal-akun/budisaja/status", json={"status": "aktif"}).status_code == 200
    assert p.post("/api/portal/login", json={"username": "budisaja", "password": "salah1234"}).status_code == 401
    # satu pintu: akun pelanggan masuk lewat /api/login yang sama dengan staf, diarahkan ke /portal (sesi portal saja)
    p1 = TestClient(main.app)
    p1.follow_redirects = False
    r1 = p1.post("/api/login", json={"username": "budisaja", "password": "rahasia123"})
    assert r1.status_code == 200 and r1.json()["jenis"] == "pelanggan" and r1.json()["arah"] == "/portal"
    assert p1.get("/api/portal/saya").status_code == 200 and p1.get("/api/status").status_code == 401
    assert p1.get("/login").status_code == 303 and p1.get("/login").headers["location"] == "/portal"
    assert p1.post("/api/login", json={"username": "budisaja", "password": "salah1234"}).json()["detail"] == "Username atau password salah."
    s1 = TestClient(main.app)
    s1.follow_redirects = False
    rs = s1.post("/api/login", json={"username": "owner", "password": "rahasia123"}).json()
    assert rs["jenis"] == "petugas" and rs["arah"] == "/" and rs["peran"] == "owner"
    assert s1.get("/login").headers["location"] == "/" and s1.get("/api/portal/saya").status_code == 401
    assert p.post("/api/portal/login", json={"username": "BudiSaja", "password": "rahasia123"}).status_code == 200
    assert p.get("/api/akun").status_code == 401 and p.get("/api/tiket").status_code == 401   # bukan sesi staf
    assert p.get("/").status_code == 200 and "Paket &amp; harga" in p.get("/").text           # sesi portal ≠ dashboard
    d = p.get("/api/portal/saya").json()
    assert d["username"] == "budi" and d["internet"]["online"] in (True, False)
    assert d["gangguan"] is None and d["pengumuman"] is None and "wa" in d
    assert [t["periode"] for t in d["tagihan"]] == ["2026-10"] and d["belum_bayar"] == d["tagihan"][0]["jumlah"]
    # WiFi: nama & jumlah perangkat, tanpa sandi/MAC
    # Slot SSID tambahan bawaan ZTE ("Netsphere_…") tidak tampil di portal dan tidak bisa diganti pelanggan,
    # walau ONU melaporkannya Enable=true; di dashboard tetap ada, ditandai "tambahan".
    wl = acs.dev["ZTEGC1234567"]["InternetGatewayDevice"]["LANDevice"]["1"]["WLANConfiguration"]
    wl["6"] = {"SSID": {"_value": "Netsphere_A1B2"}, "Enable": {"_value": True}, "Channel": {"_value": 149}}
    w = p.get("/api/portal/wifi").json()
    assert w["tersedia"] and [(x["index"], x["nama"]) for x in w["wifi"]] == [(1, "RUMAH_BUDI"), (5, "RUMAH_BUDI_5G")]
    assert "mac" not in str(w).lower() and "pass" not in str(w).lower() and "netsphere" not in str(w).lower()
    jumlah_tugas = len(acs.tugas)
    assert p.post("/api/portal/wifi", json={"index": 6, "nama": "COBA"}).status_code == 404 and len(acs.tugas) == jumlah_tugas
    adm = {x["index"]: x["tambahan"] for x in main._ringkas_perangkat(acs.dev["ZTEGC1234567"])["wifi"]}
    assert adm == {1: False, 5: False, 6: True}
    del wl["6"]
    assert p.post("/api/portal/wifi", json={"index": 1, "nama": "BUDI_BARU", "sandi": "rahasia999"}).json()["status"] == "selesai"
    assert acs.tugas[-1]["parameterValues"][0] == ["InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.SSID", "BUDI_BARU", "xsd:string"]
    assert p.post("/api/portal/wifi", json={"index": 1, "sandi": "pendek"}).status_code == 400
    log = o.get("/api/aktivitas").text
    assert "portal:budisaja" in log and "rahasia999" not in log
    for _ in range(4):
        p.post("/api/portal/wifi", json={"index": 1, "nama": "X"})
    assert p.post("/api/portal/wifi", json={"index": 1, "nama": "Y"}).status_code == 429     # dibatasi per jam
    # lapor gangguan → masuk Tiket admin atas nama pelanggan ini
    r = p.post("/api/portal/tiket", json={"kategori": "Internet mati", "keterangan": "LOS merah"}).json()
    assert any(t["id"] == r["id"] and t["username"] == "budi" for t in o.get("/api/tiket").json()["tiket"])
    assert p.get("/api/portal/tiket").json()["tiket"][0]["kategori"] == "Internet mati"
    # ganti password sendiri, lalu admin nonaktifkan → sesi langsung berakhir
    assert p.post("/api/portal/password", json={"lama": "rahasia123", "baru": "barubaru1"}).status_code == 200
    assert o.post("/api/portal-akun/budisaja/status", json={"status": "nonaktif"}).status_code == 200
    assert p.get("/api/portal/saya").status_code == 401
    assert o.delete("/api/portal-akun/budisaja").status_code == 200 and daftar().status_code == 200   # boleh daftar ulang


def test_id_pelanggan_dan_lokasi(siap):
    """ID pelanggan 463376-L-NNNN: nomor urut per lokasi (urut tanggal pasang), tetap walau data berubah, nomor
    baru saat pindah lokasi; tampil di data pelanggan, tagihan, mitra, ekspor; dipakai daftar portal bila satu
    nomor HP dipakai lebih dari satu sambungan."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    data = lambda: {p["username"]: p for p in o.get("/api/data-pelanggan").json()["pelanggan"]}
    d = data()
    assert all(p["id_pelanggan"].startswith("463376-1-") for p in d.values())
    assert sorted(p["id_pelanggan"] for p in d.values()) == [f"463376-1-{i:04d}" for i in range(1, len(d) + 1)]
    lama = d["budi"]["id_pelanggan"]
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi Baru", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "081111111111"})
    assert data()["budi"]["id_pelanggan"] == lama                      # nama/no. HP berubah, ID tetap
    # lokasi baru (kode 2) dan tambah pelanggan di sana: nomor urut mulai 0001
    assert k.post("/api/lokasi", json={"nama": "Dusun Baru"}).json()["kode"] == 2
    assert m.post("/api/lokasi", json={"nama": "X"}).status_code == 403
    r = k.post("/api/data-pelanggan", json={"username": "eko", "nama": "Eko", "paket_id": 1, "lokasi": 2, "no_hp": "0822",
                                         "tgl_pasang": datetime.now().strftime("%Y-%m-%d"), "tagih_bulan_ini": False})
    assert r.status_code == 200, r.text
    assert data()["eko"]["id_pelanggan"] == "463376-2-0001"
    assert k.post("/api/data-pelanggan", json={"username": "x1", "nama": "X", "paket_id": 1, "lokasi": 7,
                                            "tgl_pasang": "2026-10-01"}).status_code == 400
    # pindah lokasi: nomor baru di lokasi tujuan, tercatat di aktivitas
    o.put("/api/data-pelanggan/dwi", json={"nama": "dwi", "paket_id": 1, "status": "aktif", "atur_secret": False, "lokasi": 2})
    assert data()["dwi"]["id_pelanggan"] == "463376-2-0002"
    assert "lokasi 1 → 2" in o.get("/api/aktivitas").text
    lk = {x["kode"]: x for x in o.get("/api/lokasi").json()["lokasi"]}
    assert lk[2]["nama"] == "Dusun Baru" and lk[2]["pelanggan"] == 2
    # tampil di tagihan, tunggakan, mitra, ekspor
    o.post("/api/tagihan/buat?periode=2026-10")
    assert next(t for t in o.get("/api/tagihan?periode=2026-10").json()["tagihan"] if t["username"] == "budi")["id_pelanggan"] == lama
    assert next(g for g in o.get("/api/tagihan/tunggakan").json()["pelanggan"] if g["username"] == "budi")["id_pelanggan"] == lama
    assert next(p for p in m.get("/api/mitra/pelanggan?periode=2026-10").json()["pelanggan"] if p["username"] == "budi")["id_pelanggan"] == lama
    assert lama in o.get("/api/ekspor/pelanggan").text and lama in o.get("/api/ekspor/tagihan?periode=2026-10").text
    # portal: satu nomor HP untuk dua sambungan → wajib ID
    o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                           "no_hp": "081111111111"})
    p = TestClient(main.app)
    daftar = lambda **kw: p.post("/api/portal/daftar", json={"no_hp": "081111111111", "login": "budisaja",
                                                             "password": "rahasia123", **kw})
    r = daftar()
    assert r.status_code == 409 and "ID pelanggan" in r.json()["detail"]
    assert daftar(id_pelanggan="463376-9-9999").status_code == 400
    assert daftar(id_pelanggan=lama.replace("-", "")).status_code == 200
    assert o.get("/api/portal-akun").json()["akun"][0]["pelanggan"] == "budi"


def test_wilayah_hanya_penagihan(siap):
    """Lokasi baru = hanya penagihan: tagihan & pengingat berjalan, tapi isolir otomatis, isolir manual, sinkron
    secret, dan pantauan putus tidak menyentuh MikroTik utama; yang menunggak dikabarkan untuk diisolir manual."""
    main, o, k, m = siap
    mt = main._mt
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    lk = {x["kode"]: x for x in o.get("/api/lokasi").json()["lokasi"]}
    assert lk[1]["jaringan"] == 1 and lk[2]["jaringan"] == 0
    assert k.post("/api/data-pelanggan", json={"username": "w2.sari", "nama": "Sari", "paket_id": 1, "lokasi": 2,
                                               "tgl_pasang": "2026-09-01"}).status_code == 200
    mt.secret["w2.sari"] = {"id": "*77", "profile": "paket-10mbps", "disabled": "no"}   # nama kembar kebetulan di MikroTik 1
    o.post("/api/tagihan/buat?periode=2026-10")
    assert "w2.sari" in {x["username"] for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    main._terkirim.clear()
    main.proses_isolir(datetime(2026, 10, 11, 9))
    iso = {x["username"] for x in o.get("/api/isolir").json()["terisolir"]}
    assert "budi" in iso and "w2.sari" not in iso and mt.secret["w2.sari"]["profile"] == "paket-10mbps"
    pesan = " ".join(str(x["data"].get("text") or "") for x in main._terkirim)
    assert "Perlu diisolir manual" in pesan and "w2.sari" in pesan and "Wilayah 2" in pesan
    main._terkirim.clear()
    main.proses_isolir(datetime(2026, 10, 11, 15))                 # sekali sehari saja
    assert "Perlu diisolir manual" not in " ".join(str(x["data"].get("text") or "") for x in main._terkirim)
    r = o.post("/api/isolir/w2.sari")
    assert r.status_code == 400 and "MikroTik lokasinya" in r.json()["detail"]
    # berhenti: secret di MikroTik utama tidak disentuh dan tidak ada sinkron tertunda
    r = o.put("/api/data-pelanggan/w2.sari", json={"nama": "Sari", "paket_id": 1, "status": "berhenti", "atur_secret": True}).json()
    assert r["secret"] is None and mt.secret["w2.sari"]["disabled"] == "no"
    assert next(p for p in o.get("/api/data-pelanggan").json()["pelanggan"] if p["username"] == "w2.sari")["secret_target"] is None
    # pantauan putus hanya pelanggan lokasi berjaringan
    assert "w2.sari" not in main._data_pelanggan() and "budi" in main._data_pelanggan()


def test_mitra_dan_komisi_per_lokasi(siap):
    """Mitra diikat ke satu lokasi: hanya melihat pelanggan, tiket, dan komisi lokasinya. Komisi dihitung,
    dikunci (juga saat tutup buku), dan dibayar per lokasi; data lama (kunci & pembayaran) menjadi milik lokasi 1."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    assert o.post("/api/akun", json={"username": "rina", "password": "mitrapass2", "peran": "mitra", "lokasi": 2}).status_code == 200
    m2 = TestClient(main.app)
    assert m2.post("/api/login", json={"username": "rina", "password": "mitrapass2"}).status_code == 200
    for u in ("w2.sari", "w2.tono"):
        assert k.post("/api/data-pelanggan", json={"username": u, "nama": u, "paket_id": 1, "lokasi": 2,
                                                   "tgl_pasang": "2026-09-01"}).status_code == 200
    o.post("/api/tagihan/buat?periode=2026-10")
    for t in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]:
        if t["username"] in ("budi", "ani", "w2.sari"):
            o.post(f"/api/tagihan/{t['id']}/lunas")
    d1 = m.get("/api/mitra/pelanggan?periode=2026-10").json()
    d2 = m2.get("/api/mitra/pelanggan?periode=2026-10").json()
    assert {p["username"] for p in d2["pelanggan"]} == {"w2.sari", "w2.tono"}
    assert not {"w2.sari", "w2.tono"} & {p["username"] for p in d1["pelanggan"]}
    assert d1["insentif"]["total"] == 20000 and d2["insentif"]["total"] == 10000
    # mitra lokasi 2 tidak bisa mengubah / melaporkan pelanggan lokasi 1
    assert m2.put("/api/mitra/pelanggan/budi", json={"nama": "x"}).status_code == 404
    assert m2.post("/api/mitra/tiket", json={"username": "budi", "kategori": "Internet mati"}).status_code == 404
    assert m2.post("/api/mitra/tiket", json={"username": "w2.tono", "kategori": "Internet mati"}).status_code == 200
    assert [t["username"] for t in m2.get("/api/mitra/tiket").json()["tiket"]] == ["w2.tono"]
    assert not m.get("/api/mitra/tiket").json()["tiket"]
    # keuangan: rekap & bayar per lokasi
    r2 = o.get("/api/keuangan/insentif?sampai=2026-10&lokasi=2").json()
    assert [l["kode"] for l in r2["daftar_lokasi"]] == [1, 2]
    assert next(b for b in r2["rekap"] if b["periode"] == "2026-10")["terhitung"] == 10000
    hari = datetime.now().strftime("%Y-%m-%d")
    assert k.post("/api/keuangan/insentif/2026-10/bayar?lokasi=2", json={"tanggal": hari, "jumlah": 20000}).status_code == 400
    assert k.post("/api/keuangan/insentif/2026-10/bayar?lokasi=2", json={"tanggal": hari, "jumlah": 10000}).json()["sisa"] == 0
    assert m2.get("/api/mitra/pelanggan?periode=2026-10").json()["insentif"]["sisa"] == 0
    assert m.get("/api/mitra/pelanggan?periode=2026-10").json()["insentif"]["sisa"] == 20000
    # kunci per lokasi; gabungan untuk laporan keuangan
    assert o.post("/api/keuangan/insentif/2026-10/kunci?lokasi=2", json={}).json()["total"] == 10000
    conn = main._billing_conn()
    try:
        assert main._hitung_insentif(conn, "2026-10")["total"] == 30000
        assert main._hitung_insentif(conn, "2026-10", 2)["terkunci"] and not main._hitung_insentif(conn, "2026-10", 1)["terkunci"]
        # migrasi: tabel kunci lama (satu baris per bulan) jadi milik lokasi 1
        conn.execute("DROP TABLE komisi_kunci")
        conn.execute("CREATE TABLE komisi_kunci (periode TEXT PRIMARY KEY, jumlah INTEGER, jumlah_lunas INTEGER, "
                     "jumlah_gratis INTEGER, per_pelanggan INTEGER, total INTEGER NOT NULL, pelanggan TEXT, sumber TEXT NOT NULL, "
                     "oleh TEXT, pada TEXT, catatan TEXT)")
        conn.execute("INSERT INTO komisi_kunci (periode, jumlah, total, sumber) VALUES ('2026-09', 3, 30000, 'manual')")
        conn.commit()
        main._siapkan_kunci_komisi.lupakan()            # seperti INDESO dinyalakan ulang dengan tabel lama
        main._siapkan_kunci_komisi(conn)
        assert [tuple(r) for r in conn.execute("SELECT periode, lokasi, total FROM komisi_kunci")] == [("2026-09", 1, 30000)]
    finally:
        conn.close()
    # pindah lokasi mitra
    akun = {a["username"]: a for a in o.get("/api/akun").json()["akun"]}
    assert akun["rina"]["lokasi"] == 2 and akun["joko"]["lokasi"] == 1 and akun["owner"]["lokasi"] is None
    assert o.put("/api/akun/rina", json={"lokasi": 1}).status_code == 200
    assert "lokasi 2 → 1" in o.get("/api/aktivitas").text


# ------------------------------------------------------------
# Hotspot (voucher, dijual reseller/warung)
# ------------------------------------------------------------

def test_hotspot_reseller_voucher(siap):
    """Paket diatur owner per lokasi; voucher dititipkan ke reseller. Lokasi berjaringan: user hotspot langsung dibuat
    di MikroTik (limit-uptime = total waktu pakai, profil kecepatan); gagal di tengah = dibersihkan. Lokasi hanya
    penagihan: skrip tempel (v6/v7), voucher baru dijual setelah ditandai terpasang. Reseller hanya bisa membuka
    halamannya, menjual dari stoknya (QR login), lalu admin menerima setoran (harga reseller) ke kas."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    mt = main._mt
    assert o.post("/api/akun", json={"username": "warungsri", "password": "warungsri1", "peran": "reseller"}).status_code == 200
    r = TestClient(main.app)
    assert r.post("/api/login", json={"username": "warungsri", "password": "warungsri1"}).json()["peran"] == "reseller"
    assert r.get("/").status_code == 200 and "reseller" in r.get("/").text.lower()
    for jalur in ("/api/data-pelanggan", "/api/hotspot", "/api/mitra/pelanggan?periode=2026-10", "/api/tagihan?periode=2026-10"):
        assert r.get(jalur).status_code == 403, jalur
    assert r.get("/static/qrcode.js").status_code == 200
    # paket (owner saja), harga reseller tidak boleh di atas eceran
    pk = {"nama": "3 Jam", "lokasi": 1, "menit": 180, "mbps": 5, "perangkat": 1, "harga": 3000, "harga_reseller": 2500}
    assert k.post("/api/hotspot/paket", json=pk).status_code == 403
    assert o.post("/api/hotspot/paket", json=dict(pk, harga_reseller=4000)).status_code == 400
    d = o.post("/api/hotspot/paket", json=pk).json()
    pid = d["id"]
    assert d["mikrotik"] is True and mt.hs["/ip/hotspot/user/profile"][0]["rate-limit"] == "5M/5M"
    # voucher 1 sesi: masa pakai sejak pertama masuk (penjadwal menghapus voucher), 1 HP = terkunci ke MAC HP pertama,
    # sambung ulang otomatis lewat MAC cookie selama masa pakai
    prof = mt.hs["/ip/hotspot/user/profile"][0]
    assert prof["add-mac-cookie"] == "yes" and prof["mac-cookie-timeout"] == "3h"
    assert "/system scheduler add" in prof["on-login"] and 'mac-address=$"mac-address"' in prof["on-login"]
    assert '/ip hotspot user remove [find where name=\\"" . $u . "\\"]' in prof["on-login"]
    # titip 3 voucher (lokasi 1 berjaringan): langsung dibuat di MikroTik
    b = k.post("/api/hotspot/batch", json={"paket_id": pid, "jumlah": 3, "reseller": "warungsri"}).json()
    assert b["status"] == "siap" and b["skrip"] is None
    users = mt.hs["/ip/hotspot/user"]
    assert len(users) == 3 and all(u["password"] == u["name"] and u["limit-uptime"] == "3h"
                                   and u["profile"] == f"INDESO-HS-{pid}" and u["comment"].startswith("INDESO voucher") for u in users)
    # gagal di tengah: tidak ada yang tercatat, user yang sempat dibuat dihapus lagi
    mt.hs_tolak = 4
    assert k.post("/api/hotspot/batch", json={"paket_id": pid, "jumlah": 3, "reseller": "warungsri"}).status_code == 502
    mt.hs_tolak = 0
    assert len(mt.hs["/ip/hotspot/user"]) == 3
    # reseller menjual: QR login berisi kode, stok berkurang
    s0 = r.get("/api/reseller/ringkas").json()
    assert s0["stok"][0]["stok"] == 3 and s0["ssid"]
    j = r.post("/api/reseller/jual", json={"paket_id": pid}).json()
    assert j["login"] == f"http://hotspot.desa/login?username={j['kode']}&password={j['kode']}" and j["harga"] == 3000
    r.post("/api/reseller/jual", json={"paket_id": pid})
    s1 = r.get("/api/reseller/ringkas").json()
    assert s1["stok"][0]["stok"] == 1 and s1["belum_setor"] == {"voucher": 2, "setor": 5000, "eceran": 6000}
    assert s1["hari_ini"] == 2 and s1["hari_ini_rp"] == 6000 and s1["hari_ini_untung"] == 1000
    g = s1["grafik"]
    assert len(g) == 14 and g[-1]["rp"] == 6000 and g[-1]["voucher"] == 2 and g[-1]["untung"] == 1000
    assert all(x["rp"] == 0 for x in g[:-1]) and s1["setor_terakhir"] is None
    assert s1["riwayat"][0]["durasi"] == "3 jam"     # untuk pesan "Kirim lewat WA" saat QR ditampilkan ulang
    # setoran → kas masuk, tidak bisa diubah/dibatalkan dari Keuangan
    st = k.post("/api/hotspot/setoran", json={"reseller": "warungsri"}).json()
    assert st["nominal"] == 5000 and st["nomor"].startswith("BKM-")
    assert r.get("/api/reseller/ringkas").json()["setor_terakhir"]["nominal"] == 5000
    assert k.post("/api/hotspot/setoran", json={"reseller": "warungsri"}).status_code == 400
    trx = next(t for t in o.get("/api/keuangan/transaksi?periode=" + datetime.now().strftime("%Y-%m")).json()["transaksi"]
               if t["jumlah"] == 5000)
    assert o.post(f"/api/keuangan/transaksi/{trx['id']}/batal", json={"alasan": "coba"}).status_code == 400
    assert r.get("/api/reseller/ringkas").json()["belum_setor"]["voucher"] == 0
    # lokasi hanya penagihan: skrip tempel, baru dijual setelah ditandai terpasang
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    assert o.put("/api/hotspot/lokasi/2", json={"ssid": "DESA2 HOTSPOT", "dns": "hs.desa2"}).status_code == 200
    assert o.post("/api/akun", json={"username": "warungtono", "password": "warungtono1", "peran": "reseller", "lokasi": 2}).status_code == 200
    p2 = o.post("/api/hotspot/paket", json=dict(pk, lokasi=2, nama="5 Jam", menit=300)).json()["id"]
    assert k.post("/api/hotspot/batch", json={"paket_id": p2, "jumlah": 2, "reseller": "warungsri"}).status_code == 400  # beda lokasi
    b2 = k.post("/api/hotspot/batch", json={"paket_id": p2, "jumlah": 2, "reseller": "warungtono"}).json()
    assert b2["status"] == "menunggu" and len(mt.hs["/ip/hotspot/user"]) == 3
    assert "limit-uptime=5h" in b2["skrip"] and "/ip hotspot user profile" in b2["skrip"] and b2["skrip"].count('add name="') == 3
    rt = TestClient(main.app)
    rt.post("/api/login", json={"username": "warungtono", "password": "warungtono1"})
    assert rt.post("/api/reseller/jual", json={"paket_id": p2}).status_code == 409                  # belum terpasang
    assert k.post(f"/api/hotspot/batch/{b2['id']}/terpasang").status_code == 200
    j2 = rt.post("/api/reseller/jual", json={"paket_id": p2}).json()
    assert j2["login"].startswith("http://hs.desa2/login?username=") and j2["ssid"] == "DESA2 HOTSPOT"
    rinci = k.get(f"/api/hotspot/batch/{b2['id']}").json()
    assert len(rinci["voucher"]) == 2 and rinci["skrip"].count("password=") == 1               # hanya sisa
    # tarik sisa: skrip hapus untuk lokasi tanpa jaringan
    t = k.post(f"/api/hotspot/batch/{b2['id']}/batal", json={"alasan": "warung tutup"}).json()
    assert t["ditarik"] == 1 and "remove [find name=" in t["skrip_hapus"]
    ring = o.get("/api/hotspot?lokasi=2").json()
    assert ring["reseller"][0]["username"] == "warungtono" and ring["reseller"][0]["belum_setor"] == 1
    sk = o.get("/api/hotspot/skrip-pengaturan?lokasi=2").json()["skrip"]
    assert 'dns-name="hs.desa2"' in sk and "login-by=http-chap,http-pap,cookie,mac-cookie" in sk
    assert "new-ttl=set:1" in sk and 'comment="INDESO: anti berbagi hotspot"' in sk   # voucher tidak bisa dibagi lewat tethering
    # kode voucher tidak pernah masuk log aktivitas
    assert j["kode"] not in o.get("/api/aktivitas").text
    # reseller yang masih memegang stok / uang voucher tidak bisa dihapus atau dipindah lokasi
    r_hapus = o.delete("/api/akun/warungsri")
    assert r_hapus.status_code == 400 and "voucher" in r_hapus.json()["detail"]
    assert o.put("/api/akun/warungsri", json={"lokasi": 2}).status_code == 400


def test_hotspot_halaman_login(siap):
    """Halaman login hotspot disajikan INDESO tanpa login (diunduh MikroTik dengan /tool fetch): nama usaha, paket
    aktif & harganya, nomor WA; variabel MikroTik $(...) utuh, teks dari database tidak bisa menyisipkan $(...)."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    publik = TestClient(main.app)
    pk = {"nama": "Harian $(ip)", "lokasi": 1, "menit": 1440, "mbps": 2.5, "perangkat": 2, "harga": 5000,
          "harga_reseller": 4000}
    pid = o.post("/api/hotspot/paket", json=pk).json()["id"]
    o.post("/api/hotspot/paket", json=dict(pk, nama="Lama", harga=1000, harga_reseller=900))
    o.put(f"/api/hotspot/paket/{pid + 1}", json=dict(pk, nama="Lama", harga=1000, harga_reseller=900, aktif=False))
    main.CONFIG["USAHA_WA"] = "0812-3456-7890"
    try:
        r = publik.get("/hotspot/1/login.html")
    finally:
        main.CONFIG["USAHA_WA"] = ""
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    t = r.text
    assert "{{" not in t and "$(link-login-only)" in t and "$(chap-challenge)" in t and "$(if error)" in t
    assert "Harian &#36;(ip)" in t and "Rp" in t and "2.5 Mbps" in t and "2 HP" in t
    assert "Lama" not in t                                  # paket nonaktif tidak tampil
    assert "<style>" in t and "--tombol" in t and "{{CSS}}" not in t    # gaya tertanam (MikroTik hanya mengunduh berkas .html)
    assert "https://wa.me/6281234567890" in t
    for f in ("alogin.html", "status.html", "logout.html", "error.html", "errors.txt"):
        h = publik.get(f"/hotspot/1/{f}")
        assert h.status_code == 200 and "{{" not in h.text, f
    for jalur in ("/hotspot/1/md5.js", "/hotspot/1/..%2Fmain.py", "/hotspot/x/login.html"):
        h = publik.get(jalur, follow_redirects=False)
        assert h.status_code != 200 and "import" not in h.text, jalur
    sk = o.get("/api/hotspot/skrip-pengaturan?lokasi=1").json()["skrip"]
    assert "/tool fetch url=(\"http://testserver/hotspot/1/\" . $f)" in sk and '"login.html";"alogin.html"' in sk


def test_kas_wilayah_dan_setoran(siap):
    """Uang masuk tiap wilayah dipegang penanggung jawabnya (W2 = mitra W2). Setelah tutup buku seluruh saldonya wajib
    disetor ke Pusat: tidak otomatis, penanggung jawab mencatat setoran + foto bukti, owner (CFO) menerima/menolak.
    Pengingat Telegram tiap 3 hari selama masih ada yang wajib disetor."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    main.CONFIG["BAGI_HASIL_MULAI"] = "2099-01"      # aturan lama (seluruh kas disetor); bagi hasil diuji terpisah
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    assert o.post("/api/akun", json={"username": "rina", "password": "mitrapass2", "peran": "mitra", "lokasi": 2}).status_code == 200
    m2 = TestClient(main.app)
    m2.post("/api/login", json={"username": "rina", "password": "mitrapass2"})
    # penanggung jawab kas ditunjuk owner; mitra lain (joko, lokasi 1) bukan penanggung jawab kas W1
    assert m2.get("/api/mitra/kas").status_code == 403
    assert k.put("/api/lokasi/2/pj-kas", json={"username": "rina"}).status_code == 403
    assert o.put("/api/lokasi/2/pj-kas", json={"username": "joko"}).status_code == 400
    assert o.put("/api/lokasi/2/pj-kas", json={"username": "rina"}).status_code == 200
    assert m.get("/api/mitra/kas").status_code == 403
    assert m.post("/api/mitra/kas/setoran", json={"jumlah": 1000, "tanggal": "2026-01-01"}).status_code == 403
    assert k.post("/api/data-pelanggan", json={"username": "w2.sari", "nama": "Sari", "paket_id": 1, "lokasi": 2,
                                               "tgl_pasang": f"{per}-01"}).status_code == 200
    o.post(f"/api/tagihan/buat?periode={per}")
    tg = {t["username"]: t for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]}
    for u in ("w2.sari", "budi"):
        assert o.post(f"/api/tagihan/{tg[u]['id']}/lunas").status_code == 200
    # transaksi manual berlabel kas W2 ikut dihitung; tanpa label = Pusat
    kat = {x["nama"]: x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"]}
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "lokasi": 2, "jumlah": 50000,
                                                    "kategori_id": kat["Pendapatan jasa pemasangan"]}).status_code == 200
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "lokasi": 9, "jumlah": 1,
                                                    "kategori_id": kat["Pendapatan jasa pemasangan"]}).status_code == 400
    w2 = tg["w2.sari"]["jumlah"] + 50000
    pos = m2.get("/api/mitra/kas").json()["posisi"]
    assert pos["di_tangan"] == w2 and pos["masuk_bulan_ini"] == w2 and pos["wajib_setor"] == 0      # buku belum ditutup
    # tutup buku → wajib setor seluruh saldo, dikabarkan lewat Telegram
    main._terkirim.clear()
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    assert "wajib setor" in " ".join(str(x["data"].get("text") or "") for x in main._terkirim)
    wil = {w["lokasi"]: w for w in o.get("/api/kas-wilayah").json()["wilayah"]}
    # W1 tanpa admin wilayah = uangnya dipegang Pusat sendiri: tidak ada wajib setor
    assert wil[2]["wajib_setor"] == w2 and wil[2]["admin_wilayah"] == "rina"
    assert wil[1]["wajib_setor"] == 0 and wil[1]["admin_wilayah"] is None
    # mitra W2 mencatat setoran: belum dihitung sampai bukti ada & owner menerima
    sid = m2.post("/api/mitra/kas/setoran", json={"jumlah": w2 - 10000, "tanggal": hari}).json()["id"]
    assert o.post(f"/api/kas-wilayah/setoran/{sid}/periksa", json={"terima": True}).status_code == 400   # belum ada bukti
    jpg = b"\xff\xd8\xff\xe0" + b"0" * 300
    assert m2.post(f"/api/mitra/kas/setoran/{sid}/bukti", content=b"<html>").status_code == 415
    assert m2.post(f"/api/mitra/kas/setoran/{sid}/bukti", content=jpg).status_code == 200
    assert m.get(f"/api/mitra/kas/setoran/{sid}/bukti").status_code == 403                 # mitra W1 tidak boleh
    assert m2.get(f"/api/mitra/kas/setoran/{sid}/bukti").content == jpg
    assert k.post(f"/api/kas-wilayah/setoran/{sid}/periksa", json={"terima": True}).status_code == 403  # hanya owner
    assert o.post(f"/api/kas-wilayah/setoran/{sid}/periksa", json={"terima": False}).status_code == 400  # alasan wajib
    assert o.post(f"/api/kas-wilayah/setoran/{sid}/periksa", json={"terima": False, "alasan": "bukti buram"}).status_code == 200
    assert m2.get("/api/mitra/kas").json()["posisi"]["wajib_setor"] == w2
    assert m2.post(f"/api/mitra/kas/setoran/{sid}/bukti", content=jpg).status_code == 200
    assert o.post(f"/api/kas-wilayah/setoran/{sid}/periksa", json={"terima": True}).status_code == 200
    pos = m2.get("/api/mitra/kas").json()["posisi"]
    assert pos["wajib_setor"] == 10000 and pos["di_tangan"] == 10000                       # selisih tetap tercatat
    # setoran tidak mengubah saldo kas total (hanya pindah antar-kas)
    s = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert s["pendapatan"] == tg["w2.sari"]["jumlah"] + tg["budi"]["jumlah"] + 50000
    # pengingat tiap 3 hari selama masih ada wajib setor
    main._terkirim.clear()
    sekarang = datetime.now().replace(hour=23)
    main.proses_pengingat_setoran(sekarang)
    main.proses_pengingat_setoran(sekarang + timedelta(days=1))
    pesan = [x for x in main._terkirim if "Setoran wilayah" in str(x["data"].get("text") or "")]
    assert len(pesan) == 1
    main.proses_pengingat_setoran(sekarang + timedelta(days=3))
    assert len([x for x in main._terkirim if "Setoran wilayah" in str(x["data"].get("text") or "")]) == 2
    assert "#S" in o.get("/api/aktivitas").text
    # lokasi tanpa admin wilayah (W1, dipegang Pusat) tidak menerima setoran
    assert o.post("/api/kas-wilayah/setoran", json={"lokasi": 1, "jumlah": 1000, "tanggal": hari}).status_code == 400
    # admin wilayah (pemegang kas) tidak bisa dihapus sebelum diganti
    assert o.delete("/api/akun/rina").status_code == 400
    # pelanggan pindah lokasi: uang yang sudah diterima wilayah lamanya tidak ikut pindah
    sebelum = m2.get("/api/mitra/kas").json()["posisi"]["di_tangan"]
    o.put("/api/data-pelanggan/w2.sari", json={"nama": "Sari", "paket_id": 1, "status": "aktif", "atur_secret": False, "lokasi": 1})
    assert m2.get("/api/mitra/kas").json()["posisi"]["di_tangan"] == sebelum


def test_lokasi_hanya_penagihan_tidak_dibaca_dari_jaringan_utama(siap):
    """Pelanggan lokasi hanya penagihan: tidak dianggap 'hilang dari MikroTik' saat impor, status internetnya di portal
    tidak diketahui (bukan 'offline'), dan Diagnosa tidak membaca MikroTik/OLT utama."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    assert k.post("/api/data-pelanggan", json={"username": "w2.sari", "nama": "Sari", "paket_id": 1, "lokasi": 2,
                                               "no_hp": "081299990000", "tgl_pasang": "2026-09-01"}).status_code == 200
    hilang = {x["username"] for x in o.post("/api/impor-pelanggan").json()["tidak_ada_di_mikrotik"]}
    assert "w2.sari" not in hilang
    d = k.get("/api/diagnosa/w2.sari").json()
    assert d["dipantau"] is False and d["pppoe"]["online"] is None and "belum tersambung" in d["kesimpulan"][0]["teks"]
    assert k.get("/api/diagnosa/budi").json().get("dipantau", True) is not False
    p = TestClient(main.app)
    assert p.post("/api/portal/daftar", json={"no_hp": "081299990000", "login": "sari2", "password": "rahasia123"}).status_code == 200
    o.post("/api/portal-akun/sari2/status", json={"status": "aktif"})
    p.post("/api/portal/login", json={"username": "sari2", "password": "rahasia123"})
    main._latest_data = main._build_dashboard([], None, [])
    assert p.get("/api/portal/saya").json()["internet"]["diketahui"] is False


def test_tambah_pelanggan_mundur_tagihan_sampai_bulan_ini(siap):
    """Pelanggan dicatat mundur (pasang bulan lalu): tagihan prorata bulan pasang + tagihan bulan-bulan sesudahnya
    s/d bulan berjalan dibuat sekaligus, supaya tidak ada bulan yang terlewat."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    lalu = main._geser_periode(ini, -2)
    r = k.post("/api/data-pelanggan", json={"username": "eko", "nama": "Eko", "paket_id": 1,
                                            "tgl_pasang": f"{lalu}-15"}).json()
    assert r["jumlah_tagihan"] == 3 and r["tagihan"]["periode"] == lalu and "prorata" in r["tagihan"]["catatan"]
    for p in (lalu, main._geser_periode(ini, -1), ini):
        assert any(t["username"] == "eko" for t in o.get(f"/api/tagihan?periode={p}").json()["tagihan"]), p
    assert "tidak dipantau" not in o.get("/api/ekspor/pelanggan").text


def test_lengkapi_tagihan_harian(siap):
    """Pelanggan yang diaktifkan lagi setelah tagihan bulanan dibuat dilengkapi tagihannya sekali sehari; yang gratis
    tidak ditagih dan tagihan yang ada tidak ditimpa."""
    main, o, k, m = siap
    sekarang = datetime.now().replace(hour=23)
    per = sekarang.strftime("%Y-%m")
    o.put("/api/data-pelanggan/dwi", json={"nama": "dwi", "paket_id": 1, "status": "berhenti", "atur_secret": False})
    o.post(f"/api/tagihan/buat?periode={per}")
    ada = {t["username"]: t for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]}
    assert "dwi" not in ada
    o.put("/api/data-pelanggan/dwi", json={"nama": "dwi", "paket_id": 1, "status": "aktif", "atur_secret": False})
    main.proses_lengkapi_tagihan(sekarang)
    baru = {t["username"]: t for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]}
    assert "dwi" in baru and "server" not in baru and baru["budi"]["jumlah"] == ada["budi"]["jumlah"]


def test_komisi_susulan_pelanggan_telat(siap):
    """Pelanggan yang melunasi tagihan setelah komisi bulannya dikunci: komisinya masuk ke bulan berikutnya yang
    belum dikunci (susulan), sekali saja; komisi yang sudah final tidak berubah."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    p1, p2 = main._geser_periode(ini, -2), main._geser_periode(ini, -1)
    for p in (p1, p2, ini):
        o.post(f"/api/tagihan/buat?periode={p}")
    tid = lambda u, p: next(x["id"] for x in o.get(f"/api/tagihan?periode={p}").json()["tagihan"] if x["username"] == u)
    tarif = main.CONFIG["MITRA_INSENTIF_PER_PELANGGAN"]

    def mundurkan_kunci():            # kunci & pelunasan bisa jatuh di detik yang sama saat tes
        c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
        c.execute("UPDATE komisi_kunci SET pada = '2000-01-01 00:00:00'")
        c.commit(); c.close()

    o.post(f"/api/tagihan/{tid('budi', p1)}/lunas")
    assert o.post(f"/api/keuangan/insentif/{p1}/kunci", json={}).json()["total"] == tarif
    mundurkan_kunci()
    o.post(f"/api/tagihan/{tid('ani', p1)}/lunas")                     # telat: bayar setelah komisi p1 final
    ins = lambda p: next(b for b in o.get("/api/keuangan/insentif").json()["rekap"] if b["periode"] == p)
    assert ins(p1)["terhitung"] == tarif                                  # komisi final tidak berubah
    assert ins(p2)["jumlah_susulan"] == 1 and ins(p2)["susulan"][0]["username"] == "ani"
    assert ins(p2)["susulan"][0]["periode"] == p1 and ins(p2)["terhitung"] == tarif
    assert ins(ini)["jumlah_susulan"] == 0                                # tidak dihitung dua kali
    # ani bayar p2 juga di bulan yang sama: komisinya dua di p2 (susulan p1 + rutin p2)
    o.post(f"/api/tagihan/{tid('ani', p2)}/lunas")
    assert ins(p2)["terhitung"] == 2 * tarif
    # p2 dikunci (susulan ikut tersimpan); dwi melunasi p1 sesudahnya -> loncat ke bulan pertama yang belum dikunci
    o.post(f"/api/keuangan/insentif/{p2}/kunci", json={})
    mundurkan_kunci()
    o.post(f"/api/tagihan/{tid('dwi', p1)}/lunas")
    assert ins(p2)["terhitung"] == 2 * tarif
    assert [x["username"] for x in ins(ini)["susulan"]] == ["dwi"] and ins(ini)["jumlah_susulan"] == 1
    # halaman mitra menampilkan susulan dengan nama & bulan tagihannya
    d = m.get(f"/api/mitra/pelanggan?periode={ini}").json()["insentif"]
    assert d["jumlah_susulan"] == 1 and d["susulan"][0]["periode"] == p1
    # batal lunas sebelum komisi tujuan dikunci -> susulan hilang
    o.post(f"/api/tagihan/{tid('dwi', p1)}/batal", json={"alasan": "salah tandai"})
    assert ins(ini)["jumlah_susulan"] == 0


def test_mitra_pelanggan_baru_dan_bayar_setelah_final(siap):
    """Daftar mitra bulan X = hasil kerja X-1: pelanggan yang baru pasang di bulan X tetap tampil di daftar X (ditandai baru) tapi
    tagihan bulan pertamanya TIDAK menghasilkan komisi (bukan susulan): komisinya mulai dari tagihan X+1. Yang bayar setelah komisi X final tetap tampil
    lunas tapi ditandai komisi bulan depan dan tidak dihitung di "sudah bayar", supaya angka = komisi."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    lalu = main._geser_periode(ini, -1)
    o.post(f"/api/tagihan/buat?periode={lalu}")
    tid = lambda u, p: next(x["id"] for x in o.get(f"/api/tagihan?periode={p}").json()["tagihan"] if x["username"] == u)
    tarif = main.CONFIG["MITRA_INSENTIF_PER_PELANGGAN"]
    k.post("/api/data-pelanggan", json={"username": "neo", "nama": "Neo", "paket_id": 1, "tgl_pasang": f"{lalu}-10",
                                         "tagihan_pertama": "manual", "jumlah_pertama": 100000})
    o.post(f"/api/tagihan/{tid('neo', lalu)}/lunas")
    o.post(f"/api/tagihan/{tid('budi', lalu)}/lunas")
    d = m.get(f"/api/mitra/pelanggan?periode={lalu}").json()
    neo = next(p for p in d["pelanggan"] if p["username"] == "neo")       # pelanggan baru tetap tampil, ditandai baru
    assert neo["baru"] and neo["komisi_mulai"] == ini and not neo.get("komisi_bulan_depan")
    assert d["insentif"]["total"] == tarif                                  # hanya budi
    ins = lambda p: next(b for b in o.get("/api/keuangan/insentif").json()["rekap"] if b["periode"] == p)
    assert ins(ini)["susulan"] == []                                        # pelanggan baru bukan susulan
    # komisi lalu final, lalu ani bayar: tampil lunas "komisi bulan depan", tidak dihitung di komisi lalu
    o.post(f"/api/keuangan/insentif/{lalu}/kunci", json={})
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"]); c.execute("UPDATE komisi_kunci SET pada='2000-01-01 00:00:00'"); c.commit(); c.close()
    o.post(f"/api/tagihan/{tid('ani', lalu)}/lunas")
    d = m.get(f"/api/mitra/pelanggan?periode={lalu}").json()
    ani = next(p for p in d["pelanggan"] if p["username"] == "ani")
    assert ani["status_bayar"] == "lunas" and ani["komisi_bulan_depan"]
    assert not next(p for p in d["pelanggan"] if p["username"] == "budi").get("komisi_bulan_depan")
    assert d["insentif"]["total"] == tarif
    assert {x["username"] for x in ins(ini)["susulan"]} == {"ani"} and ins(ini)["terhitung"] == tarif
    import io, zipfile, re as _re
    lembar = zipfile.ZipFile(io.BytesIO(m.get(f"/api/mitra/ekspor?periode={lalu}").content)).read("xl/worksheets/sheet1.xml").decode()
    teks = " ".join(_re.findall(r"<t[^>]*>([^<]*)</t>", lembar))
    assert "Neo" in teks and "pelanggan baru, komisi mulai" in teks and "komisi bulan depan" in teks


def test_mikrotik_per_lokasi_w2(siap, monkeypatch):
    """MikroTik lokasi 2 (W2, lewat terowongan): owner menyambungkan & mengujinya; setelah itu pelanggan W2
    dipantau online/putus, diisolir/dibuka di MikroTik W2 (bukan MikroTik utama), sinkron secret, diagnosa,
    dan impor ke lokasi 2. MikroTik W2 mati tidak membuat pelanggannya dianggap putus."""
    main, o, k, m = siap
    mt, mt2 = main._mt, FakeMikroTik()
    mt2.identitas = "INDESO-W2"
    mt2.secret = {"w2.tri": {"id": "*21", "profile": "W2-10M", "disabled": "no"}}
    mt2.active = {"w2.tri": [{"id": "*B1", "address": "172.20.53.2", "uptime": "2h", "caller-id": "AA:BB:CC:00:00:21"}]}
    mt2.profiles = ["default", "W2-10M", "ISOLIR"]
    mt.lain[2] = mt2
    sandi_benar = "rahasia-api"

    def buat(host, port, user, sandi):
        if sandi != sandi_benar:
            raise Exception("invalid user name or password")
        return mt2.pool()
    monkeypatch.setattr(main, "_buat_pool_mt", buat)
    assert o.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    isian = {"host": "10.97.0.2", "port": 8728, "user": "indeso", "sandi": sandi_benar, "pantau": True}
    assert k.put("/api/lokasi/2/mikrotik", json=isian).status_code == 403           # hanya owner
    assert o.put("/api/lokasi/1/mikrotik", json=isian).status_code == 400           # lokasi 1 dari .env
    assert o.post("/api/lokasi/2/mikrotik/tes", json=dict(isian, sandi="salah")).status_code == 400
    t = o.post("/api/lokasi/2/mikrotik/tes", json=isian).json()
    assert t["identitas"] == "INDESO-W2" and t["ppp_secret"] == 1 and t["peringatan"] == []
    r = o.put("/api/lokasi/2/mikrotik", json=isian).json()
    assert r["ok"] and r["info"]["identitas"] == "INDESO-W2"
    lok = {x["kode"]: x for x in o.get("/api/lokasi").json()["lokasi"]}
    assert lok[2]["jaringan"] == 1 and lok[2]["mikrotik"]["host"] == "10.97.0.2" and lok[2]["mikrotik"]["ada_sandi"]
    assert sandi_benar not in o.get("/api/lokasi").text
    assert "mikrotik" not in k.get("/api/lokasi").json()["lokasi"][1]                # admin tidak melihat pengaturan
    # simpan ulang tanpa sandi = sandi lama dipakai
    assert o.put("/api/lokasi/2/mikrotik", json=dict(isian, sandi="")).status_code == 200

    # impor: secret W2 jadi pelanggan lokasi 2 (paket dari profil "W2-10M")
    imp = o.post("/api/impor-pelanggan").json()
    assert "w2.tri" in [p["username"] for p in o.get("/api/data-pelanggan").json()["pelanggan"] if p["lokasi"] == 2]
    assert imp["mikrotik_gagal"] == []
    p_tri = next(p for p in o.get("/api/data-pelanggan").json()["pelanggan"] if p["username"] == "w2.tri")
    assert p_tri["paket_id"] == 1                                                      # 10 Mbps

    # pemantauan: sesi kedua MikroTik digabung
    users, err = main.fetch_pppoe_active(True)
    assert err is None and {u.username for u in users} >= {"budi", "w2.tri"}
    # diagnosa membaca MikroTik W2
    d = k.get("/api/diagnosa/w2.tri").json()
    assert d.get("dipantau", True) is True and d["pppoe"]["online"] is True and d["pppoe"]["ip"] == "172.20.53.2"

    # isolir & buka isolir di MikroTik W2 saja
    o.post("/api/tagihan/buat?periode=2026-10")
    main.CONFIG["ISOLIR_MAKS_SEKALI"] = 50
    main.proses_isolir(datetime(2026, 10, 11, 9))
    assert mt2.secret["w2.tri"]["profile"] == "ISOLIR" and "w2.tri" not in mt.secret
    tid = next(x["id"] for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"] if x["username"] == "w2.tri")
    o.post(f"/api/tagihan/{tid}/lunas")
    main.proses_isolir(datetime(2026, 10, 11, 10))
    assert mt2.secret["w2.tri"]["profile"] == "W2-10M"

    # MikroTik W2 mati: MikroTik utama tetap terbaca, pelanggan W2 tidak dianggap putus, owner dikabari sekali
    main._siapkan_putus()
    main.proses_putus_pelanggan(*main.fetch_pppoe_active(True)[:2], [])
    mt2.mati = True
    main._terkirim.clear()
    for _ in range(4):
        users, err = main.fetch_pppoe_active(True)
        assert err is None and "w2.tri" not in {u.username for u in users}
        main.proses_putus_pelanggan(users, err, [], datetime.now() + timedelta(hours=1))
    assert "w2.tri" not in main._putus_aktif
    kabar = [t["data"].get("text", "") for t in main._terkirim]
    assert sum("MikroTik Wilayah 2 tidak terjangkau" in x for x in kabar) == 1
    assert not o.get("/api/lokasi").json()["lokasi"][1]["mikrotik"]["status"]["ok"]
    imp = o.post("/api/impor-pelanggan").json()                                        # W2 tak terbaca: dilewati
    assert imp["mikrotik_gagal"][0]["lokasi"] == 2
    assert "w2.tri" not in [h["username"] for h in imp["tidak_ada_di_mikrotik"]]
    mt2.mati = False
    main._terkirim.clear()
    main.fetch_pppoe_active(True)
    assert any("terhubung lagi" in t["data"].get("text", "") for t in main._terkirim)

    # berhenti -> secret W2 dinonaktifkan di MikroTik W2
    r = o.put("/api/data-pelanggan/w2.tri", json={"nama": "Tri", "paket_id": 1, "status": "berhenti"}).json()
    assert r["secret"]["ok"] and mt2.secret["w2.tri"]["disabled"] == "yes"
    # kembali ke "hanya penagihan"
    assert o.put("/api/lokasi/2/mikrotik", json=dict(isian, pantau=False)).json()["pantau"] is False
    assert {x["kode"]: x for x in o.get("/api/lokasi").json()["lokasi"]}[2]["jaringan"] == 0
    assert "w2.tri" not in {u.username for u in main.fetch_pppoe_active(True)[0]}


def test_halaman_publik_untuk_verifikasi_payment_gateway(siap):
    """Beranda publik (tanpa login) berisi deskripsi, paket & harga, cara bayar, kontak, dan tautan ke Syarat &
    Ketentuan, Kebijakan Privasi, Kebijakan Pengembalian Dana; staf yang login tetap melihat dashboard."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    tamu = TestClient(main.app)
    r = o.put("/api/pengaturan", json={"nilai": {"USAHA_WA": "081234567890", "USAHA_EMAIL": "halo@contoh.id",
                                                 "USAHA_PEMILIK": "Arif <b>", "USAHA_AREA": "Desa Contoh",
                                                 "USAHA_ALAMAT": "RT 1"}})
    assert r.status_code == 200, r.text
    assert o.put("/api/pengaturan", json={"nilai": {"USAHA_EMAIL": "bukan-email"}}).status_code == 400
    assert k.put("/api/pengaturan", json={"nilai": {"USAHA_AREA": "x"}}).status_code == 403     # khusus owner
    b = tamu.get("/", follow_redirects=False)
    assert b.status_code == 200 and "text/html" in b.headers["content-type"]
    t = b.text
    for kata in ("Paket &amp; harga", "Rp150.000", "10 Mbps", "wa.me/6281234567890", "halo@contoh.id", "Desa Contoh",
                 "/syarat-ketentuan", "/kebijakan-privasi", "/kebijakan-pengembalian-dana", "jatuh tempo tanggal <b>5</b>"):
        assert kata in t, kata
    assert "Arif &lt;b&gt;" in t and "Arif <b>" not in t                        # isian di-escape
    for jalur, judul in (("/syarat-ketentuan", "Syarat &amp; Ketentuan Layanan"), ("/kebijakan-privasi", "Kebijakan Privasi"),
                         ("/kebijakan-pengembalian-dana", "Kebijakan Pengembalian Dana")):
        h = tamu.get(jalur)
        assert h.status_code == 200 and judul in h.text and "halo@contoh.id" in h.text
    assert "pukul 08.00" in tamu.get("/syarat-ketentuan").text                    # jam isolir dari pengaturan
    # yang lain tetap wajib login
    assert tamu.get("/api/tagihan?periode=2026-10").status_code == 401
    assert tamu.post("/", follow_redirects=False).status_code in (303, 403, 405)
    # staf yang login tetap mendapat dashboard
    assert "Keuangan" in o.get("/").text and "Paket &amp; harga" not in o.get("/").text
    assert "/syarat-ketentuan" in tamu.get("/portal").text and "/kebijakan-privasi" in tamu.get("/login").text


def _qris_contoh(main, merchant="INTERNET DESA", nmid="ID1026123456789", ubah=None):
    tlv = lambda t, v: f"{t}{len(v):02d}{v}"
    isi = (tlv("00", "01") + tlv("01", "11") + tlv("26", tlv("00", "ID.CO.QRIS.WWW") + tlv("01", "936000000000000001"))
           + tlv("51", tlv("00", "ID.CO.QRIS.WWW") + tlv("02", nmid) + tlv("03", "UMI")) + tlv("52", "4899")
           + tlv("53", "360") + tlv("58", "ID") + tlv("59", merchant) + tlv("60", "TEMANGGUNG") + tlv("61", "56200") + "6304")
    if ubah:
        isi = ubah(isi)
    return isi + main._crc16_qris(isi)


def test_qris_dan_konfirmasi_bukti_bayar(siap):
    """QRIS statis disimpan owner sebagai kode (CRC & nama merchant diperiksa, owner dikabari); portal memberi QRIS
    bernominal tagihan + nama merchant; pelanggan kirim bukti; admin Terima -> lunas (kas Pusat) / Tolak dengan alasan."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    assert main._crc16_qris("123456789") == "29B1"                            # CRC-16/CCITT-FALSE
    qris = _qris_contoh(main)
    info = main._baca_qris(qris)
    assert info["merchant"] == "INTERNET DESA" and info["nmid"] == "ID1026123456789" and info["statis"]
    dinamis = main._qris_bernominal(qris, 110000)
    d2 = main._baca_qris(dinamis)                                               # CRC baru sah, tujuan sama
    assert d2["merchant"] == "INTERNET DESA" and d2["nominal_tetap"] == "110000" and not d2["statis"]
    assert dinamis.index("5406110000") > dinamis.index("5303360") and dinamis.index("5406110000") < dinamis.index("5802ID")
    rusak = qris[:-30] + ("X" if qris[-30] != "X" else "Y") + qris[-29:]
    assert o.put("/api/qris", json={"payload": rusak}).status_code == 400        # diutak-atik: CRC tidak cocok
    assert o.put("/api/qris", json={"payload": "https://contoh.id"}).status_code == 400
    assert o.put("/api/qris", json={"payload": dinamis}).status_code == 400      # QRIS sekali bayar ditolak
    assert k.put("/api/qris", json={"payload": qris}).status_code == 403         # hanya owner
    main._terkirim.clear()
    r = o.put("/api/qris", json={"payload": qris}).json()
    assert r["merchant"] == "INTERNET DESA" and r["nmid"] == "ID1026123456789"
    assert any("QRIS pembayaran diganti" in str(t["data"]) for t in main._terkirim)
    assert k.get("/api/qris").json()["aktif"]["merchant"] == "INTERNET DESA" and not k.get("/api/qris").json()["boleh_ubah"]
    assert qris not in k.get("/api/qris").text                                  # kode lengkap tidak dikirim ke dashboard

    # pelanggan budi masuk portal
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "081234567890", "lokasi": 1})
    o.post("/api/tagihan/buat?periode=2026-10")
    o.post("/api/tagihan/buat?periode=2026-11")
    p = TestClient(main.app)
    p.post("/api/portal/daftar", json={"no_hp": "081234567890", "login": "budisaja", "password": "rahasia123"})
    o.post("/api/portal-akun/budisaja/status", json={"status": "aktif"})
    p.post("/api/portal/login", json={"username": "budisaja", "password": "rahasia123"})
    b = p.get("/api/portal/bayar").json()
    assert b["tersedia"] and b["jumlah"] == 300000 and b["merchant"] == "INTERNET DESA"
    assert main._baca_qris(b["qris"])["nominal_tetap"] == "300000"
    assert p.get("/api/portal/bayar?periode=2026-11").json()["jumlah"] == 150000
    assert p.post("/api/portal/konfirmasi", content=b"bukan gambar").status_code == 415
    foto = b"\xff\xd8\xff" + b"0" * 100
    main._terkirim.clear()
    r = p.post("/api/portal/konfirmasi?periode=2026-10,2026-11&catatan=lewat%20DANA", content=foto)
    assert r.status_code == 200 and r.json()["jumlah"] == 300000
    assert any("Konfirmasi bayar" in str(t["data"]) for t in main._terkirim)
    assert p.post("/api/portal/konfirmasi?periode=2026-10", content=foto).status_code == 409   # sudah dikirim
    assert p.get("/api/portal/bayar").json()["jumlah"] == 0                     # sedang dicek: tidak ditagih dobel
    assert p.get("/api/konfirmasi-bayar").status_code == 401                     # bukan sesi staf
    assert m.get("/api/konfirmasi-bayar").status_code == 403
    kf = k.get("/api/konfirmasi-bayar").json()
    assert kf["menunggu"] == 1 and kf["konfirmasi"][0]["catatan"] == "lewat DANA"
    kid = kf["konfirmasi"][0]["id"]
    assert k.get(f"/api/konfirmasi-bayar/{kid}/bukti").content == foto
    assert k.post(f"/api/konfirmasi-bayar/{kid}/periksa", json={"terima": False}).status_code == 400   # alasan wajib
    assert k.post(f"/api/konfirmasi-bayar/{kid}/periksa", json={"terima": False, "alasan": "dana belum masuk"}).json()["status"] == "ditolak"
    assert p.get("/api/portal/konfirmasi").json()["konfirmasi"][0]["alasan"] == "dana belum masuk"
    # kirim ulang -> diterima
    r = p.post("/api/portal/konfirmasi", content=foto).json()
    hasil = k.post(f"/api/konfirmasi-bayar/{r['id']}/periksa", json={"terima": True, "tanggal": "2026-11-03"}).json()
    assert hasil["lunas"] == 2
    t = {x["periode"]: x for x in p.get("/api/portal/saya").json()["tagihan"]}
    assert t["2026-10"]["lunas"] and t["2026-11"]["lunas"] and t["2026-11"]["tgl_bayar"] == "2026-11-03"
    assert k.post(f"/api/konfirmasi-bayar/{r['id']}/periksa", json={"terima": True}).status_code == 400  # tidak dobel
    c = sqlite3.connect(main.CONFIG["BILLING_DB_PATH"])
    assert {(x[0], x[1]) for x in c.execute("SELECT lokasi_kas, uang_di FROM tagihan WHERE username='budi'")} == {(1, "pusat")}   # uang di rekening Pusat
    c.close()
    # kwitansi di portal: hanya tagihan lunas milik sendiri
    kw = p.get("/api/portal/kwitansi/2026-11")
    assert kw.status_code == 200 and "KWITANSI" in kw.text and "Budi" in kw.text
    assert p.get("/api/portal/kwitansi/2027-01").status_code == 404
    o.post("/api/tagihan/buat?periode=2026-09")
    t_ani = next(x for x in o.get("/api/tagihan?periode=2026-09").json()["tagihan"] if x["username"] == "ani")
    o.post(f"/api/tagihan/{t_ani['id']}/lunas")
    assert p.get("/api/portal/kwitansi/2026-09").status_code == 404           # milik pelanggan lain tidak bisa dibuka
    assert TestClient(main.app).get("/api/portal/kwitansi/2026-11").status_code == 401
    # info publik portal & penanda QRIS untuk pesan WA
    o.put("/api/pengaturan", json={"nilai": {"USAHA_WA": "081234567890"}})
    info = TestClient(main.app).get("/api/portal/info").json()
    assert info["wa"] == "https://wa.me/6281234567890" and info["usaha"]
    assert k.get("/api/pesan-wa").json()["qris"] is True
    # nominal otomatis bisa dimatikan: portal memberi QRIS toko asli
    o.post("/api/tagihan/buat?periode=2026-12")
    assert o.put("/api/pengaturan", json={"nilai": {"QRIS_NOMINAL": "tidak"}}).status_code == 200
    b = p.get("/api/portal/bayar").json()
    assert b["nominal_otomatis"] is False and b["qris"] == qris and b["jumlah"] == 300000   # 2026-09 + 2026-12
    assert o.put("/api/pengaturan", json={"nilai": {"QRIS_NOMINAL": "ya"}}).status_code == 200
    # QR uji owner
    assert k.get("/api/qris/uji").status_code == 403
    u = o.get("/api/qris/uji?jumlah=1000").json()
    assert main._baca_qris(u["dengan_nominal"])["nominal_tetap"] == "1000" and u["tanpa_nominal"] == qris
    # QRIS dimatikan: portal tidak menawarkan QRIS
    assert o.delete("/api/qris").status_code == 200
    assert p.get("/api/portal/bayar").json()["tersedia"] is False


def test_hapus_pelanggan(siap):
    """Hapus pelanggan salah input: tidak bisa bila sudah pernah membayar / diisolir / ada konfirmasi menunggu; tagihan
    belum bayar & akun portal ikut terhapus; secret MikroTik dihapus hanya bila diminta."""
    main, o, k, m = siap
    mt = main._mt
    o.post("/api/tagihan/buat?periode=2026-10")
    tid = lambda u: next(x["id"] for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"] if x["username"] == u)
    assert m.delete("/api/data-pelanggan/dwi").status_code == 403                 # mitra tidak bisa
    assert k.delete("/api/data-pelanggan/tidakada").status_code == 404
    o.post(f"/api/tagihan/{tid('budi')}/lunas")
    r = k.delete("/api/data-pelanggan/budi")
    assert r.status_code == 409 and "Berhenti" in r.json()["detail"]             # punya riwayat bayar
    assert o.post("/api/isolir/ani").status_code == 200
    assert k.delete("/api/data-pelanggan/ani").status_code == 409                 # sedang diisolir
    o.post("/api/isolir/ani/buka")
    # dwi: belum pernah bayar -> bisa dihapus, secret MikroTik tetap bila tidak diminta
    r = k.delete("/api/data-pelanggan/dwi").json()
    assert r["ok"] and r["tagihan_dihapus"] == 1 and r["secret_tetap"] and "dwi" in mt.secret
    assert "dwi" not in [p["username"] for p in o.get("/api/data-pelanggan").json()["pelanggan"]]
    assert "dwi" not in [x["username"] for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]]
    assert "dihapus" in o.get("/api/aktivitas").text
    # ani: hapus beserta secret MikroTik
    r = k.delete("/api/data-pelanggan/ani?hapus_secret=true").json()
    assert r["secret"] == "secret PPPoE dihapus dari MikroTik" and "ani" not in mt.secret and not r["secret_tetap"]
    # MikroTik mati saat diminta hapus secret: pelanggan tidak dihapus
    o.post("/api/data-pelanggan", json={"username": "eko", "nama": "Eko", "paket_id": 1, "tgl_pasang": "2026-10-01"})
    mt.secret["eko"] = {"id": "*E1", "profile": "paket-10mbps", "disabled": "no"}
    mt.mati = True
    assert k.delete("/api/data-pelanggan/eko?hapus_secret=true").status_code == 502
    assert "eko" in [p["username"] for p in o.get("/api/data-pelanggan").json()["pelanggan"]]
    mt.mati = False


def test_akun_portal_massal_sandi_awal(siap):
    """Akun portal untuk semua pelanggan: login = ID pelanggan, sandi awal 6 angka acak BERBEDA per pelanggan, wajib
    diganti saat pertama masuk (portal terkunci sampai diganti); sandi awal terlihat admin hanya sampai diganti."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    assert m.post("/api/portal-akun/massal").status_code == 403
    d = k.get("/api/portal-akun").json()
    assert d["pelanggan_tanpa_akun"] >= 3
    r = k.post("/api/portal-akun/massal").json()
    assert r["dibuat"] == d["pelanggan_tanpa_akun"]
    assert k.post("/api/portal-akun/massal").json()["dibuat"] == 0                # tidak dobel
    akun = {a["pelanggan"]: a for a in k.get("/api/portal-akun").json()["akun"]}
    budi = akun["budi"]
    assert budi["login"].startswith("463376-1-") and budi["wajib_ganti"] and re.fullmatch(r"\d{6}", budi["sandi_awal"])
    sandi = [a["sandi_awal"] for a in akun.values()]
    assert len(set(sandi)) == len(sandi)                                         # berbeda tiap pelanggan
    p = TestClient(main.app)
    # login dengan ID diketik longgar
    ketik = budi["login"].replace("-", " ")
    h = p.post("/api/portal/login", json={"username": ketik, "password": budi["sandi_awal"]})
    assert h.status_code == 200 and h.json()["wajib_ganti"] is True
    r = p.get("/api/portal/saya")
    assert r.status_code == 403 and r.json()["wajib_ganti"] is True              # terkunci sampai ganti sandi
    assert p.post("/api/portal/wifi", json={"index": 1, "ssid": "x"}).status_code == 403
    assert p.post("/api/portal/password", json={"lama": budi["sandi_awal"], "baru": budi["sandi_awal"] + "00"}).status_code == 200
    assert p.get("/api/portal/saya").status_code == 200
    a = {x["pelanggan"]: x for x in k.get("/api/portal-akun").json()["akun"]}["budi"]
    assert not a["wajib_ganti"] and a["sandi_awal"] is None                     # sandi awal hilang setelah diganti
    # lupa sandi: buat ulang -> sesi lama dicabut, wajib ganti lagi
    baru = k.post(f"/api/portal-akun/{budi['login']}/sandi-awal").json()["sandi_awal"]
    assert p.get("/api/portal/saya").status_code == 401
    assert p.post("/api/portal/login", json={"username": budi["login"], "password": baru}).json()["wajib_ganti"] is True
    # pendaftaran mandiri tidak boleh memakai login berbentuk ID pelanggan
    r = TestClient(main.app).post("/api/portal/daftar", json={"no_hp": "081200000000", "login": "463376-1-9999",
                                                                "password": "rahasia123"})
    assert r.status_code == 400


def test_detektor_pppoe_ganda(siap):
    """Satu ONU dengan dua sesi PPPoE (akun sama: dua WAN saling tendang; akun beda: sisa akun lama) dan satu akun
    dari dua perangkat dikabarkan sekali setelah 2 putaran; kabar beres saat hilang. Sesi normal tidak dikabarkan."""
    main, o, k, m = siap
    U = lambda n, mac, ip="10.0.0.9": main.PPPoEUser(username=n, ip_address=ip, uptime="5m", caller_id=mac)
    onu = [main.ONUStatus.model_construct(pon="0/0/1", onu_id=1, serial_number="ZTEGD33C6275", online=True)]
    main._MAC_ONU.clear()
    main._MAC_ONU.update({"3C:A7:AE:3D:7C:81": ("0/0/1", 1), "3C:A7:AE:3D:7C:83": ("0/0/1", 1)})
    sesi = [U("astri", "3C:A7:AE:3D:7C:81"), U("budi", "3C:A7:AE:3D:7C:83"),          # satu ONU, dua akun
            U("ani", "AA:BB:CC:00:00:01"), U("ani", "AA:BB:CC:00:00:02"),             # tanpa OLT: WAN satu perangkat
            U("dwi", "11:22:33:44:55:66"), U("dwi", "77:88:99:AA:BB:CC"),             # satu akun, dua perangkat
            U("eko", "DE:AD:BE:EF:00:01")]                                             # normal
    main._terkirim.clear()
    main.proses_pppoe_ganda(sesi, None, onu)
    assert not main._terkirim                                                          # putaran pertama: belum
    main.proses_pppoe_ganda(sesi, None, onu)
    kabar = [str(t["data"].get("text", "")) for t in main._terkirim]
    assert any("PON 0/0/1 ONU 1 (ZTEGD33C6275) login dengan 2 akun berbeda" in x and "astri" in x and "budi" in x for x in kabar)
    assert any("2 sesi PPPoE akun yang sama" in x and "ani" in x for x in kabar)
    assert any("Akun dwi login dari 2 perangkat" in x for x in kabar)
    assert not any("eko" in x for x in kabar) and len(kabar) == 3
    main._terkirim.clear()
    main.proses_pppoe_ganda(sesi, None, onu)                                          # tidak diulang
    assert not main._terkirim
    main.proses_pppoe_ganda(sesi, "MikroTik mati", onu)                               # data tak bisa dipercaya: diam
    assert not main._terkirim
    main.proses_pppoe_ganda([U("astri", "3C:A7:AE:3D:7C:81"), U("eko", "DE:AD:BE:EF:00:01")], None, onu)
    beres = [str(t["data"].get("text", "")) for t in main._terkirim]
    assert len(beres) == 3 and all("sudah beres" in x for x in beres)
    assert "pppoe_ganda" in o.get("/api/aktivitas").text


def test_tagihan_pertama_tidak_pernah_prorata_otomatis(siap):
    """Pelanggan baru yang belum ditagih bulan pertamanya: pembuatan tagihan otomatis/tombol "Buat tagihan" tidak
    membuat prorata sendiri; admin memilih lewat Buat tagihan pertama (prorata / penuh / manual)."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    lalu = main._geser_periode(ini, -1)
    r = k.post("/api/data-pelanggan", json={"username": "gani", "nama": "Gani", "paket_id": 1,
                                             "tgl_pasang": f"{lalu}-15", "tagih_bulan_ini": False})
    assert r.status_code == 200 and r.json()["jumlah_tagihan"] == 0
    h = o.post(f"/api/tagihan/buat?periode={lalu}").json()
    assert h["menunggu_pertama"] == 1
    assert "gani" not in {x["username"] for x in o.get(f"/api/tagihan?periode={lalu}").json()["tagihan"]}
    belum = next(x for x in o.get(f"/api/tagihan?periode={lalu}").json()["tanpa_tagihan"] if x["username"] == "gani")
    assert belum["tgl_pasang"] == f"{lalu}-15"
    o.post(f"/api/tagihan/buat?periode={ini}")                       # bulan berikutnya tetap penuh otomatis
    assert next(x for x in o.get(f"/api/tagihan?periode={ini}").json()["tagihan"] if x["username"] == "gani")["jumlah"] == 150000
    assert m.post("/api/tagihan/pertama/gani", json={"cara": "manual", "jumlah": 60000}).status_code == 403
    assert k.post("/api/tagihan/pertama/gani", json={"cara": "manual"}).status_code == 400
    t = k.post("/api/tagihan/pertama/gani", json={"cara": "manual", "jumlah": 60000}).json()["tagihan"]
    assert t["periode"] == lalu and t["jumlah"] == 60000 and "manual" in t["catatan"]
    assert t["jatuh_tempo"] >= f"{lalu}-22"
    assert k.post("/api/tagihan/pertama/gani", json={"cara": "penuh"}).status_code == 409
    assert o.post(f"/api/tagihan/buat?periode={lalu}").json()["menunggu_pertama"] == 0


def test_tagihan_pertama_pilihan_dan_ubah_jumlah(siap):
    """Tagihan bulan pertama pelanggan baru tidak harus prorata: bisa penuh atau diisi manual oleh admin. Tagihan yang
    belum dibayar bisa dikoreksi jumlahnya dengan alasan (tercatat); tagihan lunas tidak."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    tgl = f"{ini}-{min(datetime.now().day, 28):02d}"
    tambah = lambda u, **kw: k.post("/api/data-pelanggan", json={"username": u, "nama": u, "paket_id": 1, "tgl_pasang": tgl, **kw})
    assert tambah("x1", tagihan_pertama="manual").status_code == 400            # jumlah wajib
    assert tambah("x2", tagihan_pertama="ngawur").status_code == 400
    t = tambah("eko", tagihan_pertama="manual", jumlah_pertama=75000).json()["tagihan"]
    assert t["jumlah"] == 75000 and "manual" in t["catatan"]
    t = tambah("fani", tagihan_pertama="penuh").json()["tagihan"]
    assert t["jumlah"] == 150000 and "penuh" in t["catatan"]
    tid = next(x["id"] for x in o.get(f"/api/tagihan?periode={ini}").json()["tagihan"] if x["username"] == "eko")
    assert k.post(f"/api/tagihan/{tid}/jumlah", json={"jumlah": 80000, "alasan": ""}).status_code == 400
    assert m.post(f"/api/tagihan/{tid}/jumlah", json={"jumlah": 80000, "alasan": "sepakat"}).status_code == 403
    assert k.post(f"/api/tagihan/{tid}/jumlah", json={"jumlah": 80000, "alasan": "sepakat langsung"}).status_code == 200
    x = next(x for x in o.get(f"/api/tagihan?periode={ini}").json()["tagihan"] if x["id"] == tid)
    assert x["jumlah"] == 80000 and "Rp 75.000 → Rp 80.000" in x["catatan"]
    assert "Rp 75.000 → Rp 80.000" in o.get("/api/aktivitas").text
    o.post(f"/api/tagihan/{tid}/lunas")
    assert k.post(f"/api/tagihan/{tid}/jumlah", json={"jumlah": 90000, "alasan": "telat"}).status_code == 400


def test_admin_wilayah_hanya_lokasinya(siap):
    """Admin wilayah: hanya halaman & data lokasinya. Bisa tambah/berhentikan/aktifkan/hapus pelanggan lokasinya dan
    melihat keuangannya; tidak bisa membuka jalur lain (pelanggan lokasi lain, penagihan, isolir, akun, pengaturan)."""
    main, o, k, m = siap
    assert o.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    assert o.post("/api/lokasi", json={"nama": "Soborejo"}).json()["kode"] == 3
    assert o.post("/api/akun", json={"username": "admdempel", "password": "dempelpass1", "peran": "wilayah",
                                     "lokasi": 2}).status_code == 200
    assert o.post("/api/akun", json={"username": "admsobo", "password": "sobopass12", "peran": "wilayah",
                                     "lokasi": 3}).status_code == 200
    d = klien(main, "admdempel", "dempelpass1")
    s = klien(main, "admsobo", "sobopass12")
    assert "Admin wilayah" in d.get("/").text and "Keuangan" in d.get("/").text
    # Jalur lain tertutup
    for jalur in ("/api/data-pelanggan", "/api/tagihan", "/api/akun", "/api/status", "/api/keuangan/ringkasan",
                  "/api/mitra/pelanggan", "/api/kas-wilayah", "/api/pengaturan"):
        assert d.get(jalur).status_code == 403, jalur
    assert d.post("/api/data-pelanggan", json={}).status_code == 403
    assert d.delete("/api/data-pelanggan/budi").status_code == 403
    # Pusat (admin) tidak memakai jalur wilayah
    assert k.get("/api/wilayah/data").status_code == 403
    # Lokasi 2 masih kosong: pelanggan lokasi 1 (budi dkk.) tidak terlihat
    data = d.get("/api/wilayah/data").json()
    assert data["lokasi"]["nama"] == "Dempel" and data["pelanggan"] == [] and data["paket"]
    hari = __import__("datetime").date.today().isoformat()
    baru = {"username": "dempel.sri", "nama": "Sri", "alamat": "RT 01", "no_hp": "0812", "paket_id": 1, "tgl_pasang": hari}
    r = d.post("/api/wilayah/pelanggan", json=dict(baru, lokasi=1))         # lokasi dari klien diabaikan
    assert r.status_code == 200 and r.json()["id_pelanggan"].split("-")[1] == "2"
    assert d.post("/api/wilayah/pelanggan", json=baru).status_code == 409     # username unik
    assert s.post("/api/wilayah/pelanggan", json=dict(baru, username="sobo.ani", nama="Ani S")).status_code == 200
    pel = d.get("/api/wilayah/data").json()["pelanggan"]
    assert [p["username"] for p in pel] == ["dempel.sri"]
    assert [p["username"] for p in s.get("/api/wilayah/data").json()["pelanggan"]] == ["sobo.ani"]
    # Tidak bisa menyentuh pelanggan lokasi lain
    for u in ("sobo.ani", "budi"):
        assert d.delete(f"/api/wilayah/pelanggan/{u}").status_code == 404
    # Berhenti / aktifkan hanya oleh Pusat: jalur status tidak ada untuk wilayah, jalur Pusat tertutup
    assert d.post("/api/wilayah/pelanggan/dempel.sri/status", json={"status": "aktif"}).status_code in (404, 405)
    assert d.put("/api/data-pelanggan/dempel.sri", json={"nama": "Sri", "status": "aktif"}).status_code == 403
    assert d.get("/api/wilayah/data").json()["pelanggan"][0]["n_tagihan_lain"] == 0
    # Keuangan: hanya lokasinya, lihat saja
    keu = d.get("/api/wilayah/keuangan").json()
    assert keu["lokasi"]["kode"] == 2 and len(keu["per_bulan"]) == 12
    assert {t["username"] for t in keu["tunggakan"]} <= {"dempel.sri"}
    assert d.post("/api/wilayah/keuangan", json={}).status_code == 405
    # Pelanggan lama / menunggak tidak bisa dihapus dari wilayah (tunggakan ikut terhapus)
    conn = main._billing_conn()
    conn.execute("UPDATE pelanggan SET tgl_pasang = '2026-01-05' WHERE username = 'sobo.ani'")
    conn.execute("INSERT INTO tagihan (username, periode, jumlah, jatuh_tempo) VALUES ('dempel.sri', '2020-01', 110000, '2020-01-10')")
    conn.commit(); conn.close()
    assert s.delete("/api/wilayah/pelanggan/sobo.ani").status_code == 403
    assert d.delete("/api/wilayah/pelanggan/dempel.sri").status_code == 403
    conn = main._billing_conn()
    conn.execute("DELETE FROM tagihan WHERE username = 'dempel.sri' AND periode = '2020-01'")
    conn.commit(); conn.close()
    # Salah input yang baru dicatat: boleh
    assert d.delete("/api/wilayah/pelanggan/dempel.sri").status_code == 200
    assert d.get("/api/wilayah/data").json()["pelanggan"] == []
    assert "dempel.sri" in o.get("/api/aktivitas").text


def test_permintaan_material_wilayah(siap):
    """Admin wilayah minta material: dikabarkan ke Telegram admin; Pusat memproses di Warehouse (dikirim = stok
    warehouse dikurangi; ditolak wajib alasan). Wilayah lain tidak melihat/membatalkan permintaan wilayah ini."""
    main, o, k, m = siap
    assert o.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    assert o.post("/api/lokasi", json={"nama": "Soborejo"}).json()["kode"] == 3
    for u, pw, lok in (("admdempel", "dempelpass1", 2), ("admsobo", "sobopass12", 3)):
        assert o.post("/api/akun", json={"username": u, "password": pw, "peran": "wilayah", "lokasi": lok}).status_code == 200
    d, s = klien(main, "admdempel", "dempelpass1"), klien(main, "admsobo", "sobopass12")
    kabel = k.post("/api/gudang/barang", json={"nama": "Kabel dropcore", "satuan": "meter", "stok_awal": 500}).json()["id"]
    onu = k.post("/api/gudang/barang", json={"nama": "ONU F670L", "satuan": "unit", "stok_awal": 1}).json()["id"]
    data = d.get("/api/wilayah/material").json()
    assert {b["nama"] for b in data["barang"]} == {"Kabel dropcore", "ONU F670L"} and "stok" not in data["barang"][0]
    assert d.get("/api/gudang").status_code == 403 and d.get("/api/gudang/permintaan").status_code == 403
    assert d.post("/api/wilayah/material", json={"item": []}).status_code == 400
    assert d.post("/api/wilayah/material", json={"item": [{"barang_id": kabel, "jumlah": 0}]}).status_code == 400
    sebelum = len(main._terkirim)
    r = d.post("/api/wilayah/material", json={"item": [{"barang_id": kabel, "jumlah": 200}, {"barang_id": onu, "jumlah": 1},
                                                       {"nama": "Klem kabel", "jumlah": 50, "satuan": "pcs"}],
                                              "catatan": "pasang RT 02"})
    assert r.status_code == 200 and r.json()["nomor"] == "M1"
    pesan = " ".join(str(x["data"].get("text", "")) for x in main._terkirim[sebelum:])
    assert "Permintaan material #M1" in pesan and "Dempel" in pesan and "Kabel dropcore" in pesan and "Klem kabel" in pesan
    # Soborejo tidak melihat & tidak bisa membatalkan permintaan Dempel
    assert s.get("/api/wilayah/material").json()["permintaan"] == []
    assert s.post("/api/wilayah/material/1/batal").status_code == 409
    # Pusat melihat stok saat ini; tolak tanpa alasan ditolak
    p = k.get("/api/gudang/permintaan").json()
    assert p["terbuka"] == 1 and p["permintaan"][0]["nama_lokasi"] == "Dempel"
    assert {i["nama"]: i["stok"] for i in p["permintaan"][0]["item"]} == {"Kabel dropcore": 500, "ONU F670L": 1, "Klem kabel": None}
    assert k.get("/api/gudang/versi").json()["permintaan"] == 1
    assert k.post("/api/gudang/permintaan/1", json={"status": "ditolak"}).status_code == 400
    assert k.post("/api/gudang/permintaan/1", json={"status": "diproses"}).status_code == 200
    assert d.post("/api/wilayah/material/1/batal").status_code == 409            # sudah diproses Pusat
    # Dikirim: stok warehouse berkurang (barang ketik bebas dilewati)
    assert k.post("/api/gudang/permintaan/1", json={"status": "dikirim"}).json()["stok_dikurangi"] is True
    stok = {b["nama"]: b["stok"] for b in k.get("/api/gudang").json()["barang"]}
    assert stok == {"Kabel dropcore": 300, "ONU F670L": 0}
    assert k.post("/api/gudang/permintaan/1", json={"status": "ditolak", "alasan": "x"}).status_code == 409
    assert d.get("/api/wilayah/material").json()["permintaan"][0]["status"] == "dikirim"
    # Stok tidak cukup: dikirim ditolak sampai stok ditambah (atau dikirim tanpa mengurangi stok)
    d.post("/api/wilayah/material", json={"item": [{"barang_id": onu, "jumlah": 2}]})
    assert k.post("/api/gudang/permintaan/2", json={"status": "dikirim"}).status_code == 409
    assert k.post("/api/gudang/permintaan/2", json={"status": "dikirim", "kurangi_stok": False}).json()["stok_dikurangi"] is False
    # Ditolak dengan alasan & batal oleh peminta
    d.post("/api/wilayah/material", json={"item": [{"nama": "Tiang", "jumlah": 2}]})
    assert k.post("/api/gudang/permintaan/3", json={"status": "ditolak", "alasan": "beli sendiri"}).status_code == 200
    d.post("/api/wilayah/material", json={"item": [{"nama": "Tiang", "jumlah": 1}]})
    assert d.post("/api/wilayah/material/4/batal").status_code == 200
    st = {x["nomor"]: (x["status"], x["alasan"]) for x in d.get("/api/wilayah/material").json()["permintaan"]}
    assert st["M3"] == ("ditolak", "beli sendiri") and st["M4"][0] == "batal"
    assert k.get("/api/gudang/permintaan").json()["terbuka"] == 0


def test_halaman_ringan_gzip_dan_banner(siap):
    """Halaman & data API dikompres gzip; banner berkas terpisah yang disimpan browser (tidak tertanam di halaman)."""
    main, o, k, m = siap
    r = o.get("/", headers={"Accept-Encoding": "gzip"})
    assert r.headers.get("content-encoding") == "gzip" and "data:image/jpeg;base64" not in r.text
    assert '/static/banner.jpg' in r.text
    besar = o.get("/api/aktivitas", headers={"Accept-Encoding": "gzip"})           # JSON > 1 KB ikut dikompres
    assert besar.status_code == 200 and (len(besar.content) < 1024 or besar.headers.get("content-encoding") == "gzip")
    from fastapi.testclient import TestClient
    tamu = TestClient(main.app)
    b = tamu.get("/static/banner.jpg")
    assert b.status_code == 200 and b.content[:2] == b"\xff\xd8" and "max-age" in b.headers["cache-control"]
    assert "data:image/jpeg;base64" not in open(os.path.join(main.BASE_DIR, "wilayah.html")).read()


def test_cek_sh_tanpa_rahasia(tmp_path):
    """deploy/indeso/periksa.py: hanya membaca, menandai nilai berspasi tanpa kutip, dan tidak mencetak rahasia."""
    import sqlite3, subprocess
    data = tmp_path / "data"
    (data / "backup").mkdir(parents=True)
    env = tmp_path / "indeso.env"
    env.write_text("TELEGRAM_BOT_TOKEN=123456:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef\nTELEGRAM_CHAT_ID=-1\n"
                   "MIKROTIK_HOST=127.0.0.1\nMIKROTIK_PORT=9\nMIKROTIK_USER=indeso\nMIKROTIK_PASSWORD=RahasiaMikrotik9\n"
                   "NAMA_USAHA=Internet Desa\nGENIEACS_URL=\n")
    c = sqlite3.connect(data / "billing.db")
    c.execute("CREATE TABLE pelanggan (username, status)")
    c.execute("CREATE TABLE lokasi (kode, nama, mt_host, mt_port)")
    c.commit(); c.close()
    sqlite3.connect(data / "isp_history.db").close()
    skrip = os.path.join(os.path.dirname(__file__), "..", "deploy", "indeso", "periksa.py")
    p = subprocess.run([sys.executable, skrip], capture_output=True, text=True, timeout=120,
                       env=dict(os.environ, INDESO_DATA_DIR=str(data), INDESO_ENV=str(env), INDESO_APP=str(tmp_path)))
    keluar = p.stdout + p.stderr
    assert "RINGKASAN" in keluar and "billing.db utuh" in keluar and "NAMA_USAHA" in keluar
    assert "Belum ada backup billing.db" in keluar
    assert "Isian wajib" not in keluar                     # OLT_HOST dll. punya nilai bawaan, tidak wajib
    assert "RahasiaMikrotik9" not in keluar and "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef" not in keluar


def test_skema_sekali_dan_backup_riwayat(app, tmp_path):
    """Tahap 2: struktur tabel disiapkan sekali per berkas database (bukan tiap permintaan), dicek ulang bila berkasnya
    diganti; di tengah transaksi pemanggil tetap dijalankan tanpa ditandai. Backup ikut menyalin isp_history.db."""
    import sqlite3
    main = app
    main.siapkan_database()
    main.siapkan_database()                                              # aman dijalankan berulang
    panggil = []

    @main._skema_sekali
    def contoh(conn):
        panggil.append(1)
        conn.execute("CREATE TABLE IF NOT EXISTS contoh (a)")
        conn.execute("INSERT INTO contoh VALUES (1)")                    # perubahan milik fungsi ikut disimpan

    db = tmp_path / "x.db"
    c = sqlite3.connect(db)
    contoh(c); contoh(c)
    assert len(panggil) == 1
    c.close()
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM contoh").fetchone()[0] == 1
    c = sqlite3.connect(db)
    c.execute("BEGIN"); contoh(c); c.rollback()                          # di tengah transaksi: jalan, tidak ditandai
    assert len(panggil) == 2
    c.close()
    os.remove(db)                                                        # berkas diganti (mis. dipulihkan) -> dicek ulang
    c = sqlite3.connect(db)
    contoh(c)
    assert len(panggil) == 3 and c.execute("SELECT name FROM sqlite_master WHERE name='contoh'").fetchone()
    c.close()
    # data awal fitur tidak dibuat saat menyala: kategori Hotspot & bulan mulai kas wilayah baru saat fiturnya dipakai
    k = main._billing_conn()
    assert not k.execute("SELECT 1 FROM kategori_kas WHERE nama = ?", (main._KAT_HOTSPOT,)).fetchone()
    assert not k.execute("SELECT 1 FROM pengaturan WHERE kunci = ?", (main._KUNCI_KAS_MULAI,)).fetchone()
    assert k.execute("SELECT name FROM sqlite_master WHERE name IN ('hs_voucher', 'kas_setoran')").fetchall()
    main._siapkan_hotspot(k)                                             # dipakai pertama kali, tanpa commit pemanggil
    k.close()
    k = main._billing_conn()
    assert k.execute("SELECT 1 FROM kategori_kas WHERE nama = ?", (main._KAT_HOTSPOT,)).fetchone()
    k.close()
    info = main.buat_backup()
    assert info["riwayat"]["integritas"] == "ok" and os.path.exists(info["riwayat"]["berkas"])
    assert os.path.basename(info["riwayat"]["berkas"]).startswith("riwayat-")


def test_pelanggan_akses_point(siap):
    """Pelanggan lewat akses point (tanpa secret PPPoE): tidak dianggap hilang dari MikroTik, tidak diisolir otomatis
    (dikabarkan untuk isolir manual), secret tidak disentuh, dan kartu menu utama memisahkan hitungannya."""
    from datetime import datetime
    main, o, k, m = siap
    mt = main._mt
    assert k.post("/api/data-pelanggan", json={"username": "ap.wati", "nama": "Wati", "paket_id": 1, "koneksi": "ap",
                                               "tgl_pasang": "2026-09-01"}).status_code == 200
    assert k.post("/api/data-pelanggan", json={"username": "ap.x", "nama": "X", "paket_id": 1, "koneksi": "wifi",
                                               "tgl_pasang": "2026-09-01"}).status_code == 400
    p = {x["username"]: x for x in k.get("/api/data-pelanggan").json()["pelanggan"]}
    assert p["ap.wati"]["koneksi"] == "ap" and p["budi"]["koneksi"] == "pppoe"
    # Impor dari MikroTik: ap.wati tidak punya secret, tapi tidak dilaporkan "tidak ada di MikroTik"
    imp = o.post("/api/impor-pelanggan").json()
    assert "ap.wati" not in {x["username"] for x in imp["tidak_ada_di_mikrotik"]}
    # Kartu menu utama: akses point dipisah dari hitungan online PPPoE
    main._latest_data = None
    st = k.get("/api/status").json()
    assert st["pelanggan_ap"] == 1 and st["pelanggan_online"] <= st["pelanggan_pppoe"]
    # Isolir otomatis melewati akses point; dikabarkan untuk isolir manual
    o.post("/api/tagihan/buat?periode=2026-10")
    main._terkirim.clear()
    main.proses_isolir(datetime(2026, 10, 11, 9))
    iso = {x["username"] for x in o.get("/api/isolir").json()["terisolir"]}
    assert "ap.wati" not in iso
    pesan = " ".join(str(x["data"].get("text") or "") for x in main._terkirim)
    assert "Perlu diisolir manual" in pesan and "ap.wati" in pesan
    # Berhenti: secret PPPoE tidak disentuh (memang tidak ada)
    sebelum = dict(mt.secret)
    r = o.put("/api/data-pelanggan/ap.wati", json={"nama": "Wati", "paket_id": 1, "status": "berhenti", "atur_secret": True})
    assert r.status_code == 200 and r.json()["secret"] is None and mt.secret == sebelum
    # Ubah cara tersambung tercatat di aktivitas
    assert o.put("/api/data-pelanggan/ap.wati", json={"nama": "Wati", "paket_id": 1, "koneksi": "pppoe"}).status_code == 200
    assert "cara tersambung Akses point → PPPoE" in o.get("/api/aktivitas").text


def test_pemasangan_material(siap):
    """Pemasangan: teknisi, ODP, ONU, biaya pasang & material per pelanggan. Stok berkurang sekaligus, harga per satuan
    dibekukan saat dicatat (harga naik kemudian tidak mengubah catatan lama), dikabarkan ke Telegram. Tidak bisa diubah
    diam-diam: hanya owner yang membatalkan (dengan alasan) dan stok kembali; material pemasangan tidak bisa dibatalkan
    satu per satu dari warehouse. Harga barang hanya bisa diatur owner."""
    main, o, k, m = siap
    kab = o.post("/api/gudang/barang", json={"nama": "Dropcore", "satuan": "meter", "stok_awal": 500, "harga": 1200}).json()["id"]
    onu = o.post("/api/gudang/barang", json={"nama": "ONU F609", "satuan": "unit", "stok_awal": 3, "harga": 185000}).json()["id"]
    klem = k.post("/api/gudang/barang", json={"nama": "Klem", "stok_awal": 100}).json()["id"]      # admin: tanpa harga
    assert k.post("/api/gudang/barang", json={"nama": "Patchcord", "harga": 15000}).status_code == 403   # harga: owner
    assert k.put(f"/api/gudang/barang/{klem}", json={"nama": "Klem", "harga": 500}).status_code == 403
    assert k.put(f"/api/gudang/barang/{klem}", json={"nama": "Klem", "stok_min": 10}).status_code == 200  # ubah lain boleh
    assert o.put(f"/api/gudang/barang/{klem}", json={"nama": "Klem", "stok_min": 10, "harga": 500}).status_code == 200
    assert m.get("/api/pemasangan").status_code == 403
    isi = {"username": "budi", "teknisi": "Arif", "odp": "ODP-03", "onu": "ZTEG1234ABCD", "biaya_pasang": 250000,
           "item": [{"barang_id": kab, "jumlah": 80}, {"barang_id": onu, "jumlah": 1}, {"barang_id": klem, "jumlah": 6}]}
    assert k.post("/api/pemasangan", json=dict(isi, teknisi="")).status_code == 400
    assert k.post("/api/pemasangan", json=dict(isi, item=[])).status_code == 400
    assert k.post("/api/pemasangan", json=dict(isi, username="tidakada")).status_code == 404
    # stok kurang: tidak ada yang tercatat sama sekali
    r = k.post("/api/pemasangan", json=dict(isi, item=[{"barang_id": kab, "jumlah": 10}, {"barang_id": onu, "jumlah": 9}]))
    assert r.status_code == 409
    d0 = o.get("/api/pemasangan").json()
    assert d0["pemasangan"] == [] and next(b for b in d0["barang"] if b["id"] == kab)["stok"] == 500
    r = k.post("/api/pemasangan", json=isi).json()
    assert r["biaya_material"] == 80 * 1200 + 185000 + 6 * 500
    assert "Pemasangan #" in str(main._terkirim[-1]["data"]) and "Dropcore" in str(main._terkirim[-1]["data"])
    # harga naik kemudian: catatan lama tetap memakai harga saat dipasang
    o.put(f"/api/gudang/barang/{kab}", json={"nama": "Dropcore", "satuan": "meter", "harga": 2000})
    d = o.get("/api/pemasangan").json()
    s = d["pemasangan"][0]
    assert s["teknisi"] == "Arif" and s["odp"] == "ODP-03" and s["biaya_pasang"] == 250000 and s["oleh"] == "kasir"
    assert s["biaya_material"] == 284000 and s["material"][0]["harga_satuan"] == 1200
    assert d["ringkasan"]["jumlah"] == 1 and d["ringkasan"]["biaya_material"] == 284000 and d["ringkasan"]["biaya_pasang"] == 250000
    assert next(b for b in d["barang"] if b["id"] == kab)["stok"] == 420
    assert next(p for p in d["pelanggan"] if p["username"] == "budi")["sudah_dicatat"] is True
    # tidak bisa dibatalkan per barang dari warehouse, dan admin tidak bisa membatalkan pemasangan
    mid = next(x["id"] for x in o.get("/api/gudang").json()["mutasi"] if x.get("pemasangan_id") == s["id"])
    assert o.post(f"/api/gudang/mutasi/{mid}/batal", json={"alasan": "salah"}).status_code == 409
    assert k.post(f"/api/pemasangan/{s['id']}/batal", json={"alasan": "salah input"}).status_code == 403
    assert o.post(f"/api/pemasangan/{s['id']}/batal", json={"alasan": ""}).status_code == 400
    assert o.post(f"/api/pemasangan/{s['id']}/batal", json={"alasan": "salah pelanggan"}).status_code == 200
    d2 = o.get("/api/pemasangan").json()
    assert d2["pemasangan"][0]["status"] == "batal" and d2["ringkasan"]["jumlah"] == 0 and d2["ringkasan"]["dibatalkan"] == 1
    assert next(b for b in d2["barang"] if b["id"] == kab)["stok"] == 500 and "dibatalkan" in str(main._terkirim[-1]["data"])
    assert o.post(f"/api/pemasangan/{s['id']}/batal", json={"alasan": "lagi"}).status_code == 404


def test_peringatan_olt_snmp_tidak_palsu(siap):
    """OLT yang telat menjawab SNMP satu siklus lalu pulih tidak memicu peringatan. Diam 2 siklus berturut-turut:
    satu peringatan (tidak berulang selama masih diam), dan saat pulih ada kabar 'OLT merespons kembali' dengan lama
    gangguannya. Keduanya ke Telegram."""
    main, o, k, m = siap
    main.CONFIG["EVENT_TELEGRAM_KRITIS"] = True
    onu = main.ONUStatus(pon="0/0/1", onu_id=1, snmp_index=1, olt_rx_dbm=-20.0, online=True, status="OK")
    kirim = lambda: [x for x in main._terkirim if "OLT" in str(x["data"].get("text", ""))]
    main.proses_event([onu], None)
    main._terkirim.clear()
    main.proses_event([], None)              # satu siklus telat
    main.proses_event([onu], None)           # pulih: tidak ada kabar apa pun
    assert kirim() == []
    main.proses_event([], None)
    main.proses_event([], None)              # dua siklus berturut-turut: peringatan
    main.proses_event([], None)              # masih diam: tidak berulang
    assert len(kirim()) == 1 and "tidak merespons" in kirim()[0]["data"]["text"]
    main.proses_event([onu], None)
    k2 = kirim()
    assert len(k2) == 2 and "merespons kembali" in k2[1]["data"]["text"] and "menit" in k2[1]["data"]["text"]


def test_portal_logika_audit(siap):
    """Audit portal: (1) tanpa QRIS pelanggan tetap melihat jumlah & bisa kirim bukti bayar (transfer/tunai);
    (2) tagihan belum lunas yang lebih lama dari 12 bulan tetap tampil & dihitung, sama dengan jumlah bayar;
    (3) sambungan yang tidak dipantau ditandai, bukan 'belum terbaca' selamanya; (4) pelanggan berhenti tetap bisa
    melihat tagihan & bayar, tetapi WiFi & lapor gangguan ditutup; (5) laporan dobel dijawab dengan bahasa pelanggan."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "081234567890", "lokasi": 1})
    bulan = [f"{2025 + (i + 8) // 12}-{(i + 8) % 12 + 1:02d}" for i in range(15)]      # 2025-09 .. 2026-11
    for per in bulan:
        o.post(f"/api/tagihan/buat?periode={per}")
    p = TestClient(main.app)
    p.post("/api/portal/daftar", json={"no_hp": "081234567890", "login": "budisaja", "password": "rahasia123"})
    o.post("/api/portal-akun/budisaja/status", json={"status": "aktif"})
    assert p.post("/api/login", json={"username": "budisaja", "password": "rahasia123"}).json()["arah"] == "/portal"
    d = p.get("/api/portal/saya").json()
    belum = [t for t in d["tagihan"] if not t["lunas"]]
    assert len(belum) == 15 and d["belum_bayar"] == sum(t["jumlah"] for t in belum)          # (2) > 12 bulan
    b = p.get("/api/portal/bayar").json()
    assert b["tersedia"] is False and b["jumlah"] == d["belum_bayar"] and len(b["tagihan"]) == 15   # (1) tanpa QRIS
    assert p.post("/api/portal/konfirmasi", content=b"\xff\xd8\xff" + b"0" * 100).status_code == 200
    assert d["internet"]["dipantau"] is True and d["berhenti"] is False
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "koneksi": "ap"})
    assert p.get("/api/portal/saya").json()["internet"]["dipantau"] is False                   # (3)
    # (5) laporan dobel
    assert p.post("/api/portal/tiket", json={"kategori": "Internet mati"}).status_code == 200
    r = p.post("/api/portal/tiket", json={"kategori": "Internet mati"})
    assert r.status_code == 409 and "Laporan Anda #T" in r.json()["detail"] and "Tambahkan catatan" not in r.json()["detail"]
    # (4) berhenti
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "berhenti", "atur_secret": False})
    d4 = p.get("/api/portal/saya").json()
    assert d4["berhenti"] is True and d4["tagihan"]
    w = p.get("/api/portal/wifi").json()
    assert w["tersedia"] is False and "berhenti" in w["pesan"]
    assert p.post("/api/portal/wifi", json={"index": 1, "nama": "X"}).status_code == 403
    assert p.post("/api/portal/tiket", json={"kategori": "Internet mati"}).status_code == 403
    assert p.get("/api/portal/bayar").status_code == 200


def test_bagi_hasil_wilayah(siap):
    """Bagi hasil wilayah: kas wilayah melunasi dulu beban yang dibayar Pusat untuk wilayah itu (pengeluaran Pusat
    yang dibebankan ke wilayah, material yang dipakai pelanggan wilayah), lalu pinjaman Pusat; sisanya laba bersih:
    40% ditahan admin wilayah, 60% disetor. Wajib setor = kas operasional - bagian admin."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = per, 40
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    o.post("/api/akun", json={"username": "rina", "password": "mitrapass2", "peran": "mitra", "lokasi": 2})
    o.put("/api/lokasi/2/pj-kas", json={"username": "rina"})
    k.post("/api/data-pelanggan", json={"username": "w2.sari", "nama": "Sari", "paket_id": 1, "lokasi": 2,
                                        "tgl_pasang": f"{per}-01"})
    o.post(f"/api/tagihan/buat?periode={per}")
    tg = {t["username"]: t for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]}
    o.post(f"/api/tagihan/{tg['w2.sari']['id']}/lunas")
    tagihan = tg["w2.sari"]["jumlah"]
    kat = o.get("/api/keuangan/kategori").json()["kategori"]
    masuk = next(x["id"] for x in kat if x["nama"] == "Pendapatan jasa pemasangan")
    keluar = next(x["id"] for x in kat if x["jenis"] == "keluar" and x["pengaruh_laba"] and not x.get("khusus"))
    trx = lambda **kw: k.post("/api/keuangan/transaksi", json={"tanggal": hari, "kategori_id": keluar, "jenis": "keluar", **kw})
    assert trx(jenis="masuk", kategori_id=masuk, lokasi=2, jumlah=50000).status_code == 200
    assert trx(lokasi=2, jumlah=20000).status_code == 200                                # beban dari kas W2
    assert trx(jumlah=30000, beban_lokasi=2).status_code == 200                          # bandwidth dibayar Pusat
    assert trx(jumlah=1, beban_lokasi=9).status_code == 400
    assert trx(jumlah=1, beban_lokasi=2, lokasi=2).status_code == 400                    # hanya pengeluaran kas Pusat
    assert trx(jenis="masuk", kategori_id=masuk, jumlah=1, beban_lokasi=2).status_code == 400
    bid = o.post("/api/gudang/barang", json={"nama": "Dropcore", "satuan": "meter", "stok_awal": 100, "harga": 1000}).json()["id"]
    o.post("/api/gudang/pakai", json={"username": "w2.sari", "item": [{"barang_id": bid, "jumlah": 10}]})
    w = {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}
    b = w[2]["bagi_hasil"]["bulan"][-1]
    assert b["pendapatan"] == tagihan + 50000 and b["beban_kas_wilayah"] == 20000
    assert b["beban_pusat"] == 30000 and b["material"] == 10000 and b["komisi_mitra"] == 0
    laba = tagihan + 50000 - 20000 - 40000
    assert b["laba_bersih"] == laba and b["bagian_admin"] == round(laba * 0.4) and b["bagian_pusat"] == laba - round(laba * 0.4)
    assert w[2]["wajib_setor"] == 0 and w[1]["bagi_hasil"] is None                    # buku belum ditutup; W1 = Pusat
    # Valuasi: yang dikurangkan hanya 40% dari laba W2 (wilayah ber-admin), bukan dari seluruh usaha, dan lokasi lain
    # tanpa admin wilayah (pemegang kas) tidak dipotong.
    assert k.post("/api/lokasi", json={"nama": "Lokasi 3"}).json()["kode"] == 3
    assert trx(jenis="masuk", kategori_id=masuk, lokasi=3, jumlah=70000).status_code == 200
    v = {x["periode"]: x for x in o.get("/api/keuangan/valuasi").json()["bulan_dihitung"]}
    assert v[per]["bagian_admin_wilayah"] == b["bagian_admin"]
    r0 = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert r0["bagi_hasil_admin"] == 0                                                  # buku belum ditutup
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    w = {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}
    kas_op = tagihan + 50000 - 20000
    # Ikhtisar: setelah buku ditutup, bagian admin W2 (40% laba bersih W2) = beban & uang keluar; neraca tetap seimbang
    bagian = round(laba * 0.4)
    r1 = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert r1["bagi_hasil_admin"] == bagian and r1["beban"] == r0["beban"] + bagian and r1["laba"] == r0["laba"] - bagian
    assert r1["saldo_akhir"] == r0["saldo_akhir"] - bagian
    assert any(x["nama"] == "Bagi hasil admin wilayah" and x["total"] == bagian for x in r1["per_kategori"])
    assert o.get("/api/keuangan/keseluruhan").json()["neraca"]["seimbang"]
    vb = {x["periode"]: x for x in o.get("/api/keuangan/valuasi").json()["bulan_dihitung"]}[per]
    assert vb["bagian_admin_tercatat"] == bagian and vb["ebitda"] == vb["laba"] + vb["penyusutan"] + vb["bunga"]  # tidak dobel
    # buka buku: bagian admin belum tercatat lagi
    assert o.post(f"/api/keuangan/tutup-buku/{per}/buka", json={"alasan": "cek ulang"}).status_code == 200
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["bagi_hasil_admin"] == 0
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    assert w[2]["bagian_admin_ditahan"] == round(laba * 0.4) and w[2]["wajib_setor"] == kas_op - round(laba * 0.4)
    # admin wilayah melihat rincian yang sama (lihat saja)
    from fastapi.testclient import TestClient
    r2 = TestClient(main.app)
    r2.post("/api/login", json={"username": "rina", "password": "mitrapass2"})
    assert r2.get("/api/mitra/kas").json()["posisi"]["bagi_hasil"]["bulan"][-1]["bagian_admin"] == round(laba * 0.4)
    # Kas W2 terpisah: semua yang dibayar Pusat untuk W2 (bandwidth 30rb + material 10rb) memotong kas W2; setelah
    # bagian admin & bagian Pusat, kas W2 habis (tidak ada modal) -> tidak ada pinjaman otomatis.
    b = w[2]["bagi_hasil"]["bulan"][-1]
    assert b["dibayar_pusat"] == 40000 and b["kas_akhir"] == 0 and b["pinjaman_otomatis"] == 0
    assert b["setor_bulan_ini"] == b["bagian_pusat"]
    # pinjaman Pusat yang sudah cair (uangnya di tangan admin) dikembalikan dari kas wilayah saat buku ditutup;
    # laba yang dibagi tidak berubah
    with main.db() as conn:
        conn.execute("INSERT INTO pinjaman_wilayah (lokasi, jumlah, diminta_oleh, diminta_pada, status, tanggal_cair) "
                     "VALUES (2, 50000, 'rina', '2026-01-01', 'disetujui', '2000-01-01')")
        conn.commit()
    w = {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}
    b = w[2]["bagi_hasil"]["bulan"][-1]
    assert b["pengembalian_pinjaman"] == 50000 and b["laba_bersih"] == laba
    assert w[2]["bagi_hasil"]["hutang_pinjaman"] == 0 and w[2]["wajib_setor"] == kas_op - round(laba * 0.4) + 50000
    # admin wilayah (bukan mitra) sebagai pemegang kas: melihat bagi hasil & mencatat setoran dari halaman wilayah
    assert o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2}).status_code == 200
    d2 = TestClient(main.app)
    d2.post("/api/login", json={"username": "dewi", "password": "wilayahpass1"})
    assert d2.get("/api/wilayah/kas").status_code == 403                               # belum ditunjuk pemegang kas
    r = o.put("/api/lokasi/2/pj-kas", json={"username": "kasir"})
    assert r.status_code == 400 and "berperan admin" in r.json()["detail"]                     # pesan jelas: peran salah
    r = o.put("/api/lokasi/2/pj-kas", json={"username": "joko"})
    assert r.status_code == 400 and "terdaftar di lokasi" in r.json()["detail"]                # pesan jelas: lokasi beda
    assert "tidak ditemukan" in o.put("/api/lokasi/2/pj-kas", json={"username": "tidakada"}).json()["detail"]
    assert o.put("/api/lokasi/2/pj-kas", json={"username": "DEWI"}).status_code == 200      # huruf besar-kecil bebas
    assert {l["kode"]: l for l in o.get("/api/lokasi").json()["lokasi"]}[2]["pj_kas"] == "dewi"   # ejaan baku
    kas = d2.get("/api/wilayah/kas").json()
    assert kas["posisi"]["bagi_hasil"]["persen_admin"] == 40 and kas["posisi"]["wajib_setor"] == w[2]["wajib_setor"]
    sid = d2.post("/api/wilayah/kas/setoran", json={"jumlah": 1000, "tanggal": hari}).json()["id"]
    assert d2.post(f"/api/wilayah/kas/setoran/{sid}/bukti", content=b"\xff\xd8\xff" + b"0" * 100).status_code == 200
    assert d2.get(f"/api/wilayah/kas/setoran/{sid}/bukti").status_code == 200
    assert d2.get("/api/wilayah/keuangan").json()["kas"]["bagi_hasil"]["bulan"][-1]["bagian_admin"] > 0
    assert r2.get("/api/mitra/kas").status_code == 403                                 # rina bukan pemegang kas lagi


def test_estimasi_laba_bulan_berjalan(siap):
    """Estimasi laba akhir bulan berjalan: pendapatan tercatat + tagihan bulan ini yang belum dibayar x kebiasaan bayar,
    beban = tercatat atau rata-rata 3 bulan terakhir (yang lebih besar). Bulan lain tidak diperkirakan."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    o.post(f"/api/tagihan/buat?periode={per}")
    tg = o.get(f"/api/tagihan?periode={per}").json()["tagihan"]
    o.post(f"/api/tagihan/{tg[0]['id']}/lunas")
    r = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    e = r["estimasi"]
    belum = sum(t["jumlah"] for t in tg[1:])
    assert e["tagihan_belum"] == belum and e["pendapatan"] == r["pendapatan"] + round(belum * e["tingkat_bayar_persen"] / 100)
    assert e["pendapatan_maks"] == r["pendapatan"] + belum and e["beban"] >= r["beban"]
    assert e["laba"] == e["pendapatan"] - e["beban"] and e["laba_maks"] >= e["laba"]
    lalu = main._geser_periode(per, -1)
    assert o.get(f"/api/keuangan/ringkasan?periode={lalu}").json()["estimasi"] is None


def test_kesehatan_keuangan(siap):
    """Kesehatan finansial: kebutuhan kas aman = N bulan beban operasional + kewajiban 30 hari (utang jatuh tempo +
    komisi belum dibayar). Status sehat/waspada/bahaya dari kas sekarang; daya tahan = (kas - kewajiban) / beban."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    main.CONFIG["KAS_CADANGAN_BULAN"] = 3
    o.post(f"/api/tagihan/buat?periode={per}")
    for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]:
        o.post(f"/api/tagihan/{t['id']}/lunas")
    kat = o.get("/api/keuangan/kategori").json()["kategori"]
    kel = next(x for x in kat if x["jenis"] == "keluar" and x["pengaruh_laba"] and not x.get("khusus"))
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel["id"],
                                                    "jumlah": 100000}).status_code == 200
    tempo = (datetime.now() + timedelta(days=10)).strftime("%Y-%m-%d")
    assert k.post("/api/keuangan/utang", json={"tanggal": hari, "pemasok": "Toko A", "jumlah": 200000, "kategori_id": kel["id"],
                                                "jatuh_tempo": tempo}).status_code == 200
    h = o.get("/api/keuangan/kesehatan").json()
    assert m.get("/api/keuangan/kesehatan").status_code == 403
    assert h["utang_30"] == 200000 and h["kewajiban_30"] == h["utang_30"] + h["komisi_belum_dibayar"]
    assert h["kebutuhan"] == 3 * h["beban_bulanan"] + h["kewajiban_30"] and h["minimum"] == h["beban_bulanan"] + h["kewajiban_30"]
    harap = "sehat" if h["kas"] >= h["kebutuhan"] else ("waspada" if h["kas"] >= h["minimum"] else "bahaya")
    assert h["status"] == harap and h["kurang"] == max(0, h["kebutuhan"] - h["kas"])
    assert h["daya_tahan_bulan"] == round((h["kas"] - h["kewajiban_30"]) / h["beban_bulanan"], 1)
    assert any("jatuh tempo 30 hari" in x for x in h["saran"])


def test_pembelian_material_masuk_stok(siap):
    """Beli material (tunai/kredit) dengan pilihan barang warehouse: stok langsung bertambah, harga beli per satuan jadi
    harga barang terbaru. Batal transaksi = stok kembali (ditolak bila sudah terpakai). Transaksi lama tidak tersentuh."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    kat = o.get("/api/keuangan/kategori").json()["kategori"]
    kel = next(x for x in kat if x["jenis"] == "keluar" and x["pengaruh_laba"] and not x.get("khusus"))
    msk = next(x for x in kat if x["jenis"] == "masuk" and not x.get("khusus"))
    bid = o.post("/api/gudang/barang", json={"nama": "Dropcore", "satuan": "meter", "stok_awal": 100, "harga": 1000}).json()["id"]
    stok = lambda: next(b for b in o.get("/api/gudang").json()["barang"] if b["id"] == bid)
    # transaksi lama (tanpa barang) tetap seperti biasa, stok tidak berubah
    lama = k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel["id"], "jumlah": 50000,
                                                   "qty": 50, "satuan": "meter"}).json()
    assert lama["stok"] is None and stok()["stok"] == 100
    # syarat: pengeluaran + banyaknya wajib
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel["id"], "jumlah": 1000,
                                                   "barang_id": bid}).status_code == 400
    assert k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "kategori_id": msk["id"], "jumlah": 1000,
                                                   "qty": 1, "barang_id": bid}).status_code == 400
    # tunai: 200 meter Rp 260.000 → stok 300, harga 1.300
    r = k.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel["id"], "jumlah": 260000,
                                                "qty": 200, "satuan": "meter", "barang_id": bid})
    assert r.status_code == 200, r.text
    tid = r.json()["id"]
    assert r.json()["stok"]["stok"] == 300 and stok()["stok"] == 300 and stok()["harga"] == 1300
    mut = next(x for x in o.get("/api/gudang").json()["mutasi"] if x.get("transaksi_id") == tid)
    assert mut["jenis"] == "masuk" and mut["harga_satuan"] == 1300 and r.json()["nomor"] in mut["keterangan"]
    trx = next(t for t in o.get(f"/api/keuangan/transaksi?periode={hari[:7]}").json()["transaksi"] if t["id"] == tid)
    assert trx["barang_id"] == bid
    # catatan warehouse dari pembelian tidak bisa dibatalkan dari Warehouse
    assert o.post(f"/api/gudang/mutasi/{mut['id']}/batal", json={"alasan": "salah"}).status_code == 409
    # ubah: jumlah boleh (harga beli ikut), banyaknya tidak
    dasar = {"tanggal": hari, "jenis": "keluar", "kategori_id": kel["id"], "satuan": "meter", "barang_id": bid}
    assert o.put(f"/api/keuangan/transaksi/{tid}", json={**dasar, "jumlah": 260000, "qty": 150}).status_code == 400
    assert o.put(f"/api/keuangan/transaksi/{tid}", json={**dasar, "jumlah": 240000, "qty": 200}).status_code == 200
    mut = next(x for x in o.get("/api/gudang").json()["mutasi"] if x.get("transaksi_id") == tid)
    assert mut["harga_satuan"] == 1200
    # transaksi lama tidak bisa "dimasukkan" lewat ubah
    assert o.put(f"/api/keuangan/transaksi/{lama['id']}", json={**dasar, "jumlah": 50000, "qty": 50}).status_code == 400
    # kredit (barang lain) → stok bertambah, harga = pokok / qty
    bid2 = o.post("/api/gudang/barang", json={"nama": "Patchcord", "satuan": "pcs", "stok_awal": 0}).json()["id"]
    u = o.post("/api/keuangan/utang", json={"tanggal": hari, "pemasok": "Toko Fiber", "jumlah": 150000, "kategori_id": kel["id"],
                                            "qty": 10, "satuan": "pcs", "barang_id": bid2})
    assert u.status_code == 200, u.text
    assert u.json()["stok"]["stok"] == 10
    b2 = next(b for b in o.get("/api/gudang").json()["barang"] if b["id"] == bid2)
    assert b2["stok"] == 10 and b2["harga"] == 15000
    # batal kredit → stok kembali 0
    assert o.post(f"/api/keuangan/utang/{u.json()['id']}/batal", json={"alasan": "salah input"}).status_code == 200
    assert next(b for b in o.get("/api/gudang").json()["barang"] if b["id"] == bid2)["stok"] == 0
    # stok sudah terpakai → batal pembelian ditolak, stok & kas aman
    assert o.post("/api/gudang/pakai", json={"username": "server", "item": [{"barang_id": bid, "jumlah": 250}]}).status_code == 200
    batal = o.post(f"/api/keuangan/transaksi/{tid}/batal", json={"alasan": "salah input"})
    assert batal.status_code == 409 and "terpakai" in batal.json()["detail"]
    assert stok()["stok"] == 50


def test_mitra_pelanggan_baru_tetap_tampil(siap):
    """Pelanggan yang dipasang bulan ini tetap tampil di daftar mitra (jumlah cocok dengan MikroTik), ditandai baru
    dan komisinya mulai bulan depan; jumlah komisi bulan ini tidak berubah."""
    main, o, k, m = siap
    per = datetime.now().strftime("%Y-%m")
    sebelum = o.get(f"/api/mitra/pelanggan?periode={per}").json()
    assert o.post("/api/data-pelanggan", json={"username": "baru1", "nama": "Pelanggan Baru", "paket_id": 1, "koneksi": "ap",
                                               "tgl_pasang": f"{per}-01", "tagih_bulan_ini": False}).status_code == 200
    d = o.get(f"/api/mitra/pelanggan?periode={per}").json()
    p = next(x for x in d["pelanggan"] if x["username"] == "baru1")
    assert p["baru"] is True and p["komisi_mulai"] == main._geser_periode(per, 1)
    assert len(d["pelanggan"]) == len(sebelum["pelanggan"]) + 1
    assert d["insentif"]["total"] == sebelum["insentif"]["total"]


def test_paket_dibetulkan_tagihan_ikut(siap):
    """Salah paket & tagihan terlanjur dibuat: saat paket (atau diskon) dibetulkan, tagihan BELUM BAYAR dihitung
    ulang. Tagihan lunas dan jumlah yang diubah manual tidak disentuh (dilaporkan untuk dicek)."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    lalu = main._geser_periode(ini, -1)
    for per in (lalu, ini):
        o.post(f"/api/tagihan/buat?periode={per}")
    tg = lambda u, p: next(x for x in o.get(f"/api/tagihan?periode={p}").json()["tagihan"] if x["username"] == u)
    u = tg("ani", ini)["username"]
    p = next(x for x in o.get("/api/data-pelanggan").json()["pelanggan"] if x["username"] == u)
    harga = {1: 150000, 2: 200000}
    asal, benar = p["paket_id"], 3 - p["paket_id"]
    assert tg(u, ini)["jumlah"] == harga[asal]
    o.post(f"/api/tagihan/{tg(u, lalu)['id']}/lunas")                   # bulan lalu sudah lunas: tidak boleh berubah
    dasar = {"nama": p["nama"], "gratis": False, "status": "aktif", "atur_secret": False}
    r = k.put(f"/api/data-pelanggan/{u}", json={**dasar, "paket_id": benar})
    assert r.status_code == 200, r.text
    assert r.json()["tagihan_disesuaikan"] == [{"periode": ini, "lama": harga[asal], "baru": harga[benar]}]
    assert tg(u, ini)["jumlah"] == harga[benar] and "disesuaikan" in tg(u, ini)["catatan"]
    assert tg(u, lalu)["jumlah"] == harga[asal] and tg(u, lalu)["status"] == "lunas"
    # diskon ikut dihitung
    assert k.put(f"/api/data-pelanggan/{u}", json={**dasar, "paket_id": benar, "diskon": 20000}).json()["tagihan_disesuaikan"][0]["baru"] == harga[benar] - 20000
    # jumlah yang diubah manual tidak ditimpa
    k.post(f"/api/tagihan/{tg(u, ini)['id']}/jumlah", json={"jumlah": 99000, "alasan": "kesepakatan khusus"})
    r = k.put(f"/api/data-pelanggan/{u}", json={**dasar, "paket_id": asal, "diskon": 0}).json()
    assert r["tagihan_disesuaikan"] == [] and r["tagihan_dilewati"][0]["periode"] == ini and tg(u, ini)["jumlah"] == 99000
    # ubah kontak saja: tagihan tidak disentuh
    assert k.put(f"/api/data-pelanggan/{u}", json={**dasar, "paket_id": asal, "diskon": 0, "alamat": "Rt 2"}).json()["tagihan_dilewati"] == []


def test_laporan_bandwidth_wan(siap):
    """Laporan bandwidth negosiasi: counter jalur ke OLT tiap 5 menit -> rata-rata Mbps per 5 menit (tx router = unduh
    pelanggan); laporan bulan: rata & P95 jam padat, puncak + waktunya, kuota, per hari; ekspor Excel; owner saja.
    Counter mundur (restart) dilewati."""
    main, o, k, m = siap
    import indeso.bandwidth as bw
    main.CONFIG.update(BW_IF="SFP OLT", BW_JAM_PADAT="19-23")
    counter = {"rx": 0, "tx": 0}                  # rx = unduh pelanggan, tx = unggah pelanggan
    bw._deteksi.update(iface=[], pada=0.0)

    class Pool:
        def get_api(self):
            class Res:
                def get(self, name=None, **kw):     # di jalur ke OLT, tx router = unduh pelanggan
                    return [{"name": "SFP OLT", "rx-byte": str(counter["tx"]), "tx-byte": str(counter["rx"])}] if name == "SFP OLT" else []

            class Api:
                def get_resource(self, path):
                    return Res()
            return Api()

        def disconnect(self):
            pass
    main._mikrotik_pool = lambda lokasi=1: Pool()
    bw._terakhir.clear()
    per = datetime.now().strftime("%Y-%m")
    hari = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    mono = 1000.0
    assert bw.ukur_bw(hari, mono) is None                         # pembacaan pertama = patokan
    # 10 Mbps di luar jam padat, 40 Mbps di jam padat (19-23), satu spike 300 Mbps
    for i in range(1, 24 * 12):
        t = hari + timedelta(minutes=5 * i)
        mulai = t - timedelta(minutes=5)                          # baris dicatat pada AWAL jeda 5 menit
        mbps = 40 if 19 <= mulai.hour < 23 else 10
        if mulai.hour == 20 and mulai.minute == 0:
            mbps = 300
        counter["rx"] += int(mbps * 1e6 / 8 * 300)
        counter["tx"] += int(2 * 1e6 / 8 * 300)
        mono += 300
        b = bw.ukur_bw(t, mono)
        assert b and abs(b["unduh_mbps"] - mbps) < 0.01 and b["ts"] == mulai.isoformat(timespec="seconds")
    # counter mundur (MikroTik restart): dilewati, bukan angka negatif
    counter["rx"] = 5
    assert bw.ukur_bw(hari + timedelta(days=1, minutes=1), mono + 300) is None
    assert k.get(f"/api/bandwidth?periode={per}").status_code == 403
    d = o.get(f"/api/bandwidth?periode={per}").json()
    r = d["ringkas"]
    assert d["jam_padat"] == [19, 20, 21, 22]
    assert r["p95_padat"] == 40 and r["puncak"] == 300 and r["puncak_waktu"].endswith("20:00:00")
    assert 40 < r["rata_padat"] < 46 and r["p95_24jam"] == 40 and r["rata_24jam"] < 20
    assert r["kuota_unduh_gb"] > 0 and d["harian"][0]["puncak"] == 300 and d["harian"][0]["puncak_jam"] == "20:00"
    x = o.get(f"/api/bandwidth/ekspor?periode={per}")
    assert x.status_code == 200 and x.content[:2] == b"PK"
    assert o.get("/api/bandwidth?periode=2026-13").status_code == 400
    assert d["status"]["ok"] is True
    # P95 nearest-rank: 20 sampel -> nilai ke-19 (spike tertinggi dibuang), bukan nilai maksimum
    assert bw._p95(list(range(1, 21))) == 19 and bw._p95([5]) == 5
    # interface WAN salah: status jelas, tidak ada baris tersimpan
    main.CONFIG["BW_IF"] = "ether9"
    assert bw.ukur_bw(hari + timedelta(days=1, minutes=6), mono + 600) is None
    assert o.get(f"/api/bandwidth?periode={per}").json()["status"] == {**bw._status, "ok": False}
    assert "ether9" in bw._status["pesan"]
    # Otomatis: interface server PPPoE yang hidup (jalur pelanggan), WAN mana pun yang dipakai
    main.CONFIG.update(BW_IF="", UPSTREAM_TRAFIK_IF="")
    server = {"/interface/pppoe-server/server": [{"interface": "SFP OLT"}, {"interface": "VLAN220-METRO"},
                                                 {"interface": "SFP OLT"}, {"interface": "ether9", "disabled": "true"}]}

    class ApiServer:
        def get_resource(self, path):
            class R:
                def get(self_, **kw):
                    return [dict(x) for x in server.get(path, [])]
            return R()
    assert bw._iface_ukur(ApiServer()) == ["SFP OLT", "VLAN220-METRO"]
    # Failover Metro/MyRep (RouterOS 7): WAN utama = default route aktif di tabel main, BUKAN route tabel via-myrep
    # yang selalu aktif; laporan bandwidth menjumlah semua WAN (aktif + cadangan, gateway IP dicocokkan ke subnet).
    data = {"/ip/route": [
                {"dst-address": "0.0.0.0/0", "gateway": "9.9.9.9", "disabled": "true", "distance": "1",
                 "comment": "FAILOVER utama Linkbit"},                       # route lama nonaktif, tanpa kolom active
                {"dst-address": "0.0.0.0/0", "gateway": "192.168.18.1%WAN MYREP ETH4", "active": "true",
                 "routing-table": "via-myrep"},
                {"dst-address": "0.0.0.0/0", "gateway": "192.168.18.1", "active": "false", "routing-table": "main"},
                {"dst-address": "0.0.0.0/0", "gateway": "172.16.36.1", "immediate-gw": "172.16.36.1%WAN METRO SFP",
                 "active": "true", "routing-table": "main"},
                {"dst-address": "198.41.0.4/32", "gateway": "172.16.36.1", "active": "true"}],
            "/ip/address": [{"address": "192.168.18.5/24", "interface": "WAN MYREP ETH4"},
                            {"address": "172.16.36.243/24", "interface": "WAN METRO SFP"}],
            "/ip/dhcp-client": [{"interface": "WAN METRO SFP"}, {"interface": "WAN MYREP ETH4", "add-default-route": "no"}]}

    class Api7:
        def get_resource(self, path):
            class R:
                def get(self_, **kw):
                    return [dict(x) for x in data.get(path, [])]
            return R()
    assert main._deteksi_wan(Api7()) == ("WAN METRO SFP", "172.16.36.1")
    # MikroTik yang tidak mengirim kolom "active" sama sekali: route hidup dengan distance terkecil (bukan yang disabled)
    simpan = data["/ip/route"]
    data["/ip/route"] = [{k: v for k, v in r.items() if k != "active"} for r in simpan]
    data["/ip/route"][3].update(distance="3", dynamic="true")
    data["/ip/route"][2].update(distance="4")
    assert main._deteksi_wan(Api7()) == ("WAN METRO SFP", "172.16.36.1")
    data["/ip/route"] = simpan
    assert main._semua_wan(Api7()) == ["WAN METRO SFP", "WAN MYREP ETH4"]


def test_bandwidth_dua_wan_dan_kuota_pelanggan(siap):
    """Pengukuran di jalur ke OLT: beberapa interface dijumlah dengan porsi tiap interface; interface WAN otomatis
    dibaca dengan arah terbalik; sumber data campuran dalam sebulan ditandai. Pemakaian pelanggan dari counter
    interface PPPoE: rata-rata 5 menit yang sebenarnya (bukan sampel 1 detik) dan kuota GB; sesi yang tersambung ulang
    tidak menghasilkan angka palsu."""
    main, o, k, m = siap
    import indeso.bandwidth as bw
    main.CONFIG.update(BW_IF="SFP OLT,VLAN220-METRO", BW_JAM_PADAT="19-23")
    bw._deteksi.update(iface=["WAN METRO SFP"], pada=time.monotonic())      # WAN hasil deteksi (disimpan 1 jam)
    c = {"SFP OLT": [0, 0], "VLAN220-METRO": [0, 0], "WAN METRO SFP": [0, 0]}   # [rx-byte, tx-byte] router

    class Pool:
        def get_api(self):
            class Res:
                def get(self, name=None, **kw):
                    return [{"name": name, "rx-byte": str(c[name][0]), "tx-byte": str(c[name][1])}] if name in c else []

            class Api:
                def get_resource(self, path):
                    return Res()
            return Api()

        def disconnect(self):
            pass
    main._mikrotik_pool = lambda lokasi=1: Pool()
    bw._terakhir.clear()
    per = datetime.now().strftime("%Y-%m")
    hari = datetime.now().replace(day=1, hour=20, minute=0, second=0, microsecond=0)
    assert bw.ukur_bw(hari, 1000.0) is None
    # unduh pelanggan = tx router: 30 Mbps lewat SFP OLT, 20 Mbps lewat VLAN220; unggah (rx) 5 Mbps tidak tertukar
    c["SFP OLT"][1] += 30 * 300 * 1_000_000 // 8
    c["SFP OLT"][0] += 5 * 300 * 1_000_000 // 8
    c["VLAN220-METRO"][1] += 20 * 300 * 1_000_000 // 8
    b = bw.ukur_bw(hari + timedelta(minutes=5), 1300.0)
    assert b["unduh_mbps"] == 50.0 and b["unggah_mbps"] == 5.0 and b["iface"] == "SFP OLT,VLAN220-METRO"
    lap = o.get(f"/api/bandwidth?periode={per}").json()
    w = {x["iface"]: x for x in lap["per_wan"]}
    assert w["SFP OLT"]["kuota_unduh_gb"] == 1.1 and w["VLAN220-METRO"]["kuota_unduh_gb"] == 0.8
    assert w["SFP OLT"]["porsi_persen"] == 60 and lap["ringkas"]["kuota_unduh_gb"] == 1.9
    assert "jalur ke OLT" not in lap["wan"] and lap["sumber"][0]["iface"] == "SFP OLT,VLAN220-METRO"
    assert o.get(f"/api/bandwidth/ekspor?periode={per}").status_code == 200
    # Interface WAN dibaca dengan arah WAN (rx = unduh); bulan berisi dua sumber -> dua baris sumber
    main.CONFIG["BW_IF"] = "WAN METRO SFP"
    bw._terakhir.clear()
    assert bw.ukur_bw(hari + timedelta(minutes=10), 1600.0) is None
    c["WAN METRO SFP"][0] += 40 * 300 * 1_000_000 // 8
    assert bw.ukur_bw(hari + timedelta(minutes=15), 1900.0)["unduh_mbps"] == 40.0
    assert [x["iface"] for x in o.get(f"/api/bandwidth?periode={per}").json()["sumber"]] == \
        ["SFP OLT,VLAN220-METRO", "WAN METRO SFP"]

    # Pelanggan: counter <pppoe-NAMA>; tx router = unduh pelanggan
    main._ctr_pppoe.clear()
    rows = lambda budi_tx, ani_tx: [{"name": "<pppoe-budi>", "rx-byte": "0", "tx-byte": str(budi_tx)},
                                    {"name": "<pppoe-ani>", "rx-byte": "0", "tx-byte": str(ani_tx)}]
    assert main._hitung_counter_pppoe(1, rows(0, 0), {"budi": 3600, "ani": 3600}, 0.0) == ({}, [])
    rata, vol = main._hitung_counter_pppoe(1, rows(10 * 300 * 1_000_000 // 8, 5_000_000_000),
                                           {"budi": 3900, "ani": 100}, 300.0)
    assert rata == {"budi": (10.0, 0.0)}                    # ani tersambung ulang (uptime < jeda): dilewati
    assert vol == [("budi", 375.0, 0.0)]
    main._simpan_kuota(vol)
    main._simpan_kuota(vol)
    t = main._tren_optik("budi")
    assert t["kuota_24jam_gb"] == 0.75 and t["kuota_30hari_gb"] == 0.8
    # sesi hilang -> patokan dibuang
    main._hitung_counter_pppoe(1, rows(0, 0)[:1], {"budi": 4200}, 600.0)
    assert (1, "ani") not in main._ctr_pppoe


def test_bandwidth_pengaman_data_tagihan(siap):
    """Data tagihan tidak boleh diam-diam salah: interface tidak hidup, unduh 0 terus 30 menit, dan unggah > unduh 1 jam
    dikabarkan ke Telegram sekali per kejadian; interface tanpa counter byte tidak dicatat sebagai 0."""
    main, o, k, m = siap
    import indeso.bandwidth as bw
    main.CONFIG.update(BW_IF="SFP OLT")
    bw._deteksi.update(iface=[], pada=time.monotonic())
    bw._jaga.update(nol=0, terbalik=0, kabar=set())
    row = {"name": "SFP OLT", "rx-byte": "0", "tx-byte": "0", "running": "false"}

    class Pool:
        def get_api(self):
            class Res:
                def get(self, name=None, **kw):
                    return [dict(row)] if name == "SFP OLT" else []

            class Api:
                def get_resource(self, path):
                    return Res()
            return Api()

        def disconnect(self):
            pass
    main._mikrotik_pool = lambda lokasi=1: Pool()
    bw._terakhir.clear()
    kabar = []
    main.send_telegram_message = lambda teks, senyap=False: kabar.append(teks)
    t0, m0 = datetime(2027, 1, 5, 10, 0), 1000.0
    ukur = lambda i: bw.ukur_bw(t0 + timedelta(minutes=5 * i), m0 + 300 * i)
    assert ukur(0) is None
    for i in range(1, 7):
        assert ukur(i)["unduh_mbps"] == 0
    assert len(kabar) == 2 and "tidak hidup" in kabar[0] and "0 Mbps selama 30 menit" in kabar[1]
    assert ukur(7) and len(kabar) == 2                        # sekali per kejadian
    # hidup lagi & ada trafik, tapi arah tertukar (unggah > unduh) selama 1 jam
    row["running"] = "true"
    for i in range(8, 21):
        row["rx-byte"] = str(int(row["rx-byte"]) + 50 * 300 * 1_000_000 // 8)     # rx router = unggah pelanggan
        row["tx-byte"] = str(int(row["tx-byte"]) + 5 * 300 * 1_000_000 // 8)
        ukur(i)
    assert len(kabar) == 3 and "tertukar" in kabar[2]
    # counter tidak ada: tidak dicatat sebagai 0
    del row["rx-byte"]
    assert ukur(21) is None and "counter" in bw._status["pesan"]


def test_redeem_komisi_mitra(siap):
    """Mitra mencairkan komisi sesuai kebutuhan: tidak boleh melebihi saldo (dikurangi yang masih menunggu), satu
    permintaan menunggu sekaligus, owner menyetujui (tercatat sebagai pembayaran komisi, bulan terlama dulu) atau
    menolak dengan alasan; Telegram owner dikabari."""
    main, o, k, m = siap
    ini = datetime.now().strftime("%Y-%m")
    lalu = main._geser_periode(ini, -1)
    tarif = main.CONFIG["MITRA_INSENTIF_PER_PELANGGAN"]
    for per in (lalu, ini):
        o.post(f"/api/tagihan/buat?periode={per}")
        for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]:
            o.post(f"/api/tagihan/{t['id']}/lunas", json={"tanggal": f"{per}-01" if per == lalu else datetime.now().strftime("%Y-%m-%d")})
    rek = {b["periode"]: b for b in o.get(f"/api/keuangan/insentif?sampai={ini}").json()["rekap"]}
    saldo_harap = rek[lalu]["terhitung"] + rek[ini]["terhitung"]
    assert saldo_harap > 0
    d = m.get("/api/mitra/redeem").json()
    assert d["saldo"] == saldo_harap and d["tersedia"] == saldo_harap and d["riwayat"] == []
    # melebihi saldo ditolak; admin/owner tidak bisa mengajukan atas nama mitra
    assert m.post("/api/mitra/redeem", json={"jumlah": saldo_harap + 1}).status_code == 400
    assert m.post("/api/mitra/redeem", json={"jumlah": 0}).status_code == 400
    assert o.post("/api/mitra/redeem", json={"jumlah": 1000}).status_code == 403
    main._terkirim.clear()
    minta = rek[lalu]["terhitung"] + tarif                      # menghabiskan bulan lalu + sebagian bulan ini
    r = m.post("/api/mitra/redeem", json={"jumlah": minta, "catatan": "transfer ke BRI"})
    assert r.status_code == 200, r.text
    rid = r.json()["id"]
    assert any("Permintaan pencairan komisi" in x["data"].get("text", "") for x in main._terkirim)
    assert m.get("/api/mitra/redeem").json()["tersedia"] == saldo_harap - minta
    assert m.post("/api/mitra/redeem", json={"jumlah": 1}).status_code == 409          # masih ada yang menunggu
    # admin bisa melihat, tapi hanya owner yang memproses
    assert k.get("/api/keuangan/redeem").json()["menunggu"] == 1
    assert k.post(f"/api/keuangan/redeem/{rid}/setujui", json={}).status_code == 403
    r = o.post(f"/api/keuangan/redeem/{rid}/setujui", json={"metode": "transfer"})
    assert r.status_code == 200, r.text
    assert len(r.json()["transaksi_ids"]) == 2
    rek = {b["periode"]: b for b in o.get(f"/api/keuangan/insentif?sampai={ini}").json()["rekap"]}
    assert rek[lalu]["sisa"] == 0 and rek[ini]["dibayar"] == tarif                 # bulan terlama dulu
    assert o.post(f"/api/keuangan/redeem/{rid}/setujui", json={}).status_code == 409   # tidak dobel
    d = m.get("/api/mitra/redeem").json()
    assert d["saldo"] == saldo_harap - minta and d["riwayat"][0]["status"] == "disetujui"
    # tolak: wajib alasan, saldo tidak berubah
    rid2 = m.post("/api/mitra/redeem", json={"jumlah": 1000}).json()["id"]
    assert o.post(f"/api/keuangan/redeem/{rid2}/tolak", json={"alasan": ""}).status_code == 400
    assert o.post(f"/api/keuangan/redeem/{rid2}/tolak", json={"alasan": "dana belum siap"}).status_code == 200
    d = m.get("/api/mitra/redeem").json()
    assert d["saldo"] == saldo_harap - minta and d["riwayat"][0]["alasan"] == "dana belum siap"
    # mitra membatalkan sendiri
    rid3 = m.post("/api/mitra/redeem", json={"jumlah": 1000}).json()["id"]
    assert m.post(f"/api/mitra/redeem/{rid3}/batal").status_code == 200
    assert o.post(f"/api/keuangan/redeem/{rid3}/setujui", json={}).status_code == 409


def test_biaya_pasang_masuk_kas_dan_piutang_kumulatif(siap):
    """Biaya pasang dari Pemasangan otomatis jadi kas masuk (pendapatan) di Keuangan, ikut batal bila pemasangan
    dibatalkan, dan bisa dimatikan (sudah dicatat manual). Piutang Ikhtisar Kumulatif tidak memuat tagihan bulan depan."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    bid = o.post("/api/gudang/barang", json={"nama": "Dropcore", "satuan": "meter", "stok_awal": 500, "harga": 1200}).json()["id"]
    sebelum = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    isi = {"username": "budi", "teknisi": "Arif", "biaya_pasang": 250000, "item": [{"barang_id": bid, "jumlah": 50}]}
    r = k.post("/api/pemasangan", json=isi).json()
    assert r["kas_nomor"]
    ring = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert ring["pendapatan_lain"] == sebelum["pendapatan_lain"] + 250000
    assert ring["saldo_akhir"] == sebelum["saldo_akhir"] + 250000
    trx = [t for t in o.get(f"/api/keuangan/transaksi?periode={per}").json()["transaksi"] if "Biaya pasang budi" in (t["keterangan"] or "")]
    assert len(trx) == 1 and trx[0]["jenis"] == "masuk" and trx[0]["lokasi"] is None
    # batal pemasangan: kas masuk ikut batal
    assert o.post(f"/api/pemasangan/{r['id']}/batal", json={"alasan": "salah input"}).status_code == 200
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["pendapatan_lain"] == sebelum["pendapatan_lain"]
    # sudah dicatat manual: tidak dicatat lagi
    r2 = k.post("/api/pemasangan", json=dict(isi, catat_kas=False)).json()
    assert r2["kas_nomor"] is None
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["pendapatan_lain"] == sebelum["pendapatan_lain"]
    # piutang kumulatif: tagihan bulan depan (dibuat lebih dulu) belum piutang
    o.post(f"/api/tagihan/buat?periode={per}")
    p_ini = o.get("/api/keuangan/keseluruhan").json()["piutang"]["total"]
    o.post(f"/api/tagihan/buat?periode={main._geser_periode(per, 1)}")
    assert o.get("/api/keuangan/keseluruhan").json()["piutang"]["total"] == p_ini


def test_pinjaman_wilayah(siap):
    """Admin wilayah (pemegang kas) mengajukan pinjaman ke Pusat: wajib keperluan, satu pengajuan menunggu, owner
    dikabari Telegram, owner menyetujui (tanggal cair) atau menolak dengan alasan. Pinjaman yang cair menjadi sisa
    pinjaman yang dikembalikan dari laba bulan berikutnya sebelum laba dibagi."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    per = datetime.now().strftime("%Y-%m")
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = per, 40
    assert k.post("/api/lokasi", json={"nama": "Wilayah 2"}).json()["kode"] == 2
    o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    w = TestClient(main.app)
    w.post("/api/login", json={"username": "dewi", "password": "wilayahpass1"})
    assert w.post("/api/wilayah/pinjaman", json={"jumlah": 500000, "alasan": "bayar bandwidth"}).status_code == 403  # belum pemegang kas
    assert o.put("/api/lokasi/2/pj-kas", json={"username": "dewi"}).status_code == 200
    assert w.post("/api/wilayah/pinjaman", json={"jumlah": 500000, "alasan": "x"}).status_code == 400
    assert w.post("/api/wilayah/pinjaman", json={"jumlah": 0, "alasan": "bayar bandwidth"}).status_code == 400
    main._terkirim.clear()
    r = w.post("/api/wilayah/pinjaman", json={"jumlah": 500000, "alasan": "bayar bandwidth bulan ini"})
    assert r.status_code == 200, r.text
    pid = r.json()["id"]
    assert any("Pengajuan pinjaman wilayah" in x["data"].get("text", "") for x in main._terkirim)
    assert w.post("/api/wilayah/pinjaman", json={"jumlah": 1000, "alasan": "lagi dong"}).status_code == 409
    pos = w.get("/api/wilayah/kas").json()["posisi"]
    assert pos["pinjaman"][0]["status"] == "menunggu" and pos["bagi_hasil"]["hutang_pinjaman"] == 0
    # admin Pusat tidak bisa memproses; owner menolak wajib alasan, lalu menyetujui pengajuan baru
    assert k.post(f"/api/kas-wilayah/pinjaman/{pid}/proses", json={"setujui": True}).status_code == 403
    assert o.post(f"/api/kas-wilayah/pinjaman/{pid}/proses", json={"setujui": False}).status_code == 400
    assert o.post(f"/api/kas-wilayah/pinjaman/{pid}/proses", json={"setujui": False, "catatan": "kas Pusat tipis"}).status_code == 200
    assert w.get("/api/wilayah/kas").json()["posisi"]["pinjaman"][0]["catatan"] == "kas Pusat tipis"
    pid2 = w.post("/api/wilayah/pinjaman", json={"jumlah": 300000, "alasan": "bayar bandwidth bulan ini"}).json()["id"]
    assert o.post(f"/api/kas-wilayah/pinjaman/{pid2}/proses", json={"setujui": True}).status_code == 200
    assert o.post(f"/api/kas-wilayah/pinjaman/{pid2}/proses", json={"setujui": True}).status_code == 409
    pos = w.get("/api/wilayah/kas").json()["posisi"]
    assert pos["bagi_hasil"]["hutang_pinjaman"] == 300000                 # dikembalikan mulai bulan depan
    assert {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}[2]["pinjaman"][0]["status"] == "disetujui"
    # pengaju bisa membatalkan pengajuan yang masih menunggu
    pid3 = w.post("/api/wilayah/pinjaman", json={"jumlah": 1000, "alasan": "beli konektor"}).json()["id"]
    assert w.post(f"/api/wilayah/pinjaman/{pid3}/batal").status_code == 200
    assert o.post(f"/api/kas-wilayah/pinjaman/{pid3}/proses", json={"setujui": True}).status_code == 409


def test_modal_wilayah_dan_aset_disusutkan(siap):
    """Wilayah dimodali bersama (admin 33%, Pusat 67%): setoran admin masuk kas Pusat sebagai setoran modal (bukan
    pendapatan, tidak ikut wajib setor wilayah), alokasi Pusat tanpa uang berpindah. Aset yang dibeli untuk wilayah
    tidak memotong laba wilayah sekaligus, tapi lewat penyusutan per bulan; hak admin = porsi x nilai buku aset."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = per, 40
    assert k.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    o.put("/api/lokasi/2/pj-kas", json={"username": "dewi"})
    wil = lambda: {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}[2]
    assert wil()["modal"] is None
    assert o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "admin", "jumlah": 1, "tanggal": hari}).status_code == 400
    assert k.put("/api/kas-wilayah/2/modal", json={"target": 3000000, "porsi_admin": 33}).status_code == 403
    assert o.put("/api/kas-wilayah/2/modal", json={"target": 3000000, "porsi_admin": 100}).status_code == 400
    assert o.put("/api/kas-wilayah/2/modal", json={"target": 3000000, "porsi_admin": 33}).status_code == 200
    r0 = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    w0 = wil()
    r = o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "admin", "jumlah": 990000, "tanggal": hari, "keterangan": "tunai"})
    assert r.status_code == 200 and r.json()["nomor"]
    assert o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "pusat", "jumlah": 500000, "tanggal": hari}).json()["nomor"] is None
    r1 = o.get(f"/api/keuangan/ringkasan?periode={per}").json()
    assert r1["saldo_akhir"] == r0["saldo_akhir"] + 990000 and r1["modal_masuk"] == r0["modal_masuk"] + 990000
    assert r1["pendapatan"] == r0["pendapatan"]                                   # bukan pendapatan
    md = wil()["modal"]
    assert md["target_admin"] == 990000 and md["target_pusat"] == 2010000
    assert md["setor_admin"] == 990000 and md["setor_pusat"] == 500000 and wil()["wajib_setor"] == w0["wajib_setor"]
    # aset dibeli Pusat untuk Dempel (dari modal): 960rb, umur 48 bulan -> laba Dempel hanya terpotong 20rb/bulan
    kat = {x["nama"]: x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"]}
    aset_kat = next(v for n, v in kat.items() if n.startswith("Aset: perangkat jaringan"))
    assert o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": aset_kat, "jumlah": 960000,
                                                   "beban_lokasi": 2, "keterangan": "OLT mini Dempel"}).status_code == 200
    b = wil()["bagi_hasil"]["bulan"][-1]
    assert b["beban_pusat"] == 0 and b["penyusutan_aset"] == 20000 and b["beban_pusat_total"] == 20000
    md = wil()["modal"]
    assert md["aset_harga"] == 960000 and md["aset_nilai_buku"] == 940000 and md["hak_admin_aset"] == round(940000 * 0.33)
    # admin wilayah melihat modalnya (lihat saja); batal setoran admin -> kas masuk ikut batal
    from fastapi.testclient import TestClient
    w = TestClient(main.app)
    w.post("/api/login", json={"username": "dewi", "password": "wilayahpass1"})
    assert w.get("/api/wilayah/kas").json()["posisi"]["modal"]["setor_admin"] == 990000
    mid = next(x["id"] for x in md["riwayat"] if x["pihak"] == "admin")
    assert o.post(f"/api/kas-wilayah/modal/{mid}/batal", json={"alasan": "salah jumlah"}).status_code == 200
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["modal_masuk"] == r0["modal_masuk"]
    assert wil()["modal"]["setor_admin"] == 0


def test_modal_wilayah_ubah_dan_top_up(siap):
    """Modal wilayah: total & porsi bisa diubah kapan saja (mis. modal ditambah), catatan setoran yang salah bisa dibetulkan
    (setoran admin ikut membetulkan kas masuknya di Keuangan), top up = catatan setoran berikutnya."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    assert k.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    o.put("/api/lokasi/2/pj-kas", json={"username": "dewi"})
    wil = lambda: {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}[2]["modal"]
    o.put("/api/kas-wilayah/2/modal", json={"target": 3000000, "porsi_admin": 33})
    r0 = o.get(f"/api/keuangan/ringkasan?periode={per}").json()["modal_masuk"]
    mid = o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "admin", "jumlah": 900000, "tanggal": hari}).json()["id"]
    # salah ketik 900rb -> seharusnya 990rb: dibetulkan, kas masuk di Keuangan ikut
    assert k.put(f"/api/kas-wilayah/modal/{mid}", json={"jumlah": 990000, "tanggal": hari}).status_code == 403
    assert o.put(f"/api/kas-wilayah/modal/{mid}", json={"jumlah": 990000, "tanggal": hari, "keterangan": "tunai"}).status_code == 200
    assert wil()["setor_admin"] == 990000
    assert o.get(f"/api/keuangan/ringkasan?periode={per}").json()["modal_masuk"] == r0 + 990000
    # top up dana Pusat bertahap
    for j in (500000, 700000):
        o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "pusat", "jumlah": j, "tanggal": hari})
    assert wil()["setor_pusat"] == 1200000
    # total modal ditambah jadi 4 juta (porsi tetap): target tiap pihak ikut berubah, setoran tidak berubah
    assert o.put("/api/kas-wilayah/2/modal", json={"target": 4000000, "porsi_admin": 33}).status_code == 200
    md = wil()
    assert md["target"] == 4000000 and md["target_admin"] == 1320000 and md["target_pusat"] == 2680000
    assert md["setor_admin"] == 990000 and md["terkumpul"] == 2190000
    # catatan yang sudah dibatalkan tidak bisa diubah
    o.post(f"/api/kas-wilayah/modal/{mid}/batal", json={"alasan": "uji"})
    assert o.put(f"/api/kas-wilayah/modal/{mid}", json={"jumlah": 1, "tanggal": hari}).status_code == 404


def test_wilayah_lihat_beban_dari_pusat(siap):
    """Pengeluaran yang dibayar Pusat lalu dibebankan ke wilayah (mis. Starlink) tampil di halaman admin wilayah,
    beserta total bulan ini; transaksi kas wilayah sendiri tetap terpisah. Wilayah lain tidak melihatnya."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    hari = datetime.now().strftime("%Y-%m-%d")
    assert k.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    assert k.post("/api/lokasi", json={"nama": "Soborejo"}).json()["kode"] == 3
    o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    o.post("/api/akun", json={"username": "sari", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 3})
    kel = next(x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"]
               if x["jenis"] == "keluar" and x["pengaruh_laba"] and not x.get("khusus"))
    assert o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel, "jumlah": 750000,
                                                   "beban_lokasi": 2, "keterangan": "Starlink Dempel"}).status_code == 200
    assert o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "keluar", "kategori_id": kel, "jumlah": 20000,
                                                   "lokasi": 2, "keterangan": "Bensin"}).status_code == 200
    w = TestClient(main.app); w.post("/api/login", json={"username": "dewi", "password": "wilayahpass1"})
    d = w.get("/api/wilayah/keuangan").json()
    assert [x["keterangan"] for x in d["beban_pusat"]] == ["Starlink Dempel"] and d["beban_pusat_bulan_ini"] == 750000
    assert [x["keterangan"] for x in d["transaksi"]] == ["Bensin"]
    s = TestClient(main.app); s.post("/api/login", json={"username": "sari", "password": "wilayahpass1"})
    assert s.get("/api/wilayah/keuangan").json()["beban_pusat"] == []


def test_kas_wilayah_terpisah_dari_pusat(siap):
    """Kas wilayah terpisah dari kas Pusat: modal wilayah (walau uangnya dipegang Pusat) milik kas wilayah; yang dibayar
    Pusat untuk wilayah memotong kas wilayah; kas wilayah minus saat tutup buku -> otomatis pinjaman ke Pusat, dikembalikan
    dari kas wilayah buku berikutnya; rugi dibawa dan ditutup dari laba berikutnya sebelum dibagi."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    lalu = main._geser_periode(per, -1)
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = lalu, 40
    with main.db() as conn:
        main._siapkan_kas_wilayah(conn)
        conn.execute("UPDATE pengaturan SET nilai = ? WHERE kunci = ?", (lalu, main._KUNCI_KAS_MULAI))
        conn.commit()
    for kode, nama, akun in ((2, "Dempel", "dewi"), (3, "Soborejo", "sari")):
        assert k.post("/api/lokasi", json={"nama": nama}).json()["kode"] == kode
        o.post("/api/akun", json={"username": akun, "password": "wilayahpass1", "peran": "wilayah", "lokasi": kode})
        assert o.put(f"/api/lokasi/{kode}/pj-kas", json={"username": akun}).status_code == 200
    kat = o.get("/api/keuangan/kategori").json()["kategori"]
    kel = next(x["id"] for x in kat if x["jenis"] == "keluar" and x["pengaruh_laba"] and not x.get("khusus"))
    mas = next(x["id"] for x in kat if x["nama"] == "Pendapatan jasa pemasangan")
    t1 = f"{lalu}-05"
    o.put("/api/kas-wilayah/2/modal", json={"target": 3000000, "porsi_admin": 33})
    assert o.post("/api/kas-wilayah/2/modal/setor", json={"pihak": "admin", "jumlah": 1000000, "tanggal": t1}).status_code == 200
    for lok, j in ((2, 408000), (3, 100000)):          # Starlink dibayar Pusat, dibebankan ke wilayah
        assert o.post("/api/keuangan/transaksi", json={"tanggal": t1, "jenis": "keluar", "kategori_id": kel, "jumlah": j,
                                                       "beban_lokasi": lok, "keterangan": "Starlink"}).status_code == 200
    wil = lambda: {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}
    w = wil()
    # W2: modal 1jt (dititipkan di Pusat) - Starlink 408rb = kas W2 592rb, tanpa pinjaman
    assert w[2]["kas"]["saldo"] == 592000 and w[2]["kas"]["di_pusat"] == 592000 and w[2]["kas"]["hutang"] == 0
    assert w[3]["kas"]["saldo"] == -100000
    # Ikhtisar: kas Pusat tidak memuat uang W2; kas W3 minus = piutang Pusat
    r = o.get(f"/api/keuangan/ringkasan?periode={lalu}").json()
    kt = r["kas_terpisah"]
    assert kt["kas_pusat"] == r["saldo_akhir"] - 592000 and kt["piutang_wilayah"] == 100000
    assert o.post(f"/api/keuangan/tutup-buku/{lalu}", json={}).status_code == 200
    w = wil()
    b2, b3 = w[2]["bagi_hasil"]["bulan"][0], w[3]["bagi_hasil"]["bulan"][0]
    assert b2["rugi"] and b2["bagian_admin"] == 0 and b2["kas_akhir"] == 592000 and b2["pinjaman_otomatis"] == 0
    assert b3["pinjaman_otomatis"] == 100000 and b3["kas_akhir"] == 0 and w[3]["bagi_hasil"]["hutang_pinjaman"] == 100000
    assert w[2]["wajib_setor"] == 0 and w[3]["wajib_setor"] == 0
    # Bulan ini: pemasukan W2 1jt, W3 300rb (dipegang admin). Rugi bulan lalu ditutup dulu sebelum laba dibagi.
    for lok, j in ((2, 1000000), (3, 300000)):
        assert o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "kategori_id": mas, "jumlah": j,
                                                       "lokasi": lok}).status_code == 200
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    w = wil()
    b2, b3 = w[2]["bagi_hasil"]["bulan"][-1], w[3]["bagi_hasil"]["bulan"][-1]
    assert b2["rugi_ditutup"] == 408000 and b2["laba_bersih"] == 592000 and b2["bagian_admin"] == round(592000 * 0.4)
    assert b2["kas_akhir"] == 1000000                     # modal utuh lagi: rugi Starlink tertutup laba
    assert w[2]["wajib_setor"] == 0                       # bagian Pusat diambil dari uang W2 yang dititipkan di Pusat
    assert w[2]["kas"]["di_pusat"] == 1000000 - (1000000 - round(592000 * 0.4))
    assert b3["rugi_ditutup"] == 100000 and b3["laba_bersih"] == 200000 and b3["pengembalian_pinjaman"] == 100000
    assert w[3]["bagi_hasil"]["hutang_pinjaman"] == 0 and b3["kas_akhir"] == 0
    assert w[3]["wajib_setor"] == 300000 - 80000           # bagian Pusat 120rb + pengembalian pinjaman 100rb
    assert o.get("/api/keuangan/keseluruhan").json()["neraca"]["seimbang"]


def test_pembayaran_pusat_vs_wilayah_dan_bayar_tunai_di_wilayah(siap):
    """Pendapatan tagihan selalu milik lokasi pelanggan; yang dicatat terpisah hanya siapa yang memegang uangnya.
    QRIS/transfer ke Pusat: masuk laba & kas wilayah (dititipkan di Pusat) tapi tidak menambah wajib setor admin.
    Admin wilayah pemegang kas bisa mencatat pembayaran tunai yang ia terima (Pusat dikabari) dan membatalkan salah
    catat hari itu; akun lain / lokasi lain tidak bisa."""
    main, o, k, m = siap
    from fastapi.testclient import TestClient
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = per, 40
    assert k.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    for akun in ("dewi", "tono"):
        o.post("/api/akun", json={"username": akun, "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    o.put("/api/lokasi/2/pj-kas", json={"username": "dewi"})
    for u in ("w2.a", "w2.b", "w2.c"):
        k.post("/api/data-pelanggan", json={"username": u, "nama": u.upper(), "paket_id": 1, "lokasi": 2, "tgl_pasang": f"{per}-01"})
    o.post(f"/api/tagihan/buat?periode={per}")
    tg = {t["username"]: t for t in o.get(f"/api/tagihan?periode={per}").json()["tagihan"]}
    j = tg["w2.a"]["jumlah"]
    pos = lambda: {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}[2]
    # Pusat menerima QRIS dari pelanggan W2: pendapatan W2, uang di Pusat
    assert o.post(f"/api/tagihan/{tg['w2.a']['id']}/lunas", json={"metode": "qris"}).status_code == 200
    p = pos()
    assert p["bagi_hasil"]["bulan"][-1]["pendapatan_tagihan"] == j and p["di_tangan"] == 0
    assert p["kas"]["saldo"] == j and p["kas"]["di_pusat"] == j and p["masuk_bulan_ini"] == j
    # data lama (lokasi_kas = 0) diperbaiki saat start: tetap pendapatan W2, uang di Pusat
    with main.db() as conn:
        conn.execute("UPDATE tagihan SET lokasi_kas = 0, uang_di = NULL WHERE id = ?", (tg["w2.a"]["id"],))
        conn.commit()
    main.init_billing_db()
    with main.db() as conn:
        r = conn.execute("SELECT lokasi_kas, uang_di FROM tagihan WHERE id = ?", (tg["w2.a"]["id"],)).fetchone()
    assert (r["lokasi_kas"], r["uang_di"]) == (2, "pusat")
    # Pusat mencatat tunai yang dititipkan admin: uang dipegang admin wilayah
    assert o.post(f"/api/tagihan/{tg['w2.b']['id']}/lunas", json={"metode": "transfer", "diterima": "wilayah"}).status_code == 200
    assert pos()["di_tangan"] == j
    assert o.post(f"/api/tagihan/{tg['w2.c']['id']}/lunas", json={"diterima": "x"}).status_code == 400
    # Admin wilayah pemegang kas mencatat tunai sendiri
    d = TestClient(main.app); d.post("/api/login", json={"username": "dewi", "password": "wilayahpass1"})
    t = TestClient(main.app); t.post("/api/login", json={"username": "tono", "password": "wilayahpass1"})
    assert d.get("/api/wilayah/data").json()["pemegang_kas"] and not t.get("/api/wilayah/data").json()["pemegang_kas"]
    info = d.get("/api/wilayah/pelanggan/w2.c/tagihan").json()
    assert [x["id"] for x in info["belum"]] == [tg["w2.c"]["id"]]
    assert t.post("/api/wilayah/tagihan/bayar", json={"tagihan_ids": [tg["w2.c"]["id"]]}).status_code == 403
    lain = next(x for x in tg.values() if x["username"] not in ("w2.a", "w2.b", "w2.c") and x["status"] == "belum")
    assert d.post("/api/wilayah/tagihan/bayar", json={"tagihan_ids": [lain["id"]]}).status_code == 404
    assert d.post("/api/wilayah/tagihan/bayar", json={"tagihan_ids": [tg["w2.c"]["id"]], "tanggal": "2000-01-01"}).status_code == 400
    main._terkirim.clear()
    r = d.post("/api/wilayah/tagihan/bayar", json={"tagihan_ids": [tg["w2.c"]["id"]]})
    assert r.status_code == 200 and r.json()["jumlah"] == j
    assert any("Bayar tunai di wilayah" in x["data"].get("text", "") for x in main._terkirim)
    assert d.post("/api/wilayah/tagihan/bayar", json={"tagihan_ids": [tg["w2.c"]["id"]]}).status_code == 409
    p = pos()
    assert p["di_tangan"] == 2 * j and p["bagi_hasil"]["bulan"][-1]["pendapatan_tagihan"] == 3 * j
    info = d.get("/api/wilayah/pelanggan/w2.c/tagihan").json()
    assert info["belum"] == [] and info["dicatat_hari_ini"][0]["id"] == tg["w2.c"]["id"]
    # salah catat: hanya pencatatnya, hari itu, dan hanya pembayaran tunai wilayah
    assert d.post(f"/api/wilayah/tagihan/{tg['w2.b']['id']}/batal-bayar", json={"alasan": "salah"}).status_code == 403
    assert d.post(f"/api/wilayah/tagihan/{tg['w2.c']['id']}/batal-bayar", json={"alasan": "salah pelanggan"}).status_code == 200
    assert pos()["di_tangan"] == j
    # setelah buku ditutup: wajib setor hanya dari uang yang dipegang admin
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    p = pos()
    b = p["bagi_hasil"]["bulan"][-1]
    assert b["laba_bersih"] == 2 * j and b["kas_akhir"] == 0
    assert p["wajib_setor"] == j - b["bagian_admin"]       # admin pegang 1 tagihan; bagian Pusat sebagian dari QRIS


def test_isolir_tahan_badai(siap):
    """Isolir yang gagal (MikroTik putus) dicoba lagi tiap siklus hari itu, tidak menunggu besok. Batas pengaman isolir
    massal mengikuti persentase pelanggan berbayar (min. ISOLIR_MAKS_SEKALI)."""
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-10")
    main.CONFIG["ISOLIR_MAKS_SEKALI"], main.CONFIG["ISOLIR_MAKS_PERSEN"] = 1, 30
    main._terkirim.clear()
    main.proses_isolir(datetime(2026, 10, 11, 9))                       # 3 menunggak > max(1, 30% x 3) -> ditahan
    assert any("Isolir ditahan" in x["data"].get("text", "") for x in main._terkirim)
    assert o.get("/api/isolir").json()["terisolir"] == []
    main.CONFIG["ISOLIR_MAKS_PERSEN"] = 100                             # batas = 3 -> jalan (hari berikutnya)
    main._mt.mati = True
    main.proses_isolir(datetime(2026, 10, 12, 9))
    assert o.get("/api/isolir").json()["terisolir"] == []
    with main.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM isolir_ulang WHERE tanggal = '2026-10-12'").fetchone()[0] == 3
    # budi bayar sebelum MikroTik pulih -> tidak ikut diisolir susulan
    tid = next(x["id"] for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"] if x["username"] == "budi")
    o.post(f"/api/tagihan/{tid}/lunas")
    main._mt.mati = False
    main._terkirim.clear()
    main.proses_isolir(datetime(2026, 10, 12, 9, 5))
    assert {x["username"] for x in o.get("/api/isolir").json()["terisolir"]} == {"ani", "dwi"}
    assert any("Isolir susulan berhasil" in x["data"].get("text", "") for x in main._terkirim)
    with main.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM isolir_ulang").fetchone()[0] == 0


def test_snapshot_tutup_buku_wilayah(siap):
    """Angka kas wilayah dibekukan saat tutup buku; bila kemudian berubah (buku dibuka & transaksi diubah), owner dan
    admin wilayah melihat peringatan beserta angka saat ditutup."""
    main, o, k, m = siap
    hari = datetime.now().strftime("%Y-%m-%d")
    per = hari[:7]
    main.CONFIG["BAGI_HASIL_MULAI"], main.CONFIG["BAGI_HASIL_ADMIN_PERSEN"] = per, 40
    assert k.post("/api/lokasi", json={"nama": "Dempel"}).json()["kode"] == 2
    o.post("/api/akun", json={"username": "dewi", "password": "wilayahpass1", "peran": "wilayah", "lokasi": 2})
    o.put("/api/lokasi/2/pj-kas", json={"username": "dewi"})
    mas = next(x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"] if x["nama"] == "Pendapatan jasa pemasangan")
    tid = o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "kategori_id": mas, "jumlah": 100000,
                                                  "lokasi": 2}).json()["id"]
    assert o.post(f"/api/keuangan/tutup-buku/{per}", json={}).status_code == 200
    with main.db() as conn:
        s = conn.execute("SELECT * FROM tutup_buku_wilayah WHERE periode = ? AND lokasi = 2", (per,)).fetchone()
    assert s["bagian_admin"] == 40000 and s["wajib_setor"] == 60000
    wil = lambda: {x["lokasi"]: x for x in o.get("/api/kas-wilayah").json()["wilayah"]}[2]
    assert wil()["berubah_sejak_tutup"] == []
    o.post(f"/api/keuangan/tutup-buku/{per}/buka", json={"alasan": "koreksi"})
    o.post(f"/api/keuangan/transaksi/{tid}/batal", json={"alasan": "salah catat"})
    beda = wil()["berubah_sejak_tutup"]
    assert beda == []                                                   # buku terbuka: belum dibandingkan
    o.post(f"/api/keuangan/tutup-buku/{per}", json={})                  # ditutup ulang -> snapshot baru
    assert wil()["berubah_sejak_tutup"] == []
    with main.db() as conn:                                              # snapshot lama vs angka sekarang
        conn.execute("UPDATE tutup_buku_wilayah SET bagian_admin = 40000 WHERE lokasi = 2")
        conn.commit()
    beda = wil()["berubah_sejak_tutup"]
    assert beda[0]["periode"] == per and beda[0]["saat_tutup"]["bagian_admin"] == 40000 and beda[0]["sekarang"]["bagian_admin"] == 0


def test_kepatuhan_isp(siap):
    """Menu Kepatuhan ISP (owner): pendapatan kotor + perkiraan BHP 0,5% & KPU 1,25%, kualitas layanan dari tiket &
    pantauan internet, checklist otomatis + manual, ekspor CSV."""
    main, o, k, m = siap
    sekarang = datetime.now()
    hari, per = sekarang.strftime("%Y-%m-%d"), sekarang.strftime("%Y-%m")
    assert k.get("/api/kepatuhan").status_code == 403 and m.get("/api/kepatuhan").status_code == 403
    mas = next(x["id"] for x in o.get("/api/keuangan/kategori").json()["kategori"] if x["nama"] == "Pendapatan jasa pemasangan")
    o.post("/api/keuangan/transaksi", json={"tanggal": hari, "jenis": "masuk", "kategori_id": mas, "jumlah": 1000000})
    assert "Tagihan / pembayaran" in o.get("/api/tiket").json()["kategori"]
    o.post("/api/tiket", json={"username": "budi", "kategori": "Internet mati"})
    o.post("/api/tiket", json={"username": "ani", "kategori": "Tagihan / pembayaran"})
    awal = (sekarang - timedelta(hours=30)).strftime("%Y-%m-%d %H:%M:%S")
    with main.db() as conn:
        conn.execute("UPDATE tiket SET dibuat_pada = ?, diambil_pada = ?, selesai_pada = ?, status = 'selesai' "
                     "WHERE kategori = 'Internet mati'",
                     (awal, (sekarang - timedelta(hours=29)).strftime("%Y-%m-%d %H:%M:%S"),
                      (sekarang - timedelta(hours=10)).strftime("%Y-%m-%d %H:%M:%S")))
        conn.commit()
    kemarin = (sekarang - timedelta(days=1)).strftime("%Y-%m-%d")
    with main.db("riwayat") as conn:                      # 4 sampel kemarin, 1 di antaranya semua tujuan putus
        for i, hilang in enumerate((0, 100, 0, 0)):
            for tujuan in ("8.8.8.8", "1.1.1.1"):
                conn.execute("INSERT INTO upstream_history (ts, jenis, tujuan, hilang_persen) VALUES (?,?,?,?)",
                             (f"{kemarin}T0{i}:00:00", "ping", tujuan, hilang if tujuan == "8.8.8.8" or hilang == 100 else 0))
        conn.commit()
    d = o.get("/api/kepatuhan").json()
    bln = {p["periode"]: p for p in d["pendapatan"]}[per]
    assert bln["kotor"] == 1000000 and bln["bhp"] == 5000 and bln["kpu"] == 12500
    q = {x["periode"]: x for x in d["qos"]}[per]
    assert q["gangguan"]["n"] == 1 and q["gangguan"]["persen_respon_tepat"] == 100 and q["gangguan"]["persen_selesai_tepat"] == 100
    assert q["keluhan_tagihan"]["n"] == 1 and q["keluhan_tagihan"]["terbuka"] == 1
    if kemarin[:7] == per:
        assert q["ketersediaan"]["persen"] == 75 and q["ketersediaan"]["hari_terpantau"] == 1
    # rekap harian tetap ada walau pantauan mentah dibuang (masa simpan 30 hari)
    with main.db("riwayat") as conn:
        conn.execute("DELETE FROM upstream_history")
        conn.commit()
    assert o.get("/api/kepatuhan").json()["qos"] == d["qos"]
    cek = {c["id"]: c for c in d["checklist"]}
    assert cek["tarif"]["ok"] and cek["kontak"]["otomatis"] and not cek["ulo"]["ok"]
    assert o.put("/api/kepatuhan/checklist", json={"id": "ngawur", "ok": True}).status_code == 400
    assert o.put("/api/kepatuhan/checklist", json={"id": "ulo", "ok": True, "catatan": "SKLO 12/2027"}).status_code == 200
    assert k.put("/api/kepatuhan/checklist", json={"id": "ulo", "ok": False}).status_code == 403
    d2 = o.get("/api/kepatuhan").json()
    ulo = {c["id"]: c for c in d2["checklist"]}["ulo"]
    assert ulo["ok"] and ulo["catatan"] == "SKLO 12/2027" and ulo["oleh"] == "owner"
    assert d2["siap"]["ok"] == d["siap"]["ok"] + 1
    csv_ = o.get("/api/kepatuhan/ekspor")
    assert csv_.status_code == 200 and "attachment" in csv_.headers["content-disposition"]
    assert f"{per};" in csv_.text and "TOTAL" in csv_.text
    assert o.get("/api/kepatuhan?tahun=1999").status_code == 400


def test_isolir_otomatis_per_lokasi(siap):
    main, o, k, m = siap
    o.post("/api/tagihan/buat?periode=2026-10")
    assert o.get("/api/lokasi").json()["lokasi"][0]["isolir_otomatis"] is True
    assert k.put("/api/lokasi/1/isolir-otomatis", json={"aktif": False}).status_code == 403
    assert o.put("/api/lokasi/1/isolir-otomatis", json={"aktif": False}).status_code == 200
    assert o.get("/api/lokasi").json()["lokasi"][0]["isolir_otomatis"] is False
    main.proses_isolir(datetime(2026, 10, 11, 9))
    assert o.get("/api/isolir").json()["terisolir"] == []
    # isolir manual tetap jalan
    assert o.post("/api/isolir/budi").status_code == 200
    assert o.put("/api/lokasi/1/isolir-otomatis", json={"aktif": True}).status_code == 200
    with main.db() as conn:
        assert {r["username"] for r in main._isolir_kandidat(conn, "2026-10-11")} == {"ani", "dwi"}


# ------------------------------------------------------------------
# WhatsApp admin INDESO (indeso/wa.py) dengan gateway GOWA tiruan
# ------------------------------------------------------------------

class FakeGowa:
    def __init__(self):
        self.terkirim = []
        self.masuk = True
        self.gagal = None

    def request(self, metode, url, json=None, params=None, auth=None, timeout=None, headers=None, **kw):
        jalur = url.split("://", 1)[1].split("/", 1)[1]
        assert auth == ("indeso", "sandi-gw") and headers["X-Device-Id"] == "indeso"
        if jalur == "app/status":
            return FakeResp(True, {"code": "SUCCESS", "results": {"is_connected": self.masuk, "is_logged_in": self.masuk,
                                                                  "jid": "6281100000000@s.whatsapp.net"}})
        if jalur == "user/check":
            return FakeResp(True, {"code": "SUCCESS", "results": {"is_on_whatsapp": params["phone"] != "6281999999999"}})
        if jalur == "send/chat-presence":
            return FakeResp(True, {"code": "SUCCESS"})
        if jalur == "send/message":
            if self.gagal:
                r = FakeResp(False, {"code": "ERROR", "message": self.gagal})
                return r
            self.terkirim.append((json["phone"], json["message"]))
            return FakeResp(True, {"code": "SUCCESS", "results": {"message_id": f"M{len(self.terkirim)}"}})
        raise AssertionError(jalur)


def _wa_siap(siap, monkeypatch):
    import hashlib
    import hmac
    import json as _json
    from indeso import wa
    main, o, k, m = siap
    monkeypatch.setenv("WA_GATEWAY_URL", "http://127.0.0.1:3000")
    monkeypatch.setenv("WA_GATEWAY_AUTH", "indeso:sandi-gw")
    monkeypatch.setenv("WA_WEBHOOK_SECRET", "rahasia-hook")
    gw = FakeGowa()
    monkeypatch.setattr(wa.requests, "request", gw.request)
    monkeypatch.setattr(wa.time, "sleep", lambda d: None)
    wa._skema_siap = False
    wa._status_cache.update(waktu=0.0, data=None)
    wa._berikut_otomatis = wa._berikut_balas = 0.0
    with main.db() as conn:
        for u, hp in (("budi", "0812-3456-7890"), ("ani", "+62 813 1111 2222"), ("dwi", "081999999999")):
            conn.execute("UPDATE pelanggan SET no_hp = ? WHERE username = ?", (hp, u))
        conn.commit()

    def kirim_hook(data, tanda=True, maju=None):
        isi = _json.dumps(data).encode()
        h = {"Content-Type": "application/json"}
        if tanda:
            h["X-Hub-Signature-256"] = "sha256=" + hmac.new(b"rahasia-hook", isi, hashlib.sha256).hexdigest()
        if maju:
            h["X-Forwarded-For"] = maju
        from fastapi.testclient import TestClient
        return TestClient(main.app).post("/api/wa/webhook", content=isi, headers=h)

    def pesan(no, teks, mid):
        return kirim_hook({"event": "message", "device_id": "6281100000000@s.whatsapp.net",
                           "payload": {"id": mid, "chat_id": f"{no}@s.whatsapp.net", "from": f"{no}@s.whatsapp.net",
                                       "from_name": "HP", "is_from_me": False, "body": teks}})

    def kosongkan():
        while True:
            wa._berikut_otomatis = wa._berikut_balas = 0.0
            if wa.kirim_satu() is None:
                return
    return wa, gw, kirim_hook, pesan, kosongkan


def test_wa_webhook_balas_otomatis_dan_lapor(siap, monkeypatch):
    main, o, k, m = siap
    wa, gw, kirim_hook, pesan, kosongkan = _wa_siap(siap, monkeypatch)
    data = {"event": "message", "payload": {"id": "X", "chat_id": "6281234567890@s.whatsapp.net", "body": "menu"}}
    assert kirim_hook(data, tanda=False).status_code == 401
    assert kirim_hook(data, maju="1.2.3.4").status_code == 403              # lewat nginx (publik) ditolak
    assert pesan("6281234567890", "MENU", "A1").status_code == 200
    assert pesan("6281234567890", "MENU", "A1").status_code == 200          # dikirim ulang gateway: diabaikan
    kosongkan()
    assert len(gw.terkirim) == 1 and gw.terkirim[0][0] == "6281234567890@s.whatsapp.net"
    assert "TAGIHAN" in gw.terkirim[0][1]
    o.post("/api/tagihan/buat?periode=2026-10")
    pesan("6281234567890", "tagihan", "A2")
    kosongkan()
    assert "Oktober 2026" in gw.terkirim[-1][1] and "Total" in gw.terkirim[-1][1]
    pesan("6281234567890", "LAPOR internet mati sejak pagi", "A3")
    kosongkan()
    t = o.get("/api/tiket").json()["tiket"]
    assert t[0]["username"] == "budi" and t[0]["kategori"] == "Internet mati" and t[0]["dibuat_oleh"] == "wa:6281234567890"
    assert f"#T{t[0]['id']}" in gw.terkirim[-1][1]
    pesan("6281234567890", "LAPOR masih mati", "A4")                        # tiket terbuka: jadi catatan, bukan tiket baru
    kosongkan()
    assert len(o.get("/api/tiket").json()["tiket"]) == 1 and "masih ditangani" in gw.terkirim[-1][1]
    # pesan bebas dari nomor tak dikenal: diteruskan ke Telegram + balasan "diterima" sekali saja
    main._terkirim.clear()
    pesan("6285700000000", "halo mau pasang baru", "B1")
    pesan("6285700000000", "di desa sebelah", "B2")
    kosongkan()
    assert sum("WA masuk" in x["data"].get("text", "") for x in main._terkirim) == 2
    assert sum(1 for t, _ in gw.terkirim if t.startswith("6285700000000")) == 1
    # kotak masuk admin + balasan admin dikirim cepat
    pc = k.get("/api/wa/percakapan").json()["percakapan"]
    assert {x["no"] for x in pc} == {"6281234567890", "6285700000000"}
    assert k.post("/api/wa/kirim", json={"tujuan": "6285700000000@s.whatsapp.net", "teks": "Siap, kami ke sana"}).json()["cepat"]
    kosongkan()
    assert gw.terkirim[-1] == ("6285700000000@s.whatsapp.net", "Siap, kami ke sana")
    isi = k.get("/api/wa/percakapan/isi", params={"tujuan": "6285700000000@s.whatsapp.net"}).json()["pesan"]
    assert [x["arah"] for x in isi][-1] == "keluar"
    # mitra tidak punya akses
    assert m.get("/api/wa/status").status_code == 403


def test_wa_kirim_otomatis_anti_blokir(siap, monkeypatch):
    main, o, k, m = siap
    wa, gw, kirim_hook, pesan, kosongkan = _wa_siap(siap, monkeypatch)
    assert k.put("/api/wa/setelan", json={"nilai": {"aktif": "ya"}}).status_code == 403
    assert o.put("/api/wa/setelan", json={"nilai": {"template_baru": "Tagihan {total}"}}).status_code == 400
    assert o.put("/api/wa/setelan", json={"nilai": {"batas_harian": "1000"}}).status_code == 400
    o.post("/api/tagihan/buat?periode=2026-10")                               # tagihan LAMA: tidak dikabari
    assert o.put("/api/wa/setelan", json={"nilai": {"aktif": "ya", "jam": "0-24"}}).status_code == 200
    pesan("6281234567890", "halo", "C1")                                     # budi pernah chat -> boleh dikirimi
    pesan("6281999999999", "halo", "C2")                                     # dwi chat, tapi nomornya "tidak di WA"
    kosongkan()
    gw.terkirim.clear()
    periode = datetime.now().strftime("%Y-%m")
    o.post(f"/api/tagihan/buat?periode={periode}")
    assert wa.pindai()["baru"] == 2                                         # budi & dwi; ani belum pernah chat
    assert wa.pindai()["baru"] == 0                                         # tidak dobel
    kosongkan()
    assert len(gw.terkirim) == 1 and gw.terkirim[0][0] == "6281234567890"
    assert "BERHENTI" in gw.terkirim[0][1] and main._nama_periode(periode) in gw.terkirim[0][1]
    antre = {x["username"]: x for x in o.get("/api/wa/antrean").json()["pesan"] if x["jenis"] == "baru"}
    assert antre["dwi"]["status"] == "batal" and "tidak terdaftar" in antre["dwi"]["galat"]
    # lunas -> terima kasih, tanpa catatan BERHENTI lagi
    tid = [x["id"] for x in o.get(f"/api/tagihan?periode={periode}").json()["tagihan"] if x["username"] == "budi"][0]
    o.post(f"/api/tagihan/{tid}/lunas")
    assert wa.pindai()["lunas"] == 1
    kosongkan()
    assert "Terima kasih" in gw.terkirim[-1][1] and "BERHENTI" not in gw.terkirim[-1][1]
    assert "Oktober 2026" in gw.terkirim[-1][1]                              # sisa tagihan lama disebut
    # pengingat: hari ini relatif jatuh tempo tertua (Oktober), tidak dikirim bila baru dikabari 2 hari terakhir
    with main.db() as conn:
        conn.execute("DELETE FROM wa_keluar")
        conn.execute("DELETE FROM pengingat")
        conn.commit()
    selisih = (datetime.now().date() - datetime(2026, 10, 5).date()).days
    o.put("/api/wa/setelan", json={"nilai": {"hari_pengingat": "-3,0", "ulang_hari": "0"}})
    with main.db() as conn:
        assert wa._pengingat_harian(conn, wa._setelan(conn), datetime.now()) == 0
        s = wa._setelan(conn) | {"hari_pengingat": "0,3", "ulang_hari": "1"}
        assert selisih > 3 and wa._pengingat_harian(conn, s, datetime.now()) == 1
        conn.commit()
    kosongkan()
    assert "lewat jatuh tempo" in gw.terkirim[-1][1]
    tung = {x["username"]: x for x in o.get("/api/tagihan/tunggakan").json()["pelanggan"]}
    assert tung["budi"]["diingatkan"] and not tung["ani"]["diingatkan"]       # tercatat sebagai sudah diingatkan
    # BERHENTI dihormati
    pesan("6281234567890", "BERHENTI", "C3")
    kosongkan()
    n = len(gw.terkirim)
    with main.db() as conn:
        wa.antre(conn, "6281234567890", "Halo Budi tes", "ingat", wa.P_MASSAL, "budi")
        conn.commit()
    kosongkan()
    assert len(gw.terkirim) == n
    # tanda bahaya dari WhatsApp: otomatis ditahan, owner tidak bisa melepas lebih awal; balasan tetap jalan
    pesan("6281234567890", "MULAI", "C4")
    kirim_hook({"event": "device.temporary_ban", "payload": {"code": 101, "reason": "x", "expires_in_seconds": 3600}})
    st = o.get("/api/wa/status").json()
    assert st["jeda"] and "melarang" in st["jeda"] and st["hari_ini"]["batas"] == 20
    with main.db() as conn:
        wa.antre(conn, "6281234567890", "Halo Budi tes 2", "baru", wa.P_MASSAL, "budi")
        conn.commit()
    kosongkan()
    assert "Halo Budi tes 2" not in [t for _, t in gw.terkirim] and "aktif lagi" in gw.terkirim[-1][1]
    assert o.post("/api/wa/jeda/lepas").status_code == 409
    # otomatis dimatikan: pesan otomatis menunggu, pesan admin tetap terkirim
    with main.db() as conn:
        conn.execute("UPDATE wa_setelan SET nilai = '' WHERE kunci = 'jeda_sampai'")
        conn.commit()
    o.put("/api/wa/setelan", json={"nilai": {"aktif": "tidak"}})
    o.post("/api/wa/kirim", json={"username": "ani", "teks": "Halo Ani, info gangguan"})
    kosongkan()
    assert gw.terkirim[-1] == ("6281311112222", "Halo Ani, info gangguan")
    assert "Halo Budi tes 2" not in [t for _, t in gw.terkirim]


def test_alert_link_dan_pppoe_turun(app):
    """Port fisik turun-naik (link-downs bertambah) dikabarkan, dibatasi 10 menit per port, hidup lagi dikabarkan;
    PPPoE aktif turun mendadak dikabarkan sekali lalu pulih; restart MikroTik / MikroTik tak terbaca bukan alarm."""
    main = app
    from indeso import link
    link._port.clear()
    link._pppoe.clear()
    mt = main._mt
    mt.interfaces = [
        {"name": "SFP OLT", "type": "ether", "link-downs": "5", "running": "true", "disabled": "false"},
        {"name": "ether7", "type": "ether", "link-downs": "0", "running": "false", "disabled": "false"},
        {"name": "wg-acs", "type": "wg", "running": "true", "disabled": "false"},
    ]
    mt.active = {f"u{i}": [{"id": f"*{i}", "address": f"10.0.0.{i}", "uptime": "1h"}] for i in range(20)}
    t0, m0 = datetime(2026, 12, 12, 20, 0, 0), 1000.0
    kirim = lambda i: link.pantau_link(t0 + timedelta(seconds=30 * i), m0 + 30 * i)
    assert kirim(0) == [] and kirim(1) == []                  # patokan; port tak terpakai tidak dikabarkan
    # SFP OLT putus sesaat: 1 detik, semua PPPoE jatuh lalu login ulang
    mt.interfaces[0].update({"link-downs": "6", "running": "false"})
    mt.active = dict(list(mt.active.items())[:4])
    p = kirim(2)
    assert len(p) == 2 and "Link SFP OLT turun-naik 1×" in p[0] and "masih MATI" in p[0]
    assert "PPPoE aktif turun mendadak" in p[1] and "20 → 4" in p[1] and "Bersamaan dengan link" in p[1]
    mt.interfaces[0]["running"] = "true"
    mt.active = {f"u{i}": [{"id": f"*{i}", "address": f"10.0.0.{i}", "uptime": "1m"}] for i in range(19)}
    p = kirim(3)
    assert len(p) == 2 and "Link SFP OLT hidup lagi" in p[0] and "PPPoE pulih" in p[1] and "Titik terendah 4" in p[1]
    # Turun-naik lagi dalam 10 menit: ditahan, lalu dijumlahkan di kabar berikutnya
    mt.interfaces[0]["link-downs"] = "8"
    assert kirim(4) == []
    p = kirim(25)
    assert len(p) == 1 and "turun-naik 2×" in p[0] and "sejak kabar terakhir (20:01)" in p[0]
    # MikroTik restart: counter mundur = patokan baru, bukan alert
    mt.interfaces[0]["link-downs"] = "0"
    assert kirim(26) == []
    # MikroTik tak terbaca: dilewati, dan setelah terbaca lagi jumlah PPPoE kecil tidak dianggap turun mendadak
    mt.mati = True
    assert kirim(27) == []
    mt.mati = False
    mt.active = dict(list(mt.active.items())[:3])
    assert kirim(28) == []
    # Penurunan kecil (< PPPOE_TURUN_MIN) tidak dikabarkan
    mt.active = {f"u{i}": [{"id": f"*{i}", "address": f"10.0.0.{i}", "uptime": "1m"}] for i in range(20)}
    kirim(29)
    mt.active = dict(list(mt.active.items())[:17])
    assert kirim(30) == []


def test_pengawas_failover_metro(app):
    """Script failover v3 diawasi lewat variabel global: pindah/kembali jalur, ditahan, rusak, dan MACET
    (foPutaran tidak bertambah 3 menit) dikabarkan; tanpa script terpasang tidak ada kabar apa pun."""
    main = app
    from indeso import link
    link._port.clear()
    link._pppoe.clear()
    link._fo.clear()
    mt = main._mt
    mt.interfaces = []
    t0, m0 = datetime(2026, 12, 12, 23, 0, 0), 5000.0
    kirim = lambda i: link.pantau_link(t0 + timedelta(seconds=30 * i), m0 + 30 * i)
    assert kirim(0) == [] and kirim(1) == []                  # script belum terpasang: diam
    st = {"foPutaran": 10, "foJalur": "metro", "foRusak": "false", "foTahan": "false"}
    def env(**ubah):
        st.update(ubah)
        mt.env = [{"name": k, "value": str(v)} for k, v in st.items()]
    mt.script = [{"name": "failover-metro", "comment": "aktif"}]
    env()
    assert kirim(2) == []                                     # patokan
    env(foPutaran=13)
    assert kirim(3) == []
    env(foPutaran=16, foJalur="myrep")
    p = kirim(4)
    assert len(p) == 1 and "pindah ke MyRep" in p[0] and "amati" not in p[0]
    env(foPutaran=40, foJalur="metro")
    p = kirim(14)
    assert len(p) == 1 and "kembali ke Metro" in p[0] and "5 menit di MyRep" in p[0]
    # Macet: foPutaran diam 3 menit -> sekali kabar, lalu kabar jalan lagi
    for i in range(15, 20):
        assert kirim(i) == []
    p = kirim(20)
    assert len(p) == 1 and "MACET" in p[0] and "tidak akan terjadi" in p[0]
    assert kirim(21) == []
    env(foPutaran=41)
    p = kirim(22)
    assert len(p) == 1 and "jalan lagi" in p[0]
    # Ditahan (MyRep juga mati) dan rusak: masing-masing sekali
    env(foPutaran=44, foTahan="true")
    p = kirim(23)
    assert len(p) == 1 and "MyRep juga tidak membalas" in p[0]
    env(foPutaran=47)
    assert kirim(24) == []
    env(foPutaran=50, foRusak="true", foTahan="false")
    p = kirim(25)
    assert len(p) == 1 and "RUSAK" in p[0]
    # Mode amati: diberi tanda simulasi
    mt.script = [{"name": "failover-metro", "comment": "amati"}]
    env(foPutaran=53, foRusak="false", foJalur="myrep")
    p = kirim(26)
    assert len(p) == 1 and "pindah ke MyRep" in p[0] and "mode amati" in p[0]
    # MikroTik tak terbaca: status dilupakan, tidak ada kabar macet palsu setelahnya
    mt.mati = True
    assert kirim(27) == []
    mt.mati = False
    assert kirim(28) == [] and kirim(33) == []


def test_portal_spanduk_gangguan_dan_pengumuman(app):
    """Spanduk gangguan: hanya bila banyak pelanggan di PON yang sama putus HAMPIR BERSAMAAN (bukan offline lama /
    satu per satu), atau PPPoE MikroTik lokasinya sedang turun mendadak. Pengumuman admin bisa diberi batas waktu."""
    main = app
    from indeso import link
    t = datetime(2026, 12, 12, 22, 5)
    main._peta_onu.clear()
    main._putus_aktif.clear()
    link._pppoe.clear()
    for i in range(8):
        main._peta_onu[f"a{i}"] = ("1/1/1", i)
    main._peta_onu["lain"] = ("1/1/2", 1)
    # 5 pelanggan PON 1/1/1 putus satu per satu dalam satu jam (ONU dimatikan) + 3 offline sejak lama: bukan gangguan
    for i in range(5):
        main._putus_aktif[f"a{i}"] = {"mulai": t + timedelta(minutes=12 * i), "alert": False, "awal": False}
    for i in range(5, 8):
        main._putus_aktif[f"a{i}"] = {"mulai": t, "alert": True, "awal": True}
    assert main._gangguan_portal("a0", t) is None
    # 5 putus bersamaan (selisih < satu siklus): gangguan jalur, hanya untuk PON itu
    for i in range(5):
        main._putus_aktif[f"a{i}"] = {"mulai": t + timedelta(seconds=40 * (i % 2)), "alert": False, "awal": False}
    g = main._gangguan_portal("a7", t)
    assert g == {"jenis": "jalur", "sejak": "22:05", "jumlah": 5}
    assert main._gangguan_portal("lain", t) is None
    # PPPoE MikroTik turun mendadak: semua pelanggan lokasi itu
    link._pppoe[1] = {"riwayat": [], "turun": {"dari": 47, "pada": t, "min": 17}}
    assert main._gangguan_portal("lain", t)["jenis"] == "jaringan"
    link._pppoe.clear()
    main._putus_aktif.clear()
    # Pengumuman manual, hilang sendiri setelah batas waktu
    main.CONFIG.update(PORTAL_PENGUMUMAN="Pemeliharaan Minggu 02.00–03.00", PORTAL_PENGUMUMAN_SAMPAI="2026-12-14 03:00")
    assert main._pengumuman_portal(datetime(2026, 12, 14, 2, 30)) == "Pemeliharaan Minggu 02.00–03.00"
    assert main._pengumuman_portal(datetime(2026, 12, 14, 3, 0)) is None
    main.CONFIG["PORTAL_PENGUMUMAN_SAMPAI"] = ""
    assert main._pengumuman_portal(datetime(2030, 1, 1)) is not None
    o = klien(main)
    o.post("/api/setup", json={"username": "owner", "password": "rahasia123"})
    assert o.put("/api/pengaturan", json={"nilai": {"PORTAL_PENGUMUMAN_SAMPAI": "14-12-2026"}}).status_code == 400
    assert o.put("/api/pengaturan", json={"nilai": {"PORTAL_PENGUMUMAN_SAMPAI": "2026-12-14 03:00"}}).status_code == 200


def test_portal_ganti_nama_login(siap):
    """Pelanggan mengganti username dari portal: wajib password, unik terhadap akun portal lain DAN akun staf,
    sesi yang sedang dipakai tidak putus, dan ID pelanggan tetap bisa dipakai masuk."""
    from fastapi.testclient import TestClient
    main, o, k, m = siap
    o.put("/api/data-pelanggan/budi", json={"nama": "Budi", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "081234567890", "lokasi": 1})
    o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                           "no_hp": "085700001111", "lokasi": 1})
    p, q = TestClient(main.app), TestClient(main.app)
    p.post("/api/portal/daftar", json={"no_hp": "081234567890", "login": "budisaja", "password": "rahasia123"})
    q.post("/api/portal/daftar", json={"no_hp": "085700001111", "login": "anisaja", "password": "rahasia123"})
    for a in ("budisaja", "anisaja"):
        o.post(f"/api/portal-akun/{a}/status", json={"status": "aktif"})
    assert p.post("/api/login", json={"username": "budisaja", "password": "rahasia123"}).status_code == 200
    q.post("/api/login", json={"username": "anisaja", "password": "rahasia123"})
    idp = p.get("/api/portal/saya").json()["id_pelanggan"]
    assert idp and idp.startswith(main._AWALAN_ID)
    ganti = lambda login, pw="rahasia123", c=p: c.post("/api/portal/nama-login", json={"login": login, "password": pw})
    assert ganti("budi.rt03", pw="salah1234").status_code == 400            # password salah
    assert ganti("x").status_code == 400 and ganti("budi rt").status_code == 400
    assert ganti(idp).status_code == 400                                      # bentuk ID dicadangkan
    assert ganti("ANISAJA").status_code == 409                                # dipakai pelanggan lain (tanpa beda huruf)
    assert ganti("owner").status_code == 409 and ganti("OWNER").status_code == 409   # nama akun staf
    r = ganti("budi.rt03")
    assert r.status_code == 200 and r.json()["login"] == "budi.rt03"
    d = p.get("/api/portal/saya")                                             # sesi lama tetap berlaku
    assert d.status_code == 200 and d.json()["login"] == "budi.rt03"
    for nama in ("budi.rt03", idp, idp.replace("-", " ")):                    # nama baru & ID pelanggan sama-sama bisa
        c = TestClient(main.app)
        assert c.post("/api/login", json={"username": nama, "password": "rahasia123"}).json()["arah"] == "/portal", nama
        assert c.get("/api/portal/saya").json()["username"] == "budi"
    assert TestClient(main.app).post("/api/login", json={"username": "budisaja", "password": "rahasia123"}).status_code == 401
    assert ganti("anisaja", c=q).status_code == 400                          # sama dengan yang sekarang
    # nama lama bebas lagi; staf tidak bisa membuat akun dengan username pelanggan; daftar baru tidak bisa memakai nama staf
    assert o.post("/api/akun", json={"username": "budi.rt03", "password": "rahasia123", "peran": "admin"}).status_code == 409
    o.put("/api/data-pelanggan/cici", json={"nama": "Cici", "paket_id": 1, "status": "aktif", "atur_secret": False,
                                            "no_hp": "087800002222", "lokasi": 1})
    assert TestClient(main.app).post("/api/portal/daftar", json={"no_hp": "087800002222", "login": "Owner",
                                                                  "password": "rahasia123"}).status_code == 409
    # batas 3 kali sehari
    assert ganti("budi.b").status_code == 200 and ganti("budi.c").status_code == 200
    assert ganti("budi.d").status_code == 429
    assert any("username diganti" in (x["detail"] or "") for x in o.get("/api/aktivitas").json().get("aktivitas", []))


def test_backup_config_mikrotik_dan_genieacs(siap, monkeypatch):
    """Export MikroTik lewat SSH kunci (tanpa rahasia) & dump GenieACS ikut backup harian: dilewati bila belum
    disiapkan, dikirim saat berubah/mingguan, gagal tidak menggagalkan backup database, export berahasia tidak dikirim."""
    main, o, k, m = siap
    main.CONFIG["TELEGRAM_OWNER_CHAT_ID"] = "222222"
    folder = main._folder_backup()
    panggil = []
    keadaan = {"export": "# dec/13/2026 02:00:00 by RouterOS 7.8\n# software id = X\n/interface list\nadd name=WAN\n",
               "ssh_kode": 0, "mongo_kode": 0}

    def palsu(cmd, capture_output=True, text=True, timeout=None):
        panggil.append(cmd)
        if cmd[0] == "ssh":
            return subprocess.CompletedProcess(cmd, keadaan["ssh_kode"], keadaan["export"], "Permission denied (publickey)")
        tujuan = next(a.split("=", 1)[1] for a in cmd if a.startswith("--archive="))
        if keadaan["mongo_kode"] == 0:
            open(tujuan, "wb").write(b"\x1f\x8bdump")
        return subprocess.CompletedProcess(cmd, keadaan["mongo_kode"], "", "connection refused")
    monkeypatch.setattr(main.subprocess, "run", palsu)
    monkeypatch.setattr(main.shutil, "which", lambda n: "/usr/bin/" + n)

    # belum disiapkan: tanpa kunci SSH & tanpa GenieACS -> dilewati tanpa peringatan
    main.CONFIG["GENIEACS_URL"] = ""
    assert main.backup_perangkat(datetime(2026, 10, 10, 3)) == {"mikrotik": None, "acs": None}
    assert panggil == []

    kunci = main._kunci_backup_mikrotik()
    os.makedirs(os.path.dirname(kunci), exist_ok=True)
    open(kunci, "w").write("kunci")
    main.CONFIG["GENIEACS_URL"] = "http://10.99.0.1:7557"
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 10, 3))        # Sabtu, backup pertama -> mingguan
    ssh = next(c for c in panggil if c[0] == "ssh")
    assert ssh[-1] == "/export terse" and ssh[-2] == "indeso-backup@" + main.CONFIG["MIKROTIK_HOST"]
    assert "BatchMode=yes" in ssh and "show-sensitive" not in " ".join(ssh)
    mongo = [c for c in panggil if c[0] == "mongodump"]
    assert "--excludeCollection=cache" in mongo[0] and "--nsInclude=genieacs.presets" in mongo[1]
    rsc = os.path.join(folder, "mikrotik-2026-10-10.rsc")
    assert open(rsc).read() == keadaan["export"] and oct(os.stat(rsc).st_mode & 0o777) == "0o600"
    capt = [x["data"]["caption"] for x in main._terkirim if "caption" in x["data"]]
    assert any("Config MikroTik 2026-10-10" in c and "tanpa password" in c for c in capt)
    assert any("Pengaturan GenieACS" in c for c in capt)
    assert not [x for x in main._terkirim if "Backup perangkat" in x["data"].get("text", "")]

    # hari berikutnya (bukan mingguan): export sama -> tidak dikirim; baris jam beda diabaikan
    keadaan["export"] = keadaan["export"].replace("02:00:00", "03:00:00")
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 12, 3))
    capt = [x["data"]["caption"] for x in main._terkirim if "caption" in x["data"]]
    assert not any("MikroTik" in c or "GenieACS" in c for c in capt)
    # config berubah -> dikirim walau bukan hari mingguan
    keadaan["export"] += "add name=LAN\n"
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 13, 3))
    capt = [x["data"]["caption"] for x in main._terkirim if "caption" in x["data"]]
    assert any("berubah sejak backup sebelumnya" in c for c in capt)

    # export memuat rahasia -> disimpan, tidak dikirim, owner diberi tahu
    keadaan["export"] += "/ppp secret\nadd name=a password=bocor\n"
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 14, 3))
    assert not any("MikroTik" in x["data"].get("caption", "") for x in main._terkirim)
    assert any("baris rahasia" in x["data"].get("text", "") for x in main._terkirim)

    # SSH & mongodump gagal -> backup database tetap jadi, owner diberi peringatan
    keadaan.update(ssh_kode=255, export="", mongo_kode=1)
    main._terkirim.clear()
    main.proses_backup_harian(datetime(2026, 10, 15, 3))
    assert os.path.exists(os.path.join(folder, "billing-2026-10-15.db"))
    teks = " ".join(x["data"].get("text", "") for x in main._terkirim)
    assert "config MikroTik gagal" in teks and "Permission denied" in teks and "GenieACS gagal" in teks

    # backup manual ikut membuat backup perangkat
    keadaan.update(ssh_kode=0, export="# x by RouterOS 7.8\n/ip address\nadd address=1.2.3.4/24\n", mongo_kode=0)
    r = o.post("/api/backup").json()
    assert r["perangkat"]["mikrotik"]["berkas"].endswith(".rsc") and not r["perangkat"]["acs"].get("galat")


def test_voucher_promo_pelanggan(siap):
    main, o, k, m = siap
    vp = "/api/voucher-promo/"
    # hanya nominal 25rb/50rb; mitra tidak boleh; pelanggan gratis tidak bisa
    assert o.post(vp + "budi", json={"nominal": 30000}).status_code == 400
    assert m.post(vp + "budi", json={"nominal": 25000}).status_code == 403
    assert o.post(vp + "server", json={"nominal": 25000}).status_code == 400
    # belum ada tagihan: voucher menunggu, lalu otomatis memotong tagihan saat dibuat
    r = k.post(vp + "budi", json={"nominal": 25000, "catatan": "promo ajak tetangga"}).json()
    assert r["memotong"] is None and r["tersedia"] == 25000
    assert o.post(vp + "ani", json={"nominal": 50000}).json()["tersedia"] == 50000
    o.post("/api/tagihan/buat?periode=2026-10")
    tg = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    assert tg["budi"]["jumlah"] == 125000 and tg["ani"]["jumlah"] == 150000 and tg["dwi"]["jumlah"] == 150000
    # sudah ada tagihan belum bayar: langsung dipotong
    r = o.post(vp + "budi", json={"nominal": 50000}).json()
    assert r["memotong"]["periode"] == "2026-10" and r["memotong"] == {"id": r["id"], "nominal": 50000, "periode": "2026-10"}
    tg = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    assert tg["budi"]["jumlah"] == 75000
    # batal: potongan kembali ke tagihan
    assert o.post(f"{vp}batal/{r['id']}", json={"alasan": "x"}).status_code == 400
    b = o.post(f"{vp}batal/{r['id']}", json={"alasan": "salah pelanggan"}).json()
    assert b["tagihan_kembali"] == "2026-10"
    tg = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    assert tg["budi"]["jumlah"] == 125000
    # paket diganti: tagihan dihitung ulang, voucher tetap memotong
    o.put("/api/data-pelanggan/ani", json={"nama": "Ani", "paket_id": 1, "status": "aktif", "atur_secret": False})
    tg = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-10").json()["tagihan"]}
    assert tg["ani"]["jumlah"] == 100000 and "voucher promo" in tg["ani"]["catatan"]
    # tagihan lunas: voucher yang memotongnya tidak bisa dibatalkan
    assert o.post(f"/api/tagihan/{tg['budi']['id']}/lunas").status_code == 200
    v = o.get(vp + "budi").json()
    pakai = [x for x in v["voucher"] if x["status"] == "dipakai"][0]
    assert pakai["tagihan_lunas"] and pakai["nominal"] == 25000
    assert o.post(f"{vp}batal/{pakai['id']}", json={"alasan": "coba batal"}).status_code == 400
    # portal pelanggan melihat potongan per bulan & voucher yang menunggu
    o.post(vp + "budi", json={"nominal": 50000})
    with main.db() as conn:
        pv = main.voucher_portal(conn, "budi")
    assert pv["per_periode"] == {"2026-10": 25000} and pv["tersedia"] == [{"nominal": 50000, "catatan": None}]
    # tagihan dihapus (pelanggan berhenti): voucher kembali tersedia
    o.post("/api/tagihan/buat?periode=2026-11")
    tg = {x["username"]: x for x in o.get("/api/tagihan?periode=2026-11").json()["tagihan"]}
    assert tg["budi"]["jumlah"] == 100000
    with main.db() as conn:
        conn.execute("DELETE FROM tagihan WHERE id = ?", (tg["budi"]["id"],))
        main.terapkan_voucher(conn, "budi")
        conn.commit()
    assert o.get(vp + "budi").json()["tersedia"] == 50000
