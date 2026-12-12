# INDESO: NAT khusus WAN + pelanggan PPPoE dilarang ke jaringan internal — MikroTik Temanggung (RouterOS 7.8).
# Masalah: "NAT GLOBAL" memasquerade SEMUA lalu lintas, termasuk pelanggan -> terowongan VPS. Di VPS pelanggan
# tampak sebagai 10.99.0.2 (MikroTik) sehingga lolos pembatasan IP web admin & API GenieACS; tidak ada firewall
# forward untuk 172.20.52.0/24 sama sekali (pelanggan bisa menjangkau VPS, OLT, terowongan lain).
# Perubahan:
#  1. Masquerade pelanggan hanya bila keluar WAN (Metro/MyRep). Lalu lintas SELAIN dari pelanggan PPPoE tetap
#     dimasquerade seperti dulu (router, OLT, VPS/HP ke ONU, hotspot), jadi akses manajemen tidak berubah.
#     NAT GLOBAL & NAT Outgoing Router (duplikat) DINONAKTIFKAN, tidak dihapus.
#  2. Pelanggan PPPoE: koneksi BARU ke jaringan internal diblokir, kecuali ONU lapor ke ACS (10.99.0.1:7547/7567).
#     Balasan ONU ke ACS dan akses VPS/HP -> ONU tetap jalan (bukan koneksi baru dari pelanggan).
#     Kedua aturan PELANGGAN diletakkan di atas aturan forward statis pertama (lihat catatan di bawah).
# Koneksi yang sedang berjalan tidak terputus (NAT-nya sudah tercatat di connection tracking).
# Prasyarat di VPS (ONU lapor ke ACS tanpa NAT memerlukan rute balik):
#   sudo wg show all allowed-ips   -> peer MikroTik harus memuat 172.20.52.0/24
# Pasang (Safe Mode): scp dari VPS lalu /import file-name=nat-firewall-pelanggan.rsc
# Batalkan:
#   /ip firewall nat enable [find comment="NAT GLOBAL"]
#   /ip firewall nat remove [find comment~"^INDESO NAT:"]
#   /ip firewall filter remove [find comment~"^PELANGGAN:"]
#   /ip firewall address-list remove [find list="INTERNAL-INDESO"]
#   /interface list member remove [find list="WAN-INDESO"]
#   /interface list remove [find name="WAN-INDESO"]
/interface list add name=WAN-INDESO comment="INDESO: interface internet"
/interface list member add list=WAN-INDESO interface="WAN METRO SFP"
/interface list member add list=WAN-INDESO interface="WAN MYREP ETH4"
/ip firewall nat add chain=srcnat out-interface-list=WAN-INDESO action=masquerade comment="INDESO NAT: internet lewat WAN"
/ip firewall nat add chain=srcnat src-address=!172.20.52.0/24 action=masquerade comment="INDESO NAT: selain pelanggan PPPoE (perilaku lama)"
/ip firewall nat disable [find comment="NAT GLOBAL"]
/ip firewall nat disable [find comment="NAT Outgoing Router"]
/ip firewall address-list add list=INTERNAL-INDESO address=10.99.0.0/24 comment="VPS / ACS"
/ip firewall address-list add list=INTERNAL-INDESO address=192.168.2.0/24 comment="OLT"
/ip firewall address-list add list=INTERNAL-INDESO address=192.168.200.0/24 comment="OLT"
/ip firewall address-list add list=INTERNAL-INDESO address=10.10.10.0/24 comment="wg-dashboard"
/ip firewall address-list add list=INTERNAL-INDESO address=10.10.1.0/24 comment="wg-temanggung"
/ip firewall address-list add list=INTERNAL-INDESO address=192.168.175.0/24 comment="VPN-PEMALANG"
/ip firewall address-list add list=INTERNAL-INDESO address=172.16.36.0/24 comment="segmen Metro"
/ip firewall address-list add list=INTERNAL-INDESO address=192.168.18.0/24 comment="modem MyRep"
/ip firewall address-list add list=INTERNAL-INDESO address=10.98.0.0/24 comment="HP teknisi (wghp di VPS)"
# SENGAJA tidak masuk INTERNAL-INDESO (keputusan pemilik): 10.10.2.0/24 dan 192.168.50.0/24 (juga ada di
# allowed-ips wgacs VPS) tetap boleh dijangkau pelanggan.
# Aturan PELANGGAN wajib di ATAS aturan forward statis yang ada: "ONU & INDESO -> ACS" (accept out-interface=wg-acs)
# menerima SEMUA lalu lintas ke terowongan, jadi drop di urutan bawah tidak akan pernah tercapai.
{
  :local acuan [/ip firewall filter find where chain=forward dynamic=no]
  :if ([:len $acuan] > 0) do={
    :set acuan [:pick $acuan 0]
    /ip firewall filter add chain=forward action=accept protocol=tcp src-address=172.20.52.0/24 dst-address=10.99.0.1 dst-port=7547,7567 comment="PELANGGAN: ONU lapor ke ACS" place-before=$acuan
    /ip firewall filter add chain=forward action=drop connection-state=new src-address=172.20.52.0/24 dst-address-list=INTERNAL-INDESO comment="PELANGGAN: dilarang ke jaringan internal" place-before=$acuan
  } else={
    /ip firewall filter add chain=forward action=accept protocol=tcp src-address=172.20.52.0/24 dst-address=10.99.0.1 dst-port=7547,7567 comment="PELANGGAN: ONU lapor ke ACS"
    /ip firewall filter add chain=forward action=drop connection-state=new src-address=172.20.52.0/24 dst-address-list=INTERNAL-INDESO comment="PELANGGAN: dilarang ke jaringan internal"
  }
}
