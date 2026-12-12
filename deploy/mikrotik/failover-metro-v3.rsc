# INDESO failover Metro v3 — MikroTik Temanggung (RouterOS 7.8). Isi: hanya ISI script failover-metro.
# Dibanding v2.2 (deteksi & "kembali halus" tetap sama):
#  A. Kunci anti-tumpang-tindih (foKunci, kedaluwarsa 60 detik): putaran baru berhenti selama putaran sebelumnya
#     belum selesai. (Catatan 13 Des: log ganda di detik yang sama kemungkinan besar dari aturan logging, script & warning
#     sama-sama ke disk; bukan dua putaran.)
#  B. Cek MyRep sebelum pindah (ping 2 root server lewat rute CEK-MYREP): MyRep juga mati -> tidak pindah,
#     log "FAILOVER DITAHAN". Sedang di MyRep lalu MyRep mati 2 putaran sementara Metro masih membalas
#     sebagian -> kembali ke Metro. Bila perintah cek error, dianggap MyRep sehat (tidak pernah menghalangi failover).
#  C. Peredam bolak-balik: pindah ke-3 dalam 30 menit -> syarat kembali naik dari 60 detik ke 5 menit sehat.
#  D. foPutaran: bertambah tiap putaran selesai; diawasi INDESO (alert Telegram bila script macet 3 menit).
#  E. (13 Des) "kembali halus" sungguh aktif: di RouterOS 7.8 `find ... disabled=no` tidak pernah cocok (mangle
#     dianggap tidak ada), diganti `find where ... !disabled`. Saat kembali ke Metro, koneksi MILIK ROUTER yang masih
#     beralamat MyRep (mis. WireGuard ke VPS) dihapus agar tidak tersangkut; koneksi pelanggan tetap dibiarkan selesai.
#     Putaran yang berjalan > 15 detik dicatat "FAILOVER-METRO putaran lambat" (uji 13 Des: pindah ke MyRep baru
#     100 detik setelah Metro terdeteksi gagal, tanpa error script; catatan ini untuk menemukan penyebabnya).
#  F. (13 Des, uji ke-2) Penyebab jeda: saat kabel Metro lepas, rute CEK-METRO jatuh ke blackhole dan flood-ping
#     mengabaikan timeout (satu putaran 1 menit 30 detik). Kini bila tidak ada rute CEK-METRO yang aktif, ping
#     dilewati dan putaran langsung dihitung gagal. Sama untuk MyRep: rute CEK-MYREP ada tapi tidak ada yang aktif
#     (ETH4 lepas) -> MyRep dianggap mati tanpa ping.
# Prasyarat: v2.2 terpasang (tabel via-myrep, route & mangle KEMBALI-HALUS). Mode (comment amati/aktif),
# scheduler, rute CEK-METRO, dan netwatch tidak diubah.
# Cek MyRep memakai 2 rute /32 "CEK-MYREP" (192.5.5.241 dan 202.12.27.33 lewat 192.168.18.1%WAN MYREP ETH4) +
# rute blackhole "CEK-MYREP-JAGA" (distance 250) agar ping TIDAK bocor lewat Metro saat ETH4 putus.
# (RouterOS 7.8: /ping belum punya parameter routing-table, jadi tabel via-myrep tidak bisa dipakai untuk ping.)
# Rute dibuat oleh file ini bila belum ada (aman di-import ulang). Rute CEK-MYREP tidak ada -> MyRep dianggap sehat.
# Cek dulu (harus mencetak angka 1..3, bukan error):  :put [/ping 192.5.5.241 count=3 interval=200ms]
# Pasang (Safe Mode): dari VPS  scp /opt/indeso/deploy/mikrotik/failover-metro-v3.rsc INDESO@10.99.0.2:
#                     di MikroTik /import file-name=failover-metro-v3.rsc
# Sesudahnya foPutaran harus naik:  /system script environment print where name~"^fo"
# Batalkan: /import file-name=failover-metro-v2.2-isi.rsc (hanya isi script v2.2)
# Hapus rute (saat batal):  /ip route remove [find comment~"^CEK-MYREP"]
:foreach t in={"192.5.5.241";"202.12.27.33"} do={
  :if ([:len [/ip route find dst-address=($t . "/32") comment="CEK-MYREP"]] = 0) do={/ip route add dst-address=($t . "/32") gateway="192.168.18.1%WAN MYREP ETH4" distance=1 comment="CEK-MYREP"}
  :if ([:len [/ip route find dst-address=($t . "/32") comment="CEK-MYREP-JAGA"]] = 0) do={/ip route add dst-address=($t . "/32") blackhole distance=250 comment="CEK-MYREP-JAGA"}
}
/system script set [find name="failover-metro"] source="\
    \n# INDESO failover Metro v3. Mode = comment script ini: amati | aktif\
    \n:global foJalur\
    \n:global foGagal\
    \n:global foSehat\
    \n:global foTerima\
    \n:global foRusak\
    \n:global foSapu\
    \n:global foKunci\
    \n:global foPutaran\
    \n:global foTahan\
    \n:global foMyrepGagal\
    \n:global foPindahMulai\
    \n:global foPindahN\
    \n:if ([:typeof \$foJalur] = \"nothing\") do={:set foJalur \"metro\"}\
    \n:if ([:typeof \$foGagal] = \"nothing\") do={:set foGagal 0}\
    \n:if ([:typeof \$foSehat] = \"nothing\") do={:set foSehat 0}\
    \n:if ([:typeof \$foSapu] = \"nothing\") do={:set foSapu false}\
    \n:if ([:typeof \$foPutaran] = \"nothing\") do={:set foPutaran 0}\
    \n:if ([:typeof \$foTahan] = \"nothing\") do={:set foTahan false}\
    \n:if ([:typeof \$foMyrepGagal] = \"nothing\") do={:set foMyrepGagal 0}\
    \n:if ([:typeof \$foPindahMulai] = \"nothing\") do={:set foPindahMulai 0s}\
    \n:if ([:typeof \$foPindahN] = \"nothing\") do={:set foPindahN 0}\
    \n:local kini [/system resource get uptime]\
    \n:local bebas true\
    \n:if ([:typeof \$foKunci] = \"time\") do={:if ((\$kini >= \$foKunci) && ((\$kini - \$foKunci) < 60s)) do={:set bebas false}}\
    \n:if ((\$kini > 2m) && \$bebas) do={\
    \n  :set foKunci \$kini\
    \n  :local mode [/system script get [find name=\"failover-metro\"] comment]\
    \n  :local cad [/ip route find comment=\"CADANGAN-MYREP\"]\
    \n  :local dc [/ip dhcp-client find interface=\"WAN METRO SFP\"]\
    \n  :if (([:len \$cad] != 1) || ([:len \$dc] != 1)) do={\
    \n    :if (\$foRusak != true) do={:log error \"FAILOVER-METRO RUSAK: route CADANGAN-MYREP atau DHCP Metro tidak ditemukan\"}\
    \n    :set foRusak true\
    \n  } else={\
    \n    :set foRusak false\
    \n    :local dist [/ip route get \$cad distance]\
    \n    :if (\$mode = \"aktif\") do={:if (\$dist = 1) do={:set foJalur \"myrep\"} else={:set foJalur \"metro\"}}\
    \n    :if ([/ip dhcp-client get \$dc status] = \"bound\") do={\
    \n      :local gw [:tostr [/ip dhcp-client get \$dc gateway]]\
    \n      :if ([:len \$gw] > 0) do={\
    \n        :foreach r in=[/ip route find comment=\"CEK-METRO\"] do={\
    \n          :if ([:tostr [/ip route get \$r gateway]] != \$gw) do={\
    \n            /ip route set \$r gateway=\$gw\
    \n            :log warning (\"CEK-METRO gateway diperbarui ke \" . \$gw)\
    \n          }\
    \n        }\
    \n      }\
    \n    }\
    \n    :local jalurMetro [:len [/ip route find where comment=\"CEK-METRO\" active]]\
    \n    :local hidup 0\
    \n    :local total 0\
    \n    :foreach t in={\"198.41.0.4\";\"199.7.83.42\";\"193.0.14.129\"} do={\
    \n      :set foTerima 0\
    \n      :if (\$jalurMetro > 0) do={/tool flood-ping \$t count=3 interval=200ms timeout=1000ms do={:set foTerima \$received}}\
    \n      :set total (\$total + \$foTerima)\
    \n      :if (\$foTerima > 0) do={:set hidup (\$hidup + 1)}\
    \n    }\
    \n    :if ((\$hidup >= 2) && (\$total >= 6)) do={\
    \n      :set foSehat (\$foSehat + 1)\
    \n      :set foGagal 0\
    \n      :set foTahan false\
    \n    } else={\
    \n      :set foGagal (\$foGagal + 1)\
    \n      :set foSehat 0\
    \n      :if (\$foGagal = 1) do={:log warning (\"CEK-METRO gagal: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\")}\
    \n    }\
    \n    :local batas 6\
    \n    :local baruPindah false\
    \n    :if (\$foPindahN >= 3) do={:set batas 30}\
    \n    :if ((\$foJalur = \"metro\") && (\$foGagal >= 2)) do={\
    \n      :local myrep 1\
    \n      :if ([:len [/ip route find comment=\"CEK-MYREP\"]] = 2) do={\
    \n        :if ([:len [/ip route find where comment=\"CEK-MYREP\" active]] = 0) do={:set myrep 0} else={\
    \n        :do {\
    \n          :local n 0\
    \n          :foreach t in={\"192.5.5.241\";\"202.12.27.33\"} do={:set n (\$n + [/ping \$t count=2 interval=200ms])}\
    \n          :set myrep \$n\
    \n        } on-error={:set myrep 1}\
    \n        }\
    \n      }\
    \n      :if (\$myrep = 0) do={\
    \n        :if (\$foTahan != true) do={:log warning (\"FAILOVER DITAHAN: Metro gagal \" . \$hidup . \"/3 \" . \$total . \"/9, tapi MyRep juga tidak membalas\")}\
    \n        :set foTahan true\
    \n      } else={\
    \n        :set foTahan false\
    \n        :set foJalur \"myrep\"\
    \n        :set foMyrepGagal 0\
    \n        :set baruPindah true\
    \n        :if ((\$foPindahN = 0) || ((\$kini - \$foPindahMulai) > 30m)) do={\
    \n          :set foPindahMulai \$kini\
    \n          :set foPindahN 1\
    \n        } else={:set foPindahN (\$foPindahN + 1)}\
    \n        :local catatan \"\"\
    \n        :if (\$foPindahN >= 3) do={:set catatan (\" | Metro labil: pindah ke-\" . \$foPindahN . \" dalam 30 menit, kembali setelah sehat 5 menit\")}\
    \n        :if (\$mode = \"aktif\") do={\
    \n          /ip route set \$cad distance=1\
    \n          :set foSapu false\
    \n          :log warning (\"FAILOVER-KE-MYREP: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\" . \$catatan)\
    \n          :local a [/ip dhcp-client get \$dc address]\
    \n          :if ([:len \$a] > 0) do={\
    \n            :local alamat [:pick \$a 0 [:find \$a \"/\"]]\
    \n            :do {/ip firewall connection remove [find where reply-dst-address~(\"^\" . \$alamat . \":\")]} on-error={:log warning \"FAILOVER-KE-MYREP: sebagian koneksi lama gagal dihapus\"}\
    \n          }\
    \n        } else={\
    \n          :log warning (\"AMATI: akan FAILOVER-KE-MYREP: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\" . \$catatan)\
    \n        }\
    \n      }\
    \n    }\
    \n    :if ((\$foJalur = \"myrep\") && (!\$baruPindah) && (\$foSehat < \$batas) && (\$total > 0)) do={\
    \n      :local myrep 1\
    \n      :if ([:len [/ip route find comment=\"CEK-MYREP\"]] = 2) do={\
    \n        :if ([:len [/ip route find where comment=\"CEK-MYREP\" active]] = 0) do={:set myrep 0} else={\
    \n        :do {\
    \n          :local n 0\
    \n          :foreach t in={\"192.5.5.241\";\"202.12.27.33\"} do={:set n (\$n + [/ping \$t count=2 interval=200ms])}\
    \n          :set myrep \$n\
    \n        } on-error={:set myrep 1}\
    \n        }\
    \n      }\
    \n      :if (\$myrep = 0) do={:set foMyrepGagal (\$foMyrepGagal + 1)} else={:set foMyrepGagal 0}\
    \n      :if (\$foMyrepGagal >= 2) do={\
    \n        :set foJalur \"metro\"\
    \n        :set foMyrepGagal 0\
    \n        :set foGagal 0\
    \n        :set foTahan true\
    \n        :if (\$mode = \"aktif\") do={\
    \n          /ip route set \$cad distance=4\
    \n          :set foSapu false\
    \n          :log warning (\"KEMBALI-KE-METRO: MyRep tidak membalas, Metro masih membalas \" . \$total . \"/9\")\
    \n          :do {/ip firewall connection remove [find where connection-mark=\"lewat-myrep\"]} on-error={:log warning \"KEMBALI-KE-METRO: sebagian koneksi MyRep gagal dihapus\"}\
    \n          :do {\
    \n            :local am [/ip dhcp-client get [find interface=\"WAN MYREP ETH4\"] address]\
    \n            :if ([:len \$am] > 0) do={/ip firewall connection remove [find where src-address~(\"^\" . [:pick \$am 0 [:find \$am \"/\"]] . \":\")]}\
    \n          } on-error={:log warning \"KEMBALI-KE-METRO: koneksi router lewat MyRep gagal dihapus\"}\
    \n        } else={\
    \n          :log warning (\"AMATI: akan KEMBALI-KE-METRO: MyRep tidak membalas, Metro masih membalas \" . \$total . \"/9\")\
    \n        }\
    \n      }\
    \n    }\
    \n    :if ((\$foJalur = \"myrep\") && (\$foSehat >= \$batas)) do={\
    \n      :set foJalur \"metro\"\
    \n      :if (\$mode = \"aktif\") do={\
    \n        /ip route set \$cad distance=4\
    \n        :if ([:len [/ip firewall mangle find where comment=\"KEMBALI-HALUS arahkan\" !disabled]] > 0) do={\
    \n          :set foSapu true\
    \n          :do {\
    \n            :local am [/ip dhcp-client get [find interface=\"WAN MYREP ETH4\"] address]\
    \n            :if ([:len \$am] > 0) do={/ip firewall connection remove [find where src-address~(\"^\" . [:pick \$am 0 [:find \$am \"/\"]] . \":\")]}\
    \n          } on-error={:log warning \"KEMBALI-KE-METRO: koneksi router lewat MyRep gagal dihapus\"}\
    \n          :log warning (\"KEMBALI-KE-METRO: Metro sehat \" . (\$batas * 10) . \" detik, koneksi MyRep dibiarkan selesai\")\
    \n        } else={\
    \n          :log warning (\"KEMBALI-KE-METRO: Metro sehat \" . (\$batas * 10) . \" detik (mangle KEMBALI-HALUS tidak ada: koneksi MyRep dihapus)\")\
    \n          :do {\
    \n            :local a [/ip dhcp-client get [find interface=\"WAN MYREP ETH4\"] address]\
    \n            :if ([:len \$a] > 0) do={\
    \n              :local alamat [:pick \$a 0 [:find \$a \"/\"]]\
    \n              /ip firewall connection remove [find where reply-dst-address~(\"^\" . \$alamat . \":\")]\
    \n            }\
    \n          } on-error={:log warning \"KEMBALI-KE-METRO: sebagian koneksi MyRep gagal dihapus\"}\
    \n        }\
    \n      } else={\
    \n        :log warning (\"AMATI: akan KEMBALI-KE-METRO: Metro sehat \" . (\$batas * 10) . \" detik\")\
    \n      }\
    \n    }\
    \n    :if ((\$mode = \"aktif\") && (\$foJalur = \"metro\") && (\$foSapu = true) && (\$foSehat >= 720)) do={\
    \n      :set foSapu false\
    \n      :do {/ip firewall connection remove [find where connection-mark=\"lewat-myrep\"]} on-error={:log warning \"SAPU-MYREP: sebagian koneksi gagal dihapus\"}\
    \n      :log warning \"SAPU-MYREP: sisa koneksi MyRep dibersihkan (Metro sehat 2 jam)\"\
    \n    }\
    \n  }\
    \n  :local lama ([/system resource get uptime] - \$kini)\
    \n  :if (\$lama > 15s) do={:log warning (\"FAILOVER-METRO putaran lambat: \" . \$lama . \" (jalur \" . \$foJalur . \", gagal \" . \$foGagal . \")\")}\
    \n  :set foPutaran (\$foPutaran + 1)\
    \n  :set foKunci 0s\
    \n}\
    \n"
