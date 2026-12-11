# INDESO failover Metro v2.2 "kembali halus" — MikroTik Temanggung (RouterOS 7.8).
# Isi: tabel rute via-myrep, daftar PELANGGAN-LOKAL, 2 mangle penanda, dan ISI script failover-metro v2.2.
# Mode script (comment amati/aktif), policy, scheduler, netwatch, dan rute CEK-METRO tidak diubah.
# Selama Metro normal tidak ada lalu lintas pelanggan lewat MyRep, jadi aturan baru tidak menyentuh apa pun.
# Saat KEMBALI ke Metro (mode aktif): koneksi yang berjalan lewat MyRep dibiarkan selesai di MyRep, koneksi baru
# lewat Metro; sisa koneksi MyRep disapu setelah Metro sehat 2 jam. Bila mangle KEMBALI-HALUS tidak ada, script
# kembali ke cara v2.1 (koneksi MyRep dihapus).
# Pasang (Safe Mode): dari VPS  scp /opt/indeso/deploy/mikrotik/failover-metro-v2.2.rsc INDESO@10.99.0.2:
#                     di MikroTik /import file-name=failover-metro-v2.2.rsc
# Batalkan: /ip firewall mangle remove [find comment~"KEMBALI-HALUS"]
#           /ip route remove [find comment="KEMBALI-HALUS"]
#           /ip firewall address-list remove [find comment="KEMBALI-HALUS"]
#           /routing table remove [find name="via-myrep"]
#           lalu impor ulang failover-metro-v2.1.rsc
/routing table add name=via-myrep fib
/ip route add dst-address=0.0.0.0/0 gateway="192.168.18.1%WAN MYREP ETH4" routing-table=via-myrep check-gateway=ping comment="KEMBALI-HALUS"
/ip firewall address-list add list=PELANGGAN-LOKAL address=172.20.52.0/24 comment="KEMBALI-HALUS"
/ip firewall address-list add list=PELANGGAN-LOKAL address=10.30.1.0/24 comment="KEMBALI-HALUS"
/ip firewall mangle add chain=postrouting out-interface="WAN MYREP ETH4" connection-state=new connection-mark=no-mark src-address-list=PELANGGAN-LOKAL action=mark-connection new-connection-mark=lewat-myrep passthrough=yes comment="KEMBALI-HALUS tandai"
/ip firewall mangle add chain=prerouting connection-mark=lewat-myrep src-address-list=PELANGGAN-LOKAL dst-address-type=!local action=mark-routing new-routing-mark=via-myrep passthrough=yes comment="KEMBALI-HALUS arahkan"
/system script set [find name="failover-metro"] source="\
    \n# INDESO failover Metro v2.2 (kembali halus). Mode = comment script ini: amati | aktif\
    \n:global foJalur\
    \n:global foGagal\
    \n:global foSehat\
    \n:global foTerima\
    \n:global foRusak\
    \n:global foSapu\
    \n:if ([:typeof \$foJalur] = \"nothing\") do={:set foJalur \"metro\"}\
    \n:if ([:typeof \$foGagal] = \"nothing\") do={:set foGagal 0}\
    \n:if ([:typeof \$foSehat] = \"nothing\") do={:set foSehat 0}\
    \n:if ([:typeof \$foSapu] = \"nothing\") do={:set foSapu false}\
    \n:if ([/system resource get uptime] > 2m) do={\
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
    \n    :local hidup 0\
    \n    :local total 0\
    \n    :foreach t in={\"198.41.0.4\";\"199.7.83.42\";\"193.0.14.129\"} do={\
    \n      :set foTerima 0\
    \n      /tool flood-ping \$t count=3 interval=200ms timeout=1000ms do={:set foTerima \$received}\
    \n      :set total (\$total + \$foTerima)\
    \n      :if (\$foTerima > 0) do={:set hidup (\$hidup + 1)}\
    \n    }\
    \n    :if ((\$hidup >= 2) && (\$total >= 6)) do={\
    \n      :set foSehat (\$foSehat + 1)\
    \n      :set foGagal 0\
    \n    } else={\
    \n      :set foGagal (\$foGagal + 1)\
    \n      :set foSehat 0\
    \n      :if (\$foGagal = 1) do={:log warning (\"CEK-METRO gagal: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\")}\
    \n    }\
    \n    :if ((\$foJalur = \"metro\") && (\$foGagal >= 2)) do={\
    \n      :set foJalur \"myrep\"\
    \n      :if (\$mode = \"aktif\") do={\
    \n        /ip route set \$cad distance=1\
    \n        :set foSapu false\
    \n        :log warning (\"FAILOVER-KE-MYREP: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\")\
    \n        :local a [/ip dhcp-client get \$dc address]\
    \n        :if ([:len \$a] > 0) do={\
    \n          :local alamat [:pick \$a 0 [:find \$a \"/\"]]\
    \n          :do {/ip firewall connection remove [find where reply-dst-address~(\"^\" . \$alamat . \":\")]} on-error={:log warning \"FAILOVER-KE-MYREP: sebagian koneksi lama gagal dihapus\"}\
    \n        }\
    \n      } else={\
    \n        :log warning (\"AMATI: akan FAILOVER-KE-MYREP: tujuan hidup \" . \$hidup . \"/3, balasan \" . \$total . \"/9\")\
    \n      }\
    \n    }\
    \n    :if ((\$foJalur = \"myrep\") && (\$foSehat >= 6)) do={\
    \n      :set foJalur \"metro\"\
    \n      :if (\$mode = \"aktif\") do={\
    \n        /ip route set \$cad distance=4\
    \n        :if ([:len [/ip firewall mangle find comment=\"KEMBALI-HALUS arahkan\" disabled=no]] > 0) do={\
    \n          :set foSapu true\
    \n          :log warning \"KEMBALI-KE-METRO: Metro sehat 60 detik, koneksi MyRep dibiarkan selesai\"\
    \n        } else={\
    \n          :log warning \"KEMBALI-KE-METRO: Metro sehat 60 detik (mangle KEMBALI-HALUS tidak ada: koneksi MyRep dihapus)\"\
    \n          :do {\
    \n            :local a [/ip dhcp-client get [find interface=\"WAN MYREP ETH4\"] address]\
    \n            :if ([:len \$a] > 0) do={\
    \n              :local alamat [:pick \$a 0 [:find \$a \"/\"]]\
    \n              /ip firewall connection remove [find where reply-dst-address~(\"^\" . \$alamat . \":\")]\
    \n            }\
    \n          } on-error={:log warning \"KEMBALI-KE-METRO: sebagian koneksi MyRep gagal dihapus\"}\
    \n        }\
    \n      } else={\
    \n        :log warning \"AMATI: akan KEMBALI-KE-METRO: Metro sehat 60 detik\"\
    \n      }\
    \n    }\
    \n    :if ((\$mode = \"aktif\") && (\$foJalur = \"metro\") && (\$foSapu = true) && (\$foSehat >= 720)) do={\
    \n      :set foSapu false\
    \n      :do {/ip firewall connection remove [find where connection-mark=\"lewat-myrep\"]} on-error={:log warning \"SAPU-MYREP: sebagian koneksi gagal dihapus\"}\
    \n      :log warning \"SAPU-MYREP: sisa koneksi MyRep dibersihkan (Metro sehat 2 jam)\"\
    \n    }\
    \n  }\
    \n}\
    \n"
