# INDESO failover Metro v2.1 — MikroTik Temanggung (RouterOS 7.8).
# Mengganti ISI script "failover-metro" saja: mode (comment amati/aktif), policy, scheduler, dan rute CEK-METRO tetap.
# Perubahan dari v2: log FAILOVER/KEMBALI ditulis SEBELUM menghapus koneksi, dan penghapusan koneksi dibungkus
# :do ... on-error supaya script tetap selesai bila ada koneksi yang hilang saat dihapus.
# Pasang (Safe Mode): dari VPS  scp /opt/indeso/deploy/mikrotik/failover-metro-v2.1.rsc INDESO@10.99.0.2:
#                     di MikroTik /import file-name=failover-metro-v2.1.rsc
/system script set [find name="failover-metro"] source="\
    \n# INDESO failover Metro v2.1. Mode = comment script ini: amati | aktif\
    \n:global foJalur\
    \n:global foGagal\
    \n:global foSehat\
    \n:global foTerima\
    \n:global foRusak\
    \n:if ([:typeof \$foJalur] = \"nothing\") do={:set foJalur \"metro\"}\
    \n:if ([:typeof \$foGagal] = \"nothing\") do={:set foGagal 0}\
    \n:if ([:typeof \$foSehat] = \"nothing\") do={:set foSehat 0}\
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
    \n        :log warning \"KEMBALI-KE-METRO: Metro sehat 60 detik\"\
    \n        :do {\
    \n          :local a [/ip dhcp-client get [find interface=\"WAN MYREP ETH4\"] address]\
    \n          :if ([:len \$a] > 0) do={\
    \n            :local alamat [:pick \$a 0 [:find \$a \"/\"]]\
    \n            /ip firewall connection remove [find where reply-dst-address~(\"^\" . \$alamat . \":\")]\
    \n          }\
    \n        } on-error={:log warning \"KEMBALI-KE-METRO: sebagian koneksi MyRep gagal dihapus\"}\
    \n      } else={\
    \n        :log warning \"AMATI: akan KEMBALI-KE-METRO: Metro sehat 60 detik\"\
    \n      }\
    \n    }\
    \n  }\
    \n}\
    \n"
