# INDESO: user BACA-SAJA untuk backup config MikroTik lewat SSH kunci — MikroTik Temanggung (RouterOS 7.8).
# INDESO (VPS 10.99.0.1) menjalankan "/export terse" tiap hari setelah jam 02:00 dan menyimpannya di folder backup.
# Export tanpa "show-sensitive": password PPPoE, kunci WireGuard, dll. TIDAK ikut (RouterOS menyembunyikannya).
# User ini: grup "indeso-backup" (policy ssh,read saja: tidak bisa mengubah apa pun, tidak bisa Winbox/API/web),
# hanya boleh masuk dari 10.99.0.1, login dengan kunci SSH. Passwordnya acak (48 angka) dan tidak pernah ditampilkan.
# Prasyarat: berkas indeso-backup.pub sudah ada di MikroTik (dibuat & dikirim dengan
#            sudo bash /opt/indeso/deploy/indeso/siapkan-backup-mikrotik.sh)
# Cek dulu (harus mencetak angka, bukan error):  :put [:rndnum from=1 to=9]
# Pasang (Safe Mode): /import file-name=backup-user.rsc
# Batalkan: /user remove [find name="indeso-backup"]
#           /user group remove [find name="indeso-backup"]
:if ([:len [/user group find name="indeso-backup"]] = 0) do={/user group add name=indeso-backup policy=ssh,read comment="INDESO: backup config (baca saja)"}
:if ([:len [/user find name="indeso-backup"]] = 0) do={
  :local p ""
  :for i from=1 to=6 do={:set p ($p . [:rndnum from=10000000 to=99999999])}
  /user add name=indeso-backup group=indeso-backup address=10.99.0.1/32 password=$p comment="INDESO: backup config lewat SSH kunci (password acak, tidak dipakai)"
}
/user ssh-keys import public-key-file=indeso-backup.pub user=indeso-backup
