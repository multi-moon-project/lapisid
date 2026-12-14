# 07 — Recovery dan rollback

Belum ada deployment aktual atau recovery image dari repository ini. Prosedur di bawah adalah **rancangan yang harus dilatih pada perangkat laboratorium sebelum UEFI experimentation**.

## Pra-syarat deployment

1. Identifikasi pemilik perangkat dan dapatkan approval untuk perubahan boot chain laboratorium.
2. Backup Windows/file penting serta key recovery BitLocker terenkripsi sesuai kebijakan perusahaan. Simpan di luar target. Uji restore/recovery sebelum eksperimen.
3. Dokumentasikan current UEFI/Secure Boot configuration, boot order, hardware dan Windows build dalam catatan lokal sensitif.
4. Siapkan Windows recovery USB vendor-supported dan UEFI-shell/removable boot media bila perlu; label dan simpan terpisah, jangan menyalin secret ke repository.
5. Patuhi kebijakan Secure Boot dan signing organisasi. Jangan menonaktifkan Secure Boot secara otomatis atau tanpa persetujuan. Strategi untuk lab sudah diputuskan pemilik (K3, 2026-12-14): [docs/11](11-uefi-toolchain-secure-boot.md) §7. Setiap sesi dengan Secure Boot mati tetap butuh persetujuan tertulis pemilik.
6. Jangan mengubah Clear TPM, NVRAM, EEPROM, endorsement seed atau RAID sebagai recovery otomatis.
7. Bila mesin lab juga dipakai sebagai mesin kerja, isolasi disk OS utama selama eksperimen boot/loader sehingga hanya disk lab yang terlihat oleh firmware dan Windows. Paling aman dilepas secara fisik; menonaktifkan slotnya di firmware hanya dengan persetujuan tertulis pemilik dan setelannya dicatat. Jangan mengandalkan urutan boot saja.

## Rollback desain: early loader chain

Early loader bersifat aktivasi sebelum Windows Boot Manager; production chain membutuhkan loader signed/org-approved yang memuat hypervisor khusus dan melanjutkan Windows. Recovery tidak mengambil alih TPM ownership.

1. Boot menggunakan media recovery yang telah disiapkan.
2. Pilih Windows Boot Manager asli dari firmware boot menu bila boot variable asli masih tersedia. Jangan memformat ESP production.
3. Jika entry baru/lab perlu dibuang, dokumentasikan snapshot dan rubah hanya setelah administrator menyetujui variable/file target. Repository ini tidak menjalankan `bcdedit`, `efibootmgr`, atau perintah firmware destructive.
4. Gunakan prosedur perusahaan untuk mengembalikan bootloader binary signed dan boot configuration ke image yang telah diverifikasi.
5. Reboot dan pastikan Windows asli bisa pulih; restore recovery setting sesuai prosedur departemen IT.

## Failure classes

| Kondisi | Respons |
|---|---|
| Profile missing/corrupted/auth fails | Fail-closed atau safe boot diagnostic menurut policy deployment. Tidak ada default-allow passthrough dan tidak ada random serial. |
| VMM init/cpuid read-through fails | Stop before mediators; hardware/firmware evidence; gunakan recovery. |
| Hang/reboot Windows | Non-production recovery; jangan terus mengaktifkan mediator. Catat last stable stage. |
| Device/app incompatible | Matikan hanya mediator yang berkaitan di lab melalui profile version yang disetujui; tetap catat bug. Jangan fallback ke physical transparently. |
| Storage abnormal | Stop modifies; tidak menulis data; boot recovery media; gunakan backup bila perlu. |
| Networking malfunction | Test secara lokal; catat driver version; rollback known-good loader. |

## Bukti dan data sensitif

Output `lab-output/` bukan backup dan **di-ignore Git**. Baseline host memuat serial, EK-related bytes/hash, cert metadata dan mungkin MAC yang harus dianggap private. Enkripsi/akses per evidence policy; hapus logs sensitif melalui prosedur IT dan tidak sembarang membagikan ke layanan eksternal. Logging mediator hanya error IDs/stage, tidak seed/private key/physical certificate.

## Gate lanjutan

Boot normal dan recovery sama-sama harus diverifikasi di lab. Belum boleh mengklaim deployment, boot atau rollback berhasil dari keberadaan dokumen ini.
