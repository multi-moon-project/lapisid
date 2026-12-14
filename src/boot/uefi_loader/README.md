# UEFI early loader — compile skeleton only

Entry point mengikuti nama UEFI x64, tetapi `efi_main` sengaja mengembalikan error karena profile processor count dan EPT/NPT belum siap. Ini **bukan bootable early loader**, tidak menjalankan Windows atau mengubah boot hardware.

Sebelum runtime: gunakan ABI/header/toolchain UEFI yang ditinjau, protected per-device payload, mengaktifkan semua logical processors pada VMX atau SVM backend, EPT/NPT alias audit, logical SMBIOS sebelum boot, lalu handoff Windows Boot Manager. Windows recovery & rollback lab wajib lebih dulu.

Jangan mencari physical value sebagai fallback jika loader gagal. Tidak ada perintah clear TPM, RAID modification atau EEPROM write dalam skeleton.
