# UEFI early loader — compile skeleton only

Entry point mengikuti nama UEFI x64, tetapi `efi_main` sengaja mengembalikan error karena profile processor count dan EPT/NPT belum siap. Ini **bukan bootable early loader**, tidak menjalankan Windows atau mengubah boot hardware.

Status keluar `efi_main` selalu `EFI_STATUS` error yang valid: high bit menyala, dan encoding-nya dicocokkan dengan EDK2 `MdePkg/Include/Base.h`. Pemetaannya ada di `lapisid_uefi_exit_status` (`uefi_loader.h`). Misalnya `AUDIT_REQUIRED` menjadi `EFI_ACCESS_DENIED`, dan nilai yang tidak dikenal menjadi `EFI_ABORTED`. Selama belum ada handoff ke Windows Boot Manager, sukses maupun warning tidak pernah dikembalikan, termasuk saat aktivasi mengembalikan `OK` (`CHECKPOINT.md` #5.9).

Sebelum runtime: gunakan ABI/header/toolchain UEFI yang ditinjau, protected per-device payload, mengaktifkan semua logical processors pada VMX atau SVM backend, EPT/NPT alias audit, logical SMBIOS sebelum boot, lalu handoff Windows Boot Manager. Windows recovery & rollback lab wajib lebih dulu.

Jangan mencari physical value sebagai fallback jika loader gagal. Tidak ada perintah clear TPM, RAID modification atau EEPROM write dalam skeleton.
