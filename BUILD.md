# Build boundary

Repository saat ini belum menyediakan UEFI firmware image, Windows driver, installer atau hypervisor binary. Jangan mencoba menggunakan `clang -target ... -c` sebagai deployment artifact tanpa linker, ABI review dan test environment.

## Freestanding syntax check (host dengan Clang)

```sh
sh tools/compile-check.sh
```

Ini hanya compile-check C ke syntax AST target Windows x64, tidak menghasilkan executable, tidak menandatangani UEFI, tidak menginstal driver dan tidak menjalankan CPUID. Setelah toolchain bootable disiapkan gunakan header/ABI vendor yang tepat, whole-program warnings, debug symbols outside deployment, verified signing dan reproducible build metadata.

**Target runtime Windows/UEFI dan backend VT-x/AMD-V belum dibuat.** VMX/SVM stubs tidak memodifikasi `CR4.VMXE`, VMCS/VMCB, EFER/MSR atau EPT/NPT. `efi_main` sengaja mengembalikan `EFI_STATUS` error (high bit set, misalnya `EFI_ACCESS_DENIED`), bukan melanjutkan Windows. Selama belum ada handoff, sukses maupun warning tidak pernah dikembalikan (`CHECKPOINT.md` #5.9). Tidak ada claim sleep/resume boot compatibility.

## Host Windows

- **Pemeriksaan C native.** `tools/test-native.sh` dan `tools/compile-check.sh` butuh Clang dan `sh` POSIX. Windows bawaan tidak punya keduanya; `sh` tersedia lewat Git Bash. Cara yang sudah dicoba di Windows (2026-12-14, `CHECKPOINT.md` #3.10):
  1. Unduh paket portable resmi `clang+llvm-<versi>-x86_64-pc-windows-msvc.tar.zst` dari rilis GitHub `llvm/llvm-project`. Cek SHA-256-nya dan tanda tangan GPG (`.sig`, kunci rilis dari `releases.llvm.org/release-keys.asc`).
  2. Ekstrak ke folder per pengguna, misalnya `%LOCALAPPDATA%\Programs\LLVM\<versi>`. Tidak perlu hak Administrator, dan PATH tidak diubah. Arsipnya memakai jendela zstd 1 GiB, jadi dekompresornya harus mengizinkan `window_log` 30: misalnya `zstd -d --long=30`, atau `tarfile` Python 3.14 dengan `options={DecompressionParameter.window_log_max: 30}`.
  3. Dari Git Bash: `CC=<folder LLVM>/bin/clang.exe sh tools/compile-check.sh`. Hasil dengan LLVM 23.1.7: **PASS**.
  4. `tools/test-native.sh` membangun dan menjalankan program biasa, jadi butuh C runtime (header dan library C): MinGW-w64, atau Visual Studio Build Tools + Windows SDK. Paket LLVM di atas tidak membawanya; tanpa C runtime test gagal di `#include <stdio.h>`. Yang sudah dicoba: WinLibs GCC 13.2.0 + LLVM/Clang 16.0.6, MinGW-w64 UCRT 11.0.0, dipasang lewat installer InstallC. Cocokkan dulu file-nya dengan arsip rilis resmi WinLibs (`brechtsanders/winlibs_mingw`, beserta `.sha256`/`.sha512`-nya). Hasilnya: `CC=<folder WinLibs>/bin/clang.exe sh tools/test-native.sh` **PASS**, dan dengan `gcc.exe` juga **PASS**. Clang WinLibs juga lulus `compile-check.sh`.
  5. `tools/test-native-msvc-target.sh` (khusus Windows, sejak `CHECKPOINT.md` #5.5) mengompilasi `src/` dengan Clang untuk target MSVC (`x86_64-pc-windows-msvc`). Dengan begitu cabang `_MSC_VER`, misalnya `__cpuidex` di `cpuid_policy.c`, ikut dibangun dan dijalankan. Program test-nya di-link lewat MinGW-w64, jadi `CC` harus Clang yang target bawaannya MinGW, misalnya Clang WinLibs: `CC=<folder WinLibs>/bin/clang.exe sh tools/test-native-msvc-target.sh` **PASS**. Ini bukan build cl.exe. Script ini juga mendefinisikan `LAPISID_TEST_REQUIRE_MSVC_CPUID`, sehingga build-nya gagal (`#error`) bila `cpuid_policy.c` tidak memilih cabang `__cpuidex` (sejak `CHECKPOINT.md` H8).
  6. Kedua test native menjalankan instruksi CPUID leaf 0 dalam user mode (read-only) dan tidak mencetak nilainya.
  7. Ketiga script C memakai `-Wmissing-prototypes` (sejak H8): fungsi non-static tanpa prototipe menggagalkan build.
- **Line ending.** Checkout Windows memakai `core.autocrlf=true`. `.gitattributes` memaksa `*.sh` ber-LF agar `sh` POSIX yang ketat (dash) tidak gagal.
- **Python.** Di Windows perintahnya `python` (Python 3 dari python.org). `python3` di Windows bawaan adalah alias Microsoft Store. Paket `cryptography` hanya dibutuhkan untuk `validate` dan generator fixture.
- **PowerShell.** Tooling Windows (gate, collector, `tests/powershell/`) hanya mendukung Windows PowerShell 5.1 bawaan dan tidak punya build step. C# tertanam pada dua switch opt-in collector dikompilasi `Add-Type` saat runtime oleh csc .NET Framework (C# 5). Itu bukan artefak build.

## Toolchain UEFI (usulan #3.9, belum diputuskan)

Usulan lengkapnya ada di [docs/11](docs/11-uefi-toolchain-secure-boot.md); keputusannya di tangan pemilik, dan daftarnya ada di docs/11 §9 (pilihan toolchain untuk tugas 3.9, K3 dan K7 di `CHECKPOINT.md` §4, dan penundaan 3.13).

- **Toolchain yang diusulkan:** Clang dan `lld-link` dari paket LLVM 23.1.7 resmi di atas. GCC MinGW-w64 hanya sebagai pembanding.
- **Uji build 2026-12-14:** `uefi_loader.c` dan `vmm_core.c` dibangun menjadi PE32+ `EFI_APPLICATION` di folder sementara di luar repo. Dengan `-Brepro`, dua build dari folder berbeda identik byte demi byte. Image itu tidak dijalankan dan tidak di-boot.
- **Dari Git Bash,** tulis semua opsi `lld-link` dengan awalan `-` (`-subsystem:efi_application`, `-Brepro`), bukan `/`. Saat uji, MSYS mengubah `/nodefaultlib` dan `/Brepro` menjadi path, sehingga link gagal.
- **Belum ada build script loader.** Image EFI tidak di-commit (`*.efi` ada di `.gitignore`).
- **3.9 baru selesai** bila bagian ini memuat toolchain, versi, metadata build reprodusibel, dan keputusan signing yang diambil pemilik.

## Tooling untuk lab profile

Python 3.9–compatible code digunakan perangkat pengembangan. Schema comparison/certificate absence checker memakai standard library. Public-key generation dan validasi membutuhkan paket `cryptography` yang terinstal dan dipercaya oleh admin, hanya untuk memvalidasi material synthetic LAB. Kebutuhan ini tidak boleh dipaksa pada Windows collector yang PowerShell-native.

Validated public JSON tidak dapat menggantikan production profile_store yang authenticated dan device-bound. Jangan memasukkan private key production atau certificate host ke fixture umum.
