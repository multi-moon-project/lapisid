# Build boundary

Repository saat ini belum menyediakan UEFI firmware image, Windows driver, installer atau hypervisor binary. Jangan mencoba menggunakan `clang -target ... -c` sebagai deployment artifact tanpa linker, ABI review dan test environment.

## Freestanding syntax check (host dengan Clang)

```sh
sh tools/compile-check.sh
```

Ini hanya compile-check C ke syntax AST target Windows x64, tidak menghasilkan executable, tidak menandatangani UEFI, tidak menginstal driver dan tidak menjalankan CPUID. Setelah toolchain bootable disiapkan gunakan header/ABI vendor yang tepat, whole-program warnings, debug symbols outside deployment, verified signing dan reproducible build metadata.

**Target runtime Windows/UEFI dan backend VT-x/AMD-V belum dibuat.** VMX/SVM stubs tidak memodifikasi `CR4.VMXE`, VMCS/VMCB, EFER/MSR atau EPT/NPT. `efi_main` sengaja mengembalikan gating error, bukan melanjutkan Windows. Tidak ada claim sleep/resume boot compatibility.

## Host Windows

- **Pemeriksaan C native.** `tools/test-native.sh` dan `tools/compile-check.sh` butuh Clang dan `sh` POSIX. Windows bawaan tidak punya keduanya; `sh` tersedia lewat Git Bash. Cara yang sudah dicoba di Windows (2026-12-14, `CHECKPOINT.md` #3.10):
  1. Unduh paket portable resmi `clang+llvm-<versi>-x86_64-pc-windows-msvc.tar.zst` dari rilis GitHub `llvm/llvm-project`. Cek SHA-256-nya dan tanda tangan GPG (`.sig`, kunci rilis dari `releases.llvm.org/release-keys.asc`).
  2. Ekstrak ke folder per pengguna, misalnya `%LOCALAPPDATA%\Programs\LLVM\<versi>`. Tidak perlu hak Administrator, dan PATH tidak diubah. Arsipnya memakai jendela zstd 1 GiB, jadi dekompresornya harus mengizinkan `window_log` 30: misalnya `zstd -d --long=30`, atau `tarfile` Python 3.14 dengan `options={DecompressionParameter.window_log_max: 30}`.
  3. Dari Git Bash: `CC=<folder LLVM>/bin/clang.exe sh tools/compile-check.sh`. Hasil dengan LLVM 23.1.7: **PASS**.
  4. `tools/test-native.sh` membangun dan menjalankan program biasa, jadi butuh C runtime: Visual Studio Build Tools + Windows SDK, atau MinGW-w64. Tanpa itu gagal di `#include <stdio.h>`. Host audit/lab belum punya C runtime (K5).
- **Line ending.** Checkout Windows memakai `core.autocrlf=true`. `.gitattributes` memaksa `*.sh` ber-LF agar `sh` POSIX yang ketat (dash) tidak gagal.
- **Python.** Di Windows perintahnya `python` (Python 3 dari python.org). `python3` di Windows bawaan adalah alias Microsoft Store. Paket `cryptography` hanya dibutuhkan untuk `validate` dan generator fixture.
- **PowerShell.** Tooling Windows (gate, collector, `tests/powershell/`) hanya mendukung Windows PowerShell 5.1 bawaan dan tidak punya build step. C# tertanam pada dua switch opt-in collector dikompilasi `Add-Type` saat runtime oleh csc .NET Framework (C# 5). Itu bukan artefak build.

## Tooling untuk lab profile

Python 3.9–compatible code digunakan perangkat pengembangan. Schema comparison/certificate absence checker memakai standard library. Public-key generation dan validasi membutuhkan paket `cryptography` yang terinstal dan dipercaya oleh admin, hanya untuk memvalidasi material synthetic LAB. Kebutuhan ini tidak boleh dipaksa pada Windows collector yang PowerShell-native.

Validated public JSON tidak dapat menggantikan production profile_store yang authenticated dan device-bound. Jangan memasukkan private key production atau certificate host ke fixture umum.
