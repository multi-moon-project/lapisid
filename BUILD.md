# Build boundary

Repository saat ini belum menyediakan UEFI firmware image, Windows driver, installer atau hypervisor binary. Jangan mencoba menggunakan `clang -target ... -c` sebagai deployment artifact tanpa linker, ABI review dan test environment.

## Freestanding syntax check (host dengan Clang)

```sh
sh tools/compile-check.sh
```

Ini hanya compile-check C ke syntax AST target Windows x64, tidak menghasilkan executable, tidak menandatangani UEFI, tidak menginstal driver dan tidak menjalankan CPUID. Setelah toolchain bootable disiapkan gunakan header/ABI vendor yang tepat, whole-program warnings, debug symbols outside deployment, verified signing dan reproducible build metadata.

**Target runtime Windows/UEFI dan backend VT-x/AMD-V belum dibuat.** VMX/SVM stubs tidak memodifikasi `CR4.VMXE`, VMCS/VMCB, EFER/MSR atau EPT/NPT. `efi_main` sengaja mengembalikan `EFI_STATUS` error (high bit set, misalnya `EFI_ACCESS_DENIED`), bukan melanjutkan Windows. Selama belum ada handoff, sukses maupun warning tidak pernah dikembalikan (`CHECKPOINT.md`). Tidak ada claim sleep/resume boot compatibility.

## Host Windows

- **Pemeriksaan C native.** `tools/test-native.sh` dan `tools/compile-check.sh` butuh Clang dan `sh` POSIX. Windows bawaan tidak punya keduanya; `sh` tersedia lewat Git Bash. Cara yang sudah dicoba di Windows (2026-12-14, `CHECKPOINT.md` #3.10):
  1. Unduh paket portable resmi `clang+llvm-<versi>-x86_64-pc-windows-msvc.tar.zst` dari rilis GitHub `llvm/llvm-project`. Cek SHA-256-nya dan tanda tangan GPG (`.sig`, kunci rilis dari `releases.llvm.org/release-keys.asc`).
  2. Ekstrak ke folder per pengguna, misalnya `%LOCALAPPDATA%\Programs\LLVM\<versi>`. Tidak perlu hak Administrator, dan PATH tidak diubah. Arsipnya memakai jendela zstd 1 GiB, jadi dekompresornya harus mengizinkan `window_log` 30: misalnya `zstd -d --long=30`, atau `tarfile` Python 3.14 dengan `options={DecompressionParameter.window_log_max: 30}`.
  3. Dari Git Bash: `CC=<folder LLVM>/bin/clang.exe sh tools/compile-check.sh`. Hasil dengan LLVM 23.1.7: **PASS**.
  4. `tools/test-native.sh` membangun dan menjalankan program biasa, jadi butuh C runtime (header dan library C): MinGW-w64, atau Visual Studio Build Tools + Windows SDK. Paket LLVM di atas tidak membawanya; tanpa C runtime test gagal di `#include <stdio.h>`. Yang sudah dicoba: WinLibs GCC 13.2.0 + LLVM/Clang 16.0.6, MinGW-w64 UCRT 11.0.0, dipasang lewat installer InstallC. Cocokkan dulu file-nya dengan arsip rilis resmi WinLibs (`brechtsanders/winlibs_mingw`, beserta `.sha256`/`.sha512`-nya). Hasilnya: `CC=<folder WinLibs>/bin/clang.exe sh tools/test-native.sh` **PASS**, dan dengan `gcc.exe` juga **PASS**. Clang WinLibs juga lulus `compile-check.sh`.
  5. `tools/test-native-msvc-target.sh` (khusus Windows, sejak `CHECKPOINT.md` #5.5) mengompilasi `src/` dengan Clang untuk target MSVC (`x86_64-pc-windows-msvc`). Dengan begitu cabang `_MSC_VER`, misalnya `__cpuidex` di `cpuid_policy.c`, ikut dibangun dan dijalankan. Program test-nya di-link lewat MinGW-w64, jadi `CC` harus Clang yang target bawaannya MinGW, misalnya Clang WinLibs: `CC=<folder WinLibs>/bin/clang.exe sh tools/test-native-msvc-target.sh` **PASS**. Ini bukan build cl.exe. Script ini juga mendefinisikan `LAPISID_TEST_REQUIRE_MSVC_CPUID`, sehingga build-nya gagal (`#error`) bila `cpuid_policy.c` tidak memilih cabang `__cpuidex` (sejak `CHECKPOINT.md` H8).
  6. Kedua test native menjalankan instruksi CPUID leaf 0 dalam user mode (read-only) dan tidak mencetak nilainya.
  7. Keempat script C (`compile-check.sh`, `test-native.sh`, `test-native-msvc-target.sh` dan `test-stress.sh`) memakai `-Wmissing-prototypes` (sejak H8): fungsi non-static tanpa prototipe menggagalkan build.
  8. `tools/test-stress.sh` (opsional, di luar kelima gate wajib) menjalankan stress test seqlock slot rendezvous dengan thread nyata (`docs/18` §25), didahului kontrol positif (mutan S3) yang harus tertangkap. Ia butuh C runtime yang sama dengan `test-native.sh`. Di Windows (`_WIN32`) thread memakai `CreateThread`, di tempat lain pthread. Optimasi lewat `LAPISID_STRESS_OPT`: `-O2` (default), `-O1` atau `-O3`; GCC 13.2 menolak `-Os` karena false positive `-Wmaybe-uninitialized`. Run default memakai 12 thread yang spin, jadi butuh 12 LP yang menganggur; jalankan sendirian. Di mesin lab yang menganggur ia berlangsung sekitar 35 detik per compiler, termasuk build. Hasilnya statistik, di baris terakhir: exit 0 PASS (test lolos dan kontrol tertangkap), 1 FAIL, 2 kesalahan setup (termasuk build yang gagal dan program hasil build yang tidak dapat dijalankan), 3 INCONCLUSIVE (kontrol tidak tertangkap, atau epoch minimum atau bacaan robek minimum belum tercapai sebelum batas waktu), dan 129, 130, 131, 137 atau 143 bila sinyal menghentikan script atau salah satu run (tanpa verdict). Ctrl+C mengakhiri script dengan SIGINT, jadi loop pemanggil ikut berhenti.
- **Line ending.** Checkout Windows memakai `core.autocrlf=true`. `.gitattributes` memaksa `*.sh` ber-LF agar `sh` POSIX yang ketat (dash) tidak gagal.
- **Python.** Di Windows perintahnya `python` (Python 3 dari python.org). `python3` di Windows bawaan adalah alias Microsoft Store. Paket `cryptography` hanya dibutuhkan untuk `validate` dan generator fixture.
- **PowerShell.** Tooling Windows (gate, collector, `tests/powershell/`) hanya mendukung Windows PowerShell 5.1 bawaan dan tidak punya build step. C# tertanam pada dua switch opt-in collector dikompilasi `Add-Type` saat runtime oleh csc .NET Framework (C# 5). Itu bukan artefak build.

## Toolchain UEFI (#3.9, diputuskan pemilik 2026-12-14)

Dasar keputusan dan sumbernya ada di [docs/11](docs/11-uefi-toolchain-secure-boot.md). Belum ada build script loader; pipeline-nya dibuat di tugas 5.1 (`CHECKPOINT.md`).

- **Toolchain:** Clang dan `lld-link` dari paket LLVM 23.1.7 resmi di atas (langkah 1–2; SHA-256 dan tanda tangan GPG sudah dicek). `llvm-readobj` dari paket yang sama dipakai untuk memeriksa image. GCC 13.2.0 MinGW-w64 (WinLibs, langkah 4) hanya sebagai pembanding. EDK2 baru dipakai bila perlu, dan pemasangannya butuh izin pemilik (K5).
- **Opsi build**, diuji 2026-12-14 pada `uefi_loader.c` dan `vmm_core.c` di folder sementara di luar repo (image tidak dijalankan dan tidak di-boot):
  - compile: `clang --target=x86_64-unknown-windows -ffreestanding -fshort-wchar -mno-red-zone -mno-stack-arg-probe -fno-stack-protector -std=c11 -Wall -Wextra -Werror -Wconversion -Wpedantic -Wmissing-prototypes -O2 -c`;
  - link: `lld-link -subsystem:efi_application -entry:efi_main -nodefaultlib -machine:x64 -debug:none -Brepro -out:BOOTX64.EFI`;
  - hasilnya PE32+ `EFI_APPLICATION` tanpa import, dan dua build dari folder berbeda identik byte demi byte;
  - `-mno-implicit-float` ditambahkan dan diperiksa di build pertama 5.1 ([docs/11](docs/11-uefi-toolchain-secure-boot.md) §4).
- **Dari Git Bash,** tulis semua opsi `lld-link` dengan awalan `-`, bukan `/`. Saat uji, MSYS mengubah `/nodefaultlib` dan `/Brepro` menjadi path, sehingga link gagal.
- **Metadata build reprodusibel** untuk setiap build loader yang dilaporkan ([docs/11](docs/11-uefi-toolchain-secure-boot.md) §6):
  1. versi toolchain (`clang --version`, `lld-link --version`) dan bukti asal paketnya;
  2. commit sumber serta opsi compile dan link yang lengkap;
  3. `-Brepro`, atau `-timestamp:<n>` yang tetap;
  4. tanpa debug info di image; PDB, bila perlu, disimpan di luar repo;
  5. SHA-256 image, dan bukti bahwa build kedua dari checkout bersih menghasilkan hash yang sama.
- **Signing dan Secure Boot (K3):**
  - tahap 1: image tidak ditandatangani. Pemilik mematikan Secure Boot sementara secara manual, dengan persetujuan tertulis per sesi, hanya selama sesi lab dengan SSD lab. PK, KEK, db, dan dbx tidak disentuh;
  - tahap 2: image ditandatangani kunci lab, dan sertifikatnya ditambahkan pemilik ke db lewat menu firmware; PK, KEK, dan semua entri Microsoft tetap. Alat tanda tangannya dipilih nanti (K5);
  - agen tidak pernah mengubah setelan firmware dan tidak menjalankan `Set-SecureBootUEFI` atau `bcdedit`.
- **Tidak di-commit:** image EFI, kunci, dan sertifikat lab (`.gitignore`).

## Tooling untuk lab profile

Perangkat pengembangan Python membutuhkan Python 3.11 atau lebih baru: alat yang menulis bundle (ketiga alat pemilik, lewat penulis bersama `tools/lapisid_files.py`) memakai `BaseException.add_note` (PEP 678), dan test memakai `contextlib.chdir`. Gate dijalankan dengan Python 3.14; versi 3.11 sampai 3.13 tidak diuji gate (`docs/18` §26.7). Schema comparison/certificate absence checker memakai standard library. Public-key generation dan validasi membutuhkan paket `cryptography` yang terinstal dan dipercaya oleh admin, hanya untuk memvalidasi material synthetic LAB. Kebutuhan ini tidak boleh dipaksa pada Windows collector yang PowerShell-native.

Validated public JSON tidak dapat menggantikan production profile_store yang authenticated dan device-bound. Jangan memasukkan private key production atau certificate host ke fixture umum.
