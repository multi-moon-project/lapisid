# 11 — Toolchain UEFI dan strategi Secure Boot (#3.9)

> **Status: diputuskan pemilik 2026-12-14.** Pemilik menyetujui semua butir §9: toolchain A (tugas 3.9), K3 dua tahap, K7 (header UEFI buatan sendiri dulu), dan penundaan UEFI shell (3.13) setelah 3.4 selesai ([CHECKPOINT.md §4](../CHECKPOINT.md#4-keputusan-yang-menunggu-pemilik)). Riset dan uji build dilakukan 2026-12-14. K5 (izin memasang software) baru dibutuhkan untuk alat tanda tangan tahap 2, atau bila UEFI shell dibangun sendiri (3.13). Tidak ada yang di-boot atau dijalankan di firmware, jadi semua bukti di sini masih L0/L1 ([docs/06](06-test-plan.md)).

## Ringkasan untuk pemilik

- **Alat build:** pakai LLVM/Clang 23.1.7 yang sudah terpasang dan terverifikasi (#3.10). Untuk tahap pertama tidak ada software baru yang perlu dipasang.
- **Secure Boot tahap pertama:** Anda sendiri yang mematikannya sementara di BIOS, hanya selama eksperimen dengan SSD lab dan dengan persetujuan tertulis untuk setiap sesi. Kunci firmware tidak disentuh, jadi menyalakannya kembali memulihkan keadaan semula persis.
- **Secure Boot tahap berikutnya:** sertifikat lab milik Anda ditambahkan ke firmware tanpa menghapus sertifikat Microsoft, sehingga Secure Boot bisa tetap menyala selama eksperimen.
- **Tidak disarankan:** mengganti kunci utama firmware (PK/KEK), memakai shim Linux, atau meminta tanda tangan Microsoft.
- **Keputusan Anda (2026-12-14, §9):** semua saran di atas disetujui, termasuk header UEFI buatan sendiri (K7) dan penundaan UEFI shell (3.13). Setiap sesi lab dengan Secure Boot mati tetap butuh catatan persetujuan tertulis dari Anda. K5 (izin memasang software) baru ditanyakan nanti: untuk alat tanda tangan di tahap kedua, atau bila UEFI shell dibangun sendiri.

## 1. Kebutuhan dari repo

- Loader ditulis dalam C freestanding, dan nanti menjalankan hypervisor tipis lalu memuat Windows Boot Manager ([docs/02](02-architecture.md)).
- Loader dijalankan dari media removable (`\EFI\BOOT\BOOTX64.EFI` lewat menu boot sekali pakai) atau UEFI shell, **tanpa mengubah boot variable firmware** ([CHECKPOINT.md](../CHECKPOINT.md) 5.8).
- Secure Boot tidak pernah dimatikan secara otomatis atau tanpa persetujuan ([docs/07](07-recovery.md) §Pra-syarat butir 5).
- Syarat selesai 3.9: [BUILD.md](../BUILD.md) memuat toolchain, versi, metadata build reprodusibel, dan keputusan signing.
- Software baru di PC Windows hanya boleh dipasang dengan izin pemilik (K5).

## 2. Pilihan toolchain

| Pilihan | Yang dibutuhkan di host Windows ini | Catatan | Usulan |
|---|---|---|---|
| **A. Clang + lld-link** (LLVM 23.1.7 resmi) | Sudah terpasang dan terverifikasi (SHA-256 dan GPG, #3.10). `lld-link`, `clang`, dan `llvm-readobj` ada di paket yang sama. | Menghasilkan PE32+ EFI langsung. Sudah dibuktikan di §3. | **Toolchain utama** |
| B. EDK2 `edk2-stable202611` (2026-11-23), toolchain `CLANGPDB` | Python ≥ 3.6 dan paket pip EDK2; BaseTools C (GenFw dan lain-lain) yang dibangun dengan Visual Studio, atau lewat jalur MinGW dengan `BASETOOLS_MINGW_PATH` (belum dicoba di host ini). NASM hanya untuk sumber `.nasm`. | Implementasi referensi UEFI, lisensi BSD-2-Clause-Patent. Pada `CLANGPDB` X64, `GenFw --zero` dan `/Brepro` tidak aktif secara bawaan, jadi build identik tidak dijamin tanpa pengaturan tambahan. | Nanti, sebagai pembanding dan untuk membangun `Shell.efi` bila perlu; butuh K5 |
| C. GCC 13.2 MinGW-w64 + GNU ld (WinLibs) | Sudah terpasang dan terverifikasi (#3.10). | Bisa menghasilkan EFI_APPLICATION, tetapi image bertipe DLL dengan section tambahan dan butuh opsi khusus supaya hasilnya identik (§3). | Pembanding saja |
| D. gnu-efi 4.0.4 (2025-12-06), POSIX-UEFI | gnu-efi membutuhkan GNU make/objcopy atau Visual Studio; POSIX-UEFI ditujukan untuk host Linux/POSIX. | Lisensi gnu-efi campuran (BSD-3-Clause, GPL-2.0-or-later, dan file asal EDK2). POSIX-UEFI (MIT) membawa lapisan mirip libc yang tidak dibutuhkan loader. | Tidak dipakai |

## 3. Bukti kelayakan di host Windows (2026-12-14)

`src/boot/uefi_loader/uefi_loader.c` dan `src/vmm/core/vmm_core.c` (commit `c309258`) dibangun menjadi image EFI di folder sementara di luar repo. Image itu **tidak dijalankan dan tidak di-boot**, lalu dihapus.

**Pilihan A** (Clang dan `lld-link` 23.1.7):

```sh
clang --target=x86_64-unknown-windows -ffreestanding -fshort-wchar -mno-red-zone \
      -mno-stack-arg-probe -fno-stack-protector -std=c11 -Wall -Wextra -Werror \
      -Wconversion -Wpedantic -Wmissing-prototypes -O2 -c <file>.c -o <file>.obj
lld-link -subsystem:efi_application -entry:efi_main -nodefaultlib -machine:x64 \
         -debug:none -Brepro -out:BOOTX64.EFI uefi_loader.obj vmm_core.obj
```

| Hasil (`llvm-readobj`) | Nilai |
|---|---|
| Format, mesin, subsystem | PE32+ (`0x20B`), AMD64, `IMAGE_SUBSYSTEM_EFI_APPLICATION` (`0xA`) |
| DllCharacteristics | `NX_COMPAT`, `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `TERMINAL_SERVER_AWARE` (bawaan `lld-link`) |
| Alignment | section 4096, file 512 |
| Section, import, relokasi | `.text` dan `.rdata`; 0 import; 0 entri base relocation, karena kode ini belum punya alamat absolut. Flag `RELOCS_STRIPPED` tidak diset. |
| Ukuran | 2048 byte |
| Reprodusibel | Dua build dengan `-Brepro`, satu dari repo dan satu dari salinan sumber di folder lain, **identik byte demi byte**. Tanpa `-Brepro`, header berisi waktu build, jadi hasilnya berbeda. |
| Path tertanam | Tidak ada string path di image. |

- **Jebakan Git Bash:** saat uji, MSYS mengubah opsi `lld-link` berawalan `/` (`/nodefaultlib`, `/Brepro`) menjadi path `C:/Program Files/Git/...`, sehingga `lld-link` gagal membuka "file" itu. Semua opsi berawalan `-` lolos, dan `lld-link` menerima kedua bentuk. Opsi `/` yang memuat titik dua tidak diuji, jadi pakai awalan `-` untuk semua opsi.
- **Pilihan C** (GCC 13.2, `gcc -nostdlib -Wl,-dll -shared -Wl,--subsystem,10 -e efi_main -s -Wl,--no-insert-timestamp`):
  - menghasilkan image EFI_APPLICATION bertipe DLL dengan section `.pdata`, `.xdata`, `.edata`, dan `.idata`;
  - alamat dasar image dipilih otomatis dari path file output, sehingga build dari dua folder berbeda menghasilkan byte yang berbeda;
  - dengan `-Wl,--disable-auto-image-base -Wl,--exclude-all-symbols`, kedua build identik (ImageBase `0x180000000`, 0 export), tetapi section `.edata` dan `.idata` tetap ada dan string identitas GCC tetap tertanam.

## 4. Opsi build yang diusulkan untuk 5.1

- **Compile:** opsi di §3, ditambah `-mno-implicit-float` seperti profil `CLANGPDB` EDK2, supaya compiler tidak memakai register SSE tanpa diminta. Opsi ini belum ada di uji §3, jadi diperiksa di build pertama 5.1. Triple `x86_64-pc-windows-msvc` (dipakai EDK2) dan `x86_64-unknown-windows` sama-sama menghasilkan objek COFF untuk `lld-link`.
- **Link:** panggil `lld-link` langsung, bukan lewat driver `clang`, supaya library bawaan MSVC/SDK tidak pernah dicari. Pakai opsi berawalan `-` agar aman di Git Bash, dan jangan pakai `-fixed`, karena relokasi harus dipertahankan.
- **Fungsi memori:** mode freestanding tidak mencegah compiler memanggil `memcpy`, `memmove`, `memset`, dan `memcmp`. GCC mendokumentasikan bahwa lingkungan freestanding harus menyediakannya, dan Clang kemungkinan besar sama. Loader menyediakan implementasinya sendiri. PoC §3 belum memerlukannya.
- **Pemeriksaan setiap image:** gunakan `llvm-readobj` untuk memastikan subsystem, alignment section 4 KiB, tidak ada section yang sekaligus writable dan executable, 0 import, dan `NX_COMPAT`. Relokasi juga diperiksa ulang begitu kode bertambah.
- **Konsekuensi `NX_COMPAT`:** `lld-link` menyalakan `NX_COMPAT` secara bawaan. Dengan flag itu, loader mengikuti aturan memory mitigation Microsoft untuk image UEFI:
  - W^X untuk kode yang dimuatnya, termasuk payload hypervisor;
  - memakai `EFI_MEMORY_ATTRIBUTE_PROTOCOL` bila tersedia;
  - tidak mengandalkan halaman 0;
  - tidak mengeksekusi stack.

  Ini menjadi syarat desain 5.2–5.3. Mematikannya (`-nxcompat:no`) tidak disarankan.
- **Subsystem lain:** `lld-link` juga mendukung `efi_boot_service_driver` dan `efi_runtime_driver`, bila desain 5.2–5.3 membutuhkan driver, bukan aplikasi.

## 5. Header UEFI dan lisensi (K7)

- **Sekarang:** repo memakai definisi minimal buatan sendiri. Setiap nilainya dicocokkan dengan sumber primer, seperti `EFI_STATUS` terhadap EDK2 `MdePkg/Include/Base.h` (#5.9).
- **Pilihan 1, lanjutkan cara ini:** setiap tipe, GUID, dan konstanta dicocokkan dengan UEFI Specification 2.11 (Desember 2024, versi terbit terakhir per 2026-12-14). Versi 2.12 disebut dalam dokumen persyaratan PQC Secure Boot Microsoft (2026-11-24, diketahui lewat liputan sekunder) tetapi belum terbit; ini belum dipastikan di uefi.org. Tidak ada kode pihak ketiga yang masuk repo.
- **Pilihan 2, salin sebagian header EDK2 `MdePkg`:** lisensinya BSD-2-Clause-Patent. Baris copyright dan SPDX setiap file harus dipertahankan, teks lisensinya disertakan, dan tag serta commit upstream dicatat. Header itu juga membawa `Base.h`/`ProcessorBind.h` dan makronya.
- **Repo belum punya file LICENSE.** Sebelum menyalin kode pihak ketiga, pemilik perlu memilih lisensi proyek dan memisahkan file pihak ketiga beserta lisensinya (K7). Bagian gnu-efi yang hanya berlisensi GPL dihindari kecuali proyek menerima GPL.
- **Keputusan (K7, 2026-12-14):** Pilihan 1 untuk tahap pertama. Lisensi proyek dipilih nanti, sebelum header pihak ketiga disalin ke repo.

## 6. Metadata build reprodusibel

Setiap build loader yang dilaporkan di PROGRESS mencatat:

1. versi toolchain (`clang --version`, `lld-link --version`) dan bukti asal paketnya (SHA-256 dan tanda tangan GPG, seperti di #3.10);
2. commit sumber dan opsi compile serta link yang lengkap;
3. `-Brepro`, atau `-timestamp:<n>` yang tetap;
4. tanpa debug info di image. Bila nanti butuh PDB, PDB disimpan di luar repo, dengan `-pdbaltpath` netral dan `-ffile-prefix-map` untuk path sumber;
5. SHA-256 image, dan bukti bahwa build kedua dari checkout bersih menghasilkan hash yang sama.

Image EFI hasil build tidak di-commit, karena selalu bisa dibangun ulang dari sumber (`*.efi` masuk `.gitignore`).

## 7. Secure Boot dan signing (K3)

### 7.1 Pilihan

| Pilihan | Yang dibutuhkan | Risiko | Bisa dikembalikan? | Usulan |
|---|---|---|---|---|
| **(a) Secure Boot dimatikan sementara** di setup firmware | Akses fisik dan password setup bila ada; tidak ada kunci atau file | Selama mati, firmware tidak memverifikasi apa pun, termasuk `bootmgfw.efi`. PCR 7 berubah. Menurut catatan riset (belum dicek ke sumber Microsoft), Windows tidak bisa memperbarui variabel Secure Boot selama mati, jadi update sertifikat 2023 atau dbx yang tertunda perlu dicek setelah Secure Boot dinyalakan lagi. | Ya: PK/KEK/db/dbx tidak disentuh, jadi menyalakannya lagi memulihkan keadaan yang sama | **Tahap 1** |
| **(b) Sertifikat lab sendiri ditambahkan ke db**; PK, KEK, dan semua entri Microsoft tetap | Kunci lab, menu key management firmware yang bisa *append* ke db (berbeda tiap vendor), alat tanda tangan | Salah pilih menu (misalnya *delete all keys*) membuat mesin masuk Setup Mode. Setiap image yang ditandatangani kunci ini menjadi tepercaya, jadi kunci harus dijaga. | Umumnya lewat *restore factory default keys*. Sertifikat 2023 yang ditambahkan Windows Update ikut hilang sampai Windows menambahkannya lagi, kecuali bila default pabrik firmware sudah memuatnya. | **Tahap 2** |
| (c) PK dan KEK diganti kunci sendiri, semua sertifikat Microsoft didaftarkan ulang | Setup Mode dan payload `.auth`/`.esl` lengkap | Paling rumit. Option ROM GPU/NIC yang ditandatangani Microsoft UEFI CA bisa gagal dimuat bila CA-nya hilang dari db (laporan komunitas), sehingga layar firmware bisa gelap. Update KEK dari Windows tidak bisa lagi diterapkan. | Tergantung firmware | Tidak disarankan |
| (d) shim distro Linux + MOK | shim bertanda tangan Microsoft UEFI CA, MokManager | Menambah loader pihak ketiga yang tidak diaudit sebelum loader kita, dan bergantung pada kebijakan SBAT distro | Ya, lewat MokManager | Tidak disarankan |
| (e) Tanda tangan Microsoft third-party UEFI CA | Akun Hardware Dev Center dengan sertifikat EV, audit keamanan, review | Hampir pasti tidak realistis untuk loader riset yang menjalankan hypervisor di bawah Windows, dan bisa dicabut lewat dbx | — | Tidak disarankan |

### 7.2 Strategi yang disetujui (K3, 2026-12-14)

- **Tahap 1, pilihan (a):**
  - Pemilik mematikan Secure Boot secara manual, dengan persetujuan tertulis per sesi, hanya selama sesi lab ketika yang terpasang hanya SSD lab, lalu menyalakannya lagi sebelum disk utama dipasang kembali.
  - Waktu mati dan nyala dicatat di catatan lokal. Setelah Secure Boot dinyalakan lagi, cek apakah update sertifikat 2023 atau dbx masih tertunda (status saja).
  - BitLocker atau device encryption di instalasi lab dibiarkan mati (§7.5).
  - Tahap ini tidak membutuhkan alat tanda tangan.
- **Tahap 2, pilihan (b):**
  - Dikerjakan setelah tahap 1 berjalan.
  - Sebelumnya, cek di setup firmware apakah ada menu *append/enroll* ke db (bukan hanya *replace*) dan *restore factory default keys*, lalu foto halamannya (3.3). Cek juga apakah layar masih bisa tampil lewat grafis bawaan CPU bila option ROM kartu grafis gagal dimuat.
  - Kunci lab khusus (RSA-2048/SHA-256 kemungkinan paling aman untuk firmware; batas ukuran kunci tiap firmware belum diverifikasi) dibuat offline. Sertifikatnya ditambahkan ke db lewat UI firmware oleh pemilik.
  - Setiap image yang dimuat loader lewat `LoadImage` juga harus ditandatangani kunci itu, termasuk image hypervisor yang terpisah.
- **Dasarnya:** persyaratan signing UEFI Microsoft (v9.0, berlaku 2025-10-20) menyarankan hal yang sama untuk kode internal: tambahkan kunci sendiri ke database Secure Boot, atau matikan Secure Boot selama pengembangan dan pengujian.
- **Untuk kedua tahap:**
  - Loader memuat `bootmgfw.efi` yang ada di ESP lewat `LoadImage` firmware.
  - Loader tidak pernah membawa atau mengunci salinan boot manager lama (§7.4).
  - Perubahan kunci firmware hanya dilakukan pemilik. Agen tidak pernah menjalankan `Set-SecureBootUEFI`, `bcdedit`, atau perintah firmware lain ([docs/07](07-recovery.md)).

### 7.3 "Test-signing"

Model Secure Boot UEFI tidak punya mode test-signing. Firmware memverifikasi image terhadap db/dbx, atau tidak memverifikasi sama sekali saat Secure Boot mati atau dalam Setup Mode. Ini temuan negatif: riset tidak menemukan mode seperti itu, tetapi teks spesifikasi UEFI tidak bisa diakses saat riset (§10).

Opsi BCD `testsigning` adalah kebijakan Windows yang berlaku setelah firmware selesai memverifikasi `bootmgfw.efi`. Opsi itu setidaknya mencakup driver kernel; apakah juga mencakup boot application yang dimuat boot manager belum diverifikasi. Saat Secure Boot menyala, Windows menolak mengubah opsi itu, dan menurut Microsoft BitLocker juga bisa memengaruhi apakah opsi itu bisa diubah. Jadi driver verifier ring 0 nanti ([docs/02](02-architecture.md)) butuh keputusan tersendiri: test-signing dengan Secure Boot mati, atau driver yang ditandatangani dengan benar. Opsi itu hanya diubah pemilik, setelah keputusan tersebut; agen tidak menjalankan `bcdedit`.

### 7.4 Sertifikat Microsoft 2023 dan revokasi

- **Sertifikat 2011 yang kedaluwarsa** (Microsoft KB5062710):

  | Sertifikat | Tempat | Kedaluwarsa | Pengganti |
  |---|---|---|---|
  | Microsoft Corporation KEK CA 2011 | KEK | 2026-06-24 | Microsoft Corporation KEK 2K CA 2023 |
  | Microsoft UEFI CA 2011 | db | 2026-06-27 | Microsoft UEFI CA 2023 untuk boot loader pihak ketiga, dan Microsoft Option ROM UEFI CA 2023 untuk option ROM |
  | Microsoft Windows Production PCA 2011 | db | 2026-10-19 | Windows UEFI CA 2023 |

  Menurut Microsoft (KB5132953), kedaluwarsa ini tidak membuat komputer berhenti menyala. Perangkat yang masih memakai rantai 2011 tetap boot dengan boot manager bertanda tangan 2011 yang "dibekukan" (*frozen*); menurut ringkasan riset, perangkat seperti itu tidak lagi mendapat perbaikan baru di tingkat boot.
- **Pembaruan lewat Windows Update** (KB5062713) berjalan bertahap: sertifikat 2023 ditambahkan ke db, lalu KEK 2023, lalu boot manager diganti versi bertanda tangan 2023.
  - Langkah KEK butuh objek KEK yang ditandatangani PK milik OEM papan itu (daftarnya di repo `microsoft/secureboot_objects`). Bila OEM tidak menyediakannya, langkah itu gagal dan Windows mencatat event 1803. Ini dikonfirmasi staf Microsoft di sesi tanya-jawab resmi Tech Community.
  - Rollout otomatis untuk Windows 10 22H2 kemungkinan terkait ESU.
- **Mitigasi BlackLotus** (CVE-2023-24932, KB5025885):
  - Tidak aktif secara bawaan. Per 2026-12-14, halaman KB5025885 masih menulis tanggal penegakan "belum diumumkan". Microsoft menyebut penegakan tidak dimulai sebelum Januari 2026, dengan pemberitahuan paling sedikit enam bulan sebelumnya.
  - Bila diterapkan, sertifikat PCA 2011 masuk dbx, sehingga boot manager lama yang bertanda tangan PCA 2011 ditolak firmware.
  - Selama Secure Boot tetap menyala, langkah ini tidak bisa dibatalkan.
- **Akibatnya untuk lab:**
  - Pada pilihan (b), semua entri db Microsoft harus tetap ada.
  - Loader selalu memuat boot manager yang terpasang saat itu.
  - Media installer Windows 10 bisa saja membawa boot manager bertanda tangan PCA 2011. Bila firmware sudah mencabut PCA 2011, USB itu ditolak saat Secure Boot menyala. Dalam kasus itu, jangan mengubah setelan Secure Boot (K3 tahap 1 hanya berlaku saat yang terpasang hanya SSD lab); catat kejadiannya dan laporkan (3.4).
  - Sebelum memilih boot manager yang dimuat loader, catat penanda tangan boot manager di instalasi lab (status saja).

### 7.5 Measured boot dan BitLocker

- **PCR yang berubah:**
  - PCR 4 mencatat hash Authenticode setiap aplikasi EFI yang dimuat firmware, jadi nilainya berubah setiap kali loader ada di rantai boot atau binary-nya berubah.
  - PCR 7 mencatat status Secure Boot dan entri db yang dipakai untuk verifikasi, jadi nilainya berubah pada pilihan (a) maupun (b).
- **Akibat untuk BitLocker:** volume BitLocker dengan pelindung TPM akan masuk recovery. Menurut cuplikan pencarian halaman Microsoft (belum dibaca langsung), BitLocker tidak bisa memakai PCR 7 bila boot code membawa tanda tangan selain Microsoft, lalu beralih ke profil PCR 0, 2, 4, 11; dan profil bawaan sejak update Juli 2024 mencakup PCR 4. Kesimpulan praktisnya sama: volume itu masuk recovery.
- **Aturan lab:**
  - BitLocker atau device encryption di instalasi lab dimatikan. Bila suatu saat menyala, suspend dulu sebelum perubahan firmware apa pun, dan simpan recovery key offline.
  - Disk utama tetap dicabut selama eksperimen ([docs/07](07-recovery.md) butir 7).

### 7.6 Alat dan kunci

- **Membuat kunci dan sertifikat:** OpenSSL sudah ada di Git Bash di host ini, dan paket Python `cryptography` sudah menjadi dependency repo.
- **Menandatangani image EFI** (belum ada di host ini; butuh K5 untuk tahap 2):
  - `signtool`: bagian dari Windows SDK; Microsoft memakainya untuk image `.efi`.
  - `osslsigncode`: GPL-3.0, bisa dibangun di Windows. Dukungan EFI-nya kemungkinan besar ada, karena image EFI adalah Authenticode PE32+, tetapi belum diverifikasi. Uji dulu dengan binary sintetis.
- **Payload db:**
  - Untuk pilihan (b) lewat UI firmware, biasanya cukup file sertifikat `.cer` (DER) atau `.esl` di flashdisk FAT.
  - `Format-SecureBootUEFI` hanya menyusun payload yang masih harus ditandatangani di luar cmdlet itu. `Set-SecureBootUEFI` menulis payload ke variabel Secure Boot dan butuh sesi elevated serta tanda tangan KEK/PK, atau Setup Mode. Fungsi kedua cmdlet diambil dari cuplikan pencarian; syarat elevated dan KEK/PK untuk `Set-SecureBootUEFI` berasal dari ringkasan riset dan belum diverifikasi. Keduanya hanya boleh dijalankan pemilik.
- **Kebersihan kunci:**
  - Kunci privat dibuat offline, diberi password, dan disimpan di media terpisah di luar repo, dengan masa berlaku pendek.
  - Kunci itu khusus lab dan dicabut dari db ketika lab selesai.
  - `.gitignore` menolak kunci dan sertifikat (`*.key`, `*.pem`, `*.pfx`, `*.p12`, `*.pvk`, `*.cer`, `*.crt`, `*.der`, `*.esl`, `*.auth`) serta image EFI (`*.efi`). Ini hanya pengaman tambahan; `git add -f` tetap bisa melewatinya.

## 8. UEFI Shell (3.13)

- **Rilis EDK2 tidak lagi membawa `Shell.efi`.** Aset `edk2-stable202611` hanya arsip sumber. `ShellBinPkg.zip` hanya ikut di rilis stable awal (misalnya `edk2-stable201905`). Shell resmi harus dibangun dari `ShellPkg` dengan BaseTools EDK2 (pilihan B, butuh K5).
- **Build komunitas** `pbatard/UEFI-Shell` ada (26H2, berbasis `edk2-stable202608`), tetapi itu binary pihak ketiga yang harus diverifikasi lebih dulu.
- **Secure Boot:** menurut Microsoft, UEFI shell tidak akan ditandatangani, jadi hanya bisa jalan saat Secure Boot mati, atau setelah ditandatangani kunci lab pada pilihan (b).
- **Keputusan (pemilik, 2026-12-14):** tahap pertama tidak memakai shell. Loader dijalankan sebagai `\EFI\BOOT\BOOTX64.EFI` dari flashdisk lewat menu boot sekali pakai, tanpa boot variable baru (5.8). Untuk recovery dipakai USB installer Windows dari 3.4, setelah USB itu dibuat dan terbukti bisa boot di mesin lab (per 2026-12-14 belum dibuat). Jadi 3.13 baru bisa ditunda setelah 3.4 selesai, dan ditunda sampai shell benar-benar dibutuhkan.

## 9. Keputusan pemilik (2026-12-14)

Pemilik menyetujui semua butir di bawah ("setuju semua"). Persetujuan tertulis untuk setiap sesi lab dengan Secure Boot mati tetap dicatat terpisah oleh pemilik (3.1, [docs/07](07-recovery.md) butir 5).

1. **3.9, toolchain (disetujui):** pilihan A (Clang + `lld-link` 23.1.7) sebagai toolchain utama, GCC sebagai pembanding, dan EDK2 nanti bila perlu.
2. **K3 (disetujui):** tahap 1 dengan pilihan (a), dengan persetujuan tertulis per sesi; tahap 2 dengan pilihan (b) nanti.
3. **K5 (informasi, belum perlu diputuskan):** tidak ada instalasi untuk tahap 1. Alat tanda tangan untuk tahap 2 (Windows SDK `signtool` atau `osslsigncode`) ditanyakan nanti, begitu juga EDK2 BaseTools bila UEFI shell dibangun sendiri (3.13).
4. **K7 (disetujui):** memakai header buatan sendiri dulu, tanpa keputusan lisensi sekarang. Lisensi proyek dipilih sebelum header EDK2 atau pihak ketiga lain disalin.
5. **3.13 (disetujui):** UEFI shell ditunda, dengan syarat USB 3.4 sudah terbukti bisa boot.

## 10. Batas dan yang belum diverifikasi

- **Belum ada yang dijalankan di firmware.** Image §3 hanya dibangun dan diperiksa formatnya. Kompatibilitas firmware mesin lab, termasuk perlakuan terhadap image tanpa `.reloc`, NX, dan UI key management, baru diketahui saat 5.x di mesin lab.
- **Belum terverifikasi dari sumber primer:**
  - kemampuan menu key management di mesin lab;
  - batas ukuran kunci RSA di firmware;
  - dukungan EFI di `osslsigncode`;
  - klaim PCR 4 versi Juli 2024;
  - rollout otomatis sertifikat 2023 untuk Windows 10 22H2 tanpa ESU;
  - perilaku Clang yang memanggil `memcpy`/`memset` di mode freestanding;
  - status UEFI 2.12;
  - tidak adanya mode test-signing di UEFI (temuan negatif, §7.3) dan cakupan `testsigning` untuk boot application;
  - pernyataan bahwa Windows tidak bisa memperbarui variabel Secure Boot selama Secure Boot mati;
  - persyaratan `Format-SecureBootUEFI`/`Set-SecureBootUEFI` (cuplikan pencarian).
- **Risiko option ROM** pada pilihan (c) bersumber dari laporan komunitas dan dari pemisahan CA option ROM oleh Microsoft. Belum ada kalimat primer yang menyatakannya langsung.
- **Halaman yang menolak akses otomatis** (uefi.org, sebagian Microsoft Learn) dikutip lewat sumber sekunder atau cuplikan pencarian. Klaim seperti itu ditandai di atas.
- **Riset dikerjakan 2 agen dan diperiksa 2 verifier adversarial.** Koreksi utama verifier sudah dimasukkan. Dokumen ini lalu diperiksa 2 reviewer independen; temuan mereka sudah diperbaiki, termasuk klaim yang sebelumnya terlalu pasti.

## Sumber

- EDK2: [rilis](https://github.com/tianocore/edk2/releases), [aset `edk2-stable202611`](https://github.com/tianocore/edk2/releases/expanded_assets/edk2-stable202611), [`tools_def.template` di `edk2-stable202611`](https://raw.githubusercontent.com/tianocore/edk2/edk2-stable202611/BaseTools/Conf/tools_def.template), [`toolsetup.bat`](https://github.com/tianocore/edk2/blob/edk2-stable202611/BaseTools/toolsetup.bat), [`GenFw.c`](https://github.com/tianocore/edk2/blob/master/BaseTools/Source/C/GenFw/GenFw.c)
- LLVM: [`lld/COFF/Options.td`](https://raw.githubusercontent.com/llvm/llvm-project/main/lld/COFF/Options.td), [`lld/COFF/DriverUtils.cpp`](https://github.com/llvm/llvm-project/blob/main/lld/COFF/DriverUtils.cpp), [Clang command line reference](https://clang.llvm.org/docs/ClangCommandLineReference.html)
- GCC: [Standards (freestanding)](https://gcc.gnu.org/onlinedocs/gcc/Standards.html)
- SDK lain dan spesifikasi: [gnu-efi](https://github.com/ncroxon/gnu-efi), [POSIX-UEFI](https://codeberg.org/bzt/posix-uefi), [UEFI 2.11 (BusinessWire)](https://www.businesswire.com/news/home/20241217759265/en), [UEFI 2.12 dalam dokumen PQC Microsoft (Notebookcheck)](https://notebookcheck.net/Microsoft-documents-Windows-11-27H2-with-PQC-UEFI-Secure-Boot.1463231.0.html)
- Microsoft, image dan signing: [UEFI CA memory mitigation requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/uefi-ca-memory-mitigation-requirements), [Updated Microsoft UEFI signing requirements](https://techcommunity.microsoft.com/blog/hardware-dev-center/updated-microsoft-uefi-signing-requirements/1062916), [Pre-submission testing for UEFI submissions](https://techcommunity.microsoft.com/blog/windows-hardware-certification/pre-submission-testing-for-uefi-submissions/364829), [TESTSIGNING boot option](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)
- Microsoft, sertifikat dan revokasi: [KB5062710](https://support.microsoft.com/help/5062710), [KB5132953](https://support.microsoft.com/help/5132953), [KB5062713](https://support.microsoft.com/kb/5062713), [KB5025885](https://support.microsoft.com/help/5025885), [Secure Boot AMA](https://techcommunity.microsoft.com/event/windowsevents/ask-microsoft-anything-secure-boot/4486023/comments/4492355), [microsoft/secureboot_objects](https://github.com/microsoft/secureboot_objects)
- Microsoft, BitLocker: [countermeasures](https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/countermeasures), [PCR7 binding](https://learn.microsoft.com/en-us/troubleshoot/windows-server/deployment/pcr7-configuration-binding-not-possible) (keduanya cuplikan pencarian)
- Alat: [osslsigncode](https://github.com/mtrojnar/osslsigncode), [`Format-SecureBootUEFI`](https://learn.microsoft.com/en-us/powershell/module/secureboot/format-securebootuefi) (cuplikan pencarian), [UEFI Shell build komunitas](https://github.com/pbatard/UEFI-Shell), [shim](https://github.com/rhboot/shim/blob/main/README.md)
