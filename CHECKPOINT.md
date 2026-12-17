# Papan kerja LapisID — 2026-12-15

Dokumen ini menggantikan daftar kerja lama. Nomor tugas yang disebut audit sebelum tanggal tersebut bersifat historis dan bukan referensi urutan papan ini.

## Selesai pada tahap policy

- **P1 — Arah implementasi.** Identitas logis dan reduksi virtualization surface ditetapkan sebagai sasaran proyek. Pedoman yang membatasi perubahan CPUID/timer dihapus dari instruksi aktif.
- **P2 — CPUID reference policy.** `lapisid_cpuid_policy_evaluate()` menerima policy eksplisit dan tabel 256 jawaban referensi; clear ECX[31] leaf 1 terukur, nilai selain field yang dipilih dipertahankan. Parameter subleaf dan validasi kegagalan ditambahkan.
- **P3 — MSR decision.** Rentang synthetic MSR `0x40000000..0x400000ff` memilih `INJECT_GENERAL_PROTECTION`, dengan batas range teruji berulang.
- **P4 — Refactor.** Anotasi pelatihan dan kontradiksi desain dibersihkan dari modul native tanpa mengubah fail-closed gate atau UEFI error semantic.
- **P5 — Dokumentasi dan test.** `docs/15` sekarang menjadi peta implementasi aktif; `docs/01`, `docs/06` menambah gate CPUID/MSR/timing. Native GCC/Clang-path dan MSVC-target test pass. Detail ada di `PROGRESS.md`.
- **P6a — Reference profile builder.** Model binding memvalidasi vendor/signature/microcode/backend serta response native tanpa hypervisor-present. Bind menghasilkan policy `{1,1}` lengkap atau policy invalid pada kegagalan.
- **P6b — Authenticated reference bundle.** `cpu-reference.schema.json`, `lapisid_reference_profiles.py`, dan signed lab fixture menyediakan HMAC-SHA256, explicit uint32 validation, model matching, exact 256 ordered entries, duplicate refusal, capture-state gate dan CLI negative tests. Tidak ada production key di Git.
- **P6c — Latency budget.** `latency_policy.c` menyediakan fixed 32-sample median/IQR/p95/p99 dengan sorting lokal dan saturating budget. Input tidak berubah dan tidak ada pengukuran hardware di modul.
- **P7a — Per-LP lifecycle host-side.** `lp_state.c` memiliki record 64-byte-aligned, shared immutable policy/root, unique per-LP control pages dan rollback yang mencoba semua cleanup meski satu gagal. Real VM-entry/rendezvous belum ada.
- **P7b — EPT/NPT builder host-side.** `translation_builder.c` membentuk unpublished 4-level/4-KiB mappings dalam empat tabel caller, memeriksa protected ranges, alias, W^X, exact entries dan invalidation planning. Bukan pengujian guest atau DMA. Detail: `docs/17-per-lp-and-memory-vertical-slice.md`.

## Berikutnya — P7c

**AMD SVM runtime controls dahulu, lalu fault injection dan dispatch.**

- **Bug review working tree — selesai 2026-12-16.** Review sesuai `instruksi-kamu-sekarang.txt` menemukan dua defect: leaf NPT selalu writable (permintaan R|X tanpa audit menjadi W+X dan audit tidak menangkapnya) serta `active_count` yang bergeser pada retry rollback. Keduanya direproduksi, diperbaiki dan diberi regression test yang gagal pada implementasi lama; rincian di `PROGRESS.md`. Setiap perubahan P7c berikutnya tetap memerlukan review dengan repro dan tanpa menghapus negative test.
- **Langkah 2–3, bagian host-side — selesai 2026-12-16.** Gate kapabilitas SVM (binding model/microcode, VM_CR/EFER/SYSCFG, SME, keseragaman dan topologi seluruh LP), baseline kontrol VMCB beserta pemeriksaan ulangnya, dan ledger kepemilikan halaman terlindungi yang diikat ke builder NPT dan layout VMCB. Belum dikerjakan: host/guest state dan integrasi ledger dengan lifecycle per-LP; langkah 4 (desain B: NPT dipublikasikan sekali saat launch, dengan flush TLB lewat TLB_CONTROL pada VMRUN pertama dan rendezvous seluruh LP; tanpa shootdown runtime) dan langkah 5 (`#GP(0)`, dispatch CPUID/MSR). Temuan review adversarial kedua (23), ketiga (13; 12 terkonfirmasi, termasuk alias C-bit SME pada NPT dan aturan ApicIdSize 0) dan verifikasi review ketiga (25, semuanya terkonfirmasi) ditindaklanjuti: perbaikan kode diuji dengan test yang gagal pada implementasi lama atau dengan mutan; temuan dokumentasi dan kewajiban runtime (misalnya VMCB-02, VMCB4-01 dan FIX5-01) diperbaiki lewat teks, kecuali DOC5-11 dan TESTS4-03 yang diperbaiki di test. GATE4-01 hanya tertutup sebagian (ApicIdSize yang terlalu besar dan package utuh yang hilang tetap lolos). Rincian dan risiko terbuka: `docs/18-p7c-amd-svm-gate-vmcb-ownership.md` §7 dan `PROGRESS.md`. Ini belum runtime: belum ada VMRUN, pengambilan MSR per LP di UEFI, host save area/VM_HSAVE_PA, state-save guest, penanganan INIT/R_INIT/#SX, intercept #AC/#DB, atau IOMMU. Status backend tetap `NOT_INITIALIZED` sampai implementasi nyata tersedia. Jangan memetakan konstanta VMCS Intel ke VMCB.
- **Peta izin MSR/IO — selesai 2026-12-16 (host-side).** `src/vmm/svm/permission_maps.{h,c}` membangun MSRPM dan IOPM yang setiap byte-nya FFh, dengan fungsi pemeriksaan ulang untuk launch (belum ada pemanggil). Setiap RDMSR/WRMSR guest di CPL 0 menjadi exit, dan belum ada passthrough. Lantai intercept yang wajib dipertahankan bila kelak ada passthrough dipaku test per byte dan bit. IOIO_PROT tetap mati, sehingga port I/O guest belum dimediasi. Keputusan pemilik masih ditunggu: menyalakannya dengan handler IOIO (rekomendasi, sesuai aturan fail-closed) atau memberi pengecualian eksplisit untuk passthrough seluruh port, dengan pencocokan inventaris perangkat dan revisi firmware saat launch (`docs/18` §8.8). Handler exit MSR/IOIO belum ada. Rincian di `docs/18` §8 dan `PROGRESS.md`.
- **Langkah 4 (desain B), ruang alamat NPT host-side — selesai 2026-12-17.** `src/vmm/svm/npt_space.{h,c}` membangun NPT lengkap (identitas GPA = SPA, leaf 2 MiB dan 4 KiB, range ledger tidak present) ke pool tabel yang diklaim di ledger, mengauditnya entri demi entri, dan mengikatnya ke ledger dan capability. `lapisid_vmcb_check_npt_ownership` mengikat N_CR3 setiap LP ke root yang sama. DOC5-03 tertutup pada jalur ini. Belum ada pemanggil di loader, VMRUN, flush, maupun rendezvous. Rincian di `docs/18` §9 dan `PROGRESS.md`.
- **Langkah 4 (desain B), keputusan launch seluruh LP host-side — selesai 2026-12-17.** `lapisid_vmcb_check_launch` adalah keputusan rendezvous BSP sebelum VMRUN pertama. Ia mewajibkan semua LP PREPARED di grup P7a dan belum ada yang aktif, binding space diperiksa sekali, dan setiap VMCB lolos `check_control` dengan N_CR3 = root yang sama, TLB_CONTROL tepat flush pertama dan klaim VMCB/MSRPM/IOPM. Setiap penolakan dicatat ke grup, sehingga tidak ada LP yang dapat ditandai aktif dan seluruh LP di-rollback. Belum ada IPI, penantian dengan timeout, serialisasi laporan LP, VMRUN atau penulisan TLB_CONTROL 00h. Rincian di `docs/18` §9.4 dan `PROGRESS.md`.
- Berikutnya (langkah 4, sisi platform): region dari memory map UEFI yang dipecah di batas MTRR dan tanpa halaman local APIC, serta kewajiban NXE/PAT/LA57 host (`docs/18` §9.4–§9.5). Builder P7b (empat tabel 4 KiB) tidak dipakai untuk launch; jangan menganggap tabel P7b sebagai runtime isolation.
- **GATE4-01 (a), pencocokan capture dengan daftar LP firmware host-side — selesai 2026-12-17.** `lapisid_svm_firmware_lp_match` (`src/vmm/svm/firmware_lp_match.{h,c}`) menuntut prosesor enabled di MADT tepat sama dengan LP yang di-capture, MP services mendaftar LP yang sama dalam urutan capture (enabled, healthy, satu BSP), dan pengelompokan package firmware sama dengan gate. Struktur yang dapat dinyalakan setelah launch ditolak. Package utuh yang hilang dan ApicIdSize yang menggabungkan package kini ditolak bila daftar firmware menyebut LP yang hilang. Definisi diambil dari EDK2 dan ACPICA yang dipaku per commit, karena uefi.org menolak unduhan otomatis. Belum ada platform layer yang menyalin daftar itu, belum ada parser MADT, dan keputusan launch belum menuntut bukti pencocokan. Rincian di `docs/18` §10 dan `PROGRESS.md`.
- Berikutnya untuk GATE4-01: parser MADT dengan batas (checksum, panjang struktur, penolakan tipe prosesor non-x86 dan Multiprocessor Wakeup), lalu (b) profil v2 bertanda tangan yang mengikat ApicIdSize dan jumlah LP ke model lab (`docs/18` §7, §10.5).
- Rancang event injection `#GP(0)` dengan vector, error code dan semantik RIP yang tepat (RIP tetap pada RDMSR/WRMSR; nRIP hanya untuk emulasi yang selesai, dengan RF dibersihkan dan trap single-step bila TF 1; `docs/18` §8.6), kemudian CPUID/MSR exit dispatch yang menggunakan policy P2/P3.
- Uji pertama kali di lab dengan disk kosong setelah image bootable dan jalur recovery tersedia; jangan mengaktifkan pada disk produksi.

**Selesai bila:** seluruh LP berhasil aktivasi atau rollback bersama pada kontrol lab; unit/negative tests memverifikasi output dan fault semantics, dan protected pages tidak dapat diakses oleh ordinary guest mapping.

## Setelah protected launch — P8

**Windows handoff dan paired latency gate.**

- Lengkapi handoff Windows x64 yang sama serta cleanup UEFI state.
- Reboot dan recovery diuji sebelum mediator memiliki field transformasi lebih luas.
- Ukur intercept read-through, reference mapping dan synthetic MSR dengan protocol native/guest yang sama.
- Tutup kasus default passthrough, policy mismatch per LP, sisa Hyper-V interface, stale data setelah reboot dan remembered physical address.
- Dokumentasikan residual timing/PMU per model; target berikutnya Hyper-V/VBS nested compatibility.

## Batas operasional

- Semua test host bisa dilanjutkan tanpa menunggu hardware.
- Tidak ada perubahan firmware, boot order, Secure Boot, TPM, IOMMU, atau setelan penyimpanan tanpa otorisasi pemilik.
- Hanya gunakan disk lab kosong dan recovery teruji untuk aktivasi UEFI.
- Pemilik mengizinkan pembacaan hanya `lab-output/baseline*.json`, dan hanya nilai hardware yang diperlukan. Jangan mencetak identifier asli atau menyalin evidence/profil asli ke Git. Key penandatangan dan bundle tidak dibaca; rinciannya di `CLAUDE.md`.

Catat setiap hasil aktual di `PROGRESS.md`, termasuk test gagal dan tahap yang belum bisa dijalankan. Jangan mengubah status P6–P8 menjadi selesai karena dokumentasi atau fungsi skeleton sudah ditulis.
