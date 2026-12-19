# PROGRESS — Refactor arah dan CPU reference policy (2026-12-15)

## Hasil yang diimplementasikan

- `CLAUDE.md`, `AGENTS.md`, `PROJECT_BRIEF.md`, `README.md`, `docs/00`, `docs/02`, dan `docs/15` diperbarui sebagai petunjuk implementasi model platform yang koheren. Batas lama yang hanya memperbolehkan read-through dan melarang tambahan mediasi platform telah diganti.
- `src/cpu/cpuid_policy/` mempertahankan primitif read-through untuk capture, sedangkan `lapisid_cpuid_policy_evaluate()` kini menerima `subleaf` dan immutable policy. Kombinasi flag `{0,0}` copy-through dan `{1,1}` interface reduction digunakan; campuran ditolak.
- Reference mapping memiliki 256 entri `0x40000000..0x400000ff`, bukan zero fallback. Nilai setiap leaf berasal dari profile model tersebut. Subleaf interface nonzero tidak diasumsikan sama dengan capture subleaf nol.
- `src/cpu/reference_profile/` baru: model {vendor, signature, microcode, backend}, validasi response tanpa hypervisor-present, pencocokan capture dan bind ke policy. Bind mengembalikan policy invalid saat profil gagal sehingga tidak ada copy-through implisit pada failure path. Ini belum authenticated bundle loading atau capture hardware.
- `src/cpu/msr_policy/` memilih `#GP(0)` untuk synthetic MSR range, audit-required untuk APIC/PMU, dan unsupported sebagai default. Belum ada backend yang melakukan fault injection.
- Perintah TPM `PCR_Reset`, `Certify`, `Quote`, `PCR_Read`, dan `PCR_Extend` diklasifikasikan `AUDIT_REQUIRED` untuk pekerjaan virtual event log/trust domain. Tidak ada command yang diteruskan atau dijalankan.
- Komentar pelatihan repetitif dan batas desain lama dibersihkan dari module native. SMBIOS bounds/checksum, storage request gate, dispatch default fail-closed, stage stubs, dan UEFI error-map tetap dipertahankan.
- Komentar collector kini menyebut pencatatan exposure sebagai evidence host-vs-active, tidak membatasi sasaran platform yang diukur. Tidak ada query collector yang berubah.
- `CHECKPOINT.md` diganti dengan roadmap baru: reference profile bagian in-memory selesai; authenticated capture bundle, per-LP launch, EPT/NPT, VM-exit injection dan Windows handoff belum selesai. `instruksi-kamu-sekarang.txt` kini menunjuk roadmap tersebut dan batas keselamatan, bukan langkah instalasi perangkat sesi sebelumnya.

## Verifikasi aktual

| Perintah | Hasil |
|---|---|
| `sh tools/test-native.sh` | PASS — reference-profile validation, 256-leaf mapping, MSR range, error-path dan existing native tests |
| `sh tools/test-native-msvc-target.sh` | PASS — policy yang sama dengan source dikompilasi target MSVC, termasuk `__cpuidex` path |
| `sh tools/compile-check.sh` | PASS — syntax-check source native ke target Windows MSVC; bukan executable UEFI |
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS; 11 kelompok kebocoran/ketidakvalidan fixture terdeteksi |
| `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-ReadOnlyGate.ps1` | PASS — 188 gate checks; 180 mutan ditolak untuk alasan yang ditargetkan |
| `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-CollectorUnits.ps1` | PASS — 100 collector unit checks; tidak ada query host |
| `powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1` | PASS — static allowlist lint pada collector saat ini; tidak ada query host |

`tools/test-native.sh` sempat gagal karena test expectation dan satu source-list continuation saat pengembangan; kedua penyebab diperbaiki sebelum hasil PASS di atas. Tidak ada test yang di-skip dari hasil akhir tersebut.

## Yang belum dikerjakan atau belum dibuktikan

- Tidak ada pengambilan reference dari hardware aktual, authenticated profile-bundle parser, atau validasi antar seluruh LP pada mesin lab.
- Tidak ada VMCS/VMCB, VM-entry, VM-exit handler, fault injection, EPT/NPT runtime, IOMMU mapping, timer virtualization, nested Hyper-V/VBS, atau boot Windows.
- `lapisid_vmm_activate()` masih `BOOT_NOT_AVAILABLE` dan `efi_main` masih error UEFI; tidak ada image bootable atau guest result yang dilaporkan.
- Pengurangan virtualization surface adalah kontrak desain, bukan hasil pengukuran perilaku tamu. Belum ada paired native/guest latency measurements atau hardware compatibility run.
- Evidence host di `lab-output/` tidak dibuka, tidak dibaca ke konteks agen, dan tidak disalin ke repository.

## Lanjutan: P7a/P7b setelah pemadaman (2026-12-15)

- `src/vmm/core/lp_state.c` mendefinisikan array caller-owned dengan satu record 64-byte-aligned per LP, shared immutable policy/root dan unique aligned VMCS/VMCB control page accounting. Group hanya menjadi `ACTIVE` setelah semua LP ditandai aktif oleh caller; tidak ada fungsi launch di dalam model.
- Rollback mengunjungi semua prepared/active state dalam urutan terbalik. Cleanup gagal tidak melewatkan LP lain, state resource yang gagal dipertahankan untuk retry dan `ROLLED_BACK` hanya diberikan setelah semua cleanup berhasil. Initial launch failure tidak ditimpa cleanup failure.
- `src/vmm/ept_npt/translation_builder.c` membentuk empat-level EPT/NPT 4-KiB-only di bawah 2^48 dengan tepat empat tabel caller. Table physical addresses wajib masuk protected ranges, mapping ke protected pages ditolak, alias dengan atribut berbeda ditolak dan RWX memerlukan audit flag eksplisit.
- Exact leaf/intermediate encoding mengikuti Intel SDM Vol. 3C rev.092 §31.3 dan AMD64 APM Vol.2 rev.3.46 §5.3.3/§15.25, bukan konstanta tanpa sumber. EPT hanya menerima UC/WB; PAT index NPT masih membutuhkan audit PAT/MTRR pada runtime.
- Audit memeriksa mapping log, seluruh sparse table tree, dangling pointers dan extra entries. Invalidation planner membedakan tabel yang belum dipublikasikan dari perubahan active hierarchy yang membutuhkan invalidasi setiap active LP. Tidak ada INVEPT, ASID/TLB flush, publication store atau IOMMU operation yang dijalankan.
- Rincian ownership, batas empat tabel, manual resmi dan pekerjaan runtime berikutnya dicatat di `docs/17-per-lp-and-memory-vertical-slice.md`.

Verifikasi setelah pemadaman dimulai dengan baseline yang tersimpan: semua gate lulus. Selama P7a dua bentuk deklarasi alignment ditolak Clang, lalu diperbaiki dengan attribute compiler yang tepat dan compile-time size/alignment checks. Selama P7b test menemukan initializer yang tidak menyimpan pointer mapping log; ini diperbaiki. Ekspektasi test untuk leaf permission dan index alias juga diperbaiki setelah actual entry diperiksa. Hasil akhir tetap menjalankan semua negative cases:

| Perintah | Hasil akhir |
|---|---|
| `sh tools/test-native.sh` | PASS — exact EPT/NPT entries, protected ranges, aliases, capacity, corruption audit, invalidation policy serta rollback/retry |
| `sh tools/test-native-msvc-target.sh` | PASS — seluruh test yang sama pada source target MSVC |
| `sh tools/compile-check.sh` | PASS — syntax-check source ke Windows target |
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS; 11 kategori terdeteksi |
| `git diff --check` | PASS |

Tidak ada guest, hardware activation atau boot test. `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE`; `lapisid_vmx_backend_status()`, `lapisid_svm_backend_status()` dan `lapisid_memory_isolation_status()` tetap `NOT_INITIALIZED`. Tidak ada evidence `lab-output/` yang dibuka atau dimasukkan ke repository.

## Berikutnya — prioritas AMD yang dipilih pemilik

Pemilik menetapkan AMD sebagai backend lab pertama pada 2026-12-15. `instruksi-kamu-sekarang.txt` mengarahkan bug review pada working tree dengan repro dan regression test, bukan perdebatan label proyek. Integrasi hardware berikutnya adalah AMD SVM/VMCB/NPT berdasarkan AMD64 APM; VMX/EPT ditangguhkan tanpa menghapus cross-target regression tests.

`CHECKPOINT.md` P7c: bug review dengan repro, validasi capability AMD, VMCB/intercept/host-guest state, lalu protected-page publication/invalidation, all-LP rendezvous dan `#GP(0)` sebelum dispatch ke CPUID/MSR policy. Perubahan ini menetapkan instruksi dan urutan kerja; tidak ada backend aktivasi yang ditambahkan pada langkah ini. Host-side tests tidak menggantikan gate lab dan recovery.

## P7c langkah 1 — bug review working tree (2026-12-16)

Review mengikuti `instruksi-kamu-sekarang.txt` butir 3–4 pada `src/vmm/core/lp_state.*`, `src/vmm/ept_npt/translation_builder.*`, `src/cpu/{cpuid_policy,msr_policy,reference_profile}`, `src/vmm/svm/svm_backend.c`, `src/vmm/vmexit/` serta `vmm_core.c`/`uefi_loader.c`. Setiap klaim diperiksa terhadap kode lalu dikompilasi dan dijalankan, bukan disimpulkan dari nama fungsi. Dua reviewer independen dan verifier adversarial mereproduksi kedua defect di bawah ini dengan GCC 13.2 dan Clang 16. Baseline sebelum perubahan: kelima gate wajib lulus (97 test Python, PASS_NEGATIVE_CONTROLS, native, MSVC-target, compile-check).

### Defect di working tree (diperbaiki)

1. **Leaf NPT selalu writable — `src/vmm/ept_npt/translation_builder.c`, `encode_leaf()` cabang SVM (sebelumnya baris 127–128).** Leaf memakai `LAPISID_NPT_INTERMEDIATE` (P|R/W|U/S) sehingga bit 1 R/W selalu 1; hanya NX yang mengikuti permission execute, sedangkan cabang EPT sudah mengambil bit 0..2 dari permission.
   - Jalur kegagalan: mapping read-only dikeluarkan guest-writable. Permintaan R|X tanpa flag audit lolos gate W^X (gate hanya menuntut audit bila W dan X diminta bersamaan) lalu dikeluarkan sebagai halaman W+X. `lapisid_translation_builder_audit()` menurunkan ulang leaf lewat encoder yang sama sehingga tidak menangkapnya (fail-open).
   - Repro: backend SVM, `lapisid_translation_builder_map_4k(gpa 0x4000, spa 0x00600000, R|X, PAT 0, audited 0)` menghasilkan leaf `0x00600007`; nilai yang benar menurut AMD64 APM Vol. 2 §5.3.3 (bit 1 R/W, bit 63 NX) adalah `0x00600005`. Mapping read-only PAT 6 menghasilkan `0x8000000000500097` (R/W=1), seharusnya `…0095`.
   - Perbaikan: leaf NPT = P | U/S | (R/W bila write diminta) | bit PAT | (NX bila execute tidak diminta). Entri intermediate tidak berubah. Pemilik memilih opsi ini (honor WRITE pada leaf NPT).
   - Klasifikasi: defect, severity tinggi. Nilai PTE yang salah sudah ada di kode host; efek pada guest baru muncul ketika runtime mempublikasikan tabel.
2. **`active_count` bergeser saat retry rollback — `src/vmm/core/lp_state.c`, `lapisid_lp_group_rollback()` (sebelumnya baris 152 dan 157).** Saat cleanup LP ACTIVE gagal, phase ditimpa `CLEANUP_FAILED` sehingga fakta "pernah aktif" hilang. Bila retry berikutnya berhasil, `prepared_count` dikurangi tetapi `active_count` tidak.
   - Jalur kegagalan: selama grup tetap `ROLLBACK_FAILED`, `active_count` terlalu besar, hingga sebesar jumlah LP; hanya reset akhir pada `ROLLED_BACK` yang menutupinya.
   - Repro: dua LP aktif; pass 1 kedua cleanup gagal; pass 2 cleanup LP1 berhasil dan LP0 gagal lagi → `prepared=1 active=2`, padahal hanya LP0 yang tersisa.
   - Perbaikan: field cadangan `reserved` (tidak dirujuk di mana pun) menjadi `rollback_was_active`, diset ketika cleanup LP ACTIVE gagal. Pengurangan `active_count` memakai phase ACTIVE atau flag tersebut. Ukuran/alignment record 64 byte tidak berubah.
   - Klasifikasi: defect, severity rendah. Belum ada konsumen counter pada `ROLLBACK_FAILED`, arah salahnya over-count, dan fail-closed tetap utuh.

### Perubahan test

- `test_translation_npt_mappings`: dua ekspektasi yang sebelumnya mengunci defect dikoreksi ke nilai arsitektural — leaf read-only `0x00500000|5|PAT6|NX` (sebelumnya `|7`) dan leaf R|X `0x00600000|5` (sebelumnya `|7`). Komentar yang menyatakan P/RW/US tetap diset pada leaf diganti. Ekspektasi tetap berupa byte exact; tidak ada negative test yang dihapus atau dilemahkan.
- Baru `test_translation_npt_leaf_permissions`: matriks R, RW, RX dan RWX (tanpa audit ditolak, dengan audit diterima), byte leaf exact, serta pemeriksaan bahwa bit R/W dan NX setiap leaf sama dengan permission yang diminta dan W+X hanya muncul dengan flag audit.
- Baru `test_lp_state_retry_keeps_active_count`: tiga LP (dua aktif, satu prepared) dan tiga pass rollback dengan mask kegagalan per LP. Counter diperiksa setelah setiap pass, termasuk bahwa LP yang hanya prepared tidak mengurangi `active_count`, sehingga koreksi berlebihan juga tertangkap.
- Bukti gagal pada implementasi lama: driver terisolasi (satu test per run, source lama) — `test_translation_npt_mappings` gagal di baris 718, `test_translation_npt_leaf_permissions` di baris 787, `test_lp_state_retry_keeps_active_count` di baris 1108; dua test yang tidak berubah tetap lulus sebagai kontrol. `sh tools/test-native.sh` pada source lama dengan test baru: FAIL di baris 718. Setelah perbaikan seluruhnya lulus.
- Penguatan setelah verifikasi independen (lihat subbagian berikut), hanya menambah pemeriksaan negatif:
  - `test_translation_npt_leaf_permissions` kini mengubah leaf milik builder di belakangnya: leaf read-only diberi R/W, NX leaf read-only dihapus, dan leaf R|X diberi R/W. Setiap perubahan harus menghasilkan `AUDIT_REQUIRED` dari audit dan dari lookup, tanpa mengubah output lookup. Setelah leaf dipulihkan, audit dan lookup kembali `OK`.
  - `test_lp_state_retry_keeps_active_count` mendapat pass 1b: semua cleanup gagal untuk kedua kalinya. Counter tetap `prepared=3 active=2`, dan `rollback_was_active` hanya diset untuk LP0/LP1 yang pernah aktif, bukan LP2 yang hanya prepared. Jumlah panggilan akhir menjadi 3+3+3+1.
  - Bukti mutasi:
    - Mutan "audit tidak membandingkan leaf milik builder" (`translation_builder.c`) dan mutan "flag diset untuk setiap LP non-PREPARED" (`lp_state.c`) sama-sama **lulus** dengan test sebelum penguatan.
    - Dengan test baru keduanya **gagal**, masing-masing di baris 824 dan 1136.
    - Test baru pada source asli sebelum perbaikan tetap gagal di baris 718.

### Verifikasi independen atas perbaikan

Workflow kedua menjalankan dua reviewer tanpa jangkar pada analisis di atas. Workspace mereka terpisah; tidak ada file proyek yang mereka ubah.

- **Regresi source: tidak ada temuan.**
  - Sapuan 524.288 panggilan `map_4k` (2 backend × permission 0..255 × atribut cache 0..255 × audited {−1,0,1,2}), lama vs baru dalam satu biner:
    - Status dan tabel intermediate identik; leaf EPT identik byte demi byte.
    - Leaf NPT berbeda tepat pada 32 kombinasi R dan RX, hanya pada bit R/W.
    - Ke-56 leaf SVM yang diterima sama dengan encoder independen yang ditulis dari tata letak PTE 4-KB APM.
  - Setiap flip satu bit pada leaf tertangkap oleh audit dan lookup (8.960 pemeriksaan).
  - Model checker `lp_state`: 4,3 juta langkah acak dan ±72,8 juta state, 0 pelanggaran invarian counter pada kode baru dan 39.352 pada kode lama. UBSan tidak melaporkan underflow.
  - `sizeof`/`_Alignof` record tetap 64 pada enam target, dan offset field baru sama dengan `reserved` lama.
- **Integritas test: dua celah coverage (nit), kini ditutup** dengan penguatan di atas.
  - Tidak ada REQUIRE lama yang dihapus: 340 sebelumnya, 373 sesudah patch pertama. Dua ekspektasi yang dikoreksi tetap pemeriksaan `==` exact.
  - Kedua test baru gagal pada source lama dan lulus pada source baru, dengan Clang 16.0.6 maupun GCC 13.2.0.
- Pemeriksaan baseline read-only: salinan `orig/` sama dengan commit `ea60eb8`. `git status` hanya menunjukkan file yang diubah dalam langkah ini, dan tidak ada commit yang dibuat.

### Risiko desain (bukan defect, dicatat untuk P7c)

- **Kewajiban runtime dari perbaikan leaf NPT (AMD64 APM Vol. 2 §15.25.5–§15.25.6):**
  - Walk tabel halaman guest diperlakukan sebagai *user write* di tingkat nested, karena prosesor menulis bit A/D. Halaman guest RAM yang bisa berisi tabel halaman guest harus writable di NPT; bila tidak, prosesor menghasilkan `#VMEXIT(NPF)`.
  - Leaf R atau RX hanya boleh dipakai untuk halaman yang dipastikan bukan tabel halaman guest, misalnya halaman yang dilindungi atau kode firmware yang diaudit.
  - Alternatif lain memerlukan dukungan capability per LP:
    - ROGPT: CPUID Fn8000_000A_EDX bit 21, diaktifkan oleh VMCB offset 90h bit 6.
    - Paging-Write: Fn8000_000A_ECX bit 1, VMCB 90h bit 9, dan bit PW 58 pada leaf nested.
  - Builder belum memodelkan bit PW; pemakaiannya harus didahului audit tersendiri.
- Audit tabel tidak independen terhadap encoder: entri dibandingkan dengan `encode_leaf()` yang sama, sehingga bug encoder tidak terlihat oleh audit. Test kini memeriksa byte leaf dan bit permission secara eksplisit; jalur publikasi runtime juga harus memeriksa bit terhadap permission, bukan hanya kesetaraan encoder.
- PAT index NPT (0..7) belum dikaitkan dengan isi PAT host/guest dan MTRR. Tipe memori efektif nested paging (AMD64 APM Vol. 2 §15.25.8) wajib diaudit sebelum publikasi.
- `msr_policy` masih berpusat pada PMU Intel (`0x38d`/`0x38f` → `AUDIT_REQUIRED`). MSR PMU AMD (PerfEvtSel/PerfCtr legacy dan core extension, kontrol global PerfMonV2) jatuh ke default `UNSUPPORTED`. Ini fail-closed, tetapi sebelum dispatch SVM arti `UNSUPPORTED` pada MSR permission map harus ditetapkan eksplisit dan klasifikasinya diikat ke model prosesor lab.
- `efi_main` masih placeholder dengan backend VMX walaupun target lab AMD. Saat ini tidak berpengaruh (`logical_processor_count = 0` menghasilkan `AUDIT_REQUIRED` sebelum backend diperiksa); P7c harus memilih backend dari capability per LP, bukan default.

### Tidak ditemukan defect / belum diimplementasikan

- `cpuid_policy`, `reference_profile`, `msr_policy`, `dispatch_policy`, `latency_policy`, `vmm_core`, `uefi_loader` dan stub backend: tidak ditemukan defect yang dapat direproduksi. Yang diperiksa: kombinasi flag `{0,0}`/`{1,1}`, clear tunggal ECX[31], audit subleaf rentang hypervisor, bind fail-closed (−1/NULL), urutan byte vendor, model/microcode binding, indeks percentile di [0,31], saturasi budget, peta status UEFI yang selalu error, dan aktivasi yang tidak pernah `OK`.
- Belum ada (sesuai rencana, bukan defect): VMCB dan state save area, VM_HSAVE_PA, VMRUN/#VMEXIT, injeksi event `#GP(0)`, publikasi nCR3, ASID/TLB flush, rendezvous seluruh LP, IOMMU, model timer, handoff Windows. `lapisid_svm_backend_status()`, `lapisid_vmx_backend_status()` dan `lapisid_memory_isolation_status()` tetap `NOT_INITIALIZED`; `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE`; `efi_main` tetap mengembalikan `EFI_ACCESS_DENIED`.

### Verifikasi aktual setelah perubahan

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS |
| `sh tools/test-native.sh` (Clang 16) | PASS, termasuk dua regression test baru dan penguatan tamper/pass 1b |
| `CC=gcc sh tools/test-native.sh` | PASS |
| `sh tools/test-native-msvc-target.sh` | PASS |
| `sh tools/compile-check.sh` | PASS (exit 0) |

Tabel di atas dijalankan ulang setelah penguatan test, dengan hasil yang sama.

Tidak ada guest, aktivasi hardware atau uji boot. `lab-output/` tidak dibuka atau dibaca.

## P7c langkah 2–3 — gate kapabilitas SVM, baseline VMCB, kepemilikan halaman (2026-12-16)

Bagian ini melanjutkan butir 6 `instruksi-kamu-sekarang.txt`, urutan pertama sampai ketiga: validasi capability/SVM sebelum alokasi, layout VMCB/control berdasarkan manual, dan protected-page ownership. Semua kode tetap host-side: tidak ada VMRUN, tidak ada tulis MSR, dan tidak ada publikasi tabel. `lapisid_svm_backend_status()` tetap `NOT_INITIALIZED`, `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE` dan `efi_main` tetap `EFI_ACCESS_DENIED`. Desain yang berlaku dan sisa pekerjaan dijelaskan di `docs/18-p7c-amd-svm-gate-vmcb-ownership.md`.

**Perubahan aturan oleh pemilik (2026-12-16).** Pemilik mengizinkan pembacaan `lab-output/` supaya pekerjaan memakai data PC lab, bukan tebakan. Yang dipakai hanya nilai tingkat model: dari `lab-output/` model, stepping dan jumlah core/LP; dari program user-mode di PC pemilik (model dan signature sama) leaf CPUID per LP, topologi dan x2APIC ID; dari registry Windows revisi microcode. Serial, UUID, MAC, EK dan hostname tidak dicetak dan tidak masuk ke test, dokumen atau Git. Fixture test memuat signature, leaf CPUID dan topologi model itu sebagai literal; revisi microcode di fixture tetap sintetis (`0A2012F0h`) karena nilai nyata diikat lewat profil terautentikasi. Teks aturan `lab-output/` di `CLAUDE.md`, `AGENTS.md`, `CHECKPOINT.md`, `README.md`, `instruksi-kamu-sekarang.txt` (butir 10), `docs/09` dan `docs/16` belum diubah dan menunggu konfirmasi pemilik, termasuk apakah izin ini mencakup key penandatangan dan bundle yang menurut `docs/16` disimpan di `lab-output/`.

### Fakta mesin lab (tingkat model)

- AMD Ryzen 7 5700X, Family 19h Model 21h stepping 2 (CPUID Fn0000_0001_EAX `00A20F12h`). Satu socket, 8 core/16 thread. Microcode `0A201213h`, seragam pada ke-16 LP menurut registry Windows (`Update Revision`); belum dibaca lewat RDMSR PATCH_LEVEL.
- Fn0000_0001: EBX[23:0] `100800h` (LogicalProcessorCount 16), EDX `178BFBFFh` (HTT diset).
- Fn8000_000A: revisi SVM 1, NASID 32768 (EBX `8000h`), EDX `101BBCFFh`. NP, SVML, NRIPS dan FlushByAsid ada; bit 11 yang reserved di APM Vol. 3 rev. 3.39 ikut diset. VNMI (bit 25) tidak ada.
- Fn8000_0008: EAX `3030h` (alamat fisik dan linear 48 bit), ECX `400Fh` (NC 15, ApicIdSize 4, jadi satu package berisi 16 thread).
- Fn8000_001F: EAX `1780Fh` (SME ada), EBX `173h` (C-bit 51, PhysAddrReduction 5). Bila `SYSCFG.MemEncryptionModeEn` diset, lebar efektif menjadi 43 bit.
- Fn8000_0000_EAX `80000023h`; Fn8000_0023_EAX `0` (MemHmk 0: SME-MK tidak didukung). Diukur user-mode di PC pemilik pada putaran verifikasi review ketiga.
- x2APIC ID 0..15, sama dengan initial APIC ID.
- **Belum terukur:** VM_CR, EFER, SYSCFG dan PATCH_LEVEL lewat MSR. Test memakai asumsi VM_CR `08h` (LOCK=1, SVMDIS=0), SYSCFG `740000h` dan EFER `D01h`. Nilai ini harus diambil per LP pada waktu UEFI (MP services) sebelum gate dipercaya di hardware.

### Yang diimplementasikan

- **Langkah 2a — gate kapabilitas SVM** (`src/vmm/svm/svm_capability.{h,c}`). `lapisid_svm_capability_evaluate()` menilai capture setiap LP sebelum alokasi apa pun. Yang dinilai: binding model dan microcode, keadaan VM_CR/EFER/SYSCFG, fitur NP/NRIPS/NASID, lebar alamat dan SME, keseragaman seluruh LP, serta topologi (x2APIC unik, Vol. 3 Table E-5 dan package lengkap menurut ApicIdSize). Hasilnya ringkasan capability (kini dipakai `vmcb.c`; ledger dan builder NPT belum menerimanya) atau alasan penolakan dengan indeks LP. Modul tidak menjalankan CPUID/RDMSR/WRMSR dan tidak menulis MSR.
- **Langkah 2b — baseline kontrol VMCB** (`src/vmm/svm/vmcb.{h,c}`). Offset Appendix B ditulis little-endian per byte. Vector 3 `94440008h` (INIT, CPUID, INVD, INVLPGA, MSR_PROT, SHUTDOWN), vector 4 `7Fh`, IOPM/MSRPM, ASID, NP_ENABLE, N_CR3 dan TLB_CONTROL flush pertama. `lapisid_vmcb_check_control()` mencocokkan ulang control area sebelum VMRUN. Kewajiban runtime yang belum dapat diperiksa (INIT/R_INIT, pengembalian NMI ke guest, isi minimum MSRPM termasuk SYSCFG, TLB_CONTROL) ditulis di `vmcb.h`.
- **Langkah 3 — kepemilikan halaman terlindungi** (`src/vmm/ept_npt/page_ownership.{h,c}`). Ledger per halaman dengan aturan per pemilik (MSRPM 2 halaman, IOPM 3, VMCB dan host save area per LP). `check_translation` mengikat builder NPT ke ledger. `lapisid_vmcb_check_ownership()` mengikat layout VMCB ke ledger dan builder.

### Review adversarial pertama (gate, VMCB, ledger)

Review pertama dijalankan sebelum bagian di atas difinalkan. Temuan gate dan verdict verifier:

- **F1** (CONFIRMED): VM_CR bit 0–2 (DPD, R_INIT, DIS_A20M; diset SKINIT, §15.27/§15.30.1) wajib nol, bila tidak `AUDIT_REQUIRED` + `VM_CR_SKINIT_STATE`.
- **F2** (CONFIRMED): himpunan LP harus lengkap. Aturan awalnya (jumlah LP kelipatan NC+1) diganti pada review kedua (GATE-1).
- **F3** (CONFIRMED): overlap report diperiksa terhadap seluruh array capture, termasuk lewat 4096 entri.
- **F4** (CONFIRMED): aturan SME. PhysAddrReduction di atas 5 memberi `AUDIT` + `MEMORY_ENCRYPTION_INCONSISTENT`. C-bit harus ≤ 51 dan berada di atau di atas lebar efektif.
- **F5/C4** (CONFIRMED): urutan §15.4 (bit SVM CPUID sebelum VM_CR.SVMDIS).
- **F6** (PLAUSIBLE): SYSCFG bit 19 (MtrrFixDramModEn; per thread menurut PPR 56569 Model 51h, belum diverifikasi untuk Model 21h) dikecualikan dari keseragaman. Perbedaan VM_CR.LOCK tetap `LP_NOT_UNIFORM`.
- **F7** (CONFIRMED): Fn0000_0001 EBX/ECX/EDX diikat ke profil, kecuali initial APIC ID, OSXSAVE, ECX bit 31 (diperiksa sendiri) dan EDX.APIC.
- **F8** (CONFIRMED): Fn8000_0001_EAX diikat ke signature.
- **F9** (CONFIRMED): bit MBZ SYSCFG memberi `SYSCFG_RESERVED`.
- **C1–C6** (CONFIRMED): konstanta dipin ke nilai manual dan sitasi diperbaiki. Semantik SVML ditulis ulang: menurut PPR 56569 (Model 51h, belum diperiksa untuk Model 21h), resep firmware "Disable AMD Virtualization" memberi VM_CR `18h`, yang dilaporkan sebagai `DISABLED_WITH_KEY` karena model lab melaporkan SVML.
- **TG1–TG13, DR1** (CONFIRMED): celah test ditutup.

Pada review itu, logika gate lama gagal tepat pada empat test gate yang baru atau diubah (28 lulus), mutasi gate 62/62 mati dengan Clang dan GCC, dan capture CPUID 16 LP dari mesin lab memberi hasil sesuai harapan pada 17 skenario. Untuk VMCB, 23/23 mutan mati. Untuk ledger, 112 dari 113 mutan mati; satu yang lolos ekuivalen. Ekspektasi test lama yang diubah: SME dengan reduction 48 menjadi `AUDIT`/`MEMORY_ENCRYPTION_INCONSISTENT` (F4); kasus "boleh berbeda per LP" memakai XOR; input `ext_leaf0` memakai literal; nama `EXT_LEAF_RANGE` menjadi `LEAF_RANGE`. Tidak ada negative test yang dihapus atau dilemahkan.

### Review adversarial kedua: 23 temuan, semuanya ditangani

Empat reviewer independen (ledger, VMCB, gate, test) dan verifier adversarial per dimensi memeriksa hasil langkah 2–3. Kelas: defect = perilaku salah yang dapat direproduksi; risiko desain = perilaku sesuai kode tetapi kontrak keamanannya lemah; celah test; dokumentasi.

| ID | Kelas | Verdict | Temuan | Perbaikan |
|---|---|---|---|---|
| LEDGER-01 | defect | CONFIRMED | `release`/`check_claim` menerima "awal klaim" di dalam klaim sebelumnya; `claim`/`allocate` dapat mengambil halaman yang tampak bebas di dalam klaim rusak | Setiap operasi yang membaca atau mengubah record men-decode seluruh ledger dulu; record rusak memberi `AUDIT_REQUIRED` tanpa perubahan |
| LEDGER-02 | risiko desain | CONFIRMED | `check_translation` hanya mengikat metadata; NPT yang memetakan halaman VMCB lolos | `check_translation` menjalankan `lapisid_translation_builder_audit` lebih dulu dan meneruskan statusnya |
| LEDGER-03 | risiko desain | CONFIRMED | Header ledger rusak lolos audit (kepemilikan ganda, batas klaim terangkat, tulis lewat `record_count`) | Header diperiksa ulang pada setiap panggilan: argumen, range, `first_record`, `record_count` |
| LEDGER-04 | dokumentasi | PLAUSIBLE | Tabel pemilik tidak menyebut data host lain | `page_ownership.h`: semua halaman LapisID harus ada di range dan diklaim (`HYPERVISOR_IMAGE`); pemeriksaannya tugas loader, belum ada |
| VMCB-01 | defect | CONFIRMED | `check_ownership` tidak mengaudit builder | Audit ledger lalu `check_translation` (termasuk audit builder) sebelum pemeriksaan klaim |
| VMCB-02 | risiko desain | CONFIRMED | Intercept INIT hanya menunda INIT; perlu VM_CR.R_INIT | Kewajiban runtime di `vmcb.h`: R_INIT, #SX, emulasi INIT/SIPI, teardown |
| VMCB-03 | defect | CONFIRMED | `capability_is_usable` menerima capability yang tidak mungkin dihasilkan gate | Invariant lengkap (LP, revisi, NASID, lebar, SME, flush) |
| VMCB-04 | defect | CONFIRMED | nCR3 (dan MSRPM/IOPM) yang tidak aligned memberi `AUDIT_REQUIRED`, bukan `INVALID_ARGUMENT` | Keempat alamat diperiksa alignment-nya lebih dulu |
| VMCB-05 | risiko desain | PLAUSIBLE | INVD tidak di-intercept | INVD masuk baseline (vector 3 `94440008h`) |
| VMCB-06 | dokumentasi | PLAUSIBLE | Pemeriksaan TLB_CONTROL stateless | Aturan pemakaian `03h`/`01h`/`00h` ditulis sebagai kewajiban runtime |
| VMCB-07 | celah test | CONFIRMED | 13 makro control area tidak dipin | Semua makro control area dan alignment `lapisid_vmcb` dipin |
| GATE-1 | defect | CONFIRMED | Aturan kelipatan NC+1 tidak membuktikan kelengkapan (package sebagian, NC terlalu kecil) | Table E-5 (HTT/NC/LogicalProcessorCount) dan package lengkap menurut ApicIdSize |
| GATE-2 | celah test | CONFIRMED | Lebar NC dan SvmRev tidak dipin | Test 144 thread (NC 8 bit) dan SvmRev EAX `ABCDEFA5h` → `A5h` |
| GATE-3 | defect | CONFIRMED | SVMDIS=1 bersama SVME=1 dilaporkan `UNSUPPORTED`/`DISABLED_WITH_KEY` | SVME diperiksa sebelum SVMDIS: `AUDIT`/`ALREADY_ENABLED` |
| GATE-4 | dokumentasi | CONFIRMED | PPR 56569 dikutip sebagai sumber model lab | Ditandai sebagai PPR Model 51h; aturan memakai pilihan yang lebih ketat |
| TESTS-01 | celah test | CONFIRMED | Sama dengan VMCB-03 | Kasus penolakan per invariant |
| TESTS-02 | celah test | CONFIRMED | Enam register keseragaman tidak pernah divariasikan | Tujuh kasus baru pada LP 5 |
| TESTS-03 | celah test | CONFIRMED | Cabang "records di bawah ledger" tidak diuji | Test overlap dengan ledger di dalam dan di belakang records |
| TESTS-04 | dokumentasi | CONFIRMED | Sama dengan GATE-4 | Sitasi diperbaiki |
| TESTS-05 | defect | CONFIRMED | Sama dengan VMCB-04 | Kasus alignment untuk keempat alamat |
| TESTS-06 | defect | CONFIRMED | 068h–08Fh tidak diperiksa, termasuk bit SBZ 068h | 068h bit 63:2 wajib nol; 070h–08Fh tetap tidak diperiksa (ditulis prosesor) dan diuji dengan blok #VMEXIT |
| TESTS-07 | celah test | CONFIRMED | Sama dengan VMCB-07 | Pin makro |
| TESTS-08 | celah test | CONFIRMED | Klaim beruntun dengan pemilik sama tidak diuji | Dua tabel bersebelahan, release salah satunya, lalu klaim ulang |

Sebelum review kedua, pengujian langkah 3 sudah menambah satu penguatan: `release` dan `check_claim` menolak klaim yang hitungannya terpotong, sama dengan aturan `audit`, karena `release` dapat membebaskan sebagian klaim rusak dan meninggalkan record yatim. Perbaikan LEDGER-01 menggantikannya dengan decode seluruh ledger.

### Review adversarial ketiga: verifikasi perbaikan, 13 temuan

Empat reviewer independen memeriksa kode setelah perbaikan review kedua, masing-masing dengan verifier adversarial. Hasilnya 13 temuan: 12 CONFIRMED (dua pasang duplikat lintas dimensi, jadi 10 masalah berbeda) dan 1 REFUTED. Tidak ada defect perilaku baru pada perbaikan review kedua. Satu risiko desain keamanan yang sudah ada sejak sebelum langkah 2–3 ditemukan dua reviewer secara terpisah.

| ID | Kelas | Verdict | Temuan | Perbaikan |
|---|---|---|---|---|
| LEDGER4-01 = VMCB4-02 | risiko desain | CONFIRMED | Dengan SME aktif dan C-bit ≤ 47 (masih diterima gate, misalnya Fn8000_001F_EBX `16Fh`), leaf NPT ke `P \| 1<<C` untuk halaman terlindungi `P` lolos audit builder, `check_translation` dan `check_ownership`. Entri dengan C-bit 1 dan 0 memetakan halaman fisik yang sama (§7.10.6, §7.10.8; Table 15-30), sehingga guest mencapai VMCB/MSRPM lewat host key. Mesin lab (C-bit 51) tidak terdampak karena builder menolak alamat ≥ 2^48 | `check_translation` menolak setiap alamat mapping yang punya bit di atau di atas lebar ledger (yang wajib diinisialisasi dengan lebar efektif gate; kewajiban pemanggil yang belum diperiksa kode). Test: alias C-bit 47, batas tepat 2^43, dan mapping lama di luar lebar yang tetap ditolak setelah mapping baru (sweep semua posisi log ditambahkan pada verifikasi, TST5-01) |
| GATE4-01 | risiko desain | CONFIRMED | ApicIdSize tidak terikat ke profil. ApicIdSize 0 hanya menuntut jumlah kelipatan NC+1, ApicIdSize yang terlalu besar menggabungkan package, dan package utuh yang hilang tidak terdeteksi | ApicIdSize 0 kini diperlakukan sebagai satu LP per package (pilihan fail-closed yang lebih ketat dari E.5.2; prosesor legacy multi-core ditolak), sehingga hanya NC 0 yang lolos. ApicIdSize yang terlalu besar dan package utuh yang hilang tetap tidak terdeteksi dari CPUID; dicatat sebagai risiko terbuka dengan pilihan untuk pemilik (`docs/18` §7) |
| GATE4-02 | celah test | CONFIRMED | Mutan run-length, leader-only dan distinct×threads lolos | Test package yang di-capture berselang-seling, package tanpa ID lokal 0, dan 20+12 LP dengan ApicIdSize 5 |
| GATE4-03 | defect (klaim) | REFUTED | Package 256 thread ditolak | Sesuai kontrak yang terdokumentasi: LogicalProcessorCount hanya 8 bit |
| GATE4-04 | dokumentasi | CONFIRMED | Header menyatakan aturan dari PPR selalu lebih ketat, padahal SYSCFG bit 19 adalah relaksasi dari PPR Model 51h | Relaksasi itu ditandai belum diverifikasi untuk Model 21h di header, kode dan dokumen, dan dicatat sebagai risiko |
| VMCB4-01 | dokumentasi | CONFIRMED | Kewajiban INIT di `vmcb.h` salah: dengan intercept INIT, VMRUN berikutnya langsung memberi #VMEXIT(INIT) lagi, bukan mengambil INIT secara normal | Ditulis ulang menurut Table 15-12: setelah setiap #VMEXIT(INIT) runtime menjalankan STGI di host mode, menerima #SX, mengemulasikan INIT/SIPI, lalu melanjutkan guest. Saat R_INIT diset dan cara meneruskan NMI dikoreksi lagi pada verifikasi review ketiga (FIX5-03, FIX5-04) |
| LEDGER4-02 = TESTS4-01 | celah test | CONFIRMED | Pemeriksaan ulang header hanya diuji pada `audit` dan `check_claim`. Mutan dengan pemeriksaan header lemah di `claim`, `allocate`, `release` atau `lookup` lolos | `LEDGER_HEADER_DAMAGE` memanggil keenam operasi dan memeriksa bahwa output dan record tidak berubah. Ditambah `check_translation`/`check_ownership` dengan builder nyata |
| LEDGER4-03 | dokumentasi | CONFIRMED | Header mengklaim record rusak tidak pernah membuat halaman yang diklaim tampak bebas. Penulisan ulang yang tetap well-formed tidak terdeteksi | Klaim dipersempit ke record malformed; record wajib berada di memori terlindungi yang hanya ditulis LapisID |
| TESTS4-02 | celah test | CONFIRMED | Urutan "alignment sebelum ledger dan binding" di `check_ownership` tidak diuji | Kasus alignment dengan ledger rusak dan dengan builder yang tidak terikat |
| TESTS4-03 | dokumentasi / keandalan test | CONFIRMED | `paint_stack` di-inline oleh clang -O1 sehingga tidak mengecat frame callee; mutan tetap mati, tetapi lewat sisa stack | Dipanggil lewat function pointer volatile; komentar diperbaiki |
| TESTS4-04 | dokumentasi | CONFIRMED | Komentar test "SVML is fixed to 1 on this model" bersumber dari PPR Model 51h | Kini bersandar pada pengukuran lab (Fn8000_000A_EDX `101BBCFFh`, bit 2); sitasi PPR lain di test diberi label Model 51h |

Perubahan ekspektasi test yang disengaja: kasus ApicIdSize 0 dengan NC di atas 0 (16, 32 dan 4096 LP) sebelumnya lulus dan kini wajib ditolak. Kasus "hanya byte rendah x2APIC ID yang dibandingkan" dan "x2APIC ID di atas 255 dibandingkan utuh" kini memakai satu LP per package (NC 0). Satu negative check, `svm_gate_fails(24, …)` dengan ApicIdSize 0 setelah fixture 32 LP, sempat terhapus pada review ketiga dan dikembalikan pada verifikasinya (DOC5-11). Tidak ada negative test lain yang dihapus atau dilemahkan.

### Verifikasi review ketiga: 25 temuan

Tiga reviewer independen (perbaikan, test, dokumen) memeriksa hasil review ketiga, lalu tiga verifier adversarial mencoba membantah setiap temuan dengan program, mutan atau pemeriksaan teks dan APM sendiri; program dan mutan dibangun dengan Clang dan GCC. Ke-25 temuan CONFIRMED; tiga pasang adalah duplikat lintas dimensi, jadi ada 22 masalah berbeda. Tidak ada defect perilaku: 4 celah test, 1 risiko desain dan 17 masalah dokumentasi. Saran tambahan verifier juga diterapkan: kasus header rusak `records` NULL (mutan ke-13 putaran ini), sweep posisi log untuk TST5-01, serta ketelitian teks INIT/NMI di `vmcb.h`. Setelah itu dua verifier lain memeriksa teks akhir putaran ini (37 klaim). Kode dan test terkonfirmasi; koreksi teksnya sudah diterapkan: sitasi GIF (§15.6, §15.17), broadcast INIT dari firmware, prasyarat mask NMI dan IRET, NMI di EXITINTINFO, APIC_BASE milik guest, intercept NMI pada opsi A di `docs/18` §6, dan beberapa baris tabel ini. Perubahan `vmcb.h` itu hanya komentar: hasil preprocessor `vmcb.c` dan `test_native.c` identik byte demi byte, dan ke-457 anchor mutan tetap cocok tepat satu kali.

| ID | Kelas | Verdict | Temuan | Perbaikan |
|---|---|---|---|---|
| TST5-01 | celah test | CONFIRMED | Pemeriksaan lebar alamat di `check_translation` hanya diuji dengan mapping di luar lebar pada posisi log 0 dan 1; mutan batas loop (misalnya `range_count`, `TABLE_COUNT`, `table_count`, 2 atau 5) lolos dengan Clang dan GCC | Sweep log enam mapping: mapping di 2^43 pada setiap posisi 0–5 wajib `AUDIT_REQUIRED`, enam mapping di dalam lebar wajib `OK`. Komentar test tiga entri tidak lagi mengklaim setiap mapping diperiksa |
| TST5-02 | celah test | CONFIRMED | Pemeriksaan header milik `check_translation` hanya dipaku empat field; menghapus sub-pemeriksaan backend, lebar, jumlah LP, range kosong, urutan range atau `records` NULL hanya mengubah status `INVALID_ARGUMENT` menjadi `AUDIT_REQUIRED` | Enam kasus header rusak baru, masing-masing wajib `INVALID_ARGUMENT`: backend 0, lebar 53, LP 0, tanpa range, range tumpang-tindih, dan `records` NULL (tambahan verifier) |
| TST5-03 | celah test | CONFIRMED | Urutan "alignment sebelum audit" di `check_ownership` tidak terpaku untuk IOPM | `iopm_pa + 10h` dengan ledger yang gagal audit wajib `INVALID_ARGUMENT`; komentar test menyebut IOPM |
| TST5-04 = DOC5-01 | dokumentasi | CONFIRMED | Angka gagal pada implementasi lama basi: salinan draf masih 127 (putaran kedua) dan angka rencana 244 berasal dari revisi test sebelum blok header rusak, dipasangkan dengan jumlah `REQUIRE` file akhir; baseline "sebelum perbaikan review" ambigu (ada dua), hasil kode sebelum review ketiga tidak dilaporkan, dan "setiap REQUIRE" berlebihan karena helper berhenti pada kegagalan pertama | Dihitung ulang dari file test akhir (1109 `REQUIRE`, 1043 pemeriksaan di driver lanjutan): 261 (sebelum review kedua) / 17 (sebelum review ketiga) / 0 (sebelum verifikasi) / 0 (kode baru), identik di Clang dan GCC; batas helper dijelaskan |
| FIX5-01 | risiko desain | CONFIRMED | `SYSCFG.MemEncryptionModeEn` dan `HostMultiKeyMemEncrModeEn` tetap dapat ditulis sampai salah satunya diset (§3.2.1), dan kewajiban MSRPM belum mencakup SYSCFG. Guest yang menyalakannya setelah gate membuat alamat yang sudah lolos `check_translation` menjadi alias halaman terlindungi lewat C-bit (bila C-bit ≤ 47) atau EncrKeyID. Model lab tidak terdampak: C-bit 51 dan Fn8000_0023 bernilai 0 (SME-MK tidak didukung) | Kewajiban MSRPM di `vmcb.h` kini mencakup tulis ke SYSCFG (C001_0010h) beserta alasannya; jaminan lebar di `page_ownership.h` dinyatakan bersyarat. Lebar bebas alias di gate (min(lebar fisik − reduction, posisi C-bit)) tidak diambil: lebar lab turun dari 48 ke 43 bit, prototipe verifier memecahkan 84–197 pemeriksaan, dan tulisan SYSCFG guest tetap harus dicegah karena juga mengubah pengetikan memori MTRR/TOM2 host |
| FIX5-02 = DOC5-09 | dokumentasi | CONFIRMED | Dasar "C-bit dibuang dari alamat" dikutip dari §7.10.5, yang hanya membahas pemeriksaan range MTRR/TOM/IORR | Dasar diganti ke §7.10.4 (C-bit dapat berupa bit alamat), §7.10.6 dan §7.10.8 (mapping C=0 dan C=1 ke halaman fisik yang sama) serta Table 15-30 (NPT menentukan enkripsi di guest mode); komentar dibungkus ≤ 79 kolom |
| FIX5-03 | dokumentasi | CONFIRMED | `vmcb.h` menyuruh runtime mengembalikan NMI ke guest lewat EVENTINJ, padahal `check_control` menolak EVENTINJ bukan nol dan NMI yang diinjeksi tidak memblokir NMI berikutnya (§15.20) | Ditulis ulang: self-NMI lewat ICR setelah CLGI (Table 16-4, 15-10, 15-13), dengan prasyarat dari verifier: local APIC aktif (AE dan EXTD dibaca setiap kali karena APIC_BASE milik guest), simpan/pulihkan doubleword tinggi ICR pada xAPIC, tidak ada IRET host antara exit di handler NMI guest dan VMRUN berikutnya (mask NMI tidak ditukar VMRUN/#VMEXIT), dan NMI di EXITINTINFO juga dikembalikan; alternatif intercept NMI+IRET atau NMI virtualization (lab: VNMI 0) memerlukan baseline lain |
| FIX5-04 | dokumentasi | CONFIRMED | Saat R_INIT diset hanya dibatasi "setelah gate dan sebelum STGI pertama"; begitu R_INIT diset, setiap INIT di host mode menjadi #SX lewat IDT yang sedang aktif, termasuk INIT-SIPI-SIPI dari layanan MP firmware | R_INIT baru diset setelah LP memakai IDT LapisID dengan handler #SX dan tidak ada lagi kode firmware yang mengirim INIT ke LP itu, langsung maupun lewat broadcast all-excluding-self; #VMEXIT disebut sebagai penghapus GIF (§15.6, §15.17; tambahan verifier) |
| FIX5-05 = DOC5-10 | dokumentasi | CONFIRMED | Komentar dan dokumen menyebut "setiap LP adalah package sendiri" sebagai akibat metode legacy ApicIdSize 0, padahal E.5.2 memberi MNLP = NC+1 | Dinyatakan sebagai pilihan LapisID yang lebih ketat dari E.5.2 (ApicIdSize 0 hanya lolos dengan NC 0) di kode, header, komentar test, `docs/18` dan PROGRESS |
| FIX5-06 | celah test | CONFIRMED | Pemeriksaan lebar untuk ledger VMX tidak diuji; mutan "hanya ledger SVM" lolos dengan Clang dan GCC | Test ledger VMX 46 bit: `3FFFFFFFF000h` lolos, 2^46 `AUDIT_REQUIRED` |
| DOC5-02 | dokumentasi | CONFIRMED | Rincian mutasi di draf (jumlah per berkas, kill oleh `REQUIRE` dan oleh crash, atribusi riwayat 10–11 mutan tak terjelaskan, jumlah `REQUIRE`) tidak cocok dengan runner atau file test | Dihitung ulang dari runner akhir (457/445/12; 437 oleh `REQUIRE`, 8 crash) dan file test akhir; mutan crash dijelaskan sebagai penghapus pemeriksaan NULL atau seluruh pemeriksaan header |
| DOC5-03 | dokumentasi | CONFIRMED | `docs/02` menyatakan alamat di atas lebar efektif pasti ditolak, padahal lebar ledger diberikan pemanggil dan tidak diikat ke gate (ledger 48 bit pada capability efektif 43 bit meloloskan alias C-bit); paragraf itu juga menempatkan `check_ownership` sebelum jalur VMRUN yang belum ada dan tidak menyebut bahwa ledger belum terhubung ke lifecycle per-LP | `docs/02` dan PROGRESS menyebutnya kewajiban pemanggil. Pengikatan di kode (`check_ownership` menerima capability dan mewajibkan lebar ledger sama dengan lebar efektif) dicatat untuk integrasi lifecycle per-LP; `docs/02` juga menyebut bahwa jalur VMRUN belum ada dan ledger belum terhubung ke lifecycle per-LP |
| DOC5-04 | dokumentasi | CONFIRMED | Usulan bullet CHECKPOINT menandai "Langkah 2–3" selesai padahal isi MSRPM/IOPM, host/guest state dan publikasi belum ada, istilah langkah tidak terdefinisi, semua temuan disebut "ditangani dengan test", dan batas 512 halaman tidak disebut; `docs/17` tidak mencatat integrasi ledger dengan lifecycle per-LP | Bullet ditulis ulang: judul "bagian host-side" dengan cakupan yang selesai; isi MSRPM/IOPM, host/guest state dan integrasi ledger dicatat sebagai belum dikerjakan; publikasi/flush/rendezvous menjadi langkah 4 dan `#GP(0)`/dispatch langkah 5; batas 512 halaman (2 MiB) dicatat; perbaikan kode dibedakan dari perbaikan teks; `docs/17` mencatat integrasi ledger dengan lifecycle per-LP |
| DOC5-05 | dokumentasi | CONFIRMED | Kewajiban pemanggil dari `page_ownership.h` (scrubbing saat klaim/release, VA dan PA tabel menunjuk halaman yang sama, pemeriksaan ulang tepat sebelum publikasi, memori tabel milik satu builder) tidak ada di `docs/18` dan daftar risiko | Ditambahkan ke `docs/18` dan daftar risiko PROGRESS |
| DOC5-06 | dokumentasi | CONFIRMED | Daftar MSRPM di `docs/18` kehilangan "paling sedikit" dan jalur ICR (x2APIC 830h lewat MSRPM, xAPIC lewat NPT); peta "seluruh RAM dan MMIO" di §6 dan daftar "belum diimplementasikan" di PROGRESS mengabaikannya | Ditambahkan, bersama SYSCFG; §6 melarang pemetaan langsung halaman ICR xAPIC kecuali guest x2APIC dengan MSR 830h di-intercept; daftar PROGRESS memuat penanganan INIT |
| DOC5-07 | dokumentasi | CONFIRMED | Biaya pemeriksaan lebar tidak disebut: setiap leaf NPT dengan C-bit 1 ditolak, jadi memori guest tidak dapat dipetakan terenkripsi dengan host key | Dicatat di `docs/18` dan daftar risiko sebagai batasan desain builder langkah 4 |
| DOC5-08 | dokumentasi | CONFIRMED | "Hasil gate dipakai VMCB, ledger dan NPT", padahal hanya `vmcb.c` yang memakai capability | Dikoreksi: ledger menerima lebar dari pemanggil, builder memakai batas tetap 2^48 |
| DOC5-11 | dokumentasi | CONFIRMED | Review ketiga menghapus satu negative check (`svm_gate_fails(24, …)` dengan ApicIdSize 0), sementara PROGRESS menyatakan tidak ada yang dihapus | Check dikembalikan; pernyataan PROGRESS disesuaikan |
| DOC5-12 | dokumentasi | CONFIRMED | "Fixture test memuat nilai model itu sebagai literal" salah untuk microcode (fixture memakai `0A2012F0h` sintetis); daftar file yang memuat aturan `lab-output/` tidak lengkap | Kalimat dikoreksi; daftar lengkap (termasuk `README.md`) diajukan ke pemilik |
| DOC5-13 | dokumentasi | CONFIRMED | `docs/18` menyebut PATCH_LEVEL per LP belum terukur tanpa kualifikasi, sementara PROGRESS mencatat microcode seragam pada 16 LP | Dikualifikasi: revisi dari registry Windows seragam; RDMSR PATCH_LEVEL per LP di UEFI belum diambil |
| DOC5-14 | dokumentasi | CONFIRMED | Fakta PPR 56569 (Family 19h Model 51h) ditulis sebagai fakta Family 19h | Dilabeli Model 51h, belum diverifikasi untuk Model 21h |
| DOC5-15 | dokumentasi | CONFIRMED | `docs/18` menyebut "P7c langkah 1–3", padahal langkah 1 adalah review bug | Diseragamkan ke langkah 2–3 |

### Bukti

- **Gagal pada implementasi lama.** Driver test lanjutan mengganti `REQUIRE` di badan setiap fungsi test terdaftar dengan versi yang mencatat kegagalan lalu lanjut (33 fungsi, 1043 pemeriksaan). Helper tetap berhenti pada kegagalan pertamanya dan dilaporkan di titik panggil. Test akhir dijalankan dengan header baru terhadap empat versi `page_ownership.c`, `vmcb.c` dan `svm_capability.c`. Terhadap kode sebelum review kedua, header baru hanya menambah tiga makro; perubahan header sesudahnya hanya komentar. Hasil Clang 16.0.6 dan GCC 13.2.0 identik:
  - kode langkah 2–3 sebelum perbaikan review kedua (versi di repository sebelum salinan ini): 261 pemeriksaan gagal di 8 fungsi test, yaitu `review` 2, `rules` 2, `topology` 16, `vmcb_control_initialize` 38, `vmcb_control_check` 9, `allocate_release` 8, `audit` 141 dan `translation_and_vmcb` 45;
  - kode sebelum perbaikan review ketiga: 17 pemeriksaan gagal di 3 fungsi: `rules` 1 dan `topology` 4 (ApicIdSize 0 dengan NC di atas 0), serta `translation_and_vmcb` 12 (alias C-bit 47, batas 2^43, mapping di luar lebar pada enam posisi log, dan ledger VMX 46 bit);
  - kode sebelum perbaikan verifikasi review ketiga, yang perubahan sumbernya hanya komentar: 0 gagal;
  - kode baru: 0 gagal di 33 fungsi.

  Test yang hanya menambah cakupan (TESTS-02/03/07/08, SvmRev, header rusak per operasi, urutan alignment, `paint_stack`, serta test verifikasi review ketiga) lulus pada kode sebelumnya, sesuai harapan; buktinya berasal dari mutan. Angka 244 pada draf sebelumnya berasal dari file test sebelum blok header rusak `check_translation` ditambahkan, jadi tidak dipakai.
- **Mutasi.** 457 mutan pada `svm_capability`, `vmcb` dan `page_ownership` (termasuk konstanta header), dengan verdict identik di Clang dan GCC: 445 mati (437 oleh `REQUIRE`, 8 oleh crash pada test input NULL), 0 mati hanya karena gagal build, 0 tak terjelaskan, dan 12 lolos. Kedua belas yang lolos ekuivalen; alasannya per mutan ada di `docs/18` §5. Mutan baru:
  - review ketiga, 26: 11 pemeriksaan lebar/alias C-bit, 7 pemeriksaan header yang dilemahkan, 2 urutan alignment `check_ownership`, 3 aturan ApicIdSize 0 dan 3 mutan topologi GATE4-02;
  - verifikasinya, 13: 6 batas atau backend loop lebar alamat, 6 sub-pemeriksaan header di `check_translation` (termasuk `records` NULL, tambahan verifier), 1 urutan alignment IOPM. Ke-13 mutan itu lolos pada test sebelum putaran verifikasi dan mati pada test baru, dengan kedua compiler.

  Pada putaran perbaikan review kedua (420 mutan), putaran pertama menyisakan 10–11 mutan tak terjelaskan. Sepuluh di antaranya non-ekuivalen dan kemudian mati oleh test baru (header tanpa range, slot range kosong, alamat di luar range yang beralias ke record 0, klaim ganda pada record terakhir, range 0 dan tabel root pada binding, ASID di atas 64K), sedangkan satu ekuivalen.
- **Perubahan test.** `REQUIRE` 912 → 1040 (review kedua) → 1091 (review ketiga) → 1109 (verifikasinya); fungsi test 32 → 33 (`test_svm_capability_gate_topology`). Literal fixture yang berubah mengikuti aturan baru: vector 3 `94440008h`; fixture 32 LP memakai dua package 16 thread; EBX leaf 1 memuat LogicalProcessorCount yang sesuai.

### Risiko desain dan belum diimplementasikan

Lihat `docs/18-p7c-amd-svm-gate-vmcb-ownership.md` §6–§7. Ringkasnya:

- MSR per LP belum diambil di UEFI.
- Builder NPT masih 4 tabel/2^48. Alias C-bit ditutup di `check_translation`, tetapi bahwa lebar ledger sama dengan lebar efektif gate masih kewajiban pemanggil. Rencananya `check_ownership` menerima capability dan mewajibkan keduanya sama saat ledger diintegrasikan ke lifecycle per-LP (DOC5-03).
- Pemeriksaan lebar mengandalkan SYSCFG yang tidak berubah setelah gate; kewajiban MSRPM kini mencakup tulis ke SYSCFG. Model lab tidak terdampak (C-bit 51 di atas lebar fisik 48, SME-MK tidak didukung).
- Pemeriksaan lebar menolak setiap leaf NPT dengan C-bit 1; memori guest belum dapat dipetakan terenkripsi dengan host key (keputusan langkah 4).
- Ikatan builder–ledger hanya berlaku bila alamat virtual dan fisik setiap tabel menunjuk halaman yang sama, dan harus diperiksa ulang tepat sebelum publikasi; scrubbing halaman saat klaim/release tugas pemanggil dan belum ada.
- ApicIdSize dan jumlah package tidak terikat ke profil (GATE4-01): package utuh yang hilang atau ApicIdSize yang terlalu besar tidak terdeteksi dari CPUID. Pilihannya pencocokan dengan enumerasi LP firmware dan/atau format profil v2; keputusan milik pemilik.
- Relaksasi SYSCFG bit 19 belum diverifikasi untuk Model 21h.
- Record ledger yang ditulis ulang tetap well-formed tidak terdeteksi; record wajib berada di memori terlindungi.
- Belum ada intercept #AC/#DB.
- Struktur host di luar range ledger tidak terlindungi.
- IOMMU adalah tahap tersendiri.
- Belum diimplementasikan: VMRUN dan #VMEXIT, VM_HSAVE_PA dan EFER.SVME, state-save guest, penanganan INIT (R_INIT, STGI di host mode, #SX, emulasi INIT/SIPI dari tulisan ICR guest, pengembalian NMI ke guest), isi MSRPM/IOPM, injeksi `#GP(0)`, dispatch CPUID/MSR, publikasi NPT, flush ASID/TLB, rendezvous seluruh LP, dan pengukuran overhead pada frekuensi kerja (memerlukan runtime lab).

### Verifikasi aktual setelah perubahan

Dijalankan di working tree live setelah tujuh file disalin dari salinan kerja (byte-identik, gaya akhir baris tetap; file lama dicadangkan dengan SHA-256):

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS |
| `sh tools/test-native-msvc-target.sh` | PASS |
| `sh tools/compile-check.sh` | PASS (exit 0) |

Keempat gate native juga lulus di salinan kerja sebelum penyalinan. Loader tetap gagal secara eksplisit: `efi_main` mengembalikan `EFI_ACCESS_DENIED` (dipaku test), `lapisid_vmm_activate()` tidak pernah melewati `BOOT_NOT_AVAILABLE`, dan backend SVM tetap `NOT_INITIALIZED`.

Tidak ada guest, aktivasi hardware atau uji boot.

## Penataan instruksi dan privacy boundary (2026-12-16)

- `CLAUDE.md`, `AGENTS.md`, `instruksi-kamu-sekarang.txt`, `CHECKPOINT.md`, `README.md`, `docs/09`, `docs/15`, dan `docs/16` diselaraskan untuk menjelaskan riset virtualisasi defensif pada mesin lab pemilik, scope review terkait perubahan, pekerjaan host-side yang diizinkan, dan langkah P7c/desain B yang berlaku.
- Instruksi aktif kini memberi izin yang sama: hanya baca `lab-output/baseline*.json`, hanya field hardware yang dibutuhkan, tanpa dump evidence atau mencetak/menyalin identifier asli. Signing key, payload, dan bundle tetap di luar konteks model. `docs/10` memperoleh penunjuk eksplisit ke aturan privasi terkini; hasil historisnya tidak diubah.
- `instruksi-kamu-sekarang.txt` dibatasi pada review modul terkait dan kelanjutan P7c. Ia tidak lagi meminta review seluruh repository pada setiap kelanjutan. Boot, firmware/security settings, driver, penulisan disk, dan aktivitas pihak ketiga tetap memerlukan approval spesifik.
- Tidak ada perubahan source atau script test. `git diff --check` tidak menemukan whitespace error. Gate source tidak dijalankan ulang untuk perubahan dokumentasi ini. Tidak ada pengukuran yang dapat menjanjikan hilangnya refusal pada model lain.

## P7c langkah 2–3 (lanjutan) — peta izin MSR dan I/O SVM (2026-12-16)

Bagian ini melengkapi isi peta izin yang ditunjuk VMCB, sisa "layout VMCB/control" dari butir 6 `instruksi-kamu-sekarang.txt`. Keputusan IOIO_PROT pada vector 3 (`docs/18` §8.8) masih menunggu pemilik. Semua kode tetap host-side: tidak ada VMRUN, RDMSR, WRMSR, IN atau OUT. `lapisid_svm_backend_status()` tetap `NOT_INITIALIZED`, `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE` dan `efi_main` tetap `EFI_ACCESS_DENIED`. Desain, alasan dan risikonya ada di `docs/18-p7c-amd-svm-gate-vmcb-ownership.md` §8.

**Keputusan pemilik (2026-12-16).**

- **Langkah 4:** desain B. NPT dibangun dan diaudit sebelum VMRUN pertama, lalu tidak diubah saat runtime (`docs/18` §6).
- **GATE4-01:** capture dicocokkan dengan daftar LP firmware lebih dulu, lalu dibuat profil v2 bertanda tangan.
- **`lab-output/`:** pemilik memperluas izin baca sampai key penandatangan. Agen tetap tidak membaca key dan bundle, karena:
  - belum ada tugas yang memerlukannya (tool penandatangan dijalankan pemilik);
  - key yang masuk ke konteks AI harus dianggap bocor lalu dirotasi.

  Yang dibaca tetap hanya nilai tingkat model dari `baseline*.json`. Teks aturan di `CLAUDE.md` dan enam file lain belum diubah. Perubahannya menunggu konfirmasi pemilik atas versi yang akan ditulis, karena versi yang dipilih (izinkan semuanya) juga akan mengizinkan sesi berikutnya membaca key ke konteks AI. Izin baca data hardware dari `baseline*.json` (tanpa identitas unik) tercatat di memori agen proyek, jadi berlaku juga di sesi berikutnya; catatan itu juga menyebut bahwa key dan bundle tidak dibaca.

### Desain

Tiga rancangan independen disusun:

- minimal fail-closed;
- allow-list per profil;
- rancangan dari kebutuhan runtime langkah 4–5.

Dua juri, satu dari sisi kebenaran APM dan keamanan dan satu dari sisi engineering dan testability, sama-sama memilih rancangan minimal fail-closed. Spesifikasi akhir disusun dari rancangan itu dengan tambahan dari dua rancangan lain. Spesifikasi itu memperbaiki tiga kesalahan para perancang:

- klaim "§7.10.4 menyatakan peta dibaca tanpa enkripsi" kini ditulis sebagai kesimpulan;
- deskripsi akses yang mencapai bit 10000h–10002h dibuat tepat;
- klaim "tidak ada mutan ekuivalen" diganti dengan satu mutan ekuivalen yang dicatat.

Agen utama menambahkan patch loader microcode (C001_0020h) ke lantai, karena tulisan guest ke MSR itu mengganti microcode LP dan membatalkan binding microcode gate. Setelah review adversarial, tulis ke basis konfigurasi MMIO (C001_0058h) juga masuk lantai (lihat Bukti).

### Yang diimplementasikan

- `src/vmm/svm/permission_maps.{h,c}` (baru):
  - `lapisid_svm_msrpm_initialize/check` dan `lapisid_svm_iopm_initialize/check`;
  - kedua peta diisi FFh di setiap byte, tanpa input policy;
  - `check` mengembalikan `AUDIT_REQUIRED` untuk byte yang bukan FFh dan tidak menulis.

  Header memuat lantai intercept dan kewajiban pemanggil: VA = PA, WB, C-bit 0, dan tanpa penulis DMA.
- `src/vmm/svm/vmcb.h` (komentar saja):
  - kewajiban MSRPM kini merujuk ke builder dan lantai, termasuk baca EFER/VM_CR/VM_HSAVE_PA dan tulis APIC_BASE;
  - ada kewajiban IOPM baru: IOIO_PROT mati, dan pemilik masih harus memilih antara menyalakannya dengan handler IOIO atau memberi pengecualian eksplisit untuk passthrough seluruh port. Pengecualian itu berlaku untuk seluruh platform dan revisi firmware, dan launch wajib menolak platform yang berbeda dari inventaris yang diaudit;
  - ada kewajiban memori peta baru;
  - kalimat "guest memiliki APIC_BASE" diperjelas;
  - dicatat bahwa `check_control` dan `check_ownership` tidak membaca isi peta.
- `tools/test-native.sh`, `tools/test-native-msvc-target.sh` dan `tools/compile-check.sh` menambah `src/vmm/svm/permission_maps.c`.

### Bukti

**Test baru.** Ada enam fungsi baru di `tests/unit/test_native.c`. Jumlah `REQUIRE` naik dari 1109 ke 1287, dan fungsi test dari 33 ke 39.

- `test_svm_permission_map_layout`: ukuran 2000h/3000h dan alignment 4096, ditulis sebagai literal.
- `test_svm_msrpm_image` dan `test_svm_iopm_image`:
  - pemeriksaan pertama dalam proses terjadi sebelum `initialize` mana pun: peta yang setiap byte-nya FFh lolos dan peta 00h ditolak. Urutannya berlawanan untuk kedua jenis peta (MSRPM FFh dulu, IOPM 00h dulu), sehingga `check` yang menolak panggilan MSRPM pertamanya, meloloskan panggilan IOPM pertamanya, menolak selama belum ada peta yang dibangun, atau membandingkan dengan image yang ditinggalkan `initialize` ikut terlihat. `check` yang meloloskan panggilan MSRPM pertamanya tidak dapat dilihat dalam satu proses;
  - membangun peta di atas sampah 00h, 5Ah dan FFh, lalu memastikan penjaga 4096 byte sebelum dan 4096 byte setelah peta tidak berubah;
  - memastikan `check` menolak sampah, lolos setelah `initialize`, dan tidak menulis apa pun (dibandingkan dengan snapshot);
  - menguji argumen NULL;
  - merusak satu byte di setiap tepi range, vektor reserved dan ekor IOPM, lalu memperbaikinya dengan `initialize`; setiap perbaikan diperiksa byte demi byte;
  - dua kerusakan yang menjaga checksum. Pertama, 257 byte dan satu bit lagi, sehingga jumlah 8 dan 16 bit isi peta tetap sama. Kedua, 256 byte dan bit 7 di dua byte yang berjarak 8, sehingga jumlah itu dan juga XOR byte serta word 16, 32 dan 64 bit tetap sama. Kerusakan kedua diulang di setiap blok 256 byte peta;
  - menyapu setiap bit tunggal: 10000h bit MSRPM dan 18000h bit IOPM;
  - merusak satu byte di setiap posisi peta, tepat setelah `check` lolos, lalu memastikan `initialize` memperbaikinya. Nilai kerusakan bergiliran menurut posisi: satu bit dibersihkan (FEh, FDh, ..., 7Fh) atau seluruh byte 00h. Jadi `initialize` terbukti memperbaiki kerusakan satu byte di posisi mana pun, juga sesudah pemeriksaan yang lolos. Kerusakan berbentuk lain hanya diuji pada kasus di atas, dan `check` berbasis hash (CRC dan sejenisnya) hanya tersingkir lewat review kode, bukan test.
- `test_svm_msrpm_floor`:
  - 70 entri, yaitu lantai, keputusan P3 dan tepi range. Setiap entri dicocokkan dengan locator Table 15-8 lokal, dan setiap bitnya diperiksa wajib;
  - pembersihan sebagian byte bersama tetap ditolak, termasuk pembersihan yang hanya mengenai bit di luar lantai;
  - ketiga range menutup bit 0..BFFFh tepat sekali;
  - MSR di luar peta dikenali;
  - setiap MSR tercakup yang keputusan P3-nya bukan `UNSUPPORTED` di-intercept dua arah.
- `test_svm_permission_map_arguments`:
  - peta kedua dari setiap jenis yang belum dibangun (semua 00h) ditolak, tepat setelah peta lain dibangun;
  - `check` menilai isi argumennya sendiri: peta yang setiap byte-nya FFh tanpa `initialize` lolos, dan peta yang baik tetap lolos setelah peta yang terakhir dibangun dirusak;
  - `initialize` tidak menulis di luar argumennya: penjaga 4096 byte sebelum dan 4096 byte setelah kedua peta tetap utuh, setiap pembangunan ulang diperiksa byte demi byte, dan peta lain diperiksa pada byte yang sengaja dirusak serta lewat hasil `check`-nya;
  - penjaga peta kedua bernilai FFh di depan dan di belakang, sehingga `initialize` yang membaca di luar petanya dan melewatkan pengisian ketika menemukan FFh ikut terlihat. Pembacaan di luar peta yang tidak mengubah hasil tidak dapat dilihat test ini.
- `test_svm_permission_maps_with_vmcb`:
  - V3 bernilai `94440008h` dan basis 040h/048h sesuai;
  - tanpa MSR_PROT, `check_control` menolak sementara `msrpm_check` tetap OK;
  - IOIO_PROT yang menyala ditolak `check_control`, sementara `iopm_check` tetap OK.

**Implementasi alternatif.** Driver test lanjutan mengganti `REQUIRE` di badan setiap fungsi test terdaftar dengan versi yang mencatat kegagalan lalu lanjut. Helper tetap berhenti pada kegagalan pertamanya dan dihitung sekali di titik panggil. Driver dijalankan dengan header baru, dan hasil Clang 16.0.6 dan GCC 13.2.0 identik:

| Implementasi | Test sebelum review | Test sekarang |
|---|---|---|
| modul baru | 0 gagal | 0 gagal |
| setiap byte 00h (melewatkan semuanya) | 139 di 3 fungsi | 179 di 4 fungsi |
| hanya kewajiban `vmcb.h` lama (tulis EFER, SYSCFG, HWCR, VM_CR, VM_HSAVE_PA, SVM_KEY dan ICR x2APIC); IOPM nol | 163.968 di 3 fungsi | 164.033 di 4 fungsi |
| FFh hanya pada bagian yang dibaca prosesor (vektor reserved dan ekor IOPM 00h) | 28 di 3 fungsi | 78 di 4 fungsi |
| `initialize` melewatkan pengisian bila byte terakhir FFh | 0 (lolos) | 89 di 4 fungsi |
| `initialize` melewatkan pengisian bila byte setelah ujung FFh | 0 (lolos) | 6 di 1 fungsi |
| `check` membandingkan jumlah 16 bit | 0 (lolos) | 6 di 2 fungsi |
| `check` menilai peta yang terakhir dibangun, bukan argumennya | 0 (lolos) | 10 di 3 fungsi |
| `check` membandingkan dengan image acuan yang diisi `initialize` | 0 (lolos) | 6 di 2 fungsi |
| `check` juga menolak bila peta yang terakhir dibangun rusak | 0 (lolos) | 2 di 1 fungsi |
| `initialize` IOPM melewatkan pengisian bila jumlah 16 bit cocok | 0 (lolos) | 2 di 1 fungsi |
| `check` menolak peta yang tidak dibangun `initialize` | 0 (lolos) | 4 di 3 fungsi |
| `check` membandingkan jumlah 16 bit dan XOR byte | 0 (lolos) | 4 di 2 fungsi |
| `check` membandingkan jumlah 16 bit dan XOR word 64 bit | 0 (lolos) | 4 di 2 fungsi |
| `initialize` melewatkan pengisian bila jumlah 16 bit dan XOR byte cocok | 0 (lolos) | 4 di 2 fungsi |
| `initialize` juga menulis satu byte sebelum peta | 0 (lolos) | 13 di 4 fungsi |
| `initialize` juga menulis 64 byte sebelum peta | 0 (lolos) | 13 di 4 fungsi |
| `check` menolak selama belum ada peta yang dibangun | 0 (lolos) | 1 di 1 fungsi |
| `check` menolak panggilan pertamanya | 0 (lolos) | 1 di 1 fungsi |
| `initialize` MSRPM melewatkan pengisian bila sampel dua byte per 32 byte FFh | 0 (lolos) | 2 di 2 fungsi |
| `initialize` IOPM melewatkan pengisian bila sampel tiga byte per 32 byte FFh | 0 (lolos) | 2 di 2 fungsi |
| `initialize` melewatkan pengisian setelah `check` lolos bila byte pertama dan terakhir FFh | 0 (lolos) | 2 di 2 fungsi |
| `initialize` melewatkan pengisian bila byte lantai dan tepi range FFh | 0 (lolos) | 4 di 2 fungsi |

Angka besar berasal dari sapuan bit yang menghitung setiap bit. Baris 5–8 adalah implementasi salah dari review adversarial, baris 9–12 dari verifikasi perbaikan, dan sebelas baris terakhir dari verifikasi akhir. Test sebelum review meloloskan kesembilan belasnya, dan kesebelas yang terakhir juga lolos test setelah perbaikan kedua. Menurut akibatnya, implementasi itu terbagi tiga:

- **Fail-open:** `check` yang meloloskan peta rusak, yaitu `check` berbasis jumlah 16 bit (dengan atau tanpa XOR), `check` yang menilai peta yang terakhir dibangun, dan `check` yang membandingkan dengan image acuan (sebelum `initialize` pertama acuan itu masih 00h). Varian jumlah + XOR, misalnya, meloloskan peta dengan 256 byte 00h, yaitu 2048 MSR atau port yang dilewatkan.
- **Merusak memori lain:** `initialize` yang menulis sebelum petanya.
- **Fail-closed:** sisanya, yaitu `initialize` yang melewatkan pengisian (peta yang tidak terisi tetap ditolak `check` yang benar) dan `check` yang menolak terlalu banyak. Keduanya tetap melanggar kontrak: hanya isi peta yang menentukan hasil `check`, dan `initialize` menulis setiap byte.

Di luar tabel, ke-51 implementasi salah yang ditulis reviewer dan verifier (26 dari dua putaran sebelumnya, 25 dari verifikasi akhir) gagal pada test sekarang dengan kedua compiler. Dua di antaranya hanya dapat dibangun tanpa `-Werror`, karena helper-nya tidak dipakai.

Modul ini baru, jadi repository belum punya versi lamanya. Yang dibandingkan adalah implementasi yang masih lolos kontrak lama, alternatif desain yang ditolak, dan implementasi salah dari review.

**Mutasi.** Ada 508 mutan. Verdict setiap mutan identik di Clang dan GCC, dan identik dengan putaran sebelum review:

- 457 mutan lama pada `svm_capability`, `vmcb` dan `page_ownership`;
- 51 mutan pada `permission_maps.{c,h}`. Jenisnya: nilai isi; batas, titik awal dan langkah loop isi atau cek; ukuran yang salah per peta; pembacaan atau penulisan melewati ujung; masker bit; verdict terbalik atau tetap; penanganan NULL; ukuran array ±1; dan struct tanpa alignment halaman.

Hasil keseluruhan: 495 mati (483 oleh `REQUIRE`, 12 crash pada test NULL), 13 lolos dan semuanya ekuivalen, 0 tak terjelaskan, 0 anchor error. Dari 51 mutan `permission_maps`, 46 mati oleh `REQUIRE`, 4 crash pada test NULL, dan 1 ekuivalen. Mutan ekuivalen itu mengganti `!=` dengan `<` pada perbandingan byte dengan FFh; untuk `uint8_t`, `x < 0xFF` berlaku tepat bila `x != 0xFF`. Setiap mutan hanya mengubah satu potongan teks, jadi implementasi salah dari review, yang menambah logika baru, diuji terpisah (tabel di atas).

**Hygiene.**

- Objek target MSVC `-ffreestanding` (-O1 sampai -O3) tidak mengimpor simbol.
- Perubahan `vmcb.h` hanya komentar, begitu pula perubahan `permission_maps.{h,c}` setelah review. Keluaran `clang -E -P` dari `vmcb.c`, `svm_backend.c`, `page_ownership.c`, `permission_maps.c` dan `test_native.c` sebelumnya identik sebelum dan sesudahnya.
- Hasil kelima gate wajib ada di `PROGRESS.md`.

**Review adversarial.** Tiga reviewer (kode dan test, fakta APM, dokumen dan aturan) memeriksa perubahan ini, dan tiga verifier independen menguji setiap temuan. Hasilnya 24 temuan (22 masalah berbeda, karena dua pasang menunjuk hal yang sama): 13 terkonfirmasi, 11 masuk akal, dan tidak ada yang dibantah. Tidak ada cacat di kode `permission_maps.c`. Semua temuan ditindaklanjuti:

- **Test (4).** Empat implementasi salah lolos test lama: `check` yang menilai peta lain, dua varian `initialize` yang melewatkan pengisian, dan `check` berbasis jumlah 16 bit. Kini keempatnya gagal (tabel di atas). Satu kasus byte bersama kini benar-benar hanya mengenai bit di luar lantai.
- **Lantai (1).** Tulis ke C001_0058h (basis konfigurasi MMIO) memenuhi alasan yang sama dengan IORR dan TOP_MEM, jadi masuk lantai.
- **Klaim berlebihan (9).**
  - `docs/17` menyebut IOPM "meng-intercept semuanya", padahal prosesor tidak membacanya selama IOIO_PROT mati. Komentar yang sama di `permission_maps.c` ikut diperbaiki.
  - Header memasangkan pemeriksaan IOPM dengan MSR_PROT; yang benar IOIO_PROT.
  - Kualifikasi "di CPL 0", "kesimpulan" untuk SME, "belum ada pemanggil" untuk pemeriksaan ulang, dan "melengkapi" untuk butir 6 kini ditulis.
  - Alasan clean bit tidak lagi menarik kesimpulan yang tidak dinyatakan APM.
- **Desain (6).**
  - Opsi IOIO_PROT mati kini ditulis apa adanya: passthrough seluruh ruang port yang tidak dapat dibatasi per perangkat, jadi hanya bisa berupa pengecualian eksplisit pemilik. Rekomendasinya A.
  - Aturan RIP langkah 5: RIP = nRIP hanya untuk akses yang diemulasikan sampai selesai; `#GP(0)` membiarkan RIP pada instruksinya.
  - `check_control` dinyatakan berjalan sebelum setiap VMRUN, sedangkan pemeriksaan isi peta dan `check_ownership` hanya saat launch.
  - Urutan launch kini punya rendezvous: tidak ada VMRUN sebelum semua LP lolos.
  - SPEC_CTRL punya capability sendiri (aktif di lab) dan kewajiban pengisian field VMCB-nya.
  - Jalur emulasi TSC diserahkan ke model timer (docs/15 §4.3).
- **Ketepatan (4).** Klasifikasi MSR P-state dan watchdog (APM, bukan PPR), daftar byte bersama, catatan izin `lab-output/`, dan komentar test.

**Verifikasi perbaikan.** Setelah perbaikan pertama, tiga verifier independen memeriksa ulang ke-24 temuan: 21 tuntas dan 3 sebagian (opsi IOIO B, relaksasi TSC_OFFSET dan paragraf byte bersama). Mereka juga mencatat 16 hal baru (13 masalah berbeda), antara lain aturan single-step (TF 1 menghasilkan `#DB`) pada jalur emulasi, SPEC_CTRL yang bergantung pada capability, kata "akses MSR" yang terlalu luas, angka review yang salah, dan empat implementasi salah lain yang lolos test (baris 9–12 tabel). Semuanya diperbaiki.

**Verifikasi akhir.** Tiga verifier lain memeriksa perbaikan kedua. Dari 19 item, 17 tuntas dan 2 sebagian: kalimat SPEC_CTRL di `PROGRESS.md`, serta dua pembangunan ulang yang belum diperiksa dan klaim `initialize` yang terlalu luas. Mereka mencatat 17 hal baru (14 masalah berbeda), dan semuanya ditindaklanjuti:

- **Test (5).** Sebelas implementasi salah lolos test (sebelas baris terakhir tabel): `check` jumlah + XOR, `initialize` yang menulis sebelum peta, `initialize` yang melewatkan pengisian berdasarkan sampel byte atau hasil `check` sebelumnya, dan `check` yang menolak panggilan pertamanya atau menolak selama belum ada peta yang dibangun. Test kini menutup keempat celah itu. Selain itu, kedua pembangunan ulang kini diperiksa byte demi byte, dan kalimat tentang driver lanjutan diperbaiki.
- **Fakta manual (2).** Aturan jalur emulasi (§8.6) kini juga mewajibkan RFLAGS.RF dibersihkan (§3.1.6, §15.5.1). Aturan single-step kini mencatat DebugCtl.BTF dan pengosongan DR6.B3–B0.
- **Dokumen (4).** Batas hot-plug opsi B, kalimat SPEC_CTRL di `PROGRESS.md`, ringkasan kewajiban IOPM, dan langkah 4 di `CHECKPOINT.md` (desain B, tanpa shootdown runtime).
- **Skrip pemasangan (2).** Skrip kini membangun ulang dokumen dari sumber mentahnya dan menolak isian kosong. Penulisannya all-or-nothing, dengan pemulihan otomatis dari cadangan bila ada yang gagal.

**Pemeriksaan penutup.** Ke-19 perbaikan di atas dinyatakan tuntas, tanpa cacat kode baru. Sepuluh catatan kecil ditutup: penjaga belakang kini 4096 byte (sebelumnya 64 byte, dengan padding yang tidak diperiksa), sapuan satu byte kini membersihkan setiap bit secara bergiliran, kerusakan yang menjaga checksum digeser ke setiap blok 256 byte, angka tabel dihitung ulang dengan test akhir (Clang dan GCC identik), dan klaim dokumen tentang urutan panggilan pertama, peta lain dan batas hot-plug dipersempit. Dua implementasi salah tambahan dari pemeriksa diuji: yang melewatkan pengisian berdasarkan bit 0, 1 dan 7 gagal; yang selalu meloloskan panggilan `check` pertamanya lolos, sesuai batas satu proses yang disebut di atas.
- **Memori agen (1).** Catatan izin `lab-output/` diselaraskan: hanya `baseline*.json`, tanpa key dan bundle.

Setelah perbaikan ini, modul baru lolos test sekarang dengan Clang dan GCC, sedangkan ke-51 implementasi salah dan ketiga alternatif desain gagal.

### Risiko desain dan belum diimplementasikan

Lihat `docs/18` §8.8. Ringkasnya:

- **IOIO_PROT mati (risiko lama, tinggi).** Port I/O guest, termasuk konfigurasi PCI CF8h–CFFh, belum dimediasi. Sebelum VMRUN pertama pemilik memilih: menyalakan IOIO_PROT dengan handler (rekomendasi, sesuai aturan fail-closed) atau memberi pengecualian eksplisit untuk passthrough seluruh port, yang tidak dapat dibatasi per perangkat dan mewajibkan launch mencocokkan inventaris perangkat dan revisi firmware yang diaudit. Perangkat yang di-hot-plug setelah launch tetap lolos pencocokan itu.
- **Biaya exit.** Setiap RDMSR/WRMSR guest di CPL 0 menjadi exit dan biayanya belum diukur. Urutannya: ukur, optimalkan jalur exit, baru audit passthrough. Kompensasi waktu tidak dipakai.
- **SME.** Atribut enkripsi pembacaan peta oleh prosesor hanya kesimpulan; peta wajib ditulis lewat mapping C-bit 0.
- **Urutan bit.** Urutan bit dalam byte MSRPM diambil dari konvensi IOPM dan perlu dikonfirmasi sebelum passthrough pertama.
- **Belum diimplementasikan:**
  - handler exit MSR dan IOIO, dengan aturan RIP, RFLAGS (RF, TF), DR6 dan EVENTINJ di `docs/18` §8.6;
  - encoder `#GP(0)` dan `#DB` (trap single-step), serta relaksasi `check_control` berupa daftar tepat encoding yang boleh diinjeksi;
  - relaksasi TSC_OFFSET bila model timer (docs/15 §4.3) memilih emulasi lewat offset;
  - pengambilan VM_HSAVE_PA dan TSC Ratio per LP;
  - allow-list passthrough bertanda tangan;
  - alokasi dan mapping halaman peta di UEFI;
  - urutan launch yang memanggil pemeriksaan ini, dengan rendezvous yang menahan VMRUN pertama sampai semua LP lolos;
  - pengisian SPEC_CTRL guest di VMCB (6E0h) sebelum VMRUN pertama bila SpecCtrl = 1. Gate belum mewajibkan bit 20, jadi langkah state guest memilih antara mewajibkannya di gate atau menyimpan dan memulihkan SPEC_CTRL fisik di sekitar VMRUN (`docs/18` §8.6).

### Verifikasi aktual setelah perubahan

Dijalankan di working tree live setelah tiga belas file disalin dari salinan kerja (byte-identik, gaya akhir baris tetap). Sebelas file lama dicadangkan dengan SHA-256, dan dua file baru dicatat:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS |
| `sh tools/test-native-msvc-target.sh` | PASS |
| `sh tools/compile-check.sh` | PASS (exit 0) |

Keempat gate native juga lulus di salinan kerja sebelum penyalinan. Loader tetap gagal secara eksplisit: `efi_main` mengembalikan `EFI_ACCESS_DENIED`, `lapisid_vmm_activate()` tidak pernah melewati `BOOT_NOT_AVAILABLE`, dan backend SVM tetap `NOT_INITIALIZED`.

Tidak ada guest, aktivasi hardware atau uji boot.

## P7c langkah 4 (desain B) — ruang alamat NPT lengkap, host-side (2026-12-17)

Pemilik memilih desain B (`docs/18` §6, 2026-12-16): NPT lengkap dibangun dan diaudit sebelum VMRUN pertama, lalu tidak pernah diubah saat runtime. Potongan ini mengerjakan bagian host-side: membangun, mengaudit dan mengikat NPT ke ledger dan capability, serta mengikat N_CR3 setiap LP ke root yang sama. VMRUN, flush TLB dan rendezvous belum ada. Desain dan kontrak lengkap ada di `docs/18` §9.

### Pemeriksaan sebelum perubahan

- Kode yang diubah dan dependensinya dibaca: `translation_builder`, `page_ownership`, `vmcb`, `svm_capability`, `lp_state`, `svm_backend` dan `permission_maps`. Builder P7b memegang empat tabel 4 KiB, jadi paling banyak memetakan 2 MiB. Karena itu desain B membutuhkan modul baru, bukan perluasan builder itu.
- Gate wajib di working tree live sebelum perubahan: 97 test Python OK; self-test `PASS_NEGATIVE_CONTROLS`; native Clang PASS; target MSVC PASS; compile-check exit 0.
- Fakta encoding diambil dari AMD64 APM Vol. 2 (24593) rev. 3.46 (Oktober 2026): §5.3.3–§5.3.4 dan Gambar 5-20 s.d. 5-23 dan 5-29 (format entri long mode), §5.4.1 (PAT, A/D, NX, bit reserved), §7.7.4 (MTRR di dalam halaman besar), §15.16.1 (TLB_CONTROL), dan §15.25.3–§15.25.9 (mode walk nested, N_CR3, walk tabel guest sebagai tulisan user, kombinasi atribut dan tipe memori). Tidak ada layout VMX yang dipakai.
- Tidak ada defect baru yang ditemukan di kode lama. Risiko terbuka DOC5-03 (`docs/18` §7) tertutup pada jalur desain B; lihat di bawah.

### Yang diimplementasikan

- **`src/vmm/svm/npt_space.{h,c}` (baru).** `required_tables`, `build`, `audit`, `lookup` dan `check_binding`.
  - Model: identitas GPA = SPA, region menaik dengan satu set izin dan satu indeks PAT, dan range ledger yang tidak present.
  - Leaf 2 MiB bila satu blok utuh berada dalam satu region tanpa halaman terlindungi; selain itu leaf 4 KiB. Tidak ada leaf 1 GiB.
  - A dan D diset lebih dulu. Pool dibagikan depth-first.
  - Audit menghitung ulang setiap entri. Lookup adalah decoder ketat dengan cara walker nested.
  - Semua pemeriksaan input sebelum tulisan pertama. Bila build gagal, pool dan `*space` tidak berubah.
- **`lapisid_page_ledger_check_table_pool`** (`page_ownership.{h,c}`). Pool harus sama tepat dengan halaman `TRANSLATION_TABLE` ledger, dalam satu pass.
- **`lapisid_vmcb_check_npt_ownership`** (`vmcb.{h,c}`). Padanan `check_ownership` untuk desain B: binding space, N_CR3 = root, dan klaim VMCB/MSRPM/IOPM.
- **`lapisid_svm_capability_check`** (`svm_capability.{h,c}`). Aturan `capability_is_usable` dipindah dari `vmcb.c` tanpa perubahan logika, sehingga `vmcb.c` dan `npt_space.c` memakai aturan yang sama.
- **Script gate.** `npt_space.c` ditambahkan ke `tools/test-native.sh`, `tools/test-native-msvc-target.sh` dan `tools/compile-check.sh`.

**DOC5-03.** Sebelumnya tidak ada kode yang memeriksa bahwa lebar ledger sama dengan lebar efektif capability. `lapisid_vmcb_check_ownership` (P7b) tidak menerima capability, jadi ledger 52 bit dengan capability 48 bit tidak terlihat olehnya. Pada jalur desain B, build, `required_tables`, `check_binding` dan `check_npt_ownership` kini menolak ledger seperti itu dengan `AUDIT_REQUIRED`.

- **Test.** Ledger 47 dan 52 bit dengan capability 48 bit; ledger 48 bit dengan SME 43 bit dan sebaliknya; dan ledger 43 bit pada space 48 bit dengan lebar guest 40.
- **Mutan.** M38, M39 dan M42 mati.

Jalur P7b tidak diubah dan tidak dipakai untuk launch desain B.

### Bukti

- **Test.** Tujuh fungsi baru di `tests/unit/test_native.c`. Jumlah `REQUIRE` naik dari 1287 ke 1730, dan fungsi test dari 39 ke 46. Cakupannya ada di `docs/18` §9.6:
  - setiap entri dari 16 tabel dibandingkan dengan nilai yang ditulis tangan;
  - lookup dibandingkan dengan oracle region dan range pada tepi, blok 2 MiB dan setiap GiB di bawah 2^48;
  - setiap perubahan satu bit pada empat jenis entri;
  - tamper deskripsi, region dan pool;
  - setiap aturan input, dengan pemeriksaan tanpa tulisan;
  - lebar guest 40 dan SME 43;
  - range di batas 2 MiB;
  - binding per LP.
- **Mutasi.** Alatnya ada di luar repo, di `lapisid-work/round17/mutation/run_mutants.py`. Ada 85 mutan dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0: 83 mati dan 2 ekuivalen. Mutan ekuivalen pertama adalah urutan PA di build, karena `check_table_pool` memeriksanya lagi dengan status sama. Yang kedua adalah pemeriksaan ulang pasca-walk build, yang tidak dapat dicapai. Saat merencanakan mutan, lima celah test ditemukan dan ditutup sebelum run:
  - tabel cadangan yang berisi leaf;
  - relabel halaman tabel yang diimbangi klaim tabel lain;
  - range yang berakhir atau dimulai di batas 2 MiB;
  - space dengan range tambahan;
  - space dengan lebar efektif sendiri yang berbeda.

### Risiko desain dan belum diimplementasikan

- **Sisi launch belum ada.** Pemeriksaan seluruh LP sebelum VMRUN pertama, rendezvous dengan rollback seluruh LP, penulisan TLB_CONTROL 00h setelah flush pertama, region dari memory map UEFI yang dipecah di batas MTRR, dan pengecualian halaman local APIC (`docs/18` §9.4).
- **Kewajiban runtime belum diperiksa kode:** EFER.NXE host = 1, CR4.LA57 = 0, PAT host sesuai indeks region, dan mapping pool WB dengan C-bit 0 dan VA = PA (`docs/18` §9.5).
- **Ukuran.** Pool paling banyak 65536 tabel. Seluruh 2^48 dengan leaf 2 MiB membutuhkan 262.657 tabel dan ditolak. Leaf 1 GiB tidak dipakai.
- **Tidak berubah:** keputusan IOIO_PROT (`docs/18` §8.8), GATE4-01 (berikutnya: pencocokan capture dengan daftar LP firmware, lalu profil v2), IOMMU/DMA, dan intercept #AC/#DB.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS |
| `sh tools/test-native-msvc-target.sh` | PASS |
| `sh tools/compile-check.sh` | PASS (exit 0) |

Setelah penyalinan ke live: 13 file live lama dicadangkan ke `lapisid-work/live_backup_18` beserta SHA-256-nya, lalu `diff -rq` menunjukkan live identik byte dengan staging (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`). Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Komit `35ebc88` di cabang `p7c-step4-npt-design-b` (didorong ke `origin`, bukan `main`).

## P7c langkah 4 (desain B) — keputusan launch seluruh LP, host-side (2026-12-17)

Potongan kedua desain B adalah keputusan rendezvous BSP sebelum VMRUN pertama (`docs/18` §9.4 langkah 3). Keputusan itu memeriksa tiga hal:

- semua LP sudah melapor ke grup P7a dan belum ada yang aktif;
- binding space diperiksa sekali untuk seluruh grup;
- setiap VMCB mempublikasikan N_CR3 = root yang sama, dengan TLB_CONTROL tepat flush pertama.

Setiap penolakan dicatat ke grup, sehingga tidak ada LP yang dapat ditandai aktif dan seluruh LP di-rollback. IPI, penantian dengan timeout, serialisasi laporan LP dan VMRUN belum ada.

### Pemeriksaan sebelum perubahan

- Kode yang diubah dan dependensinya dibaca: `lp_state.{h,c}` (P7a), `vmcb.{h,c}`, `page_ownership.h`, `npt_space.h`, serta `docs/18` §8.5 dan §9.4.
- P7a sengaja tanpa rendezvous. `mark_active` hanya mewajibkan grup `PREPARING` dan LP `PREPARED`, dan test P7a memodelkan LP aktif di samping LP yang belum prepared, yaitu kegagalan setelah sebagian LP diluncurkan. Karena itu tidak ada gerbang rilis baru di P7a, dan semantik P7a tidak berubah. Keputusan launch memakai grup P7a apa adanya, dan penolakan dicatat lewat `lapisid_lp_group_fail`, yang membuat `mark_active` ditolak.
- Memanggil `check_npt_ownership` per LP di BSP berarti mengaudit seluruh space sekali per LP. Aturan klaim VMCB/MSRPM/IOPM dipindah ke satu helper statis yang dipakai keduanya, dan binding diperiksa sekali.
- Ledger hanya menerima satu klaim MSRPM dan satu klaim IOPM, sehingga kesamaan peta antar LP sudah tersirat dari pemeriksaan klaim. Pemeriksaan kesamaan tersendiri hanya akan menjadi mutan ekuivalen, jadi tidak ditambahkan.
- Tidak ada defect baru di kode lama yang dibaca.

### Yang diimplementasikan

- **`lapisid_vmcb_check_launch`** (`vmcb.{h,c}`). Urutan dan status ada di `docs/18` §9.4. Kegagalan dicatat ke grup terhadap LP pertama yang gagal, atau `LAPISID_LP_INDEX_UNKNOWN`. Grup yang sudah gagal mempertahankan kegagalan pertamanya. Selain catatan itu, tidak ada yang ditulis.
- **`npt_claims_hold`** (statis di `vmcb.c`). Aturan klaim yang kini dipakai `check_npt_ownership` dan `check_launch`. Perilaku `check_npt_ownership` tidak berubah: semua test lama lulus, dan kedelapan mutannya mati.
- **Dokumentasi.** Komentar `vmcb.h` (urutan launch dan kewajiban TLB_CONTROL) dan `npt_space.h` (publikasi), `docs/18` §8.5 dan §9 (status, tabel API, §9.4–§9.7), serta `CHECKPOINT.md`.

### Bukti

- **Test.** `test_vmcb_check_launch` dan lima helper. Jumlah `REQUIRE` naik dari 1730 ke 1910, dan fungsi test dari 46 ke 47. Cakupannya ada di `docs/18` §9.6. Setiap kasus gagal memeriksa status, LP yang dicatat, tidak adanya tulisan ke VMCB, record LP, ledger, space dan tabel, serta rollback seluruh LP.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_launch.py`, di luar repo. Ada 47 mutan, dan semuanya mati dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Empat di antaranya mati karena akses NULL.
  - Run pertama (48 mutan) menemukan pemeriksaan NULL VMCB yang ekuivalen, karena `check_control` sudah menolak NULL dengan status dan LP yang sama. Pemeriksaan itu dihapus.
  - Satu snippet mutan juga cocok di `check_ownership` P7b, sehingga mutannya tidak jalan. Snippet diperbaiki, dan mutannya mati di run ketiga.
  - Dua celah test ditemukan saat merencanakan mutan dan ditutup sebelum run: grup rusak dengan jumlah LP 0, dan capability yang dinilai sebelum grup.

### Risiko dan belum diimplementasikan

- **Bagian runtime belum ada.** IPI, penantian dengan timeout, serialisasi laporan LP ke grup, VMRUN, `mark_active` setelah VMRUN, dan penulisan TLB_CONTROL 00h.
- **VA = PA untuk `vmcbs[i]`.** Pointer ganda ditolak, tetapi kecocokan pointer dengan `layouts[i].vmcb_pa` tidak dapat diperiksa host-side (`docs/18` §9.5).
- **Di luar keputusan launch.** Isi MSRPM/IOPM tidak diperiksa ulang di rendezvous (`docs/18` §8.5 langkah 1), dan host save area per LP belum termasuk.
- **Berikutnya.** Region dari memory map UEFI dan MTRR tanpa halaman local APIC, kewajiban NXE/PAT/LA57 host, dan GATE4-01(a): pencocokan capture dengan daftar LP firmware.
  - Untuk GATE4-01(a), halaman spesifikasi resmi (ACPI MADT, UEFI PI MP Services) di uefi.org menolak fetch otomatis (HTTP 403). Field yang dipakai harus dikutip dari salinan spesifikasi yang dapat dibaca, bukan dari ingatan.
- **Tidak berubah.** Keputusan IOIO_PROT (`docs/18` §8.8) dan IOMMU/DMA.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live: 7 file live lama dicadangkan ke `lapisid-work/live_backup_19` beserta SHA-256-nya, lalu `diff -rq` menunjukkan live identik byte dengan staging (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`). Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang menyebut keputusan launch seluruh LP.

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## GATE4-01 (a) — pencocokan capture dengan daftar LP firmware, host-side (2026-12-17)

Pemilik memilih (2026-12-16) menutup GATE4-01 lewat (a) pencocokan capture dengan daftar LP firmware lebih dulu, lalu (b) profil v2 bertanda tangan. Potongan ini mengerjakan bagian (a) yang dapat diuji host-side: fungsi murni yang membandingkan capture yang diterima gate dengan salinan daftar MP services dan struktur prosesor MADT. Platform layer yang menyalin daftar itu di UEFI dan parser MADT belum ada.

### Pemeriksaan sebelum perubahan

- Kode yang dibaca: `svm_capability.{h,c}` (urutan gate, identitas LP, aturan package `packages_are_whole`) serta fixture dan test topologi gate (`svm_test_packages`, `svm_test_move_lp`). Pencocokan memakai aturan package gate yang sama: x2APIC ID di atas ApicIdSize LP 0. ApicIdSize 0 menjadikan setiap LP package sendiri.
- **Sumber.** uefi.org menolak unduhan otomatis halaman HTML ACPI 6.5 dan PDF PI 1.8 serta ACPI 6.5 (HTTP 403). Pemblokiran itu tidak diakali. Definisi diambil dari EDK2 dan ACPICA yang dipaku per commit (`docs/18` §10.2). Berkasnya diunduh ke direktori kerja sementara di luar repo, dan yang masuk repo hanya fakta yang dikutip.
- Dua hal dari implementasi referensi memengaruhi desain:
  - EDK2 mengisi ProcessorId dengan APIC ID utuh, walaupun teks header masih menyebut "only the lower 8 bits". Karena itu ProcessorId dibandingkan dalam 64 bit.
  - EDK2 menurunkan Location dari field topologi CPUID. Karena itu aturan package adalah cek konsistensi, bukan bukti independen untuk ApicIdSize.
- Tidak ada defect di kode lama yang dibaca.

### Yang diimplementasikan

- **`lapisid_svm_firmware_lp_match`** (`src/vmm/svm/firmware_lp_match.{h,c}`), dengan record `lapisid_firmware_processor` (ProcessorId, StatusFlag, Location.Package) dan `lapisid_madt_processor` (tipe, APIC ID, Flags), serta laporan dengan alasan, indeks LP dan indeks entri firmware. Urutan dan status ada di `docs/18` §10.3. Secara ringkas:
  - prosesor enabled di MADT harus tepat sama dengan LP yang di-capture, masing-masing disebut sekali;
  - MP services harus mendaftar LP yang sama dalam urutan capture, semuanya enabled dan healthy, dengan satu BSP;
  - pengelompokan package firmware harus sama dengan gate;
  - struktur yang tidak enabled tetapi Online Capable ditolak;
  - nilai reserved ditolak.
- **Build.** Ketiga script (`test-native.sh`, `test-native-msvc-target.sh`, `compile-check.sh`) mengompilasi file baru.
- **Dokumentasi.**
  - Komentar `svm_capability.h`: catatan topologi gate kini merujuk ke pencocokan.
  - Komentar `vmcb.h`: INIT/SIPI guest, baik ditujukan ke satu APIC ID maupun broadcast, tidak boleh mencapai APIC fisik.
  - `docs/18` (judul, status, §7 dan §10 baru), `docs/02` §2, dan `CHECKPOINT.md`.

### Bukti

- **Test.** `test_svm_firmware_lp_match` dan helper `fw_match_overlaps`. Jumlah `REQUIRE` naik dari 1910 ke 2017, dan fungsi test dari 47 ke 48. Cakupannya ada di `docs/18` §10.6. Dua kasus GATE4-01 dipaku: gate meloloskan capture itu, dan pencocokan menolaknya.
  - Satu package dari dua.
  - ApicIdSize 5 yang menggabungkan ID 0..7 dan 10h..17h.
  - Dua daftar firmware yang sama-sama setuju dengan capture yang salah tetap lolos. Batas ini dipaku sebagai test dan dicatat sebagai risiko.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_fwlp.py`, di luar repo. Ada 70 mutan, dan semuanya mati dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Satu di antaranya mati karena akses NULL (capture NULL).
  - Percobaan pertama memakai `python -I` dan tidak menjalankan satu mutan pun. Mode isolasi tidak memasukkan direktori runner ke `sys.path`, sehingga impor modul dasarnya gagal, dan `tail` di akhir perintah menyembunyikan exit status. Run diulang tanpa `-I`, karena runner adalah script sendiri di direktori yang hanya berisi script itu.
  - Empat celah test ditemukan saat merencanakan mutan dan ditutup sebelum run: capture LP 1 yang mengulang LP 0, selisih package di LP 1, ApicIdSize 8, dan MADT kosong dengan `report` di atas byte-nya.
  - Pemeriksaan `size == 0` di helper overlap dihapus, karena tidak pernah benar.
- **Catatan alat.** `tests/unit/test_native.c` di working tree memakai CRLF dari checkout Git (`core.autocrlf=true`), sedangkan file sumber lain LF. Commit menormalkan keduanya ke LF. `grep` di Git Bash tidak dapat dipakai untuk menghitung CR, karena membaca dalam mode teks. Penghitungan dilakukan dengan Python.

### Risiko dan belum diimplementasikan

- **Belum ada sumber data nyata.** Platform layer yang memanggil `GetNumberOfProcessors`/`GetProcessorInfo` belum ada, parser MADT dengan batas juga belum ada, dan keputusan launch (`lapisid_vmcb_check_launch`) belum menuntut bukti pencocokan (`docs/18` §10.5).
- **Firmware dipercaya.** Prosesor yang dihilangkan kedua daftar tidak terdeteksi. Kewajiban runtime di `vmcb.h`: INIT/SIPI guest tidak boleh mencapai APIC fisik.
- **ApicIdSize belum terikat ke model.** Pada firmware turunan EDK2, aturan package hanya cek konsistensi. Pengikatan ke model lab menunggu (b) profil v2.
- **MADT lab belum pernah dibaca.** Struktur duplikat untuk satu APIC ID ditolak (`AUDIT_REQUIRED`), dan bit 1 pada struktur yang tidak enabled ditolak (`UNSUPPORTED`). Bila firmware lab melakukan salah satunya, launch ditolak sampai diaudit.
- **Teks spesifikasi belum dibaca.** Fakta berasal dari implementasi referensi dan dapat dicocokkan pemilik dengan salinan spesifikasi.
- **Berikutnya.** Parser MADT dengan batas, lalu GATE4-01 (b) profil v2. Region dari memory map UEFI dan MTRR tanpa halaman local APIC, serta kewajiban NXE/PAT/LA57 host, tetap menunggu.
- **Tidak berubah.** Keputusan IOIO_PROT (`docs/18` §8.8) dan IOMMU/DMA.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live: 10 file live lama dicadangkan ke `lapisid-work/live_backup_20` beserta SHA-256-nya (dua file baru belum ada di live). Lalu `diff -rq` menunjukkan live identik byte dengan staging (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`). Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang menyebut pencocokan daftar LP firmware.

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## Perbaikan review komit 35ebc88 (NPT desain B), host-side (2026-12-17)

Review adversarial empat lensa atas komit `35ebc88` (ruang alamat NPT desain B) memeriksa binding ledger/VMCB, encoding APM, celah isolasi, serta test dan dokumen. Ada 17 temuan, dan verifikator mengonfirmasi semuanya. Menurut severity verifikator, satu sedang (A1), lima belas rendah dan satu info (B2). Penemu menilai T1, T2 dan T3 sedang, tetapi verifikator menurunkannya ke rendah. Tidak ada yang kritis atau tinggi. Dua temuan memerlukan perubahan kode; sisanya celah test dan teks yang menyatakan lebih dari yang dibuktikan.

### Pemeriksaan sebelum perubahan

- Verifikator mengonfirmasi setiap temuan dengan repro sendiri sebelum perbaikan, kecuali T11 (urutan kegagalan di dokumen). T11 dikonfirmasi dengan membaca kode terhadap dokumen dan test yang ada. Kode yang dibaca: `npt_space.{h,c}`, `vmcb.{h,c}` (`check_npt_ownership`, `check_launch`), `page_ownership.h` dan fixture NPT di `tests/unit/test_native.c`.
- **B1 (rendah).** Pool yang dimulai di PA 0 dibangun, diaudit dan diikat. Root-nya adalah N_CR3, dan `initialize_control` serta `check_npt_ownership` menolak N_CR3 0, sehingga space itu tidak pernah dapat diluncurkan. Kegagalannya baru muncul di langkah per LP, bukan di build. Tidak ada celah isolasi.
- **B2 (info).** Build dan `check_binding` mengikat lebar dan backend ledger ke capability, tetapi tidak jumlah LP-nya. `check_launch` sudah menuntut ledger melayani tepat LP grup, tetapi grup dan ledger bersama-sama dapat menyebut jumlah LP lain dari jumlah LP yang diperiksa gate. Akibatnya LP yang tidak diperiksa gate dapat diluncurkan, atau LP yang diperiksa gate tertinggal di luar hypervisor.
- **A1 (sedang), A1 isolasi dan T3 (rendah).** Komentar `npt_space.h`, `docs/18` dan komentar test menyebut lookup sebagai walk seperti walker nested, dan menyebut hasil lookup per bit sebagai bukti perubahan yang diikuti hardware. Lookup hanya mendekode format entri build. Walker hardware juga mengikuti antara lain A 0, D yang berbeda dari R/W, bit G/AVL/available, dan leaf 2 MiB dengan PS 0, yang dibacanya sebagai entri tabel, sehingga halaman pertama blok (RAM guest) dipakai sebagai page table. Kode lookup tidak salah: dengan pool yang sudah diaudit, lookup tidak pernah melaporkan akses yang tidak diberikan walker. Yang salah adalah klaimnya.
- **A2 (rendah).** Belum ada kewajiban yang menetapkan tipe memori yang dipakai walker nested untuk membaca tabel pool. N_CR3 dan entri tabel memakai PWT = PCD = 0 tanpa bit PAT, sehingga walker memakai entri 0 PAT host (APM Vol. 2 §5.4.1).
- **T1–T11.** Ada celah test, yaitu pemeriksaan yang dapat dihapus tanpa ada test yang gagal: basis range di `check_binding`, overlap yang tidak dimulai di byte pertama, aturan PS per level di lookup, pemeriksaan ulang milik audit, tabel cadangan selain 20/23, aturan lebar, batas tepat dan urutan kegagalan. Ada pula dua komentar test yang salah (posisi C-bit dan jumlah tabel), serta urutan kegagalan build di `docs/18` §9.3 yang tidak lengkap.

### Yang diimplementasikan

- **B1** (`npt_space.c`). Build menolak entri pool dengan PA 0 (`INVALID_ARGUMENT`). Karena PA pool harus menaik, hanya entri pertama (root) yang dapat bernilai 0. Pemeriksaan bentuk deskripsi, yang dipakai audit, lookup dan binding, menolak `root_pa` 0.
- **B2** (`npt_space.c`). Pemeriksaan input bersama build/`required_tables` dan `check_binding` menolak ledger yang jumlah LP-nya bukan jumlah LP capability (`AUDIT_REQUIRED`). Bersama aturan grup di `check_launch`, jumlah LP grup, ledger dan capability kini harus sama, sehingga grup meluncurkan tepat LP yang diperiksa gate.
- **Teks.**
  - `npt_space.h`: lookup dijelaskan ulang. Ada kewajiban PAT host entri 0 = WB, atau write-back pool (CLFLUSH/WBINVD) setelah build bila itu tidak dapat dijamin. Aturan jumlah LP dan root PA 0 ditambahkan ke kontrak.
  - `vmcb.h`: kontrak `check_npt_ownership` dan langkah 6 `check_launch`.
  - `docs/18`: §9.3 (baris lookup, urutan kegagalan build termasuk `pool_capacity` dan pointer NULL), §9.4, §9.5 (PA0 = WB), §9.6 dan §9.7 (risiko "Lookup bukan model hardware", koreksi jumlah tabel).
  - `CHECKPOINT.md`.
- **Test** (`tests/unit/test_native.c`). Kasus baru untuk B1, B2 dan T1–T9, serta komentar yang dikoreksi. Rinciannya di `docs/18` §9.6. Fixture NPT kini memakai capability 2 LP (sebelumnya capability 16 LP dari fixture VMCB), agar jumlah LP-nya sama dengan ledger dan grup. Helper baru: `npt_ledger_setup_ranges`, `npt_gate_capability` dan `npt_big_pool_setup`. Yang terakhir membuat pool 65536 entri; entri di atas 24 adalah pointer tabel palsu yang tidak pernah didereferensi.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2017 ke 2106, dan fungsi test tetap 48. Test baru gagal pada implementasi lama: mutan R01–R04 mengembalikan tepat kode lama B1 dan B2, dan semuanya mati.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_r35.py`, di luar repo. Ada 33 mutan baru, dan semuanya mati dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Satu di antaranya (R08) mati karena access violation, bukan `REQUIRE`. Bila array pool dalam pemeriksaan overlap dianggap kurang satu entri, build menulis tabel root di atas entri pool terakhir lalu memakai pointer yang tertimpa.
- **Set lama dijalankan ulang di kedua compiler.**
  - Keputusan launch: 47/47 mati.
  - Pencocokan LP firmware: 70/70 mati.
  - Set dasar: snippet M39, M40, M42 dan M43 tidak lagi cocok karena kondisinya kini memuat aturan jumlah LP. Keempatnya diarahkan ulang ke teks baru dan mati.
  - V01–V03 dan V06 set dasar sudah tidak cocok sejak `vmcb.c` direfaktor untuk keputusan launch (`ff9922c`), karena run set dasar terakhir mendahului refaktor itu. Pemeriksaan yang sama dimutasi oleh set launch (V01–V06b), jadi keempatnya dipensiunkan dengan catatan di runner.
  - Dari 81 mutan set dasar, 79 mati dan 2 tetap ekuivalen seperti dicatat sebelumnya: urutan PA di build dan pemeriksaan ulang pasca-walk. B1 tidak mengubah ekuivalensi itu, karena `physical == 0` diperiksa untuk setiap entri.
- **Catatan alat.** Run ulang pertama set lama tidak menilai satu mutan pun. Path staging hanya di-set di subshell pertama (`S=... && (A) & (B)`), sehingga lima runner lain menerima path kosong, mencari `tools/test-native.sh` di direktori mutasi, dan berhenti dengan `FileNotFoundError`. Run diulang dengan `export S` sebelum semua proses.

### Risiko dan belum diimplementasikan

- **Lookup bukan model hardware.** Bukti tentang entri mana yang diikuti walker nested memerlukan model walker APM tersendiri. Keputusan isolasi tetap di audit, yang membandingkan setiap entri.
- **Kewajiban PAT PA0 = WB** (atau write-back pool) belum diperiksa kode, sama seperti NXE dan LA57 (`docs/18` §9.5).
- **Tidak berubah.** Runtime belum ada (IPI, penantian dengan timeout, serialisasi laporan LP, VMRUN, TLB_CONTROL 00h). Region dari memory map UEFI dan MTRR tanpa halaman local APIC, keputusan IOIO_PROT (`docs/18` §8.8), dan IOMMU/DMA juga tetap menunggu.
- **Berikutnya.** Tindak lanjut review GATE4-01 (a) (komit `e75c92d`), parser MADT dengan batas, lalu GATE4-01 (b) profil v2.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, setelah perubahan source, test dan dokumen, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live: 7 file live lama dicadangkan ke `lapisid-work/live_backup_21` beserta SHA-256-nya, lalu `diff -rq` menunjukkan live identik byte dengan staging (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`). Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang sama dengan staging.

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## GATE4-01 (a) — parser MADT berbatas, host-side (2026-12-17)

Pencocokan LP firmware (`e75c92d`) menerima struktur prosesor MADT yang sudah disalin, tetapi belum ada kode yang membacanya dari tabel. Potongan ini menambahkan parser murni atas byte MADT. Parser menolak tabel cacat, tipe yang tidak dimodelkan dan Multiprocessor Wakeup sebelum ada struktur yang diteruskan ke pencocokan. Platform layer yang menemukan tabel di firmware belum ada.

### Pemeriksaan sebelum perubahan

- Kode yang dibaca: `firmware_lp_match.{h,c}` (record `lapisid_madt_processor`, konstanta Flags dan `LAPISID_MADT_PROCESSOR_MAX` yang dipakai pencocokan), fixture `fw_*` di `tests/unit/test_native.c`, dan ketiga script build.
- **Sumber.** Sama dengan pencocokan: EDK2 `Acpi65.h` @ `ac8655e8` dan ACPICA `actbl.h`/`actbl1.h`/`actbl2.h` @ `a918446f`, karena uefi.org menolak unduhan otomatis (`docs/18` §11.1).
- Tidak ada defect di kode lama yang dibaca. Record MADT dipindah ke `madt.h` agar parser tidak bergantung pada modul SVM. `firmware_lp_match.h` meng-include `madt.h`, dan nilai konstantanya tidak berubah.

### Yang diimplementasikan

- **`lapisid_madt_parse`** (`src/firmware/acpi/madt.{h,c}`). Urutan dan status ada di `docs/18` §11.3. Secara ringkas:
  - Header: bytes tersedia, signature "APIC", Length dan checksum.
  - Struktur: panjang minimum dan batas tabel, Multiprocessor Wakeup (`UNSUPPORTED`), tipe yang tidak dimodelkan (`AUDIT_REQUIRED`), panjang tepat per tipe, byte reserved tipe 05h/09h, override kedua, dan capacity.
  - Hasil `OK` menyalin struktur tipe 0 dan 9 dalam urutan tabel, beserta alamat local APIC. Kegagalan tidak menulis output. `report` yang tumpang tindih dengan input atau output ditolak tanpa tulisan.
- **Build.** Ketiga script (`test-native.sh`, `test-native-msvc-target.sh`, `compile-check.sh`) mengompilasi `madt.c`.
- **Dokumentasi.** `docs/18` (judul, status, §7, status §10, §10.4, §10.5, dan §11 baru), `docs/02` §2, serta `CHECKPOINT.md`.

### Bukti

- **Test.** `test_madt_parse_table` dan `test_madt_parse_structures`, dengan helper `madt_overlaps`. Jumlah `REQUIRE` naik dari 2106 ke 2249, dan fungsi test dari 48 ke 50. Tabel dibangun byte per byte dengan offset, panjang dan nomor tipe literal. Cakupannya ada di `docs/18` §11.6, termasuk tabel berbentuk desktop yang di-parse lalu diberikan ke pencocokan LP firmware (`OK`, `MADT_MISSING`, `MADT_ONLINE_CAPABLE`).
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_madt.py`, di luar repo. Ada 96 mutan pada `madt.c`. Sebanyak 95 mati, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. P25 diprediksi ekuivalen sebelum run dan memang bertahan. Mutan itu menghapus penjaga yang mencegah pembacaan byte `table[Length]` saat tinggal satu byte. Hasilnya tetap `STRUCTURE_LENGTH` untuk setiap nilai byte itu, sehingga yang berbeda hanya pembacaan di luar batas.
- **Kompilasi.** `madt.c` juga bersih dengan `-Wsign-conversion -Wsign-compare` di GCC, di luar flag gate.

### Risiko dan belum diimplementasikan

- **Platform layer belum ada.** Belum ada jalur RSDP → XSDT → MADT, checksum RSDP dan XSDT, maupun salinan tabel ke memori milik LapisID.
- **MADT lab belum dibaca.** Tipe yang tidak dimodelkan atau struktur yang lebih panjang dari revisinya ditolak sampai diaudit.
- **Review komit `e75c92d` belum ditindaklanjuti.** Review adversarial atas pencocokan LP firmware selesai: dari 22 temuan, 21 terkonfirmasi dan 1 dibantah (TD12). Menurut severity verifikator, empat sedang (S1, TD1, TD2, TD3), empat belas rendah dan tiga info. Tidak ada yang kritis atau tinggi. S1 adalah perubahan kode: status setiap entri MP perlu diperiksa sebelum jumlahnya. Perbaikannya potongan berikutnya.
- **Berikutnya.** Tindak lanjut review `e75c92d`, lalu GATE4-01 (b) profil v2. Region dari memory map UEFI dan MTRR, keputusan IOIO_PROT (`docs/18` §8.8) dan IOMMU/DMA tetap menunggu.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, setelah perubahan source, test dan dokumen, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live: 9 file live lama dicadangkan ke `lapisid-work/live_backup_22` beserta SHA-256-nya (dua file baru di `src/firmware/acpi/` belum ada di live). Lalu `diff -rq` menunjukkan live identik byte dengan staging (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`). Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang menyebut parser MADT.

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## GATE4-01 (a) — tindak lanjut review komit `e75c92d`, host-side (2026-12-17)

Review adversarial atas pencocokan LP firmware (`e75c92d`) memakai tiga lensa: semantik firmware, kontrak terhadap kode, dan desain test. Ada 22 temuan. Verifier mengonfirmasi 21 dan membantah satu (TD12). Severity menurut verifier: medium S1, TD1, TD2 dan TD3; low S2, S3, S4, c-S1 sampai c-S4, dan TD4 sampai TD10; info S5, S6 dan TD11. Tidak ada yang kritis atau tinggi. Potongan ini menindaklanjuti semuanya. Satu temuan mengubah kode, sisanya test dan teks.

### Pemeriksaan sebelum perubahan

- Kode yang dibaca: `firmware_lp_match.{h,c}`, fixture `fw_*` dan `test_svm_firmware_lp_match` di `tests/unit/test_native.c`, komentar kontrak di `svm_capability.h` dan kewajiban INIT di `vmcb.h`.
- **Sumber yang diperiksa ulang.**
  - EDK2 `MpService.h` @ `6f73fbea`: `StartupThisAP` mengembalikan `EFI_INVALID_PARAMETER` untuk AP disabled, dan `SwitchBSP` tanpa `EnableOldBSP` menonaktifkan BSP lama.
  - EDK2 `BaseXApicX2ApicLib.c` @ `e49e1842`: turunan `Location.Package` di BSP, yaitu Package 0 bila HTT 0, shift leaf 0Bh, dan fallback AMD hanya tanpa leaf 0Bh.
  - Linux `arch/x86/kernel/acpi/boot.c` @ `3cfe889f`: Online Capable hanya untuk FADT 6.3 ke atas, dan struktur tipe 9 dengan ID di bawah FFh dilewati bila ada tipe 0.
- **Defect (S1, c-S3).** `match_mp_services` memeriksa jumlah entri sebelum StatusFlag. Prosesor disabled tidak dapat di-capture, jadi platform dengan prosesor disabled selalu punya lebih banyak entri daripada capture. Keadaan itu dilaporkan `MP_COUNT`/`AUDIT_REQUIRED`, padahal penyebabnya prosesor yang tidak dapat divirtualisasi (`UNSUPPORTED`). BSP tanpa Enabled, yang menurut `MpService.h` "Invalid", dilaporkan sebagai `MP_DISABLED`.

### Yang diimplementasikan

- **Kode.** `match_mp_services` kini berjalan dalam empat langkah:
  - 3a: StatusFlag setiap entri. Hasilnya `MP_STATUS_INVALID`/`AUDIT_REQUIRED`, atau `MP_DISABLED` dan `MP_UNHEALTHY`/`UNSUPPORTED`, dengan LP `LAPISID_LP_INDEX_UNKNOWN` dan indeks entri.
  - 3b: jumlah entri.
  - 3c: ID dan BSP kedua per entri.
  - 3d: ada tepat satu BSP.
  Nama `MP_STATUS_RESERVED` diganti `MP_STATUS_INVALID` dengan nilai 4 yang sama, dan alasan itu kini juga mencakup bit BSP tanpa Enabled.
- **Header `firmware_lp_match.h`** memuat:
  - catatan sumber turunan Package (S2);
  - urutan langkah 2 sampai 5 yang menyebut LP yang dilaporkan (c-S4);
  - catatan bahwa bit 1 MADT baru berarti sejak ACPI 6.3 (S6);
  - catatan bahwa entri yang dinonaktifkan setelah capture ditolak dengan cara yang sama.
- **`svm_capability.h` (S3).** Pencocokan menolak kedua kasus GATE4-01 bila daftar MP menyebut prosesor yang hilang, atau MADT menyebutnya enabled atau Online Capable. Prosesor yang tidak disebut kedua daftar dengan cara itu tidak terdeteksi.
- **`vmcb.h` (S4).** Tulisan ICR guest berisi INIT atau STARTUP tidak mencapai APIC fisik, apa pun destination mode, tujuan (termasuk himpunan logical dan cluster x2APIC) dan shorthand-nya. INIT yang dikirim runtime hanya INIT miliknya sendiri, dalam mode fisik dan tanpa shorthand, ke ID LP yang di-capture. IPI NMI dan SMI guest tidak mencapai ID di luar capture, dan tidak dikirim dalam bentuk broadcast, logical atau shorthand.
- **Test.** Jumlah `REQUIRE` naik dari 2249 ke 2285, dan fungsi test tetap 50. Rinciannya di `docs/18` §10.8:
  - urutan MP baru, termasuk dua kasus prosesor disabled dengan gate lolos;
  - setiap alasan MP pada entri terakhir dan struktur gagal di indeks MADT 0 (TD1, TD2);
  - capture berselang-seling dengan kasus gagal (TD3, TD5, c-S2);
  - validitas sebelum Online Capable (TD4);
  - urutan pasangan package (TD6, c-S4);
  - `report` di atas capture dengan jumlah lain dan capture ke-4097 (TD7, c-S1);
  - struktur absen yang dipasang kembali (TD10) dan sentinel sebelum tulisan `report` (TD11);
  - bentuk EDK2 untuk HTT 0, yang ditolak langkah 4 (S2).
- **Dokumentasi.**
  - `docs/18` §7 ("atau"), §10.1 sampai §10.7, dan §10.8 baru;
  - `docs/02` §2 (S3, TD8);
  - `CHECKPOINT.md`.

### Bukti

- **Repro S1.** Test baru dikompilasi terhadap kode lama, dengan alias untuk nama alasan lama, di salinan sementara di scratchpad. Test itu gagal pada kasus pertama urutan baru, yaitu entri ke-17 yang unhealthy. Kode lama mengembalikan `MP_COUNT`, sedangkan kontrak baru `MP_UNHEALTHY`/`UNSUPPORTED`.
- **Repro celah test (TD1 sampai TD7, c-S1, c-S2, c-S4).** Ada 16 mutan dari jenis yang disebut review (R02, R05–R11, R17–R22 dan T01–T03). Semuanya dijalankan terhadap repo live sebelum tindak lanjut, dengan test `e75c92d` dan parser MADT. Tiga belas bertahan: R02, R07, R08, R17, R18, R21, R22, R05, R06, R10, R11, T01 dan T02. Hanya R09, R19 dan T03 yang mati. Alatnya `lapisid-work/round17/mutation/run_mutants_fwlp2_prefix.py`, dan hasilnya di `run7-fwlp-prefix.txt`.
- **Mutasi.** `run_mutants_fwlp2.py` menjalankan 99 mutan pada `firmware_lp_match.c`:
  - 61 mutan F lama yang masih berlaku;
  - 9 mutan F (F26–F32, F38, F39) yang ditarget ulang ke urutan baru;
  - 13 mutan N untuk urutan baru, misalnya jumlah sebelum status, BSP tanpa Enabled diterima, alasan status menyebut LP, dan entri terakhir dilewati;
  - 16 mutan R dan T.
  Semuanya mati di Clang 16.0.6 dan GCC 13.2.0, dengan verdict identik dan baseline PASS, pada pohon staging final (`run8-fwlp*.txt`).

### Koreksi catatan lama

Catatan di bagian GATE4-01 (a) pertama tidak diubah, tetapi tiga di antaranya dikoreksi di sini:

- **"EDK2 menurunkan Location dari field topologi CPUID"** (S2). EDK2 menurunkannya di BSP dari leaf 0Bh, atau dari ApicIdCoreIdSize hanya tanpa leaf 0Bh, dan memberi Package 0 untuk semua LP bila HTT 0. Field itu bukan Fn8000_0008_ECX[15:12] yang dibaca gate. Kesimpulan bahwa langkah 4 hanya cek konsistensi tetap berlaku.
- **"INIT/SIPI guest, baik ditujukan ke satu APIC ID maupun broadcast"** (S4). Aturan yang berlaku kini aturan `vmcb.h` di atas, termasuk destination logical, shorthand, dan IPI NMI/SMI.
- **"Struktur duplikat untuk satu APIC ID ditolak (`AUDIT_REQUIRED`)"** (TD9). Hanya struktur enabled kedua yang ditolak `AUDIT_REQUIRED`. Duplikat yang tidak enabled dilewati, dan duplikat yang hanya Online Capable ditolak `UNSUPPORTED`. Penolakan itu pilihan ketat, bukan aturan keamanan (S5, `docs/18` §10.7).

### Risiko dan belum diimplementasikan

- **Platform layer belum ada.** Belum ada salinan MP services dan MADT dari firmware, catatan revisi FADT, atau pemanggil pencocokan di loader. Keputusan launch belum menuntut bukti pencocokan.
- **MADT dan daftar MP lab belum dibaca.** Pasangan tipe 0 dan tipe 9 untuk satu ID masih ditolak sampai diaudit (§10.7).
- **Runtime.** Aturan INIT/STARTUP/NMI/SMI baru kewajiban teks. Belum ada intercept ICR.
- **Berikutnya.** GATE4-01 (b), profil v2 bertanda tangan. Region dari memory map UEFI dan MTRR, keputusan IOIO_PROT (`docs/18` §8.8) dan IOMMU/DMA tetap menunggu.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, setelah perubahan source, test dan dokumen, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesembilan file live lama dicadangkan ke `lapisid-work/live_backup_23` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 9 file.
- `diff -rq` menunjukkan live identik byte dengan staging, di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang menyebut pencocokan LP firmware.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## GATE4-01 (b) — topologi profil v2 di gate SVM, sisi C, host-side (2026-12-17)

Potongan pertama GATE4-01 (b), sesuai keputusan pemilik 2026-12-16 ("(a) dulu, lalu (b) profil v2"). Struct profil in-memory kini memuat topologi platform referensi, dan gate SVM mengikat capture ke topologi itu. Format bundle bertanda tangan (schema, tool Python, domain HMAC) tidak diubah di potongan ini.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:**
  - `reference_profile.{h,c}`, dengan pemakai struct profil: hanya `svm_capability.{h,c}` dan `test_native.c`;
  - urutan langkah dan aturan himpunan LP di `svm_capability.{h,c}`;
  - fixture `svm_test_*` dan kasus GATE4-01 di `test_svm_firmware_lp_match`;
  - `tools/lapisid_reference_profiles.py`, schema dan `docs/16`, untuk memastikan format v1 tidak bergantung pada struct C. Belum ada decoder runtime.
- **Celah yang ditutup.** Test live memaku bahwa gate meloloskan dua capture GATE4-01. Satu capture memuat satu package dari dua (`tests/unit/test_native.c` live, baris 2969–2971). Capture lain memakai ApicIdSize 5 yang menggabungkan ID 0..7 dan 10h..17h (baris 2988–2991). Keduanya hanya ditolak pencocokan firmware bila daftar firmware menyebut LP yang hilang. Ini celah desain yang sudah tercatat di `docs/18` §7, bukan defect kode baru.
- **Temuan saat menulis dokumen.** Draf komentar kontrak menyebut NC terikat di langkah 4 dan memberi contoh SMT mati. Padahal LogicalProcessorCount (Fn0000_0001_EBX[23:16]) sudah dibandingkan dengan profil di langkah 2, dan langkah 3a mengikat NC padanya. Konfigurasi yang mengubah LogicalProcessorCount karena itu gagal di langkah 2. Komentar `svm_capability.h` dan §12.3 diperbaiki sebelum disalin ke live. Klaim tentang nilai CPUID Model 21h dengan SMT mati tidak dibuat, karena belum diukur.

### Yang diimplementasikan

- **`reference_profile.h`.** Ada struct baru `lapisid_reference_topology` (`logical_processor_count`, `address_leaf_ecx`), dan field `topology` di akhir `lapisid_cpuid_reference_profile`. Header ini kini meng-include `vmm/core/lp_state.h` untuk `LAPISID_LP_MAX_COUNT`.
- **`reference_profile.c`.** `lapisid_reference_profile_validate` menolak jumlah LP 0 atau di atas 4096 dengan `INVALID_ARGUMENT`, untuk setiap backend. Karena itu `bind` gagal tertutup dan `capture_matches` mengembalikan `INVALID_ARGUMENT` untuk profil tanpa topologi.
- **`svm_capability.{h,c}`.** Alasan baru `LAPISID_SVM_GATE_TOPOLOGY_MISMATCH = 23`, dengan langkah 4 setelah aturan himpunan LP. Jumlah LP yang di-capture dan Fn8000_0008_ECX LP 0 (ke-32 bit) harus sama dengan topologi profil. Bila tidak, hasilnya `AUDIT_REQUIRED`, tanpa indeks LP. Kontrak header (langkah 3–4, arti `AUDIT_REQUIRED`) diperbarui.
- **Test.** Jumlah `REQUIRE` naik dari 2285 ke 2307, dan fungsi test dari 50 ke 51. Rinciannya di `docs/18` §12.5:
  - `test_svm_capability_gate_profile_topology` baru, termasuk 32 bit ECX profil, jumlah 15/17/0/4097, urutan terhadap `LP_SET_INVALID`, dan 4096 LP;
  - `test_reference_profile` untuk batas validasi dan kegagalan tertutup tanpa topologi;
  - kedua kasus GATE4-01 di `test_svm_firmware_lp_match`, diuji terhadap profil platform sebenarnya (gate menolak) dan profil yang dibuat dari capture itu (gate lolos, pencocokan menolak);
  - fixture `svm_test_profile` dan `svm_test_packages` mengisi topologi.
- **Dokumentasi.**
  - `docs/18`: judul, status, §2 (tabel dan batas topologi), §7, §10, §10.1, §10.4, §10.6 dan §12 baru;
  - `docs/02` §2;
  - `docs/16` §3: struct sudah v2, bundle masih v1;
  - `CHECKPOINT.md`.

### Bukti

- **Mutasi.** `lapisid-work/round17/mutation/run_mutants_topo.py` menjalankan 14 mutan:
  - 11 mutan G pada langkah 4: jumlah atau ECX tidak diperiksa, ECX 16 bit, mask NC dan ApicIdSize saja, `>=` dan `<=`, langkah dilewati, `UNSUPPORTED`, indeks LP 0, urutan sebelum aturan himpunan LP, dan alasan `LP_SET_INVALID`;
  - 3 mutan P pada `validate`: jumlah 0 diterima, `>=` untuk batas, dan batas dihapus.

  Ke-14 mutan mati di Clang 16.0.6 dan GCC 13.2.0, dengan verdict identik, pada pohon staging final (`run10-topo*.txt`). Satu mutan ekuivalen (ECX LP terakhir alih-alih LP 0) tidak dijalankan, karena langkah 2 sudah menyamakan seluruh leaf Fn8000_0008 setiap LP dengan LP 0.
- **Privasi.** Topologi di test dan dokumen adalah nilai sintetis tingkat model (16 LP, ECX 400Fh, sesuai `docs/18` §1). Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- **Format bundle masih v1.** Topologi belum ditandatangani. Ikatan ke platform yang ditandatangani pemilik baru lengkap setelah format v2 dan profil lab yang ditandatangani ulang. Belum ada decoder runtime.
- **Profil yang bertentangan dengan dirinya sendiri.** Contohnya NC yang tidak sesuai Fn0000_0001 profil, atau jumlah LP yang bukan kelipatan NC+1. Profil seperti itu tidak ditolak `validate`, tetapi tidak ada capture yang lolos gate dengannya (`AUDIT_REQUIRED`, `docs/18` §12.3). Validasi konsistensi direncanakan di tool format v2.
- **VMX** belum menafsirkan topologi.
- **Berikutnya.** Format bundle v2 (`docs/18` §12.6). Region memory map UEFI dan MTRR, keputusan IOIO_PROT (`docs/18` §8.8) dan IOMMU/DMA tetap menunggu.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, setelah perubahan source, test dan dokumen, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesepuluh file live lama dicadangkan ke `lapisid-work/live_backup_24` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 10 file.
- `diff -rq` menunjukkan live identik byte dengan staging, di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`. Ketiga run native mencetak baris PASS yang menyebut gate kapabilitas SVM dengan topologi profil v2.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 97 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

## GATE4-01 (b) — format bundle v2, host-side (2026-12-17)

Potongan kedua GATE4-01 (b). Bundle referensi bertanda tangan kini membawa dan menandatangani topologi yang diikat gate SVM sejak potongan sebelumnya (`docs/18` §12).

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `tools/lapisid_reference_profiles.py`, `schemas/cpu-reference.schema.json`, `tests/unit/test_reference_profiles.py`, fixture publik dan README-nya, validator schema `_validate_types` di `tools/lapisid_profiles.py`, serta `docs/16`.
- **Temuan.** `_validate_types` tidak menegakkan `minimum` dan `maximum` schema. Tool v1 sudah memeriksa rentang register secara eksplisit (`_require_u32`). Karena itu batas jumlah LP 1..4096 dan ECX `uint32` di v2 juga diperiksa eksplisit di Python, dan mutan Y06–Y09 membuktikan pemeriksaan itu diuji. Ini bukan defect pada v1, karena semua field berangka v1 sudah diperiksa `_require_u32`.
- **Pemakai format.** Tool, test Python, fixture, README dan `docs/16`. Tidak ada decoder runtime C. Bundle lab pemilik tidak dibaca.

### Yang diimplementasikan

- **Schema.** `schema_version` const 2. Payload mewajibkan `topology` (`logical_processor_count` 1..4096, `address_leaf_ecx` `uint32`) tanpa field lain.
- **Tool:**
  - domain HMAC `LAPISID-CPU-REFERENCE-V2\x00`;
  - `_refuse_v1`: bundle dengan `schema_version` integer 1 ditolak sebelum pemeriksaan schema, dengan pesan untuk menambahkan topologi dan menandatangani ulang;
  - `_validate_topology` memeriksa jumlah dan ECX untuk setiap backend;
  - `_validate_svm_topology` menerapkan aturan himpunan LP gate pada profil sendiri: HTT dan NC, NC+1 = LogicalProcessorCount, 2^ApicIdSize ≥ NC+1, dan package utuh;
  - `make_lab_payload` memakai topologi sintetis (4 LP, ECX 0, `vmx`);
  - pesan PASS menyebut v2 dan topologi LP.
- **Fixture.** `tests/fixtures/cpu-reference.lab.json` dibuat ulang lewat `sign --force` dengan key test publik. Diff-nya hanya `schema_version` 2, blok `topology` dan MAC baru (LF dipertahankan).
- **Test.** Jumlah test Python naik dari 97 ke 105, dengan delapan test baru di `test_reference_profiles.py` (rincian di `docs/18` §12.6). Dua test lama disesuaikan: payload yang diurutkan ulang kini memuat topologi, dan `schema_version` 2 bukan lagi contoh nilai yang ditolak (diganti 3).
- **Dokumentasi.**
  - `docs/16` §1 sampai §3: format v2, aturan topologi, domain baru, langkah penandatanganan ulang oleh pemilik, dan pencatatan topologi saat capture;
  - `docs/18` judul §12, status, §2, §7, §10, §12.4, §12.6 baru dan §12.7;
  - `docs/02` §2, `tests/fixtures/README.md` dan `CHECKPOINT.md`.

### Bukti

- **Mutasi.** `lapisid-work/round17/mutation/run_mutants_refprof.py` adalah alat baru yang menyalin `tools/`, `schemas/` dan `tests/` ke direktori sementara per mutan, lalu menjalankan `test_reference_profiles.py`. Ada 31 mutan:
  - 23 pada tool (Y01–Y23): domain, label versi, penolakan v1 dan pemeriksaan tipenya, batas jumlah, pemeriksaan ECX, setiap aturan `svm` dan field yang dibacanya, serta pemeriksaan topologi yang dilewati;
  - 6 pada schema (Y24–Y29);
  - 1 pada fixture (Y30);
  - 1 mutan yang diprediksi ekuivalen sebelum run (E01). Mutan ini menghapus pemeriksaan tipe jumlah LP, yang sudah ditegakkan schema.

  Hasilnya baseline PASS, 30 dari 30 mutan non-ekuivalen mati, dan E01 bertahan sesuai prediksi (`run11-refprof.txt`).
- **Privasi.** Payload `svm` di test adalah nilai sintetis tingkat model, dalam bentuk fixture C `svm_test_packages`. Key test publik hanya dipakai lewat tool dan tidak dicetak. Payload, bundle dan key pemilik tidak dibaca.

### Risiko dan belum diimplementasikan

- **Bundle lab pemilik.** Bundle v1 yang ada tidak lagi lolos `verify` sampai pemilik menambahkan `topology` dan menandatanganinya ulang (`docs/16` §2).
- **Decoder runtime** yang mengautentikasi bundle v2 dan mengisi struct profil belum ada.
- **Backend dan vendor.** Tool tidak mengikat backend ke vendor (`svm` dengan vendor Intel lolos tool). Gate SVM menolaknya (`VENDOR_NOT_AMD`).
- **Berikutnya.** Region memory map UEFI dan MTRR (langkah 4, sisi platform), keputusan IOIO_PROT (`docs/18` §8.8), serta IOMMU/DMA.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, setelah perubahan tool, schema, fixture, test dan dokumen, sebelum penyalinan ke live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 105 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesepuluh file live lama dicadangkan ke `lapisid-work/live_backup_25` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 10 file.
- `diff -rq` menunjukkan live identik byte dengan staging, di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 105 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## GATE4-01 (b) — tindak lanjut review komit `caf497a` (2026-12-17)

Review adversarial atas dua komit GATE4-01 (b) (`a9abd44` dan `caf497a`) memakai tiga lensa: gate C, format bundle Python, dan klaim dokumen. Hasilnya 10 temuan terkonfirmasi, tanpa yang kritis atau tinggi. Rincian per temuan di `docs/18` §12.8.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `tools/lapisid_reference_profiles.py`, `tools/lapisid_profiles.py` (`read_utf8_json` dan pemakainya: `lapisid_diff.py`, profil, bundle, schema), `tests/unit/test_reference_profiles.py`, `tests/unit/test_profiles.py`, langkah 4 gate di `svm_capability.c`, test gate dan pencocokan firmware di `test_native.c`, `firmware_lp_match.h`, `docs/16` §1–§3, `docs/18` §12 dan `CHECKPOINT.md`.
- **Repro sebelum perbaikan:**
  - F1 dan F2 direproduksi verifier review di salinan scratch (tool v1 dari histori dan key test publik; literal 5000 digit).
  - TOPO-T1: mutan T01 dan T02 bertahan terhadap test live di Clang dan GCC (`run12-topo2-live-repro*.txt`).
  - F4: mutan Z01–Z04 bertahan terhadap test live (`run13-refprof2-live-repro.txt`).

### Yang diimplementasikan

- **F1, `migrate-v1`** (`migrate_v1_bundle` dan subcommand CLI). Tool memverifikasi envelope dan blok autentikasi v1, key-id, dan MAC v1 (domain v1, `compare_digest`) sebelum payload dipakai. Setelah itu ia menambahkan topologi, memvalidasi penuh sebagai v2, menandatangani dan memverifikasi hasilnya. CLI menulis ke file baru dengan mode `x`, dan bundle v1 tidak diubah. Payload yang tidak dapat dikanonikalisasi ditolak sebagai error. Pesan penolakan v1 di `verify` kini menunjuk ke `migrate-v1`.
- **F2, pembaca JSON.** `read_utf8_json` mengubah `ValueError` dari batas digit `int()` menjadi error kelas pemanggil ("JSON number too long"). Hook kunci duplikat melempar sentinel privat `_DuplicateJsonKey`, sehingga pesannya tidak tertukar untuk pemanggil yang memakai kelas `ValueError`.
- **TOPO-T1 dan F4: test saja**, tanpa perubahan kode gate atau aturan tool.
- **Dokumen:**
  - `firmware_lp_match.h`, paragraf pertama (TOPO-D1/DOC-02);
  - `CHECKPOINT.md`: butir sisi C GATE4-01 (b) (TOPO-D2/F3/DOC-01), butir pemilik, dan butir baru untuk tindak lanjut ini;
  - `docs/18` §12.3 (DOC-03), §12.6, §12.7 dan §12.8 baru;
  - `docs/16` §1 dan §2: prosedur `migrate-v1` dan daftar negative test.
- **Koreksi catatan.** Klaim di bagian format bundle v2 di atas, bahwa mutasi mencakup setiap aturan `svm` "dan field yang dibacanya", terlalu luas: masker field tidak dipaku test sampai tindak lanjut ini (F4).

### Bukti

- **Test.**
  - Native: jumlah `REQUIRE` naik dari 2307 ke 2313, dan fungsi test tetap 51.
  - Python: jumlah test naik dari 105 ke 112, dengan tujuh test baru. Satu di `test_profiles.py` dan enam di `test_reference_profiles.py`. Cakupannya di `docs/18` §12.8.
- **Mutasi C.** `run_mutants_topo2.py`: 16 mutan (14 lama, T01, T02), semuanya mati di Clang 16.0.6 dan GCC 13.2.0 dengan verdict identik (`run12-topo2.txt`, `run12-topo2-gcc.txt`).
- **Mutasi Python.** `run_mutants_refprof2.py` menjalankan `test_profiles.py` dan `test_reference_profiles.py` untuk 55 mutan: 31 lama, Z01–Z04, M01–M15, R01–R03, serta E02 dan E03. Hasilnya 52 dari 52 mutan non-ekuivalen mati. E01, E02 dan E03 bertahan sesuai prediksi sebelum run (`run13-refprof2.txt`).
- **Privasi.** Semua payload dan bundle di test sintetis. Key test publik hanya dipakai lewat tool dan tidak dicetak. Payload, bundle dan key pemilik tidak dibaca.

### Risiko dan belum diimplementasikan

- **Bundle lab pemilik.** Bundle v1 tetap tidak lolos `verify` sampai pemilik menjalankan `migrate-v1` (`docs/16` §2).
- **Decoder runtime** yang mengautentikasi bundle v2 dan mengisi struct profil belum ada.
- **Potongan MTRR/region (langkah 4, sisi platform)** sedang dikerjakan di salinan kerja dan tidak termasuk perubahan ini.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, sebelum penyalinan ke live. Pohon itu juga memuat potongan MTRR/region yang belum selesai. Dari potongan itu, hanya helper `lapisid_npt_space_address_bits` di `npt_space.{h,c}` yang ikut dikompilasi script. `mtrr_map.c` dan `npt_regions.c` belum masuk daftar source script.

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesepuluh file live lama dicadangkan ke `lapisid-work/live_backup_26` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 10 file.
- Hanya file tindak lanjut ini yang disalin. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) hanya menunjukkan potongan MTRR/region yang belum selesai: `mtrr_map.{h,c}` dan `npt_regions.{h,c}` hanya ada di staging, dan `npt_space.{h,c}` berbeda.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`, tanpa potongan itu.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — peta tipe memori MTRR dan daftar region NPT (2026-12-17)

Potongan ini mengerjakan bagian host-side dari §9.4 langkah 1 `docs/18`. Region `npt_space` kini dapat dibentuk dari range sumber: dipecah di batas tipe MTRR, tanpa halaman local APIC, dan dengan indeks PAT host per region. Rincian di `docs/18` §13.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:**
  - `npt_space.{h,c}`: aturan region, lebar pemetaan dan kewajiban PA0 = WB;
  - `svm_capability.{h,c}`: capture SYSCFG per LP, `lapisid_svm_capability_check` dan lebar efektif dengan SME;
  - `vmcb.h` (kewajiban INIT) dan lantai MSRPM (`docs/18` §8.4);
  - `docs/18` §7–§9, serta fixture NPT dan gate di `test_native.c`.
- **Sumber:** AMD64 APM Vol. 2 (24593) rev. 3.46, yaitu bab 7 (MTRR, PAT, Table 7-11), §3.2.1 (SYSCFG), §15.25.9 (Table 15-19 dan 15-20) dan §16.3 (APIC_BASE). Tabel per field ada di `docs/18` §13.2.
- **Celah:** `npt_space` menerima region apa pun yang bentuknya valid. Pemecahan di batas MTRR, pembuangan halaman APIC, indeks PAT host dan keseragaman MTRR antar LP baru berupa kewajiban teks di §9.4.

### Yang diimplementasikan

- **`src/vmm/svm/mtrr_map.{h,c}` (baru).** `lapisid_mtrr_map_build` memeriksa capture setiap LP: MTRRcap, MTRRdefType, fixed range, pasangan variabel, TOP_MEM2 dan APIC_BASE. Lalu tipe setiap alamat di bawah 2^lebar fisik dihitung sebagai paling banyak 128 run. Tipe, halaman APIC dan EXTD harus sama di setiap LP, dan halaman APIC harus UC. Kegagalan dilaporkan dengan salah satu dari 11 alasan dan LP pertama yang gagal. `lapisid_mtrr_map_check` memeriksa ulang peta, dan `lapisid_mtrr_map_type` membacanya. Tidak ada akses MSR.
- **`src/vmm/svm/npt_regions.{h,c}` (baru).** `lapisid_npt_regions_build` membentuk region dari range sumber. Halaman APIC dibuang, dan range dipecah di setiap perubahan tipe MTRR. Potongan WC mendapat indeks PAT terendah yang bertipe WC, dan potongan lain indeks 0 (WB). Potongan sejenis yang bersebelahan digabung. Delapan langkah pemeriksaan mendahului tulisan pertama. `lapisid_npt_regions_check` memeriksa ulang daftar sebelum publikasi.
- **`src/vmm/svm/npt_space.{h,c}`.** `lapisid_npt_space_address_bits` diekspor tanpa perubahan logika, agar sumber dibatasi pada lebar pemetaan space.
- **Script gate.** `tools/test-native.sh`, `tools/test-native-msvc-target.sh` dan `tools/compile-check.sh` kini mengompilasi `mtrr_map.c` dan `npt_regions.c`.
- **Dokumen.** Di `docs/18`: judul, status, §9.4 langkah 1 dan §13 baru. Di `CHECKPOINT.md`: butir selesai, butir pemilik dan butir berikutnya.

### Bukti

- **Test.** Ada lima fungsi test baru. Jumlah `REQUIRE` naik dari 2313 ke 2570, dan fungsi test dari 51 ke 56. Test Python tetap 112. Cakupannya di `docs/18` §13.8.
- **Defect `__chkstk`, ditemukan sebelum komit.** Gate `sh tools/test-native-msvc-target.sh` gagal link dengan `undefined reference to '__chkstk'` dari `mtrr_map.obj`. Penyebabnya frame `lapisid_mtrr_map_build` sekitar 6,5 KiB, sedangkan target UEFI tidak punya CRT. Perbaikannya, `compute_runs` membandingkan run sambil menghitungnya. Sesudahnya:
  - frame menjadi 2568 byte, ditambah 952 byte untuk `compute_runs`;
  - `nm` tidak menemukan referensi `__chkstk` di objek;
  - gate lulus, dan gate itu menjadi regression test-nya.
- **Celah test RG09.**
  - Repro: kasus base tidak selaras, baik untuk sumber maupun untuk `regions_check`, juga melewati awal range berikutnya, sehingga aturan overlap menolaknya lebih dulu. Mutan yang menghapus pemeriksaan keselarasan base bertahan di Clang dan GCC (`run15-mtrr-regions-stale.txt`, `run15-mtrr-regions-gcc-stale.txt`).
  - Perbaikan: kedua kasus kini juga memperkecil ukuran satu halaman, sehingga hanya keselarasan yang dilanggar. Mutan itu mati di kedua compiler (`run16-reg-a.txt`, `run16-reg-a-gcc.txt`).
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_mtrr.py`, di luar repo. Run16 terhadap test akhir dijalankan dalam irisan paralel lewat `run_mutants_mtrr_slice.py`. Ada 177 mutan: 115 pada `mtrr_map.c`, 61 pada `npt_regions.c` dan 1 pada `lapisid_npt_space_address_bits`. Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 175 mati, dan 2 bertahan sesuai prediksi sebelum run (`run16-*.txt`).
  - Yang bertahan adalah MT36 dan MT80. Keduanya ekuivalen; alasannya di `docs/18` §13.8.
  - Tiga mutan mati karena timeout 180 detik: RG12, RG13 dan RG61. Build region berputar tanpa akhir bila pemeriksaan sumber atau pencarian run diubah.
  - Dua mutan mati karena access violation: MT65 dan MT115. Pemeriksaan NULL yang dihapus adalah satu-satunya penjaga sebelum dereferensi.
  - MT64 mati oleh `REQUIRE`, tetapi hanya karena alamat `report` test berada di bawah sekitar 1 TiB. Mutan ini bergantung pada lingkungan.
- **Privasi.** Semua nilai MTRR, APIC dan region di test sintetis. Tidak ada nilai lab di test atau dokumen.

### Risiko dan belum diimplementasikan

- **Keputusan pemilik (`docs/18` §13.7):**
  - range sumber, yang memblokir pemanggil build region;
  - jalur halaman xAPIC;
  - handler tulisan MTRR guest.

  IOIO_PROT (§8.8) dan `migrate-v1` untuk bundle lab juga masih menunggu pemilik.
- **Runtime belum ada:** pengambilan MSR per LP, memory map UEFI, pemuatan PAT host dan pemanggil. `check_launch` belum menuntut bukti `regions_check`.
- **Perbedaan dari native yang tersisa:** WC guest di memori WP/WT/WB menjadi WC+ (`docs/18` §13.3).
- **Tidak dimodelkan:** routing DRAM/MMIO dan Table 7-13 (`docs/18` §13.5).

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesembilan file live lama dicadangkan ke `lapisid-work/live_backup_27` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 9 file.
- Ketiga belas file potongan ini disalin: sembilan berubah dan empat baru. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — pengikatan peta MTRR dan mode x2APIC ke launch, keputusan delegasi pemilik (2026-12-17)

Potongan ini menutup butir "Berikutnya" pertama di `CHECKPOINT.md` untuk sisi region. Keputusan launch kini sendiri memeriksa daftar region space terhadap peta MTRR dan PAT host, dan menolak mode xAPIC. Rincian di `docs/18` §14.

### Keputusan pemilik

Pemilik mendelegasikan ketiga keputusan `docs/18` §13.7 ("keputusan saya untuk ke 3 point, bebas sebagusnya project ini berjalan, saya memberi kebebeasan untuk komputer ini"). Delegasi ini tidak dipakai untuk mengubah firmware, boot atau setelan keamanan; tindakan seperti itu dicatat sebagai tindakan pemilik.

- **Keputusan 2 (diterapkan):** x2APIC wajib saat launch. Alasannya ada di `docs/18` §14.1: biaya satu exit per interrupt di mode xAPIC, AVIC yang memerlukan virtualisasi interrupt penuh, dan tidak adanya handler xAPIC.
- **Keputusan 1 dan 3:** analisis independen (satu analis dan satu verifikator adversarial per keputusan) masih berjalan saat potongan ini dikomit. Aturannya akan dicatat di `docs/18` §14.1. Tidak ada kode di potongan ini yang bergantung padanya.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `vmcb.{h,c}` (`lapisid_vmcb_check_launch`, kewajiban INIT), `npt_regions.h` (kontrak `lapisid_npt_regions_check`), `npt_regions.c` (status tiap penolakan), `mtrr_map.h` (field peta, `lapisid_mtrr_map_check`), `npt_space.h` (kapasitas pool dan binding), serta fixture launch dan MTRR di `test_native.c`.
- **Celah:** `check_launch` meluncurkan space apa pun yang masih terikat ke ledger, termasuk region yang melintasi dua tipe MTRR, memetakan halaman APIC, atau memakai indeks PAT yang salah. `docs/18` §13.6 menyebut pemeriksaan ulang sebelum publikasi hanya sebagai kewajiban teks.

### Yang diimplementasikan

- **`src/vmm/svm/vmcb.{h,c}`.** `lapisid_vmcb_check_launch` mendapat argumen `map` dan `host_pat`. Peta NULL ditolak di langkah 2. Setelah binding dan jumlah LP ledger, langkah 7 menjalankan `lapisid_npt_regions_check` atas `space->regions` dan mengembalikan statusnya. Langkah 8 menolak peta yang tidak mencatat mode x2APIC dengan `UNSUPPORTED`. Keduanya dicatat ke grup tanpa LP. Pemeriksaan VMCB per LP kini langkah 9. Komentar kewajiban INIT kini menyebut bahwa jalur ICR xAPIC tidak punya handler.
- **`src/vmm/svm/npt_regions.h`.** Hanya komentar halaman APIC.
- **`tests/unit/test_native.c`.** Fixture launch kini memakai space dari region fixture MTRR dengan peta x2APIC (`launch_space_fixture`, termasuk empat varian region yang ditolak pemeriksaan region). Kasus baru ada di `docs/18` §14.3.
- **Dokumen.** Di `docs/18`: judul, status, §9.4 (urutan `check_launch` langkah 7–9), §13.6, §13.7, §13.9 dan §14 baru. Di `CHECKPOINT.md`: butir selesai, butir keputusan dan butir berikutnya.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2570 ke 2625. Fungsi test tetap 56, dan test Python tetap 112. Semua kasus launch lama tetap dengan ekspektasi yang sama.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_launch2.py`, di luar repo. Ada 62 mutan: 47 mutan launch lama (L02 dan L36 ditulis ulang untuk teks baru) dan 15 baru (L41–L55). Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 61 mati, dan 1 bertahan sesuai prediksi sebelum run (`run17-launch2.txt`, `run17-launch2-gcc.txt`).
  - L52 ekuivalen: `x2apic_mode != 1` dan `== 0` hanya berbeda untuk EXTD 2 atau lebih, yang sudah ditolak `lapisid_mtrr_map_check` di langkah 7.
  - Dua kasus test ditambahkan sebelum run supaya mutan yang direncanakan dapat mati: peta NULL dengan grup VMX (L41) dan varian region terakhir (L51).
  - Empat mutan lama mati karena access violation, sama seperti run4 (L01, L03, L11, L28). Semua mutan baru mati oleh `REQUIRE`.
- **Privasi.** Semua nilai di test sintetis.

### Risiko dan belum diimplementasikan

- Platform yang menyerahkan LP dalam mode xAPIC ditolak saat launch sampai setelan firmware diubah (tindakan pemilik) atau loader mengeset EXTD (belum dirancang).
- Peta terikat ke capability hanya lewat lebar dan jumlah LP. Pengikatan capture gate, daftar LP firmware dan capture MTRR ke `check_launch` adalah potongan berikutnya.
- PAT host tetap janji pemanggil sampai runtime memuatnya.
- Keputusan 1 dan 3 belum dicatat. IOIO_PROT (`docs/18` §8.8) dan `migrate-v1` untuk bundle lab masih menunggu pemilik.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Ketujuh file live lama dicadangkan ke `lapisid-work/live_backup_28` beserta SHA-256-nya, dan pemeriksaan checksum cadangan OK untuk 7 file.
- Ketujuh file potongan ini disalin; semuanya berubah, tidak ada file baru. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — bukti platform di launch: gate, daftar LP firmware dan peta MTRR dihitung ulang dari capture (2026-12-17)

Potongan ini menutup butir "Berikutnya" di `CHECKPOINT.md` yang mengikat capture gate, pencocokan daftar LP firmware dan capture MTRR ke `check_launch`. Keputusan launch kini menghitung sendiri apa yang sebelumnya diterima sebagai hasil jadi. Rincian di `docs/18` §15.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `vmcb.{h,c}` (`lapisid_vmcb_check_launch`, `launch_refused`), `svm_capability.{h,c}` (kontrak report gate, `capability_is_usable`, urutan per LP), `firmware_lp_match.{h,c}` (LP dan indeks firmware tiap alasan), `mtrr_map.{h,c}` (LP tiap alasan, pemakaian SYSCFG capture SVM, kontrak report), `npt_space.c` (`lapisid_npt_space_check_binding`, `address_bits_for`), `reference_profile.c` (`lapisid_reference_capture_matches`), serta fixture gate, firmware, MTRR dan launch di `test_native.c`.
- **Celah:** capability dan peta yang diterima `check_launch` terikat ke platform hanya lewat lebar dan jumlah LP (`docs/18` §14.2). Pencocokan daftar LP firmware tidak punya pemanggil. Ketiga fungsi yang kini dipanggil menulis report pada setiap return kecuali bila report overlap dengan input; report di `check_launch` adalah variabel lokal, jadi LP yang dicatat selalu yang ditulis fungsi itu.
- **Ketidakselarasan fixture yang ditemukan:** fixture launch lama menurunkan capability dari capture dengan SYSCFG 0, sedangkan peta dibangun dari capture dengan SYSCFG `740000h`. Kedua capability kebetulan sama di setiap field, jadi tidak ada test yang salah. Namun bukti dari dua set capture tidak akan lolos pemeriksaan kesamaan. Fixture baru membuat seluruh bukti dari satu set capture.

### Yang diimplementasikan

- **`src/vmm/svm/vmcb.{h,c}`.**
  - `lapisid_svm_launch_evidence` baru: profil, capture SVM, capture MTRR, daftar MP services dan MADT beserta jumlahnya (48 byte, tanpa padding).
  - `lapisid_vmcb_check_launch` menerima bukti itu sebagai ganti peta. Bukti NULL dan setiap pointer NULL di dalamnya ditolak di langkah 2.
  - Setelah jumlah LP ledger:
    - langkah 7: gate dijalankan ulang, lalu kesamaan setiap field lewat `capability_equal` (per field, bukan `memcmp`, karena `src/` freestanding dan isi padding tidak ditentukan);
    - langkah 8: `lapisid_svm_firmware_lp_match`;
    - langkah 9: `lapisid_mtrr_map_build` ke peta lokal.

    Region dan mode x2APIC menjadi langkah 10 dan 11, dan VMCB per LP langkah 12.
  - Komentar header mencatat stack yang terukur.
- **`tests/unit/test_native.c`.**
  - Fixture launch dipecah menjadi `launch_evidence_fixture` (bukti dari satu set capture, dengan atau tanpa enkripsi memori), `launch_space_build` (ledger dan space untuk capability apa pun) dan `launch_space_fixture`.
  - Bukti disimpan di `launch_data`, dan `launch_evidence_reset` memulihkannya. `launch_expect_with` membandingkan bukti sebelum dan sesudah.
  - Kasus baru ada di `docs/18` §15.6.
- **Dokumen.**
  - `docs/18`: judul, status, §9.4 (langkah 2 dan 7–12), §13.6, §14.2, §14.4 dan §15 baru.
  - `CHECKPOINT.md`: butir selesai, butir GATE4-01 (a) dan butir berikutnya.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2625 ke 2691. Fungsi test tetap 56 dan test Python tetap 112. Semua prediksi status dan LP kasus baru terpenuhi pada run pertama di Clang, termasuk microcode profil yang berbeda (`UNSUPPORTED`, LP 0) dan topologi profil tiga LP (`AUDIT_REQUIRED`, tanpa LP).
- **Stack.** Diukur dengan `-fstack-usage` pada `-O1` x86-64. Alatnya `lapisid-work/round17/stack/measure.sh` dan `deepest.py`, di luar repo; untuk GCC rantai panggilan diambil dari `-fcallgraph-info=su`, dan untuk Clang dari assembly.

  | Compiler | Frame `check_launch` | Frame `lapisid_mtrr_map_build` | Rantai terdalam |
  |---|---|---|---|
  | GCC 13.2.0 | 2336 byte | 3472 byte | 5816 byte |
  | Clang 16.0.6, target default dan msvc | 2296 byte | 2568 byte | 5816 byte |

  Tidak ada frame yang mencapai 4096 byte (`__chkstk`).
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_launch3.py`, di luar repo. Ada 100 mutan: 47 mutan launch lama (L02, L07 dan L36 ditulis ulang), 13 dari L41–L55, dan 40 mutan baru E01–E40. Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 94 mati (`run18-launch3.txt`, `run18-launch3-gcc.txt`).
  - Lima yang bertahan diprediksi ekuivalen sebelum run (`run18-launch3-predictions.txt`): L52, E14 (jumlah LP), E22 (flag enkripsi), E32 (status peta diganti `AUDIT_REQUIRED`) dan E34 (peta dari salinan capability gate).
  - **E24 tidak diprediksi.** Mutan ini menghapus perbandingan flush pertama. Prediksi mengandaikan pasangan legacy memisahkan field itu, padahal capability legacy juga berbeda di EDX. Analisis setelah run (`run18-launch3-analysis.txt`): langkah 3 dan gate sama-sama menurunkan flush pertama dari FlushByAsid, sehingga field itu tidak dapat berbeda sendirian dan mutannya ekuivalen. Perbandingannya tetap dipertahankan.
  - Lima mutan mati karena crash, sesuai prediksi: L01, L03, L11, L28 dan L41. Selebihnya mati oleh `REQUIRE`.
  - Modul gate, pencocokan firmware dan peta MTRR tidak berubah, jadi hasil mutasinya (`docs/18` §10.6, §12.5, §13.8) tetap berlaku.
- **Privasi.** Semua nilai di test sintetis. Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- Platform layer yang mengisi bukti belum ada: capture CPUID/MSR per LP lewat MP services, salinan daftar MP services dan MADT, memory map UEFI dan pemuatan PAT host.
- MAC profil tidak diperiksa di `check_launch`; profil harus sudah diautentikasi dari bundle v2.
- Bukti adalah salinan. Capture yang dipalsukan secara konsisten tidak dapat dideteksi host-side.
- Keputusan 1 dan 3 belum dicatat (`docs/18` §14.1). IOIO_PROT (`docs/18` §8.8) dan `migrate-v1` untuk bundle lab masih menunggu pemilik.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Keenam file live lama dicadangkan ke `lapisid-work/live_backup_29` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 6 file.
- Keenam file potongan ini disalin; semuanya berubah, tidak ada file baru. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — keputusan delegasi D1–D3 dicatat (2026-12-17)

Perubahan dokumentasi saja: `docs/18` §16 (baru), rujukan di §13.7, §13.9, §14.1, §14.4 dan §15.7, serta `CHECKPOINT.md`. Kode dan test tidak berubah, jadi gate source tidak diklaim untuk perubahan ini.

### Proses

- **Delegasi.** Pemilik mendelegasikan ketiga keputusan §13.7 ("keputusan saya untuk ke 3 point, bebas sebagusnya project ini berjalan, saya memberi kebebeasan untuk komputer ini"). Delegasi ini dibaca sebagai keputusan desain saja. Perubahan firmware, BCD, boot, setelan keamanan dan tulisan disk tetap dicatat sebagai tindakan pemilik (`docs/18` §16.6).
- **Analisis.** Satu workflow menjalankan enam agen: satu analis per keputusan, lalu satu verifikator adversarial per keputusan yang mencoba membantah analis. Ketiga verdict adalah "diubah". Koreksi verifikator dimasukkan ke §16:
  - **D1:**
    - MtrrVarDramEn wajib sebelum TOP_MEM dipakai;
    - jendela ECAM dari MmioCfgBaseAddr digabung dengan MCFG;
    - jendela _CRS sisi Windows menjadi sumber aperture wajib;
    - seluruh FEE00000h–FEEFFFFFh tidak present;
    - ECAM tidak termasuk pengecualian port §8.8 (B);
    - interaksi IOMMU dengan keputusan 2.
  - **D2:** prasyarat IOMMU untuk x2APIC menurut panduan AMD (belum diverifikasi untuk AM4), validasi native yang butuh bukti positif EXTD, dan audit per register untuk MSR x2APIC.
  - **D3:**
    - flush TLB setelah WRMSR MTRR yang diemulasikan (APM 3.46 §5.5.3);
    - domain berbagi per core menurut OSRR 56255 (Family 17h; Model 21h belum diperiksa);
    - perbandingan hanya di dalam daftar region;
    - penghentian, bukan #GP, untuk kasus yang tidak dinyatakan APM;
    - baca MTRR masuk lantai MSRPM;
    - pemeriksaan integritas RDMSR host.
- **Pemeriksaan ulang APM.** Fakta APM yang menjadi dasar langsung diperiksa ulang di salinan lokal rev. 3.46:
  - §3.2.1: MtrrVarDramEn bit 20 menyalakan TOP_MEM dan IORR;
  - §7.9.2: format IORR;
  - §7.9.4: register top-of-memory yang mati membuat akses default ke MMIO;
  - Figure 7-18: TOP_MEM bit 51:23;
  - §5.5.3: WRMSR ke MTRR membatalkan seluruh TLB termasuk halaman global.

### Keputusan

- **D1, peta zona teraudit (`docs/18` §16.2).** Isinya:
  - 1 MiB pertama;
  - DRAM dari memory map UEFI;
  - [TOP_MEM, 4 GiB) sebagai MMIO;
  - di atas 4 GiB, hanya jendela _CRS root bridge dari catatan platform bertanda tangan;
  - potongan wajib.

  Alamat lain tidak present. Ada 16 aturan, R1–R16.
- **D2, x2APIC wajib, dipertegas (`docs/18` §16.3).** x2APIC hanya dicapai lewat setelan firmware bersama IOMMU yang menyala. Jalan EXTD oleh loader ditarik dan AVIC ditolak. Fallback decoder xAPIC hanya dipakai bila ada bukti.
- **D3, bayangan MTRR yang diperiksa (`docs/18` §16.4).**
  - Hardware tidak pernah ditulis.
  - #GP(0) hanya diberikan di tempat APM menyatakannya.
  - Pemeriksaan berjalan di akhir pembaruan: guest lanjut pada EQUAL atau STRICTER_ACTUAL, dan berhenti pada WEAKER_ACTUAL, UNDEFINED atau ROUTING.
- **Akibat gabungan (`docs/18` §16.5).** Setiap konfigurasi x2APIC ditolak sampai tahap IOMMU ada atau validasi native tanpa interrupt remapping tercatat. Tahap IOMMU kini berada di jalur kritis menuju VMRUN pertama.

### Catatan lingkup

Verifikator D2 menjalankan kueri baca-saja ke host lab:
- daftar tabel ACPI dan MADT lewat `GetSystemFirmwareTable`;
- `Win32_ComputerSystem.HypervisorPresent` lewat WMI;
- `bcdedit /enum {current}`, yang ditolak karena tidak berjalan dengan elevasi.

Kueri itu di luar izin baca pemilik, yang hanya mencakup `lab-output/baseline*.json`. Tidak ada yang diubah, dan keluarannya tidak memuat serial, UUID, MAC, EK atau hostname. Hasilnya **tidak dipakai** di dokumen mana pun. Keadaan IOMMU/IVRS dan isi MADT lab dicatat sebagai belum diketahui. Baseline yang diizinkan memang tidak memuat field IOMMU; dari baseline hanya dibaca status VBS dan `hypervisor_present`. Prompt workflow berikutnya harus menyebut batas baca ini secara eksplisit.

### Yang tersisa

Urutan host-side ada di `docs/18` §16.7:
1. capture register zona;
2. lantai MSRPM untuk baca MTRR;
3. pengklasifikasi memory map;
4. format catatan platform;
5. CONFIG/PORT_ALIAS setelah §8.8 dan PPR 56214;
6. handler bayangan MTRR;
7. tahap IOMMU.

Hal yang belum diverifikasi ada di §16.8.

## Langkah 4 (desain B) — zona DRAM/MMIO dan lantai baca MTRR (2026-12-17)

Potongan ini mengerjakan langkah 1 dan 2 urutan host-side `docs/18` §16.7, yaitu capture register zona dan lantai MSRPM untuk baca MTRR. Keduanya tidak menunggu pemilik. Rincian di `docs/18` §17.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `mtrr_map.{h,c}` (struct capture, pola report dan overlap, keseragaman tipe), `svm_capability.{h,c}` (aturan keseragaman SYSCFG, lebar fisik dan efektif, `lapisid_svm_capability_check` untuk NULL), `npt_space.{h,c}` (`address_bits`, penolakan alamat di atas lebar efektif, binding ledger), `permission_maps.{h,c}` (MSRPM FFh di setiap byte, komentar lantai), serta fixture MTRR, gate dan lantai di `test_native.c`.
- **Sumber:** APM Vol. 2 rev. 3.46 §3.2.1, §7.9.2–§7.9.4, Gambar 7-15, 7-16 dan 7-18, dari ekstrak lokal yang sama dengan potongan sebelumnya.
- **Selisih dengan R3 (§16.2).** R3 menulis bahwa nilai mentah register zona harus sama di setiap LP. Peta MTRR (§13.4) membandingkan hasil turunan, dan gate SVM sudah mewajibkan SYSCFG seragam kecuali bit 19. Implementasi mengikuti peta MTRR, dan R3 diberi penunjuk ke §17.5.

### Yang diimplementasikan

- **`src/vmm/svm/mtrr_map.h`.** Field capture `top_mem`, `iorr_base[2]` dan `iorr_mask[2]` (248 → 288 byte), serta konstanta MSR dan bit baru. Peta MTRR tidak membacanya.
- **`src/vmm/svm/memory_zones.{h,c}` (baru).** `lapisid_memory_zones_build`, `lapisid_memory_zones_check` dan `lapisid_memory_zone_at`. Urutan dan alasan ada di `docs/18` §17.4.
- **`src/vmm/svm/permission_maps.h`.** Komentar lantai memindahkan MTRR dari "writes" ke "both", dengan alasan D3 R5.
- **`tools/test-native.sh`, `tools/test-native-msvc-target.sh`, `tools/compile-check.sh`.** `memory_zones.c` ditambahkan.
- **`tests/unit/test_native.c`.** Fungsi baru `test_memory_zones` dan 28 entri baca MTRR di `test_svm_msrpm_floor`. Fixture MTRR kini memuat TOP_MEM 3,25 GiB.
- **Dokumen.** `docs/18`: judul, status, tabel dan paragraf byte bersama §8.4, penunjuk di §13.5, §13.6, §16.2 R3 dan §16.7, serta §17 baru. `CHECKPOINT.md`: butir selesai dan butir berikutnya.

### Celah dan penyederhanaan yang ditemukan sebelum mutasi

Analisis mutan sebelum run menemukan enam celah test. Semuanya ditutup sebelum prediksi ditulis:

- **Lebar 0.** Kasus lama memakai low 3,25 GiB, yang sudah ditolak `low > limit`. Zona (0, 4 GiB) pada lebar 0 lolos setiap aturan lain, jadi kini hanya batas lebar yang menolaknya. Lebar 1 ditambahkan sebagai batas yang diterima.
- **Bit 51.** Tidak ada TOP_MEM2 yang memakai bit 51, sehingga mask tanpa bit 51 akan lolos. Test lebar 52 memakai TOP_MEM2 000F_FFFF_FF80_0000h.
- **Lebar efektif.** Tidak ada test SME. Test baru memakai lebar efektif 43 dan memaku bahwa zona memakai lebar fisik.
- **Cabang `y - x` helper overlap.** Semua kasus alias dimulai di alamat yang sama, jadi cabang itu tidak pernah benar. Test baru menaruh output 8 byte di bawah capture dan report 4 byte di bawah output, mengikuti pola "overlap dari bawah" test gate SVM.
- **Penempatan bersebelahan.** Report dan output tepat di belakang capture, serta report tepat di bawah output, kini harus lolos.
- **Report sebelum NULL.** Report yang menimpa capability bersama input NULL kini harus ditolak tanpa tulisan.

Dua syarat `limit > 4 GiB` dan variabel `low_mmio_end` di `lapisid_memory_zone_at` ternyata tidak mengubah hasil, karena check hanya mengizinkan `dram_high_end` = 4 GiB bila limit paling tinggi 4 GiB dan alamat selalu di bawah limit. Ketiganya dibuang, dan komentar fungsi menjelaskan alasannya. Test lama dan baru lulus sebelum dan sesudah penyederhanaan.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2691 ke 2850, dan fungsi test dari 56 ke 57. Test Python tetap 112. Kasus ada di `docs/18` §17.10.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_zones.py`, di luar repo. Prediksi ditulis sebelum run (`run19-zones-predictions.txt`). Ada 91 mutan atas `memory_zones.c`. Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 90 mati (`run19-zones.txt`, `run19-zones-gcc.txt`).
  - Satu-satunya yang bertahan, Z87, menghapus pemeriksaan ukuran nol di helper overlap. Mutan ini diprediksi ekuivalen.
  - Lima mutan mati karena crash, sesuai prediksi: Z26, Z27, Z28, Z70 dan Z71.
  - Z25 mati sesuai prediksi, tetapi bergantung pada lingkungan, seperti MT64.
  - **Reproduksi celah.** Sembilan mutan yang diprediksi hanya mati oleh test baru dijalankan pada salinan tanpa keempat blok test baru, dengan kode yang sama. Di GCC kesembilannya bertahan. Di Clang delapan bertahan, dan Z86 mati karena tata letak stack di `zone_is`. Prediksi untuk Z86 meleset (`run19-zones-analysis.txt`). Salinan itu dihapus setelah run.
- **Privasi.** Semua nilai di test sintetis. Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- Platform layer yang membaca TOP_MEM, TOP_MEM2, IORR dan SYSCFG di setiap LP belum ada.
- C001_0058h dan cakupan instance MSR menunggu PPR 56214.
- Zona belum diperiksa `check_launch`. Pengikatannya menunggu pengklasifikasi memory map (langkah 3 §16.7), karena zona sendiri tidak menghasilkan region.
- Handler tulisan SYSCFG/TOP_MEM/TOP_MEM2/IORR dan handler bayangan MTRR belum ada.
- IOIO_PROT (§8.8), `migrate-v1` untuk bundle lab dan tindakan pemilik §16.6 masih menunggu pemilik.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesembilan file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_31` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 9 file.
- Kesebelas file potongan ini disalin: sembilan berubah dan dua baru (`src/vmm/svm/memory_zones.{h,c}`). `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Keputusan pemilik E1–E4 dan IOIO_PROT di baseline VMCB (2026-12-17)

Pemilik meminta pilihan keputusan yang dijelaskan dalam bahasa awam. Empat pertanyaan diajukan, dan pemilik memilih keempat pilihan yang direkomendasikan. Rinciannya ada di `docs/18` §18. Pilihan itu tidak memberi izin mengubah firmware, TPM, BitLocker, disk atau key; setiap tindakan itu tetap memerlukan persetujuan khusus saat dijalankan.

| # | Keputusan | Status |
|---|---|---|
| E1 | IOIO_PROT pilihan A (`docs/18` §8.8), mencakup jendela ECAM dan halaman alias port FCH | Diterapkan di potongan ini |
| E2 | `migrate-v1` dijalankan sekarang oleh pemilik | Perintah disiapkan (di bawah); menunggu hasil `[PASS]`/`[FAIL]` dari pemilik |
| E3 | IOMMU lalu x2APIC: disetujui secara prinsip, dijalankan bertahap saat pekerjaan host-side siap | Tidak ada yang diubah sekarang |
| E4 | TPM: tunggu handler TPM; fTPM tetap menyala | Launch tetap ditolak selama TPM2 ada tanpa handler |

Sebelum pertanyaan diajukan, field DeviceGuard di `lab-output/baseline*.json` diperiksa untuk mengetahui keadaan IOMMU. Pemeriksaan itu hanya mencetak bilangan kecil dan nama field, tanpa identifier. Hasilnya: VBS mati, tetapi baseline tidak mencatat keadaan IOMMU. Jadi inventaris firmware (§16.6 butir 1) tetap diperlukan saat E3 dijalankan.

### E1 di kode

- `src/vmm/svm/vmcb.c`: `LAPISID_VMCB_BASELINE_V3` memuat `LAPISID_VMCB_V3_IOIO_PROT`. `initialize_control` kini menulis `9C440008h`, dan `check_control` hanya menerima nilai itu. Karena `check_launch` memanggil `check_control` untuk setiap LP, satu LP tanpa bit 27 membuat launch gagal dan me-rollback semua LP.
- `src/vmm/svm/vmcb.h` dan `permission_maps.{h,c}`: komentar diperbarui. IOPM FFh kini menentukan setiap port. Pemeriksaan virtual-8086, IOPL dan bitmap TSS terjadi sebelum intercept, dan exception lain sesudahnya (APM Vol. 2 §15.10.2). Handler IOIO belum ada, jadi setiap exit IOIO menghentikan aktivasi.
- Dokumen: `docs/18` (tabel baseline §3, IOPM, §7, §8, §8.8, §13.7, §16.5, §16.6, §16.7, dan §18 baru), `docs/16` §2 (nilai topologi lab untuk `migrate-v1`), `docs/02`, `docs/17`, `instruksi-kamu-sekarang.txt` dan `CHECKPOINT.md`.

### Test

- `vmcb_expected_image` menyimpan `9C440008h`.
- `test_svm_permission_maps_with_vmcb`: kasus yang dulu menolak `9C440008h` kini menolak `94440008h` (IOIO_PROT mati), sementara `iopm_check` tetap OK. Byte 00Fh dipaku 9Ch, lalu 94h.
- `test_vmcb_check_launch`: kasus baru menghapus bit 27 di LP terakhir. Hasilnya `AUDIT_REQUIRED` dengan indeks LP 1 dan rollback semua LP.
- Jumlah `REQUIRE` naik dari 2850 ke 2854.

### Bukti tambahan

- **Repro.** Test lama (HEAD `60e89d3`) gagal terhadap source baru (`run20-ioio-oldtests.txt`). Jadi test berubah bersama keputusan, bukan dilemahkan.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_ioio.py`, di luar repo. Prediksi ditulis sebelum run (`run20-ioio-predictions.txt`).
  - I01 (baseline tanpa IOIO_PROT), I02 (`check_control` mengabaikan bit 27) dan I03 (`initialize` tanpa bit 27) mati di Clang 16.0.6 dan GCC 13.2.0.
  - I04 (konstanta bit 26) tercatat bertahan di `run_mutants.py`. Penyebabnya keterbatasan runner, bukan celah test: runner hanya mengganti satu objek `.c`, jadi mutan header tidak pernah ikut di-build. Dengan salinan tree penuh dan `tools/test-native.sh`, I04 mati di kedua compiler (`run20-ioio-I04-header*.txt`, `run20-ioio-analysis.txt`).
- **Privasi.** Test memakai data sintetis. Nilai topologi di `docs/16` (16 LP, Fn8000_0008_ECX `400Fh`) adalah nilai tingkat model yang sudah tercatat di bagian "Fakta mesin lab".

### Perintah E2 untuk pemilik

Pemilik menjalankan dua perintah berikut dari root repo. Path bundle v1, path key dan key-id diganti dengan milik pemilik. Agen tidak mengetahui lokasinya dan tidak membaca isinya. File contoh `lab-output/ref-profile.json` dan `lab-output/ref-signing.hex` tidak ada di lokasi itu.

```sh
python tools/lapisid_reference_profiles.py migrate-v1 <bundle-v1> --key-file <key> --key-id <key-id> --logical-processor-count 16 --address-leaf-ecx 0x400F --output lab-output/ref-profile-v2.json
python tools/lapisid_reference_profiles.py verify lab-output/ref-profile-v2.json --key-file <key> --key-id <key-id>
```

**Koreksi pada hari yang sama:** perintah di atas tidak berlaku untuk PC lab, karena bundle v1, key dan key-id lab tidak pernah ada. Penggantinya ada di bagian "GATE4-01 (b) — alat pemilik pembuat bundle referensi lab v2" di bawah.

### Yang tersisa

- Handler IOIO bersama dispatcher exit dan EVENTINJ, serta kebijakan port per kelas, perangkat dan revisi firmware setelah biaya handler diukur.
- Hasil E2 dari pemilik. E3 dan E4 menunggu pekerjaan host-side (tahap IOMMU, handler TPM).
- Langkah berikutnya tanpa menunggu pemilik tetap mengikuti `docs/18` §16.7: pengklasifikasi memory map dan pengikatan zona ke `check_launch`.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kedua belas file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_32` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 12 file.
- Kedua belas file potongan ini disalin. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 112 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## GATE4-01 (b) — alat pemilik pembuat bundle referensi lab v2 (2026-12-17)

### Latar belakang

Pemilik tidak menemukan bundle v1, file key dan key-id yang diminta perintah E2 (`migrate-v1`). Ketiganya memang tidak pernah ada. Pencarian berdasarkan nama file saja, tanpa membuka isi, di folder pengguna, `lab-output` dan drive D tidak menemukan apa pun, dan riwayat Git serta dokumen tidak mencatat penandatanganan. Catatan sebelumnya salah mengasumsikan bundle v1 lab sudah ada. Penggantinya adalah tool yang dijalankan pemilik dan membuat bundle v2 langsung (`docs/18` §18.6).

### Perubahan

- **`tools/lapisid_lab_reference.py` (baru).** Satu perintah tanpa argumen wajib.
  - Clang dicari hanya di entri PATH absolut. Collector di-build di folder sementara baru lalu dijalankan di sana dengan token run baru (16 byte acak, 32 digit hex) di `LAPISID_CAPTURE_RUN`. Output-nya dibaca lewat pipe tanpa dicetak, dan hanya capture yang memuat token run itu yang diterima.
  - `parse_capture` hanya menerima bentuk yang persis: format, token, 1..64 LP dengan nomor naik, dan 260 baris per LP. Selain itu ditolak sebagai `[FAIL]`, termasuk JSON rusak, kunci ganda, nesting terlalu dalam dan angka di atas batas digit `int()`.
  - Revisi microcode dibaca dari registry (`Update Revision`, `Previous Update Revision`), dan identitas BIOS dari SMBIOS type 0 (`GetSystemFirmwareTable('RSMB')`).
  - Payload v2 dibangun dengan syarat: tidak ada hypervisor, semua LP seragam dengan masker leaf 1 yang sama dengan gate SVM, APIC ID awal unik, dan seluruh validasi v2 terpenuhi, termasuk aturan topologi `svm`.
  - Key dibuat bila belum ada (32 byte dari `secrets`). Bundle ditandatangani dengan key-id `lab-ref-signer-v1` dan diverifikasi di memori.
  - Setiap file ditulis ke nama sementara di folder yang sama. Ia diganti nama tanpa menimpa hanya bila sudah utuh; bundle juga harus lolos verifikasi dari file itu lebih dulu.
  - Output hanya menyebut langkah, jumlah LP dan nama file. Setiap kegagalan, termasuk Ctrl+C, berakhir dengan satu baris `[FAIL]` sebagai baris terakhir.
- **`tools/cpu_reference_capture/lapisid_cpu_capture.c` (baru).** Collector Windows user mode yang hanya mengeksekusi CPUID.
  - Collector menolak berjalan sebelum CPUID dieksekusi bila token tidak berbentuk sah atau standard output bukan pipe.
  - Ia menuntut satu processor group, affinity proses yang sama dengan sistem, dan jumlah LP yang sama dengan `GetActiveProcessorCount`.
  - Thread dikunci ke setiap LP, dan posisinya diperiksa sebelum dan sesudah capture.
  - Build `LAPISID_CAPTURE_FAKE` menggantikan CPUID dan affinity dengan prosesor sintetis empat LP. Kegagalan dapat disuntikkan per langkah untuk test.
- **`tests/unit/test_lab_reference.py` (baru):** 76 test.
- **`CLAUDE.md`:** agen tidak menjalankan tool itu (kecuali `--help`) maupun build sebenarnya dari collector, dan tidak menyetel `LAPISID_CAPTURE_RUN`.
- **Dokumen:**
  - `docs/16` §1 (firmware digest), §2 (koreksi) dan §3 (ditulis ulang);
  - `docs/18` §12.7, §18.1, §18.5 dan §18.6 yang baru;
  - `CHECKPOINT.md`.

### Definisi baru

- **`firmware_sha256`** = SHA-256(`b"LAPISID-FIRMWARE-SMBIOS0-V1\x00"` + Vendor + NUL + BIOS Version + NUL + BIOS Release Date + NUL). Nilai diambil dari satu-satunya struktur SMBIOS type 0, dengan formatted area paling sedikit 12h byte (`docs/16` §1). Struktur lain tidak dibaca.
- **Revisi microcode firmware:**
  - `Update Revision` harus sama di semua LP.
  - LP yang `Previous Update Revision`-nya tidak ada, kosong, nol, atau sama dengan revisi yang berjalan dianggap tidak menyebut revisi lebih lama.
  - Bila tepat satu revisi lebih lama disebut, itulah revisi firmware. Dua revisi lebih lama yang berbeda ditolak.
  - Tanpa revisi lebih lama, revisi yang berjalan dipakai (`docs/16` §3).
- **Token run:** 32 digit hex huruf kecil, diulang di output collector dan diperiksa `parse_capture`. Token mengikat output ke run, tetapi bukan bukti siapa yang menjalankan collector.

### Review pertama

| Sudut pandang | Temuan | Hasil verifikasi | Tindak lanjut |
|---|---|---|---|
| Ketepatan | 2 | 2 terkonfirmasi | `REG_BINARY` kosong kini `[FAIL]`, bukan traceback; file yang terpotong dihapus |
| Privasi dan keamanan | 4 | 3 terkonfirmasi, 1 dibantah | Clang hanya dari PATH absolut; penjaga konsol diganti token run dan pemeriksaan pipe; temuan file terpotong sama dengan temuan ketepatan; prompt konfirmasi (dibantah) tidak ditambahkan |
| Perilaku Windows/AMD | 2 | 1 terkonfirmasi, 1 tidak pasti | Penjaga konsol, sama dengan temuan privasi; aturan microcode SMT diputuskan (`docs/18` §18.6) |
| Kecukupan test | 11 | 11 terkonfirmasi | Semua celah ditutup; test naik dari 24 ke 57 |

Satu masalah ditemukan sendiri sebelum review: angka JSON di atas batas digit `int()` lolos sebagai `ValueError` biasa dari `parse_capture`. Kini hasilnya `[FAIL]`, dengan regression test.

Mutasi pertama (`lapisid-work/round17/mutation/run21-labref-*.txt`, prediksi ditulis sebelum run): 72 dari 74 mutan mati. Dua yang bertahan, L52 dan C05, memang diprediksi ekuivalen.

### Review kedua

Review kedua punya dua sudut pandang: verifikasi perbaikan dan perburuan regresi, masing-masing dengan verifikator adversarial.

- Ketujuh perbaikan review pertama terkonfirmasi.
- Empat temuan baru terkonfirmasi, semuanya berderajat rendah:
  - Ctrl+C yang tiba di dalam `open()`, atau di antara penulisan dan verifikasi bundle, melewati penghapusan. Key 0 byte lalu menghalangi run berikutnya.
  - Penghapusan gagal bila program lain membuka file. WinError 32 lalu menggantikan alasan aslinya.
  - Klaim token terlalu kuat.
  - `[FAIL]` tidak menjadi baris terakhir bila stdout berupa pipe atau file.
- Dua temuan tentang test yang dapat mencapai host bila sambungan kode berubah dibantah sebagai defect. Keduanya tetap dipasang sebagai pengaman.

Perbaikannya:

- **Penulisan file.** File ditulis ke nama sementara `.<nama>.<32 hex>.tmp` dan diganti nama tanpa menimpa. Di Windows dipakai `os.rename`; di luar Windows dipakai hard link lalu unlink. Pembersihan memakai nama itu, dan rename serta penghapusan dicoba hingga 10 kali seluruhnya, dengan jeda 0,1 detik di antaranya, bila Windows melaporkan file sedang dipakai. Sisa file sementara disebut dalam catatan di baris `[FAIL]` tanpa menggantikan alasan aslinya.
- **Baris terakhir.** `_fail` mem-flush stdout sebelum menulis `[FAIL]`. Teks interupsi kini "only ever created complete".
- **Token.** Klaim dipersempit di header collector dan di `docs/16` §3, dan aturan agen ditambahkan ke `CLAUDE.md`.
- **Pengaman test:**
  - sandbox `main`: PATH kosong, `subprocess.run` dan `Popen` ditolak, stand-in `winreg`, `ctypes.WinDLL` dan `ctypes.windll`;
  - penanda build sintetis diperiksa sebelum setiap run collector;
  - build sebenarnya di-link tanpa dijalankan;
  - test registry membandingkan tanpa diff dan mewajibkan fake terbukti dipakai;
  - test SMBIOS memalsukan kedua cara memuat kernel32.

Repro (`run22_repro.py`, `run22-repro.txt`, data sintetis), kode lama dibanding kode baru:

| Skenario | Kode lama | Kode baru |
|---|---|---|
| Ctrl+C saat file dibuat | `ref-signing.hex` 0 byte tertinggal | tidak ada file |
| Penulisan gagal sementara program lain membuka file | WinError 32 menggantikan "No space left on device"; file 16 byte tertinggal dengan nama akhir | alasan asli dipertahankan, ada catatan berisi nama file sementara, nama akhir tidak ada |
| stdout dan stderr pada satu pipe | `[FAIL]` di baris pertama, baris langkah di akhir | `[FAIL]` di baris terakhir |

Test baru terhadap tool dan collector lama: 23 dari 75 test gagal (`run22-repro-oldcode.txt`). Sebagian gagal karena API berubah, sehingga bukti utamanya adalah repro di atas.

### Mutasi kedua

Alatnya `lapisid-work/round17/mutation/run_mutants_labref22.py`, di luar repo. Prediksi ditulis sebelum run (`run22-labref-predictions.txt`), dan analisisnya ada di `run22-labref-analysis.txt`.

- Ada 99 mutan: 66 mutan run 21 untuk kode yang tidak berubah, 30 mutan baru (N01–N30) dan 3 mutan sambungan (W1–W3). Sebanyak 96 mati.
- Ketiga yang bertahan sudah diprediksi:
  - L52 dan C05 ekuivalen.
  - W3 membuat pembaca SMBIOS memuat kernel32 lewat `ctypes.windll`. Kedua cara memuat kernel32 kini mendapat fake, jadi kalau mutan ini mati, artinya host sempat terbaca.
- W1 dan W2 sengaja tidak dijalankan di run 21. Kini keduanya mati oleh pengaman test tanpa akses host. Pada W1, collector sebenarnya di-link tetapi tidak dijalankan, karena penanda build sintetisnya tidak ada.
- Satu prediksi meleset. N12 (`wb` alih-alih `xb` untuk file sementara) diperkirakan ekuivalen, tetapi mati, karena fake penyuntik kegagalan di test hanya bekerja pada mode `x`. Pembuatan eksklusif sengaja dipertahankan.
- Dua jenis mutan tidak dijalankan, karena pengaman yang gagal akan membuat test membaca host: `import winreg` di tingkat modul, dan perubahan struktur `#if LAPISID_CAPTURE_FAKE`.

### Perintah untuk pemilik

Dari root repo, di PowerShell atau Git Bash:

```sh
python tools/lapisid_lab_reference.py
```

Pemilik melaporkan baris terakhirnya, `[PASS]` atau `[FAIL]`. Pemeriksaan ulang opsional:

```sh
python tools/lapisid_reference_profiles.py verify lab-output/ref-profile.json --key-file lab-output/ref-signing.hex --key-id lab-ref-signer-v1
```

### Yang tersisa

- Hasil run pemilik. Fungsi Win32 build sebenarnya serta pembaca registry dan SMBIOS yang sebenarnya belum pernah dijalankan, jadi run itu adalah uji pertamanya.
- Decoder runtime yang mengisi struct profil dari bundle v2 (`docs/18` §12.7), dan pembanding `firmware_sha256` di sisi UEFI.
- Langkah berikutnya yang tidak menunggu pemilik tetap mengikuti `docs/18` §16.7: pengklasifikasi memory map dan pengikatan zona ke `check_launch`.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Di luar test, build sebenarnya dari collector juga di-link dengan Clang dan GCC tanpa dijalankan. Keduanya hanya mengimpor `KERNEL32.dll` dan `ucrtbase.dll`.

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kelima file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_33` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk kelima file.
- Kedelapan file potongan ini disalin, yaitu lima file yang berubah dan tiga file baru. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## GATE4-01 (b) — run pemilik alat referensi lab: `[PASS]` (2026-12-17)

Pemilik menjalankan `python tools/lapisid_lab_reference.py` dari root repo live pada commit `74189e1`, lalu menempelkan seluruh output-nya. Output itu tidak memuat nilai register, revisi, string BIOS, digest atau key.

- **Langkah 1/5:** 16 LP di-capture. Tidak ada LP yang melaporkan hypervisor, karena tool menolak capture seperti itu.
- **Langkah 2/5:** "the firmware's microcode revision is the running one", yaitu catatan `unchanged`. Setiap `Previous Update Revision` yang tercatat sama dengan revisi yang berjalan, jadi Windows tidak memuat microcode yang lebih baru.
- **Langkah 3/5:** payload lolos validasi v2, termasuk aturan topologi `svm`.
- **Langkah 4/5:** key baru ditulis ke `ref-signing.hex`.
- **Langkah 5/5:** `[PASS] lab CPU reference v2 created and verified: ref-profile.json (signed with key-id lab-ref-signer-v1; key in ref-signing.hex)`.

Ini run pertama fungsi Win32 build sebenarnya (affinity per LP, nomor LP dan jenis handle pipe) serta pembaca registry dan SMBIOS sebenarnya. E2 (`docs/18` §18) selesai.

Agen tidak menjalankan tool itu dan tidak membaca bundle, payload atau key. Sebelum run, agen hanya memeriksa nama:

- `ref-profile.json` dan `ref-signing.hex` belum ada, dan tidak ada file sementara yang tersisa;
- kedua nama diabaikan Git;
- `clang` dan `python` ada di PATH.

### Perubahan

Dokumentasi saja: `docs/16` §3, `docs/18` §18.1, §18.5, §18.6 dan §18.7 yang baru, `CHECKPOINT.md`, dan bagian ini. Source dan test tidak berubah, dan tidak ada test yang membaca dokumen, jadi bagian ini tidak mengklaim hasil gate baru. Hasil gate terakhir tetap yang tercatat untuk commit `74189e1` di atas.

### Yang tersisa

- Decoder runtime yang mengisi struct profil dari bundle v2 (`docs/18` §12.7), dan pembanding `firmware_sha256` di sisi UEFI. Sampai keduanya ada, gate SVM C belum pernah dijalankan dengan profil ini.
- Kesamaan revisi microcode di registry dengan PATCH_LEVEL pada waktu UEFI belum terbukti di hardware (`docs/16` §3 langkah 2). Gate launch akan membandingkan keduanya.
- Langkah berikutnya mengikuti `docs/18` §16.7: pengklasifikasi memory map UEFI dan pengikatan zona ke `check_launch`.

## Langkah 4 (desain B) — pengklasifikasi memory map UEFI (2026-12-17)

Potongan ini mengerjakan langkah 3 urutan host-side `docs/18` §16.7: memory map UEFI dipetakan menjadi range sumber NPT, dengan penolakan R13. Tidak ada yang menunggu pemilik. Keputusan desainnya didelegasikan pemilik dan dicatat dengan analisisnya di `docs/18` §19.3 (K1–K9). Rincian di `docs/18` §19.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `npt_regions.{h,c}` (aturan range sumber dan potongan halaman APIC), `npt_space.{h,c}` (lebar A, range ledger yang tidak present), `memory_zones.{h,c}` (`lapisid_memory_zone_at`), `mtrr_map.h` (basis APIC), `page_ownership.h` (range ledger) dan fixture MTRR, zona serta NPT di `test_native.c`.
- **Sumber:** UEFI 2.10 §7.2 (tipe memori dan penggunaannya setelah ExitBootServices), EDK2 `edk2-stable202611` (`CoreGetMemoryMap`, DescriptorSize), APM Vol. 2 rev. 3.46, PPR 56214 Rev 3.05 §2.1.6.2–§2.1.6.3, AMD IOMMU 48882 dan TCG PC Client PTP 1.05. Sumber Linux dipakai sebagai pembanding perilaku firmware nyata.

### Yang diimplementasikan

- **`src/vmm/svm/npt_sources.{h,c}` (baru).** `lapisid_npt_sources_build` dan `lapisid_npt_sources_check`, dengan 25 kode alasan. Urutan dan alasannya ada di `docs/18` §19.4.
- **`src/vmm/svm/npt_space.h`.** Komentar: range terlindung hanya muncul di memory map sebagai ReservedMemoryType.
- **`tools/test-native.sh`, `tools/test-native-msvc-target.sh`, `tools/compile-check.sh`.** `npt_sources.c` ditambahkan.
- **`tests/unit/test_native.c`.** Fungsi `test_npt_sources` dan tujuh sub-test-nya.
- **Dokumen.** `docs/18`: judul, status, §19 baru, serta amandemen R2, R7, R8, R11, R12, R13, §16.7 langkah 3 dan §16.8 (PPR 56214). `CHECKPOINT.md`: butir selesai dan butir berikutnya.

### Review desain

Review dijalankan dengan tiga sudut pandang: kesesuaian dengan `docs/18` §16.2, keamanan NPT, dan fakta eksternal. Setiap sudut pandang memiliki verifikator adversarial. Hasilnya 14 temuan: 13 terkonfirmasi dan 1 dibantah, yaitu bahwa record ledger belum dihitung sebagai input, padahal sudah. Dua pasang temuan membahas masalah yang sama, jadi ada 11 masalah berbeda, dan semuanya ditindaklanjuti.

- **Kode:**
  - potongan TPM CRB dan ruang register IOMMU dari R11 tidak ada. Pada board fTPM AMD, buffer CRB akan menjadi FIRMWARE_DATA yang dapat ditulis guest. Kini ada input potongan perangkat (K1) dan larangan potongan di ledger (K9);
  - asumsi E1 bahwa ECAM dan halaman FCH berada di LOW_MMIO tidak diperiksa. Kini zona DRAM di bawah 4 GiB wajib berakhir di atau di bawah FEC00000h (K2), dan R9 kelak wajib menolak ECAM yang menyentuh zona DRAM;
  - Reserved di lubang HyperTransport ditolak, padahal byte itu memang tidak present (K3);
  - `RAM_CUT` juga menolak RuntimeServicesData, sehingga potongan SMBIOS atau CRB kelak akan menolak peta gaya EDK2 (K4).
- **Teks:** pengikatan ke launch yang belum ada, peta GCD yang bukan input, memori yang belum diuji, komentar alasan dan indeks, kata-kata `npt_space.h` tentang range terlindung, pita teratas yang dikaitkan ke PPR padahal pergeseran SME bersumber dari pihak kedua, dan sumber potongan perangkat (TPM2 tidak memberi alamat buffer, dan tidak ada tabel yang memberi ukuran).

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2854 ke 3194, dan fungsi test dari 57 ke 65. Test Python tetap 188. Kasus ada di `docs/18` §19.8.
- **Celah sebelum mutasi.** Analisis mutan sebelum run menemukan sepuluh celah test, misalnya array kosong di dalam input, deskriptor kedua yang tumpang tindih dengan yang pertama, deskriptor yang melintasi 4 GiB atau TOP_MEM2 di lubang HyperTransport, dan batas terbesar di check. Semuanya ditutup dengan `test_npt_sources_borders` sebelum prediksi ditulis.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_sources.py`, di luar repo, dengan 181 mutan atas `npt_sources.c`. Prediksi ditulis sebelum run (`run23-sources-predictions.txt`). Di Clang 16.0.6 dan GCC 13.2.0, verdict setiap mutan identik: 172 mati (`run23-sources.txt`, `run23-sources-gcc.txt`).
  - Kesembilan yang bertahan tepat mutan yang diprediksi ekuivalen: U005, U006, U007, U027, U046, U062, U088, U135 dan U147.
  - 159 mati oleh `REQUIRE`, 8 oleh crash dan 5 oleh timeout. Empat prediksi cara mati meleset tanpa mengubah hasil: U102 dan U138 menolak sebelum berputar, U114 berputar tanpa akhir, dan U170 crash (`run23-sources-analysis.txt`).
  - **Reproduksi celah.** Kesepuluh mutan celah dijalankan pada salinan tanpa `test_npt_sources_borders`, dengan kode yang sama. Semuanya bertahan di Clang dan GCC (`run23-sources-oldtests.txt`, `run23-sources-oldtests-gcc.txt`), dan semuanya mati dengan test baru.
- **Stack.** Frame `lapisid_npt_sources_build` 800 byte (GCC) dan 792 byte (Clang), `lapisid_npt_sources_check` 832 dan 776 byte, diukur pada -O1. Gate msvc-target lulus.
- **Privasi.** Semua nilai di test sintetis. Untuk potongan ini tidak ada evidence lab yang dibaca. Sampel memory map yang dipakai review berasal dari log publik, dan tidak ada nilainya yang masuk ke repo.

### Risiko dan belum diimplementasikan

- `check_launch` belum memanggil `lapisid_npt_sources_check`. Rencananya ada di `docs/18` §19.7, dan pengikatan itu adalah potongan berikutnya.
- Platform layer belum ada: `GetMemoryMap`, pengurutan, alokasi ledger sebagai ReservedMemoryType, dan potongan perangkat dari TPM2, register CRB, _CRS dan IVHD.
- Peta GCD bukan input, jadi aperture PCI 64-bit lolos langkah ini dan baru menghentikan guest saat runtime. HIGH_MMIO (R8), CONFIG (R9) dan PORT_ALIAS (R10) belum dibangun.
- LOW_MMIO hanya READ sampai R9 dan R10 ada, jadi tulisan MMIO Windows di bawah 4 GiB menghentikan guest. Boot lab pertama membutuhkan R9, R10 dan R8.
- PPR 56214 kini tersedia, tetapi butir §16.8 yang bergantung padanya belum diperiksa. `TYPE_REFUSED` di lab baru dapat dikesampingkan setelah run koleksi §16.6 butir 2.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kedelapan file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_35` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 8 file.
- Kesepuluh file potongan ini disalin: delapan berubah dan dua baru (`src/vmm/svm/npt_sources.{h,c}`). `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — pengikatan zona dan pengklasifikasi memory map ke launch (2026-12-17)

Potongan ini menyelesaikan langkah 3 urutan host-side `docs/18` §16.7 sampai ke keputusan launch. `lapisid_vmcb_check_launch` kini membangun zona DRAM/MMIO dari capture dan memeriksa bahwa region space memetakan tepat byte yang diklasifikasikan present oleh memory map UEFI. Tidak ada yang menunggu pemilik. Keputusan desainnya (L1–L5) didelegasikan pemilik dan dicatat dengan alasannya di `docs/18` §20.3. Rincian di `docs/18` §20.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `vmcb.{h,c}` (kontrak dan isi `lapisid_vmcb_check_launch`), `memory_zones.{h,c}`, `npt_sources.{h,c}`, `npt_regions.h`, `npt_space.h`, serta fixture launch, zona dan memory map di `test_native.c`.
- **Celah yang ditemukan.** `check_launch` memeriksa tipe memori dan indeks PAT setiap region, tetapi tidak memeriksa byte mana yang dipetakan dan dengan izin apa. Daftar region fixture launch lama sendiri memetakan LEGACY R|X, MMIO R|W termasuk halaman TIS dan sisa rentang interupsi, serta 256 MiB MMIO di atas TOP_MEM2, dan lolos launch, padahal pengklasifikasi §19 menolaknya (`docs/18` §20.1).

### Yang diimplementasikan

- **`src/vmm/svm/vmcb.h`.** Bukti launch (`lapisid_svm_launch_evidence`, kini 72 byte) mendapat memory map (`descriptors`, `descriptor_count`) dan potongan perangkat (`device_cuts`, `device_cut_count`). Kontrak langkah 2, 9 dan 10 serta catatan stack diperbarui.
- **`src/vmm/svm/vmcb.c`.** Langkah 2 menolak `descriptors` NULL dan `device_cuts` NULL dengan jumlah bukan nol (`INVALID_ARGUMENT`, sebelum grup). Langkah 9 membangun zona sesudah peta MTRR; penolakannya dicatat terhadap LP yang dinamai laporannya. Langkah 10 menjalankan `lapisid_npt_sources_check` sesudah `lapisid_npt_regions_check`; penolakannya dicatat terhadap LP tidak dikenal.
- **`src/vmm/svm/npt_sources.h`.** Komentar: launch kini memanggil pemeriksaan ini (langkah 9 dan 10).
- **`src/vmm/svm/npt_regions.h`.** Komentar: range sumber berasal dari pengklasifikasi dan diperiksa launch, bukan pilihan platform layer (review D2).
- **`tests/unit/test_native.c`.** Fixture launch diturunkan ulang dari fixture memory map §19.8 (17 region, 26 tabel), range B ledger pindah ke deskriptor Reserved fixture, kapasitas array tabel NPT test naik ke 32, dan kasus baru untuk NULL, varian 5–9, bukti memory map, zona dan urutan (`docs/18` §20.4, §20.5).
- **Dokumen.** `docs/18`: judul, status, §20 baru, serta amandemen R12, §13.6, §15.2, §15.4, §15.5, §16.7, §17 dan §19. `CHECKPOINT.md`: butir selesai dan butir berikutnya.

### Review

Review dijalankan dengan tiga sudut pandang: kode dan kontrak, kecukupan test, dan desain. Setiap sudut pandang memiliki verifikator adversarial. Hasilnya sembilan temuan, semuanya terkonfirmasi, dan tidak ada cacat kode.

- **Test (T1, T2).** Dua celah, keduanya direproduksi lewat mutan yang bertahan pada test lama di Clang dan GCC:
  - `descriptors` NULL hanya diuji dengan jumlah 24, sehingga penolakan yang hanya berlaku untuk jumlah bukan nol lolos (T1). Kini kasus `descriptors` NULL dengan jumlah 0 ada di kedua loop NULL;
  - tidak ada test yang memaku bahwa jumlah memory map dan potongan ditolak di langkah 10, bukan di langkah 2 (T2). Kini ketiga jumlah yang salah (tanpa deskriptor, satu deskriptor terlalu banyak, satu potongan terlalu banyak) diuji sesudah penolakan region check dan sesudah penolakan zona.
- **Kontrak (C2, D1).** `check_launch` belum dapat menolak platform dengan tabel TPM2 (E4) atau IVRS, karena bukti belum membawa tabel ACPI selain prosesor MADT, dan kontraknya tidak menyebutnya. Kini kontrak `vmcb.h` langkah 10 menyatakan bahwa potongan perangkat diterima apa adanya dan bahwa pemanggil wajib menolak platform seperti itu sampai penolakannya ada. Penolakan itu menjadi potongan berikutnya.
- **Teks.** Angka stack target MSVC di `vmcb.h` (C1); rujukan langkah di `npt_sources.h` (C4); `npt_regions.h` yang masih menyebut range sumber sebagai keputusan platform layer (D2); serta `docs/18` §13.6, §15.4, §15.5 dan §17 yang masih menyatakan keadaan sebelum §20 (C3, D3).

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 3194 ke 3249. Test Python tetap 188.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_binding.py`, di luar repo, dengan 27 mutan atas baris pengikatan di `vmcb.c`: 22 sebelum review (B01–B22) dan 5 dari review (B23–B27). Alat ini mencatat seluruh rantai `REQUIRE` yang gagal. Prediksi setiap kelompok ditulis sebelum run-nya (`run24-binding-predictions.txt`).
  - Run 24, 22 mutan pada test sebelum review: verdict Clang 16.0.6 dan GCC 13.2.0 identik, 21 mati (`run24-binding.txt`, `run24-binding-gcc.txt`).
  - Run 24b, kelima mutan review pada test sebelum review (salinan `oldtests24`, berkas test-nya diperiksa sama dengan versi potongan B): kelimanya bertahan di Clang dan GCC (`run24b-binding-oldtests*.txt`). Jadi kedua celah review nyata.
  - Run 24b, ke-27 mutan pada test akhir: verdict Clang dan GCC identik, 26 mati oleh `REQUIRE` yang gagal, tanpa timeout atau crash (`run24b-binding.txt`, `run24b-binding-gcc.txt`). Satu-satunya yang bertahan, B21 (status zona dipaksa `AUDIT_REQUIRED`), diprediksi ekuivalen.
  - Tiga mutan mati di kasus yang lebih awal daripada kasus yang diprediksi: B05, B18 dan, dengan test baru, B17 (`run24-binding-analysis.txt`).
- **Stack**, -O1 x86-64. Frame `check_launch` 2416 byte (GCC) dan 2376 (Clang, juga target MSVC). Rantai terdalam tetap 5896 byte lewat `lapisid_mtrr_map_build`; lewat `lapisid_npt_sources_check` 3688 (GCC) dan 3400 (Clang). Tidak ada frame yang mencapai 4 KiB, dan gate msvc-target lulus.
- **Privasi.** Semua nilai di test sintetis. Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- Platform layer yang mengisi bukti belum ada: `GetMemoryMap`, RDMSR TOP_MEM/TOP_MEM2/IORR per LP, dan potongan perangkat dari TPM2, _CRS dan IVRS.
- Launch belum menolak platform dengan tabel TPM2 (E4) atau IVRS yang mendeskripsikan IOMMU, karena bukti belum membawa tabel ACPI selain prosesor MADT. Sampai penolakan itu ada, pemanggil wajib menolaknya (`vmcb.h` langkah 10). Itu potongan berikutnya (selesai di bagian snapshot ACPI di bawah). Aturan (g) `docs/18` §16.3 (EXTD = 1 tanpa IVRS) juga belum diterapkan; ia menunggu catatan platform yang mencatat validasi native.
- HIGH_MMIO, CONFIG dan PORT_ALIAS belum ada. Sampai ketiganya ada, launch menolak deskriptor MMIO di atas TOP_MEM2 di luar lubang HyperTransport, dan LOW_MMIO hanya READ.
- Test memakai dua LP.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kedelapan file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_36` beserta SHA-256-nya. Checksum itu diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 8 file.
- Kedelapan file potongan ini disalin. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — snapshot ACPI dan penolakan TPM/IOMMU di launch (2026-12-17)

Potongan ini menutup butir "Penolakan TPM2 dan IVRS" di `docs/18` §20.6. `lapisid_vmcb_check_launch` kini memeriksa snapshot ACPI dari bukti, mengikat daftar prosesor MADT ke MADT snapshot itu, dan menolak platform yang snapshot-nya menamai tabel antarmuka TPM atau deskripsi IOMMU. Tidak ada yang menunggu pemilik. Keputusan desainnya (J1–J16) didelegasikan pemilik dan dicatat dengan alasannya di `docs/18` §21.4. Rincian di `docs/18` §21.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:** `vmcb.{h,c}` (langkah 2, 8 dan 10 `lapisid_vmcb_check_launch`), `madt.{h,c}`, `firmware_lp_match.{h,c}`, `npt_sources.h`, serta fixture launch dan MADT di `test_native.c`.
- **Celah.** Bukti launch hanya membawa daftar prosesor MADT, tanpa byte tabel ACPI mana pun. Jadi `check_launch` tidak dapat menolak TPM2 (E4) atau IVRS, dan kontrak §20 menyerahkan penolakan itu kepada pemanggil. Daftar prosesor yang dinilai `lapisid_svm_firmware_lp_match` juga tidak terikat ke MADT yang kelak dibaca Windows.

### Rancangan

Tiga desain independen (minimal, record-ready dan rule-complete) dinilai satu penilai. Pemenangnya desain record-ready (skor 8,4), dengan cangkokan dari kedua desain lain. Satu penyimpangan diputuskan saat implementasi: pemeriksaan tumpang tindih menghitung array record dalam `table_count` entri utuh, juga di atas batas 257, dan hanya penelusuran byte tabel yang dibatasi ke 257 record pertama (`docs/18` §21.4).

### Yang diimplementasikan

- **`src/firmware/acpi/acpi_tables.{h,c}` (baru).** `lapisid_acpi_snapshot_check` memeriksa salinan RSDP (Revision 2, Length 36, kedua checksum, Reserved, XsdtAddress sama dengan alamat record XSDT), XSDT (signature, Length, checksum, 1–256 entri, jumlah entri bukan nol sama dengan jumlah record tabel) dan setiap tabel yang dinamainya (alamat, Length, checksum, nama menurut `AcpiUtValidNameChar`, tepat satu "APIC"). FACS dan S3PT, tabel tanpa checksum, ditolak berdasarkan signature sebelum checksum, agar hasilnya tidak bergantung pada jumlah byte salinan (J16, dari review). Bila `OK`, fungsi ini mengembalikan inventaris `{madt, tpm, iommu}`. Laporan opsional memuat alasan dan indeks tabel. Input yang tumpang tindih ditolak tanpa tulisan.
- **`src/firmware/acpi/madt.{h,c}`.** `lapisid_madt_check` membuktikan bahwa daftar prosesor bukti sama persis dengan struktur tipe 00h dan 09h MADT, berurutan dan per field, tanpa buffer. Alasan baru `LAPISID_MADT_PROCESSORS_MISMATCH` (11, `AUDIT_REQUIRED`). Pemeriksaan tabel kini dipakai bersama `lapisid_madt_parse`, tanpa perubahan perilaku.
- **`src/vmm/svm/vmcb.{h,c}`.** Bukti launch (kini 80 byte) mendapat pointer `acpi`. Langkah 2 menolak `acpi`, `acpi->rsdp` dan `acpi->tables` yang NULL. Langkah 8 kini diawali pemeriksaan snapshot dan `lapisid_madt_check`, sebelum pencocokan daftar firmware. Langkah 10 diakhiri penolakan TPM/IOMMU (`UNSUPPORTED`). Ketiga penolakan baru dicatat terhadap LP tidak dikenal. Kontrak dan catatan stack diperbarui.
- **`src/vmm/svm/npt_sources.h`.** Komentar: penolakan perangkat R13 kini milik `check_launch` (langkah 10).
- **Skrip build** (`tools/test-native.sh`, `tools/test-native-msvc-target.sh`, `tools/compile-check.sh`) mengompilasi modul baru.
- **`tests/unit/test_native.c`.** Test `lapisid_acpi_snapshot_check` (fixture tujuh record yang dibangun byte demi byte dari layout ACPICA), `lapisid_madt_check` beserta pemeriksaan silang dengan test parser, dan `test_vmcb_check_launch_acpi`. Fixture launch kini membawa snapshot dengan MADT yang dibangun dari daftar bukti. Rinciannya di `docs/18` §21.7.
- **Dokumen.** `docs/18`: judul, status, §21 baru, serta amandemen §10.5, §11.5, §11.7, §15.2, R12, R13, §16.3, §16.5, §16.7, §19.5, §19.6, §20.2 dan §20.6. `CHECKPOINT.md`: butir selesai dan butir berikutnya.

### Review

Workflow review empat dimensi (modul ACPI, `madt_check` dan launch, kecukupan test, celah desain), masing-masing dengan verifikasi adversarial. Hasilnya 24 temuan: 22 terkonfirmasi dan 2 dibantah (kata "not read" di kontrak, yang mengikuti konvensi `madt.h`, dan komentar "recomputed" di `vmcb.c`). Tidak ada temuan yang membuat penolakan TPM/IOMMU dapat dilewati pada input yang sesuai kontrak. Fuzzing diferensial seorang reviewer, sekitar 4,8 juta kasus terhadap model independen dari teks kontrak, tidak menemukan selisih.

Yang diperbaiki:

- **Kode:** FACS dan S3PT ditolak berdasarkan signature (F2/DG5, J16).
- **Test:**
  - urutan pemeriksaan capability terhadap snapshot (ML-T1);
  - lebar 8 byte setiap alamat; delapan mutan sebelumnya bertahan (F1);
  - `rsdp_length` 20 yang tidak membaca byte 20 ke atas (F2);
  - kapasitas sebelum hitungan yang juga salah (F4);
  - tabel dan XSDT 36 byte (F6);
  - kasus pengikatan yang benar-benar mengamati `madt_check` (F8). Dibuktikan dengan probe: `madt_check` dihapus dan loop dipotong ke kasus 0 lolos di stage, tetapi mati di kasus 0 sesudah perbaikan;
  - tiga urutan yang statusnya sama (F10).
- **Kontrak dan dokumen:**
  - titik buta namespace (DG3);
  - komentar aturan (g) (F9/DG4);
  - `npt_sources.h` (ML-C1);
  - §21, R13, §15.2, §19.5, §19.6, §20.6 dan CHECKPOINT (ML-D1 sampai ML-D3).

Rinciannya di `docs/18` §21.7.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 3249 ke 3498. Test Python tetap 188.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_slicec.py`, di luar repo. Prediksi setiap run ditulis sebelum run-nya (`run25-slicec-predictions.txt`, `run25b-slicec-predictions.txt`, `run26-slicec-review-predictions.txt`), dan analisisnya di `run25-slicec-analysis.txt`.
  - Run 25, 107 mutan atas `acpi_tables.c`, `madt.c` dan `vmcb.c`: verdict Clang 16.0.6 dan GCC 13.2.0 identik. 102 mati, 100 di antaranya oleh `REQUIRE` dan 2 oleh crash dereferensi NULL yang diprediksi, tanpa timeout. Kelima yang bertahan persis yang diprediksi: A29, A29b dan A51 (celah test) serta C11 dan C22 (ekuivalen).
  - Mutan urutan C21 ternyata cacat bentuk karena kesalahan alat: bloknya masuk ke dalam `if` terakhir loop per-LP. Verdict run 25-nya tidak dihitung. Setelah dibangun ulang, C21 mati di kasus yang diprediksi di kedua compiler.
  - Run 25b: dua mutan baru untuk batas penelusuran byte (A51b, 256 record; A51c, 258) bertahan pada test sebelum penutupan di kedua compiler, jadi ada lima celah nyata. Test penutupnya mematikan kelimanya di kedua compiler, di kasus yang diprediksi: Length XSDT dan tabel yang hanya berbeda di byte 5, 6 atau 7, serta hitungan UINT32_MAX dengan laporan di byte record 256 dan 257.
  - Run 26 (review), 27 mutan baru: 16 mutan para reviewer yang dipindahkan ke alat ini (R01–R16) dan 11 untuk aturan FACS/S3PT (R20–R30).
    - Pada test lama, R01–R16 bertahan di kedua compiler, sesuai prediksi.
    - Pada test baru, seluruh 136 mutan dijalankan: verdict Clang dan GCC identik, 134 mati, dan yang tersisa hanya C11 dan C22 (ekuivalen).
    - Setiap mutan R mati di baris yang diprediksi, kecuali R25 (perbandingan tiga byte). R25 mati lebih awal, di fixture, karena "FACP" milik FADT berbagi "FAC" dengan "FACS".
    - Analisis lengkapnya di `run25-slicec-analysis.txt`.
- **Stack**, -O1 x86-64. Frame `check_launch` 2432 byte (GCC) dan 2392 (Clang, juga target MSVC). Rantai terdalam 5912 byte lewat `lapisid_mtrr_map_build`. Rantai lewat `lapisid_acpi_snapshot_check` paling dalam 2680 byte, dan lewat `lapisid_madt_check` 2728. Tidak ada frame yang mencapai 4 KiB, dan gate msvc-target lulus.
- **Privasi.** Semua nilai di test sintetis, termasuk alamat tabel dan nama OEM. Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- Platform layer yang mengambil RSDP dari entri `EFI_ACPI_20_TABLE_GUID`, menyalin RSDP, XSDT dan setiap tabelnya dalam satu snapshot, dan mem-parse `madt_processors` dari salinan MADT yang sama belum ada (`docs/18` §21.6).
- Asal salinan tidak dibuktikan. Tabel yang dipasang sesudah snapshot, SSDT yang dimuat AML, TPM atau IOMMU yang hanya ada di namespace ACPI (misalnya MSFT0101), dan tabel dengan signature yang tidak dikenal tidak dinilai (`docs/18` §21.5).
- Penolakan perangkat adalah denylist signature. Pencocokan signature XSDT persis dan aturan (g) menunggu potongan catatan platform. Sampai itu, platform x2APIC tanpa tabel TPM dan tanpa deskripsi IOMMU lolos launch.
- Belum diketahui apakah XSDT lab lolos aturan ketat ini (Revision 2, setiap checksum, nama valid, paling banyak 256 entri). Hanya run koleksi pemilik (`docs/18` §16.6 butir 2) yang dapat menjawabnya.
- Test memakai dua LP.

### Verifikasi aktual setelah perubahan

Di salinan kerja `lapisid-work/round17/stage`, pada pohon akhir (sesudah perbaikan review):

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kedua belas file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_37` beserta SHA-256-nya. Dua file lainnya baru (`acpi_tables.{h,c}`) dan dicatat di `NEW_FILES.txt`. Checksum diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 12 file.
- Keempat belas file potongan ini disalin. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.
- Scan privasi atas 2573 baris yang ditambahkan (hanya hitungan) menemukan 0 MAC, 0 hex panjang, 0 email dan 0 nama host. Dua baris cocok dengan pola UUID, dan keduanya `EFI_ACPI_20_TABLE_GUID`, GUID publik dari spesifikasi UEFI, bukan identitas mesin.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 5 (persiapan) — allowlist EVENTINJ #GP(0) dan #DB di `check_control` (2026-12-17)

Potongan ini menutup ketergantungan "`check_control` harus menerima encoding EVENTINJ #GP(0)" dari handler bayangan MTRR (`docs/18` §16.7 langkah 6) dan relaksasi yang dicatat `docs/18` §8.6. Tidak ada yang menunggu pemilik. Keputusan desainnya (N1–N4) didelegasikan pemilik dan dicatat dengan alasannya di `docs/18` §22.3.

### Pemeriksaan sebelum perubahan

- **Kode yang dibaca:**
  - `vmcb.{h,c}`: `check_control`, langkah 12 `check_launch`, catatan NMI dan catatan stack;
  - test `check_control`, yaitu sweep satu bit seluruh halaman dan kasus `#GP(0)` lama;
  - kasus TLB_CONTROL di test launch.
- **Fakta APM** dicek di teks APM 3.46 §15.20. Format EVENTINJ (Figure 15-5): VECTOR 7:0, TYPE 10:8 (3 = exception), EV bit 11, bit 30:12 reserved SBZ, V bit 31, ERRORCODE 63:32. TYPE 3 dengan vector yang bukan exception, termasuk vector 2, membuat VMRUN exit dengan VMEXIT_INVALID. NMI yang diinjeksi tidak memblokir NMI berikutnya.
- **Celah.** `check_control` menolak setiap EVENTINJ bukan nol. Padahal handler MSR (§8.6) harus dapat menaikkan `#GP(0)` dan menyelesaikan emulasi dengan trap single-step `#DB`, sedangkan `check_control` dijalankan sebelum setiap VMRUN.

### Yang diimplementasikan

- **`src/vmm/svm/vmcb.h`:**
  - konstanta `LAPISID_SVM_EVENTINJ_GP0` (`0000_0000_8000_0B0Dh`) dan `LAPISID_SVM_EVENTINJ_DB` (`0000_0000_8000_0301h`);
  - kontrak `check_control`: EVENTINJ 0 atau tepat salah satu dari keduanya;
  - kontrak `check_launch` langkah 12: EVENTINJ 0;
  - catatan NMI (diformat ulang) dan catatan stack diperbarui.
- **`src/vmm/svm/vmcb.c`:**
  - helper `eventinj_is_allowed` dipakai `check_control`;
  - `check_launch` menolak EVENTINJ bukan nol di LP mana pun (`AUDIT_REQUIRED` di LP itu).
- **`tests/unit/test_native.c`:**
  - pin konstanta;
  - kedua nilai lolos, dan setiap perubahan satu bit dari keduanya ditolak;
  - NMI, interrupt eksternal, TYPE 4 dan `#UD` ditolak;
  - `#GP(0)` di LP 1 dan `#DB` di LP 0 ditolak launch, dengan rollback seluruh LP.
- **Dokumen:**
  - `docs/18`: judul, status, ringkasan `check_control` di §3, catatan NMI, §8.6, §16 dan §16.7 langkah 6, serta §22 baru;
  - `CHECKPOINT.md`: butir selesai dan butir berikutnya.

### Test lama yang berubah

Test lama "`#GP(0)` ditolak sampai encoder injeksi ada" adalah satu-satunya yang gagal ketika seluruh test lama dijalankan terhadap kode baru (baris 5869 di live). Kasus itu menguji kontrak lama, jadi diganti sesuai keputusan (N4), bukan dilemahkan. Penggantinya memaku himpunan yang diterima secara persis (koreksi: klaim "persis" ini terlalu kuat, lihat tindak lanjut review di bawah):

- setiap perubahan satu bit dari kedua nilai ditolak;
- empat event lain ditolak;
- sweep satu bit seluruh halaman tetap menolak setiap EVENTINJ satu bit dari 0.

### Bukti

- **Test.** Jumlah `REQUIRE` naik dari 3498 ke 3506. Test Python tetap 188.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_sliceE.py`, di luar repo. Prediksi ditulis sebelum run di `run27-sliceE-predictions.txt`, dan analisisnya di `run27-sliceE-analysis.txt`.
  - Ada 15 mutan atas `vmcb.c`, dan verdict Clang 16.0.6 dan GCC 13.2.0 identik.
  - 14 mati, masing-masing di baris yang diprediksi.
  - E13 bertahan, sesuai prediksi. Mutan ini membuat launch hanya membandingkan dword rendah, dan ekuivalen: `check_control` lebih dulu membatasi EVENTINJ ke tiga nilai yang dword tingginya 0.
  - Dua probe header (nilai konstanta diubah) mati di pin konstanta.
- **Stack**, -O1 x86-64:
  - frame `check_launch` 2416 byte dengan GCC 13.2 (turun 16 byte) dan 2392 dengan Clang 16 (juga target MSVC);
  - rantai terdalam 5896 byte (GCC) dan 5912 (Clang);
  - tidak ada frame yang mencapai 4 KiB.
- **Privasi.** Semua nilai di test sintetis. Tidak ada evidence lab yang dibaca untuk potongan ini.

### Risiko dan belum diimplementasikan

- Handler exit MSR dan IOIO yang memakai kedua injeksi ini, dispatcher exit, dan jalur fatal runtime belum ada (`docs/18` §22.5).
- `check_control` memeriksa encoding, bukan apakah runtime memilih injeksi yang tepat. RIP untuk `#GP(0)` dan DR6/RFLAGS untuk `#DB` ada di state-save, yang tidak diperiksa.
- Reinjeksi event EXITINTINFO belum dinilai. Setiap encoding tambahan masuk allowlist bersama test-nya.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan `lapisid-work/round17/stage` sesudah potongan snapshot ACPI, ditambah perubahan ini), pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Keenam file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_38` beserta SHA-256-nya. Checksum diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 6 file.
- File potongan ini disalin. `diff -rq` (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.
- Scan privasi atas 281 baris yang ditambahkan, termasuk bagian PROGRESS ini (hanya hitungan), menemukan 0 UUID, 0 MAC, 0 hex panjang, 0 email dan 0 nama host.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Tindak lanjut review potongan EVENTINJ: `#GP(0)` real mode dan sweep EVENTINJ (2026-12-17)

Komit `fe980c9` direview secara adversarial dalam dua dimensi, masing-masing dengan verifikator. Hasilnya empat temuan: dua terkonfirmasi dan dua dibantah. Rinciannya di `docs/18` §22.6. Keputusan N5 didelegasikan pemilik dan dicatat dengan alasannya. Tidak ada yang menunggu pemilik.

### Temuan dan perbaikan

- **F1, terkonfirmasi.**
  - `#GP(0)` di real mode tidak membawa error code (APM §8.6, Figure 8-7), jadi encoding-nya `0000_0000_8000_030Dh`. Allowlist lama menolak nilai itu.
  - Real mode terjangkau lewat trampolin AP sesudah INIT yang diemulasikan.
  - Perbaikan (N5): `check_control` menerima `#GP(0)` dalam encoding untuk CR0.PE state-save, yaitu `0000_0000_8000_0B0Dh` bila 1 dan `0000_0000_8000_030Dh` bila 0. Kombinasi lain ditolak.
- **TD-1, terkonfirmasi.**
  - Mutan yang menambah exception lain, misalnya `#AC(0)`, bertahan pada test lama.
  - Perbaikan: test menyapu setiap nilai bit 11:0, dengan V 0 dan 1, untuk empat nilai CR0.
  - Klaim "persis" di N4 dan CHECKPOINT diganti, dan catatan PROGRESS sebelumnya diberi koreksi.
- **F2 dan TD-2, dibantah.**
  - ICEBP tidak memicu intercept #DB, jadi loop reinjeksi yang digambarkan tidak terjadi. Teks N1 dan §8.6 tetap dirapikan: #DB yang dipantulkan berbagi encoding dengan trap single-step.
  - Pin konstanta sudah memadai.

### Yang diubah

- **`src/vmm/svm/vmcb.h`:**
  - konstanta `LAPISID_SVM_EVENTINJ_GP0_REAL_MODE`;
  - komentar konstanta, kewajiban MSRPM dan kontrak `check_control`: dari state-save hanya CR0.PE yang diperiksa, dan hanya untuk `#GP(0)`.
- **`src/vmm/svm/vmcb.c`:** `eventinj_is_allowed` kini menerima CR0 state-save.
- **`tests/unit/test_native.c`:**
  - pin konstanta;
  - blok EVENTINJ `test_vmcb_control_check` untuk empat nilai CR0, dengan sweep 8192 nilai per CR0;
  - kasus launch ketiga, `#GP(0)` real mode.
- **Dokumen:**
  - `docs/18`: §3, §8.6, §16 (D3), §22.2, N1, N4 dan §22.6 baru;
  - `CHECKPOINT.md`;
  - koreksi pada catatan PROGRESS potongan sebelumnya.

### Bukti

- **Test lama dan baru.** Test lama terhadap kode baru gagal hanya di `#GP(0)` dengan CR0 0 (baris 5885). Test baru terhadap logika lama, dengan konstanta baru saja, gagal di `#GP(0)` real mode (baris 5902). Hasilnya sama di Clang dan GCC.
- **Jumlah test.** `REQUIRE` naik dari 3506 ke 3507. Test Python tetap 188.
- **Mutasi run 28.** Alatnya `lapisid-work/round17/mutation/run_mutants_sliceE2.py`. Prediksi ditulis sebelum run di `run28-sliceE2-predictions.txt`.
  - Ada 20 mutan, dan verdict Clang 16.0.6 dan GCC 13.2.0 identik.
  - 17 mati di `REQUIRE` yang diprediksi. Untuk G18 dan G19 barisnya 5789, bukan 5788, karena pin baru menggeser baris.
  - G16 dan G17 bertahan sebagai ekuivalen, dan G20 sebagai batas test yang tercatat.
  - Probe header H3 mati di pin konstanta.
- **Stack tidak berubah.** Frame `check_launch` 2416 byte dengan GCC dan 2392 dengan Clang dan target MSVC. Rantai terdalam 5896 dan 5912 byte.
- **Privasi.** Semua nilai sintetis. Tidak ada evidence lab yang dibaca.

### Verifikasi aktual setelah perubahan

Di salinan kerja (salinan live `fe980c9` ditambah perubahan ini) dan, sesudah penyalinan, di live `lapisid` cabang `p7c-step4-npt-design-b`, hasilnya sama:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Proses penyalinan ke live:
- Keenam file live lama dicadangkan ke `lapisid-work/live_backup_39` beserta SHA-256-nya. Checksum cocok untuk 6 file, baik terhadap cadangan maupun terhadap live sebelum penyalinan.
- `diff -rq` antara salinan kerja dan live (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Scan privasi atas baris yang ditambahkan, termasuk bagian PROGRESS ini (hanya hitungan), menemukan 0 UUID, 0 MAC, 0 hex panjang, 0 email dan 0 nama host.

## Langkah 4 (desain B) — rendezvous peluncuran seluruh LP dan VMRUN probe (2026-12-17)

Potongan ini menulis sisi host-side protokol launch seluruh LP untuk desain B: slot laporan per LP, word keputusan BSP, pelepasan, pemeriksaan setiap LP tepat sebelum dan sesudah VMRUN pertamanya (VMRUN probe), serta commit atau rollback untuk semua LP sekaligus. Rancangannya, keputusan RV1–RV20, protokol runtime, review dan mutasi ada di `docs/18` §23. Tidak ada yang menunggu pemilik.

### Ringkasan untuk pemilik (bahasa awam)

- Sebelum LapisID boleh menjalankan Windows di bawahnya, ke-16 prosesor logis harus sepakat: semuanya mulai bersama, atau tidak satu pun. Potongan ini menulis "aturan rapat" itu sebagai kode. Setiap prosesor mengisi kotak laporannya sendiri, lalu prosesor utama membaca semua kotak dan memutuskan lanjut atau batal untuk semuanya sekaligus.
- Sebelum benar-benar masuk, setiap prosesor menjalankan langkah uji kecil: satu instruksi yang langsung kembali ke LapisID. Peluncuran baru dianggap sah bila semua prosesor melaporkan langkah uji itu berakhir persis seperti seharusnya. Bila satu saja meleset, semua prosesor kembali ke keadaan semula.
- Review menemukan satu celah yang sudah ditutup. Alamat tempat prosesor menyimpan keadaannya saat masuk ke guest (VM_HSAVE_PA) dulu dapat menunjuk ke halaman milik LapisID sendiri, atau ke "alamat bayangan" pada mesin dengan enkripsi memori. Sekarang keduanya ditolak.
- Semua ini masih kode yang diuji di komputer biasa dengan data contoh. Belum ada yang dijalankan di prosesor sungguhan, dan tidak ada yang menyentuh BIOS, TPM, disk atau kunci.

### Pemeriksaan sebelum perubahan

- `docs/18` §9.4 dan §9.7 menyisakan protokol launch tanpa kode: serialisasi laporan LP ke grup P7a, cara setiap LP mengetahui keputusan BSP, definisi VMRUN pertama yang "berhasil", host save area (VM_HSAVE_PA), serta kewajiban host EFER.NXE, CR4.LA57 dan PAT (`docs/18` §23.1).
- Dependensi dibaca lebih dulu: `lp_state.{h,c}` (grup P7a dan rollback), `vmcb.{h,c}` (`check_control`, `check_launch`, layout), `npt_space.{h,c}` (lookup) dan `permission_maps.{h,c}`.
- Rancangan dipilih lewat panel tiga desain independen dan seorang penilai. Fakta APM Vol. 2 rev 3.46, Vol. 3 rev 3.39 dan EDK2 (`MpInitLib`, `MpService.h`) diperiksa sebelum kode ditulis (`docs/18` §23.9).

### Yang diimplementasikan

- **`src/vmm/svm/launch_rendezvous.{h,c}` (baru).** Fungsinya hanya menghitung pemeriksaan dan keputusan atas memori yang diberikan pemanggil. Tidak ada IPI, akses MSR, CLGI, STGI, VMRUN atau loop tunggu.
  - `initialize`, `probe_write`: rendezvous, slot 64 byte per LP dan image state-save probe;
  - `publish`, `classify`, `wait`: laporan ber-seal per LP dan verdict tahapnya;
  - `apply_prepared`, `release`, `commit`, `abort`, `lp_decision`: word keputusan BSP, dengan interlock (release hanya dari COLLECTING, commit hanya dari RELEASE, abort tidak pernah di atas COMMIT) dan kode yang berjarak Hamming paling sedikit 4;
  - `check_entry`: state host (EFER.SVME dan NXE, CR4.LA57, PAT, VM_HSAVE_PA), VMCB (`check_control`, flush pertama, EVENTINJ 0, field exit nol, image probe) dan byte probe, tepat sebelum VMRUN probe;
  - `check_exit`: tepat #VMEXIT VMMCALL di RIP probe;
  - `cleanup_check`: prasyarat callback rollback seluruh LP.
- **Komentar `vmcb.h` dan `lp_state.h`:** rujukan ke rendezvous, flush TLB sesudah VMRUN probe dan INIT, dan catatan NMI. Tidak ada perubahan kode di keduanya.
- **Build:** `tools/test-native.sh`, `tools/test-native-msvc-target.sh` dan `tools/compile-check.sh` memuat modul baru.
- **`tests/unit/test_native.c`:** 16 test baru dan satu payung, `test_svm_launch_rendezvous`.
- **Dokumen:** `docs/18` §23 baru, serta rujukan di §3 (TLB_CONTROL), §8.5 langkah 3, §9.4 langkah 2–4, §9.5 dan §9.7; `CHECKPOINT.md`.

### Review dan perbaikan

Tiga reviewer independen (protokol dan APM, kontrak dan kode, test dan dokumen), masing-masing dengan verifikator yang mencoba membantah setiap temuan dengan harness sendiri di Clang 16 dan GCC 13. Hasilnya 21 temuan. Rinciannya di `docs/18` §23.8.

- **F1, terkonfirmasi.** Di space dengan SME, VM_HSAVE_PA dengan bit di atas lebar efektif lolos `check_entry`, padahal alamat itu alias dari halaman yang dipetakan guest. Perbaikan: bit di atau di atas lebar efektif space ditolak.
- **D-PROT-4, diterapkan.** VM_HSAVE_PA di N_CR3, halaman pool NPT, atau halaman VMCB, MSRPM atau IOPM LP itu lolos, karena halaman itu memang tidak dipetakan NPT. Perbaikan: semuanya ditolak. Klaim HOST_STATE dan halaman LP lain tetap OQ8.
- **F2, terkonfirmasi.** Tidak ada test yang gagal bila `wait` berhenti di slot gagal pertama. Test kini memeriksa `published_ok` di setiap `wait`.
- **F3, dibantah, tetap diperkeras.** `check_exit` kini juga menolak bukti yang menimpa array slot atau byte probe.
- **F4, D-PROT-1, D-PROT-2, D-PROT-3:** perbaikan teks header dan §23.3 (jalan BSP bila `check_entry`-nya menolak, rujukan §15.25.8, dan #MC serta SMI di probe).
- **TD-1 sampai TD-13:** celah test dan dokumen. Semuanya ditutup.

### Bukti

- **Test lama dan baru.** Modul ini baru, jadi tidak ada test lama yang berubah. Untuk setiap perbaikan review, kasus baru gagal terhadap kode sebelum perbaikan: dibuktikan oleh mutan run 29b yang mengembalikan aturan lama (E01–E19, X15–X19, W04).
- **Jumlah test.** `REQUIRE` naik dari 3507 ke 4127, dan fungsi test dari 75 ke 92. Test Python tetap 188.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_sliceD.py` dan `run_mutants_sliceD2.py`. Prediksi ditulis sebelum setiap run. Verdict Clang 16.0.6 dan GCC 13.2.0 identik di setiap run.
  - Run 29: 461 mutan, 436 mati. Ke-23 yang bertahan sudah diprediksi: 13 mutan urutan memori yang tidak dapat dibunuh test satu thread, dan 10 ekuivalen. Dua celah test (A11, P21) ditutup, lalu 12 mutan di sekitarnya dijalankan ulang dan mati semua. 37 mutan mati karena crash akses NULL, bukan `REQUIRE`; 33 di antaranya memang diprediksi crash.
  - Probe header: 30 dari 30 mati.
  - Run 29b sesudah review: 41 dari 41 mutan mati, semuanya di fungsi test yang diprediksi, tanpa crash.
- **Stack** (`lapisid-work/round17/stack/measure.sh`, -O1 x86-64): rantai terdalam dari setiap fungsi baru paling tinggi 472 byte (`release`, GCC 13.2) dan 304 (Clang 16). Rantai `check_launch` tidak berubah: 5896 (GCC) dan 5912 (Clang dan target MSVC). Tidak ada frame yang mencapai 4 KiB.
- **Privasi.** Semua nilai sintetis. Tidak ada evidence lab, key atau bundle yang dibaca.

### Risiko dan belum diimplementasikan

- Runtime launcher (`docs/18` §23.3): `StartupAllAPs`, prosedur LP, tulisan MSR, CLGI, VMRUN, STGI, poll dengan TSC dan halt untuk hasil fatal. Pilihan halt atau ResetSystem untuk hasil fatal adalah keputusan pemilik (OQ3), tetapi belum dibutuhkan sebelum runtime ada.
- Klaim HOST_STATE untuk VM_HSAVE_PA, halaman VMCB LP lain dan halaman rendezvous (OQ8); alokasi dan pembersihan halaman probe (OQ11); nilai deadline yang diukur di lab (OQ2).
- Urutan memori hanya dijamin oleh TSO x86-64 dan review. Stress test seqlock multi-thread di luar gate freestanding belum ada.
- Cakupan event di probe (INTR, NMI, #MC, INIT, SMI) dan RIP tersimpan disimpulkan dari APM, belum diukur di hardware. Bila salah, `check_exit` gagal tertutup.
- P8: continuation Windows, flush kedua dan TLB_CONTROL 00h, serta teardown seluruh LP sesudah commit.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan live `b45ab15` ditambah perubahan ini), pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

Setelah penyalinan ke live, prosesnya sebagai berikut:

- Kesembilan file live lama yang berubah dicadangkan ke `lapisid-work/live_backup_40` beserta SHA-256-nya. Checksum diperiksa terhadap cadangan dan terhadap live sebelum penyalinan, dan hasilnya OK untuk 9 file. Dua file baru (`launch_rendezvous.{h,c}`) tidak punya versi lama.
- File potongan ini disalin. `diff -rq` antara salinan kerja dan live (di luar `.git`, `lab-output`, `__pycache__` dan `.vscode`) tidak menunjukkan perbedaan.
- Gate dijalankan ulang di live `lapisid`, cabang `p7c-step4-npt-design-b`.
- Scan privasi atas 4708 baris yang ditambahkan, termasuk kedua file baru dan bagian PROGRESS ini (hanya hitungan), menemukan 0 UUID, 0 MAC, 0 hex panjang, 0 email dan 0 nama host.

Hasil gate di live:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 188 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |

## Langkah 4 (desain B) — catatan platform bertanda tangan, pencocokan XSDT dan aturan (g) di launch (2026-12-17)

Potongan ini menyelesaikan `docs/18` §16.7 langkah 4 host-side: format catatan platform bertanda tangan pemilik, pencocokan signature XSDT persis terhadap catatan itu (R13), dan aturan (g) (§16.3) di `check_launch`. Rancangannya, keputusan Q1–Q21, review dan mutasi ada di `docs/18` §24. Tidak ada yang menunggu pemilik.

### Ringkasan untuk pemilik (bahasa awam)

- "Catatan platform" adalah daftar isi komputer lab yang Anda tanda tangani sendiri kelak: tabel firmware apa saja yang ada, perangkat PCI apa saja yang terpasang, dan rentang memori mana yang dipakai perangkat. Potongan ini membuat format daftar itu, alat untuk menandatangani dan memeriksanya, serta pemeriksaan di LapisID yang membandingkan daftar tabel firmware dengan catatan itu.
- Bila firmware tiba-tiba memuat tabel yang tidak ada di catatan (misalnya sesudah update BIOS), atau urutan dan jumlahnya berubah, LapisID kini menolak berjalan dan meminta pemeriksaan ulang.
- Aturan (g): LapisID hanya mau berjalan dalam mode interupsi x2APIC tanpa IOMMU bila catatan menyatakan bahwa konfigurasi persis itu sudah diuji dulu di Windows biasa, untuk jumlah prosesor yang sama. Pengujian itu kelak perlu persetujuan Anda, dan belum dilakukan sekarang.
- Ada satu keputusan yang kelak milik Anda: cara LapisID memastikan catatan benar-benar dari Anda saat komputer menyala (§24.7, tiga pilihan yang menyentuh Secure Boot, TPM atau kunci). Itu belum dibutuhkan sekarang, karena LapisID memang belum dijalankan di prosesor sungguhan.
- Semua ini masih kode yang diuji di komputer biasa dengan data contoh. Belum ada catatan nyata yang dibuat, dan tidak ada yang menyentuh BIOS, TPM, disk atau kunci Anda.

### Pemeriksaan sebelum perubahan

- `docs/18` R13 "Catatan platform" dan aturan (g) hanya ada di dokumen: launch tidak membandingkan snapshot ACPI dengan apa pun, signature tabel yang tidak dikenal denylist lolos, dan platform x2APIC tanpa deskripsi IOMMU lolos tanpa validasi (`docs/18` §21.5, §24.1).
- Dependensi dibaca lebih dulu: `acpi_tables.{h,c}` (snapshot, inventaris, helper tumpang tindih), `madt.{h,c}`, `firmware_lp_match.h`, `vmcb.{h,c}` (langkah 2, 8, 10 dan 11 `check_launch`), `tools/lapisid_reference_profiles.py` dan `tools/lapisid_profiles.py` (pola bundle CPU v2, pembaca JSON ketat), serta `schemas/cpu-reference.schema.json`.
- Rancangan dipilih lewat panel tiga desain independen dan seorang penilai yang memeriksa setiap klaim terhadap repo. Fakta ACPICA a918446f, EDK2 dan panduan AMD diperiksa terpisah, dan cacat desain dari verifikator diterapkan sebelum kode ditulis (`docs/18` §24.3).

### Yang diimplementasikan

- **`src/firmware/platform_record/platform_record.{h,c}` (baru, freestanding).** Struct catatan 1032 byte (daftar signature XSDT dan jumlah LP validasi (g)), `lapisid_platform_record_validate` (bentuk saja) dan `lapisid_platform_record_check_xsdt` (memeriksa snapshot ulang, lalu jumlah dan setiap byte setiap nama dalam urutan XSDT, dengan laporan `{reason, table}`).
- **`src/vmm/svm/vmcb.{h,c}`.** Bukti launch mendapat pointer `platform_record` (kini 88 byte). Langkah 2 menolak catatan NULL, langkah 8 menjalankan pencocokan tepat sesudah pemeriksaan snapshot, dan langkah 11 menegakkan aturan (g) tepat sesudah pemeriksaan x2APIC. Kontrak langkah 10 dan 11 memuat syarat Q18 dan menyebut penjaga aturan (g) yang sebenarnya.
- **`tools/lapisid_platform_records.py`, `schemas/platform-record.schema.json` (baru).** Perintah `sign`, `verify` dan `config-digest` untuk catatan lengkap R2 (format v1, HMAC-SHA256 dengan domain sendiri). Alat menulis bundle utuh atau tidak sama sekali dan menolak catatan `host-private` di bawah kunci test publik atau key id fixture, signature XSDT di luar ACPICA a918446f tanpa `--accept-unknown-signature`, dan catatan `host-private` yang membawa atestasi (g) sebelum C membandingkan setiap bagian yang dicakupnya (Q21).
- **`tests/fixtures/platform-record.lab.json` (baru).** Catatan sintetis bertanda tangan kunci test publik; `tests/fixtures/README.md` diperbarui.
- **Build:** `tools/test-native.sh`, `tools/test-native-msvc-target.sh` dan `tools/compile-check.sh` memuat modul baru.
- **Test:** 5 fungsi test native baru dan satu payung (`test_platform_record`), kasus launch baru di `test_vmcb_check_launch` dan `test_vmcb_check_launch_acpi`, serta 44 test Python di `tests/unit/test_platform_records.py`.
- **Dokumen:** `docs/18` §24 baru; R12, R13, §16.3, §16.5, §16.6 butir 4, 6 dan 10, §16.7 langkah 4 dan 7, §21.5, §21.8 dan §23.2 diperbarui; `CHECKPOINT.md`; `BUILD.md` (Python 3.11).

### Review dan perbaikan

- Tiga reviewer independen (kontrak C, alat dan skema, test dan dokumen), masing-masing dengan verifikator yang mencoba membantah temuannya (`docs/18` §24.8).
- **Diperbaiki di kode dan kontrak:**
  - alasan langkah 10 `vmcb.h` yang keliru (QC-1): langkah 10 tidak menjaga aturan (g); penjaga sebenarnya adalah alat dan platform layer;
  - kalimat kontrak lain (QC-3, QD-7, QD-8);
  - CDAT tidak lagi dianggap entri XSDT yang dikenal (QT-3);
  - `config-digest` menolak payload `host-private` (QT-4);
  - bundle ditulis utuh atau tidak sama sekali (QT-5);
  - pemuat kunci menerima BOM dan melaporkan file yang tidak terbaca dengan jujur (QT-8);
  - teks bantuan CLI (QD-6).
- **Celah test yang ditutup:** aturan (g) terhadap jumlah struktur MADT (QC-2/QD-2), catatan tanpa nama untuk grup SVM (QD-5), kunci test publik terhadap file kunci yang di-commit (QT-1), `--key-id` lewat CLI (QT-2), daftar ACPICA, batas integer skema dan `record_id` (QT-6), key id fixture tanpa `--key-id` (QD-3), serta pola digest firmware dan minimum PCI (QD-4). QD-1 sudah tertutup oleh test celah run 31.
- **Repro:** test review gagal 13 kali (9 failure dan 4 error) terhadap alat sebelum perbaikan, tepat di temuan yang diperbaiki. Mutan L16 dan L17 bertahan di pohon sebelum test review dan mati sesudahnya.
- **Ditunda dengan alasan:** kata "bagian yang diatestasi" di struct C (opsi kedua QC-1), sampai perbandingan non-ACPI pertama; dan kelemahan yang sama dengan QT-5/QT-8 di alat CPU (`lapisid_reference_profiles.py`), yang sudah ada sebelum potongan ini.

### Verifikasi ronde 2

Sebelum masuk live, perbaikan review di atas diperiksa lagi oleh tiga pemeriksa independen (perbaikan kode, dokumen, test), masing-masing dengan verifikator yang mencoba membantah temuannya (`docs/18` §24.8). Semua temuan terbukti, dan tidak ada yang dibantah.

- **Penulisan bundle (QF-1 sampai QF-6).** File sementara kini bernama `.lapisid-<hex>.tmp`, sehingga nama output sampai 255 karakter tetap dapat ditulis (dulu gagal mulai 218 karakter). `--output` yang tidak menamai file (kosong, `.`, `..`, folder, stream NTFS) ditolak sebelum apa pun ditulis, tanpa traceback. Catatan "delete it" hanya muncul bila file sisa memang ada. Filesystem POSIX tanpa hard link (FAT, exFAT) kini dapat menerima bundle baru. Bundle baru bermode 0600, dan `--force` mempertahankan mode lama di POSIX. Di Windows berlaku ACL warisan folder, dan ini didokumentasikan.
- **Lainnya:** teks bantuan dan urutan alasan `config-digest`/cakupan (QF-7, QF-8), `BUILD.md` kini menyebut Python 3.11 (QF-9), kalimat kontrak langkah 10 `vmcb.h` kembali ke syarat "setiap bagian" (F1; perbaikan QC-1 sempat melemahkannya tanpa sengaja), komentar struct bukti (QF-10), dan angka di dokumen (F2 sampai F6).
- **Celah test F1 sampai F9 ditutup:** flush sebelum fsync, cabang POSIX (dijalankan di Windows lewat proxy `os` bernama "posix"), jeda dan jumlah percobaan ulang, interupsi, catatan sisa file, `multipleOf` skema, komentar test R13, serta BOM dengan spasi. Ada empat test baru, dan enam test diperketat.
- **Repro:** terhadap alat sebelum ronde 2, test baru gagal 18 kali (16 failure dan 2 error) di delapan fungsi test, tepat di temuan di atas.
- **Mutasi:** run 30c (`run_mutants_platform_tool3.py`), 158 mutan: 156 mati, semuanya sesuai prediksi. Dua yang bertahan (T70, D2) diprediksi ekuivalen. Bukti celah (`run_mutants_platform_gap2.py`): 13 mutan bertahan dengan test ronde 1, dan padanannya mati di run 30c.
- **Kode mati dibuang:** klausa `"."` di pemeriksaan output dan klausa `FileExistsError` yang berlebih di `_link_new`.

### Bukti

- **Test lama dan baru.** Test launch lama yang mengharapkan `OK` tetap `OK`, karena catatan fixture menamai tabel fixture dan memvalidasi 2 LP (Q19). Kasus J12 lama (x2APIC tanpa validasi) kini `AUDIT_REQUIRED`, sesuai kewajiban §21.5. Tidak ada test lain yang dilemahkan.
- **Jumlah test.** `REQUIRE` naik dari 4127 ke 4257, fungsi test dari 92 ke 98, dan test Python dari 188 ke 232 (228 sesudah review, 232 sesudah verifikasi ronde 2).
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_platform_tool.py` (run 30), `run_mutants_sliceQ.py` dan `probe_sliceQ_header.py` (run 31), `run_mutants_sliceQ2.py` (run 31b), `run_mutants_platform_tool2.py` (run 30b), `run_mutants_platform_tool3.py` (run 30c) dan `run_mutants_platform_gap2.py` (bukti celah ronde 2). Prediksi ditulis sebelum setiap run.
  - Run 30, alat Python: 94 mutan, 93 mati, setiap kill di test yang diprediksi; satu-satunya yang bertahan diprediksi ekuivalen.
  - Run 31, C: 61 mutan, verdict Clang 16.0.6 dan GCC 13.2.0 identik. 59 mati (54 oleh `REQUIRE`, 5 oleh crash access violation yang diprediksi: akses NULL pada R09, R13, R18 dan R21, dan baca di luar batas pada R41), semuanya di fungsi test yang diprediksi. Dua yang bertahan diprediksi ekuivalen.
  - Dua celah test ditemukan sebelum run (array tabel NULL dengan jumlah tabel bukan nol, dan array kosong yang ikut dihitung dalam pemeriksaan tumpang tindih). Mutannya bertahan pada test lama dan mati pada test baru.
  - Probe header: 7 dari 7 mati.
  - Sesudah review, run 31b (C): R47, L16 dan L17 mati di Clang dan GCC di fungsi test yang diprediksi. L16 dan L17 bertahan di pohon sebelum test review (bukti celah).
  - Sesudah review, run 30b (alat Python di pohon akhir): 122 mutan, 120 mati sesuai prediksi. Dua yang bertahan (T70, T102) diprediksi ekuivalen.
  - Sesudah verifikasi ronde 2, run 30c: 158 mutan, 156 mati sesuai prediksi. Dua yang bertahan (T70, D2) diprediksi ekuivalen. T102 kini mati sebagai T3, karena test POSIX memeriksa flag pembuatan file.
- **Stack** (`lapisid-work/round17/stack/measure.sh`, -O1 x86-64): rantai lewat `lapisid_platform_record_check_xsdt` 2808 byte (GCC 13.2) dan 2624 (Clang 16, juga target MSVC). Rantai terdalam `check_launch` tidak berubah: 5896 (GCC) dan 5912 (Clang). Tidak ada frame yang mencapai 4 KiB.
- **Privasi.** Semua nilai sintetis (vendor PCI 1234h, digest firmware nol). Tidak ada evidence lab, kunci atau bundle yang dibaca, dan alat tidak dijalankan atas data nyata.

### Risiko dan belum diimplementasikan

- Keaslian catatan saat runtime: C tidak memeriksa MAC, dan jangkar runtime (Q15) adalah keputusan pemilik kelak (`docs/18` §24.7).
- Perbandingan C yang ditunda (Q18): identitas firmware, daftar non-RAM, inventaris PCI dengan port hot-plug dan host tunnel, cakupan _CRS, dan pengikatan CPU. Sampai semuanya ada, langkah 10 tidak boleh dilonggarkan dan catatan nyata tidak boleh membawa atestasi (g); alat menegakkan yang kedua.
- Stabilitas urutan XSDT lab antar boot belum diketahui; bila tidak stabil, pencocokan beralih ke multiset (Q6).
- Platform layer yang mengumpulkan, mengautentikasi dan mendekode catatan belum ada.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan live `1d7066d` ditambah perubahan ini), pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 232 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |
| `python tools/lapisid_platform_records.py verify tests/fixtures/platform-record.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-platform-signer-v1` | PASS: 6 Signature XSDT, 4 fungsi PCI, validasi x2APIC 4 LP (exit 0) |

REQUIRE native tetap 4257, karena ronde 2 hanya mengubah komentar di `test_native.c`. Scan privasi atas baris yang ditambahkan: nol UUID, MAC, hex 24 digit atau lebih, alamat email dan hostname.

Di repo live, sesudah penyalinan (`diff -rq` terhadap pohon akhir kosong), kedelapan perintah yang sama diulang dengan hasil identik: 232 test OK, `PASS_NEGATIVE_CONTROLS`, native Clang, GCC dan target MSVC PASS, `compile-check` tanpa output, serta kedua fixture PASS. Cadangan file live lama ada di `lapisid-work/live_backup_41`, dengan `SHA256SUMS`.

## Langkah 4 (desain B) — stress test seqlock slot rendezvous dengan thread nyata (2026-12-17, direvisi 2026-12-18)

Potongan ini menutup sebagian `docs/18` §23.10: urutan seqlock slot rendezvous, yang tidak dapat diuji test satu thread, kini diuji dengan thread host nyata. Rancangan, mutasi, review dan batasnya ada di `docs/18` §25. Tidak ada yang menunggu pemilik.

### Ringkasan untuk pemilik (bahasa awam)

- Saat LapisID kelak dijalankan, semua prosesor melapor ke "papan pengumuman" bersama, dan prosesor utama membacanya. Laporan bisa terbaca setengah jadi bila dibaca tepat saat sedang ditulis. Kode yang ada dirancang untuk mengenali bacaan setengah jadi seperti itu dan menolaknya.
- Test baru ini menjalankan penulis dan pembaca secara bersamaan di 12 thread selama sekitar setengah menit, dengan sekitar 3 miliar bacaan. Sekitar 3,5 juta bacaan setengah jadi dikenali dengan benar, dan tidak ada satu pun bacaan yang diterima dengan isi yang salah.
- Untuk membuktikan bahwa test ini memang bisa menangkap kesalahan, enam versi kode yang sengaja dirusak dijalankan berulang kali. Di percobaan pertama dua di antaranya lolos dengan satu compiler, lalu test diubah agar lebih banyak thread membaca bersamaan; apakah perubahan itu yang membuat keduanya tertangkap belum terbukti. Sesudah itu keenamnya selalu tertangkap: 60 dari 60 percobaan di run 32b, dan 60 dari 60 lagi di run 32d sesudah test diperbaiki.
- Setiap kali test dijalankan lewat skrip, versi rusak yang paling sulit ditangkap ikut dijalankan lebih dulu sebagai kontrol. Hasil PASS hanya keluar bila kontrol itu tertangkap di sesi yang sama. Alasannya, kecepatan test menangkap kesalahan bisa berbeda puluhan kali antar sesi.
- Test ini butuh komputer yang sedang menganggur. Di komputer yang sibuk hasilnya biasanya INCONCLUSIVE (tidak pasti). Komputer yang lambat tidak menghasilkan PASS palsu: test tetap harus mencapai jumlah percobaan minimumnya, dan kontrol tetap harus tertangkap.
- Ini tetap test di komputer biasa, bukan di dalam LapisID yang berjalan. Tidak ada yang menyentuh BIOS, TPM, disk atau kunci Anda.

### Pemeriksaan sebelum perubahan

- `docs/18` §23.8 dan §23.10: run 29 meninggalkan 13 mutan urutan memori yang tidak dapat dibunuh test satu thread, termasuk C17 (urutan seal di `slot_read`) dan U30 (urutan seal di `publish`).
- Dependensi dibaca lebih dulu: `src/vmm/svm/launch_rendezvous.{h,c}` (`initialize`, `publish`, `classify`, `wait`, tabel tahap dan aturan pendahulu), `tools/test-native.sh` (daftar sumber dan flag), dan langkah runtime §23.3 untuk jalur yang dimodelkan tabel urutan.

### Yang diimplementasikan

- **`tests/stress/test_launch_seqlock.c` (baru).** Thread penulis mempublikasikan urutan kind ke slot miliknya: 16 baris tabel yang bersama-sama memakai ke-14 transisi yang diizinkan `publish`. Sementara itu BSP dan pembaca tambahan mengklasifikasi setiap slot. Setiap bacaan diperiksa terhadap payload yang tepat, verdict tahap dan urutan kind. Setiap akhir epoch diperiksa slot demi slot dan dengan `wait(CLEANED)`, termasuk jumlah slot `PUBLISHED_OK`. Hasilnya PASS, FAIL, kesalahan setup, atau INCONCLUSIVE bila epoch minimum atau bacaan robek minimum belum tercapai sebelum batas waktu. Test hanya dikompilasi untuk x86-64.
- **`tools/test-stress.sh` (baru).** Membangun test dan kontrol positif S3 dengan compiler dan flag yang sama: sumber `tools/test-native.sh`, `-O2` secara default (`LAPISID_STRESS_OPT`), dan `CC` dapat dipilih. Kontrol berjalan lebih dulu dengan seperlima epoch minimum. Script memeriksa argumennya, menguji setiap program hasil build sebelum run, memetakan kegagalan setup ke exit 2, menghentikan program yang berjalan dengan SIGKILL bila script menerima HUP, INT, QUIT atau TERM lalu berhenti dengan sinyal yang sama, dan mencetak satu verdict di baris terakhir. Test ini di luar kelima gate wajib.
- **Dokumen:** `docs/18` §25 baru; §23.8, §23.10 dan butir "Urutan memori" §23 diperbarui; `CHECKPOINT.md`; `BUILD.md` butir 7 dan 8.

### Bukti

- **Mutasi** (`lapisid-work/round17/mutation/run_mutants_seqlock_stress.py`, prediksi ditulis sebelum setiap run):
  - run 32 (satu pembaca, 200.000 epoch): dengan GCC, S2 dan S3 bertahan padahal diprediksi mati, dan S10 mati padahal diprediksi bertahan. Sesudah itu pembaca tambahan ditambahkan, dan sebuah probe tanpa prediksi membunuh S2 dan S3 di kedua compiler;
  - run 32b (versi sebelum review): kelima mutan urutan dan mutan logika S5 mati di 60 dari 60 percobaan, dengan Clang 16.0.6 dan GCC 13.2.0. S6 sampai S9 (yang hanya menghapus barrier atau hanya menghapus volatile) bertahan sesuai prediksi, dan S10 (keduanya hilang) mati di GCC;
  - run 32c (-O1): semua sesuai prediksi; S10 bertahan di kedua compiler, karena di -O1 GCC tidak menyusun ulang aksesnya;
  - run 32d (sesudah perbaikan review, 5.000.000 epoch): 60 dari 60 lagi. Epoch kematian terlama 290.377 (S3, Clang), di bawah anggaran kontrol 1.000.000. S0 dan S6–S9 lolos 5.000.000 epoch di kedua compiler, dan S10 mati di GCC. Ke-72 verdict sesuai prediksi.
- **Mutan run 29 yang kini terbunuh:** C17 dan U30. Word keputusan (I40, E26, E27, M13, Z26) belum diuji dengan thread.
- **Script** (versi final): pohon asli PASS dengan Clang dan GCC (kontrol tertangkap di epoch 16.412 dan 3.401, masing-masing 34 detik); pohon dengan S2 atau S3 di sumbernya FAIL; edit kontrol yang tidak berlaku, build gagal, compiler yang tidak ada, program yang tidak dapat dijalankan dan argumen salah keluar dengan 2; kontrol yang tidak tertangkap dan test yang terpotong batas waktu keluar dengan 3; HUP, INT, QUIT dan TERM ke script, dan SIGINT ke seluruh grup tanpa terminal, menghentikan program test dalam sekitar 0,07 detik dan mengakhiri script dengan sinyal yang sama; sinyal yang hanya mengenai program test memberi `[INTERRUPTED]`, bukan FAIL; tidak ada sisa di semua kasus. Rinciannya di `docs/18` §25.4.
- **Privasi.** Test tidak membaca data host dan hanya mencetak hitungannya sendiri.

### Review adversarial dan perbaikannya (2026-12-18)

Tiga reviewer (kode test; script dan dokumen; bukti mutasi) dan verifikator menemukan 33 temuan, semuanya terkonfirmasi (tiga sebagian), tidak ada yang berat, dan tidak satu pun menunjukkan PASS palsu dengan argumen default. Rinciannya di `docs/18` §25.6. Yang terpenting:

- INCONCLUSIVE juga terjadi karena epoch kurang, tetapi pesan dan dokumen hanya menyebut bacaan robek. Pesan kini menyebut keduanya, dan minimum bacaan robek tidak lagi boleh 0.
- Run default runtuh di mesin yang sibuk, karena pembaca dan BSP tidak pernah yield. Mereka kini yield, dan dokumen menyebut syarat 12 LP yang menganggur.
- Epoch kematian satu binary berbeda 8 sampai 30 kali antar sesi, jadi ukuran default yang diambil dari satu sesi lemah. Kini script menjalankan kontrol positif S3 di sesi yang sama, dan default naik ke 5.000.000 epoch agar kontrol mendapat 1.000.000.
- CHECKPOINT menyebut "60 dari 60" untuk tiga run sekaligus; itu hanya run 32b (gabungan: 82 dari 84). Diperbaiki.
- Perbaikan lain: build gagal kini exit 2, sinyal keluar dengan benar, argumen negatif atau berlebih ditolak, klaim payload dikoreksi dan status CLEANUP_FAILED selalu berbeda dari status sebelumnya, tabel urutan mencakup ke-14 transisi, akhir epoch memeriksa field yang tadinya terlewat, nomor epoch yang habis kini berakhir INCONCLUSIVE, jam dinding diganti jam monotonic, penjaga arsitektur, label output, rujukan, golongan S5, prediksi S10 yang meleset, dan batas compiler UEFI.

### Review ulang ronde perbaikan (2026-12-18)

Dua reviewer dan dua verifikator memeriksa ronde perbaikan pertama. Mereka menemukan 18 temuan (CS-1 sampai CS-4, F1 sampai F14): tidak ada yang berat, tidak satu pun tetap sedang sesudah verifikasi, dan tidak ada yang menunjukkan PASS palsu. Rinciannya di `docs/18` §25.6. Yang terpenting:

- Di Git Bash, SIGINT ke seluruh grup proses tidak menghentikan program test bila program itu tidak punya terminal atau berjalan di latar belakang. Script lalu menunggu sampai batas waktu, dan bila SIGINT diabaikan sejak awal, hasilnya FAIL palsu (CS-1). Kini trap menghentikan program dengan SIGKILL dan mengakhiri script dengan sinyal yang sama, jadi loop pemanggil ikut berhenti (CS-3). Run yang berakhir dengan status sinyal dilaporkan `[INTERRUPTED]`, bukan FAIL.
- Program hasil build yang tidak dapat dijalankan dilaporkan FAIL (CS-2). Kini setiap program diuji sebelum run, dan kegagalannya menjadi kesalahan setup.
- `docs/18` §25.6 memakai tingkat temuan sebelum verifikasi dan melewatkan tiga ID, dan "semuanya diperbaiki" melebihi kenyataan (F1, F2). Kini §25.6 memakai tingkat sesudah verifikasi. Default runner mutasi, label `[ERROR]` untuk galat setup test, dan salinan versi test setiap run sudah ada; versi run 32 tidak tersimpan.
- Sisanya perbaikan kalimat dan angka: rentang 8 sampai 30 kali, perlambatan karena LP sedikit, empat field di peringatan GCC -Os, perkiraan titik untuk peluang kontrol meleset, dan rujukan bukti.

### Risiko dan belum diimplementasikan

- Bukti statistik, bukan formal. Kontrol membuktikan kekuatan terhadap satu bug yang diketahui, bukan terhadap setiap urutan yang salah.
- Thread host bukan LP UEFI, dan binary-nya dibangun Clang 16.0.6 dan GCC 13.2.0 dalam mode pengguna, bukan dengan toolchain UEFI (LLVM 23.1.7). Pemeriksaan urutan assembly untuk toolchain itu belum menjadi bagian bukti.
- Stress test word keputusan terhadap byte probe, penandaan grup, COLLECTING dan ABORT.
- Pengukuran on-target dan mask NMI sesudah exit SHUTDOWN masih menunggu runtime launcher.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan live `61b3322` ditambah perubahan ini), pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 232 test, OK (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |
| `python tools/lapisid_platform_records.py verify tests/fixtures/platform-record.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-platform-signer-v1` | PASS: 6 Signature XSDT, 4 fungsi PCI, validasi x2APIC 4 LP (exit 0) |
| `sh tools/test-stress.sh` (Clang; di luar gate wajib, host menganggur) | PASS, kontrol tertangkap di epoch 16.412 (exit 0, 34 detik) |
| `CC=gcc sh tools/test-stress.sh` | PASS, kontrol tertangkap di epoch 3.401 (exit 0, 34 detik) |

REQUIRE native tetap 4257, karena potongan ini tidak mengubah `test_native.c`. Scan privasi atas 1267 baris yang ditambahkan: nol UUID, MAC, hex 24 digit atau lebih, alamat email dan hostname.

Di repo live, sesudah penyalinan (`diff -rq` terhadap pohon akhir kosong), kedelapan perintah yang sama diulang dengan hasil identik: 232 test OK, `PASS_NEGATIVE_CONTROLS`, native Clang, GCC dan target MSVC PASS, `compile-check` tanpa output, serta kedua fixture PASS. Stress test di repo live juga PASS: Clang dengan kontrol tertangkap di epoch 155.694 (36 detik) dan GCC di epoch 2.083 (34 detik), tanpa folder build yang tersisa. Cadangan file live lama ada di `lapisid-work/live_backup_42`, dengan `SHA256SUMS`.

## Jeda sesi 2026-12-18 — dua potongan yang belum selesai disimpan di cabang WIP

### Ringkasan untuk pemilik (bahasa awam)

- Pemilik meminta pekerjaan dihentikan dengan aman. Saat berhenti, tidak ada program uji atau build yang masih berjalan.
- Dua potongan pekerjaan belum selesai, jadi tidak dimasukkan ke cabang fitur `p7c-step4-npt-design-b`. Cabang itu hanya memuat keadaan yang lulus semua gate. Isinya sama dengan commit `eb89676` ditambah catatan ini.
- Kedua potongan disimpan utuh di dua tempat:
  - di GitHub, cabang terpisah `wip/p7c-2026-12-18`, yang belum lulus gate (lihat `wip/README.md` di cabang itu);
  - di disk lokal, `lapisid-work/wip_2026-12-18`, bersama draf dokumen, log gate dan alat review.
- Tidak ada yang memerlukan tindakan pemilik. Keputusan yang masih menunggu tetap sama: langkah BIOS IOMMU lalu x2APIC dijalankan bertahap dengan persetujuan di setiap langkah (E3), dan TPM menunggu handler (E4).

### Potongan 1: identitas firmware di C (`docs/18` §27, belum live)

Butir pertama urutan host-side (`CHECKPOINT.md`): launch membandingkan identitas firmware, dihitung ulang dari salinan SMBIOS, dengan catatan platform dan bundle CPU.

- **Kode:**
  - `src/crypto/sha256/sha256.{h,c}` (baru): SHA-256 FIPS 180-4 freestanding;
  - `src/firmware/smbios/firmware_identity.{h,c}` (baru): pemeriksaan entry point SMBIOS 32-bit dan tabelnya, walk yang sama aturannya dengan `smbios_type0_strings` alat lab, lalu digest docs/16 §1;
  - catatan platform menjadi 1068 byte, dengan `firmware_sha256` dan kata `attested_parts`;
  - profil CPU mendapat `firmware_sha256`;
  - bukti launch menjadi 96 byte, dengan pointer snapshot SMBIOS;
  - `check_launch` menolak snapshot NULL (langkah 2), membandingkan identitas lalu digest profil di awal langkah 8, dan menolak atestasi (g) atas bagian yang belum dibandingkan C (langkah 11).
- **Test:** `REQUIRE` naik dari 4257 ke 4386, dan fungsi test dari 98 ke 105. Modul Python baru `tests/unit/test_firmware_identity.py` (11 test) membandingkan C dengan Python. Ia memakai driver `tests/unit/firmware_identity_driver.c` atas setiap tabel sampai 6 byte dari tujuh simbol (137.257 tabel), 20.000 tabel acak dan 39 vektor kurasi. Tidak ada selisih.
- **Mutasi:**
  - run 34 (Clang) dan run 34b (GCC): 139 mutan, 129 mati, dan 10 yang bertahan semuanya sudah diprediksi ekuivalen;
  - 0 prediksi meleset, dan verdict kedua compiler identik;
  - prediksi ditulis sebelum run, dengan sha256 `bfcd84f046aa8193dd99f4f9edc020a4510a25673691eb261ccbf53863239841`;
  - empat celah test yang ditemukan analisis sebelum run ditutup lebih dulu.
- **Stack:** rantai lewat pemeriksaan identitas 3152 byte (GCC) dan 3104 byte (Clang). Frame `check_launch` dan rantai terdalam (5896 dan 5912 byte) tidak berubah.
- **Yang belum:**
  - `C_COMPARED_PARTS` alat catatan platform menjadi {`acpi`, `firmware`}, beserta test-nya;
  - dokumen §27 (draf ada di `wip/docs27_draft.md`) dan suntingan terarah di docs/16 §1 dan §3 serta docs/18;
  - mutasi run 35 untuk sisi Python;
  - review adversarial;
  - gate, penerapan ke live, commit dan push.

### Potongan 2: perbaikan review ulang penulis bersama (`docs/18` §26, belum live)

Review ulang atas ronde perbaikan penulis bersama (`tools/lapisid_files.py`) menemukan delapan temuan baru, RW-1 sampai RW-8. Semuanya rendah atau informasi, dan semuanya terkonfirmasi verifikator (RW-2 dan RW-8 sebagian). Ketujuh temuan test RR-T1 sampai RR-T7 juga terkonfirmasi, dan semuanya sudah tertutup oleh test yang ada.

- **Sudah ditulis di cabang WIP:**
  - RW-1: Ctrl+C di alat CPU dan alat catatan platform kini berakhir dengan satu baris `[FAIL] interrupted…` yang menamai sisa file, bukan traceback yang menyebut folder;
  - RW-2: output compiler alat lab dibaca sebagai UTF-8 dengan penggantian byte yang rusak, file sementara compiler ditaruh di folder build, dan folder home disamarkan menjadi `<home>`;
  - RW-3: pesan sendiri bila tidak ada folder sementara yang dapat dipakai;
  - RW-4: `--output` yang diakhiri pemisah folder, `.` atau `..` ditolak;
  - RW-5: pembersihan sesudah kegagalan kini diawali pernyataan `try`-nya, dan catatan sisa file dibuat lebih awal. Test sapuan interupsi baru, diadaptasi dari harness reviewer, menyuntikkan satu Ctrl+C di setiap titik dalam enam skenario. Hasilnya 0 temuan pada kode baru, sedangkan kode lama gagal di empat dari enam skenario;
  - RW-6: ENOSYS dianggap "tidak ada hard link";
  - RW-7: nama tanpa bagian akhir ditampilkan sebagai `<drive or share root>`;
  - RW-8: teks bantuan `--force` dan label peran di `tools/lapisid_diff.py`.
- **Test:** `tests/unit/test_files.py` sudah diperbarui (38 test lulus).
- **Yang belum:**
  - test di tingkat alat: `test_platform_records.py` masih mengharapkan KeyboardInterrupt keluar dari `main` (RW-1), dan test regresi RW-1 (CLI), RW-2, RW-3 dan RW-8 belum ditulis;
  - dokumen §26 (draf di `wip/docs26_draft.md`) dan README test;
  - gate, mutasi bila perlu, penerapan ke live, commit dan push.

### Gate pada cabang WIP (bukan bukti lulus)

Dijalankan dengan `lapisid-work/round17/run_gates.sh` di masing-masing salinan. Salinan potongan 1 adalah live `eb89676` ditambah potongan 1. Salinan potongan 2 adalah live `61b3322` ditambah potongan 2; file yang disunting potongan 2 tidak berubah antara `61b3322` dan `eb89676`. Log ada di `lapisid-work/wip_2026-12-18/gate_logs`.

| Gate | Potongan 1 (identitas firmware) | Potongan 2 (penulis bersama) |
|---|---|---|
| `python -m unittest discover -s tests/unit` | 243 test, OK | 276 test, **gagal**: 2 failure dan 4 error |
| `python tools/lapisid_diff.py self-test …` | PASS_NEGATIVE_CONTROLS | PASS_NEGATIVE_CONTROLS |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS | PASS |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS | PASS |
| `sh tools/test-native-msvc-target.sh` | PASS | PASS |
| `sh tools/compile-check.sh` | tanpa output | tanpa output |
| fixture CPU v2 dan catatan platform | PASS | PASS |

Keenam kegagalan potongan 2 berasal dari test yang belum diperbarui untuk perubahan yang disengaja:

- lima ada di `tests/unit/test_lab_reference.py`, karena test double `FailingStream` belum punya atribut `closed` yang kini dibaca pembersihan RW-5;
- satu ada di `tests/unit/test_platform_records.py`, yang masih mengharapkan KeyboardInterrupt keluar dari `main` (RW-1).

Belum ada perbaikan yang diverifikasi gate untuk potongan ini.

### Langkah berikutnya

1. Selesaikan potongan 2: test di tingkat alat, dokumen §26, lalu gate. Sesudah itu terapkan ke live, commit dan push ke cabang fitur. **Selesai 2026-12-18**; lihat bagian "Alat pemilik — penulis file bersama ketiga alat" di bawah.
2. Selesaikan potongan 1 sesudahnya, karena keduanya menyunting `tools/lapisid_platform_records.py`, test-nya dan `docs/18` §24.9. Urutannya: suntingan alat Python, dokumen §27, run 35, review, gate, live, commit dan push. **Selesai 2026-12-18**; lihat bagian "Langkah 4 (desain B) — identitas firmware di C" di bawah.
3. Hapus cabang `wip/p7c-2026-12-18` hanya sesudah kedua potongan masuk ke cabang fitur.
4. Lanjutkan urutan `docs/18` §16.7: jalur fatal runtime (D3), stress test word keputusan, dan pemeriksaan urutan assembly untuk toolchain UEFI (LLVM 23.1.7).

## Alat pemilik — penulis file bersama ketiga alat (`tools/lapisid_files.py`) (2026-12-18)

Potongan ini menutup butir terakhir daftar `CHECKPOINT.md` yang tidak menunggu desain baru: penulisan bundle dan pemuat kunci alat CPU (temuan review QT-5 dan QT-8, `docs/18` §24.9). Ketiga alat pemilik kini memakai satu penulis file dan satu pemuat kunci. Rancangan, keputusan, review dan bukti ada di `docs/18` §26. Tidak ada yang menunggu pemilik.

### Ringkasan untuk pemilik (bahasa awam)

- Ketiga alat yang Anda jalankan sendiri kini menyimpan file dengan cara yang sama: alat profil CPU, alat catatan platform, dan alat referensi lab, yang sudah Anda jalankan dengan hasil `[PASS]`. Isinya ditulis dulu ke file sementara, dipastikan sudah tersimpan di disk, dan baru diberi nama akhirnya.
- Akibatnya, di Windows, bila program macet, disk penuh, atau Anda menekan Ctrl+C, file dengan nama akhir tidak pernah berisi data setengah jadi. Hal yang sama berlaku saat mati listrik, selama disk menjalankan perintah flush (disk biasa melakukannya). Paling buruk, file yang baru dibuat belum ada, atau tertinggal file sementara `.lapisid-<acak>.tmp` yang aman dihapus; jalankan ulang alatnya.
- Alat profil CPU dulu bisa merusak bundle lama bila `--force` gagal di tengah jalan. Sekarang bundle lama tetap utuh sampai yang baru selesai. Teks bantuan `--force` di alat CPU dan alat platform kini menjelaskan bahwa bundle diganti dengan file baru: link ikut diganti, bukan ditulis-tembus, dan Windows menolak bundle read-only.
- Baris `[FAIL]` ketiga alat kini hanya menyebut nama file, tidak pernah foldernya, yang bisa memuat nama akun Windows Anda. Ctrl+C pada ketiga alat juga berakhir dengan satu baris `[FAIL]`, bukan traceback Python yang memuat lokasi lengkap file program. Pengecualiannya Ctrl+C di saat paling awal, ketika Python sendiri baru mulai dan alat belum dimuat; saat itu belum ada yang dibaca atau ditulis. Bila Ctrl+C tiba tepat sesudah baris `[PASS]`, baris `[FAIL]` muncul sesudahnya, dan `[PASS]` itu tetap berlaku.
- Satu pemeriksaan menemukan bahwa versi perantara alat CPU, yang belum pernah Anda jalankan, membuat pesan kegagalan `migrate-v1` dapat memuat potongan isi file input (nama field JSON) bila isi file itu bersarang sangat dalam. Versi yang Anda pakai tidak pernah begitu, dan kini pesan itu kembali satu baris pendek tanpa isi input. Penangan Ctrl+C juga tidak lagi gagal sendiri dalam beberapa keadaan langka, misalnya bila output alat dialirkan ke program lain yang sudah berhenti membaca.
- Menutup jendela alat berbeda dari Ctrl+C: Windows menghentikan alat seketika, tanpa baris `[FAIL]`, sama seperti mati listrik. File sementara `.lapisid-<acak>.tmp` dapat tertinggal; hapus, lalu jalankan ulang alatnya. Sisa yang berukuran tepat 65 byte berisi kunci baru yang belum pernah dipakai: hapus, jangan dibagikan.
- Satu pengecualian kecil di alat lab: bila compiler mencetak lokasi dengan nama pendek Windows (misalnya `FIRSTL~1`), nama itu tidak disamarkan.
- Alat lab kini juga memastikan file tersimpan di disk sebelum memberinya nama. File dibuat dengan mode 0600 (hanya pemilik akun yang dapat membaca) di Linux dan macOS. Di Windows, tempat alat ini berjalan, mode tidak berlaku, dan file mendapat hak akses foldernya seperti sebelumnya.
- Hasil run alat lab Anda sebelumnya tetap berlaku; `ref-profile.json` dan `ref-signing.hex` tidak perlu dibuat ulang. Bila ingin memastikan, jalankan perintah `verify` di `docs/16` §3; bila lolos, kedua file itu utuh.
- Tidak ada yang menyentuh BIOS, TPM, disk atau kunci Anda.

### Pemeriksaan sebelum perubahan

- `docs/18` §24.8 dan §24.9: QT-5 (penulisan bundle) dan QT-8 (pemuat kunci) diperbaiki di alat catatan platform, tetapi kelemahan yang sama masih ada di `_write_new_json` dan `load_reference_key` alat CPU.
- Dependensi dibaca lebih dulu: penulis alat platform (§24.4, verifikasi ronde 2), `_write_new_file` alat lab (§18.6, `docs/16` §3), `read_utf8_json` di `tools/lapisid_profiles.py`, `main` ketiga alat, dan semua test yang menyentuh penulis.
- Saat kode dipindahkan, satu regresi ditemukan di penulis ronde 2 yang sudah live: `_create_new` kehilangan descriptor bila interupsi tiba tepat saat `os.open` kembali (repro di §26.4).

### Yang diimplementasikan

- **`tools/lapisid_files.py` (baru):**
  - `write_new_file`: periksa output, buat folder, tulis ke file sementara eksklusif, flush ke disk, jalankan pemeriksaan opsional, lalu beri nama tanpa menimpa, atau ganti dengan `--force`. Pada kegagalan apa pun, termasuk interupsi, file sementara dibersihkan;
  - `create_new` dengan opener C;
  - pemuat kunci `read_hex_key`, yang menolak file lebih dari 4096 byte;
  - `describe`, yang menulis OSError dengan nama file saja.
- **`tools/lapisid_reference_profiles.py`:** `_write_new_json` dan `load_reference_key` memakai modul bersama. Baris `[FAIL]` memakai `describe` dan membawa catatan file sisa.
- **`tools/lapisid_platform_records.py`:** penulis dan pemuat kunci dipindahkan ke modul bersama. Perilakunya tetap, kecuali keputusan modul bersama yang kini berlaku untuknya (WR4, WR6, WR7, WR10, WR11, WR12, WR17 sampai WR20) serta penanganan Ctrl+C dan bantuan `--force` (WR14, WR21 sampai WR24).
- **`tools/lapisid_lab_reference.py`:** `_write_new_file` memanggil modul bersama, jadi file kini di-flush ke disk. Konstanta dan fungsi percobaan ulangnya sendiri dihapus. Baris `[FAIL]`, penolakan bundle yang sudah ada dan baris galat compiler hanya menyebut nama file.
- **`tools/lapisid_profiles.py`:** keenam penolakan `read_utf8_json` menyebut nama file, tidak lagi path-nya.
- **`tools/lapisid_diff.py`:** penolakan input menyebut perannya (`baseline`, `active`, `before`, `after`, dan sejak review akhir `profile` serta `output` perintah `fixture`) dan nama file saja (RW-8, FC-3).
- **`.gitignore`:** `.lapisid-*.tmp` di seluruh repo, dan `lab-output` tanpa garis miring, sehingga file dengan nama itu juga diabaikan (WR17).
- **Ronde review ulang** (WR14–WR21): Ctrl+C di alat CPU dan alat platform berakhir dengan satu baris `[FAIL]`; build collector alat lab membaca keluaran sebagai UTF-8, menaruh file sementara compiler di folder build, dan menyamarkan folder home; folder sementara yang tidak dapat dipakai punya pesan sendiri; `--output` yang berakhiran pemisah atau `.` ditolak; catatan file sisa dibangun sebelum kegagalan; `ENOSYS` dianggap "tanpa hard link"; teks bantuan `--force` diperbarui.
- **Ronde review akhir** (WR22, WR23, serta perubahan WR7, WR12, WR14, WR20 dan WR21): ketiga alat memasang penangan Ctrl+C sebagai kode pertamanya, sehingga Ctrl+C saat alat dimuat, saat argumen dibaca, atau sesudah baris terakhir juga berakhir dengan satu baris `[FAIL]`; baris `[FAIL]` membawa catatan file sisa dari rantai error dan tidak menjanjikan penulisan utuh bila file parsial disebut; `lapisid_diff` menyebut peran profil dan output; folder kerja ditulis `'.'`, bukan akar drive.
- **Ronde perbaikan review akhir** (WR22 dan WR23 diubah, WR24 baru): baris `[FAIL]` tidak lagi membaca error yang sengaja disembunyikan alat, sehingga `migrate-v1` tidak mencetak nama field JSON input; `from __future__` dibuang agar hook benar-benar kode pertama; hook tahan terhadap stdout yang tidak ada atau pembacanya pergi dan terhadap Ctrl+C kedua saat flush, dan barisnya membawa catatan file sisa; `_fail` alat lab mendapat penjagaan stdout yang sama.
- **Ronde perbaikan kedua** (WR14, WR22 dan WR24 diubah): satu fungsi bersama, `print_fail`, mencetak baris `[FAIL]` penutup `main` dan `_fail` ketiga alat sesudah mem-flush stdout, sehingga Ctrl+C sesudah `[PASS]` `migrate-v1` atau digest `config-digest` berakhir dengan exit 2 juga bila pembaca stdout sudah pergi; hook membentuk barisnya sebelum mencetaknya, sehingga Ctrl+C kedua saat catatan dibaca tidak menelan seluruh baris; docstring hook diperjelas; oracle sweep interupsi membaca rantai error seperti baris `[FAIL]`.
- **Ronde perbaikan ketiga** (WR22 dan WR24 diubah): bila hook tidak dapat mengalihkan stdout yang gagal di-flush, misalnya karena Ctrl+C kedua, stdout dibuang, sehingga run tetap berakhir dengan exit 2, bukan 120; test kini menjalankan keadaan itu dengan baris yang masih di buffer; dua run collector sintetis mendapat stdin null device dan batas waktu.
- **Test:** `tests/unit/test_files.py` baru (47 test), serta test ketiga alat, `test_profiles.py` dan `test_differential.py` (rincian di `docs/18` §26.4). Helper `tests/unit/interrupt_probe.py` menjalankan alat dengan satu Ctrl+C tiruan. Ia juga dapat menjalankan alat tanpa stdout, memberi Ctrl+C kedua di setiap langkah hook (flush, pengalihan ke null device, pembacaan catatan, pencetakan baris), atau membuat penulisan gagal dengan catatan file sisa, dan ia melaporkan gangguan yang tidak pernah terjadi. Suite unit kini 311 test.
- **Dokumen:**
  - `docs/18` §26 baru, beserta penunjuk di §18.6, §24.4, §24.8 dan §24.9;
  - `docs/16` §2 dan §3;
  - `BUILD.md` (Python dan versi gate);
  - `CHECKPOINT.md`.
- **Keputusan WR1–WR24** didelegasikan pemilik dan dicatat dengan alasannya di `docs/18` §26.2.

### Bukti

- **Repro ronde pertama** (test baru terhadap kode live `61b3322`):
  - kedua test baru alat lab gagal (tanpa flush, tanpa pembukaan 0600);
  - dua test alat CPU gagal: `[PASS]` walau fsync gagal, dan file kunci yang hilang dilaporkan sebagai format yang salah;
  - simulasi interupsi pada penulis ronde 2 meninggalkan descriptor terbuka dan file sementara yang tidak dapat dihapus.
- **Repro ronde review:** `test_files.py` terhadap modul sebelum review: 96 test dan subtest gagal. Bukti tersimpan di `lapisid-work/round17/writer-evidence/`.
- **Mutasi** (`lapisid-work/round17/mutation/`, prediksi ditulis sebelum setiap run; prediksi dan hasil run 33k sampai 33n juga di `lapisid-work/round18/`):
  - run 33: 64 dari 64 mutan mati, semuanya di test yang diprediksi;
  - run 33b (bukti celah): F-K4 (path lengkap di pesan kunci) bertahan pada test sebelum pengetatan;
  - run 33c: delapan mutan opener dan pembersihan mati lagi sesudah kasus interupsi ujung-ke-ujung ditambahkan;
  - run 33d (sesudah perbaikan review): dari 114 mutan, 113 sesuai prediksi. Empat yang bertahan sudah diprediksi ekuivalen. F-C3 (`..` lolos pemeriksaan nama) bertahan padahal diprediksi mati, karena di Windows aturan titik di akhir nama juga menolak `..`. Test POSIX baru menutup celah itu;
  - run 33e: F-C3 dan F-C1 diulang dengan prediksi baru, dan keduanya mati sesuai prediksi;
  - run 33f (celah review ulang): 12 mutan, semuanya persis sesuai prediksi; F-N6 dan F-N8 bertahan sebagai ekuivalen;
  - run 33g (perbaikan RW-1 sampai RW-8): 43 mutan, 41 mati dan 42 sesuai prediksi. G28 bertahan sesuai prediksi ekuivalen. G13 (build tidak memindahkan TMPDIR) bertahan padahal diprediksi mati: test menaruh program di folder temp yang sama dengan yang diwarisi. Test lama juga meloloskan mutan TMP dan TEMP. Test-nya diperbaiki;
  - run 33h: G13, varian TMP dan TEMP, serta dua kontrol, dijalankan dengan dan tanpa TMPDIR. 5 dari 5 mati sesuai prediksi di kedua environment;
  - run 33i (perbaikan review akhir): 43 mutan; 40 mati, semuanya di test yang diprediksi. Tiga, H4R, H4P dan H4L (hook tanpa flush stdout), bertahan padahal diprediksi mati: Python sudah mem-flush stdout sebelum memanggil hook bila alat dijalankan sebagai file skrip. Test kini juga menjalankan alat dari `python -c`;
  - run 33j: H4R, H4P dan H4L diulang atas test baru; 3 dari 3 mati sesuai prediksi;
  - run 33k (perbaikan review perbaikan): 18 mutan; 17 sesuai prediksi, yaitu 16 mati persis oleh test yang diprediksi dan H10 (pemeriksaan `None` hook) bertahan sebagai ekuivalen. N13 (tanpa penjaga rantai berputar) mati oleh batas waktu runner, bukan oleh test yang dinamai: test-nya menjalankan penelusuran di thread yang terus berputar dan memperlambat test berikutnya. Test kini memakai proses anak dengan batas waktu;
  - run 33l: N11 dan N13 diulang atas test baru; 2 dari 2 mati sesuai prediksi;
  - run 33m (perbaikan review perbaikan kedua): 14 mutan, masing-masing dengan prediksi atas test baru dan atas test lama. Atas test baru 13 mati persis oleh test yang diprediksi, dan M10E bertahan sesuai prediksi ekuivalen. Atas test lama 6 mati dan 8 bertahan, juga persis sesuai prediksi: tujuh celah test yang kini ditutup, dan M10E;
  - run 33n: M4N (flush hook dipindah ke fungsi bersarang tanpa penjaga Ctrl+C kedua) mati atas test baru dan bertahan atas test lama, karena gangguan probe lama hanya terpasang untuk pemanggil langsung; kontrolnya, M4NC, bertahan di keduanya sebagai ekuivalen. Semuanya sesuai prediksi;
  - run 33m dan 33n diulang atas pohon akhir, sesudah oracle sweep diubah: setiap mutan mendapat status dan set pembunuh yang sama;
  - eksperimen oracle sweep: dua mutan yang menaruh catatan file sisa di konteks tersembunyi lolos sweep dengan oracle lama dan gagal dengan oracle baru, dan kode asli lulus dengan keduanya. Keenam hasil sesuai prediksi;
  - run 33o (perbaikan review perbaikan ketiga): O1 mengembalikan pengalihan yang tidak terlaksana ke keadaan sebelum WZ-C-1, O2 juga membuang output sesudah Ctrl+C kedua yang memotong flush itu sendiri. O1 mati atas test baru persis oleh test yang diprediksi dan bertahan atas test lama, sesuai prediksi. O2 meleset: diprediksi mati, tetapi bertahan, karena menjadikan `sys.stdout` `None` tidak membuang output tertunda; Python tetap menulisnya saat menutup stream asli di finalisasi. O2 ternyata ekuivalen secara perilaku.
- **Repro ronde review ulang:** setiap perbaikan RW dan RR-T dikembalikan sebagai mutan di run 33f dan 33g. G13 bertahan di run 33g karena celah test, dan mati di run 33h sesudah test-nya diperbaiki. Test dekode compiler juga dijalankan terhadap bentuk lama (`text=True`): 2 error dan 1 kegagalan.
- **Repro ronde review akhir:** test baru terhadap alat sebelum perbaikan: 25 kegagalan dan 6 error dari 274 test. Ctrl+C di luar bagian utama alat lama berakhir dengan exit 130 dan traceback 19 sampai 45 baris, 3 sampai 12 di antaranya menyebut folder akun. Bukti di `lapisid-work/round17/writer-evidence/finalreview-repro/`.
- **Repro ronde perbaikan review akhir:** test baru terhadap alat sebelum perbaikan (commit stage `3b66b96`): 9 test gagal (17 kegagalan termasuk subtest, dan 1 error). Baris `[FAIL]` `migrate-v1` membawa catatan encoder json yang menyebut nama field JSON input; stdout yang tidak ada (`None`) atau Ctrl+C kedua berakhir dengan "Error in sys.excepthook"; pipe stdout tanpa pembaca berakhir dengan exit 120; Ctrl+C saat handler mencetak baris `[FAIL]` menghilangkan catatan file sisa. Bukti di `lapisid-work/round18/repro_fix/`.
- **Repro ronde perbaikan kedua:** test baru terhadap alat ronde sebelumnya (commit stage `80f136e`): 5 dari 233 test gagal. Ctrl+C kedua saat hook membaca catatan berakhir tanpa baris `[FAIL]`, dan baris `[FAIL]` `main` tampil sebelum baris stdout; dengan pembaca stdout yang sudah pergi, run berakhir dengan exit 120. Bukti di `lapisid-work/round18/repro_fy/`. Pohon repro ronde sebelumnya kini memakai `test_files.py` commit `80f136e`, bukan versi antara, dan memberi angka yang sama.
- **Repro ronde perbaikan ketiga:** test baru terhadap alat ronde perbaikan kedua (commit stage `80e8a8d`): 3 dari 233 test gagal, yaitu test hook ketiga alat, masing-masing dengan exit 120. Bukti di `lapisid-work/round18/repro_wz/`.
- **Privasi.** Semua test memakai data sintetis dan kunci test publik. Agen tidak menjalankan alat pada data nyata dan tidak membaca `lab-output/`.

### Review adversarial dan perbaikannya (2026-12-18)

Review pertama memakai tiga reviewer (kode; test dan mutasi; dokumen), masing-masing dengan verifikator. Hasilnya 46 temuan: 1 sedang, 19 rendah, 26 info. Satu dibantah, dan tidak ada yang berat. Rinciannya di `docs/18` §26.6. Yang terpenting:

- Ringkasan untuk pemilik menyatakan pesan error tidak lagi mencetak path lengkap. Itu keliru: OSError, penolakan bundle alat lab dan baris galat compiler masih memuatnya. Kini baris `[FAIL]` ketiga alat hanya menyebut nama file.
- Di filesystem POSIX tanpa hard link, Ctrl+C pada saat yang tepat meninggalkan file kosong dengan nama akhir. Kini fallback itu menghapus file akhirnya sendiri.
- Ctrl+C saat file sementara dihapus keluar tanpa catatan file sisa. Nama sementara yang kebetulan sudah dipakai dilaporkan sebagai output yang sudah ada, lalu file orang lain itu dihapus. Keduanya diperbaiki.
- Di Windows, nama perangkat seperti `NUL`, nama berakhiran titik atau spasi, dan karakter terlarang lolos pemeriksaan output. Kini ditolak sebelum apa pun dibuat.
- Pemuat kunci membaca file tanpa batas. Kini file lebih dari 4096 byte ditolak.
- Test kini memaku `--force` dengan mode lama, errno tanpa hard link, urutan flush di fallback, dan folder bertingkat. Dokumen diperbaiki sesuai temuan DOC-01 sampai DOC-20, kecuali DOC-10 yang dibantah.

### Review ulang dan perbaikannya (2026-12-18)

Review ulang atas ronde perbaikan memakai dua reviewer (kode; test dan mutasi), masing-masing dengan verifikator. Hasilnya 15 temuan: 7 rendah dan 8 info, tidak ada yang dibantah dan tidak ada yang berat. Rinciannya di `docs/18` §26.6. Yang terpenting:

- Ctrl+C pada alat CPU dan alat platform masih berakhir dengan traceback, yang memuat lokasi lengkap file program (RW-1). Kini satu baris `[FAIL]`, termasuk nama file sisa bila ada.
- Build collector alat lab membaca keluaran compiler dengan code page Windows. Huruf seperti `Ł` di nama akun menghentikan pembacanya dengan traceback, dan `é` lolos dari penyamaran path (RW-2). Kini UTF-8 dengan penggantian, dan folder home disamarkan.
- `--output lab-output/` menulis bundle sebagai file `lab-output` di akar repo bila folder itu belum ada, dan file itu tidak diabaikan Git (RW-4). Kini nama seperti itu ditolak, dan pola `.gitignore` juga mencakup file.
- Prediksi run 33d menyebut F-N4 ekuivalen. Itu salah: nama seperti `x:out.json` lolos `ntpath.isreserved` di Python 3.14, sehingga hanya pemeriksaan karakter modul yang menolaknya (RR-T1). Celahnya ditutup test baru dan dibuktikan di run 33f.
- Test tambahan menutup `FileExistsError` dari pemeriksaan, `--force` ke file read-only, batas kunci dengan BOM, dan jendela keluar blok `with` (RR-T2 sampai RR-T5).

### Review akhir dan perbaikannya (2026-12-18)

Review akhir atas ronde review ulang memakai tiga reviewer (kode; test dan mutasi; dokumen), masing-masing dengan verifikator. Hasilnya 31 temuan: 15 rendah dan 16 info. Tidak ada yang dibantah dan tidak ada yang berat. Rinciannya di `docs/18` §26.6. Yang terpenting:

- Ctrl+C di luar bagian utama alat CPU dan alat platform, yaitu saat alat dimuat, saat argumen dibaca, atau tepat sesudah baris `[PASS]`, masih berakhir dengan traceback yang menyebut folder akun (FC-1). Pada run `sign` biasa bagian itu lebih lama daripada bagian yang sudah ditangani. Kini ketiga alat memasang penangan Ctrl+C sebagai kode pertamanya (WR22), dan dokumen yang menjanjikan sebaliknya diperbaiki (FD-1).
- Di filesystem POSIX tanpa hard link, Ctrl+C pada saat tertentu menyembunyikan catatan file parsial, dan baris `[FAIL]` menyatakan output selalu ditulis utuh (FC-2). Kini baris `[FAIL]` membawa catatan dari rantai error, dan tidak menjanjikan penulisan utuh bila file parsial disebut (WR23).
- `lapisid_diff` mencetak path profil seperti diketik (FC-3), dan folder kerja `.` disebut akar drive (FC-4). Keduanya diperbaiki.
- Enam celah test ditutup (FT-1 sampai FT-6): test akar share yang gagal di POSIX, escape pola folder home, pemeriksaan "file sudah hilang" di fallback, cakupan pesan folder sementara, urutan redaksi lalu pemotongan, dan catatan bukti mutasi.
- Sembilan belas temuan dokumen diperbaiki (FD-1 sampai FD-19), di antaranya jumlah penolakan pembaca JSON yang salah, klaim tentang run 33g, dan README bukti yang belum diperbarui.
- Repro dan mutasi: lihat "Bukti" di atas (run 33i dan 33j).

### Review perbaikan review akhir dan perbaikannya (2026-12-18)

Review atas ronde review akhir memakai dua reviewer (kode; test dan mutasi), masing-masing dengan verifikator. Hasilnya 18 temuan: 1 sedang, 7 rendah dan 10 info. Tidak ada yang dibantah, dan FX-T-3 hanya dikonfirmasi sebagian. Rinciannya di `docs/18` §26.6. Yang terpenting:

- `exception_notes` membaca konteks yang disembunyikan `raise ... from None`. Akibatnya baris `[FAIL]` `migrate-v1` atas payload bersarang dalam membawa catatan encoder json, sampai 9.303 nama field JSON dalam satu baris 333 KB (FX-C-1). Kini catatan mengikuti rantai seperti traceback, dan konteks tersembunyi tetap tersembunyi (WR23).
- Hook Ctrl+C gagal sendiri bila stdout tidak ada (`None`) atau bila Ctrl+C kedua jatuh di flush-nya, dan berakhir dengan "Error in sys.excepthook" serta traceback yang menyebut folder (FX-C-2, FX-C-3). Pipe stdout tanpa pembaca berakhir dengan exit 120 (FX-C-7). Kini flush dan pencetakan dijaga terpisah, dan stdout yang gagal di-flush diarahkan ke null device (WR24). Penjagaan itu semula hanya ada di hook dan `_fail` alat lab; baris `[FAIL]` `main` alat CPU dan platform baru mendapatkannya di ronde perbaikan kedua (FY-C-1). Baris hook juga membawa catatan file sisa dari rantai, sehingga Ctrl+C saat handler mencetak baris `[FAIL]` tidak menghilangkannya (FX-T-6).
- `from __future__ import annotations` berjalan sebelum hook; import itu dibuang (FX-C-4).
- Celah test: letak hook sebelum import pustaka standar (FX-T-1, sedang), `__name__ == "__main__"` (FX-T-5), urutan catatan file parsial (FX-T-4), dan test yang dapat menggantung gate (FX-T-7). Semuanya kini diuji, termasuk struktur hook lewat AST, dan probe tidak lagi gagal palsu pada path non-ASCII atau `FORCE_COLOR` (FX-T-2).
- Yang tidak diubah dan dicatat: `lapisid_diff` dan `lapisid_profiles` tanpa hook (FX-C-5, sudah ada sebelumnya), `PYTHONINSPECT` dan callback `atexit` (FX-C-6), pembaca stderr yang pergi (FX-C-7), dan bentuk nama kosong atau `C:` di `describe` (FX-C-8).
- Repro dan mutasi: lihat "Bukti" di atas (run 33k dan 33l).

### Review perbaikan kedua dan perbaikannya (2026-12-18)

Review atas ronde perbaikan review akhir memakai tiga reviewer (kode; test dan mutasi; dokumen), masing-masing dengan verifikator. Hasilnya 28 temuan: 6 rendah dan 22 info. Tidak ada yang dibantah dan tidak ada yang berat; FY-D-11 dan FY-D-15 hanya dikonfirmasi sebagian. Rinciannya di `docs/18` §26.6. Yang terpenting:

- Ringkasan untuk pemilik menyatakan Ctrl+C tetap berakhir dengan satu baris `[FAIL]` saat jendela atau program penerima output sudah ditutup. Itu keliru: menutup jendela menghentikan alat seketika tanpa penangannya, dan pembaca stderr yang pergi membuat baris itu tidak dapat ditulis (FY-D-1). Ringkasan itu juga tidak menyebut bahwa celah nama field JSON hanya ada di versi perantara yang belum pernah dijalankan pemilik (FY-D-2). Keduanya diperbaiki.
- Penjagaan stdout WR24 hanya ada di hook dan `_fail` alat lab. Ctrl+C yang ditangkap `main` alat CPU atau platform sesudah baris stdout, dengan pembaca stdout yang sudah pergi, masih berakhir dengan exit 120 (FY-C-1). Kini ketiga alat memakai satu fungsi, `print_fail`.
- Ctrl+C kedua saat hook membentuk barisnya menelan baris itu (FY-C-2). Kini baris dibentuk lebih dulu, dengan baris tetap sebagai cadangan.
- Celah test: Ctrl+C kedua saat hook mencetak barisnya atau saat descriptor stdout diminta (FY-T-1), gangguan probe yang dapat diam-diam tidak terjadi (FY-T-2), penutupan descriptor null device (FY-T-3), rantai berputar yang tidak kembali ke exception awal (FY-T-4), test import yang gagal palsu bila Python memasang hook sendiri (FY-T-5), dan run CLI tanpa batas waktu (FY-T-6). Semuanya ditutup, dan oracle sweep kini membaca rantai seperti baris `[FAIL]` (FY-D-19).
- Sembilan belas temuan dokumen diperbaiki (FY-D-1 sampai FY-D-19), di antaranya pencatatan run ulang 33i, lokasi hasil run 33k dan 33l, dan waktu N13 yang belum tersimpan.
- Repro dan mutasi: lihat "Bukti" di atas (run 33m, 33n dan eksperimen oracle).

### Review perbaikan ketiga dan perbaikannya (2026-12-18)

Review atas ronde perbaikan kedua memakai dua reviewer (kode dan test; klaim dokumen), masing-masing dengan verifikator. Hasilnya 10 temuan: 4 rendah dan 6 info. Tidak ada yang dibantah dan tidak ada yang berat. Rinciannya di `docs/18` §26.6, dengan nomor WZ-…. Yang terpenting:

- Ctrl+C kedua yang tiba saat hook mengalihkan stdout yang pembacanya sudah pergi masih berakhir dengan exit 120 dan pesan Python, padahal dokumen menjanjikan exit 2 (WZ-C-1). Kini hook membuang stdout itu, sehingga run berakhir dengan exit 2.
- Test gangguan itu menjalankan keadaan yang tidak dapat terjadi, karena flush tanpa isi tidak pernah gagal (WZ-T-1). Kini test juga menjalankan keadaan nyatanya, dengan baris di buffer.
- Dua run collector sintetis dapat menggantung gate bila collector macet (WZ-T-2); kini keduanya punya stdin null device dan batas waktu.
- Enam temuan dokumen diperbaiki (WZ-D-1 sampai WZ-D-6), di antaranya FY-T-5 yang disebut tanpa mutan padahal H7B ada, dan kalimat "setiap baris `[FAIL]`" yang tidak mencakup baris hook.
- Repro dan mutasi: lihat "Bukti" di atas (run 33o).

### Risiko dan belum diimplementasikan

- Tidak ada fsync folder sesudah rename di POSIX, dan tidak ada write-through di Windows (WR9). Sesudah mati listrik nama baru dapat hilang, tetapi file setengah jadi tidak pernah muncul dengan nama akhir, kecuali di fallback POSIX tanpa hard link.
- Di fallback POSIX tanpa hard link (FAT, exFAT, sebagian share jaringan), penghentian paksa atau mati listrik di tengah penulisan dapat meninggalkan file setengah jadi dengan nama akhir; `verify` menolaknya.
- Gate hanya menjalankan Python 3.14. Cabang Python 3.11 dan 3.12 pemeriksaan nama Windows tidak pernah dijalankan, dan mutan S13 (`bytes.fromhex` atas bytes) hanya terlihat di 3.11 sampai 3.13 (T16).
- `tools/lapisid_profiles.py validate` mencetak path seperti diketik (WR10).
- Ctrl+C kedua dalam mikrodetik sesudah yang pertama dapat meninggalkan file sementara, atau di fallback POSIX file parsial, tanpa catatan (WR18). Sweep interupsi hanya menyuntikkan satu interupsi per run.
- Ctrl+C saat Python sendiri baru mulai, sebelum alat memasang penangannya, dapat berakhir dengan traceback (WR22). Saat itu belum ada yang dibaca atau ditulis. Ctrl+C kedua di luar blok `try` hook, `PYTHONINSPECT=1` tanpa `-I`, dan Ctrl+C saat callback `atexit` juga masih dapat berakhir dengan traceback (FX-C-3, FX-C-6). Ctrl+C kedua saat hook mencetak barisnya berakhir dengan exit 2, tetapi baris itu dapat hilang. Ctrl+C kedua yang memotong flush hook itu sendiri membiarkan output tertunda untuk Python; bila pembacanya pergi sesudahnya, exit 120.
- Bila pembaca stderr sudah pergi, baris `[FAIL]` tidak dapat ditulis dan Python keluar dengan exit 120 (FX-C-7). Menutup jendela alat menghentikannya seketika, tanpa baris `[FAIL]`, dan file sementara dapat tertinggal (FY-D-1).
- Hook `_interrupted` memegang salinan penjagaan stdout `print_fail`, karena ia berjalan sebelum modul bersama dimuat; kedua salinan sengaja berbeda, dan menyamakannya akan mengembalikan celah yang sudah ditutup.
- `lapisid_diff.py` dan `lapisid_profiles.py` belum memasang penangan Ctrl+C (FX-C-5).
- `--output` di bawah folder bernama perangkat di Windows (misalnya `x/NUL/out.json`) berakhir dengan pesan yang menyebut file sementara yang tidak pernah ada. Tidak ada yang dibuat.
- Baris sukses `lapisid_diff.py fixture` menyebut output seperti diketik; alat itu hanya dipakai untuk fixture repo.
- Penyamaran folder home di baris galat compiler tidak mengenali nama pendek 8.3 (WR15).
- Di alat lab, pesan penolakan output yang tidak menamai file menyebut `--output`, walau alat lab tidak punya opsi itu. Pesan itu hanya muncul bila folder dibuat dengan nama output di tengah run.
- Klaim tentang interupsi berlaku untuk CPython, yang menjalankan `open()` dan `os.open` sebagai kode C.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan live `6a3cf86` ditambah perubahan ini; commit stage terakhir `4611c62`), pada pohon akhir, dengan clang di PATH:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` | 311 test, OK, tidak ada yang dilewati (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |
| `python tools/lapisid_platform_records.py verify tests/fixtures/platform-record.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-platform-signer-v1` | PASS: 6 Signature XSDT, 4 fungsi PCI, validasi x2APIC 4 LP (exit 0) |

REQUIRE native tetap 4257, karena potongan ini tidak mengubah `test_native.c`. Python 3.14.3. Scan privasi atas 4156 baris yang ditambahkan ke repo: nol UUID, MAC, alamat email dan hostname; tidak ada hex 24 digit atau lebih.

Di repo live, sesudah penyalinan (ke-14 file identik byte demi byte dengan pohon akhir), kedelapan perintah yang sama diulang dengan hasil identik: 311 test OK tanpa yang dilewati, `PASS_NEGATIVE_CONTROLS`, native Clang, GCC dan target MSVC PASS, `compile-check` tanpa output, serta kedua fixture PASS. Cadangan file live lama ada di `lapisid-work/live_backup_44`, dengan `SHA256SUMS`.

## Langkah 4 (desain B) — identitas firmware di C (`docs/18` §27) (2026-12-18)

Potongan ini menutup butir pertama urutan host-side di `CHECKPOINT.md`, perbandingan pertama yang diwajibkan Q18 (`docs/18` §24.9). Launch kini menghitung ulang identitas firmware dari salinan SMBIOS, lalu membandingkannya dengan catatan platform dan profil CPU. Rancangan, keputusan FW1–FW19, bukti dan sisa pekerjaan ada di `docs/18` §27. Tidak ada yang menunggu pemilik.

### Ringkasan untuk pemilik (bahasa awam)

- Kelak, sebelum Windows dimulai, LapisID akan memeriksa bahwa BIOS komputer masih sama dengan yang tercatat di dua file bertanda tangan Anda: catatan platform dan profil CPU. Caranya: mengambil tiga teks dari tabel BIOS (pembuat, versi dan tanggal rilis), menghitung "sidik jari"-nya (SHA-256), lalu mencocokkannya. Bila BIOS di-update, sidik jarinya berubah dan peluncuran ditolak sampai catatan platform dan profil CPU dibuat dan ditandatangani ulang.
- Ini hanya identitas BIOS, bukan pemeriksaan keamanan BIOS. Perubahan setelan, atau BIOS yang diubah tetapi teks versinya tetap, tidak terdeteksi.
- Aturan perhitungannya sama persis dengan alat lab yang sudah Anda jalankan. Test membandingkan kedua implementasi pada lebih dari 157 ribu tabel buatan, tanpa satu pun perbedaan. Profil Anda yang sudah ada tetap berlaku bila tabel SMBIOS 32-bit firmware memuat tiga teks yang sama dengan yang dibaca Windows; itu belum diperiksa (`docs/18` §27.8).
- Belum ada bagian program yang membaca tabel BIOS sungguhan; itu tugas "platform layer" yang belum dibuat. Tidak ada yang menyentuh BIOS, TPM, disk atau kunci Anda.

### Pemeriksaan sebelum perubahan

- `docs/18` §24.9: identitas firmware adalah perbandingan C pertama yang ditunda Q18, dan cara C mendapat identitas itu masih pertanyaan terbuka. Digest `firmware_sha256` bundle CPU v2 belum dibandingkan apa pun (docs/16 §1).
- Dependensi dibaca lebih dulu: `smbios_type0_strings` dan `firmware_digest` alat lab (referensi digest pemilik), struct catatan platform dan profil CPU, `lapisid_vmcb_check_launch` langkah 2, 8 dan 11, susunan bukti launch, fixture launch di `test_native.c`, serta `C_COMPARED_PARTS` alat catatan platform.

### Yang diimplementasikan

- **`src/crypto/sha256/sha256.{h,c}` (baru):** SHA-256 FIPS 180-4 yang freestanding.
- **`src/firmware/smbios/firmware_identity.{h,c}` (baru):** pemeriksaan entry point SMBIOS 32-bit, yang alamat dan panjangnya harus sama dengan salinan tabel, walk dengan aturan yang sama dengan `smbios_type0_strings`, lalu digest docs/16 §1 dibandingkan dengan nilai yang diharapkan (`lapisid_firmware_identity_check`, 18 alasan).
- **Catatan platform** menjadi 1068 byte, dengan `firmware_sha256` dan kata `attested_parts`. **Profil CPU** mendapat `firmware_sha256`. **Bukti launch** menjadi 96 byte, dengan pointer snapshot SMBIOS.
- **`lapisid_vmcb_check_launch`:** menolak snapshot SMBIOS NULL (langkah 2); membandingkan identitas firmware lalu digest profil di awal langkah 8; menolak atestasi (g) yang mencakup bagian yang belum dibandingkan C (langkah 11).
- **`tools/lapisid_platform_records.py`:** `C_COMPARED_PARTS` menjadi {`acpi`, `firmware`} (FW14). Perilaku alat tidak berubah: bagian lain dan `cpu` belum dibandingkan, jadi setiap atestasi `host-private` tetap ditolak.
- **Build:** kedua modul baru masuk `tools/test-native.sh`, `tools/test-native-msvc-target.sh`, `tools/compile-check.sh` dan `tools/test-stress.sh`.
- **Test:** native (`test_sha256`, `test_firmware_identity_*`, `test_vmcb_check_launch_firmware`, catatan platform dan fixture launch), `tests/unit/test_firmware_identity.py` baru (12 test) dengan driver `tests/unit/firmware_identity_driver.c`, dan `test_parts_mirror_platform_record_h` di `tests/unit/test_platform_records.py`.
- **Dokumen:** `docs/18` §27 baru, beserta penunjuk di §12.7, §16.7, §18.6, Q18, Q21, §24.5 dan §24.9; `docs/16` §1 (aturan normatif berurutan untuk kedua implementasi, FW15) dan §3; `CHECKPOINT.md`.
- **Keputusan FW1–FW19** didelegasikan pemilik dan dicatat dengan alasannya di `docs/18` §27.3.

### Bukti

- **Test native:** `REQUIRE` naik dari 4257 ke 4424, dan fungsi test dari 98 ke 105.
- **Test Python:** 12 test baru di `tests/unit/test_firmware_identity.py`, dan `test_parts_mirror_platform_record_h` di `tests/unit/test_platform_records.py`. Suite unit kini 324 test. Dengan clang di PATH semuanya berjalan dan lulus; tanpa clang, 13 dilewati (5 diferensial C–Python dan 8 test collector sintetis) dan sisanya lulus.
- **Diferensial C–Python** di gate: setiap tabel sampai 6 byte atas tujuh simbol (137.257 tabel), 20.000 tabel acak dan 45 baris kurasi, tanpa selisih. Setiap tabel dinilai rapat di belakang dan di depan halaman yang tidak dapat dibaca, jadi pembacaan di luar tabel menggagalkan test; test native melakukan hal yang sama untuk setiap baris kurasi.
- **Mutasi:**
  - run 34 (Clang) dan run 34b (GCC), sisi C: 139 mutan, 129 mati, dan 10 yang bertahan semuanya sudah diprediksi bertahan beserta alasannya; 0 prediksi meleset, dan verdict kedua compiler identik. Satu di antaranya, I60, membaca satu byte sesudah tabel tanpa mengubah hasil, dan test tidak dapat melihat pembacaan itu. Prediksi ditulis sebelum run, dengan sha256 `bfcd84f046aa8193dd99f4f9edc020a4510a25673691eb261ccbf53863239841`. Empat celah test yang ditemukan analisis sebelum run (I01, I45, I77 dan L13) ditutup lebih dulu;
  - run 35, sisi Python: 22 mutan atas referensi beku alat lab (15), `C_COMPARED_PARTS` (3) dan bit bagian `platform_record.h` yang dibaca test cermin (4). Semuanya mati oleh test yang diprediksi, tanpa prediksi yang meleset. Prediksi ditulis sebelum run, dengan sha256 `95d83098b8fd3dff2d3b7560cb12a7096a2a1bd1ae7234be63502b0b0907e286`;
  - run 36–38, sesudah review: setiap mutan meniru celah yang ditemukan review (padding 63 byte, dua urutan launch, pembacaan satu byte sesudah tabel, perluasan tanda DWORD dan WORD, aturan walk untuk type OEM dan type 0 panjang, `expected` 33 byte, dan tiga celah test Python). Dengan test baru semuanya mati, kecuali S01 di GCC, yang perilakunya tidak terdefinisi dan diprediksi bertahan; 0 prediksi meleset. Terhadap test lama, repro run 36 dan 37 hanya menjalankan suite native: di sana semuanya bertahan, tetapi diferensial acak Python sudah mematikan W01 dan W02 bila clang ada di PATH. Di run 38, D01 bertahan terhadap test lama, sedangkan R01 dan R02 hanya memeriksa test baru. Hash prediksi di `docs/18` §27.7;
  - run 39, sesudah review kedua: penghitung string type 0 satu byte (N1) dan varian yang mempertahankan kecocokan pertama (N2). Keduanya mati dengan test baru di Clang, GCC, target MSVC dan diferensial Python, dan bertahan terhadap test lama di suite native maupun diferensial; 0 prediksi meleset.
- **Stack:** rantai lewat pemeriksaan identitas 3152 byte (GCC) dan 3104 byte (Clang). Frame `check_launch` dan rantai terdalam (5896 dan 5912 byte) tidak berubah.
- **Privasi.** Semua tabel SMBIOS di test buatan sendiri; tidak ada tabel firmware yang dibaca, dan tidak ada query host.

- **Review adversarial** (`docs/18` §27.7): 33 temuan, tidak ada yang tinggi (5 medium, 20 low, 8 info), semuanya terkonfirmasi, lima sebagian. Kode modul tidak berubah. Test ditambah: vektor SHA-256 63 byte, halaman penjaga, alamat bit 31 dan tabel 8000h/FFFFh yang diterima, empat baris kurasi, dua kasus urutan launch, kontras microcode, `expected` di batas laporan, jumlah baris dari C dan satu kontrol negatif baru untuk cabang `OK` driver. Teks diperbaiki di §27, Q21, `sha256.h` dan docstring alat catatan platform. Yang tidak diubah beserta alasannya dicatat di §27.7.
- **Review kedua** (`docs/18` §27.7): 15 temuan, tidak ada yang tinggi (1 medium, 8 low, 6 info) dan tidak ada yang dibantah. Yang terpenting: tidak ada test dengan type 0 berisi 256 string atau lebih, sehingga penghitung string satu byte lolos setiap gate (FZ-T-1). Kini dua baris kurasi menutupnya, dibuktikan run 39. Ditambah dua lengan launch untuk profil CPU yang ditandatangani ulang sementara catatan platform belum (FZ-C-2), serta perbaikan teks di §27, §18.6, Q18 dan `docs/16`. Kode modul tetap tidak berubah.
- **Review ketiga** (`docs/18` §27.7): 4 temuan dokumen (1 low, 3 info), semuanya diperbaiki; tidak ada temuan kode atau test.

### Risiko dan belum diimplementasikan

- Platform layer belum ada: salinan SMBIOS, pengawasan event group, dekode digest catatan dan profil, serta penolakan di `docs/18` §27.6.
- Hanya entry point 32-bit yang dipakai (FW3). Firmware tanpa entri `SMBIOS_TABLE_GUID` akan ditolak platform layer; SMBIOS3 belum dibaca.
- `OK` bukan verifikasi firmware: hanya tiga string type 0 yang diikat (`docs/18` §27.5).
- C menolak setiap atestasi format v1, karena v1 tidak menandatangani cakupannya (FW13). Itu sejalan dengan Q18 dan Q21.
- Pertanyaan terbuka di `docs/18` §27.8, misalnya entry point mana yang diterbitkan firmware lab, tidak memblokir pekerjaan host-side.

### Verifikasi aktual setelah perubahan

Di salinan kerja potongan ini (salinan live `85ca235` ditambah perubahan ini; stage `fw3`, commit `339069a`), pada pohon akhir:

| Perintah | Hasil |
|---|---|
| `python -m unittest discover -s tests/unit` (clang di PATH) | 324 test, OK, 0 dilewati (exit 0) |
| perintah yang sama tanpa clang di PATH | 324 test, OK, 13 dilewati: 5 diferensial C–Python (`FirmwareIdentityDifferentialTests`) dan 8 test collector sintetis (exit 0) |
| `python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json` | PASS_NEGATIVE_CONTROLS (exit 0) |
| `sh tools/test-native.sh` (Clang 16.0.6) | PASS (exit 0) |
| `CC=gcc sh tools/test-native.sh` (GCC 13.2.0) | PASS (exit 0) |
| `sh tools/test-native-msvc-target.sh` | PASS (exit 0) |
| `sh tools/compile-check.sh` | exit 0, tanpa output |
| `python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json …` | PASS, format v2 (exit 0) |
| `python tools/lapisid_platform_records.py verify tests/fixtures/platform-record.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-platform-signer-v1` | PASS: 6 Signature XSDT, 4 fungsi PCI, validasi x2APIC 4 LP (exit 0) |
| `sh tools/test-stress.sh` (Clang; di luar gate wajib) | PASS, kontrol tertangkap di epoch 6.739 (exit 0, 61 detik) |
| `CC=gcc sh tools/test-stress.sh` | PASS, kontrol tertangkap di epoch 3.314 (exit 0, 61 detik) |

REQUIRE native naik dari 4257 ke 4424, dan fungsi test dari 98 ke 105. Python 3.14.3. Scan privasi atas 3324 baris yang ditambahkan ke repo: nol MAC, alamat email dan hostname. Satu-satunya UUID adalah `SMBIOS_TABLE_GUID` dari spesifikasi UEFI. Hex 24 digit atau lebih hanya ada di `test_native.c`, yaitu vektor SHA-256 NIST dan CAVP, digest, dan tabel SMBIOS sintetis yang string-nya teks buatan seperti "Synthetic Firmware Vendor", serta di dua hash sha256 file prediksi mutasi di bagian ini.

Di repo live, sesudah penyalinan (ke-18 file identik byte demi byte dengan pohon akhir), perintah gate yang sama, dengan clang di PATH, diulang dengan hasil identik: 324 test OK tanpa yang dilewati, `PASS_NEGATIVE_CONTROLS`, native Clang, GCC dan target MSVC PASS, `compile-check` tanpa output, serta kedua fixture PASS. Stress test di repo live juga PASS: Clang dengan kontrol tertangkap di epoch 15.355 (49 detik) dan GCC di epoch 32.312 (41 detik), tanpa folder build yang tersisa. Cadangan file live lama ada di `lapisid-work/live_backup_45`, dengan `SHA256SUMS`.
