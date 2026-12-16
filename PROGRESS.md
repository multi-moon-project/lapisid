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
