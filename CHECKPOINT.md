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

- Mulai dengan bug review working tree sesuai `instruksi-kamu-sekarang.txt`. Reproduksi setiap bug dan tambahkan regression test; jangan menilai proyek dari label atau menghapus negative test untuk memperoleh PASS.
- Implementasikan validasi capability AMD SVM/NPT, VMCB controls, intercept bitmap serta host/guest state berdasarkan AMD64 APM dan model prosesor lab. Jangan memetakan konstanta VMCS Intel ke VMCB; status backend tetap `NOT_INITIALIZED` sampai implementasi nyata tersedia.
- Sediakan physical-page ownership, publication dan flush/TLB shootdown seluruh LP yang diperlukan. Jangan menganggap tabel baru dari P7b sebagai runtime isolation.
- Rancang event injection `#GP(0)` dengan vector/error/instruction-length yang tepat, kemudian CPUID/MSR exit dispatch yang menggunakan policy P2/P3.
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
- `lab-output/` tidak dibaca ke konteks agen atau disalin ke Git.

Catat setiap hasil aktual di `PROGRESS.md`, termasuk test gagal dan tahap yang belum bisa dijalankan. Jangan mengubah status P6–P8 menjadi selesai karena dokumentasi atau fungsi skeleton sudah ditulis.
