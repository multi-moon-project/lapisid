# Peta implementasi perilaku platform x86-64

Dokumen ini adalah arah implementasi aktif LapisID. Kerjakan fungsi yang mengurangi perbedaan antara model platform yang disajikan kepada Windows dan referensi perangkat keras yang dipilih. Identitas logis tetap mengikuti profil terotentikasi. Jangan mengganti sasaran tersebut menjadi sekadar observasi atau read-through karena virtualization surface perlu dimediasi.

“Ring -1” pada nama file adalah istilah informal. Gunakan VMX root operation, AMD-V host operation, guest ring 0, dan user mode sesuai lapisan sebenarnya.

## 1. Sasaran dan urutan

Bangun secara bertahap:

1. **Representasi prosesor yang koheren:** CPUID, MSR, APIC dan PMU mengikuti profil dengan nilai serta fault semantics yang disengaja.
2. **Jejak runtime yang terlindungi:** halaman LapisID, profil, state backend, dan mediator tidak menjadi bagian dari ruang baca/tulis Windows biasa.
3. **Intercept dengan biaya terkendali:** sedikit mungkin exit, handler pendek, layout state yang terukur, serta statistik overhead per model prosesor.
4. **Sumber waktu dan trust domain yang direncanakan:** timer, event log/PCR virtual, attestation virtual dan persistensi memiliki model lengkap.
5. **Perangkat konsisten:** nilai logis, request/completion correlation alias, error path, dan fungsi normal diverifikasi bersama.

Fondasi policy yang murni dapat ditulis dan diuji tanpa boot. Aktivasi Windows tetap memerlukan VMCS/VMCB, perlindungan memori, persiapan semua LP, nested virtualization bila Hyper-V/VBS aktif, dan handoff yang nyata.

Urutan backend untuk mesin lab pemilik adalah **AMD SVM/VMCB/NPT dahulu**. Review perbedaan model, capability CPUID, intercept, host/guest state dan failure semantics terhadap AMD64 APM serta hardware target. VMX/EPT dapat diuji sebagai primitif host-side tetapi bukan pengganti jalur AMD. Bug review mencari defect yang dapat direproduksi dan mempertahankan negative tests sesuai scope pekerjaan langsungnya. Acceptance criteria ini menjadi bukti kemajuan implementasi, bukan batas bahwa pekerjaan hanya observasi passthrough.

## 2. CPUID — implementasi pertama tersedia

`src/cpu/cpuid_policy/cpuid_policy.c` memiliki dua primitif:

- `lapisid_cpuid_read_through()` melaksanakan instruksi x86 user-mode dan menyalin keempat register tanpa perubahan. Ini untuk capture dan validasi, bukan handler guest.
- `lapisid_cpuid_policy_evaluate()` menerima hasil capture serta immutable policy dan menghasilkan nilai secara deterministik tanpa instruksi privileged.

Aturan implementasi:

| Permintaan | Perilaku |
|---|---|
| Leaf 1 | Saat `remove_hypervisor_present=1`, hapus hanya ECX bit 31. Bit feature lainnya tidak berubah. |
| `0x40000000..0x400000ff`, subleaf nol | Gunakan entri hasil capture tanpa hypervisor pada model prosesor tersebut untuk leaf yang sama. |
| Rentang tersebut, subleaf bukan nol | `AUDIT_REQUIRED` sampai ada capture untuk pasangan leaf/subleaf itu. Jangan menebak dari subleaf nol. |
| Family/model/stepping, cache, topology, extended state, feature leaf lain | Pertahankan input hardware kecuali profil audited nantinya menyatakan sebaliknya. Tidak ada pengacakan. |
| Policy/reference pointer tidak valid | `INVALID_ARGUMENT`, output tidak berubah. |

Tabel memiliki tepat 256 entri per leaf. Isinya bukan selalu nol dan bukan sekedar pengosongan signature vendor. Nilai hasil capture diasosiasikan dengan exact leaf, model, stepping, microcode dan firmware. Capture di bawah hypervisor tidak boleh diberi label capture native tanpa analisis.

**Referensi model sudah tersedia:** `src/cpu/reference_profile/` menyimpan model `{vendor, signature, microcode, backend}` dengan 256 hasil interface dalam struktur berukuran tetap. Validator menolak leaf 1 dengan hypervisor-present aktif. `lapisid_reference_capture_matches()` menolak model atau microcode yang tidak sama, sedangkan `lapisid_reference_profile_bind()` memasangkan kedua flag policy dan reference pointer secara konsisten. Hasil capture berbeda-model tidak diteruskan sebagai native reference.

**Yang sudah lulus:** native dan MSVC-target test membandingkan semua 256 entri, pemeliharaan bit selain ECX[31], kombinasi flag yang tidak lengkap, kecocokan/mismatch reference model, alias input/output, null pointer, policy rusak, dan output pada kegagalan. Primitif read-through leaf 0 juga dibandingkan dengan intrinsic/compiler path.

**Authenticated bundle tersedia:** `tools/lapisid_reference_profiles.py`, `schemas/cpu-reference.schema.json`, dan `tests/fixtures/cpu-reference.lab.json` menetapkan envelope bertanda HMAC-SHA256, exact-model/vendor/microcode metadata, tepat 256 ordered leaf entries, register `uint32`, duplicate-key refusal, serta capture-state gate. Fixture signing key adalah public test material, bukan secret aktual. Format, provisioning kunci dan pengumpulan lab dijelaskan di `docs/16-reference-and-latency-gates.md`. Parser ini belum menjadi runtime loader autentik; verifier native bundle path harus membentuk immutable table sebelum launch.

**Yang sudah lulus:** native dan MSVC-target test membandingkan semua 256 entri, pemeliharaan bit selain ECX[31], kombinasi flag yang tidak lengkap, kecocokan/mismatch reference model, alias input/output, null pointer, policy rusak, dan output pada kegagalan. Python tests mengukur HMAC verification, wrong key/model, missing/duplicate leaf, out-of-range data, malformed CLI, dan public fixture signing roundtrip. Primitif read-through leaf 0 juga dibandingkan dengan intrinsic/compiler path.

**Belum ada:** capture hardware aktual, native authenticated bundle loader, seleksi policy per LP, perbandingan per-LP pada hardware, tombol aktivasi, dan CPUID VM-exit handler. Integrasi berikutnya harus memakai fungsi ini, bukan membuat rewrite ad hoc di backend.

## 3. MSR, APIC dan PMU

`src/cpu/msr_policy/` sudah memetakan:

- `0x40000000..0x400000ff` → `LAPISID_MSR_INJECT_GENERAL_PROTECTION`. Backend harus menerjemahkannya menjadi injeksi `#GP(0)` pada guest untuk profil tanpa synthetic MSR; bukan nilai nol, native passthrough, atau sukses tiruan.
- `IA32_APIC_BASE`, `IA32_FIXED_CTR_CTRL`, `IA32_PERF_GLOBAL_CTRL` → `AUDIT_REQUIRED`.
- Index lain → `UNSUPPORTED` sampai modelnya ditambahkan.

Pada SVM, `src/vmm/svm/permission_maps.c` membangun MSRPM yang meng-intercept setiap RDMSR dan WRMSR guest di CPL 0. MSR di luar ketiga range MSRPM, termasuk `0x40000000..0x400000ff`, selalu exit di bawah MSR_PROT bila akses lolos #GP CPL; di CPL > 0 guest menerima #GP tanpa exit, sama seperti native. Belum ada MSR yang dilewatkan. Handler exit MSR belum ada, jadi setiap exit MSR menghentikan aktivasi. Passthrough kelak hanya per MSR, setelah biaya handler diukur dan audit per model/microcode, dan tidak boleh menyentuh lantai di `docs/18` §8.4.

Implementasi berikutnya:

1. Bangun tabel MSR per backend mencakup index, read/write exit, sumber nilai, mask writable, dan fault semantics.
2. Berikan intercept pada read/write exit hanya jika diperlukan; validasi bahwa perubahan pada shadow register tidak menimbulkan perbedaan dengan register perangkat keras yang diamati.
3. Uji semua batas rentang serta RDMSR/WRMSR yang tidak sah. Injeksi exception harus mempunyai vector, error code, RIP advance, dan event injection sesuai manual arsitektur.
4. Petakan kontrol APIC-x2/xAPIC, PMU capability, counter mask, privilege filtering dan interaction dengan kontrol virtualization sebelum memilih passthrough.
5. Pada nested operation, bedakan MSR induk Hyper-V/VBS dengan MSR synthetic yang diminta guest model. Jangan bergantung pada kebetulan layout VMCS/VMCB induk.

“Belum runtime” berarti policy saja, bukan permintaan untuk meninggalkan rentang tersebut terekspos defaultnya.

## 4. VM-exit dan pengukuran waktu

### 4.1 Desain untuk biaya rendah

- Catat semua alasan intercept yang diaktifkan dan alasan fungsional masing-masing.
- Buat dispatch ringkas; pindahkan validasi ref/policy keluar hot path.
- Simpan state per-LP dalam struktur tetap dengan ownership tunggal dan pertimbangan cache line yang diukur.
- Bandingkan beberapa layout bitmap serta mode exit; pilih berdasarkan pengukuran prosesor sasaran.
- Jangan menjalankan logging kompleks, alokasi dinamis, networking, atau operasi perangkat panjang pada setiap exit kecil.
- Kegagalan tidak boleh mengaktifkan passthrough diam-diam untuk memperoleh hasil benchmark lebih baik.

### 4.2 Prosedur ukur wajib

Tentukan workload identik pada referensi native dan guest aktif. Tetapkan core/LP, power configuration, interrupt configuration, frekuensi kerja, dan versi OS. Pisahkan pengaruh measurement instrumentation sendiri sejauh dapat diukur.

Kumpulkan warmup serta banyak iterasi dalam blok berulang. Simpan raw samples di evidence privat, lalu laporkan median, robust spread, p95/p99 dan jumlah interupsi/migrasi yang diamati. Bandingkan dengan baseline pada mesin serta hari yang sama. Sekali lonjakan tidak cukup; sekadar menghapus semua outlier juga tidak cukup bila selalu muncul pada kondisi guest.

Untuk mengolah raw samples yang sudah dikumpulkan, `src/vmm/vmexit/latency_policy.c` menyediakan fixed 32-sample summary (median/IQR/p95/p99) dan anggaran median+tail yang tidak mengubah samples input. Statistik ini adalah budget gate dari workload yang sama dan unit sama, bukan classifier keberadaan hypervisor atau pengubah timer. Detail dan negative tests ada di `docs/16-reference-and-latency-gates.md`.

Anggaran per handler diberi satuan siklus yang dibandingkan dengan work pattern yang sama. Baseline siklus nol hanyalah komponen exit minimum, bukan tolok ukur native bahwa body instruksinya gratis. Jika throughput, total runtime, atau tail berubah, catat sebagai kegagalan budget dan perbaiki desain handler.

### 4.3 Model timer

Setelah hot paths diukur, buat spesifikasi untuk `RDTSC`, `RDTSCP`, `IA32_TIME_STAMP_COUNTER`, TSC-adjust, TSC offset/scaling, TSC deadline dan LAPIC/HPET/PM timer sebagai satu model sumber waktu.

Model harus menyatakan:

- absolute guest time dan rate pada semua LP;
- perlakukan VM-entry/VM-exit dan penjadwalan LP;
- migration, reboot, sleep/resume, suspend guest, serta perubahan frequency;
- requirement monotonic read dan hubungan dengan deadline timer;
- hasil ketika penyetelan presisi tidak tersedia pada model tersebut.

TSC offset global tidak menyelesaikan persoalan itu secara otomatis. Implementasi offset/scaling intercept perlu diturunkan dari spesifikasi ini dan diuji terhadap beberapa sumber waktu, bukan dilarang oleh kategorinya.

## 5. Memori, proteksi diri dan IOMMU

Memori hypervisor merupakan aset yang harus tidak dapat dibaca/ditulis oleh guest ordinary mapping. Satu checklist per backend meliputi:

- reserve seluruh code/data/stack/profile/VMCS/VMCB/handler state sebelum `ExitBootServices` sesuai alokasi yang dipilih;
- identity mapping Windows tidak menjangkau protected physical pages;
- EPT/NPT permission, cache type,
`W^X` dan invalidate/flush path diuji untuk semua alias;
- remapping EFI runtime, ACPI dan SMBIOS tidak meninggalkan halaman proteksi terbuka setelah boot;
- DMA hanya dapat menjangkau region yang diizinkan oleh IOMMU policy;
- error satu LP menggagalkan seluruh aktivasi dan rollback secara terkoordinasi.

Proteksi halaman internal lebih utama daripada kosmetik nama modul. Perlu semua identitas internal agar tidak muncul lewat debug sections, writable payload, memory dump, atau firmware handoff yang ditinggalkan begitu saja.

**Fondasi P7a/P7b host-side:** `src/vmm/core/lp_state.c` menguji ownership state per-LP dan rollback cleanup seluruh LP; `src/vmm/ept_npt/translation_builder.c` membentuk serta mengaudit bounded EPT/NPT empat-level untuk mapping 4 KiB yang belum dipublikasikan. Tabel harus berada dalam protected ranges; alias tidak boleh mengubah permission/cache attribute, dan RWX membutuhkan audit flag eksplisit. Invalidation planner mewajibkan semua active LP untuk tabel yang sudah digunakan, tanpa mengeksekusi flush. Referensi manual, batas empat tabel serta negative tests dijelaskan di `docs/17-per-lp-and-memory-vertical-slice.md`. Ini bukan runtime EPT/NPT atau bukti protected pages pada guest; backend dan isolation tetap `NOT_INITIALIZED`.

## 6. Measured boot dan TPM guest

TPM fisik tetap mengukur loader dalam trust domain host. Jangan mengubah PCR fisik untuk membuat perubahan boot tersebut tidak tercatat.

Guest yang membutuhkan TPM menggunakan model virtual tersendiri dengan state dalam protected memory:

1. Buat event log guest yang lengkap untuk alur boot virtualnya.
2. Implementasikan PCR extend/read/reset sesuai event log virtual tersebut dan ekspektasi TPM yang dinyatakan.
3. Tentukan key hierarchy, seed, quote signature, NV state serta migration/rollback antar instans profil.
4. Hubungkan command parser dengan request/response length, authorization session, handle dan error yang benar.
5. Simpan state virtual secara persisten atau gagalkan aktivasi dengan alasan eksplisit; jangan seed berubah acak per boot.
6. Bedakan status physical attestation dan virtual attestation pada semua tooling admin.

Tujuan ini memerlukan mediator trusted path yang nyata, bukan copy-through `PCR_Read`/`Quote`. Sampai implementasi tersedia, perintah semacam itu boleh berstatus audit-required tetapi tidak boleh diteruskan secara implisit.

## 7. Nested virtualization dan enlightenments

Hyper-V/VBS meminta antarmuka virtualisasi yang sesuai agar dapat berjalan sebagai guest. Petakan capability yang dibutuhkan versi Windows sasaran, state nested yang diteruskan, dan request ke lapisan bawah yang ditangani LapisID.

Uji matriks terpisah:

- guest biasa tanpa VBS;
- Hyper-V aktif dengan satu tingkat nested;
- Hyper-V/VBS dengan CPUID/MSR profile yang direduksi;
- nested state pada reboot serta L0 failures;
- kompatibilitas driver dan boot setelah perubahan policy.

Interface untuk nested operation harus lengkap dan konsisten. Tidak cukup menghapus vendor signature sementara interface Hyper-V masih dibutuhkan guest VBS dengan cara lain.

## 8. Storage, firmware dan lintas-query

SMBIOS memerlukan coverage entry points, raw table scan, Type 0–4, string/OEM fields, dan semua mapping yang menemukan data serupa. UUID tetap memiliki satu sumber logis dan byte order konsisten.

NVMe membutuhkan pengikatan controller/firmware, command, queue identifier, DMA map dan completion. Mediasi serial/model tidak boleh memodifikasi payload lain. TPM/NVMe/PCI query melalui path alternatif dibandingkan pada hardware yang sama sesudah active maupun reboot.

Untuk setiap modul isi:

| Field | Isi yang diperlukan |
|---|---|
| Surface | Instruksi/register/command/firmware structure dan semua alias |
| Policy | Sumber nilai, mask atau tabel, error yang disimulasikan sesuai model |
| Biaya | Anggaran handler dan dampak workload |
| Keamanan | Ownership memori, DMA, session, secret, fail-closed path |
| Verifikasi | Fixture negatif, semua LP, boot/reboot, kontrol native dan negative leak |

## 9. Acceptance criteria per tahap

### Tahap A — policy deterministik

- Reference matrix menolak dataset yang salah-model, incomplete, atau masih mengandung interface aktif.
- Semua leaf/MSR batas diuji; failure tidak memodifikasi output.
- Identical input dan policy menghasilkan identical output. Tidak ada random generation setiap request.
- Compiler target dan native test dijalankan, bukan hanya ditinjau.

### Tahap B — integrasi per-LP

- Validasi policy/backend/ukuran state sebelum launch pertama.
- Semua LP memilih policy tepat dan hasil cross-LP sama untuk model yang didukung.
- Fault injection serta rollback saat salah satu LP gagal diuji pada mesin lab.
- Protected memory dan alias diverifikasi tanpa membuka page ke guest biasa.

### Tahap C — guest dan residual

- Boot/reboot dan Windows inventory berfungsi pada instalasi lab.
- Kontrol native merekam hasil untuk permintaan dan workload yang sama.
- Ukur median/tail setiap jalur dan dokumentasikan residual, termasuk timing serta perilaku PMU yang belum diselesaikan.
- Negative tests sengaja mengembalikan hypervisor interface, physical alias, stale policy, dan salah fault; semuanya harus tertangkap checker.
- Tutup tahap hanya bila semua bug fungsional dan perbedaan dalam lingkup didokumentasikan dengan hasil uji, bukan disimpulkan hilang karena satu script berhenti menunjukkan indikator.

## 10. Prioritas commit berikutnya

1. Serializer/capture CPUID reference matrix per model dan validator semua entri.
2. Exit-context serta routine VMX/SVM untuk CPUID mapping dan `#GP(0)` mulai dari halaman lab yang tidak dijalankan pada produksi.
3. Protected EPT/NPT page table builder beserta unit test alias dan per-LP cleanup.
4. Pengukur latency budget dengan kontrol native yang merekam hasil mentah secara privat.
5. Integrasi early boot, Windows handoff, device mediator dan nested virtualization dalam urutan dependency di `docs/02`.

Update `CHECKPOINT.md`, `PROGRESS.md`, dan test plan bersama setiap perubahan. Klaim aktual tetap dibatasi oleh apa yang benar-benar dieksekusi.
