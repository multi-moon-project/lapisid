# Arsitektur LapisID

## 1. Trust dan privilege boundary

“Ring -1” hanyalah sebutan informal untuk VMX root operation atau operasi host AMD-V. Kode user mode dan kernel Windows tidak memperoleh akses tersebut secara otomatis; MSR, VMCS/VMCB, EPT/NPT, dan intercept dikelola oleh loader serta backend hypervisor pada setiap logical processor (LP).

```text
UEFI
  |
  +--> autentikasi profil -> capture referensi -> inisialisasi seluruh LP
  |                         |                    |
  |                         |                    +-- VMCS/VMCB + exit policy
  |                         +--------------------+-- EPT/NPT + protected pages
  |
  +--> ExitBootServices -> Windows Boot Manager
                               |
                               +--> Windows kernel dan Hyper-V/VBS sebagai guest
```

Untuk host yang menjalankan Hyper-V/VBS, LapisID harus menyediakan nested virtualization virtual sesuai model prosesor. Hyper-V tidak mengemban kebijakan LapisID; fitur yang disediakan kepada guest dan interface yang direduksi harus direncanakan sebagai satu profil agar boot VBS tidak bergantung pada sisa informasi yang bertentangan.

Status saat ini: seluruh runtime diagram di atas belum diaktifkan. Mesin lab pemilik menggunakan AMD, sehingga integrasi hardware berikutnya memakai AMD SVM/VMCB/NPT dan AMD64 APM. VMX/EPT tetap menjadi regression surface, bukan urutan aktivasi berikutnya; tidak ada konversi layout atau capability antara kedua backend tanpa audit model.

## 2. Profil platform dan referensi

Profil terotentikasi memuat identitas logis serta pemilihan model platform. Data referensi perangkat keras dipisahkan dari secret produksi dan diberi identitas model prosesor, stepping, microcode, firmware, dan backend.

Untuk tanpa antarmuka hypervisor:

- Leaf CPUID `0x40000000..0x400000ff` direkam pada processor referensi tanpa hypervisor untuk setiap leaf dengan subleaf nol.
- Nilai tersebut tidak diseragamkan menjadi nol. Perilaku leaf di luar rentang dasar prosesor berbeda antar implementasi dan harus mengikuti capture yang tepat.
- Capture dilakukan di bawah seluruh lapisan hypervisor bila memungkinkan. Capture yang menunjukkan bit CPUID leaf 1 ECX[31] aktif tidak dapat diklaim sebagai capture tanpa hypervisor.
- Semua LP diverifikasi terhadap referensi. Campuran model atau microcode ditolak sampai tersedia tabel topology yang sesuai, bukan dijawab berbeda secara acak.
- Himpunan LP yang di-capture dicocokkan dengan daftar LP milik firmware (UEFI MP services dan MADT). Yang ditolak (`src/vmm/svm/firmware_lp_match.c`, host-side): prosesor yang didaftar MP services sebagai disabled atau tidak sehat, selisih antara daftar MP dan capture, serta prosesor MADT yang enabled tetapi tidak di-capture atau yang Online Capable. Struktur MADT yang tidak enabled dan tidak Online Capable dilewati. Prosesor yang tidak disebut kedua daftar dengan cara itu tidak terdeteksi; setelah launch, tulisan ICR guest berisi INIT, STARTUP, NMI atau SMI tidak boleh mencapainya (`docs/18` §10.5). Struktur prosesor diambil dari byte MADT oleh parser berbatas (`src/firmware/acpi/madt.c`, host-side), yang menolak tabel cacat, tipe yang tidak dimodelkan dan Multiprocessor Wakeup. Platform layer yang menemukan tabel dan menyalin kedua daftar itu belum ada.
- Profil v2 memuat topologi platform referensi: jumlah LP dan Fn8000_0008_ECX (NC, ApicIdSize). Gate SVM menolak capture dengan jumlah LP atau ECX yang berbeda (`TOPOLOGY_MISMATCH`, `AUDIT_REQUIRED`), juga capture yang kehilangan package utuh, yang lolos dari aturan himpunan LP (`docs/18` §12, host-side). Bundle bertanda tangan format v2 menandatangani topologi itu, dan bundle v1 ditolak (`docs/16`). Decoder runtime belum ada.
- Subleaf interface yang belum direkam menghasilkan audit-required; subleaf nol tidak boleh dipakai untuk menebaknya.
- Synthetic MSR `0x40000000..0x400000ff` menghasilkan `#GP(0)` melalui backend. Ini bukan return zero atau passthrough yang mengandalkan nilai MSR induk.
- Hasil auditing APIC/PMU harus menunjukkan field yang dapat diemulasikan, diteruskan, atau ditolak secara eksplisit.

Implementasi policy saat ini berada di `src/cpu/cpuid_policy/`, `src/cpu/reference_profile/` dan `src/cpu/msr_policy/`. Model binding dan policy mapping beroperasi pada struktur in-memory yang sudah lengkap. `tools/lapisid_reference_profiles.py` mengautentikasi serialized bundle dengan HMAC-SHA256, mengikat model, dan menerapkan capture-state gate; bundle asli tetap privat. Loader runtime memerlukan native authenticated decoder, capture hardware, dan validasi seluruh LP.

## 3. CPUID dan jalur intersepsi

Policy immutable dibagikan oleh LP yang memiliki model kompatibel. Satu response read-through disimpan dalam variabel lokal, policy diterapkan pada variabel tersebut, lalu output ditulis sekali setelah seluruh validasi lulus. Policy yang hilang atau rusak tidak menghasilkan output parsial.

Backend nantinya harus membedakan:

1. `read-through`: menjalankan instruksi pada sumber asli dan tidak mengubah hasil; hanya untuk field yang telah disetujui.
2. `reference mapping`: menggunakan hasil yang direkam untuk model tepat, seperti rentang interface di atas.
3. `field mediation`: mengganti field tertentu, contohnya ECX[31] leaf 1, sementara bit lain tetap sama.
4. `audit-required`: tidak memajukan guest seolah request berhasil; hentikan aktivasi bila handler belum tersedia.

Semua cache policy dibangun sebelum guest aktif. Nilai yang biasanya berubah karena perangkat keras, index, subleaf, sequence, atau pilihan LP tidak boleh memilih nilai logis berbeda di luar profil.

## 4. Protected memory dan DMA

EPT/NPT membedakan halaman guest dan halaman LapisID. Kebutuhan minimum sebelum aktivasi:

- seluruh halaman policy, kode, stack, VMCS/VMCB, profile store, dan log internal dihitung sebagai protected pages;
- tidak ada alias Windows ke physical address protected pages;
- permission `W^X`, permission per halaman, ownership DMA, dan aturan flush diverifikasi per backend;
- remap table SMBIOS serta entry point 32-bit/64-bit tidak meninggalkan salinan hardware melalui alamat lain;
- IOMMU digunakan untuk batas DMA perangkat yang ditangani; remapping tidak boleh diputus karena device baru tanpa state fail-closed;
- kegagalan launch satu LP menyebabkan koordinasi rollback seluruh LP, bukan sistem setengah aktif.

Melindungi halaman internal adalah fungsi EPT/NPT. Desain tidak memerlukan unlink driver Windows atau hook tabel modul untuk mencapainya. Model per-LP dan bounded builder sintetis untuk tabel yang belum dipublikasikan tersedia pada `src/vmm/core/lp_state.c` dan `src/vmm/ept_npt/translation_builder.c`; capacity, ownership dan invalidation boundary dijelaskan di `docs/17-per-lp-and-memory-vertical-slice.md`. Fungsi tersebut belum melakukan publication, VM-entry, DMA isolation atau cross-LP shootdown sehingga status memory isolation tetap `NOT_INITIALIZED`.

Ledger kepemilikan halaman (`src/vmm/ept_npt/page_ownership.c`) mencatat pemilik setiap halaman terlindungi, menolak klaim yang melanggar aturan pemilik, dan mengikat protected range builder EPT/NPT ke range ledger. `lapisid_page_ledger_check_translation()` menolak setiap mapping yang alamat fisiknya punya bit di atau di atas lebar ledger. Alias C-bit SME ke halaman terlindungi tertutup hanya bila ledger diinisialisasi dengan lebar efektif dari gate SVM dan SYSCFG tidak diubah sesudahnya; kesamaan lebar itu kewajiban pemanggil dan belum diperiksa kode. `lapisid_vmcb_check_ownership()` memeriksa bahwa VMCB, MSRPM, IOPM dan N_CR3 adalah halaman milik LapisID yang diklaim dengan benar. Runtime kelak wajib memanggilnya sebelum VMRUN pertama, tetapi jalur VMRUN belum ada. Ledger belum mengisi atau men-scrub halaman, belum terhubung ke lifecycle per-LP, dan belum dipakai loader. Isi MSRPM dan IOPM dibangun oleh `src/vmm/svm/permission_maps.c`: setiap byte FFh, jadi setiap RDMSR/WRMSR guest di CPL 0 menjadi exit, dan karena IOIO_PROT menyala di baseline VMCB sejak keputusan pemilik 2026-12-17, setiap IN/OUT guest juga menjadi exit. Runtime kelak wajib memeriksa ulang isi itu sebelum VMRUN pertama; jalur launch belum ada. Rincian di `docs/18-p7c-amd-svm-gate-vmcb-ownership.md`.

## 5. VM-exit dan waktu

Setiap entry dicatat dalam matriks alasan intercept, kebutuhan fungsional, handler, interface yang dihasilkan, dan anggaran siklus. Intercept minimal dipilih agar overhead tidak muncul pada request yang tidak perlu dimediasi.

Pipeline pengukuran untuk setiap model CPU:

1. samakan operasi, input, frekuensi kerja, power state, dan affinity LP antara native dan aktif;
2. lakukan warmup, pengulangan yang cukup, dan ukur baseline yang relevan pada hari serta image yang sama;
3. gunakan statistik robust seperti median dan percentiles, bukan sekali lonjakan;
4. catat biaya tetap `VM-entry/VM-exit`, serialisasi pengukuran, dan pekerjaan handler secara terpisah bila instrumen memungkinkan;
5. bandingkan median serta tail terhadap anggaran; migrasi LP dan sistem dengan beban merupakan kasus uji tambahan, bukan noise yang otomatis dihapus;
6. optimalkan susunan handler, prefetch/state layout, bitmap, dan alasan intercept terlebih dahulu.

TSC offset/scaling, intercept RDTSC/RDTSCP, atau timer virtual tidak dikonfigurasi secara terpisah dari sumber waktu guest. Model yang dipakai harus menyatakan absolute time dan rate di seluruh LP, termasuk exit, reschedule, sleep/resume, serta keterkaitan LAPIC deadline. Uji monotonicity dan konsistensi dengan timer lain wajib sebelum konfigurasi semacam itu dinilai.

Policy saat ini tidak mengeksekusi timer atau mengukur hardware. Backend VMX/SVM masih mengembalikan `NOT_INITIALIZED`.

## 6. TPM dan trust domain

Physical TPM mencatat komponen boot yang dimuat, termasuk early loader. Trust domain guest dengan TPM virtual diperlakukan sebagai TPM lain yang berada di dalam wilayah terproteksi:

- event log virtual tersusun dari event boot guest sesuai model yang dipilih;
- PCR virtual mengikuti operasi extend/reset pada instans tersebut;
- kunci attestation virtual dan state disimpan outside guest ordinary memory serta terikat profil;
- response dan error code mengikuti implementasi TPM yang dinyatakan didukung, termasuk kasus handle, bound session, dan kegagalan storage;
- log host tidak menggantikan event log virtual dan quote virtual tidak dipasarkan sebagai quote physical TPM.

Jika model lengkap tersebut belum ada, classifier TPM tetap mengembalikan `AUDIT_REQUIRED` atau `UNSUPPORTED`. Tidak ada auto-passthrough PCR, quote, maupun perintah baru.

## 7. Storage, SMBIOS dan identitas

NVMe mengikat admin queue, request identifier, DMA buffer dan completion secara eksplisit. Hanya field Identify yang dipetakan diganti setelah controller/firmware diaudit. Ukuran response, PRP/SGL, kapasitas, LBA format, alignment, dan payload pengguna tidak berubah.

SMBIOS menggunakan satu sumber UUID dan dua representasi byte-order sesuai format. String table, offset, checksum, OEM entries, Type 0–4, seluruh entry point serta alias diverifikasi sebagai satu surface. Field non-identitas mempertahankan sumber yang ditentukan profil.

USB, NIC dan GPU mengikuti matriks identitasnya masing-masing. Fungsi perangkat dan kompatibilitas diuji bersama nilai logis; error tidak disulap menjadi response sukses.

## 8. Boot dan urutan integrasi

1. Capture matrix dan validasi immutable policy per LP.
2. Per-LP protected memory, VMCS/VMCB, rollback aktivasi, dan fault injection dasar.
3. CPUID/MSR mapping dengan kontrol referensi serta negatif.
4. EPT/NPT dan redirect SMBIOS; exitpath selanjutnya, timer audited yang diperlukan.
5. Mediasi TPM/storage/perangkat secara bertahap sesuai coverage.
6. Windows handoff, reboot, sleep/resume, nested Hyper-V/VBS, dan matrix kompatibilitas.

Loader saat ini sengaja gagal dengan error UEFI sampai semua tahap yang menentukan handoff tersedia. Acceptance test lengkap ada di `docs/06-test-plan.md` dan `docs/15-analisis-deteksi-ring-minus-1.md`.
