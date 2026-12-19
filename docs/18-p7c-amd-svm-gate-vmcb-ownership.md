# P7c langkah 2–4 (AMD SVM) — gate kapabilitas, baseline VMCB, peta izin MSR/IO, kepemilikan halaman, NPT desain B, pencocokan daftar LP firmware, parser MADT, topologi profil v2, peta tipe memori MTRR dan daftar region NPT, keputusan delegasi pemilik dan pengikatannya ke launch, bukti platform di launch, keputusan D1–D3, zona DRAM/MMIO dan lantai baca MTRR, keputusan pemilik E1–E4 (IOIO_PROT di baseline), pengklasifikasi memory map UEFI dan pengikatannya ke launch, snapshot ACPI dan penolakan TPM/IOMMU di launch, allowlist EVENTINJ #GP(0)/#DB, rendezvous peluncuran seluruh LP dan VMRUN probe, catatan platform bertanda tangan dan aturan (g), stress test seqlock slot rendezvous dengan thread nyata, penulis file bersama ketiga alat pemilik, serta identitas firmware di C

Status 2026-12-16, ditambah §9 sampai §25 pada 2026-12-17 serta §26 dan §27 pada 2026-12-18: **host-side saja.** Tidak ada VMRUN, tidak ada tulis MSR dan tidak ada publikasi NPT. `lapisid_svm_backend_status()` tetap `NOT_INITIALIZED`, `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE` dan `efi_main` tetap `EFI_ACCESS_DENIED`. Dokumen ini menjelaskan desain yang berlaku sekarang dan pekerjaan yang tersisa. Kronologi, review dan bukti ada di `PROGRESS.md`. Kontrak lengkap tiap fungsi ada di komentar header masing-masing.

## 1. Sumber dan target

- AMD64 APM Vol. 2 (24593) rev. 3.46: §3.2.1 (SYSCFG), §7.10 (SME), §8.1.4 dan §8.2.3 (NMI), Bab 15, Bab 16 (APIC) dan Appendix B. AMD64 APM Vol. 3 (24594) rev. 3.39, Appendix E.
- Mesin lab: AMD Ryzen 7 5700X, Family 19h Model 21h stepping 2 (signature `00A20F12h`), satu socket, 8 core/16 thread. Model, stepping dan jumlah core/LP berasal dari `lab-output/`, dibaca dengan izin pemilik (2026-12-16). Leaf CPUID per LP diukur dengan program user-mode di PC pemilik, yang melaporkan model dan signature yang sama. Serial, UUID, MAC, EK dan hostname tidak masuk ke repository.
- PPR 56569 adalah PPR Family 19h **Model 51h** A1, bukan Model 21h. Aturan yang berasal dari PPR itu memakai pilihan yang lebih ketat atau ditandai sebagai contoh, kecuali satu relaksasi: SYSCFG bit 19 boleh berbeda antar LP. Relaksasi itu ditandai belum diverifikasi untuk Model 21h. Definisi MSR C001_0022h, 0054h, 0056h, 0058h dan 0073h di §8.4 juga berasal dari PPR itu. PPR Model 21h belum diperiksa.
- **Belum terukur lewat MSR:** VM_CR, EFER, SYSCFG dan PATCH_LEVEL per LP. Microcode `0A201213h`, yang tercatat seragam pada ke-16 LP, dibaca dari registry Windows (`Update Revision`), bukan dengan RDMSR PATCH_LEVEL pada waktu UEFI. Fixture test memakai microcode sintetis `0A2012F0h`. Test berbentuk lab memakai nilai asumsi VM_CR `08h`, SYSCFG `740000h` dan EFER `D01h`. Nilai nyata harus diambil per LP pada waktu UEFI (MP services) sebelum gate dipercaya di hardware.

## 2. Gate kapabilitas SVM (`src/vmm/svm/svm_capability.{h,c}`)

`lapisid_svm_capability_evaluate()` menilai capture setiap LP sebelum ada alokasi. Fungsi ini tidak menjalankan CPUID/RDMSR/WRMSR dan tidak pernah menulis VM_CR, SVM_KEY, SYSCFG atau EFER. Pemeriksaan pertama yang gagal menentukan status dan alasan. `UNSUPPORTED` berarti prosesor atau konfigurasinya tidak dapat dipakai. `AUDIT_REQUIRED` berarti keadaan tidak dikenal, ada pemilik SVM lain, capture tidak mencakup setiap LP tepat satu kali, topologi tidak diterima LapisID (ApicIdSize 0 dengan NC di atas 0, lihat bawah), atau topologi berbeda dari profil (§12).

| Kelompok | Aturan | Hasil bila gagal |
|---|---|---|
| Binding model | Vendor, Fn0000_0000, signature (Fn0000_0001_EAX dan Fn8000_0001_EAX), microcode dan bit fitur Fn0000_0001 sama dengan profil, kecuali field per LP | `MODEL_MISMATCH` |
| Keadaan SVM | VM_CR tanpa bit reserved dan tanpa bit SKINIT (DPD, R_INIT, DIS_A20M) | `AUDIT` |
| | EFER.SVME masih 0. Diperiksa **sebelum** SVMDIS: SVMDIS=1 bersama SVME=1 tidak dapat dibentuk arsitektur (§15.30.1), jadi pasangan itu menandakan pemilik lain | `AUDIT`, `ALREADY_ENABLED` |
| | VM_CR.SVMDIS = 0 | `UNSUPPORTED` (`DISABLED_BY_FIRMWARE` / `DISABLED_WITH_KEY`) |
| SYSCFG | Tanpa bit MBZ, tanpa SNP, VMPL atau multi-key. SME hanya bila Fn8000_001F melaporkannya, dengan reduction ≤ 5 dan C-bit ≤ 51 | `AUDIT` |
| Fitur | NP, NRIPS, NASID ≥ 2, lebar alamat 1..52, C-bit di atau di atas lebar efektif | `UNSUPPORTED` / `AUDIT` |
| Keseragaman | Fn8000_0000/0001/0008/000A/001F, VM_CR dan SYSCFG sama dengan LP 0, kecuali SYSCFG bit 19 (relaksasi dari PPR Model 51h, belum diverifikasi untuk Model 21h) | `LP_NOT_UNIFORM` |
| Himpunan LP | x2APIC ID unik dan byte rendahnya sama dengan initial APIC ID. Topologi mengikuti Vol. 3 Table E-5 dan E.5.2 (lihat bawah) | `AUDIT`, `LP_SET_INVALID` |
| Topologi profil (v2) | Jumlah LP yang di-capture dan Fn8000_0008_ECX (32 bit) sama dengan `topology` profil (§12) | `AUDIT`, `TOPOLOGY_MISMATCH` |

Topologi, dengan NC = Fn8000_0008_ECX[7:0] dan ApicIdSize = Fn8000_0008_ECX[15:12]:

- HTT (Fn0000_0001_EDX[28]) clear berarti satu LP per package, jadi NC harus 0.
- HTT set berarti NC ≥ 1 dan LogicalProcessorCount (Fn0000_0001_EBX[23:16]) = NC+1. Karena Fn0000_0001 terikat ke profil, NC ikut terikat ke model referensi.
- Bit x2APIC ID di atas ApicIdSize bit terendah menamai package, dan setiap package yang muncul harus berisi tepat NC+1 LP yang di-capture. Karena x2APIC ID unik, satu package berisi paling banyak 2^ApicIdSize LP, sehingga ApicIdSize yang terlalu kecil untuk NC+1 ditolak.
- ApicIdSize 0 memilih metode legacy. Menurut Vol. 3 E.4.7 dan E.5.2, MNLP-nya NC+1 (prosesor legacy single/dual-core), tetapi metode itu tidak menamai bit package di x2APIC ID. Gate sengaja tidak menebak batas package tersebut: setiap LP diperlakukan sebagai package tersendiri, sehingga hanya NC 0 (HTT clear) yang lolos. Ini pilihan fail-closed yang lebih ketat dari E.5.2. Prosesor legacy dengan NC di atas 0 ditolak `AUDIT_REQUIRED`/`LP_SET_INVALID` walaupun capture-nya lengkap. Model lab memakai ApicIdSize 4, jadi tidak terdampak. Sebelum review ketiga, ApicIdSize 0 hanya menuntut jumlah LP kelipatan NC+1.
- Aturan himpunan LP di atas hanya melihat capture. Capture yang kehilangan satu package utuh, atau yang melaporkan ApicIdSize lebih besar dari hardware sehingga package yang masing-masing kurang LP tergabung menjadi satu, lolos dari aturan itu. Sejak 2026-12-17, langkah berikutnya menolak keduanya: jumlah LP dan Fn8000_0008_ECX harus sama dengan topologi profil v2 (§12). Bundle v2 menandatangani topologi itu, tetapi belum ada decoder runtime (§7).
- Lab: NC 15, ApicIdSize 4, LogicalProcessorCount 16, x2APIC ID 0..15, satu package lengkap.

Hasil gate (`lapisid_svm_capability`) saat ini hanya dipakai `vmcb.c` (`lapisid_vmcb_initialize_control()` dan `lapisid_vmcb_check_control()`). Isinya: jumlah LP, revisi SVM (8 bit), NASID, flag Fn8000_000A, lebar fisik, lebar efektif (dikurangi PhysAddrReduction bila `SYSCFG.MemEncryptionModeEn` diset), lebar guest, C-bit, dan TLB_CONTROL setelah perubahan NPT (`03h` dengan FlushByAsid, selain itu `01h`). Ledger dan builder NPT tidak menerima capability. Lebar ledger diberikan pemanggil dan wajib sama dengan lebar efektif gate (§4, §7), sedangkan builder memakai batas tetap 2^48.

## 3. Baseline kontrol VMCB (`src/vmm/svm/vmcb.{h,c}`)

Offset mengikuti Appendix B (Table B-1 control area, Table B-2 state save). Field ditulis little-endian per byte, sehingga layout struct compiler tidak berperan. `lapisid_vmcb_initialize_control()` mengenolkan halaman lalu menulis baseline berikut:

| Offset | Isi |
|---|---|
| 00Ch vector 3 | `9C440008h`: INIT (bit 3), CPUID (18), INVD (22), INVLPGA (26), IOIO_PROT (27, keputusan pemilik 2026-12-17, §8.8), MSR_PROT (28), SHUTDOWN (31). Sebelum keputusan itu `94440008h` |
| 010h vector 4 | `0000007Fh`: VMRUN (wajib, §15.5.1), VMMCALL, VMLOAD, VMSAVE, STGI, CLGI, SKINIT |
| 040h / 048h | IOPM / MSRPM base dari layout |
| 058h | guest ASID 1..NASID−1 |
| 05Ch | TLB_CONTROL flush pertama: `03h` dengan FlushByAsid, selain itu `01h` |
| 090h | NP_ENABLE |
| 0B0h | N_CR3 = root tabel builder |

INVD di-intercept karena INVD tidak menulis balik baris cache yang dimodifikasi. Tanpa intercept, guest dapat membuang data di cache yang dipakai bersama host, termasuk halaman hypervisor. Tidak ada intercept lain: tanpa CR/DR/exception, interrupt, RDTSC, HLT, PAUSE atau IOIO (jadi prosesor tidak membaca isi IOPM), TSC_OFFSET 0, tanpa clean bits, AVIC, SEV, LBR atau virtualisasi VMSAVE.

Dua fungsi memakai baseline ini:

- `capability_is_usable` hanya menerima capability yang dapat dihasilkan gate: 1..4096 LP, revisi ≤ FFh, NASID ≥ 2, NP dan NRIPS, lebar fisik dan guest 1..52, flush sesuai FlushByAsid. Tanpa enkripsi, lebar efektif sama dengan lebar fisik dan C-bit 0. Dengan enkripsi, reduction ≤ 5 dan C-bit berada di lebar efektif..51. Yang lain menghasilkan `UNSUPPORTED` tanpa menulis.
- `lapisid_vmcb_check_control()` mencocokkan ulang control area sebelum VMRUN. Pointer, intercept, ASID, NP_ENABLE dan N_CR3 harus tepat sama. Hanya field berikut yang boleh berbeda:
  - TLB_CONTROL dengan encoding sah (`00h`, `01h`, serta `03h`/`07h` bila ada FlushByAsid);
  - V_TPR bit 3:0;
  - 068h bit 1:0 (INTERRUPT_SHADOW dan GUEST_INTERRUPT_MASK; bit 63:2 SBZ);
  - 070h–08Fh dan 0C8h–0DFh, yang ditulis prosesor;
  - 3E0h–3FFh, milik host.

  EVENTINJ wajib nol, atau sejak §22 `#DB` (`0000_0000_8000_0301h`) atau `#GP(0)` dalam encoding mode guest: `0000_0000_8000_0B0Dh` bila CR0.PE state-save 1, dan `0000_0000_8000_030Dh` tanpa EV bila 0 (§22.6). Launch tetap mewajibkan nol.
- `lapisid_vmcb_check_ownership()`:
  1. Keempat alamat layout harus page-aligned (`INVALID_ARGUMENT`).
  2. `lapisid_page_ledger_audit`, lalu `lapisid_page_ledger_check_translation`; status keduanya diteruskan. Yang kedua juga menolak alamat mapping di atas lebar ledger, sehingga alias C-bit tidak dapat mencapai halaman ini selama ledger diinisialisasi dengan lebar efektif gate (kewajiban pemanggil) dan SYSCFG mempertahankan bit enkripsi yang dibaca gate (§4).
  3. Ledger harus SVM dan N_CR3 harus root builder (`AUDIT_REQUIRED`).
  4. VMCB harus klaim `CONTROL_PAGE` milik LP itu, MSRPM klaim shared 2 halaman dan IOPM klaim shared 3 halaman, masing-masing mulai tepat di alamat layout.

Kewajiban runtime yang tidak dapat diperiksa host-side, sehingga belum ada yang boleh menjalankan VMRUN (rinci di `vmcb.h`):

- **INIT.** Intercept hanya menunda INIT (Table 15-12). Setelah #VMEXIT(INIT), INIT tetap pending dan tertahan selama GIF 0. VMRUN berikutnya menyalakan GIF di guest mode, dan intercept yang masih aktif langsung memberi #VMEXIT(INIT) lagi, sehingga guest tidak dapat dilanjutkan selama INIT itu pending. STGI di host mode mengambilnya: secara normal (LP di-reinitialize) bila VM_CR.R_INIT 0, atau sebagai #SX (vector 30, error code 1) bila R_INIT 1, yang sekaligus menghapus INIT itu. Di host mode GIF bernilai 1, kecuali sejak CLGI atau #VMEXIT (yang menghapus GIF) sampai STGI berikutnya (§15.6, §15.17). Karena itu, begitu R_INIT diset, **setiap** INIT yang sampai ke LP di host mode menjadi #SX, bukan hanya INIT yang tertahan sejak #VMEXIT(INIT). Runtime harus:
  - menyalakan R_INIT pada setiap LP setelah gate dan sebelum VMRUN pertama LP itu, tetapi baru setelah LP berjalan di IDT LapisID, yang handler #SX-nya menangani setiap INIT di host mode, dan tidak ada lagi kode firmware yang akan mengirim INIT ke LP itu, langsung maupun lewat broadcast all-excluding-self (Table 16-4), seperti yang dapat dilakukan MP services untuk membangunkan atau memarkir AP;
  - setelah setiap #VMEXIT(INIT), menjalankan STGI di host mode, menerima #SX, mengemulasikan INIT pada state guest dan mengambil vektor SIPI dari tulisan ICR guest (ICR x2APIC, MSR 830h, lewat MSRPM, atau halaman ICR xAPIC lewat NPT), baru melanjutkan guest;
  - mematikan R_INIT saat teardown.
- **NMI.** Jendela STGI itu juga mengirim ke IDT host NMI yang tertahan sejak #VMEXIT (Table 15-10 dan 15-13). Host wajib mengembalikannya ke guest, bukan membuangnya; begitu pula NMI yang pengirimannya terpotong oleh exit dan kini tercatat di EXITINTINFO (§15.7.2). EVENTINJ tidak dapat dipakai: `lapisid_vmcb_check_control()` menolak setiap EVENTINJ selain `#GP(0)` dan `#DB` (§22), dan NMI yang diinjeksi tidak memblokir NMI berikutnya (§15.20), sehingga tanpa intercept NMI, NMI fisik dapat bersarang di handler NMI guest. Satu cara tanpa kedua masalah itu: setelah CLGI, kirim IPI NMI ke APIC ID LP itu sendiri (Table 16-4 hanya mengizinkan NMI dengan destination atau all-excluding-self). NMI itu tertahan sampai VMRUN menyalakan GIF, lalu diterima guest seperti NMI biasa, dengan pemblokiran NMI normal (Table 15-13). Pemblokiran itu adalah mask NMI prosesor, yang tidak termasuk state yang ditukar VMRUN dan #VMEXIT (§15.5.1, §15.6) dan dihapus oleh IRET mana pun (§8.2.3). Karena itu, setelah exit yang terjadi di dalam handler NMI guest, host tidak boleh menjalankan IRET sebelum VMRUN berikutnya: jalur exit berjalan dengan interrupt mati dan tanpa exception, kecuali #SX dari INIT, yang toh me-reinitialize guest. Cara ini menuntut local APIC aktif (APIC_BASE.AE, §16.3.1). APIC_BASE memuat nilai pilihan guest (RDMSR dan WRMSR-nya exit lewat MSRPM dan, selama `msr_policy.h` menandainya `AUDIT_REQUIRED`, menghentikan aktivasi), jadi host membaca AE dan EXTD setiap kali mengembalikan NMI, dan cara ini tidak tersedia selama AE 0. Pada mode xAPIC, tulisan ke doubleword rendah ICR mengirim IPI ke tujuan di doubleword tinggi (§16.5), yang mungkin baru ditulis guest tepat sebelum exit; karena itu host menyimpan doubleword tinggi itu lebih dulu dan memulihkannya sebelum VMRUN. ICR x2APIC (MSR 830h) menerima kedua bagian dalam satu WRMSR. Alternatifnya adalah intercept NMI dan IRET dengan pemblokiran NMI diemulasikan runtime, atau NMI virtualization (§15.21.10), yang menuntut Fn8000_000A_EDX[VNMI] dan intercept NMI; baseline yang diterima `lapisid_vmcb_check_control()` saat ini tidak mengizinkan keduanya (tanpa intercept NMI/IRET dan tanpa V_NMI_ENABLE). Prosesor lab melaporkan VNMI 0 (bit 25 dari `101BBCFFh`).
- **MSRPM.** Sebelum VMRUN pertama pada LP mana pun, peta di `msrpm_pa` berisi image yang ditulis `lapisid_svm_msrpm_initialize()` (setiap byte FFh), lolos `lapisid_svm_msrpm_check()` dan tidak ditulis lagi (§8). Dengan MSR_PROT, setiap RDMSR dan WRMSR yang lolos exception umum semua MSR (#GP di luar CPL 0) menjadi exit (§15.11). Peta yang kelak melewatkan suatu MSR wajib tetap meng-intercept lantai di §8.4. Lantai itu memuat tulis ke EFER, SYSCFG, HWCR, VM_CR, VM_HSAVE_PA dan SVM_KEY. Kelima MSR terakhir tidak termasuk state yang ditukar VMRUN, sehingga tulisan guest akan mengubahnya untuk host. Khusus SYSCFG: MemEncryptionModeEn dan HostMultiKeyMemEncrModeEn tetap dapat ditulis sampai salah satunya diset (§3.2.1). Bila diset setelah gate, keduanya dapat mengubah alamat yang sudah diterima `check_translation` menjadi alias halaman terlindungi, lewat C-bit atau field EncrKeyID (§7.10.4, §7.10.9). Lantai juga memuat:
  - tulis ke APIC_BASE, yang bit EXTD dan field base-nya menentukan letak ICR guest (§16.3.1, §16.9);
  - tulis ke ICR x2APIC (830h). Ini dan APIC_BASE di atas dibutuhkan kewajiban INIT;
  - baca EFER (SVME selalu 1 di guest), VM_CR (R_INIT yang diset runtime) dan VM_HSAVE_PA (alamat host save area).

  Handler exit kelak menaikkan #GP(0) di mana pun prosesor akan melakukannya, dalam encoding untuk CR0.PE guest (§22.6). Caranya: mencocokkan akses dengan tabelnya sendiri sebelum RDMSR atau WRMSR host apa pun, bukan membiarkan host menerima #GP, karena IRET mana pun menghapus mask NMI (lihat NMI). Handler itu belum ada, jadi setiap exit MSR menghentikan aktivasi.
- **IOPM.** Baseline meng-intercept IOIO_PROT (vector 3 `9C440008h`) sejak keputusan pemilik 2026-12-17 (§8.8, pilihan A; §18). Peta di `iopm_pa` berisi image `lapisid_svm_iopm_initialize()` (setiap byte FFh) dan lolos `lapisid_svm_iopm_check()`.
  - Setiap IN, OUT, INS dan OUTS guest yang lolos pemeriksaan virtual-8086, IOPL dan bitmap TSS menjadi exit, termasuk port konfigurasi PCI CF8h–CFFh. Akses multi-byte menjadi exit bila bit salah satu byte-nya diset (§15.10.2).
  - Exception lain diperiksa setelah intercept, jadi menjadi milik handler (§15.10.2). Handler IOIO belum ada, sehingga setiap exit IOIO menghentikan aktivasi.
  - Port yang kelak dilewatkan memerlukan audit per kelas, perangkat dan revisi firmware, setelah biaya handler diukur.
  - Keputusan itu juga mencakup jalan lain ke register yang sama: jendela ECAM dan halaman ACPI MMIO FCH yang meng-alias port tetap hanya READ, dan tulisan ke keduanya mengikuti kebijakan port yang sama (§16.2 R9, R10).

  Sebelum keputusan itu baseline adalah `94440008h` tanpa IOIO_PROT. Setiap IN dan OUT guest saat itu mencapai port tanpa exit dan tanpa audit; pilihan yang ditimbang tercatat di §8.8.
- **Memori peta.** Kedua peta ditulis dan diperiksa pada alamat fisiknya lewat mapping WB dengan C-bit 0, dan tidak ada perangkat yang menulisnya lewat DMA (§8.5).
- **TLB_CONTROL.** Runtime menulis flush capability (`03h`/`01h`) sebelum VMRUN pertama pada ASID dan setelah setiap perubahan NPT yang mengurangi izin, menghapus present bit atau mengubah translasi (§15.16.1 hanya mengizinkan 011b/001b di sana, tidak 07h). Nilai `00h` hanya ditulis setelah VMRUN memakai flush itu. Pada desain B, `lapisid_svm_launch_check_entry` mewajibkan TLB_CONTROL sama dengan flush capability tepat sebelum VMRUN probe (§23.5). Sesudah INIT apa pun flush ditulis lagi (§23.6, O15), dan continuation P8 memerlukan flush kedua, karena VMRUN tidak mem-flush saat CR0, CR3, CR4 atau EFER berubah (§23.9).

## 4. Ledger kepemilikan halaman (`src/vmm/ept_npt/page_ownership.{h,c}`)

Satu record per halaman terlindungi, untuk sampai 16 range (naik, disjoint, boleh bersebelahan, di bawah lebar ledger).

| Pemilik | Lingkup | Halaman SVM | Halaman VMX | Jumlah klaim |
|---|---|---|---|---|
| image hypervisor | shared | 1..65535 | 1..65535 | bebas |
| tabel NPT | shared | 1 | 1 | bebas |
| MSRPM | shared | 2 (§15.11) | 1 | satu |
| IOPM | shared | 3 (§15.10.1) | 2 | satu |
| VMCB | per LP | 1 | 1 | satu per LP |
| host save area | per LP | 1 (§15.30.4) | 1 | satu per LP |
| host stack | per LP | 1..65535 | 1..65535 | satu per LP |

Satu MSRPM dan satu IOPM shared membuat setiap LP menegakkan policy yang sama.

Integritas:

- Setiap fungsi kecuali `initialize` memeriksa ulang header terhadap apa yang dapat ditulis `initialize`: backend, lebar, jumlah LP, range (ada, valid, naik dan disjoint), `first_record` sebagai total berjalan, dan `record_count` yang tepat. Header lain menghasilkan `INVALID_ARGUMENT`.
- Setiap fungsi yang membaca atau mengubah record lebih dulu men-decode seluruh ledger dengan aturan audit. Record yang malformed menghasilkan `AUDIT_REQUIRED` tanpa perubahan. Dengan begitu record malformed tidak dapat membuat halaman yang diklaim terlihat bebas, atau terlihat sebagai awal klaim lain.
- Penulisan ulang yang tetap well-formed **tidak** terdeteksi dari record saja. Contohnya klaim satu halaman yang ditulis ulang menjadi halaman bebas, atau klaim yang dilabeli ulang ke pemilik/LP lain dalam batas aturan. Hanya pemeriksaan klaim di `lapisid_vmcb_check_ownership()` yang menangkapnya, dan hanya untuk halaman yang diperiksanya. Karena itu record harus berada di memori terlindungi yang hanya ditulis LapisID.
- Setiap kegagalan tidak menulis apa pun.
- Ledger tidak membaca atau menulis halaman yang dicatatnya. Scrubbing saat klaim dan release adalah tugas pemanggil dan belum ada.

`lapisid_page_ledger_check_translation()` menjalankan audit builder lebih dulu dan meneruskan statusnya: `INVALID_ARGUMENT` untuk builder cacat, `AUDIT_REQUIRED` untuk entri tabel yang tidak tercatat di log mapping atau mapping ke halaman terlindungi. Setelah itu fungsi:

- mencocokkan backend dan range;
- menolak setiap mapping, di posisi mana pun dalam log dan untuk backend SVM maupun VMX, yang alamat fisiknya punya bit di atau di atas lebar ledger:
  - Builder membandingkan alamat utuh dengan range, sedangkan C-bit dapat menempati posisi bit alamat fisik, misalnya bit 47 (APM Vol. 2 §7.10.4). Entri dengan C-bit 1 dan entri dengan C-bit 0 memetakan halaman fisik yang sama (§7.10.6 dan §7.10.8; Table 15-30 untuk nested page table). §7.10.5 hanya membahas masking C-bit pada pemeriksaan range seperti MTRR/TOM/IORR.
  - Tanpa pemeriksaan ini, `P | 1<<C` untuk halaman terlindungi `P` lolos dan menjadi alias `P` lewat host key bila C-bit ≤ 47. Gate menerima, misalnya, Fn8000_001F_EBX `16Fh`: C-bit 47, lebar efektif 43. Mesin lab (C-bit 51) tidak terdampak karena builder menolak alamat ≥ 2^48.
  - Gate menempatkan C-bit di atau di atas lebar efektif, jadi pemeriksaan ini menutup setiap alias tersebut dengan dua syarat: ledger diinisialisasi dengan lebar efektif dari gate (kewajiban pemanggil yang belum diperiksa kode), dan `SYSCFG.MemEncryptionModeEn` serta `HostMultiKeyMemEncrModeEn` masih bernilai seperti saat gate membacanya (§3, MSRPM).
  - Akibatnya, setiap leaf NPT dengan C-bit 1 ditolak, sehingga memori guest tidak dapat dipetakan terenkripsi dengan host key (Table 15-30: dengan SME aktif dan SEV tidak aktif, enkripsi guest ditentukan NPT). Bila langkah 4 membutuhkan mapping terenkripsi, C-bit harus dilepas lebih dulu, sisa alamat wajib di bawah lebar efektif, lalu dibandingkan dengan range terlindungi. Pilihan ini bagian dari desain langkah 4;
- memastikan keempat tabel adalah klaim `TRANSLATION_TABLE` satu halaman, dan tidak ada halaman tabel lain.

Ikatan builder–ledger ini berlaku dengan dua syarat dari `page_ownership.h` yang belum diperiksa kode: alamat virtual dan fisik setiap tabel menunjuk halaman yang sama (audit membaca tabel lewat alamat virtualnya), dan ikatan hanya berlaku sampai builder berubah, sehingga pemanggil wajib memeriksa ulang tepat sebelum address space dipublikasikan. Memori tabel milik tepat satu builder.

Ledger tidak thread-safe. Klaim harus selesai sebelum AP berjalan atau dilakukan di bawah protokol rendezvous.

## 5. Bukti

- **Gagal pada implementasi lama.** Driver test lanjutan mengganti `REQUIRE` di badan setiap fungsi test terdaftar dengan versi yang mencatat kegagalan lalu lanjut (33 fungsi, 1043 pemeriksaan). Helper tetap berhenti pada kegagalan pertamanya dan dilaporkan di titik panggil. Test akhir dijalankan dengan header baru terhadap empat versi `page_ownership.c`, `vmcb.c` dan `svm_capability.c`. Hasil Clang dan GCC identik:
  - sebelum perbaikan review kedua: 261 pemeriksaan gagal di 8 fungsi test;
  - sebelum perbaikan review ketiga: 17 pemeriksaan gagal di 3 fungsi. Itu tepat perubahan perilaku review ketiga: 5 untuk aturan ApicIdSize 0 dan 12 untuk pemeriksaan lebar alamat (alias C-bit, batas 2^43, mapping di luar lebar pada setiap posisi log, dan ledger VMX);
  - sebelum perbaikan verifikasi review ketiga (perubahan sumber hanya komentar): 0 gagal. Test baru di putaran itu menutup celah test, jadi buktinya berasal dari mutan;
  - kode baru: 0 gagal di 33 fungsi.
- **Mutasi.** Runner mutasi berada di luar repository. Setiap mutan adalah satu penggantian teks yang tepat satu kali, dibangun tanpa `-Werror` dan harus membuat suite native gagal, crash atau hang. Verdict per mutan identik dengan Clang dan GCC:

  | Berkas | Mutan | Mati | Ekuivalen |
  |---|---|---|---|
  | `svm_capability.{c,h}` | 99 (59 dari daftar langkah 2 yang anchornya masih berlaku; 34 dari review kedua; 6 dari review ketiga: aturan ApicIdSize 0 dan tiga cara menghitung package yang keliru) | 99 | 0 |
  | `vmcb.{c,h}` | 153 (20 dari daftar langkah 2, 120 dari review kedua, 10 konstanta header, 2 urutan alignment dari review ketiga, 1 urutan alignment IOPM dari verifikasinya) | 149 | 4 |
  | `page_ownership.{c,h}` | 205 (175 dari review kedua; 18 dari review ketiga: 11 pemeriksaan lebar alamat dan 7 pemeriksaan header yang dilemahkan per operasi; 12 dari verifikasinya: 6 batas atau backend loop lebar alamat dan 6 sub-pemeriksaan header di `check_translation`, termasuk `records` NULL) | 197 | 8 |
  | **Total** | **457** | **445** | **12** |

  Dari 445 yang mati, 437 gagal pada `REQUIRE` dan 8 crash pada test input NULL yang sudah ada (mutan yang menghapus pemeriksaan NULL atau seluruh pemeriksaan header): 5 di ledger dan 3 di VMCB. Tidak ada yang mati hanya karena gagal build, dan tidak ada mutan tak terjelaskan. Ke-13 mutan dari verifikasi review ketiga lolos pada test sebelum putaran itu dan mati pada test baru. Riwayat putaran sebelumnya ada di `PROGRESS.md`.

  Mutan ekuivalen, beserta alasannya (pemeriksaannya tetap dipertahankan sebagai lapisan pertahanan):

  | Mutan | Mengapa perilakunya tidak dapat berbeda |
  |---|---|
  | `owner_has_claim` menghitung record kelanjutan | Hanya dipanggil pada ledger utuh, tempat record kelanjutan berbagi pemilik dan LP dengan awal klaimnya |
  | lebar alamat 0 diterima argumen ledger | Batasnya 1 byte, sehingga `range_is_valid` menolak setiap range halaman |
  | base range sama diterima | Jarak 0 lebih kecil dari ukuran range sebelumnya yang tidak nol |
  | awal klaim berhitungan 0 tidak ditolak decode | `claim_fits_rule` menolak 0 halaman (min_pages setiap aturan ≥ 1) |
  | `write_claim` tidak mengenolkan `reserved` | Hanya menulis record yang dinilai bebas oleh `run_is_free` (`reserved` 0) |
  | `allocate` tidak melewati range yang terlalu kecil | Syarat loop `start + page_count <= pages` sudah gagal |
  | `release` tidak mengenolkan `reserved` | Hanya berjalan pada ledger utuh, tempat setiap record klaim ber-`reserved` 0 |
  | `check_translation` tanpa cek builder NULL | `lapisid_translation_builder_audit` mengembalikan `INVALID_ARGUMENT` untuk NULL |
  | lebar efektif di atas lebar fisik diterima | Kedua cabang enkripsi menolaknya (kesamaan, atau selisih unsigned yang membungkus ke atas 5) |
  | range VMCB boleh melewati batas satu byte (`range_is_valid`) | Base, ukuran dan batas yang memuat base apa pun adalah kelipatan 4 KiB, sehingga ukuran tidak pernah sama dengan limit − base + 1 |
  | `check_ownership` tanpa cek ledger NULL | `lapisid_page_ledger_audit` mengembalikan `INVALID_ARGUMENT` untuk NULL |
  | `check_ownership` tanpa cek backend SVM | Pada ledger VMX, klaim MSRPM 1 halaman dan IOPM 2 halaman gagal pemeriksaan 2 dan 3 halaman |
- **Gate wajib.** Lihat `PROGRESS.md`.

## 6. Langkah 4 — pilihan desain publikasi NPT dan rendezvous

Builder P7b memegang tepat empat tabel 4 KiB, satu per level. Builder itu dapat memetakan paling banyak 512 halaman (2 MiB) di bawah satu entri PD. Guest Windows membutuhkan peta seluruh RAM dan MMIO, kecuali range terlindungi. Karena itu kedua pilihan di bawah memerlukan builder yang lebih besar: halaman 2 MiB/1 GiB, pool tabel yang diklaim di ledger, dan pemecahan halaman besar di sekitar range terlindungi.

Peta seluruh RAM dan MMIO juga harus memenuhi kewajiban INIT (§3). Halaman ICR xAPIC tidak boleh dipetakan langsung, kecuali guest dipastikan memakai x2APIC dan MSRPM meng-intercept MSR 830h. Selain itu, pemeriksaan lebar alamat menolak setiap leaf dengan C-bit 1 (§4). Bila guest memerlukan memori terenkripsi host key, desain langkah 4 harus menanganinya secara eksplisit.

| | A. NPT dapat diubah setelah launch | B. NPT immutable setelah launch |
|---|---|---|
| Publikasi | nCR3 yang sama untuk semua LP. Perubahan berikutnya memerlukan shootdown | nCR3 yang sama untuk semua LP. Peta lengkap dibangun dan diaudit sebelum VMRUN pertama, lalu tidak pernah diubah |
| Rendezvous | Saat launch dan setiap perubahan: IPI/NMI ke semua LP, #VMEXIT, acknowledge, flush lewat TLB_CONTROL, dengan timeout fail-closed | Hanya saat launch dan rollback (semua LP aktif atau semua kembali) |
| Intercept tambahan | NMI atau INTR untuk memaksa #VMEXIT. Dengan intercept NMI, NMI yang pending langsung memberi #VMEXIT(NMI) (Table 15-13), jadi jalur self-NMI di §3 tidak berlaku; tanpa VNMI (lab: 0), pemblokiran NMI guest harus diemulasikan dengan intercept IRET | Tidak ada |
| Overhead runtime | Setiap perubahan menghentikan semua LP | Tidak ada setelah launch |
| Keterbatasan | Kompleksitas: deadlock antar-inisiator, ordering memori, hilangnya NMI guest | Proteksi baru atau remap MMIO setelah launch tidak mungkin tanpa relaunch |

Rekomendasi untuk milestone lab pertama: **B**. Pilihan ini tidak menambah intercept, tidak membutuhkan protokol shootdown runtime, dan halaman terlindungi sudah terlindungi sejak VMRUN pertama. A dapat ditambahkan nanti bila ada kebutuhan konkret untuk perubahan dinamis.

**Keputusan pemilik (2026-12-16): B.** NPT dibangun dan diaudit sebelum VMRUN pertama, lalu tidak pernah diubah saat runtime. B tidak menambah intercept atau exit dibanding A, tetapi tidak ada mode NPT yang membuat hypervisor tidak terdeteksi; biaya exit dan residual lain tetap diukur (docs/15). Peta izin MSR/IO (§8) mengikuti aturan yang sama: dibangun dan dikunci sebelum VMRUN pertama.

## 7. Risiko terbuka

- VM_CR/EFER/SYSCFG/PATCH_LEVEL/x2APIC belum diambil per LP di UEFI. Aturan VM_CR dan keseragaman belum diuji dengan nilai MSR nyata.
- Relaksasi SYSCFG bit 19 (MtrrFixDramModEn boleh berbeda antar LP) berasal dari PPR Model 51h dan belum diverifikasi untuk Model 21h. Bila SYSCFG lab sudah terukur dan seragam, aturan ini dapat dibuat ketat.
- Builder NPT P7b masih memakai batas tetap 2^48. Alias C-bit sudah ditutup oleh `check_translation` (setiap alamat mapping harus di bawah lebar ledger). Namun ledger tidak menerima capability, jadi pada jalur P7b bahwa lebar ledger sama dengan lebar efektif gate masih kewajiban pemanggil yang belum diperiksa kode (DOC5-03). **Pada jalur desain B, DOC5-03 tertutup (2026-12-17, §9):** `npt_space` menerima capability dan menolak ledger yang bukan SVM atau yang lebarnya berbeda dari lebar efektif, di build, `required_tables`, `check_binding` dan `lapisid_vmcb_check_npt_ownership()`. `lapisid_vmcb_check_ownership()` (P7b) tidak diubah dan tidak dipakai untuk launch desain B.
- Pemeriksaan lebar mengandalkan SYSCFG yang tidak berubah setelah gate. Bila tulisan guest ke SYSCFG tidak di-intercept, guest dapat menyalakan SME atau SME-MK. Akibatnya alamat yang sudah diterima dapat menjadi alias lewat C-bit (bila C-bit berada di bawah lebar fisik) atau lewat field EncrKeyID. MSRPM yang dibangun meng-intercept setiap RDMSR/WRMSR begitu launch memakainya, dan tulis ke SYSCFG termasuk lantai (§8.4). Model lab tidak terdampak: C-bit 51 berada di atas lebar fisik 48, dan Fn8000_0023_EAX bernilai 0 (MemHmk 0, SME-MK tidak didukung; diukur user-mode di PC pemilik, 2026-12-16).
- Pemeriksaan lebar menolak setiap leaf NPT dengan C-bit 1, sehingga memori guest belum dapat dipetakan terenkripsi dengan host key. Desain B (§9) mempertahankan aturan ini: setiap region harus berakhir di bawah lebar efektif, sehingga tidak ada leaf dengan C-bit 1. Bila guest kelak memerlukan memori terenkripsi host key, itu perubahan desain tersendiri.
- Ikatan builder–ledger mengandaikan alamat virtual dan fisik setiap tabel menunjuk halaman yang sama, dan harus diperiksa ulang tepat sebelum publikasi (§4). Keduanya kewajiban pemanggil. Scrubbing halaman saat klaim dan release juga tugas pemanggil dan belum ada.
- Topologi (GATE4-01): dengan profil v1, ApicIdSize dan jumlah package tidak terikat ke profil. Capture yang kehilangan satu package utuh, atau yang melaporkan ApicIdSize lebih besar dari hardware, lolos. CPUID saja tidak dapat menutupnya. Pilihannya: (a) platform layer mencocokkan capture dengan enumerasi LP firmware (MP services/MADT) dan menolak selisih, dan/atau (b) format profil v2 mengikat Fn8000_0008_ECX dan jumlah LP ke model lab. Pilihan (b) mengubah format bundle bertanda tangan (`docs/16`). **Keputusan pemilik (2026-12-16):** keduanya, dimulai dari (a), yaitu pencocokan dengan daftar LP firmware, lalu (b) profil v2. **Pilihan (a), host-side (2026-12-17, §10):** `lapisid_svm_firmware_lp_match` menolak kedua kasus itu bila daftar MP services dari firmware menyebut prosesor yang tidak di-capture, atau MADT menyebutnya enabled atau Online Capable. Prosesor yang tidak disebut kedua daftar dengan cara itu tidak terdeteksi (§10.4). Platform layer yang menyalin daftar itu belum ada (parser MADT host-side ada sejak 2026-12-17, §11). **Pilihan (b), sisi C (2026-12-17, §12):** struct profil memuat jumlah LP dan Fn8000_0008_ECX platform referensi, dan gate menolak capture yang berbeda (`TOPOLOGY_MISMATCH`), sehingga kedua kasus itu ditolak tanpa bergantung pada daftar firmware. **Format bundle v2 (2026-12-17, §12.6):** bundle bertanda tangan kini membawa topologi, dan bundle v1 ditolak (`docs/16`). Belum ada decoder runtime, dan profil lab belum ditandatangani ulang sebagai v2 (tindakan pemilik, §12.7).
- Record ledger yang ditulis ulang tetap well-formed tidak terdeteksi (§4). Record harus berada di range terlindungi sebagai `HYPERVISOR_IMAGE`.
- Belum ada intercept #AC/#DB. Tanpanya, guest dapat memicu loop exception mikrokode (kelas CVE-2015-5307/8104). Ini harus dirancang bersama encoder injeksi `#GP(0)`.
- Struktur host di luar range ledger tidak terlindungi. Pemeriksaan bahwa semua halaman LapisID ada di range dan diklaim adalah tugas loader dan belum ada.
- IOMMU/AMD-Vi dan DMA (termasuk driver AMD-RAID) adalah tahap tersendiri.
- Peta izin MSR/IO: handler exit IOIO (IOIO_PROT menyala sejak 2026-12-17), biaya exit setiap RDMSR/WRMSR dan IN/OUT, atribut enkripsi pembacaan peta, dan urutan bit dalam byte MSRPM. Rinciannya di §8.8.
- Pengukuran overhead pada frekuensi kerja memerlukan runtime lab. Offset timer global tidak dipakai sebagai perbaikan default.

## 8. Peta izin MSR dan I/O (`src/vmm/svm/permission_maps.{h,c}`)

Desainnya dipilih oleh panel tiga rancangan dan dua juri:

- **Minimal fail-closed**: isi tetap di kode, tanpa input. Rancangan ini dipilih kedua juri.
- **Allow-list per profil**: daftar MSR yang boleh dilewatkan di atas peta yang meng-intercept semuanya.
- **Sadar runtime**: dirancang dari kebutuhan handler langkah 4–5.

Sebagian ide dari dua rancangan lain ikut dipakai: aturan bayangan TSC Ratio, catatan langkah 5, dan bentuk allow-list untuk langkah passthrough pertama. Kode, test dan dokumen ini juga diperiksa ulang oleh review adversarial (§8.7).

### 8.1 Isi dan API

- **MSRPM (2000h byte).** Setiap byte bernilai FFh.
  - Table 15-8: byte 000h–7FFh mencakup MSR 0000_0000h–0000_1FFFh, 800h–FFFh mencakup C000_0000h–C000_1FFFh, dan 1000h–17FFh mencakup C001_0000h–C001_1FFFh.
  - Untuk MSR `base + i`, bit baca ada di bit `2·(i mod 4)` dari byte `offset + i/4`, dan bit tulis tepat di atasnya.
  - 1800h–1FFFh adalah vektor keempat yang reserved. Isi FFh di sana pilihan LapisID: APM tidak memberi arti pada byte itu, dan FFh sama dengan aturan untuk MSR di luar peta.
- **IOPM (3000h byte).** Setiap byte bernilai FFh.
  - Bit p (byte p/8, bit p mod 8) adalah port p untuk p = 0..FFFFh.
  - Akses multi-byte memeriksa bit setiap byte (§15.10.2). Karena itu bit 10000h–10002h (byte 2000h bit 0–2) hanya dicapai oleh empat akses: 2 byte di FFFFh, serta 4 byte di FFFDh, FFFEh dan FFFFh.
  - Sisa halaman ketiga tidak pernah dibaca prosesor, tetapi tetap FFh supaya satu aturan berlaku untuk seluruh klaim tiga halaman.
- **API.** `lapisid_svm_msrpm_initialize/check` dan `lapisid_svm_iopm_initialize/check`. Fungsi-fungsi ini tidak menerima capability, layout atau policy, karena isinya tidak bergantung pada ketiganya.
  - `initialize` menulis FFh ke seluruh peta lalu mengembalikan `OK`; untuk NULL ia mengembalikan `INVALID_ARGUMENT` tanpa menulis.
  - `check` membandingkan setiap byte dengan FFh. Ia mengembalikan `AUDIT_REQUIRED` untuk isi lain dan `INVALID_ARGUMENT` untuk NULL, dan tidak menulis apa pun.
  - Masing-masing hanya punya satu argumen pointer, jadi tidak ada yang dibaca sebelum menulis dan tidak ada aliasing.
  - Objek `-ffreestanding` (target MSVC, -O1 sampai -O3) tidak mengimpor simbol apa pun.

### 8.2 Alasan

- Belum ada MSR atau port dengan keputusan passthrough yang diaudit. `msr_policy` hanya punya `INJECT_GENERAL_PROTECTION`, `AUDIT_REQUIRED` dan `UNSUPPORTED`, dan `dispatch_policy` hanya mengizinkan `READ_THROUGH` untuk CPUID. Setiap bit 0 akan menjadi passthrough tanpa audit.
- Passthrough adalah optimasi jalur exit, jadi baru boleh dilakukan setelah biaya handler diukur pada frekuensi kerja (docs/15 §4).
- Isi yang seragam sama di setiap LP, profil dan boot. Ini sesuai desain B: dibangun dan dikunci sebelum VMRUN pertama.
- Pemeriksaan satu aturan tidak memuat daftar yang dapat dipendekkan diam-diam oleh perubahan berikutnya.
- Alternatif yang ditolak untuk langkah ini:
  - **Input policy allow-list.** Hari ini input itu mati dan hanya bisa menolak. Keasliannya tidak dapat diperiksa di sini, dan tanda tangannya akan berubah begitu profil v2 ada.
  - **Helper query produk** ("apakah MSR m exit?"). Belum ada pemanggilnya, dan jawabannya konstan selama isinya seragam. Test memakai locator Table 15-8 lokal.

  Bentuk keduanya disiapkan untuk langkah passthrough pertama:
  - Allow-list yang terurut dan bertanda tangan, terikat ke model dan microcode, dan tidak boleh menyentuh lantai §8.4.
  - Locator tunggal yang dipakai builder dan pemeriksaan lantai.
  - Query yang:
    - memeriksa `INVALID_ARGUMENT` sebelum cakupan;
    - mengembalikan `UNSUPPORTED` untuk MSR di luar peta;
    - menulis output hanya saat `OK`;
    - menerima ukuran port 1, 2 atau 4 dengan bit setiap byte di-OR.

### 8.3 Akibat

- Dengan MSR_PROT (vector 3 bit 28, dipaku `check_control`), setiap RDMSR/WRMSR guest yang lolos exception umum semua MSR (#GP di luar CPL 0) exit dengan VMEXIT_MSR (7Ch). MSR di dalam peta exit lewat bitnya. MSR di luar ketiga range selalu exit (§15.11), termasuk 4000_0000h–4000_00FFh milik P3 dan bank MCA di C000_2000h ke atas.
- Exception khusus MSR (MSR tidak diimplementasikan, bit reserved, MSR x2APIC di luar mode x2APIC) diperiksa setelah intercept, jadi menjadi tanggung jawab handler langkah 5.
- Handler itu belum ada, sehingga setiap exit MSR menghentikan aktivasi. Ini sesuai dengan loader yang tetap gagal eksplisit.
- IOIO_PROT menyala di baseline sejak keputusan pemilik 2026-12-17 (§8.8), jadi setiap port menjadi exit lewat IOPM yang seluruhnya FFh. Handler IOIO juga belum ada, sehingga setiap exit IOIO menghentikan aktivasi. Sebelum keputusan itu isi IOPM tidak dibaca prosesor.
- **Biaya.** Setiap RDMSR dan WRMSR guest di CPL 0 menjadi exit. Ini biaya terbesar yang mungkin dan juga permukaan deteksi lewat waktu, dan belum diukur. Urutannya:
  1. ukur biaya handler;
  2. optimalkan jalur exit;
  3. baru audit passthrough per MSR.

  Kompensasi waktu tidak dipakai.

### 8.4 Lantai (floor)

Isi FFh sudah meng-intercept semua MSR. Lantai adalah akses yang tetap wajib di-intercept oleh peta mana pun yang kelak melewatkan suatu MSR. Test `test_svm_msrpm_floor` memakunya per byte dan bit (B:b = byte:bit; R = baca, W = tulis). Untuk setiap entri, test memeriksa bahwa locator Table 15-8 menghasilkan posisi yang sama, bahwa bit itu 1 pada peta yang baru dibangun, dan bahwa menghapus bit itu saja membuat `check` gagal.

Kolom akses berisi W, R atau R+W. Bila tertulis R+W, kolom B:b dibaca R/W.

| MSR | Nama | Akses | B:b | Alasan |
|---|---|---|---|---|
| 10h | TSC | W | 0004:1 | Mengubah TSC fisik yang juga dipakai host; jalur emulasinya ditentukan model timer (docs/15 §4.3) |
| 1Bh | APIC_BASE | R+W | 0006:6/7 | AE, EXTD dan base menentukan APIC yang dipakai jalur INIT dan NMI; P3 `AUDIT_REQUIRED` |
| 1D9h | DebugCtl | W | 0076:3 | Tidak ditukar selama virtualisasi LBR mati (0B8h bit 0 dipaku 0) |
| 200h–20Fh | MTRRphysBase/Mask 0–7 | R+W | 0080–0083, bit 0–7 | Tulis: MTRR tidak direplikasi dan berlaku pada alamat fisik sistem, termasuk halaman LapisID. Baca: tulisan guest hanya memperbarui bayangan, jadi baca harus mengembalikan bayangan itu (§16.4, R5) |
| 250h, 258h, 259h | MTRRfix64K/16K | R+W | 0094:0/1, 0096:0/1, 0096:2/3 | Sama |
| 268h–26Fh | MTRRfix4K | R+W | 009A–009B, bit 0–7 | Sama |
| 2FFh | MTRRdefType | R+W | 00BF:6/7 | Sama |
| 38Dh, 38Fh | (PMU Intel) | R+W | 00E3:2/3, 00E3:6/7 | P3 `AUDIT_REQUIRED` |
| 830h | ICR x2APIC | R+W | 020C:0/1 | Tulis: kewajiban INIT/SIPI. Baca: jalur self-NMI host menulis ICR |
| C000_0080h | EFER | R+W | 0820:0/1 | Tulis: §3.1.7, dan VMRUN menolak SVME 0. Baca: SVME selalu 1 di guest |
| C000_0104h | TSC Ratio | R+W | 0841:0/1 | Tulis menskala baca TSC guest. Karena tulisnya di-intercept, baca harus mengembalikan nilai yang konsisten dengan tulisan itu. Jalur emulasinya ditentukan model timer (docs/15 §4.3) |
| C001_0010h | SYSCFG | W | 1004:1 | Tidak ditukar; MemEncryptionModeEn/HMKEE dan bit MTRR-DRAM (§3) |
| C001_0015h | HWCR | W | 1005:3 | Tidak ditukar; SmmLock dan bit khusus implementasi |
| C001_0016h–0019h | IORRBase/Mask 0–1 | W | 1005:5, 1005:7, 1006:1, 1006:3 | Memetakan range fisik ke DRAM atau MMIO |
| C001_001Ah, 001Dh | TOP_MEM, TOP_MEM2 | W | 1006:5, 1007:3 | Sama |
| C001_0020h | Patch loader microcode | W | 1008:1 | Mengganti microcode LP itu dan membatalkan binding microcode gate. Tidak ada di APM 3.46 maupun PPR 56569; nomornya dipakai loader microcode OS |
| C001_0058h | MmioCfgBaseAddr (PPR) | W | 1016:1 | Menyalakan atau memindahkan jendela konfigurasi MMIO. Akses ke range itu menjadi siklus konfigurasi PCI bertipe UC, juga bila jendela ditaruh di atas halaman LapisID. Per core, tidak ditukar VMRUN dan tidak dimediasi NPT. Khusus model (PPR 56569); pada model tanpa MSR ini intercept hanya berarti exit |
| C001_0111h–0113h | SMBASE, SMM_ADDR, SMM_MASK | W | 1044:3/5/7 | Relokasi SMRAM "must also be intercepted" |
| C001_0114h | VM_CR | R+W | 1045:0/1 | Tulis: tidak ditukar. Baca: memperlihatkan R_INIT yang diset runtime |
| C001_0115h, 0116h | IGNNE, SMM_CTL | W | 1045:3, 1045:5 | Sinyal IGNNE internal; masuk/keluar SMM dan siklus SMI |
| C001_0117h | VM_HSAVE_PA | R+W | 1045:6/7 | Alamat host save area |
| C001_0118h, 0119h | SVM_KEY, SMM_KEY | W | 1046:1, 1046:3 | SVM-Lock dan SMM-Lock. Baca selalu 0, jadi bacanya tidak masuk lantai |
| C001_011Bh | Doorbell | W | 1046:7 | Memberi sinyal ke core lain |

Batas range (0000:0, 07FF:7, 0800:0, 0FFF:7, 1000:0, 17FF:7) ikut dipaku, dan vektor reserved diperiksa oleh test image.

Setiap byte di ketiga vektor MSR (000h–17FFh) memuat bit baca dan tulis empat MSR berurutan. Sejak baca MTRR masuk lantai (§16.4, R5), enam dari 25 byte lantai seluruh bitnya lantai: 0080h–0083h dan 009Ah–009Bh, yaitu baca dan tulis pasangan MTRR variabel dan MTRRfix4K. Sembilan belas byte lainnya juga memuat bit di luar lantai. Karena itu pembersihan bit kelak tetap per bit, tidak per byte. Contoh byte lantai yang juga memuat bit di luar lantai:

- 0006h: 18h–1Bh
- 0076h: DebugCtl dan record LBR 1DBh (kelompok C)
- 00E3h: 38Ch–38Fh
- 020Ch: 830h–833h
- 0820h: EFER, STAR, LSTAR, CSTAR
- 0841h: TSC Ratio, C000_0105h–0107h
- 1005h: C001_0014h, HWCR, IORRBase0, IORRMask0
- 1045h: VM_CR, IGNNE, SMM_CTL, VM_HSAVE_PA
- 1046h: SVM_KEY, SMM_KEY, Local_SMI_Status, Doorbell

Byte 0840h (FS.Base, GS.Base, KernelGSbase, TSC_AUX) tidak memuat bit lantai. Test memakainya untuk memastikan pembersihan di luar lantai tetap ditolak selama belum ada audit.

**Lantai adalah batas minimum, bukan daftar MSR yang aman dilewatkan.** Setiap MSR atau port yang kelak dilewatkan memerlukan audit sendiri untuk model prosesor dan revisi microcode/firmware. Dua kelompok berikut sudah diketahui memerlukannya:

- **Kelompok C** (aturan kelas yang bergantung capability):
  - record LBR 1DBh–1DEh, yang tidak ditukar dan bila dibaca memperlihatkan alamat cabang host;
  - IBS C001_1030h–103Fh dan buffer IBS mulai C001_0390h;
  - counter PMU C001_0000h–0007h, C001_0200h–020Bh dan counter L2I/L3/DF, yang dengan HG_ONLY 00 ikut menghitung event host.

  Ketiga unit itu tidak boleh dilewatkan selama VMCB tidak memvirtualisasinya. Saat ini 0B8h bit 0, 2 dan 3 (virtualisasi LBR, IBS dan PMC) dipaku 0, dan di lab IbsVirt dan PmcVirt bernilai 0.

  SPEC_CTRL (48h) punya capability sendiri: Fn8000_000A_EDX[SpecCtrl] (bit 20), tanpa enable di 0B8h, bernilai 1 di lab. Dengan capability itu VMRUN memuat SPEC_CTRL guest dari VMCB (6E0h, yaitu state-save 2E0h) dan #VMEXIT menyimpannya; untuk kebanyakan guest perilaku prosesor ditentukan OR nilai host dan guest (§15.37.1). SPEC_CTRL tetap di-intercept sampai ada audit tersendiri (§8.6).
- **MSR yang detailnya bergantung model.**
  - Didefinisikan APM, tetapi tetap perlu audit per model: kontrol P-state C001_0061h–0063h (§17.1) dan watchdog C001_0074h (§9.3.1.5).
  - Dari PPR 56569 (Model 51h, kerabat Zen 3): pemicu SMI C001_0056h (disebut Table A-1, definisinya di PPR), redirect MCE C001_0022h, IO trap C001_0054h dan basis C-state C001_0073h. Basis konfigurasi MMIO C001_0058h juga dari PPR; tulisnya masuk lantai, bacanya tetap perlu audit.
  - Bank MCA.

### 8.5 Pembagian bukti dan urutan launch

Tiga pemeriksaan membuktikan bagian yang berbeda:

- `lapisid_vmcb_check_control()`: V3 tepat `9C440008h` (MSR_PROT dan IOIO_PROT nyala; sampai 2026-12-17 `94440008h`, §8.8), 040h/048h sama dengan layout, dan clean bits 0. Clean bit 1 hanya mencakup IOPM_BASE dan MSRPM_BASE (Figure 15-4). APM tidak membahas tembolok isi peta; isinya aman karena peta selesai dan diperiksa sebelum VMRUN pertama pada LP mana pun dan tidak pernah ditulis lagi.
- `lapisid_vmcb_check_ownership()`: basis peta adalah klaim shared tunggal yang tidak terjangkau lewat NPT.
- `lapisid_svm_msrpm_check()` dan `lapisid_svm_iopm_check()`: isi byte peta. Pemeriksaan MSRPM tidak membuktikan apa pun tanpa MSR_PROT, dan pemeriksaan IOPM tidak membuktikan apa pun tanpa IOIO_PROT. Karena itu keduanya selalu berpasangan dengan `check_control`. Test `test_svm_permission_maps_with_vmcb` memperlihatkan hal itu.

Kewajiban pemanggil yang tidak dapat diperiksa di sini:

- peta yang diperiksa adalah memori di `msrpm_pa`/`iopm_pa` (VA = PA);
- halamannya WB;
- halamannya ditulis dan diperiksa lewat mapping dengan C-bit 0. APM tidak menyebut atribut enkripsi untuk pembacaan peta oleh prosesor. Basisnya berada di bawah lebar efektif sehingga tanpa C-bit, dan dengan analogi tabel halaman (§7.10.4) artinya dibaca tanpa enkripsi. Ini kesimpulan, bukan pernyataan APM;
- tidak ada perangkat yang menulis peta lewat DMA.

Urutan launch (kode launch belum ada):

1. BSP mengklaim MSR_PERMISSION_MAP (2 halaman) dan IO_PERMISSION_MAP (3 halaman), memetakannya VA = PA, WB dan C-bit 0, lalu memanggil `initialize` dan `check` untuk kedua peta sebelum AP dimulai.
2. Setiap LP menjalankan `lapisid_vmcb_initialize_control`, `lapisid_vmcb_check_ownership` (pada desain B `lapisid_vmcb_check_npt_ownership`, §9.4), kedua `check` peta dan `lapisid_vmcb_check_control`, lalu melapor ke rendezvous launch (desain B, §6). TLB_CONTROL untuk VMRUN pertama sudah ditulis `initialize_control` (flush capability).
3. Tidak ada LP yang menjalankan VMRUN sebelum semua LP melapor `OK`; pada desain B, BSP memutuskan dengan `lapisid_vmcb_check_launch` (§9.4). Satu hasil selain `OK` me-rollback semua LP sebelum ada VMRUN. Tidak ada peta cadangan, status parsial atau percobaan ulang dengan peta lain. Protokol yang membawa laporan itu ke BSP, melepas LP dan memutuskan commit atau rollback ada di §23.
4. Setelah launch, pemeriksaan isi peta dan `check_ownership` tidak dijalankan lagi, karena peta dan NPT (desain B) tidak berubah. Peta tidak ditulis lagi. `check_control` dirancang untuk dijalankan sebelum setiap VMRUN, termasuk re-entry setelah #VMEXIT (`vmcb.h`); biayanya ikut diukur bersama jalur exit (docs/15 §4).

### 8.6 Catatan untuk langkah 5 (belum diimplementasikan)

Handler exit MSR kelak:

- hanya menerima EXITCODE 7Ch dengan EXITINFO1 0 (RDMSR) atau 1 (WRMSR), dan selain itu berhenti;
- mengambil indeks MSR dari ECX guest;
- memakai tabel keputusan AMD per arah: sumber nilai, mask writable dan fault semantics (docs/15 §3);
- bila akses diemulasikan sampai selesai, handler meniru efek instruksi yang selesai secara native:
  - RDMSR mengisi EDX:EAX guest, lalu guest dilanjutkan dengan RIP = nRIP;
  - RFLAGS.RF guest dibersihkan. Prosesor membersihkan RF setelah setiap instruksi yang selesai (§3.1.6), sedangkan state-save menyimpan state seperti saat intercept terjadi (§15.7.1). Breakpoint instruksi untuk instruksi saat ini diperiksa sebelum intercept (§15.7), jadi RDMSR/WRMSR yang dijalankan ulang dengan RF 1 setelah #DB breakpoint memang sampai ke intercept dengan RF 1. Bila RF 1 itu dimuat lagi oleh VMRUN, breakpoint instruksi pada instruksi di nRIP ditekan (§15.5.1), padahal secara native breakpoint itu terjadi;
  - INTERRUPT_SHADOW (068h bit 0) dibersihkan karena instruksinya sudah selesai. Ini kesimpulan: §15.21.5 hanya menyatakan field itu disimpan saat #VMEXIT dan dimuat saat VMRUN;
  - bila RFLAGS.TF guest 1 dan DebugCtl.BTF guest 0, trap single-step yang secara native terjadi tepat setelah instruksi selesai (§3.1.6) juga harus terjadi. Di DR6 state-save (568h), BS (bit 14) diset dan B3–B0 dikosongkan, lalu #DB diinjeksi dengan EVENTINJ `0000_0000_8000_0301h` (vector 01h, TYPE 3, V). Pengosongan B3–B0 adalah kesimpulan dari teks manual: §13.1.1.3 menyatakan B3–B0 diperbarui pada setiap kondisi breakpoint, Table 13-2 menyebut single step sebagai salah satunya, dan RDMSR/WRMSR tidak punya operand data yang dapat cocok dengan DR0–DR3. Melanjutkan di nRIP dengan TF 1 saja membuat trap datang satu instruksi terlambat (§15.5.1);
  - dengan DebugCtl.BTF 1, TF hanya men-trap transfer kontrol, jadi RDMSR/WRMSR yang selesai tidak menghasilkan #DB (§13.1.1.6). Saat ini guest tidak dapat menyalakan BTF: virtualisasi LBR mati, dan setiap akses DebugCtl exit dan berakhir `UNSUPPORTED`. Bila DebugCtl kelak diemulasikan, aturan di atas membaca BTF dari salinan guest, dan setiap #DB yang diinjeksi juga membersihkan BTF dan LBR di salinan itu, seperti #DB native (§13.1.6);
- bila handler menaikkan `#GP(0)`: RIP tetap menunjuk RDMSR/WRMSR, karena #GP adalah fault; RAX dan RDX tidak diubah; EVENTINJ = `0000_0000_8000_0B0Dh` (vector 0Dh, TYPE 3, EV, V) bila CR0.PE guest 1, atau `0000_0000_8000_030Dh` (tanpa EV) bila 0, karena exception di real mode hanya mendorong FLAGS, CS dan IP (APM §8.6, Figure 8-7). Real mode terjangkau: INIT yang diemulasikan memulai AP di real mode, VMRUN memaksa CPL 0 di sana (§15.5.1), dan intercept MSR diperiksa sebelum exception khusus MSR (§15.11), jadi akses yang ditolak di trampolin AP sampai ke handler (§22.6).

Test langkah 5 mencakup keempat kasus: selesai, selesai dengan RF 1 dan breakpoint instruksi di nRIP, selesai dengan TF 1, dan `#GP(0)` di protected mode maupun real mode.

Untuk fault dan nilai:

- `check_control` dijalankan sebelum setiap VMRUN (§8.5), jadi memerlukan relaksasi berupa daftar tepat encoding yang boleh diinjeksi handler: `#GP(0)` dan `#DB` di atas, ditambah reinjeksi bila intercept #AC/#DB (§7) kelak ditambahkan. #DB yang dipantulkan memakai encoding `#DB` yang sama, jadi allowlist tidak dapat membedakannya dari trap single-step. Relaksasi untuk `#GP(0)` dan `#DB` dibuat di §22, dan encoding `#GP(0)` real mode di §22.6. Bila model timer (docs/15 §4.3) memilih emulasi lewat TSC_OFFSET, relaksasi TSC_OFFSET yang tepat juga diperlukan.
- Keputusan `UNSUPPORTED` dan `AUDIT_REQUIRED` menghentikan aktivasi.
- Host tidak boleh menerima #GP sendiri, karena IRET menghapus mask NMI (§3).
- Akses tidak pernah diteruskan ke hardware begitu saja, dan nilai tidak pernah dikarang.
- VM_HSAVE_PA dan TSC Ratio diambil per LP, supaya bayangan baca mengembalikan nilai native.
- Setiap MSR yang tulisnya diemulasikan dengan bayangan juga harus di-intercept bacanya.
- Bila Fn8000_000A_EDX[SpecCtrl] = 1 (di lab 1), SPEC_CTRL guest berada di VMCB (6E0h) dan dimuat setiap VMRUN, berapa pun bit MSRPM-nya. Field itu diisi nilai native sebelum VMRUN pertama (bagian state guest), dan handler mengemulasi baca dan tulis SPEC_CTRL terhadap field itu, bukan terhadap MSR host. Gate belum mewajibkan bit 20, dan tanpa bit itu mekanisme §15.37.1 tidak tersedia. Langkah state guest memilih antara mewajibkan bit 20 di gate atau menyimpan dan memulihkan SPEC_CTRL fisik di sekitar VMRUN.

### 8.7 Bukti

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
  - V3 bernilai `9C440008h` dan basis 040h/048h sesuai;
  - tanpa MSR_PROT, `check_control` menolak sementara `msrpm_check` tetap OK;
  - IOIO_PROT yang mati (`94440008h`) ditolak `check_control`, sementara `iopm_check` tetap OK. Sampai keputusan pemilik 2026-12-17 kasus ini terbalik: `9C440008h` yang ditolak (§8.8, §18).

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

### 8.8 Risiko terbuka dan pertanyaan untuk pemilik

**IOIO_PROT — diputuskan pemilik 2026-12-17: pilihan A, termasuk ECAM dan halaman alias port FCH (§18).** Baseline vector 3 kini `9C440008h`, dan `check_control` menolak `94440008h`. Yang tersisa adalah handler IOIO, pengukuran biayanya dan audit per port; sampai itu ada, setiap exit IOIO menghentikan aktivasi. Teks di bawah adalah pilihan yang ditimbang.

Sebelum keputusan itu (risiko lama, tinggi), setiap IN, OUT, INS dan OUTS guest mencapai port tanpa exit atau audit, termasuk port konfigurasi PCI CF8h–CFFh (§15.24.5). Tahap IOMMU juga belum ada. Sebelum VMRUN pertama, pemilik memilih salah satu:

- (A) Menyalakan IOIO_PROT (V3 `9C440008h`) dengan handler IOIO, di langkah yang menambah dispatcher exit. Karena IOPM sudah FFh, pilihan ini hanya mengubah satu bit baseline: setiap port menjadi exit, dan aktivasi berhenti sampai ada keputusan per port. Port yang kelak dilewatkan memerlukan audit per kelas, perangkat dan revisi firmware, setelah biaya handler diukur.
- (B) IOIO_PROT tetap mati. Artinya seluruh ruang port 0..FFFFh, termasuk CF8h–CFFh, dilewatkan untuk semua perangkat, termasuk perangkat yang ditambahkan kelak, dan tidak dapat dibatasi per perangkat. Karena itu B adalah pengecualian eksplisit terhadap aturan fail-closed `CLAUDE.md` ("Perintah yang belum dikenal tetap fail-closed. Passthrough memerlukan audit per kelas, perangkat, dan revisi firmware"), yang hanya dapat diberikan pemilik untuk seluruh platform dan revisi firmware. Bila B dipilih, launch wajib mencocokkan inventaris perangkat dan revisi firmware yang diaudit dengan platform aktual dan menolak bila berbeda, sehingga perangkat yang belum diaudit dan sudah ada saat launch membuat launch gagal. Perangkat yang ditambahkan setelah launch (hot-plug) tidak tercakup pencocokan itu dan tetap mendapat passthrough; IOIO_PROT mati tidak dapat menutupnya. Bila B dipilih, launch juga harus menolak platform yang dapat menerima perangkat hot-plug (slot hot-plug, USB4/Thunderbolt aktif).

Rekomendasi: A, karena hanya A yang sesuai aturan fail-closed. Akibatnya Windows baru dapat berjalan di bawah LapisID setelah port yang dipakainya diaudit dan handler IOIO diukur.

**SME.** Bila peta ditulis lewat mapping dengan C-bit 1 saat SME aktif, DRAM berisi ciphertext. Menurut kesimpulan di §8.5 (bukan pernyataan APM) prosesor membaca peta tanpa enkripsi, jadi ia akan membaca ciphertext itu. Bit acak yang 0 berarti fail-open. Pilihannya:

- menolak launch selama `memory_encryption_enabled` = 1 sampai ada bukti lab;
- mewajibkan loader memeriksa mapping C-bit 0.

SYSCFG lab belum terukur.

**Urutan bit dalam byte MSRPM.** §15.11 tidak menyatakannya ulang, jadi urutan linear diambil dari konvensi IOPM. Image FFh tidak bergantung padanya, tetapi test, lantai dan passthrough kelak bergantung. Konfirmasi dengan trace lab sebelum passthrough pertama.

**38Dh dan 38Fh.** Keduanya MSR PMU Intel dan tidak ada di Table A-1 AMD. Apakah P3 tetap `AUDIT_REQUIRED`? Di bawah isi FFh keduanya tetap exit.

**Mode x2APIC Windows di lab belum diketahui.** Mode ini menentukan apakah lalu lintas EOI/TPR/ICR menjadi exit MSR, yang kemungkinan biaya exit terbesar.

**`tools/compile-check.sh` tanpa `-std=c11`/`-Wpedantic`.** Celah ini sudah ada sebelumnya. File baru lulus kedua flag di dua script lain; perbaikannya sebaiknya perubahan terpisah.

## 9. Langkah 4 (desain B) — ruang alamat NPT lengkap (`src/vmm/svm/npt_space.{h,c}`)

Status 2026-12-17: **host-side saja.** Modul ini membangun, mengaudit dan mengikat NPT lengkap ke ledger dan capability. Keputusan rendezvous untuk seluruh LP (`lapisid_vmcb_check_launch`, §9.4) juga host-side. Belum ada pemanggil di loader. Tidak ada yang mengirim IPI, menunggu LP, mengeksekusi VMRUN atau melakukan flush TLB. Builder empat tabel P7b tetap ada untuk test lama dan tidak dipakai untuk launch desain B.

### 9.1 Model

- **Identitas.** Alamat fisik guest sama dengan alamat fisik sistem, karena guest adalah instalasi Windows yang sudah berjalan di platform ini.
- **Region.** Pemanggil memberikan daftar region yang menaik dan tidak bertumpang tindih (boleh bersebelahan). Base dan ukuran setiap region kelipatan 4 KiB. Setiap region punya satu set izin (READ wajib) dan satu indeks PAT 0..7. W+X hanya diterima dengan flag audit 1. Paling banyak 1024 region.
- **Halaman terlindungi.** Range terlindungi adalah range ledger. Setiap halaman di dalamnya tidak present, walaupun berada di dalam region. Halaman di luar semua region juga tidak present. Akses guest ke halaman tidak present menghasilkan #VMEXIT(NPF).
- **Lebar.** Region berakhir paling tinggi di 2^b. Nilai b adalah yang terkecil dari lebar efektif capability, lebar guest (Fn8000_0008_EAX[23:16], atau [7:0] bila nol) dan 48. Karena itu tidak ada leaf dengan C-bit 1 (§4, §7).
- **Immutable.** Tidak ada fungsi yang mengubah space yang sudah dibangun. Pool tabel dibagikan dalam urutan depth-first, sehingga pohon tabel ditentukan oleh region, range terlindungi dan pool saja. Pohon yang sama dapat dihitung ulang dan dibandingkan entri demi entri.

### 9.2 Encoding (AMD64 APM Vol. 2, 24593 rev. 3.46)

| Bagian | Isi | Sumber |
|---|---|---|
| Mode walk | Tabel nested memakai mode paging host saat VMRUN. Long mode empat level menerjemahkan GPA bit 47:0 | §15.25.3 |
| Entri tabel (PML4E, PDPE, PDE tanpa PS) | Alamat \| P \| R/W \| U/S \| A (27h). Bit 8:6 nol | Gambar 5-20 s.d. 5-22 |
| U/S di semua level | Setiap akses guest adalah akses user di level nested | §15.25.5, §15.25.8 |
| Leaf 2 MiB (PDE dengan PS) | Hanya bila satu blok 2 MiB yang selaras berada utuh dalam satu region dan tidak memuat halaman terlindungi. Bit 20:13 MBZ | §5.3.4, Gambar 5-29 |
| Leaf 4 KiB (PTE) | Selain itu, di bawah page table. Tidak ada leaf 1 GiB | §5.3.3, Gambar 5-23 |
| Izin leaf | P \| U/S \| A. R/W dan D hanya dengan izin tulis; NX (bit 63) tanpa izin eksekusi | §5.4.1, §15.25.8 |
| Tipe memori | PWT = bit 0, PCD = bit 1, PAT = bit 2 indeks PAT. Bit PAT di bit 7 (PTE) atau bit 12 (PDE 2 MiB). Indeks itu memilih entri PAT host | §5.4.1, §15.25.9 |
| A dan D | A di setiap entri dan D di setiap leaf writable diset lebih dulu. Prosesor sendiri men-set A/D pada entri nested (walk tabel guest selalu) dan tidak pernah membersihkannya. Karena keduanya sudah 1, prosesor tidak perlu menulis tabel, dan byte yang diaudit tetap byte yang dipakai setelah launch | §5.4.1, §15.25.5 |

Region dengan tipe MTRR yang berbeda harus dipisah di batas tipe itu. MTRR dengan tipe berbeda di dalam satu halaman besar membuat tipe memorinya tidak terdefinisi (§7.7.4). Leaf 2 MiB hanya dibuat di dalam satu region, dan region bersebelahan dengan atribut sama diterima untuk keperluan ini.

### 9.3 API dan semantik kegagalan

| Fungsi | Isi |
|---|---|
| `lapisid_npt_space_required_tables` | Jumlah tabel (root termasuk) yang dibutuhkan build. Tidak menulis apa pun selain output. `UNSUPPORTED` di atas 65536 tabel |
| `lapisid_npt_space_build` | Membangun ke pool pemanggil dan menulis deskripsi ke `*space` |
| `lapisid_npt_space_audit` | Menghitung ulang pohon dari region, range dan pool, lalu membandingkan setiap entri setiap tabel yang dipakai. Tabel cadangan harus nol, dan deskripsi diperiksa ulang |
| `lapisid_npt_space_lookup` | Menerjemahkan satu halaman level demi level untuk satu jenis akses, dan hanya mendekode format entri yang ditulis build. Dengan array pool yang sudah diaudit, lookup tidak pernah melaporkan akses yang tidak diberikan walker nested. Tetapi lookup lebih ketat dari walker. Hardware juga mengikuti entri dengan A 0, D yang berbeda dari R/W, bit G, AVL atau available yang diset, flag tabel lain, dan leaf 2 MiB dengan PS 0. Leaf seperti itu dibaca sebagai entri tabel, sehingga halaman pertama blok (RAM guest) dipakai sebagai page table. Penolakan lookup bukan bukti bahwa hardware menolak entri itu; hanya audit yang memutuskan |
| `lapisid_npt_space_check_binding` | Pemeriksaan ulang tepat sebelum publikasi: capability, audit space, audit ledger, SVM, kedua lebar, aturan lebar alamat, range sama dengan ledger dan pool tepat halaman tabel ledger |
| `lapisid_page_ledger_check_table_pool` | Pool sama tepat dengan halaman `TRANSLATION_TABLE` ledger (satu halaman per klaim, LP `UNKNOWN`) |
| `lapisid_vmcb_check_npt_ownership` | Padanan `check_ownership` untuk desain B: binding space, N_CR3 = root space, VMCB = `CONTROL_PAGE` LP itu, MSRPM dan IOPM = klaim bersama |
| `lapisid_vmcb_check_launch` | Keputusan rendezvous BSP sebelum VMRUN pertama untuk seluruh LP (§9.4 langkah 3). Setiap penolakan dicatat ke grup P7a (`lapisid_lp_group_fail`), sehingga seluruh LP di-rollback |
| `lapisid_svm_capability_check` | Aturan capability yang dulu statis di `vmcb.c`, kini diekspor tanpa perubahan logika |

Build memeriksa input dalam urutan ini, dan status kegagalan pertama yang dipakai:

1. Pointer NULL: `INVALID_ARGUMENT`.
2. Capability yang tidak mungkin keluar dari gate: `UNSUPPORTED`.
3. Ledger: status `lapisid_page_ledger_audit` bila tidak OK. `AUDIT_REQUIRED` bila bukan SVM, lebarnya bukan lebar efektif capability (DOC5-03), atau jumlah LP-nya bukan jumlah LP capability.
4. Region tidak valid: `INVALID_ARGUMENT`.
5. Pool, semuanya `INVALID_ARGUMENT`:
   - `pool_capacity` di luar 1..65536, diperiksa sebelum entri pool mana pun;
   - pointer tabel NULL, atau alamat fisik 0 di entri pertama (root, yaitu N_CR3, yang ditolak VMCB);
   - entri yang tidak menaik, tidak selaras atau di atas lebar;
   - tabel pool yang tumpang tindih dengan input atau `*space`, atau `*space` yang tumpang tindih dengan input.
6. Pool bukan tepat halaman tabel ledger: `AUDIT_REQUIRED`.
7. Pool terlalu kecil: `UNSUPPORTED`.

Semua pemeriksaan terjadi sebelum tulisan pertama. Bila build gagal, tidak ada tabel pool atau byte `*space` yang berubah.

### 9.4 Urutan publikasi (langkah 3 diimplementasikan host-side)

1. **BSP.** Gate kapabilitas seluruh LP dijalankan. Ledger diinisialisasi dengan lebar efektif dan jumlah LP capability, yang harus sama dengan jumlah LP grup. Build, `check_binding` dan karena itu `check_launch` menolak ledger dengan jumlah LP lain. Lalu pool, VMCB, MSRPM serta IOPM diklaim. Region dibentuk dari memory map UEFI, dipecah di batas MTRR, tanpa halaman local APIC (kewajiban INIT §3), dengan indeks PAT host per region. Lalu `required_tables`, build dan audit. Grup P7a diinisialisasi dengan `root_pa` sebagai root, dan kedua peta izin ditulis dan diperiksa (§8.5 langkah 1). *Pembentukan region dari peta MTRR, range sumber dan PAT host ada host-side (§13). Pengambilan MSR dan memory map, pemuatan PAT host dan pemanggilnya belum diimplementasikan.*
2. **Setiap LP.** `lapisid_vmcb_initialize_control` dengan N_CR3 = `root_pa` dan TLB_CONTROL = flush pertama capability (03h dengan FlushByAsid, selain itu 01h). Lalu `check_control` dan `check_npt_ownership` untuk LP itu. LP yang lolos dilaporkan dengan `lapisid_lp_group_mark_prepared(group, lp, vmcb_pa)`, dan LP yang gagal dengan `lapisid_lp_group_fail`. P7a tidak memakai operasi atomik, jadi laporan harus diserialisasi, misalnya setiap LP menulis slot miliknya dan BSP menerapkannya ke grup menurut urutan indeks. *Fungsi per LP ada. Serialisasinya ada host-side di §23: setiap LP menerbitkan slot 64 byte miliknya (`lapisid_svm_launch_publish`), dan BSP menerapkannya ke grup menurut urutan indeks (`lapisid_svm_launch_apply_prepared`). Pemanggilnya belum ada.*
3. **Rendezvous.** BSP menunggu semua LP dengan timeout. LP yang tidak melapor tetap `EMPTY`. Lalu BSP menjalankan `lapisid_vmcb_check_launch` sekali. Bila hasilnya `OK`, semua LP dilepas. Selain itu, grup sudah `ROLLBACK_REQUIRED` dan seluruh LP di-rollback dengan `lapisid_lp_group_rollback` tanpa VMRUN. *Keputusan ini diimplementasikan host-side, demikian juga keputusan penantian dan word release atau abort (§23: `wait`, `release`, `abort`). `StartupAllAPs`, poll dengan TSC dan nilai deadline belum (§23.3, OQ2).*
4. **VMRUN pertama** di setiap LP adalah VMRUN probe (§23): ia mengonsumsi flush itu dan berakhir dengan #VMEXIT VMMCALL. Tepat sebelumnya `lapisid_svm_launch_check_entry` memeriksa state host, VMCB dan byte probe LP itu, dan sesudahnya `check_exit` memeriksa exit-nya. BSP menandai semua LP aktif lewat `lapisid_svm_launch_commit` hanya bila setiap LP melaporkan exit probe yang tepat. Selain itu semua LP di-rollback sesudah melaporkan CLEANED. TLB_CONTROL 00h dan continuation Windows adalah milik P8. *Keputusannya diimplementasikan host-side (§23). VMRUN, CLGI, STGI dan prosedur LP belum (§23.10).*
5. **Setelah launch.** NPT tidak berubah dan tidak ada shootdown. Proteksi baru atau remap MMIO memerlukan teardown seluruh LP dan relaunch. Pool yang sedang dipublikasikan tidak dibangun ulang sebelum semua LP keluar dari guest secara permanen.

`lapisid_vmcb_check_launch` memeriksa dalam urutan ini, dan status kegagalan pertama yang dipakai:

1. `group` NULL: `INVALID_ARGUMENT`, tanpa tulisan apa pun.
2. Argumen lain NULL, termasuk bukti platform dan setiap pointer di dalamnya (§15), atau jumlah LP bukan jumlah grup atau di luar 1..4096: `INVALID_ARGUMENT`.
3. Capability yang tidak mungkin keluar dari gate: `UNSUPPORTED`.
4. Grup bukan SVM, tidak lagi `PREPARING`, tanpa `states` atau policy, atau root-nya bukan root space: `AUDIT_REQUIRED`.
5. Per LP menurut urutan indeks: belum melapor (`EMPTY`) memberi `NOT_INITIALIZED`. Fase lain, misalnya LP yang ditandai aktif sebelum rendezvous, atau record yang bukan miliknya (indeks, backend, policy, root, halaman kontrol = `layouts[i].vmcb_pa`) memberi `AUDIT_REQUIRED`. Lalu penghitung grup harus menyatakan semua LP prepared dan tidak ada yang aktif (`AUDIT_REQUIRED`).
6. `lapisid_npt_space_check_binding` sekali untuk seluruh grup (statusnya dikembalikan). Binding ini juga mewajibkan jumlah LP ledger sama dengan jumlah LP capability. Lalu ledger harus melayani tepat jumlah LP grup (`AUDIT_REQUIRED`). Karena itu grup meluncurkan tepat LP yang diperiksa gate.
7. Gate dijalankan ulang atas profil dan capture SVM dari bukti platform (`lapisid_svm_capability_evaluate`; status dan LP dari report gate). Capability hasilnya harus sama dengan capability argumen di setiap field (`AUDIT_REQUIRED`, tanpa LP). Langkah 7 sampai 9 ditambahkan di §15.
8. Capture yang sama dicocokkan dengan daftar LP MP services dan MADT (`lapisid_svm_firmware_lp_match`, GATE4-01 (a); status dan LP dari report-nya; §15).
9. Peta MTRR dibangun di sini dari capability, SYSCFG capture SVM yang sama dan capture MTRR dari bukti (`lapisid_mtrr_map_build`; status dan LP dari report-nya; §15).
10. `lapisid_npt_regions_check` atas region space, dengan capability, peta itu dan PAT host yang akan dimuat setiap LP (statusnya dikembalikan). PA0 PAT host harus WB, dan potongan WC harus punya entri WC. Tidak ada region yang boleh memuat byte halaman APIC, melintasi dua tipe MTRR, atau memakai indeks PAT selain menurut §13.3. Dengan begitu tabel yang dipublikasikan setiap LP adalah tabel yang sudah diperiksa terhadap tipe memori platform dan PAT yang akan dipegang LP (§14).
11. Peta mencatat mode x2APIC, yaitu APIC_BASE.EXTD yang sama di setiap LP (`UNSUPPORTED` bila tidak; keputusan 2 di §14.1).
12. Per LP menurut urutan indeks: pointer VMCB yang sama dengan pointer LP yang lebih rendah memberi `INVALID_ARGUMENT`. Lalu `lapisid_vmcb_check_control` (statusnya dikembalikan; pointer NULL memberi `INVALID_ARGUMENT`). Lalu N_CR3 layout = root space, TLB_CONTROL VMCB tepat `npt_change_tlb_control`, serta klaim VMCB, MSRPM dan IOPM seperti di `check_npt_ownership` (`AUDIT_REQUIRED`).

Setiap kegagalan dengan grup tidak NULL dicatat ke grup terhadap LP pertama yang gagal, atau `LAPISID_LP_INDEX_UNKNOWN` bila tidak ada satu LP yang bersalah. Grup yang sudah gagal mempertahankan kegagalan pertamanya. Selain catatan itu, tidak ada yang ditulis. Ledger hanya menerima satu klaim MSRPM dan satu klaim IOPM, sehingga semua LP yang lolos memakai peta yang sama tanpa pemeriksaan kesamaan tersendiri. Isi kedua peta tidak dibaca di sini: peta diperiksa sekali oleh BSP sebelum AP dimulai dan tidak ditulis lagi (§8.5).

### 9.5 Kewajiban runtime yang tidak dapat diperiksa host-side

- EFER.NXE host = 1 di setiap LP pada setiap VMRUN. Tanpanya bit 63 adalah bit reserved, atau semua mapping nested executable (§5.4.1, §15.25.8).
- CR4.LA57 host = 0 saat VMRUN, sehingga walk nested empat level.
- MSR PAT host memuat tipe yang diasumsikan indeks PAT region (§15.25.9), dan entri 0 (PA0) bertipe WB. N_CR3 dan setiap entri tabel memakai PWT = PCD = 0 tanpa bit PAT, sehingga walker membaca setiap tabel pool dengan tipe PA0 (§5.4.1). Builder menulis lewat mapping WB. Dengan tipe lain yang tidak melihat cache, misalnya WC, walker dapat membaca byte yang lebih lama dari tulisan builder. Bila PA0 = WB tidak dapat dijamin, pool di-write-back dari cache (CLFLUSH atau WBINVD) setelah build dan sebelum LP dilepas ke VMRUN.
- RAM guest yang dapat memuat page table guest harus writable, karena walk tabel guest adalah tulisan user di level nested (§15.25.5).
- Semua halaman LapisID, termasuk tabel ini dan daftar region, berada di range ledger, dan range itu tidak ada di memory map yang diberikan ke Windows.
- Pool ditulis dan dibaca lewat mapping WB dengan C-bit 0 dan VA = PA. Tidak ada perangkat yang menulisnya lewat DMA (IOMMU adalah tahap tersendiri).
- `vmcbs[i]` yang diperiksa `lapisid_vmcb_check_launch` adalah halaman di `layouts[i].vmcb_pa` (VA = PA), yaitu VMCB yang benar-benar dijalankan LP i. Pointer ganda ditolak, tetapi kecocokan VA dengan PA tidak dapat diperiksa host-side.
- Laporan LP ke grup P7a diserialisasi, dan antara `check_launch` yang `OK` dan VMRUN pertama setiap LP tidak ada yang menulis VMCB, ledger, space atau tabel. Semua LP menunggu di rendezvous. Serialisasi dan penantian itu adalah protokol §23, dengan kewajiban runtime di §23.6. `check_entry` memeriksa ulang VMCB dan state host setiap LP tepat sebelum VMRUN probe, tetapi tidak mengaudit ulang ledger, space atau tabel.

### 9.6 Bukti

- **Test.** Tujuh fungsi test baru di `tests/unit/test_native.c`: build, lookup, audit, inputs, widths, range_edges dan binding. Jumlah `REQUIRE` naik dari 1287 ke 1730, dan fungsi test dari 39 ke 46. Platform test sintetis memakai 15 region yang membutuhkan tepat 16 tabel. Region itu mencakup semua bentuk leaf dan kedelapan indeks PAT. Isinya antara lain blok 2 MiB yang dipecah oleh range terlindungi, oleh batas MTRR dan oleh dua indeks PAT, 2 GiB leaf 2 MiB di 512 GiB, serta 2 MiB terakhir di bawah 2^48.
  - Setiap entri setiap tabel dibandingkan dengan nilai yang ditulis tangan dari daftar region, bukan dihitung ulang dengan cara builder.
  - Lookup dibandingkan dengan oracle yang hanya memakai daftar region dan range. Yang diperiksa: setiap halaman di sekitar setiap pemecahan dan tepi region, halaman pertama dan terakhir setiap blok 2 MiB di 2 GiB pertama, dan halaman pertama dan terakhir setiap GiB di bawah 2^48.
  - Setiap perubahan satu bit pada leaf 4 KiB, leaf 2 MiB, entri tabel dan slot kosong halaman root ditolak audit. Hasil lookup untuk setiap bit juga dipaku. Karena lookup hanya menerima format entri build, hasil itu tidak menunjukkan perubahan mana yang diikuti hardware (§9.3): walker juga mengikuti antara lain A 0, bit G/AVL/available, dan leaf 2 MiB dengan PS 0. Leaf lengkap yang memetakan halaman root atau VMCB lolos lookup tetapi ditolak audit.
  - Ada test untuk retarget ke tabel lain, ke tabel cadangan (juga berisi leaf) dan ke halaman tanpa klaim, serta untuk leaf 1 GiB, tabel cadangan yang tidak nol, region, pool atau deskripsi yang berubah setelah build, dan setiap aturan input dengan pemeriksaan tanpa tulisan.
  - Lebar diuji dengan lebar guest 40, dengan SME (lebar efektif 43) dan dengan lebar efektif dan guest 52, yang tetap dipetakan sampai 2^48. Ledger 48 bit ditolak dengan capability 43 bit, dan sebaliknya. Leaf dengan bit 47 atau C-bit (bit 51) tidak terdekode.
  - Range yang berakhir dan dimulai tepat di batas 2 MiB juga diuji.
  - Satu layout VMCB per LP diterima hanya untuk LP itu.
- **Mutasi.** Ada 85 mutan: 69 pada `npt_space.c`, 5 pada `check_table_pool`, 7 pada `check_npt_ownership` dan 4 pada `capability_is_usable`/`lapisid_svm_capability_check`. Sebanyak 83 mati dan 2 ekuivalen, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0:
  - pemeriksaan urutan PA di build, karena `check_table_pool` memeriksanya lagi dengan status yang sama;
  - pemeriksaan ulang setelah walk build, yang tidak dapat dicapai karena walk build mengklasifikasi persis seperti walk hitung. Pemeriksaan itu dipertahankan sebagai pertahanan.
- **Test keputusan launch.** `test_vmcb_check_launch` memakai dua LP fixture NPT. Setiap LP menjalankan langkah 2 sendiri, lalu dilaporkan ke grup P7a. Jumlah `REQUIRE` naik dari 1730 ke 1910, dan fungsi test dari 46 ke 47.
  - Hasil `OK` tidak menulis apa pun. Byte VMCB 05Ch dan 0B0h..0B7h dibandingkan dengan nilai literal (03h, atau 01h tanpa FlushByAsid, dan root 0800_0000h). Sesudahnya kedua LP dapat ditandai aktif.
  - Setiap langkah urutan §9.4 punya kasus gagal dengan status dan LP yang tepat. Yang dibandingkan: catatan kegagalan grup, dan tidak ada tulisan ke VMCB, record LP, ledger, record ledger, space atau tabel. Lalu `mark_active` ditolak untuk kedua LP, dan rollback melepas tepat LP yang melapor dengan indeks tertinggi lebih dulu.
  - Kasusnya mencakup batas 4096 LP, grup yang sudah aktif, sudah gagal atau sudah di-rollback, LP yang ditandai aktif sebelum rendezvous, setiap field record LP, pointer VMCB ganda, TLB_CONTROL 00h/01h/07h, flush yang benar untuk capability lain, klaim yang salah, dan dua LP yang gagal bersama (yang dilaporkan LP terendah).
- **Mutasi keputusan launch.** Ada 47 mutan: 8 pada `check_npt_ownership` yang direfaktor dan helper klaimnya, serta 39 pada `check_launch`. Semuanya mati, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Empat mati karena akses NULL, karena pemeriksaan yang dihapus adalah satu-satunya penjaga sebelum dereferensi yang dijalankan test: grup NULL, array VMCB NULL, `states` NULL, dan pointer VMCB NULL tanpa `check_control`.
  - Saat merencanakan mutan ditemukan dua celah test, yang ditutup sebelum run: grup rusak dengan jumlah LP 0, dan capability yang dinilai sebelum grup (UNSUPPORTED juga untuk grup VMX).
  - Run pertama menemukan satu mutan ekuivalen: pemeriksaan NULL VMCB yang eksplisit, karena `check_control` sudah menolak NULL dengan status dan LP yang sama. Pemeriksaan itu dihapus.
  - Satu snippet mutan juga cocok di `check_ownership` P7b, sehingga mutannya tidak jalan. Snippet itu diperbaiki dan mutannya mati di run berikutnya.
- **Test perbaikan review komit 35ebc88.** Review adversarial atas ruang alamat NPT memberi 17 temuan terkonfirmasi. Menurut severity verifikator, satu sedang, lima belas rendah dan satu info. Jumlah `REQUIRE` naik dari 2017 ke 2106, dan fungsi test tetap 48. Fixture NPT kini memakai capability 2 LP, sama dengan ledger dan grup P7a-nya. Kasus baru:
  - **Root di PA 0.** Build menolak pool yang dimulai di PA 0, walaupun ledger melindungi dan mengklaim halaman itu. Pool yang sama satu halaman lebih tinggi dibangun dan diikat. Audit dan lookup menolak deskripsi dengan root 0 (`INVALID_ARGUMENT`).
  - **Jumlah LP.** Ledger dengan jumlah LP selain jumlah LP capability ditolak build, `check_binding` dan `check_launch` (`AUDIT_REQUIRED`).
  - **Basis range.** Ledger yang range B-nya berukuran sama tetapi berada di 0C00_0000h, di dalam region yang dipetakan, ditolak `check_binding` dan `check_npt_ownership`. Lookup alamat itu tetap writable.
  - **Tumpang tindih yang tidak dimulai di byte pertama tabel.** Input dan `*space` di tengah tabel pool ditolak, begitu pula region, entri pool dan record ledger yang mencapai tabel pool hanya lewat panjangnya. Pool yang sama dibangun setelah input dipindahkan.
  - **Leaf 1 GiB.** D sama dengan R/W, sehingga PS adalah satu-satunya alasan penolakan; PS di PML4 juga diuji.
  - **Pemeriksaan ulang milik audit sendiri.** Pointer tabel yang tidak selaras, pointer tabel atau PA yang urutannya tertukar, dan range tambahan yang tidak selaras, kosong, di atau di atas 2^48, tumpang tindih, atau hanya berisi basis.
  - **Tabel cadangan.** Entri tidak nol di tabel cadangan pertama, kedua, kelima dan terakhir, pada entri pertama, tengah dan terakhir.
  - **Batas tepat.** Region 65405 GiB membutuhkan tepat 65536 tabel, dan satu GiB lagi ditolak. Kapasitas pool 65536 lolos pemeriksaan bentuk build dan audit; keduanya lalu menolak dengan `AUDIT_REQUIRED`, bukan `INVALID_ARGUMENT`. Enam belas range diterima audit.
  - **Lebar.** Lebar efektif dan guest 52 tetap dipetakan sampai 2^48. Leaf di atas 2^40 tidak terdekode pada space dengan lebar guest 40.
  - **Urutan penolakan.** Layout yang ditolak `initialize_control` memberi `INVALID_ARGUMENT` sebelum binding yang gagal diperiksa, dan dalam binding audit space mendahului audit ledger.
- **Mutasi perbaikan review.** Alatnya `lapisid-work/round17/mutation/run_mutants_r35.py`, di luar repo. Ada 33 mutan baru, dan semuanya mati dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0.
  - Satu mutan mati karena access violation, bukan `REQUIRE`. Bila array pool dalam pemeriksaan overlap dianggap kurang satu entri, build menulis tabel root di atas entri pool terakhir, lalu memakai pointer yang tertimpa.
  - Set lama dijalankan ulang di kedua compiler. Set keputusan launch (47 mutan) dan set pencocokan LP firmware (70 mutan) semuanya mati.
  - Di set dasar, empat mutan (M39, M40, M42, M43) diarahkan ulang ke teks kondisi yang kini memuat aturan jumlah LP. Empat lain (V01–V03, V06) dipensiunkan: teksnya hilang saat `vmcb.c` direfaktor untuk keputusan launch, dan set launch sudah memutasi pemeriksaan yang sama. Dari 81 mutan, 79 mati dan 2 tetap ekuivalen seperti sebelumnya.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 9.7 Risiko terbuka

- **Runtime belum ada.** Keputusan launch dan protokol rendezvous sudah ada host-side (`lapisid_vmcb_check_launch`, §23), termasuk serialisasi laporan LP ke grup. Yang belum: VMRUN, `StartupAllAPs`, poll dengan TSC dan deadline, pengambilan memory map UEFI dan MTRR, maupun penulisan N_CR3 ke VMCB yang dijalankan (§23.10).
- **Keputusan launch membaca VMCB lewat pointer pemanggil.** Pointer ganda ditolak, tetapi bahwa `vmcbs[i]` adalah halaman di `layouts[i].vmcb_pa` (VA = PA) adalah kewajiban runtime (§9.5). Isi MSRPM/IOPM tidak diperiksa ulang di rendezvous (§8.5 langkah 1). Host save area (VM_HSAVE_PA) per LP kini diperiksa `check_entry`: bukan nol, selaras 4 KiB, di bawah lebar efektif, tidak dipetakan READ oleh NPT, dan bukan N_CR3, halaman pool, atau VMCB, MSRPM atau IOPM LP itu (§23.5). Klaim HOST_STATE-nya belum (OQ8).
- **Kewajiban §9.5 sebagian diperiksa kode.** `check_launch` memeriksa PAT host yang diberikan, termasuk PA0 = WB (§13). `lapisid_svm_launch_check_entry` membandingkan EFER.SVME dan NXE, CR4.LA57 dan MSR PAT yang dibaca runtime dengan nilai itu tepat sebelum VMRUN probe (§23.5). A/D di RAM tabel guest belum diperiksa.
- **Ukuran.** Pool paling banyak 65536 tabel (256 MiB). Memetakan seluruh 2^48 dengan leaf 2 MiB membutuhkan 262.657 tabel tanpa range terlindungi (setiap range yang memecah blok 2 MiB menambah page table) dan ditolak, jadi region harus terbatas pada RAM dan MMIO yang ada. Leaf 1 GiB tidak dipakai; dampaknya pada TLB diukur nanti.
- **Lookup bukan model hardware.** Lookup hanya mendekode format entri build (§9.3). Bukti tentang entri mana yang diikuti hardware memerlukan walker model APM tersendiri; keputusan isolasi tetap ada di audit, yang membandingkan setiap entri.
- **Entri tabel non-leaf** selalu R/W dan tanpa NX, sehingga izin ditentukan oleh leaf.
- **Lookup memercayai array pool** sebagai sudah diaudit. Pemeriksaan pool ada di audit dan `check_binding`.
- **`check_ownership` P7b** tetap tanpa capability (§7). Jalur itu tidak dipakai untuk launch desain B.

## 10. GATE4-01 (a) — pencocokan capture dengan daftar LP firmware (`src/vmm/svm/firmware_lp_match.{h,c}`)

Status 2026-12-17: **host-side saja.** `lapisid_svm_firmware_lp_match` adalah fungsi murni. Ia membandingkan capture yang sudah diterima gate dengan dua daftar LP milik firmware. Belum ada platform layer yang menyalin daftar itu di UEFI, dan belum ada pemanggil di loader. Parser MADT host-side ada di §11. Topologi profil v2 (GATE4-01 (b)) diikat gate dan ditandatangani bundle v2 sejak 2026-12-17 (§12).

### 10.1 Celah yang ditutup

Gate (§2) hanya melihat apa yang dilaporkan LP yang di-capture. Ada dua celah yang tidak terlihat dari CPUID (§7):

- satu package utuh tidak di-capture;
- ApicIdSize lebih besar dari hardware, sehingga dua package yang masing-masing kehilangan LP tampak sebagai satu package utuh.

Kedua kasus itu ada di test. Aturan himpunan LP gate meloloskannya. Sejak profil v2 (§12), gate menolaknya bila profil menyatakan topologi platform sebenarnya. Bila profil dibuat dari capture yang sama salahnya, gate lolos, dan pencocokan menolaknya selama salah satu daftar firmware menyebut prosesor yang hilang (§10.4). Test memaku kedua jalur.

Daftar firmware dapat menutup celah itu:

- **MP services** (`EFI_MP_SERVICES_PROTOCOL`) mendaftar LP yang ditemukan firmware. Capture per LP dijalankan lewat daftar ini, dan entri i adalah ProcessorNumber i.
- **MADT** mendaftar prosesor yang akan diberitahukan ke OS. Prosesor yang enabled di MADT tetapi tidak di-capture akan dinyalakan Windows di luar LapisID.

### 10.2 Sumber

Situs UEFI Forum menolak unduhan otomatis spesifikasi PI dan ACPI (HTTP 403 pada 2026-12-17 untuk halaman HTML ACPI 6.5, PDF PI 1.8 dan PDF ACPI 6.5). Pemblokiran itu tidak diakali. Definisi diambil dari implementasi referensi kedua spesifikasi, dipaku per commit:

| Sumber | Yang dipakai |
|---|---|
| EDK2 `MdePkg/Include/Protocol/MpService.h` @ `6f73fbea` | `EFI_PROCESSOR_INFORMATION`: ProcessorId (UINT64); StatusFlag bit 0 BSP, bit 1 enabled, bit 2 healthy, "Bits 3..31 are reserved and must be 0"; BSP tidak pernah disabled; `Location.Package` adalah nomor package fisik nol-based |
| EDK2 `UefiCpuPkg/Library/MpInitLib/MpLib.c` @ `48a80b65` | ProcessorId diisi APIC ID utuh, tidak hanya 8 bit seperti teks lama di header. `GetProcessorInfo` hanya boleh dipanggil BSP, dan menurunkan Location dari APIC ID lewat `GetProcessorLocationByApicId` (baris berikut) |
| EDK2 `UefiCpuPkg/Library/BaseXApicX2ApicLib/BaseXApicX2ApicLib.c` @ `e49e1842` | `GetProcessorLocationByApicId` menjalankan CPUID di pemanggilnya, yaitu BSP. Bila Fn0000_0001_EDX[HTT] 0, Package 0 untuk setiap ID. Bila tidak, ID digeser sebesar shift level leaf 0Bh selama leaf itu melaporkan LP; hanya tanpa leaf itu ada fallback AMD ke Fn8000_0008_ECX ApicIdCoreIdSize dan Fn8000_001E |
| Linux `arch/x86/kernel/acpi/boot.c` @ `3cfe889f` | Arti Online Capable dipakai hanya bila revisi FADT 6.3 atau lebih baru ("ACPI 6.3 and newer support the online capable bit"). Struktur tipe 9 dengan ID di bawah FFh dilewati bila ada struktur tipe 0 (mengutip ACPI 6.5) |
| EDK2 `MdePkg/Include/IndustryStandard/Acpi65.h` @ `ac8655e8` | MADT tipe 0, Processor Local APIC (8 byte, ApicId 8 bit), dan tipe 9, Processor Local x2APIC (16 byte, X2ApicId 32 bit). Flags bit 0 Enabled, bit 1 Online Capable, bit lain "reserved and must be 0" |
| ACPICA `source/include/actbl2.h` @ `a918446f` | Enabled: "Processor is usable if set". Online Capable: "System HW supports enabling processor at runtime" |

Ini bukan teks spesifikasi. Pemilik dapat mencocokkannya dengan salinan spesifikasi. Aturan yang hanya ada di prosa spesifikasi tidak dipakai, misalnya apakah Online Capable menjadi reserved bila Enabled diset. Struktur yang enabled dengan Online Capable 1 diterima sebagai satu prosesor yang dapat dipakai, dan prosesor itu memang wajib di-capture. Online Capable baru berarti sejak ACPI 6.3. Pada tabel yang lebih lama bit 1 reserved, sehingga bit 1 yang 0 tidak membuktikan bahwa prosesor itu tidak dapat di-hot-add (§10.7).

### 10.3 Aturan dan urutan

Pemanggil memberi capture yang diterima gate (dengan jumlah yang sama), salinan setiap `EFI_PROCESSOR_INFORMATION` (ProcessorId, StatusFlag, Location.Package), dan setiap struktur tipe 0 dan 9 dari MADT dalam urutan tabel (tipe, APIC ID, Flags). Kegagalan pertama menentukan status dan laporan.

| Langkah | Aturan | Alasan laporan | Status |
|---|---|---|---|
| 1 | Array NULL; jumlah LP 0 atau di atas 4096; jumlah MP di atas 4096; struktur MADT di atas 8192 | `INVALID_ARGUMENT` | `INVALID_ARGUMENT` |
| 2 | Tidak ada dua capture dengan x2APIC ID yang sama (gate sudah menolaknya; diperiksa lagi karena semua aturan berikutnya bergantung padanya) | `CAPTURE_REPEATED` (LP pertama, menaik, yang mengulang ID LP sebelumnya) | `AUDIT_REQUIRED` |
| 3a | Untuk setiap entri MP, menaik, StatusFlag-nya: nilai yang didefinisikan `MpService.h` (tidak ada bit di atas bit 2, dan bit BSP tidak tanpa Enabled); enabled; healthy. Langkah ini mendahului jumlah: prosesor disabled tidak punya capture, karena MP services tidak menjalankan kode di sana | `MP_STATUS_INVALID`, `MP_DISABLED`, `MP_UNHEALTHY` (menyebut entri, tanpa LP) | `MP_STATUS_INVALID` `AUDIT_REQUIRED`; disabled dan unhealthy `UNSUPPORTED` |
| 3b | Jumlah entri MP sama dengan jumlah LP | `MP_COUNT` | `AUDIT_REQUIRED` |
| 3c | Per entri, menaik: ProcessorId (64 bit) sama dengan x2APIC ID capture i; bukan BSP kedua | `MP_ID_MISMATCH`, `MP_BSP` (LP i, entri i) | `AUDIT_REQUIRED` |
| 3d | Tepat satu BSP | `MP_BSP` (tanpa indeks) | `AUDIT_REQUIRED` |
| 4 | Dua LP berada di package firmware yang sama tepat bila x2APIC ID mereka di atas ApicIdSize bit bawah sama. Yang dibandingkan pengelompokannya, bukan nomor package. ApicIdSize 0 menjadikan setiap LP package sendiri, sama seperti gate | `PACKAGE_MISMATCH` (LP pertama, menaik, yang satu package dengan LP sebelumnya menurut satu pengelompokan tetapi tidak menurut yang lain) | `AUDIT_REQUIRED` |
| 5a | Per struktur MADT, urutan tabel: tipe 0 dengan APIC ID ≤ FFh atau tipe 9, dan tidak ada bit Flags di atas bit 1, juga untuk struktur yang tidak enabled | `MADT_RECORD_INVALID` | `AUDIT_REQUIRED` |
| 5b | Enabled 0 dengan Online Capable 1 ditolak: hardware dapat menyalakan prosesor itu setelah launch, di luar LapisID. Enabled 0 dengan Online Capable 0 dilewati, karena prosesor itu tidak dapat dipakai dan, pada tabel ACPI 6.3 ke atas, tidak dapat dinyalakan (§10.2) | `MADT_ONLINE_CAPABLE` | `UNSUPPORTED` |
| 5c | Enabled 1: APIC ID adalah x2APIC ID yang di-capture, dan belum disebut struktur enabled sebelumnya | `MADT_UNKNOWN`, `MADT_REPEATED` (menyebut LP-nya) | `AUDIT_REQUIRED` |
| 5d | Setiap LP yang di-capture, menaik, disebut struktur enabled | `MADT_MISSING` (tanpa indeks struktur) | `AUDIT_REQUIRED` |

`UNSUPPORTED` berarti platform punya LP yang tidak dapat divirtualisasi LapisID saat launch. Entri yang dinonaktifkan setelah capture-nya (`EnableDisableAP`, atau `SwitchBSP` tanpa `EnableOldBSP`) ditolak dengan cara yang sama. `AUDIT_REQUIRED` berarti capture dan daftar firmware tidak cocok, atau daftar memuat nilai yang tidak terdefinisi. `report` boleh NULL. Bila tidak NULL, `report` ditulis pada setiap return, kecuali bila tumpang tindih dengan array input (dihitung per entri utuh, juga melewati batas di atas). Dalam hal itu hasilnya `INVALID_ARGUMENT` tanpa tulisan. Tidak ada yang lain yang ditulis.

### 10.4 Yang dibuktikan dan yang tidak

`OK` berarti prosesor enabled di MADT tepat sama dengan LP yang di-capture, masing-masing disebut sekali. MP services juga mendaftar LP yang sama dalam urutan capture, semuanya enabled dan healthy dengan satu BSP, dan firmware mengelompokkan package sama seperti gate.

Yang tidak dibuktikan:

- **Prosesor yang dihilangkan kedua daftar sekaligus.** Test memaku bahwa dua daftar yang sama-sama setuju dengan capture yang salah tetap lolos. Pencocokan memeriksa capture terhadap firmware, bukan kejujuran firmware.
- **Bukti independen untuk ApicIdSize.** Pada firmware turunan EDK2, `Location.Package` dihitung BSP dari CPUID-nya sendiri (§10.2): dari shift level leaf 0Bh, dari Fn8000_0008_ECX ApicIdCoreIdSize hanya bila leaf 0Bh tidak ada, dan Package 0 untuk semua LP bila HTT 0. Itu bukan field yang dibaca gate dan langkah 4 (Fn8000_0008_ECX[15:12] LP 0), tetapi keduanya berasal dari CPU yang sama dan dibaca di firmware yang sama. Langkah 4 karena itu cek konsistensi, bukan bukti independen. Untuk lab (satu package, ID 0..0Fh) kedua cara mengelompokkan 16 LP bersama. Dengan HTT 0 dan lebih dari satu LP, EDK2 memberi Package 0 untuk semua LP, dan langkah 4 menolaknya (`PACKAGE_MISMATCH`, dipaku test). ApicIdSize dan jumlah LP terikat ke profil di gate sejak profil v2 (§12), bukan di fungsi ini.
- **Hot-add pada tabel sebelum ACPI 6.3.** Struktur dengan Enabled 0 dan bit 1 0 dilewati. Pada tabel ACPI 6.3 ke atas prosesor itu memang tidak dapat dinyalakan. Pada tabel yang lebih lama bit 1 reserved, sehingga kemampuan hot-add tidak terlihat. Prosesor yang kelak ditambahkan lewat namespace ACPI juga tidak terlihat di MADT. Keduanya hanya ditahan aturan INIT/SIPI runtime (§10.5).
- **Kebenaran salinan.** Platform layer yang membaca MP services dan menemukan MADT belum ada. Parser MADT ada (§11), tetapi belum ada pemanggil yang memberinya tabel firmware.

### 10.5 Kewajiban platform layer dan runtime

- Panggil `GetNumberOfProcessors` dan pakai `NumberOfProcessors`, yang juga menghitung prosesor disabled. Lalu, dari BSP dan sebelum capture, panggil `GetProcessorInfo` untuk setiap nomor 0..N−1. Entri i adalah ProcessorNumber i, dan capture i diambil di prosesor itu. Prosesor disabled tidak dapat di-capture (`StartupThisAP` mengembalikan `EFI_INVALID_PARAMETER` untuk AP disabled, `MpService.h` §10.2), sehingga platform layer boleh berhenti di situ dengan `UNSUPPORTED`. Fungsi ini sendiri menolak entri disabled apa pun capture-nya.
- Catat revisi FADT bersama salinan MADT. Arti Online Capable bergantung padanya (§10.2, §10.4), walaupun fungsi ini belum menerimanya.
- Ambil RSDP dari entri `EFI_ACPI_20_TABLE_GUID` di configuration table UEFI. Salin RSDP, XSDT dan setiap tabel yang dinamai XSDT dalam satu snapshot (§21.6), lalu parse MADT dari salinan itu dengan `lapisid_madt_parse` (§11). Launch memeriksa snapshot itu dan mengikat daftar prosesor ke MADT-nya (§21). Parser menolak:
  - checksum dan panjang header tabel yang salah;
  - struktur yang panjangnya bukan panjang tipenya, panjang di bawah 2, atau struktur yang melewati akhir tabel;
  - tipe yang tidak dimodelkan, termasuk Local SAPIC (07h), GICC (0Bh) dan tipe prosesor atau interrupt controller arsitektur lain;
  - Multiprocessor Wakeup (10h).
  Struktur tipe 0 dan 9 diteruskan ke fungsi ini dalam urutan tabel, dengan ID dan Flags apa adanya.
- Panggil fungsi ini setelah gate `OK` dengan array capture yang sama, sebelum persiapan VMCB. Sejak §15 launch sendiri menjalankannya di langkah 8, dan sejak §21 sesudah pemeriksaan snapshot ACPI dan pengikatan MADT.
- **Runtime.** Daftar firmware hanya membuktikan keadaan saat launch. Tulisan ICR guest berisi INIT atau STARTUP tidak boleh mencapai APIC fisik, apa pun destination mode-nya (fisik atau logical), tujuannya (satu APIC ID, himpunan logical, FFh atau FFFF_FFFFh) maupun shorthand-nya (APM Vol. 2 Table 16-4; `vmcb.h`, kewajiban INIT). Pada mode x2APIC, tujuan logical adalah satu cluster berisi hingga 16 ID, dicocokkan lewat LDR yang diturunkan hardware dari x2APIC ID setiap prosesor, termasuk yang tidak di-capture. Satu-satunya INIT yang dikirim runtime adalah INIT miliknya sendiri, dalam mode fisik dan tanpa shorthand, ke ID LP yang di-capture; dengan cara itu LP tersebut menerima INIT guest sebagai #VMEXIT(INIT). IPI NMI dan SMI dari guest, yang juga mengakhiri HLT, juga tidak pernah mencapai ID di luar himpunan capture, dan tidak dikirim dalam bentuk broadcast, logical atau shorthand. Tanpa aturan ini, prosesor yang dihilangkan kedua daftar tetapi ada secara fisik dan sedang diparkir akan berjalan native, di luar LapisID.

### 10.6 Bukti

- **Test.** `test_svm_firmware_lp_match` dan helper `fw_match_overlaps` memakai daftar sintetis. Komentar fixture dan §10.4 menjelaskan kapan bentuknya sama dengan EDK2. Jumlah `REQUIRE` naik dari 1910 ke 2017, dan fungsi test dari 47 ke 48. Tindak lanjut review menambah kasus (§10.8). Yang diuji:
  - Kasus lolos: model lab (16 LP, ApicIdSize 4) dengan 16 struktur prosesor absen; BSP bukan ProcessorNumber 0; Enabled bersama Online Capable; dua package yang di-capture berselang-seling dengan nomor package firmware 3 dan 1; satu LP per package (ApicIdSize 0); 144 LP dengan ApicIdSize 8; serta 4096 LP dengan 8192 struktur.
  - Setiap langkah §10.3 punya kasus gagal dengan status, alasan, indeks LP dan indeks entri yang tepat, dengan dan tanpa `report`, dan tanpa tulisan ke input. Urutan antar-langkah dan di dalam satu entri MP juga diuji.
  - Kasus GATE4-01. Sejak §12, gate menolak keduanya (`TOPOLOGY_MISMATCH`) dengan profil platform sebenarnya. Dengan profil yang dibuat dari capture itu, gate lolos dan pencocokan menolak:
    - satu package dari dua (`MP_COUNT`, lalu `MADT_UNKNOWN` untuk ID 10h);
    - ApicIdSize 5 yang menggabungkan ID 0..7 dan 10h..17h (`MP_COUNT`, `PACKAGE_MISMATCH` dengan package hardware, lalu `MADT_UNKNOWN` untuk ID 8).
  - `report` yang tumpang tindih dengan setiap input, juga melewati batas, ditolak tanpa tulisan. `report` yang berakhir tepat di awal MADT, yang terletak tepat setelah struktur terakhir, atau yang menimpa MADT kosong dianggap tidak tumpang tindih.
- **Mutasi.** Ada 70 mutan pada `firmware_lp_match.c`. Semuanya mati, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Satu di antaranya mati karena akses NULL, karena pemeriksaan capture NULL adalah satu-satunya penjaga sebelum dereferensi.
  - Saat merencanakan mutan ditemukan empat celah test, yang ditutup sebelum run: capture LP 1 yang mengulang LP 0, selisih package di LP 1, ApicIdSize 8 (agar mask 3 bit terdeteksi), dan MADT kosong dengan `report` di atas byte-nya.
  - Pemeriksaan `size == 0` di helper overlap dihapus. Pemeriksaan itu tidak pernah benar, karena satu-satunya pemanggil memberi `sizeof`.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 10.7 Risiko terbuka

- **Firmware nyata belum dibaca.** MADT dan daftar MP mesin lab belum pernah dibaca. Struktur enabled kedua untuk satu APIC ID (misalnya tipe 0 dan tipe 9 sekaligus) ditolak sebagai `AUDIT_REQUIRED`. Duplikat yang tidak enabled dilewati, dan duplikat yang hanya Online Capable ditolak sebagai `UNSUPPORTED`. Bit 1 pada struktur yang tidak enabled ditolak sebagai `UNSUPPORTED`, apa pun revisi ACPI firmware. Bila firmware lab melakukan salah satunya, launch ditolak sampai diaudit.
- **`MADT_REPEATED` adalah pilihan ketat, bukan aturan keamanan.** `MADT_UNKNOWN` dan `MADT_MISSING` saja sudah membuat himpunan ID enabled sama dengan himpunan capture, sehingga duplikat tidak dapat menyembunyikan atau memasukkan prosesor. Linux melewati struktur tipe 9 dengan ID di bawah FFh bila ada struktur tipe 0 (§10.2). Bila tabel lab ternyata memuat pasangan itu, aturan ini dapat dilonggarkan dengan cara yang sama, dengan duplikat bertipe sama tetap ditolak.
- **Revisi ACPI tidak diterima.** Fungsi ini tidak menerima revisi FADT atau MADT, sehingga arti ACPI 6.3 untuk bit 1 dipakai pada setiap tabel (§10.4).
- **Biaya.** Perbandingan berpasangan (capture, package, struktur MADT) berjalan dalam waktu kuadratik. Pada 4096 LP dan 8192 struktur jumlahnya puluhan juta perbandingan, sekali saat launch. Lab (16 LP) jauh di bawahnya.
- **Tanpa ikatan ke launch.** `lapisid_vmcb_check_launch` belum menuntut bukti bahwa pencocokan sudah dijalankan.

### 10.8 Tindak lanjut review komit `e75c92d` (2026-12-17)

Review memakai tiga lensa: semantik firmware, kontrak terhadap kode, dan desain test. Hasilnya 22 temuan. Verifier mengonfirmasi 21 dan membantah satu (TD12). Severity yang dipakai adalah severity verifier:

- medium: S1, TD1, TD2, TD3;
- low: S2, S3, S4, c-S1, c-S2, c-S3, c-S4, TD4–TD10;
- info: S5, S6, TD11.

**Perubahan kode (S1, c-S3).** `match_mp_services` kini memeriksa StatusFlag setiap entri lebih dulu, sebelum jumlah (langkah 3a–3d, §10.3). Prosesor disabled tidak dapat di-capture, jadi platform dengan prosesor disabled selalu punya lebih banyak entri MP daripada capture. Urutan lama melaporkan keadaan itu sebagai `MP_COUNT` (`AUDIT_REQUIRED`), seolah capture dan firmware tidak cocok. Penyebab sebenarnya adalah prosesor yang tidak dapat divirtualisasi (`UNSUPPORTED`). Alasan status kini hanya menyebut entri, dengan LP `LAPISID_LP_INDEX_UNKNOWN`, karena entri disabled tidak punya capture. `MP_STATUS_RESERVED` diganti nama menjadi `MP_STATUS_INVALID` dengan nilai 4 yang sama. Alasan itu kini juga mencakup bit BSP tanpa Enabled, yang menurut `MpService.h` "Invalid" (BSP tidak pernah disabled); sebelumnya keadaan itu dilaporkan `MP_DISABLED`/`UNSUPPORTED`.

- Repro: test baru dikompilasi terhadap kode lama, dengan alias untuk nama alasan yang lama. Test itu gagal pada entri ke-17 yang unhealthy: kode lama mengembalikan `MP_COUNT`, sedangkan kontrak baru `MP_UNHEALTHY`/`UNSUPPORTED`.

**Perubahan dokumen:**

- S2: turunan `Location.Package` di header, §10.2 dan §10.4.
- S3: `svm_capability.h`, `docs/02`, §7 ("atau", bukan "dan") dan §10.1.
- S4: aturan INIT, STARTUP, NMI dan SMI di `vmcb.h` dan §10.5.
- S5 dan TD9: §10.7.
- S6: ACPI 6.3 dan revisi FADT di header, §10.2, §10.4, §10.5 dan §10.7.
- TD8: `docs/02`.
- c-S4/TD6: kata-kata langkah 2 dan 4 di header dan di §10.3.

**Test.** Jumlah `REQUIRE` naik dari 2249 ke 2285, dan fungsi test tetap 50.

- MP services:
  - Entri ke-17: valid (`MP_COUNT`); unhealthy, disabled, atau BSP tanpa Enabled ditolak karena statusnya sebelum jumlah.
  - Bit reserved dengan `processor_count` 15 (alasan status) dan 4 (entri di luar jumlah tidak dibaca).
  - Status setiap entri diperiksa sebelum ID entri mana pun.
  - BSP tanpa Enabled.
  - Setiap alasan MP pada entri terakhir.
  - Dua kasus dengan gate lolos: package kedua disabled di MP services (`MP_DISABLED`, entri 16), dan satu LP per package dengan ProcessorNumber 1 disabled (tiga capture, `MP_DISABLED`, entri 1).
- Package:
  - Capture berselang-seling dengan package firmware yang pertama kali memisah di LP 17 dan di LP 16.
  - Urutan pasangan {0,1,1,0}, {0,1,0,2} dan {0,1,2,1}.
  - Bentuk EDK2 untuk HTT 0 (semua Package 0) ditolak di LP 1.
- MADT:
  - Struktur gagal di indeks 0 (`MADT_UNKNOWN`, `MADT_ONLINE_CAPABLE`, dan `MADT_RECORD_INVALID` dua cara), dan duplikat struktur LP 0 di indeks 1.
  - Validitas diperiksa sebelum Online Capable (tipe 7, ID tipe 0 di atas FFh, bit 2).
  - LP terakhir tanpa struktur.
  - Pada capture berselang-seling, `MADT_REPEATED` dan `MADT_MISSING` menyebut indeks capture (LP 1), bukan ID 10h.
  - Struktur absen dipasang kembali sebelum struktur LP 7 (TD10).
- Overlap:
  - `report` di atas capture dengan jumlah MP 3 atau jumlah MADT 2.
  - Capture ke-4097 dengan jumlah 4097.
  - Sentinel 0x5a dipasang sebelum dua panggilan yang menulis `report` (TD11).

**Mutasi.** `run_mutants_fwlp2.py` (alat kerja di `lapisid-work`, tidak di repo) menjalankan 99 mutan:

- 61 mutan F lama yang masih berlaku;
- 9 mutan F yang ditarget ulang ke kode baru;
- 13 mutan N untuk urutan baru;
- 13 mutan R dari jenis yang disebut review;
- 3 mutan T yang hanya terbedakan dengan capture berselang-seling.

Semuanya mati di Clang 16.0.6 dan GCC 13.2.0, dengan verdict identik. Sebagai repro celah test, 16 mutan R dan T dijalankan terhadap test sebelum tindak lanjut (repo live). Tiga belas bertahan: R02, R07, R08, R17, R18, R21, R22, R05, R06, R10, R11, T01 dan T02. Dengan test baru, ke-13 mutan itu mati.

## 11. GATE4-01 (a) — parser MADT (`src/firmware/acpi/madt.{h,c}`)

Status 2026-12-17: **host-side saja.** `lapisid_madt_parse` membaca byte MADT yang sudah ditemukan platform layer. Hasilnya adalah daftar struktur tipe 0 dan 9 untuk `lapisid_svm_firmware_lp_match` (§10). Modul ini tidak memanggil layanan firmware, tidak mencari tabel dan tidak memetakan memori. Platform layer yang menemukan MADT lewat RSDP dan XSDT lalu menyalin byte-nya belum ada.

Tipe record `lapisid_madt_processor` dan konstantanya pindah dari `firmware_lp_match.h` ke `madt.h`. Nilainya tidak berubah, dan `firmware_lp_match.h` meng-include `madt.h`.

### 11.1 Sumber

Sumbernya sama dengan §10.2. Teks spesifikasi ACPI tidak dapat diunduh otomatis (HTTP 403). Layout diambil dari dua implementasi referensi:

- EDK2 `MdePkg/Include/IndustryStandard/Acpi65.h` @ `ac8655e8`: struktur packed; tipe 00h..17h; "values between 0x18 and 0x7F are reserved and will be ignored by OSPM"; 80h..FFh untuk OEM.
- ACPICA `source/include/actbl.h`, `actbl1.h` dan `actbl2.h` @ `a918446f`: header subtabel (Type, Length); tipe sampai 1Eh yang didefinisikan setelah ACPI 6.5; checksum tabel ("To make sum of entire table == 0").

Ini bukan teks spesifikasi, dan pemilik dapat mencocokkannya dengan salinan spesifikasi.

### 11.2 Layout yang dibaca

Semua field little-endian. Offset dalam byte.

| Bagian | Field yang dibaca | Catatan |
|---|---|---|
| Header tabel | Signature 0..3 ("APIC"), Length 4..7, Checksum 9, LocalApicAddress 36..39 | Struktur dimulai di offset 44. Revision, field OEM dan creator, serta Flags tidak dibaca |
| Setiap struktur | Type 0, Length 1 | Length mencakup seluruh struktur |
| 00h Processor Local APIC, 8 byte | ApicId 3, Flags 4..7 | Disalin |
| 05h Local APIC Address Override, 12 byte | Reserved 2..3 (harus 0), LocalApicAddress 4..11 | Menggantikan alamat di header |
| 09h Processor Local x2APIC, 16 byte | Reserved 2..3 (harus 0), X2ApicId 4..7, Flags 8..11 | Disalin |
| 01h (12 byte), 02h (10), 03h (8), 04h (6), 0Ah (12) | — | Hanya panjangnya yang diperiksa |

### 11.3 Urutan pemeriksaan

Kegagalan pertama menentukan status dan laporan. Laporan memuat alasan dan offset struktur yang gagal. Kegagalan argumen dan header memakai `LAPISID_MADT_OFFSET_NONE` sebagai offset.

| Langkah | Aturan | Alasan laporan | Status |
|---|---|---|---|
| 1 | Pointer NULL; capacity 0 atau di atas 8192; `processors` (capacity entri), `*result` dan `table[0..available)` tidak saling lepas | `INVALID_ARGUMENT` | `INVALID_ARGUMENT` |
| 2a | Kurang dari 44 byte tersedia | `TABLE_LENGTH` | `AUDIT_REQUIRED` |
| 2b | Signature bukan "APIC" | `SIGNATURE` | `AUDIT_REQUIRED` |
| 2c | Length di bawah 44 atau di atas byte yang tersedia | `TABLE_LENGTH` | `AUDIT_REQUIRED` |
| 2d | Length byte pertama tidak berjumlah 0 modulo 256 | `CHECKSUM` | `AUDIT_REQUIRED` |
| 3a | Per struktur, dalam urutan tabel: kurang dari 2 byte tersisa, Length di bawah 2, atau struktur melewati akhir tabel | `STRUCTURE_LENGTH` | `AUDIT_REQUIRED` |
| 3b | Tipe 10h, Multiprocessor Wakeup | `WAKEUP_MAILBOX` | `UNSUPPORTED` |
| 3c | Tipe selain 00h..05h, 09h dan 0Ah | `TYPE_NOT_MODELED` | `AUDIT_REQUIRED` |
| 3d | Length bukan panjang tipenya. Struktur yang lebih panjang juga ditolak | `STRUCTURE_LENGTH` | `AUDIT_REQUIRED` |
| 3e | Tipe 05h atau 09h dengan byte Reserved yang bukan 0; tipe 05h kedua | `STRUCTURE_RESERVED`, `OVERRIDE_REPEATED` | `AUDIT_REQUIRED` |
| 3f | Struktur tipe 00h atau 09h melebihi capacity | `CAPACITY` | `UNSUPPORTED` |

Hasil `OK` menulis `processors[0..processor_count)` dalam urutan tabel, beserta `*result`, yang berisi jumlah struktur dan alamat local APIC. Entri lain dari `processors` tidak ditulis. Kegagalan tidak menulis keduanya. Flags dan ID disalin apa adanya, karena `lapisid_svm_firmware_lp_match` yang menilainya. Byte setelah Length tidak dibaca. `report` boleh NULL. Bila `report` tumpang tindih dengan tabel, dengan entri `processors` (dihitung per entri utuh, juga melewati batas) atau dengan `*result`, hasilnya `INVALID_ARGUMENT` tanpa tulisan apa pun.

### 11.4 Alasan

- **Multiprocessor Wakeup → `UNSUPPORTED`.** OS dapat menyalakan prosesor lewat mailbox di memori tanpa INIT atau SIPI. Kewajiban INIT/SIPI di `vmcb.h` tidak mencakup jalur itu. Platform yang mengiklankannya tidak dapat dijalankan LapisID sampai jalur itu dimodelkan.
- **Tipe lain → `AUDIT_REQUIRED`.** Ini mencakup tipe prosesor dan interrupt controller arsitektur lain (misalnya Local SAPIC 07h dan GICC 0Bh), tipe reserved 18h..7Fh dan tipe OEM 80h..FFh. OSPM mengabaikan tipe reserved, tetapi LapisID tidak dapat mengetahui arti tipe OEM. Tabel seperti itu diaudit dulu.
- **Panjang tepat.** Revisi ACPI yang lebih baru dapat menambah field di akhir struktur. Arti field itu tidak diketahui, jadi struktur yang lebih panjang ditolak.
- **Reserved hanya untuk 05h dan 09h.** Selain Type dan Length, hanya struktur 00h, 05h dan 09h yang field-nya dibaca, dan tipe 00h tidak punya field reserved. Field reserved pada 01h dan 0Ah tidak dibaca. Test memaku perilaku ini.
- **Override kedua → `AUDIT_REQUIRED`.** Dua override membuat alamat local APIC ambigu.
- **Capacity → `UNSUPPORTED`.** Tabelnya valid, tetapi melebihi jumlah struktur yang dimodelkan LapisID.

### 11.5 Yang dibuktikan dan yang tidak

`OK` berarti byte yang diberikan adalah MADT yang well-formed dan hanya memuat struktur yang dimodelkan LapisID.

Yang tidak dibuktikan:

- **Asal tabel.** Tidak dibuktikan bahwa tabel itu MADT yang diberikan firmware ke OS. Platform layer harus membacanya dari XSDT. Sejak §21 launch memeriksa bahwa MADT itu satu-satunya "APIC" dalam snapshot ACPI berakar RSDP dan XSDT dengan checksum benar, dan bahwa daftar prosesor bukti sama persis dengan strukturnya. Bahwa snapshot itu salinan memori firmware tetap tidak dibuktikan (§21.5).
- **Kestabilan tabel.** Tidak dibuktikan bahwa OS nanti melihat byte yang sama. Tabel tidak boleh berubah sebelum hand-off ke Windows.
- **Alamat local APIC.** Alamat dari header atau override dilaporkan tetapi belum dipakai atau dinilai.

### 11.6 Bukti

- **Test.** `test_madt_parse_table` (header, argumen, tumpang tindih) dan `test_madt_parse_structures` (struktur). Jumlah `REQUIRE` naik dari 2106 ke 2249, dan fungsi test dari 48 ke 50. Tabel dibangun byte per byte dengan offset, panjang dan nomor tipe literal, bukan makro parser. Yang diuji:
  - **Ujung ke ujung.** Tabel berbentuk desktop dengan nilai sintetis: 32 struktur Local APIC (16 enabled), dua I/O APIC, dua interrupt source override, NMI source, Local APIC NMI dan Local x2APIC NMI. Tabel ini di-parse lalu diberikan ke `lapisid_svm_firmware_lp_match` dengan capture model lab, dan hasilnya `OK`. Bila struktur LP 5 tidak enabled, hasilnya `MADT_MISSING` untuk LP 5. Bila struktur itu Online Capable, hasilnya `MADT_ONLINE_CAPABLE` di struktur 5.
  - **Struktur.** Setiap tipe 0..255 sendirian. Setiap tipe yang dimodelkan dengan Length kurang dan lebih satu byte. Length 0 dan 1 (tipe 00h, 10h dan 80h) serta Length 2. Satu byte tersisa, dan struktur yang melewati akhir tabel. Reserved byte 2 dan 3, dan override kedua. Capacity 8192 dengan tipe 09h: penuh, kurang satu, dan lebih satu. Urutan di dalam satu struktur dan antar-struktur.
  - **Field.** Little-endian (ID 04030201h, Flags 80000003h, override 0807060504030201h). Flags dengan bit tak terdefinisi disalin apa adanya. Byte setelah Length tidak dibaca. Length yang byte atasnya saja melewati batas (0100002Ch).
  - **Argumen.** Pointer NULL, capacity 0 dan 8193, dan keenam pasangan tumpang tindih: report–tabel, report–processors, report–result, processors–tabel, result–tabel dan result–processors. Setiap pasangan diuji sendiri, dengan kasus menyentuh tanpa tumpang tindih di kedua ujung.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_madt.py`, di luar repo. Ada 96 mutan pada `madt.c`. Sebanyak 95 mati, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Satu mutan (P25) diprediksi ekuivalen sebelum run. Mutan itu menghapus penjaga "kurang dari dua byte tersisa", yang mencegah pembacaan byte `table[Length]`. Tanpa penjaga itu, hasilnya tetap `STRUCTURE_LENGTH` untuk setiap nilai byte tersebut. Yang berbeda hanya pembacaan di luar batas, dan test host tidak dapat mengamatinya.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 11.7 Risiko terbuka

- **MADT lab belum dibaca.** Bila firmware lab memuat tipe yang tidak dimodelkan (misalnya tipe OEM) atau struktur dengan panjang revisi baru, launch ditolak sampai diaudit. Pelonggaran per tipe memerlukan audit firmware lab.
- **Platform layer belum ada.** Belum ada jalur RSDP → XSDT → MADT maupun salinan tabel ke memori milik LapisID. Pemeriksaan checksum RSDP dan XSDT serta pengikatan XSDT → MADT kini ada di sisi host (§21).

## 12. GATE4-01 (b) — topologi profil v2 (`src/cpu/reference_profile/`, `src/vmm/svm/svm_capability.{h,c}`, `tools/lapisid_reference_profiles.py`)

Status 2026-12-17: **host-side saja.** Struct profil in-memory memuat topologi platform referensi, dan gate SVM mengikat capture ke topologi itu (§12.1–§12.5). Bundle bertanda tangan format v2 membawa dan menandatangani topologi yang sama, dan bundle v1 ditolak (§12.6, `docs/16`). Belum ada decoder runtime yang mengisi struct dari bundle, sehingga topologi di struct saat ini hanya diisi test. Profil lab belum ditandatangani ulang sebagai v2; itu tindakan pemilik.

### 12.1 Celah yang ditutup

Aturan himpunan LP (§2) hanya melihat capture. Dua capture lolos dari aturan itu (§7, §10.1):

- satu package utuh tidak di-capture;
- ApicIdSize lebih besar dari hardware, sehingga dua package yang masing-masing kehilangan LP tampak sebagai satu package utuh.

Pencocokan firmware (§10) menolak keduanya hanya bila salah satu daftar firmware menyebut prosesor yang hilang. Profil v2 mengikat jumlah LP dan Fn8000_0008_ECX ke platform referensi, sehingga gate menolak keduanya tanpa bergantung pada daftar firmware. Sebelumnya test repo memaku bahwa gate meloloskan kedua capture itu. Dengan profil platform sebenarnya, keduanya kini gagal dengan `TOPOLOGY_MISMATCH`.

### 12.2 Field

| Field | Isi | Validasi (`lapisid_reference_profile_validate`) |
|---|---|---|
| `topology.logical_processor_count` | Jumlah LP yang dijalankan platform referensi | 1..4096 (`LAPISID_LP_MAX_COUNT`). Nilai lain menghasilkan `INVALID_ARGUMENT`, sama seperti data hilang lainnya |
| `topology.address_leaf_ecx` | Fn8000_0008_ECX yang dilaporkan setiap LP referensi: NC [7:0], ApicIdSize [15:12], PerfTscSize [17:16], selebihnya reserved (Vol. 3 E.4.7) | Tidak divalidasi di sini. Gate SVM membandingkannya |

Field ini wajib untuk setiap profil, juga untuk backend VMX. Profil tanpa topologi (jumlah 0, seperti data v1) ditolak `validate`. `bind` juga gagal tertutup (policy tidak valid tanpa pointer referensi), dan `capture_matches` mengembalikan `INVALID_ARGUMENT`. Sisi VMX belum menafsirkan topologi.

### 12.3 Aturan (langkah 4 gate)

Setelah aturan himpunan LP, gate menuntut dua hal:

- jumlah LP yang di-capture sama dengan `topology.logical_processor_count`;
- Fn8000_0008_ECX LP 0 sama dengan `topology.address_leaf_ecx`, pada ke-32 bit. Langkah 2 sudah menuntut leaf itu sama di setiap LP, jadi nilai LP 0 mewakili semua.

Bila gagal, hasilnya `TOPOLOGY_MISMATCH` (23) dengan status `AUDIT_REQUIRED` dan tanpa indeks LP, karena kegagalan itu milik himpunan.

Alasan:

- **Setelah aturan himpunan LP.** Himpunan yang tidak utuh tetap dilaporkan `LP_SET_INVALID`, apa pun profilnya. `TOPOLOGY_MISMATCH` berarti capture konsisten, tetapi tidak sama dengan platform referensi.
- **NC sudah terikat lebih awal.** LogicalProcessorCount (Fn0000_0001_EBX[23:16]) dan HTT (Fn0000_0001_EDX[28]) dibandingkan dengan profil di langkah 2. Aturan himpunan LP menuntut NC+1 sama dengan LogicalProcessorCount bila HTT set, atau NC 0 bila HTT clear (LogicalProcessorCount tidak dibaca). Capture dengan NC lain karena itu gagal sebelum langkah 4. Dengan HTT clear setiap LP adalah package sendiri, sehingga aturan himpunan LP menerima subset mana pun, dan jumlah LP di langkah 4 satu-satunya pemeriksaan gate terhadap LP yang hilang (dipaku test sejak tindak lanjut review §12.8). Langkah 4 menambahkan ApicIdSize, bit lain ECX, dan jumlah LP. Karena setiap package berisi tepat NC+1 LP, jumlah package juga terikat. Bila NC profil bertentangan dengan Fn0000_0001 profil sendiri, atau jumlah LP profil bukan kelipatan NC+1, setiap capture gagal, paling lambat di langkah 4. Profil seperti itu ditolak secara tertutup, sebagai `AUDIT_REQUIRED`, bukan `PROFILE_INVALID`.
- **`AUDIT_REQUIRED`, bukan `UNSUPPORTED`.** Hardware tidak terbukti tidak dapat dipakai. Capture atau profilnya tidak cocok dan perlu diaudit. Platform yang sengaja dikonfigurasi lain memerlukan profil sendiri yang ditandatangani. Perubahan yang juga mengubah Fn0000_0001, misalnya LogicalProcessorCount, sudah gagal di langkah 2 (`MODEL_MISMATCH`).
- **32 bit penuh.** PerfTscSize dan bit reserved ikut dibandingkan. Nilai referensi adalah capture dari model yang sama, jadi perbedaan bit mana pun berarti konfigurasi lain atau capture yang salah. Akibatnya, microcode atau firmware yang mengubah bit itu memerlukan profil baru. Ini pilihan fail-closed.

### 12.4 Yang dibuktikan dan yang tidak

`OK` kini juga berarti jumlah LP yang di-capture dan Fn8000_0008_ECX-nya sama dengan profil.

Yang tidak dibuktikan:

- **Asal topologi.** Bundle v2 menandatangani topologi (§12.6), tetapi belum ada decoder runtime yang membacanya ke struct. Ikatan gate ke platform yang ditandatangani pemilik baru berlaku setelah decoder itu ada dan profil lab ditandatangani ulang sebagai v2.
- **x2APIC ID dan nomor package.** Profil hanya mengikat jumlah LP dan ECX, bukan ID yang dipakai. ID dicocokkan dengan daftar firmware (§10).
- **Profil dari platform yang sudah kehilangan LP.** Bila profil dibuat dari capture yang kehilangan LP, gate meloloskan capture yang sama. Pencocokan firmware masih menolaknya bila salah satu daftar menyebut prosesor yang hilang. Profil harus dibuat dari platform referensi yang lengkap (`docs/16` §3).

### 12.5 Bukti

- **Test.** Jumlah `REQUIRE` naik dari 2285 ke 2307, dan fungsi test dari 50 ke 51.
  - `test_svm_capability_gate_profile_topology` (baru) menguji:
    - jumlah LP profil 15 dan 17;
    - setiap bit dari ke-32 bit ECX profil;
    - jumlah 0 dan 4097 (`PROFILE_INVALID`, `INVALID_ARGUMENT`);
    - 15 capture, yang menghasilkan `LP_SET_INVALID` lebih dulu;
    - 4096 LP yang lolos, dan profil 3968 LP yang menolaknya.
  - `test_reference_profile` menguji jumlah 0 dan 4097 (`INVALID_ARGUMENT`), 4096 dan 1 (`OK`), ECX `FFFF_FFFFh` yang tidak ditafsirkan `validate`, serta `bind` dan `capture_matches` yang gagal tertutup tanpa topologi.
  - `test_svm_firmware_lp_match` kini menguji kedua kasus GATE4-01 terhadap dua profil (§10.6). Dengan profil platform sebenarnya, gate menolak. Dengan profil yang dibuat dari capture itu, gate lolos dan pencocokan menolak. Kasus ApicIdSize 5 gagal oleh jumlah LP dan ECX, lalu oleh ECX saja.
  - Fixture `svm_test_profile` memakai topologi lab sintetis (16 LP, ECX 400Fh), dan `svm_test_packages` mengisi topologi profil sesuai capture yang dibangunnya.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_topo.py`, di luar repo. Ada 14 mutan: 11 pada langkah 4 dan 3 pada batas `validate`. Contohnya: jumlah atau ECX tidak diperiksa, ECX 16 bit atau hanya NC dan ApicIdSize, jumlah sebagai batas bawah atau atas, langkah dilewati, status `UNSUPPORTED`, indeks LP 0, urutan sebelum aturan himpunan LP, alasan `LP_SET_INVALID`, jumlah 0 diterima, batas meleset satu, dan batas dihapus. Semuanya mati, dengan verdict identik di Clang 16.0.6 dan GCC 13.2.0. Satu mutan tidak dijalankan karena ekuivalen: membaca ECX LP terakhir alih-alih LP 0. Langkah 2 sudah menyamakan leaf itu di setiap LP.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 12.6 Format bundle v2 (`tools/lapisid_reference_profiles.py`, `schemas/cpu-reference.schema.json`)

Format dan aturannya dijelaskan di `docs/16` §1. Ringkasnya:

- Envelope `schema_version` 2, dengan payload `topology` (`logical_processor_count`, `address_leaf_ecx`) yang wajib.
- Domain HMAC baru `LAPISID-CPU-REFERENCE-V2\x00`, sehingga MAC v1 tidak pernah berlaku untuk bundle v2.
- Bundle v1 ditolak sebelum pemeriksaan schema. Tidak ada jalur downgrade atau migrasi otomatis. Payload tanpa topologi tidak dapat ditandatangani. Sejak tindak lanjut review (§12.8), satu-satunya jalan dari v1 adalah `migrate-v1`, yang memverifikasi MAC v1 sebelum menandatangani ulang, dan pesan penolakan menunjuk ke sana.
- Jumlah LP 1..4096 dan ECX `uint32` diperiksa eksplisit, karena validator schema repo tidak menegakkan `minimum` dan `maximum`.
- Untuk `svm`, tool menolak topologi yang tidak akan pernah diterima gate bersama `capture.leaf1` payload yang sama. Aturannya: HTT dan NC, NC+1 = LogicalProcessorCount, 2^ApicIdSize ≥ NC+1, dan package utuh. Profil seperti itu sekarang ditolak saat penandatanganan, bukan baru di gate sebagai `TOPOLOGY_MISMATCH` (§12.3).

Fixture publik `tests/fixtures/cpu-reference.lab.json` dibuat ulang lewat `sign` dengan key test publik. Perubahannya hanya `schema_version` 2, topologi sintetis (4 LP, ECX 0, `vmx`) dan MAC baru.

**Bukti.**

- **Test.** Jumlah test Python naik dari 97 ke 105. Delapan test baru di `test_reference_profiles.py` menguji:
  - bundle v1 asli dan bundle v2 yang dilabel v1;
  - payload v1 yang dilabel v2, dengan dan tanpa MAC baru;
  - MAC atas domain v1;
  - nilai `schema_version` selain integer 1 (`True`, `1.0`, `"1"`, 0, 3), yang menghasilkan error schema dan bukan pesan v1;
  - batas jumlah LP (0, −1, 4097, 2^32; 1 dan 4096 lolos) dan tipe salah;
  - ECX di luar `uint32` dan tipe salah;
  - field topologi yang hilang atau asing;
  - topologi yang diubah setelah penandatanganan;
  - topologi `svm` yang dapat diterima gate: bentuk lab, dua package, 144 thread dengan ApicIdSize 8, satu LP per package, bit ECX lain, dan 4096 LP;
  - setiap aturan `svm`;
  - CLI untuk bundle dan payload v1.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_refprof.py`, di luar repo. Alat ini menyalin `tools/`, `schemas/` dan `tests/` ke direktori sementara per mutan. Hasilnya di `PROGRESS.md`.

### 12.7 Langkah berikutnya

- **Pemilik** membuat bundle profil lab v2 dengan `tools/lapisid_lab_reference.py` (`docs/16` §3, §18.6). PC lab tidak pernah memiliki bundle v1, jadi `migrate-v1` (§12.8) tidak berlaku di sana. Agen tidak membaca key, payload maupun bundle.
- **Decoder runtime** yang mengautentikasi bundle v2 dan mengisi struct profil belum ada (`docs/16` §3). Sejak §27 decoder itu juga wajib mengisi `firmware_sha256` profil dari `model.firmware_sha256` (FW12).
- **Sisi VMX** belum menafsirkan topologi.

### 12.8 Tindak lanjut review komit `caf497a` (2026-12-17)

Review memakai tiga lensa: gate C, format bundle Python, dan klaim dokumen. Hasilnya 10 temuan, dan verifier mengonfirmasi semuanya. Beberapa temuan menyebut hal yang sama: TOPO-D2, F3 dan DOC-01, juga TOPO-D1 dan DOC-02. Severity yang dipakai adalah severity verifier:

- low: TOPO-T1, TOPO-D1, F1, F2, DOC-01, DOC-02;
- info: TOPO-D2, F3, F4, DOC-03.

Tidak ada temuan yang membuat gate atau tool menerima input yang salah. Dua temuan mengubah kode tool (F1, F2), dua hanya menambah test (TOPO-T1, F4), dan sisanya dokumen.

**F1, migrasi v1 tanpa autentikasi (kode baru).** Prosedur lama di `docs/16` §2 meminta pemilik menambahkan topologi ke payload unsigned lalu menandatanganinya ulang dengan `sign`. Tidak ada langkah yang memeriksa bahwa payload itu masih sama dengan yang ditandatangani v1, karena tool v2 menolak setiap bundle v1, juga dengan key yang benar. Contoh `sign` menulis ke path bundle v1 itu sendiri dan menyebut `--force`, sehingga satu-satunya salinan yang terautentikasi bisa tertimpa. Perbaikannya adalah subcommand `migrate-v1` (`migrate_v1_bundle`), dengan urutan berikut:

1. Envelope harus tepat bentuk v1: `schema_version` integer 1 dan tepat tiga field.
2. Blok autentikasi harus tepat: `HMAC-SHA256`, `key_id` string, dan MAC 64 karakter hex lowercase. `key_id` harus sama dengan yang diberikan.
3. Payload harus object tanpa `topology`.
4. MAC v1 diverifikasi dengan domain v1 dan `compare_digest` sebelum payload dipakai. Payload yang tidak dapat dikanonikalisasi ditolak sebagai error.
5. Baru setelah itu topologi ditambahkan. Payload divalidasi penuh sebagai v2, termasuk aturan `svm`, ditandatangani dengan domain v2, dan hasilnya diverifikasi.
6. CLI menulis ke file baru dengan mode `x`, tanpa `--force`. Bundle v1 tidak diubah.

Ini bukan jalur downgrade: `verify` tetap menolak v1, dan pesan penolakannya kini menunjuk ke `migrate-v1`. Prosedurnya di `docs/16` §2.

- Repro: simulasi verifier memakai tool v1 dari histori dan key test publik. Payload unsigned yang diubah satu bit lolos `sign --force` lalu `verify`, dan bundle v1 tertimpa. Dengan `migrate-v1`, bundle v1 yang diubah ditolak (`v1 bundle authentication failed`) tanpa file output.

**F2, traceback pada angka terlalu panjang (pre-existing, kode).** `int()` menolak angka JSON dengan lebih dari 4300 digit (batas default interpreter) dengan `ValueError` biasa. Pembaca JSON bersama hanya menangkap `JSONDecodeError` dan `RecursionError`. Akibatnya `sign` keluar dengan traceback (rc 1), meskipun tetap gagal tertutup tanpa output. Kini `read_utf8_json` mengubah `ValueError` itu menjadi error kelas pemanggil ("JSON number too long"). Hook kunci duplikat kini melempar sentinel privat. Tanpa sentinel itu, error kunci duplikat dari pemanggil dengan kelas `ValueError` akan tertangkap sebagai angka terlalu panjang. Perbaikan ini berlaku untuk setiap pemakai pembaca: profil, evidence (`lapisid_diff.py`) dan bundle.

- Repro: verifier menjalankan `sign` dengan literal 5000 digit, dan hasilnya rc 1 dengan traceback. Test baru menjalankan `sign`, `verify` dan `migrate-v1` dengan input yang sama: rc 2, `[FAIL]`, tanpa traceback dan tanpa file output.

**TOPO-T1, celah test (tanpa perubahan kode).** Langkah 4 hanya diuji negatif dengan profil HTT set dan ECX nonzero. Pada topologi satu LP per package (HTT clear, NC 0, ApicIdSize 0, ECX 0), setiap LP adalah package sendiri, sehingga aturan himpunan LP menerima subset mana pun. Jumlah LP di langkah 4 adalah satu-satunya pemeriksaan gate terhadap LP yang hilang. Dua mutan melewati langkah 4 untuk topologi itu: T01 bila ECX profil 0, dan T02 bila HTT clear. Keduanya lolos seluruh test lama di Clang dan GCC. Test baru:

- `test_svm_capability_gate_profile_topology`: empat package satu-LP; 3 capture terhadap profil 4 LP, serta profil 3 dan 5 LP terhadap 4 capture. Semuanya `TOPOLOGY_MISMATCH`.
- `test_svm_firmware_lp_match`: 3 capture terhadap profil 4 LP, sebelum kasus profil yang dibuat dari capture itu.

**F4, celah test (tanpa perubahan kode).** Masker field di `_validate_svm_topology` tidak dipaku test: ApicIdSize `& 0xF` dan LogicalProcessorCount `& 0xFF`. Kedua masker bisa dihapus atau dilebarkan tanpa test gagal. Klaim `PROGRESS.md` sebelumnya, bahwa mutasi mencakup setiap aturan `svm` "dan field yang dibacanya", karena itu terlalu luas. Test baru:

- ApicIdSize 3 dengan bit ECX 16 ke atas set tetap ditolak;
- leaf1.EBX[31:24] (initial APIC ID) yang nonzero tetap diterima.

**Perubahan dokumen:**

- TOPO-D1 dan DOC-02: paragraf pertama `firmware_lp_match.h`. Aturan himpunan LP gate hanya melihat capture. Langkah 4 menolak kedua kasus bila profil membawa topologi referensi, tetapi tidak bila profil dibuat dari capture seperti itu. Daftar firmware menangkap keduanya dalam kedua keadaan, selama daftar itu menyebut LP yang hilang.
- TOPO-D2, F3 dan DOC-01: butir sisi C GATE4-01 (b) di `CHECKPOINT.md` kini ditandai sebagai keadaan pada tahap itu.
- DOC-03: §12.3 kini menjelaskan bahwa NC terikat lewat LogicalProcessorCount bila HTT set, dan lewat HTT bila HTT clear.
- F1: `docs/16` §1 dan §2, §12.6, §12.7, dan butir pemilik di `CHECKPOINT.md`.

**Test.** Jumlah `REQUIRE` naik dari 2307 ke 2313, dan fungsi test tetap 51. Jumlah test Python naik dari 105 ke 112:

- `test_profiles.py`: angka 5000 digit ditolak dalam kelas error pemanggil, angka 4300 digit masih dibaca, dan kunci duplikat serta JSON rusak tetap memakai pesan masing-masing dengan kelas pemanggil.
- `test_reference_profiles.py`:
  - masker field `svm` (F4);
  - `migrate_v1_bundle` yang berhasil: hasilnya sama dengan fixture v2 publik, input tidak berubah, hasil terlepas dari input, dan bentuk `svm` mengikuti aturannya;
  - penolakan `migrate_v1_bundle`: payload atau MAC yang diubah, key atau key-id lain, MAC dengan domain v2, `schema_version` selain integer 1, envelope dan blok autentikasi yang tidak tepat bentuk v1, payload yang sudah memiliki topologi atau bukan object, nesting yang tidak dapat diikuti encoder, topologi yang ditolak aturan v2, dan payload v1 yang ditolak validasi v2;
  - CLI `migrate-v1`: hasil byte-identik dengan fixture v2, lolos `verify`, dan output yang sudah ada tidak ditimpa, termasuk bundle v1 itu sendiri;
  - penolakan CLI tanpa file output, termasuk argumen topologi yang salah;
  - angka terlalu panjang di `sign`, `verify` dan `migrate-v1`.

**Mutasi.** Kedua alat berada di `lapisid-work/round17/mutation/`, di luar repo.

- C: `run_mutants_topo2.py` menjalankan 14 mutan topologi lama ditambah T01 dan T02. Terhadap test sebelum tindak lanjut (repo live), T01 dan T02 bertahan di Clang 16.0.6 dan GCC 13.2.0. Itu repro celahnya. Dengan test baru, ke-16 mutan mati di kedua compiler dengan verdict identik.
- Python: `run_mutants_refprof2.py` menjalankan `test_profiles.py` dan `test_reference_profiles.py` untuk 55 mutan:
  - 31 mutan lama;
  - 4 mutan masker (Z01–Z04);
  - 15 mutan migrasi (M01–M15);
  - 3 mutan pembaca (R01–R03);
  - 2 mutan baru yang diprediksi ekuivalen sebelum run (E02, E03).

  Terhadap test sebelum tindak lanjut, keempat mutan Z bertahan. Itu repro celah F4. Dengan test baru, 52 dari 52 mutan non-ekuivalen mati. Ketiga mutan ekuivalen bertahan sesuai prediksi. Untuk E01, schema sudah menolak jumlah LP yang bukan integer. Untuk E02 dan E03, `build_signed_bundle` sudah memvalidasi payload dan menyimpan salinannya, sehingga verifikasi ulang hasil migrasi dan salinan topologi tidak dapat diamati.

## 13. Langkah 4 (desain B) — peta tipe memori MTRR dan daftar region NPT (`src/vmm/svm/mtrr_map.{h,c}`, `src/vmm/svm/npt_regions.{h,c}`)

Status 2026-12-17: **host-side saja.** Kedua modul adalah fungsi murni atas nilai yang sudah diambil. Tidak ada RDMSR atau WRMSR, pembacaan memory map UEFI, atau pemuatan PAT host, dan belum ada pemanggil di loader. Daftar region yang dihasilkan adalah input `lapisid_npt_space_build` (§9) untuk capability yang sama. Range sumber, yaitu apa yang boleh dicapai guest, adalah keputusan pemilik yang belum diambil (§13.7).

### 13.1 Celah yang ditutup

§9.4 langkah 1 mensyaratkan region yang dipecah di batas MTRR, tanpa halaman local APIC, dengan indeks PAT host per region. `npt_space` sendiri menerima region apa pun yang bentuknya valid. Sebelum potongan ini, tidak ada yang memeriksa empat hal berikut:

- **Region yang melintasi dua tipe MTRR.** Leaf 2 MiB di atas MTRR dengan tipe berbeda membuat tipe memorinya tidak terdefinisi (§7.7.4).
- **Halaman local APIC yang dipetakan.** Dalam mode xAPIC, tulisan ICR guest lewat halaman itu mencapai APIC fisik tanpa #VMEXIT, sehingga kewajiban INIT (`vmcb.h`, §10.5) tidak dapat dipenuhi.
- **Indeks PAT yang memberi tipe lain dari native.** Contohnya frame buffer WC yang menjadi UC, atau MMIO yang menjadi WB.
- **MTRR yang berbeda antar LP.** Prosesor tidak memeriksa keseragaman (§7.7.5), sehingga satu alamat dapat bertipe berbeda di LP berbeda. Padahal NPT desain B dipakai bersama oleh semua LP.

### 13.2 Sumber

Sumbernya AMD64 APM Vol. 2 (24593) rev. 3.46. Rincian field ada di komentar `mtrr_map.h` dan `npt_regions.h`.

| Bagian | Isi | Sumber |
|---|---|---|
| Encoding tipe | UC 00h, WC 01h, WT 04h, WP 05h, WB 06h. UC- 07h hanya ada di PAT | Table 7-6, Table 7-9 |
| MTRRcap (0FEh) | VCNT 7:0, FIX bit 8, WC bit 10, bit lain reserved. Paling banyak delapan range variabel | Gambar 7-12, §7.7.2 |
| Fixed range (250h, 258h, 259h, 268h–26Fh) | 88 range di bawah 1 MiB. Byte k sebuah register adalah range ke-k register itu. Bit 2:0 adalah tipe. Bit 4:3 adalah RdMem/WrMem, yang dibaca 0 selama SYSCFG.MtrrFixDramModEn 0. Bit 7:5 reserved | Gambar 7-8, Table 7-7, §7.9.1, Gambar 7-14, §3.2.1 |
| PhysBase n (200h + 2n), PhysMask n (201h + 2n) | Base: tipe 7:0, bit 11:8 dan 63:52 MBZ. Mask: V bit 11, bit 10:0 dan 63:52 MBZ. Ukurannya pangkat dua minimal 4 KiB, dan base selaras dengan ukuran itu | Gambar 7-9, 7-10 |
| MTRRdefType (2FFh) | Tipe 7:0, FE bit 10, E bit 11, bit 9:8 dan 63:12 MBZ. E 0 membuat setiap alamat UC. FE 0 mematikan fixed range | Gambar 7-11 |
| Prioritas | Di bawah 1 MiB fixed range menang. Antar range variabel: tipe yang sama memberi tipe itu, adanya UC memberi UC, dan WT dengan hanya WB memberi WT. Kombinasi lain tidak terdefinisi | §7.7.4 |
| SYSCFG, TOP_MEM2 (C001_001Dh) | Tom2ForceMemTypeWB (bit 22) membuat tipe default WB dari 4 GiB sampai TOP_MEM2 selama MTRRdefType.E 1. Range variabel tetap menang atasnya. MtrrTom2En adalah bit 21, dan TOP_MEM2 memakai bit 51:23 | §3.2.1, Gambar 7-18 |
| Keseragaman | MTRR semua prosesor harus mengkarakterisasi memori dengan cara yang sama, tetapi prosesor tidak memeriksanya | §7.7.5 |
| APIC_BASE (01Bh) | ABA 51:12, AE bit 11, EXTD bit 10, BSC bit 8. Bit 63:52, 9 dan 7:0 MBZ. AE 0 dengan EXTD 1 tidak valid. Halaman register APIC harus berada di region uncacheable | Gambar 16-2, Table 16-5, §16.3.2 |
| Nested paging | MTRR hanya berlaku untuk alamat fisik sistem, dan tidak ada MTRR guest. Tipe PAT guest dan tipe PAT host digabung menurut Table 15-19, lalu hasilnya digabung dengan tipe MTRR menurut Table 15-20. Secara native, tipe PAT guest digabung dengan tipe MTRR menurut Table 7-11 | §15.25.9, §7.8.5 |

### 13.3 Indeks PAT host

Leaf NPT memilih entri PAT host lewat bit PWT, PCD dan PAT (§9.2). Untuk setiap pasangan tipe PAT guest dan tipe MTRR, hasil nested (Table 15-19, lalu 15-20) dibandingkan dengan hasil native (Table 7-11, yang barisnya sama dengan Table 15-20):

- **Tipe host WB** memberi tipe native di semua tempat bertipe MTRR UC. Di tipe MTRR WP, WT dan WB hasilnya juga tipe native, kecuali untuk WC guest. WC guest menjadi WC+ (tidak di-cache dan write-combining, tetapi men-snoop cache), padahal secara native WC. Tidak ada tipe host yang menghindari perubahan itu tanpa mengubah tipe lain.
- **Di tipe MTRR WC**, hanya tipe host WC yang memberi tipe native untuk setiap tipe guest. Tipe host WB akan mengubah UC- guest menjadi CD, bukan WC.

Aturannya: potongan bertipe MTRR WC mendapat indeks PAT terendah yang entri host-nya WC, dan setiap potongan lain mendapat indeks 0. Entri 0 (PA0) harus WB, yang memang sudah diwajibkan untuk walk tabel (§9.5). `LAPISID_NPT_HOST_PAT_EXAMPLE` (`0007040600070106h`) adalah nilai reset PAT dengan PA1 diganti WC.

### 13.4 API dan urutan pemeriksaan

| Fungsi | Isi |
|---|---|
| `lapisid_mtrr_map_build` | Membangun peta dari capture setiap LP. Register MTRR, TOP_MEM2 dan APIC_BASE diperiksa, lalu tipe setiap alamat di bawah 2^lebar fisik dihitung sebagai run maksimal. Hasilnya harus sama di setiap LP, dan halaman APIC harus bertipe UC. Laporan menyebut alasan (0..11) dan LP pertama yang gagal |
| `lapisid_mtrr_map_check` | Memeriksa ulang bahwa peta dapat ditulis build: lebar 1..52, 1..128 run yang menaik dari 0 di bawah 2^lebar, hanya tipe MTRR, run bersebelahan berbeda tipe, byte reserved nol, jumlah LP 1..4096, EXTD 0 atau 1, serta halaman APIC selaras di bawah 2^lebar dan bertipe UC |
| `lapisid_mtrr_map_type` | Tipe satu alamat dan akhir run-nya |
| `lapisid_npt_regions_build` | Membentuk region dari range sumber. Halaman local APIC dibuang, range dipecah di setiap perubahan tipe MTRR, indeks PAT dipilih menurut §13.3, dan potongan bersebelahan dengan izin, flag audit dan tipe MTRR yang sama digabung |
| `lapisid_npt_regions_check` | Memeriksa ulang daftar region sebelum publikasi: aturan region `npt_space`, tidak memuat byte halaman APIC, tidak melintasi dua tipe MTRR, dan indeks PAT menurut §13.3 |
| `lapisid_npt_space_address_bits` | Lebar pemetaan space (§9.1) untuk capability, atau 0 bila `lapisid_svm_capability_check` menolak capability itu. Diekspor dari `npt_space.c` tanpa perubahan logika, agar sumber dibatasi pada lebar yang sama dengan space |

Build peta memeriksa dalam urutan ini, dan kegagalan pertama menentukan status dan laporan:

1. Pointer NULL: `INVALID_ARGUMENT`.
2. Capability yang tidak mungkin keluar dari gate: `UNSUPPORTED`.
3. Jumlah capture tidak sama dengan jumlah LP capability, atau `*map` tumpang tindih dengan input: `INVALID_ARGUMENT`.
4. Per LP menurut urutan indeks, semuanya `AUDIT_REQUIRED`:
   - MTRRcap, MTRRdefType, fixed range, pasangan variabel, aturan TOP_MEM2 dan APIC_BASE, dalam urutan itu;
   - tipe setiap alamat, dengan overlap yang tidak terdefinisi ditolak;
   - mulai LP 1: tipe, halaman APIC dan EXTD sama dengan LP 0.

   Sebuah field hanya diperiksa di tempat ia menentukan tipe. Byte fixed range diperiksa hanya bila E, FE dan FIX diset, dan pasangan variabel hanya bila V-nya diset. Tipe default dan pasangan variabel diperiksa hanya bila E diset, dan TOP_MEM2 hanya bila Tom2ForceMemTypeWB berlaku. Nilai mentah boleh berbeda antar LP selama tipenya sama.
5. Tipe di halaman APIC bukan UC: `AUDIT_REQUIRED`.

`*map` hanya ditulis pada `OK`. `report` boleh NULL. Bila tidak NULL, `report` ditulis pada setiap return, kecuali bila tumpang tindih dengan input atau `*map`. Dalam hal itu hasilnya `INVALID_ARGUMENT` tanpa tulisan.

Build region memeriksa dalam urutan ini:

1. Pointer NULL: `INVALID_ARGUMENT`.
2. Capability: `UNSUPPORTED`.
3. Peta yang tidak lolos `lapisid_mtrr_map_check` memberi `INVALID_ARGUMENT`. Lebar dan jumlah LP peta yang berbeda dari capability memberi `AUDIT_REQUIRED`.
4. PAT host: setiap entri adalah tipe PAT dengan bit 7:3 nol, dan PA0 = WB (`INVALID_ARGUMENT`).
5. Sumber, semuanya `INVALID_ARGUMENT`:
   - jumlah 1..1024;
   - setiap sumber selaras halaman dengan ukuran bukan nol, dan berakhir paling tinggi di 2^`lapisid_npt_space_address_bits`;
   - sumber menaik dan disjoint (boleh bersebelahan);
   - READ wajib, tidak ada bit di atas EXECUTE, flag audit 0 atau 1, dan 1 untuk W+X;
   - byte reserved nol;
   - bukan halaman APIC saja, yang tidak akan menyisakan region.
6. Output yang tumpang tindih dengan input atau dengan output lain: `INVALID_ARGUMENT`.
7. Potongan bertipe WC tanpa entri WC di PAT host: `AUDIT_REQUIRED`.
8. Region lebih banyak dari kapasitas atau dari 1024: `UNSUPPORTED`.

Semua pemeriksaan terjadi sebelum tulisan pertama. Bila build gagal, region dan `*region_count` tidak berubah. Pada `OK`, entri setelah daftar juga tidak berubah.

### 13.5 Yang dibuktikan dan yang tidak

`OK` dari build peta berarti:

- register setiap LP valid menurut APM;
- tipe setiap alamat di bawah 2^lebar terdefinisi dan sama di setiap LP;
- base dan mode APIC sama di setiap LP, dan halaman APIC bertipe UC.

`OK` dari build region berarti:

- setiap region berada di dalam satu sumber dan satu run MTRR;
- halaman APIC tidak ada di region mana pun;
- indeks PAT mengikuti §13.3;
- `lapisid_npt_space_build` menerima daftarnya untuk capability yang sama (dipaku test, §13.8).

Yang tidak dibuktikan:

- **Routing.** Fungsi ini tidak memodelkan apakah sebuah alamat menuju DRAM atau MMIO (TOP_MEM, TOP_MEM2, IORR, RdMem/WrMem, §7.9), juga kombinasi routing dan tipe yang reserved di Table 7-13. Zona DRAM/MMIO dari TOP_MEM, TOP_MEM2 dan IORR kini ditetapkan terpisah (§17). Bit RdMem/WrMem fixed range tidak ditafsirkan dan tidak dibandingkan. Bit itu hanya terbaca selama MtrrFixDramModEn diset, dan gate membolehkan nilai itu berbeda antar LP.
- **Range sumber.** Fungsi hanya membentuk region dari range yang diberikan. Apa yang boleh dicapai guest adalah keputusan pemilik (§13.7).
- **WC+.** WC guest di memori bertipe MTRR WP, WT atau WB menjadi WC+ (§13.3), sehingga berbeda dari native.
- **Penggabungan.** `regions_check` tidak membuktikan bahwa region bersebelahan sudah digabung. Daftar yang lebih terpecah dari hasil build tetap lolos.
- **Kebenaran capture.** Platform layer yang membaca MSR di setiap LP belum ada.

### 13.6 Kewajiban platform layer dan runtime

- Di setiap LP, sebelum LapisID mengubah register mana pun, baca MTRRcap, MTRRdefType, kesebelas register fixed range, pasangan variabel 0..VCNT−1, TOP_MEM2 dan APIC_BASE, serta TOP_MEM dan IORR untuk zona (§17.9). Register yang tidak ada dicatat 0, yaitu fixed range tanpa MTRRcap.FIX dan pasangan mulai VCNT. SYSCFG diambil dari capture gate SVM.
- Bangun peta setelah gate `OK`, dari capture LP yang sama yang diterima gate. Sejak §15 `check_launch` membangunnya sendiri dari bukti platform, sehingga pemanggil cukup menyerahkan capture itu.
- Muat PAT host yang diberikan ke build region di setiap LP sebelum VMRUN pertama, dengan PA0 = WB (§9.5). PAT itu tidak diubah selama LP mana pun dapat menjalankan guest.
- Tulisan guest ke MTRR, SYSCFG, TOP_MEM2, IORR dan APIC_BASE tetap di-intercept (lantai §8.4). Perubahan tipe atau halaman APIC setelah build membatalkan peta dan daftar region, sedangkan NPT desain B tidak berubah setelah launch (§9.4 langkah 5). Handler tulisan itu belum ada (§13.7).
- Jalankan lagi `lapisid_npt_regions_check` tepat sebelum publikasi. Sejak §14, `check_launch` menjalankannya sendiri atas region space dengan PAT host yang diberikan pemanggil, dan sejak §15 dengan peta yang dibangunnya sendiri. Pemanggil tetap wajib memuat PAT yang sama itu di setiap LP.
- Siapkan stack yang cukup. Di target UEFI (Clang `-O1`, `x86_64-pc-windows-msvc`), frame `lapisid_mtrr_map_build` 2568 byte dan frame `compute_runs` di bawahnya 952 byte, jadi sekitar 3,5 KiB untuk build peta. Frame setiap fungsi build region di bawah 256 byte. Untuk `check_launch`, yang sejak §15 membangun peta di dalam frame-nya sendiri, total yang terukur 5816 byte (§15.5), dan 5896 byte sejak zona ikut dibangun di sana (§20.5).

### 13.7 Keputusan pemilik

Pemilik mendelegasikan ketiga keputusan pertama di bawah pada 2026-12-17 (§14.1). Keputusannya dicatat di §16: peta zona teraudit untuk butir 1, x2APIC lewat setelan firmware untuk butir 2, dan bayangan MTRR yang diperiksa untuk butir 3. Rekomendasi butir 1 dan 3 di bawah tidak dipakai lagi. Pilihan di bawah tetap dicatat sebagai latar keputusan itu.

1. **Range yang boleh dicapai guest.** Ini blocker untuk pemanggil `lapisid_npt_regions_build`. Pilihannya:
   - (A) **Range yang didaftar:** RAM dan MMIO dari memory map UEFI, aperture memori root bridge PCI (misalnya dari `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL.Configuration`), dan MMIO platform yang disebut tabel ACPI. Akses lain menjadi #VMEXIT(NPF). NPT desain B tidak berubah setelah launch, jadi alamat yang tidak didaftar tidak dapat ditambahkan kemudian. Handler NPF hanya dapat mengemulasi atau menghentikan guest. Pilihan ini sesuai aturan fail-closed. Akibatnya, perangkat dengan MMIO yang tidak didaftar membuat Windows gagal.
   - (B) **Seluruh ruang alamat** sampai 2^lebar, kecuali range ledger dan halaman APIC. Setiap alamat berperilaku seperti native, tetapi MMIO setiap perangkat dilewatkan tanpa audit per perangkat. Dengan leaf 2 MiB pilihan ini membutuhkan 262.657 tabel, di atas batas pool 65536 (§9.7). Karena itu (B) membutuhkan leaf 1 GiB, yang belum diimplementasikan.

   Rekomendasi: (A). Hanya (A) yang sesuai aturan `CLAUDE.md` bahwa passthrough memerlukan audit per kelas, perangkat dan revisi firmware. Sumber aperture dan pencocokannya dengan revisi firmware saat launch perlu dirancang tersendiri.
2. **Mode APIC dan halaman xAPIC.** Halaman local APIC selalu dibuang dari NPT. Dalam mode xAPIC, setiap akses guest ke register APIC (EOI, ICR, timer) menjadi #VMEXIT(NPF), dan runtime harus mendekode lalu mengemulasi instruksinya. Biayanya satu exit per interrupt. Dalam mode x2APIC, register APIC adalah MSR, dan MSRPM menentukan mana yang exit. Mode Windows di lab belum diketahui (§8.8). Pilihannya:
   - menerima biaya NPF dengan emulator MMIO APIC;
   - memakai AVIC, yang memerlukan review APM tersendiri;
   - mewajibkan mode x2APIC. Pilihan ini mengubah setelan firmware atau boot Windows, jadi memerlukan persetujuan pemilik.
3. **Tulisan guest ke MTRR.** Lantai §8.4 men-intercept tulisan itu, tetapi handler-nya belum ada. Peta dan NPT tidak berubah setelah launch, jadi tulisan yang mengubah tipe tidak dapat diterapkan. Pilihannya:
   - menerima hanya tulisan yang nilainya sama dengan nilai yang di-capture (tanpa efek), dan menolak selebihnya secara fail-closed;
   - menyimpan nilai bayangan yang dikembalikan ke RDMSR guest tanpa diterapkan, sehingga tipe yang diharapkan guest berbeda dari tipe sebenarnya.

   Rekomendasi: pilihan pertama. Belum diukur apakah Windows menulis MTRR di platform lab, dan dengan nilai apa.
4. **IOIO_PROT** diputuskan pemilik 2026-12-17: pilihan A (§8.8, §18).

### 13.8 Bukti

- **Test.** Lima fungsi test baru di `tests/unit/test_native.c`: `test_mtrr_map_build`, `test_mtrr_map_failures`, `test_mtrr_map_check_and_type`, `test_npt_regions_build` dan `test_npt_regions_check`. Jumlah `REQUIRE` naik dari 2313 ke 2570, dan fungsi test dari 51 ke 56. Nilai MTRR sintetis mengikuti bentuk program firmware AMD, bukan capture. Bentuk itu adalah conventional memory WB, video legacy UC, ROM WP dan UC serta BIOS WP di fixed range, WB variabel di 3,25 GiB bawah, frame buffer WC di atasnya, UC sebagai tipe default, dan TOP_MEM2 di 17 GiB dengan Tom2ForceMemTypeWB. Yang diuji:
  - Peta fixture dibandingkan run demi run dengan daftar (start, tipe) yang ditulis tangan. Byte pertama dan terakhir setiap run diperiksa lewat `lapisid_mtrr_map_type`.
  - Setiap dari ke-88 fixed range dijadikan satu-satunya range UC di antara WB. Posisinya dibandingkan dengan tabel base dan langkah yang ditulis dari Table 7-7, bukan dari kode.
  - Setiap aturan tipe diuji:
    - E 0, FE 0 dan FIX 0;
    - prioritas fixed range di bawah 1 MiB;
    - overlap WT/WB, UC/WB dan UC/WB/WT;
    - TOP_MEM2 di 4 GiB, satu unit 8 MiB di atasnya, di atas 2^48, dan tanpa Tom2ForceMemTypeWB;
    - range variabel yang menimpa WB dari TOP_MEM2;
    - range UC di 4 GiB.
  - Nilai mentah yang berbeda antar LP tanpa mengubah tipe tetap lolos: pasangan yang mengulang range lain, pasangan berisi bit tetapi dengan V 0, bit TOP_MEM2 di luar 51:23, bit mask 51:48, BSC, serta RdMem/WrMem dengan MtrrFixDramModEn hanya di LP 1. VCNT 4 di kedua LP juga lolos. Dengan SME, lebar efektif 43 tidak mengubah lebar peta (48, lebar fisik capability).
  - Setiap alasan kegagalan 1..11 punya kasus dengan status, alasan dan LP yang tepat, dengan dan tanpa `report`, dan tanpa tulisan ke peta. Urutan antar LP dan antar alasan juga diuji, termasuk prefix: LP 1 dengan run LP 0 tanpa run terakhir, dan sebaliknya.
  - `lapisid_mtrr_map_check` menolak setiap field yang tidak akan ditulis build. Lebar 1 diterima dan 0 ditolak, begitu pula 128 run diterima dan 129 ditolak.
  - Daftar region fixture (8 sumber, 11 region) dibandingkan entri demi entri dengan daftar yang ditulis tangan. Daftar itu lalu dibangun menjadi space NPT yang lolos audit dan binding. Lookup di sekitar tepi sumber dan potongan memastikan halaman APIC, celah antar sumber dan range ledger tidak present, dan izinnya sesuai sumber.
  - Setiap langkah build region dan setiap aturan `regions_check` punya kasus gagal tanpa tulisan. Batasnya juga diuji: 1024 sumber atau region diterima dan 1025 ditolak; sumber yang berakhir tepat di 2^48 diterima, dan yang dimulai di 2^48 ditolak; lebar guest 40 membatasi sumber dan region pada 2^40. Potongan bersebelahan dengan izin atau flag audit berbeda tidak digabung.
  - `lapisid_npt_space_address_bits` memberi 48 untuk capability fixture, dan 0 untuk capability yang ditolak maupun NULL.
- **Defect `__chkstk` (ditemukan gate sebelum komit).** Versi pertama `lapisid_mtrr_map_build` menyimpan peta kandidat (2080 byte) dan dua daftar run (masing-masing 2048 byte) di stack, sekitar 6,5 KiB. Untuk target `x86_64-pc-windows-msvc`, frame 4096 byte atau lebih memanggil probe `__chkstk`. UEFI tidak punya CRT yang menyediakannya. Repro: `sh tools/test-native-msvc-target.sh` gagal link dengan `undefined reference to '__chkstk'` dari `mtrr_map.obj`. Perbaikan: `compute_runs` membandingkan run LP berikutnya dengan run LP 0 sambil menghitungnya, sehingga daftar kedua tidak diperlukan. Frame kini 2568 dan 952 byte (§13.6), dan objeknya tidak mereferensikan `__chkstk`. Gate msvc-target yang link tanpa CRT menjadi regression test-nya.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_mtrr.py`, di luar repo. Ada 177 mutan: 115 pada `mtrr_map.c`, 61 pada `npt_regions.c` dan 1 pada `lapisid_npt_space_address_bits`. Terhadap test akhir, 175 mati dan 2 bertahan sesuai prediksi sebelum run. Verdict-nya identik di Clang 16.0.6 dan GCC 13.2.0.
  - MT36 menghapus penjepitan akhir TOP_MEM2 ke 2^lebar. Batas di atas 2^lebar sudah dilewati saat run dibentuk, dan tipe hanya dihitung untuk alamat di bawah 2^lebar.
  - MT80 membandingkan run melewati jumlah run LP 0. Di sana entri kandidat nol, dan tidak ada run selain yang pertama yang dimulai di 0, sehingga perbandingannya tetap berbeda.
  - Tiga mutan mati karena timeout 180 detik, bukan karena `REQUIRE`. Build region berputar tanpa akhir bila sumber di luar lebar diterima (RG12, RG13) atau bila run yang dimulai tepat di alamat yang dicari dilewati (RG61). Artinya, terminasi build region bergantung pada pemeriksaan sumber yang mendahuluinya.
  - Dua mutan mati karena access violation, bukan karena `REQUIRE`: MT65 (`svm_captures` NULL) dan MT115 (output NULL di `lapisid_mtrr_map_type`). Pemeriksaan yang dihapus adalah satu-satunya penjaga sebelum dereferensi.
  - MT64 menganggap input NULL sebagai range di 0. Mutan ini mati oleh `REQUIRE` hanya karena `report` test berada di bawah akhir range itu, sekitar 1 TiB. Di lingkungan dengan alamat yang lebih tinggi, mutan ini akan bertahan.
  - Run pertama menemukan satu celah test (RG09). Kasus base tidak selaras, baik untuk sumber maupun untuk `regions_check`, juga melewati awal range berikutnya. Akibatnya aturan overlap menolaknya lebih dulu, dan mutan yang menghapus pemeriksaan keselarasan base bertahan di kedua compiler. Kedua kasus kini memperkecil ukuran satu halaman, sehingga hanya keselarasan yang dilanggar, dan mutan itu mati.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 13.9 Risiko terbuka

- **Runtime belum ada.** Belum ada pengambilan MSR per LP, pembacaan memory map UEFI, pemuatan PAT host, maupun pemanggil. Sejak §14 `check_launch` menjalankan `regions_check` sendiri.
- **Keputusan (§14.1, §16).** Keputusan 2 sudah diterapkan: launch mewajibkan x2APIC. Keputusan 1 (range sumber, untuk pemanggil build region) dan 3 (handler tulisan MTRR) dicatat di §16, tetapi kodenya belum ada.
- **WC+** tetap berbeda dari native (§13.3).
- **Routing tidak dimodelkan** (§13.5).
- **MTRR lab belum dibaca.** Fixture berbentuk program firmware AMD, bukan nilai lab. Launch ditolak sampai diaudit bila firmware lab memprogram salah satu dari ini: overlap yang tidak terdefinisi, tipe yang berbeda antar LP, atau halaman APIC yang bukan UC.
- **Test memakai dua LP.** Lab punya 16 LP. Aturan keseragaman sama untuk setiap LP setelah LP 0, tetapi tidak ada test dengan 16 capture MTRR.

## 14. Langkah 4 (desain B) — keputusan delegasi pemilik dan pengikatan peta MTRR ke launch

Status 2026-12-17: **host-side saja.** `lapisid_vmcb_check_launch` kini memeriksa daftar region space terhadap peta MTRR dan PAT host, lalu mewajibkan mode x2APIC, sebelum VMCB mana pun diperiksa. Tidak ada pemanggil, pengambilan MSR, atau pemuatan PAT.

### 14.1 Keputusan yang didelegasikan

Pada 2026-12-17 pemilik mendelegasikan ketiga keputusan §13.7: "keputusan saya untuk ke 3 point, bebas sebagusnya project ini berjalan, saya memberi kebebeasan untuk komputer ini". Delegasi itu mencakup keputusan desain. Ia tidak mencakup perubahan firmware, boot atau setelan keamanan, yang menurut `CLAUDE.md` tetap memerlukan persetujuan khusus. Keputusan yang kelak membutuhkan perubahan seperti itu dicatat sebagai tindakan pemilik, bukan dijalankan.

**Keputusan 2 — mode APIC: x2APIC wajib saat launch.** Diterapkan di `check_launch` langkah 8 (§14.2). Alasannya:

- **Biaya exit.** Kewajiban INIT (`vmcb.h`) mengharuskan setiap tulisan ICR guest sampai ke runtime. Di mode x2APIC, ICR adalah MSR 830h, dan MSRPM menentukan MSR mana yang exit. Kelak hanya MSR yang memang harus dimediasi yang exit, misalnya ICR untuk IPI, sedangkan EOI, TPR dan timer dapat dilewatkan. Di mode xAPIC, halaman APIC harus dibuang dari NPT (§13.1), sehingga setiap akses menjadi #VMEXIT(NPF) yang harus didekode dan diemulasi, termasuk EOI di setiap interrupt. Biaya satu exit per interrupt bertentangan dengan sasaran mengurangi overhead VM-exit (`CLAUDE.md`). Biaya itu juga membuat perbedaan timing yang dapat diamati. Emulator itu pun belum ada.
- **AVIC tidak dipilih.** AVIC memvirtualisasi APIC: guest berbicara dengan APIC virtual lewat halaman backing, sehingga interrupt fisik harus dirutekan lewat hypervisor. Itu desain virtualisasi interrupt penuh, bukan hypervisor passthrough yang tipis. AVIC juga memerlukan review APM tersendiri dan dukungan per model.
- **Fail-closed.** Selama tidak ada handler xAPIC, launch dalam mode xAPIC akan membuat permulaan AP oleh Windows (INIT-SIPI lewat ICR di halaman APIC) berakhir di exit tanpa handler. Penolakan `UNSUPPORTED` sebelum VMRUN adalah kegagalan yang tertutup. Bila kelak ada handler xAPIC yang terukur biayanya, pemeriksaan ini dapat dilonggarkan.

Akibatnya, platform yang firmware-nya menyerahkan LP dalam mode xAPIC ditolak saat launch. Mode yang menentukan adalah mode saat capture, sebelum Windows berjalan. Mode Windows di lab belum diketahui (§8.8). Ada dua jalan ke x2APIC, dan keduanya belum dijalankan:

- **Setelan firmware "Local APIC Mode" = x2APIC.** Ini tindakan pemilik pada setelan firmware dan memerlukan persetujuan khusus saat aktivasi. *Sejak §16.3 ini satu-satunya jalan, bersama IOMMU yang menyala.*
- **Loader mengeset EXTD di setiap LP sebelum capture.** Ini perlu dirancang tersendiri, karena kode firmware yang masih berjalan, misalnya MP services, mungkin mengandalkan mode xAPIC. *Jalan ini ditarik di §16.3.*

Tulisan guest ke APIC_BASE tetap di-intercept (lantai MSRPM, §8.4). Selama `msr_policy.h` menandainya `AUDIT_REQUIRED`, tulisan itu menghentikan aktivasi. Handler-nya kelak hanya boleh menerima tulisan yang mempertahankan AE, EXTD dan base. Selebihnya fail-closed, karena guest yang keluar dari mode x2APIC akan kembali memakai halaman APIC yang tidak punya handler.

**Keputusan 1 (range sumber) dan keputusan 3 (tulisan MTRR guest)** belum dicatat saat potongan ini dikomit, karena analisis independennya masih berjalan. Tidak ada kode potongan ini yang bergantung padanya: build region belum punya pemanggil, dan handler MSR belum ada. *Keduanya kini dicatat di §16, bersama koreksi atas keputusan 2 (prasyarat IOMMU).*

### 14.2 Pengikatan ke `lapisid_vmcb_check_launch`

`lapisid_vmcb_check_launch` kini menerima dua argumen baru: peta MTRR (`map`) dan nilai PAT host (`host_pat`) yang dimuat launcher di setiap LP sebelum VMRUN pertama. Dua langkah baru disisipkan antara binding (langkah 6) dan pemeriksaan VMCB per LP (kini langkah 9), seperti di §9.4. *Sejak §15 argumen `map` diganti bukti platform, dan peta dibangun di dalam `check_launch`. Langkah 7 dan 8 di bawah menjadi langkah 10 dan 11, dan pemeriksaan VMCB menjadi langkah 12.*

- **Langkah 7.** `lapisid_npt_regions_check` dijalankan atas `space->regions` dengan capability, peta dan PAT host itu, dan statusnya dikembalikan. Status itu `INVALID_ARGUMENT` untuk peta yang ditolak `lapisid_mtrr_map_check` atau PAT host yang cacat. Status itu `AUDIT_REQUIRED` untuk peta milik capability lain (lebar atau jumlah LP berbeda), potongan WC tanpa entri WC, region yang memuat halaman APIC atau melintasi dua tipe MTRR, dan indeks PAT yang salah.
- **Langkah 8.** Peta harus mencatat mode x2APIC; bila tidak, hasilnya `UNSUPPORTED` (keputusan 2, §14.1).

Keduanya milik grup, bukan satu LP, sehingga kegagalannya dicatat dengan `LAPISID_LP_INDEX_UNKNOWN`. Langkah 7 datang setelah binding karena region baru bermakna untuk space yang masih terikat ke ledger dan sudah diaudit. Langkah 7 datang sebelum langkah 8 karena field mode hanya dibaca dari peta yang sudah lolos pemeriksaan. Keduanya datang sebelum VMCB mana pun diperiksa. Selain catatan kegagalan di grup, tidak ada yang ditulis; peta dan region hanya dibaca.

Yang tidak dibuktikan langkah ini:

- **PAT host benar-benar dimuat.** `host_pat` adalah janji pemanggil. Pemuatan ke MSR 277h di setiap LP tetap kewajiban runtime (§9.5, §13.6).
- **Peta berasal dari capture yang diterima gate.** Peta terikat ke capability hanya lewat lebar dan jumlah LP. `check_launch` tidak membangun ulang peta dari capture MTRR. Peta dari capture lain dengan lebar dan jumlah LP yang sama tetap lolos. *Ditutup di §15: peta kini dibangun dari capture.*
- **Range sumber.** Region diperiksa terhadap tipe memori, bukan terhadap kebijakan apa yang boleh dicapai guest (keputusan 1).

### 14.3 Bukti

- **Test.** `test_vmcb_check_launch` kini memakai space dari 11 region fixture MTRR (23 tabel), peta dengan kedua LP dalam mode x2APIC, dan `LAPISID_NPT_HOST_PAT_EXAMPLE`. Semua kasus lama tetap dengan ekspektasi yang sama. Jumlah `REQUIRE` naik dari 2570 ke 2625. Kasus baru:
  - peta NULL di loop argumen NULL. Peta NULL dengan grup VMX tetap memberi `INVALID_ARGUMENT`, jadi langkah 2 mendahului langkah 4;
  - peta yang ditolak `lapisid_mtrr_map_check` (belum dibangun, EXTD 2): `INVALID_ARGUMENT`. Peta tiga LP atau 47 bit: `AUDIT_REQUIRED`;
  - PAT host dengan PA0 UC atau PA1 bertipe reserved 2: `INVALID_ARGUMENT`. Tanpa entri WC, atau entri WC terendah PA2 sedangkan region WC memakai PA1: `AUDIT_REQUIRED`. Entri WC kedua di PA3 tidak mengubah apa pun (`OK`);
  - empat daftar region yang diterima `lapisid_npt_space_build` tetapi ditolak pemeriksaan region, semuanya `AUDIT_REQUIRED`: potongan WC dan UC frame buffer digabung, halaman APIC dipetakan, potongan WC dengan indeks PAT 0, dan region terakhir (memori UC) dengan indeks PAT 1 (WC host);
  - peta mode xAPIC: `UNSUPPORTED`. Dengan PAT host cacat hasilnya tetap `INVALID_ARGUMENT` (langkah 7 lebih dulu). Dengan VMCB LP 0 yang diubah hasilnya tetap `UNSUPPORTED` tanpa LP (langkah 8 sebelum langkah 9);
  - urutan dengan peta yang belum dibangun: LP yang belum melapor, grup VMX, satu halaman tabel tambahan di ledger, dan ledger tiga LP masing-masing memberi statusnya sendiri. Peta itu ditolak sebelum VMCB LP 0 yang diubah.

  Setiap penolakan hanya menulis catatan grup. VMCB, record LP, ledger dan record-nya, space, tabel, region dan peta dibandingkan sebelum dan sesudah.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_launch2.py`, di luar repo. Alat itu memakai ke-47 mutan `run_mutants_launch.py`; L02 dan L36 ditulis ulang untuk teks baru. Ada 15 mutan baru (L41–L55) untuk langkah 7 dan 8: dilewati, status diganti, kegagalan dibebankan ke LP 0, urutan ditukar atau dipindah, region terakhir dilewati, dan PAT contoh menggantikan argumen. Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 61 dari 62 mati (`run17-launch2.txt`, `run17-launch2-gcc.txt`).
  - Yang bertahan hanya L52 (`x2apic_mode != 1` menjadi `== 0`), sesuai prediksi sebelum run. Keduanya hanya berbeda untuk EXTD 2 atau lebih, dan nilai itu sudah ditolak `lapisid_mtrr_map_check` di langkah 7.
  - Dua kasus ditambahkan sebelum run agar mutan yang direncanakan dapat mati. Peta NULL dengan grup VMX diperlukan untuk L41: tanpa kasus itu, peta NULL juga ditolak di langkah 7 dengan status dan LP yang sama. Varian region terakhir diperlukan untuk L51: semua varian lain rusak di tengah daftar.
  - Empat mutan lama mati karena access violation, sama seperti run4: L01, L03, L11 dan L28. Semua mutan baru mati oleh `REQUIRE`.
  - Modul `mtrr_map.c` dan `npt_regions.c` tidak berubah, dan test-nya hanya bertambah. Hasil mutasi §13.8 tetap berlaku.

### 14.4 Risiko terbuka

- **Platform xAPIC ditolak saat launch** sampai setelan firmware di §16.3 dijalankan.
- **Peta tidak dibangun ulang dari capture saat launch (§14.2).** Ditutup di §15: capture gate, pencocokan daftar LP firmware dan capture MTRR kini diikat ke `check_launch`, dan capability serta peta dihitung ulang dari capture yang sama.
- **PAT host** tetap janji pemanggil sampai runtime memuatnya (§9.5).
- **Keputusan 1 dan 3** dicatat di §16. Kodenya belum ada.

## 15. Langkah 4 (desain B) — bukti platform di launch (`lapisid_svm_launch_evidence`, `src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-17: **host-side saja.** `lapisid_vmcb_check_launch` kini menerima capture yang dipakai gate, kedua daftar LP firmware dan capture MTRR. Ia menghitung ulang capability, mencocokkan daftar firmware dan membangun peta MTRR sendiri, sebelum region diperiksa. Belum ada pemanggil, pengambilan CPUID atau MSR per LP, maupun pembacaan MP services dan MADT di UEFI.

### 15.1 Celah yang ditutup

Sebelum potongan ini, `check_launch` menerima capability dan peta MTRR sebagai hasil yang sudah dihitung pemanggil. Keduanya terikat ke platform hanya lewat lebar dan jumlah LP (§14.2):

- capability dari capture lain dengan lebar dan jumlah LP yang sama lolos binding;
- peta dari capture MTRR lain dengan lebar dan jumlah LP yang sama lolos `regions_check`;
- pencocokan daftar LP firmware (§10, GATE4-01 (a)) tidak punya pemanggil, sehingga launch tidak bergantung padanya.

Jadi pemanggil yang memakai capability dari capture lama, atau melewatkan pencocokan firmware, tidak terdeteksi.

### 15.2 API dan urutan

`lapisid_svm_launch_evidence` (`vmcb.h`) berisi pointer ke profil referensi, capture SVM, capture MTRR, daftar MP services dan struktur prosesor MADT, ditambah jumlah entri kedua daftar firmware. Sejak §20 ia juga membawa memory map UEFI dan potongan perangkat beserta jumlahnya, dan sejak §21 snapshot ACPI, sehingga ukurannya 80 byte tanpa padding; test mengunci ukuran itu. Entri i kedua array capture adalah LP i, yang di-capture di ProcessorNumber i firmware, dan setiap array berisi sejumlah LP grup.

`check_launch` memakainya dalam tiga langkah baru antara jumlah LP ledger (langkah 6) dan region (kini langkah 10), seperti di §9.4:

- **Langkah 7.** Gate dijalankan ulang atas profil dan capture SVM. Bila gagal, statusnya dikembalikan dan dicatat ke LP yang disebut report gate. Lalu capability hasil gate harus sama dengan capability argumen di setiap field (`AUDIT_REQUIRED`, tanpa LP). Perbandingannya per field, bukan per byte, karena isi padding tidak ditentukan.
- **Langkah 8.** Capture yang sama dicocokkan dengan kedua daftar firmware (`lapisid_svm_firmware_lp_match`). Status dan LP diambil dari report-nya. Sejak §21 langkah ini diawali pemeriksaan snapshot ACPI dan pengikatan daftar MADT ke MADT snapshot, keduanya dicatat terhadap LP tidak dikenal.
- **Langkah 9.** Peta MTRR dibangun dari capability, SYSCFG capture SVM yang sama dan capture MTRR (`lapisid_mtrr_map_build`). Status dan LP diambil dari report-nya. Peta inilah yang diperiksa di langkah 10 dan 11. Sejak §20 langkah ini juga membangun zona DRAM/MMIO dari capture yang sama.

Alasan urutannya:

- Langkah 7 mendahului langkah 8, karena pencocokan firmware mensyaratkan capture yang sudah diterima gate (`firmware_lp_match.h`).
- Langkah 9 memakai capability argumen, yang sejak langkah 7 sama dengan capability gate di setiap field.
- Ketiganya datang setelah binding dan jumlah LP ledger. Dengan begitu gate dijalankan ulang tepat untuk jumlah LP grup, yang sudah terbukti sama dengan jumlah LP ledger dan capability.
- Ketiganya datang sebelum region dan VMCB, karena region diperiksa terhadap peta hasil langkah 9.

Report ketiga fungsi itu adalah variabel lokal `check_launch`, jadi tidak dapat overlap dengan input pemanggil. Menurut header masing-masing, report ditulis pada setiap return kecuali bila overlap dengan input. Karena itu LP yang dicatat selalu LP yang ditulis fungsi itu.

### 15.3 Yang dibuktikan dan yang tidak

`OK` dari `check_launch` kini juga berarti:

- capability yang dipakai untuk menyiapkan setiap VMCB adalah capability gate untuk capture yang diserahkan, termasuk topologi profil v2 (§12);
- capture itu cocok dengan daftar LP MP services dan MADT;
- region space cocok dengan peta MTRR yang dibangun dari capture MTRR yang diserahkan, dan peta itu mencatat mode x2APIC.

Yang tidak dibuktikan:

- **MAC profil.** `check_launch` tidak memverifikasi HMAC profil. Profil harus sudah diautentikasi dari bundle v2 (`tools/lapisid_reference_profiles.py`). Parser runtime-nya belum ada.
- **Capture sama dengan hardware.** Bukti adalah salinan yang dibuat platform layer. `check_launch` tidak membaca CPUID, MSR atau tabel firmware, jadi capture yang dipalsukan secara konsisten tetap lolos. Capture lain dari capture yang dipakai menyiapkan VMCB hanya tertangkap bila capability-nya berbeda, atau bila peta dan daftar firmware-nya tidak cocok.
- **Keadaan sejak capture.** Register yang berubah antara capture dan VMRUN tidak terlihat. Tulisan guest ke MSR itu tetap di-intercept (§8.4).
- **Tiga field yang tidak dapat berbeda sendirian.**
  - Jumlah LP sudah diikat binding ke ledger, sehingga perbedaannya selalu ditolak di langkah 6.
  - Flag enkripsi memori tidak dapat berbeda sendirian di antara dua capability yang lolos pemeriksaan capability. Tanpa enkripsi C-bit-nya 0, dan dengan enkripsi C-bit-nya setidaknya lebar efektif.
  - Flush pertama (`npt_change_tlb_control`) ditentukan oleh bit FlushByAsid di EDX fitur, baik oleh pemeriksaan capability di langkah 3 maupun oleh gate. Jadi dua capability dengan EDX yang sama selalu punya flush pertama yang sama.

  Perbandingan ketiga field tetap ada, tetapi mutasinya ekuivalen (§15.6).
- **Lebar fisik, lebar efektif dan C-bit** hanya dapat berbeda sendirian bila enkripsi memori aktif di kedua capability. Tanpa enkripsi, lebar efektif sama dengan lebar fisik dan C-bit 0. Test memakai bukti dengan SYSCFG.MemEncryptionModEn untuk ketiganya.

### 15.4 Kewajiban platform layer dan runtime

- Simpan bukti tanpa perubahan dari capture sampai keputusan launch, di memori yang tidak dapat ditulis Windows biasa (`CLAUDE.md`).
- Capture i diambil di ProcessorNumber i (§10.5), dan setiap array berisi sejumlah LP grup.
- Daftar MADT berisi setiap struktur tipe 0 dan 9 menurut urutan tabel, seperti hasil `lapisid_madt_parse`.
- Profil adalah profil v2 terautentikasi yang sama dengan profil gate pertama.
- Siapkan stack menurut §20.5. Angka §15.5 diukur sebelum §20.

### 15.5 Stack

Angka di bagian ini diukur sebelum §20. Sejak zona ikut dibangun di frame yang sama, frame `check_launch` 80 byte lebih besar dan rantai terdalamnya 5896 byte; angka terbarunya di §20.5.

Peta MTRR (2080 byte) kini berada di frame `check_launch`. Pengukuran memakai `-O1` x86-64 dan `-fstack-usage`. Untuk GCC, rantai panggilan diambil dari `-fcallgraph-info=su`; untuk Clang, dari instruksi call di assembly. Rekursi `walk_table` dihitung empat level:

| Compiler | Frame `check_launch` | Frame `lapisid_mtrr_map_build` | Rantai terdalam |
|---|---|---|---|
| GCC 13.2.0 (x86_64-w64-mingw32) | 2336 byte | 3472 byte | 5816 byte, lewat `add_boundary` (8 byte) |
| Clang 16.0.6, target default dan `x86_64-pc-windows-msvc` | 2296 byte | 2568 byte | 5816 byte, lewat `compute_runs` (952 byte) |

Tidak ada frame yang mencapai 4096 byte, batas probe `__chkstk` di target MSVC (§13.8). Karena itu gate msvc-target, yang link tanpa CRT, tetap menjadi regression test-nya. Angka ini berubah bersama kode dan compiler. Alatnya, `lapisid-work/round17/stack/measure.sh` dan `deepest.py`, berada di luar repo dan hanya mengompilasi.

### 15.6 Bukti

- **Test.** `test_vmcb_check_launch` kini membuat seluruh bukti dari satu set capture:
  - profil dan capture gate dua LP dengan SYSCFG fixture MTRR;
  - capture yang sama tanpa FlushByAsid, untuk capability legacy;
  - capture MTRR fixture dengan EXTD di kedua LP;
  - daftar firmware fixture §10.

  Capability, capability legacy dan peta yang diharapkan diturunkan dari capture itu, bukan ditulis terpisah. Jumlah `REQUIRE` naik dari 2625 ke 2691. Kasus baru:
  - bukti NULL, dan setiap pointer NULL di dalamnya, dengan grup VMX: `INVALID_ARGUMENT`, jadi langkah 2 mendahului langkah 4. Dengan grup SVM hasilnya sama, karena fungsi yang dipanggil juga menolaknya;
  - gate: LP 1 dengan EFER.SVME (`AUDIT_REQUIRED`, LP 1), microcode profil yang berbeda (`UNSUPPORTED`, LP 0), dan topologi profil tiga LP (`AUDIT_REQUIRED`, tanpa LP);
  - kesamaan capability, semuanya `AUDIT_REQUIRED` tanpa LP:
    - capability legacy dengan capture lab, dan sebaliknya;
    - satu field diubah: revisi SVM, jumlah ASID, ECX fitur, EDX fitur tanpa DecodeAssists, dan lebar guest 52;
    - dengan enkripsi memori aktif: lebar fisik 47, C-bit 50, dan lebar efektif 44 dengan ledger dan space selebar itu.

    Setiap capability itu lolos pemeriksaan capability dan binding, dan VMCB-nya sendiri lolos, sehingga hanya perbandingan yang menolaknya. Launch dengan enkripsi aktif (lebar efektif 43) sendiri `OK`;
  - daftar firmware:
    - `UNSUPPORTED`, tanpa LP: entri MP 1 nonaktif, dan struktur MADT tambahan yang hanya Online Capable;
    - `AUDIT_REQUIRED`, tanpa LP: satu entri MP untuk dua LP, dan struktur MADT ketiga yang enabled untuk ID tanpa capture;
    - `AUDIT_REQUIRED`, LP 1: ID prosesor lain di entri 1, LP 1 dalam paket sendiri, dan MADT yang hanya menyebut LP 0;
  - capture MTRR, semuanya `AUDIT_REQUIRED`:
    - LP 1: MTRRdefType LP 1 dengan bit MBZ, frame buffer LP 1 WB, dan LP 1 dalam mode xAPIC;
    - tanpa LP: range WB di atas halaman APIC di kedua LP, dan frame buffer UC di kedua LP, yang membangun peta yang tidak cocok dengan region WC space;
  - urutan:
    - LP yang belum melapor, grup VMX, binding dan jumlah LP ledger sebelum gate;
    - gate dan kesamaan sebelum daftar firmware;
    - kesamaan sebelum capture MTRR;
    - grup dan daftar firmware sebelum capture MTRR;
    - capture MTRR sebelum PAT host dan sebelum VMCB LP 0.

  Kasus peta lama (belum dibangun, EXTD 2, tiga LP, 47 bit) diganti kasus capture MTRR, karena peta tidak lagi menjadi argumen. Setiap penolakan hanya menulis catatan grup. Bukti dibandingkan sebelum dan sesudah, bersama VMCB, record LP, ledger, space, tabel dan region.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_launch3.py`, di luar repo. Ada 100 mutan:
  - 47 mutan `run_mutants_launch.py`; L02, L07 dan L36 ditulis ulang untuk teks baru;
  - 13 dari L41–L55 `run_mutants_launch2.py`. L41 kini untuk bukti NULL, dan L50 dipotong ulang dari teks file. L49 dan L54 tidak dapat ditulis lagi: keduanya memindahkan pemeriksaan region ke sebelum binding atau jumlah LP ledger, padahal peta kini baru ada setelah build;
  - 40 mutan baru, E01–E40:
    - E01–E05: setiap pointer bukti NULL;
    - E06–E09: gate (kegagalan diabaikan, LP, status, satu LP lebih sedikit);
    - E10–E13: kesamaan (dilewati, LP, status, capability dibandingkan dengan dirinya);
    - E14–E24: setiap field `capability_equal`;
    - E25–E29: daftar firmware (dilewati, LP, status, kedua jumlah entri);
    - E30–E34: peta (kegagalan diabaikan, LP, status, satu LP lebih sedikit, salinan capability gate);
    - E35–E40: urutan (bukti sebelum binding, daftar firmware sebelum gate, peta sebelum daftar firmware, peta sebelum kesamaan, jumlah LP ledger sesudah bukti, dan bukti sesudah loop VMCB).

  Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 94 dari 100 mati (`run18-launch3.txt`, `run18-launch3-gcc.txt`). Yang bertahan:
  - **Diprediksi sebelum run sebagai ekuivalen** (`run18-launch3-predictions.txt`):
    - L52, seperti di §14.3;
    - E14 (jumlah LP) dan E22 (flag enkripsi), lihat §15.3;
    - E32 (status peta diganti `AUDIT_REQUIRED`). Setiap kegagalan build peta yang masih dapat terjadi setelah langkah 1 sampai 8 memang `AUDIT_REQUIRED`;
    - E34 (peta dibangun dengan salinan capability gate), yang sama di setiap field.
  - **Tidak diprediksi:** E24 (flush pertama tidak dibandingkan). Prediksinya mengandaikan pasangan legacy memisahkan flush pertama. Padahal capability legacy juga berbeda di EDX (FlushByAsid), yang tetap dibandingkan. Setelah run terbukti mutan ini juga ekuivalen (§15.3). Perbandingannya tetap dipertahankan.

  Lima mutan mati karena crash, bukan karena `REQUIRE`, sesuai prediksi:
  - L01, L03, L11 dan L28, seperti run sebelumnya;
  - L41, karena kondisi yang sama lalu membaca `evidence->profile`.

  Modul gate, pencocokan firmware dan peta MTRR tidak berubah, dan test-nya hanya bertambah. Hasil mutasi §10.6, §12.5 dan §13.8 tetap berlaku.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 15.7 Risiko terbuka

- **Platform layer belum ada.** Belum ada yang mengisi bukti dari MP services, MADT, CPUID dan MSR di setiap LP.
- **MAC profil** tidak diperiksa di sini (§15.3).
- **Test memakai dua LP**, seperti di §13.9.
- **Keputusan 1 dan 3** dicatat di §16. Kodenya belum ada.

## 16. Keputusan delegasi D1–D3 — range sumber NPT, jalan ke x2APIC dan tulisan MTRR guest

Status 2026-12-17: **keputusan desain, dicatat sebelum kodenya.** Bagian ini menutup tiga keputusan §13.7 yang didelegasikan pemilik (§14.1). Satu-satunya kode yang sudah mengikutinya adalah `check_launch` langkah 11, x2APIC wajib (§14.2 dan §15.2). Urutan implementasi ada di §16.7.

### 16.1 Cara keputusan diambil

- **Batas delegasi.** Delegasi pemilik hanya mencakup keputusan desain (§14.1). Aturan yang kelak memerlukan perubahan firmware, BCD, boot, setelan keamanan atau tulisan disk dicatat sebagai tindakan pemilik (§16.6) dan tidak dijalankan.
- **Analisis.** Setiap keputusan dianalisis satu analis. Satu verifikator adversarial yang independen lalu mencoba membantahnya. Ketiga verdict-nya "diubah": inti pilihan analis bertahan, dan koreksi verifikator sudah dimasukkan di bawah.
- **Sumber.** Sumber arsitekturnya AMD64 APM Vol. 2 (24593) rev. 3.46.
  - Fakta dari PPR 56569 (Family 19h Model 51h) dan OSRR 56255 (Family 17h) bukan untuk model lab (Model 21h), jadi diberi tanda.
  - PPR 56214 (Model 21h) belum diperiksa.
  - Dokumentasi EDK2, Microsoft dan Linux hanya menjadi bukti sekunder tentang perilaku firmware dan OS, tidak pernah tentang arsitektur.
  - Teks Intel VMX/EPT tidak dipakai.
- **Bukti yang diizinkan.** Bukti yang diizinkan tidak menunjukkan keadaan IOMMU/IVRS dan isi MADT lab. `baseline*.json` hanya memuat status VBS dan `hypervisor_present`, tanpa field IOMMU. Tidak ada aturan di bawah yang bergantung pada keadaan itu, karena launch memeriksanya dari capture.

### 16.2 Keputusan 1 — range yang dipetakan NPT: peta zona teraudit

**Pilihan.** NPT memetakan empat zona:
- seluruh 1 MiB pertama;
- DRAM persis menurut memory map UEFI;
- seluruh [TOP_MEM, 4 GiB) sebagai MMIO;
- di atas 4 GiB, hanya jendela memori _CRS root bridge dan MMIO platform yang disebut catatan platform bertanda tangan pemilik.

Potongan wajib diterapkan terakhir. Alamat lain tidak present, jadi aksesnya menjadi #VMEXIT(NPF) yang menghentikan guest secara fail-closed. Saat launch, seluruh peta non-RAM, inventaris PCI dan revisi firmware dicocokkan dengan catatan itu. Perbedaan apa pun memberi `AUDIT_REQUIRED` sebelum VMRUN.

**Pilihan yang ditolak.**
- **(A) seperti tertulis di §13.7.** Dua sumbernya tidak cukup untuk NPT yang tidak pernah berubah.
  - Di EDK2, `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL.Configuration()` mengembalikan jendela yang sudah dialokasikan (`ResAllocNode`), bukan aperture-nya. Padahal Windows (WDDM v2 ke atas) mengubah ukuran BAR GPU setelah inisialisasi firmware, dan PnP dapat memindahkan BAR.
  - Register FCH/SoC yang hanya dicapai AML lewat OperationRegion SystemMemory, atau yang hanya disebut _CRS perangkat, tidak ada di memory map UEFI maupun di tabel statis. Loader juga tidak punya interpreter AML.
- **(B) seluruh ruang alamat.** Pilihan ini membutuhkan 262.657 tabel, di atas batas pool 65.536 (§9.7), atau leaf 1 GiB yang belum ada. Ruang yang tidak dideskripsikan juga ikut dilewatkan.
- **(C2) 0 sampai alamat tertinggi yang dideskripsikan.** Celah yang tidak dideskripsikan antara TOP_MEM2 dan jendela 64-bit ikut dipetakan. Jumlah tabelnya bergantung pada tempat firmware menaruh jendela itu.

**Dasar zona (APM 3.46 §3.2.1, §7.9.2 dan §7.9.4).**
- Akses dari 0 sampai TOP_MEM − 1, dan dari 4 GiB sampai TOP_MEM2 − 1, diarahkan ke memori sistem. Akses lainnya diarahkan ke MMIO.
- TOP_MEM dan IORR hanya aktif bila SYSCFG.MtrrVarDramEn (bit 20) = 1. TOP_MEM2 hanya aktif bila MtrrTom2En (bit 21) = 1. Bila register itu tidak aktif, akses default ke MMIO.
- TOP_MEM dan TOP_MEM2 memakai bit 51:23 (Figure 7-18). Bit lainnya reserved dan diabaikan.
- IORRBase/Mask n (C001_0016h–0019h, Figure 7-15 dan 7-16) memakai PhysBase/PhysMask 51:12, RdMem bit 4, WrMem bit 3 dan V bit 11. Bit lainnya IGN. IORR yang tumpang tindih bergantung implementasi (§7.9.3).

**Aturan.**

- **R1 Waktu.**
  - Dibangun sekali di BSP, setelah gate SVM, peta MTRR dan alokasi terakhir LapisID (setiap range ledger sudah diklaim).
  - Dibangun selambat mungkin sebelum kendali ke Windows Boot Manager, selagi boot services masih ada, dan sebelum VMRUN mana pun.
  - Semua input adalah snapshot. Tidak ada yang dibaca ulang setelah launch (desain B).
- **R2 Input.**
  - **Per LP:** SYSCFG dari capture gate, TOP_MEM (C001_001Ah), TOP_MEM2 (C001_001Dh), IORRBase/Mask 0–1 (C001_0016h–0019h) dan MmioCfgBaseAddr (C001_0058h, khusus model, dari PPR). TOP_MEM, IORR dan C001_0058h adalah field capture baru.
  - **Peta MTRR**, termasuk basis APIC dan mode x2APIC.
  - **Peta memori UEFI:** snapshot `GetMemoryMap` dan peta GCD memory space DXE.
  - **Root bridge PCI:** setiap instance `EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL`, yaitu jendela `Configuration()` dan range bus-nya.
  - **Config space PCI:** penelusuran baca-saja setiap fungsi, yaitu BAR, BAR ROM ekspansi, BAR VF SR-IOV, jendela bridge, VGA Enable, serta Hot-Plug Capable di Slot Capabilities PCIe.
  - **ACPI:** daftar signature XSDT, dan MADT, MCFG, HPET, TPM2, IVRS serta FADT yang sudah di-parse. Juga setiap GAS SystemMemory atau alamat basis di tabel yang di-parse. TPM2 hanya memberi alamat control area CRB. Buffer command/response diambil dari register control area dan _CRS perangkat TPM, dan IVHD hanya memberi basis IOMMU (§19.2).
  - **Catatan platform** bertanda tangan pemilik untuk revisi firmware ini. Isinya:
    - jendela memori _CRS root bridge dan resource PNP0C02 seperti yang dievaluasi Windows (kolektor sisi Windows wajib);
    - daftar sumber non-RAM;
    - inventaris PCI: vendor, device, class dan BDF, tanpa serial;
    - port hot-plug yang diizinkan;
    - signature XSDT;
    - identitas firmware.
- **R3 Zona.**
  - SYSCFG.MtrrVarDramEn harus 1, atau hasilnya `AUDIT_REQUIRED`.
  - Zona DRAM adalah [0, TOP_MEM), ditambah [4 GiB, TOP_MEM2) bila MtrrTom2En = 1. Zona MMIO adalah sisa [0, 2^lebar).
  - Bit 20–21 SYSCFG, TOP_MEM, TOP_MEM2, IORR dan C001_0058h harus sama di setiap LP, atau hasilnya `AUDIT_REQUIRED`. Implementasinya (§17.5) membandingkan batas zona hasil turunan, bukan nilai mentah.
  - Pasangan IORR dengan V = 1 memberi `AUDIT_REQUIRED`, karena routing itu tidak dimodelkan.
  - Deskriptor yang melintasi batas zona dipecah di batas itu.
- **R4 Kelas RAM.**
  - Cakupannya tipe memory map LoaderCode/Data, BootServicesCode/Data, RuntimeServicesCode/Data, ConventionalMemory dan ACPIReclaimMemory di zona DRAM.
  - Izinnya present R|W|X dengan `writable_executable_audited` = 1.
  - Alasannya, guest menegakkan W^X di page table-nya sendiri, dan desain B tidak dapat membalik X saat Windows memuat kode.
- **R5 Kelas FIRMWARE_DATA.** EfiReservedMemoryType dan EfiACPIMemoryNVS di zona DRAM. Izinnya present R|W, NX.
- **R6 Kelas LEGACY.**
  - Cakupannya setiap byte [0, 1 MiB) yang tidak tercakup R4, R5 atau R11: jendela VGA, area ROM opsi/BIOS, dan halaman yang tidak dideskripsikan.
  - Izinnya present R|W, NX.
  - Routing native, yaitu RdMem/WrMem fixed range dan decode VGA, diserahkan ke hardware.
- **R7 Kelas LOW_MMIO.**
  - Cakupannya seluruh [TOP_MEM, 4 GiB) yang tidak diambil R9, R10 atau R11.
  - Izinnya present R|W, NX. Sampai R9 dan R10 memotong jendela ECAM dan halaman FCH, izinnya hanya READ (§19.3 K7).
  - Isinya jendela PCI 32-bit, register FCH/SoC, IOAPIC, HPET, SPI/flash dan region yang hanya dicapai AML.
- **R8 Kelas HIGH_MMIO.**
  - Di atas 4 GiB, cakupannya persis jendela memori _CRS root bridge dari catatan, ditambah MMIO platform yang disebut catatan. Izinnya present R|W, NX.
  - Launch mewajibkan semua yang berikut berada di dalamnya, atau hasilnya `AUDIT_REQUIRED`:
    - setiap aperture GCD MemoryMappedIo;
    - setiap jendela `Configuration()`;
    - setiap BAR, BAR ROM, BAR VF dan jendela bridge di atas 4 GiB;
    - setiap deskriptor Reserved atau MMIO di atas TOP_MEM2, kecuali yang seluruhnya di lubang HyperTransport;
    - setiap alamat MMIO bernama ACPI di atas TOP_MEM2.
  - **Lubang HyperTransport** FD_0000_0000h–FF_FFFF_FFFFh (IOMMU 48882 §2.1.2) tidak pernah dipetakan, juga tidak lewat catatan. Deskriptor Reserved atau MMIO yang seluruhnya di sana tidak present (§19.3 K3). PPR hanya mereservasi FFFD_0000_0000h ke atas, dan sisi DMA range itu urusan tahap IOMMU.
- **R9 Kelas CONFIG.**
  - **Jendela ECAM.**
    - Jendela ECAM adalah [MmioCfgBaseAddr, MmioCfgBaseAddr + BusRange × 1 MiB) dengan Enable = 1, digabung dengan [base + start_bus × 1 MiB, base + (end_bus + 1) × 1 MiB) setiap entri MCFG.
    - Hasilnya `AUDIT_REQUIRED` bila ada range MCFG di luar jendela MSR, atau bila MCFG ada sementara jendela MSR mati.
    - Layout MSR ini berasal dari PPR 56569 dan harus dikonfirmasi di PPR 56214.
  - **Izin.**
    - Jendela itu dipotong dari kelas yang memuatnya dan hanya READ.
    - Tulisan menjadi NPF yang ditangani kebijakan tulis konfigurasi yang sama dengan CF8h–CFFh, diperluas ke 4 KiB per fungsi.
    - Dekodernya hanya menerima bentuk PPR (`mov` mem, eax/ax/al) dan berhenti pada bentuk lain.
  - **Pengecualian §8.8.**
    - Jendela itu R|W hanya bila keputusan pemilik di §8.8 secara eksplisit memperluas passthrough ke jendela konfigurasi memory-mapped.
    - Pengecualian port (B) tidak mencakupnya. Sebelum boot OS, firmware mematikan akses I/O ke extended config space, sedangkan ECAM mencapai 4 KiB penuh per fungsi, termasuk fungsi prosesor di bus 0.
    - Jendela itu tidak pernah X.
  - **Launch.** `check_launch` menolak daftar region yang izin CONFIG-nya tidak sesuai dengan keputusan itu dan dengan IOIO_PROT.
- **R10 Kelas PORT_ALIAS.**
  - Selama IOIO_PROT menyala, halaman ACPI MMIO FCH FED80000h–FED80FFFh hanya READ. Bila IOIO_PROT mati, halaman itu R|W.
  - Bank yang dipetakan ganda ke port adalah PMIO (CD6h/CD7h), CMOS RAM (72h/73h), CMOS (70h/71h), ACPI, ASF dan SMBus. Halaman itu juga memuat SM_PCI, GPIO_100, SMI, PMIO2, BIOSRAM, WDT, HPET, IOMUX dan MISC.
  - Emulator tulis NPF-nya meneruskan atau menolak setiap register di setiap bank menurut kebijakan port.
  - Peta bank berasal dari coreboot untuk SoC AMD lain. Peta itu harus dikonfirmasi untuk Model 21h sebelum dipakai, dan laju exit-nya harus diukur.
  - Deskriptor EfiMemoryMappedIOPortSpace memberi `AUDIT_REQUIRED`.
- **R11 Tidak present.** Aturan ini diterapkan terakhir dan mengalahkan kelas mana pun:
  - range ledger;
  - seluruh range alamat interrupt FEE00000h–FEEFFFFFh, dan halaman APIC_BASE di mana pun ia menunjuk, karena x2APIC ditegakkan saat launch;
  - halaman antarmuka TPM: TIS FED40000h–FED44FFFh, control area CRB dari TPM2, buffer command/response dari register control area, dan memori _CRS perangkat TPM (§19.2);
  - ruang register IOMMU: basis IVHD, 512 KiB, yang mencakup ukuran dengan maupun tanpa performance counter;
  - EfiUnusableMemory;
  - setelah tahap identitas ada: entry point dan tabel SMBIOS, jendela flash memory-mapped, dan halaman pengendali SPI;
  - setiap byte yang tidak tercakup R4–R10.
- **R12 Penggabungan.**
  - **Bentuk range.** Range dibentuk selaras halaman. Potongan dan pemeriksaan cakupan membulatkan alamat MMIO keluar ke 4 KiB.
  - **Prioritas tumpang tindih**, dari yang tertinggi: potongan, CONFIG/PORT_ALIAS, RAM/FIRMWARE_DATA, LEGACY, lalu LOW_MMIO/HIGH_MMIO. Deskriptor bertipe RAM atau NVS di zona MMIO ditolak, tidak diselesaikan.
  - **Keluaran.** Hasilnya entri `lapisid_npt_source_range` yang naik dan disjoint, paling banyak 1024. Entri itu lalu melewati `lapisid_npt_regions_build`, `lapisid_npt_space_required_tables` (paling banyak 65.536), build dan audit.
  - **Launch.** `check_launch` menjalankan ulang `lapisid_npt_regions_check`, lalu `lapisid_npt_sources_check` atas memory map dan potongan perangkat dari bukti platform (§20), menolak tabel perangkat R13 (§21), dan mewajibkan x2APIC. Sejak §24 launch juga mencocokkan daftar signature XSDT dengan catatan platform dan menegakkan aturan (g). Pencocokan bagian catatan lainnya dan pemeriksaan izin CONFIG/PORT_ALIAS ditambahkan kelak.
- **R13 Penolakan.** Statusnya `AUDIT_REQUIRED`, kecuali disebut lain.
  - **Register zona:** MtrrVarDramEn = 0; register zona atau ECAM yang tidak seragam; IORR dengan V = 1; MCFG di luar jendela MmioCfgBaseAddr yang menyala.
  - **Memory map:**
    - tipe yang tidak dikenal, tipe OEM atau tipe OS;
    - PersistentMemory, UnacceptedMemory dan PalCode;
    - deskriptor yang tumpang tindih (`INVALID_ARGUMENT`);
    - deskriptor bertipe RAM atau NVS di luar zona DRAM;
    - EfiMemoryMappedIO di zona DRAM di atas 1 MiB;
    - halaman ledger di luar deskriptor ReservedMemoryType atau di luar zona DRAM (§19.3 K5, K8). Windows memakai tipe RAM sebagai memori bebas, lalu NPF di ledger menghentikan guest. Karena itu LapisID harus mengalokasikan halamannya dengan tipe yang menurut spesifikasi UEFI tidak dipakai OS;
    - potongan di atas RAM selain RuntimeServicesData (§19.3 K4);
    - range yang dideskripsikan dan memotong [2^lebar efektif − 12 GiB, 2^lebar efektif). Region ini berasal dari PPR 56214 §2.1.6.3 (juga 56569), dan pergeserannya oleh SME bersumber dari pihak kedua (§19.9);
    - MMIO yang dideskripsikan firmware di luar setiap kelas present dan potongan, kecuali di lubang HyperTransport (R8).
  - **Catatan platform** (§24):
    - tidak ada, tidak bertanda tangan atau gagal autentikasi, `synthetic-public`, atau bertanda tangan kunci test publik atau key id fixture: kewajiban platform layer (§24.6, Q5), karena C tidak melihat MAC. `check_launch` sendiri menolak catatan NULL di langkah 2 (`INVALID_ARGUMENT`);
    - tanpa jendela _CRS: ditolak alat sebelum ditandatangani (Q14);
    - signature XSDT yang berbeda dari catatan dalam jumlah, urutan atau byte: ditolak `check_launch` di langkah 8 sejak §24;
    - identitas firmware, daftar sumber non-RAM atau inventaris PCI yang berbeda dari catatan, serta port Hot-Plug Capable atau host USB4/Thunderbolt yang tidak ada di catatan: belum dibandingkan C (§24.9). Q18 melarang relaksasi langkah 10 dan atestasi (g) nyata sebelum perbandingan itu ada.
  - **Perangkat** (`UNSUPPORTED`, dicatat terhadap LP tidak dikenal; ditolak `check_launch` di akhir langkah 10 sejak §21):
    - setiap IVRS, sampai tahap IOMMU ada. Setiap IVRS yang well-formed mendeskripsikan minimal satu IOMMU (48882 §5.2), jadi isinya belum di-parse. DMAR, IORT, RIMT, IOVT dan VIOT juga ditolak, karena mendeskripsikan unit DMA remapping yang tidak dapat dimediasi;
    - TPM2 atau TCPA tanpa handler TPM, karena docs/02 §6 melarang passthrough TPM;
    - daftar ini denylist atas signature XSDT. Sejak §24 pencocokan persis dengan catatan platform menjadikan catatan allowlist signature, yang diiris dengan denylist ini dan tidak pernah mengalahkannya (Q7).
  - **Ukuran:** lebih dari 1024 region atau 65.536 tabel (`UNSUPPORTED`).
- **R14 NPF saat runtime.**
  - **Potongan.** Fault di potongan diteruskan ke handler-nya: tulisan CONFIG/PORT_ALIAS ke kebijakan config/port, dan halaman TPM ke handler TPM bila kelak ada.
  - **APIC, range interrupt dan ledger.** Tidak ada handler-nya, jadi fault di sana menghentikan guest.
  - **Di tempat lain**, guest berhenti fail-closed dengan GPA, jenis akses dan RIP dicatat.
  - Milestone pertama tidak punya emulasi yang mengembalikan semua-satu untuk pembacaan yang tidak diklaim.
- **R15 Setelah launch tidak ada yang berubah.**
  - Pemindahan BAR di dalam jendela R8 tidak memerlukan tindakan.
  - Potongan di register yang dapat dipindah, misalnya basis IOMMU di capability PCI-nya, hanya dapat ditegakkan selama tulisan konfigurasi dimediasi. Kebijakan tulis konfigurasi harus menolak relokasinya.
  - Di bawah pengecualian passthrough ECAM atau port, potongan seperti itu tidak boleh diandalkan.
- **R16 (sebaiknya, tidak memblokir).**
  - Range ledger dialokasikan sebagai kelipatan 2 MiB yang selaras 2 MiB, dan jumlah himpunan izin yang berbeda dibuat kecil. Tujuannya agar RAM guest tetap memakai leaf 2 MiB.
  - Leaf nested 4 KiB memecah halaman besar guest di TLB (APM 3.46 §15.25.10).

**Perkiraan tabel (belum diukur di lab).**
- Tanpa Above-4G decoding, sekitar 50–130 tabel untuk RAM 16–64 GiB.
- Bertambah satu page directory per GiB sampai TOP_MEM2.
- Bila aperture 64-bit berakhir di 1 TiB, sekitar 1.100 tabel.
- Semuanya muat di pool 65.536, kecuali jendela 64-bit yang mencakup puluhan TiB.

### 16.3 Keputusan 2 — x2APIC wajib, dicapai lewat setelan firmware native

**Pilihan.**
- **x2APIC wajib saat launch.** Launch mewajibkan AE = 1 dan EXTD = 1 di setiap LP. Ini sudah diterapkan sebagai `check_launch` langkah 11.
- **Lewat setelan firmware.** Mode itu dicapai hanya lewat setelan firmware native "Local APIC Mode" = x2APIC. Dengan begitu Windows native dan Windows di bawah LapisID berjalan dalam mode yang sama.
- **EXTD tidak disentuh LapisID.** LapisID tidak pernah menyetel atau mengubah EXTD. **Jalan "loader menyetel EXTD" dari §14.1 ditarik.**
- **Milestone pertama.** Milestone lab pertama tidak membangun emulator xAPIC maupun AVIC.

**Alasan.**
- **Biaya exit.**
  - Di mode x2APIC, akses APIC adalah RDMSR/WRMSR yang membawa ECX, EDX:EAX dan nRIP, jadi tidak perlu decoder.
  - Setelah diukur dan diaudit, EOI, SELF_IPI, TPR dan timer dapat dilewatkan per MSR dan per arah.
  - Di mode xAPIC, EOI dan ICR berbagi satu halaman 4 KiB yang tidak pernah dipetakan. Akibatnya setiap EOI menjadi NPF dengan nRIP 0 yang memerlukan decode x86 penuh.
- **BCD `x2apicpolicy` ditolak.** Mode baru berpindah di HAL, setelah LapisID diluncurkan, jadi fase boot tetap memerlukan emulator xAPIC.
- **Loader yang menyetel EXTD ditolak.**
  - Mode berubah di bawah kode SMM/runtime firmware yang diinisialisasi untuk xAPIC.
  - Muncul perbedaan dari native.
  - Perubahan itu harus dibatalkan bila launch gagal.
- **AVIC ditolak.**
  - Di lab, Fn8000_000A_EDX = 101BBCFFh: AVIC (bit 13) bernilai 1 tetapi x2AVIC (bit 18) bernilai 0. Jadi AVIC hanya untuk guest mode xAPIC.
  - Halaman backing AVIC mengambil APIC fisik dari guest, sehingga model tipis tanpa intercept INTR rusak.

**Prasyarat IOMMU (koreksi verifikator).**
- AMD menyatakan "Enabling IOMMU is required when using x2APIC" (pub. 58011, panduan EPYC 9004). Berlakunya untuk AM4 belum diverifikasi.
- Linux mematikan x2APIC yang dinyalakan firmware bila interrupt remapping tidak ada.
- Karena itu konfigurasi yang divalidasi adalah **IOMMU menyala dengan tabel IVRS, ditambah Local APIC Mode = x2APIC**.
- Akibatnya Windows memiliki interrupt remapping lewat IOMMU. Tahap IOMMU/DMA (docs/02 §4, docs/15 §5) harus memediasi IOMMU milik guest, yaitu MMIO IOMMU di-intercept dan pembaruan tabel di-shadow, alih-alih memilikinya secara eksklusif.

**Gate launch.**
- **Yang tetap berlaku:**
  - mode x2APIC dari peta MTRR;
  - halaman APIC tidak present;
  - MSRPM semua FFh;
  - AVIC Enable dan V_INTR_MASKING bernilai 0;
  - pencocokan daftar LP firmware yang menerima entri MADT tipe 9.
- **Yang ditambahkan kemudian:**
  - **(g)** Capture dengan EXTD = 1 tetapi tanpa tabel IVRS memberi `AUDIT_REQUIRED`, sampai validasi native atas konfigurasi persis itu tercatat. Diterapkan sejak §24 di langkah 11, sesudah pemeriksaan mode x2APIC (Q8): catatan platform harus mengatestasi validasi native untuk persis jumlah LP grup. Bersama penolakan setiap IVRS (R13), launch hanya mungkin untuk konfigurasi x2APIC tanpa IVRS yang validasinya tercatat di catatan bertanda tangan. Atestasi itu belum berarti autentik di runtime sampai jangkar Q15 ada (§24.7), dan catatan nyata belum boleh membawanya sampai perbandingan Q18 ada di C (Q21).
  - **(h)** Selesai di §21. APIC_BASE setiap LP ada di capture MTRR (langkah 9), tipe entri MADT di byte MADT snapshot ACPI (langkah 8), dan keberadaan IVRS di inventaris snapshot. Tipe IVHD tidak dibaca, karena setiap IVRS ditolak.
- **Relaksasi §10.7** untuk entri ganda tipe 0/tipe 9 baru diterapkan setelah pemilik meninjau capture x2APIC pertama.

**Aturan runtime.**
- **Halaman APIC.** NPF di halaman APIC menghentikan aktivasi.
- **APIC_BASE.** Tulisan APIC_BASE harus mempertahankan AE, EXTD dan base. Tulisan lain menghentikan aktivasi. Tidak ada fallback xAPIC saat runtime.
- **MSR x2APIC 800h–8FFh.**
  - Semuanya tetap di-intercept dan fail-closed (`msr_policy` `UNSUPPORTED`) sampai ada entri teraudit per register yang diturunkan dari APM Table 16-6.
  - Setiap entri menyatakan arah yang diizinkan, bit reserved dan kasus #GP(0), efek pada APIC fisik, serta interaksi dengan jalur NMI dan INIT LapisID.
  - Entri-entri itu harus mencakup SVR, LINT0/LINT1, LVT Error dan 840h–853h.
  - Hanya akses yang tervalidasi yang dijalankan di x2APIC fisik LP itu sendiri. Nilai tidak pernah dikarang.
- **ICR 830h.**
  - Tetap di-intercept untuk baca dan tulis secara permanen.
  - INIT, STARTUP, NMI dan SMI hanya boleh menuju LP yang di-capture, dengan tujuan fisik eksplisit (`vmcb.h`).
  - Bentuk shorthand, logical-cluster atau broadcast untuk keempat tipe itu menghentikan aktivasi sampai diaudit.
- **Passthrough** adalah optimasi jalur exit, dan hanya dilakukan setelah pengukuran dan audit per register. Kandidatnya EOI 80Bh (tulis), SELF_IPI 83Fh (tulis), TPR 808h, timer dan register baca-saja.

**Fallback, hanya bila ada bukti.** Fallback dipakai bila pemilik menolak salah satu setelan, atau bila Windows native gagal atau kembali ke xAPIC di mode x2APIC. Langkahnya:
- Setelan yang tercatat dikembalikan.
- Dibangun decoder xAPIC NPF terbatas yang fail-closed. Decoder itu hanya menerima MOV 32-bit ke offset yang selaras 16 byte, dengan operand memori sama dengan EXITINFO2. Decoder berhenti bila byte decode tidak ada.
- Biaya exit-nya diukur sebelum langkah 11 dilonggarkan.

AVIC tetap ditolak.

### 16.4 Keputusan 3 — tulisan guest ke MTRR: bayangan yang diperiksa (3c)

**Pilihan.**
- **Tidak ada tulisan hardware.** LapisID tidak pernah menulis MSR kelas ini ke hardware. Tulisan MTRR guest hanya memperbarui bayangan.
- **#GP(0) dan penghentian.** #GP(0) hanya diinjeksi di tempat APM 3.46 menyatakannya. Tulisan yang hasil native-nya tidak ditetapkan menghentikan guest.
- **Pemeriksaan di akhir pembaruan.** Saat guest selesai memperbarui (CR0.CD guest = 0), bayangan didekode dan dibandingkan dengan peta launch. Guest lanjut hanya bila tipe sebenarnya sama dengan yang diminta, atau UC.
- **Register routing.** SYSCFG, TOP_MEM/TOP_MEM2, IORR dan C001_0058h hanya menerima tulisan tanpa efek.

**Pilihan yang ditolak.**
- **Hanya menerima tulisan yang sama dengan capture** (rekomendasi lama §13.7). Pilihan ini menolak tulisan yang diterima hardware. Contohnya langkah MTRRdefType E = 0 dari urutan pembaruan standar, yang dijalankan Linux di setiap AP, dan salinan nilai mentah BSP ke AP yang diizinkan build peta. Itu melanggar semantik fault docs/15 §3 dan §8.6.
- **Bayangan polos.** Bayangan menyimpang diam-diam ke segala arah, termasuk UC yang diminta di atas memori yang sebenarnya WB.
- **Bayangan dengan catatan tanpa henti (3a).** Guest tetap lanjut walau tipe sebenarnya lebih lemah dari yang diminta.
- **Henti pada perbedaan apa pun (3b).** Guest juga dihentikan saat tipe sebenarnya UC, padahal ia mendapat jaminan yang diminta.
- **Menerapkan perubahan saat runtime.** Bertentangan dengan desain B.

**Dasar.**
- Di bawah nested paging, MTRR tidak direplikasi dan tidak ada MTRR guest. gCR0.CD saja sudah mematikan cache (APM 3.46 §15.25.2 dan §15.25.9).
- Dengan PAT host indeks 0 = WB, MTRR UC memberi guest UC atau WC dari PAT-nya sendiri, tidak pernah tipe yang lebih lemah (§13.3).
- WRMSR yang memperbarui MTRR membatalkan seluruh TLB, termasuk halaman global (APM 3.46 §5.5.3). WRMSR yang di-intercept tidak melakukannya.

**Aturan.**

- **Lingkup dan penyelesaian.**
  - **Pemicu.** Handler hanya berjalan pada VMEXIT_MSR (EXITCODE 7Ch) dengan EXITINFO1 0 (RDMSR) atau 1 (WRMSR). Indeks MSR diambil dari ECX guest.
  - **Kelas MSR:**
    - MTRRcap 0FEh;
    - MTRRphysBase/Mask n, 200h–20Fh;
    - fixed range 250h, 258h, 259h dan 268h–26Fh;
    - MTRRdefType 2FFh;
    - SYSCFG C001_0010h;
    - IORR C001_0016h–0019h;
    - TOP_MEM C001_001Ah dan TOP_MEM2 C001_001Dh;
    - MmioCfgBaseAddr C001_0058h.
  - **Penyelesaian** mengikuti §8.6: RIP = nRIP, RF dan interrupt shadow dibersihkan, dan #DB single-step dinaikkan bila TF = 1 dan BTF = 0.
  - **#GP(0)** memakai EVENTINJ 0000_0000_8000_0B0Dh, atau 0000_0000_8000_030Dh bila CR0.PE guest 0 (§22.6). RIP tetap di instruksi, RAX/RDX tidak berubah, dan tidak ada flush TLB.
  - **"Berhenti"** berarti mencatat, lalu mengambil jalur fatal runtime. Tidak ada VMRUN lagi di LP mana pun, tidak ada tulisan hardware, dan tidak ada fault yang diinjeksi.
- **S1 Domain berbagi.**
  - Setiap bayangan milik domain D tempat instance hardware register itu berada pada model lab, menurut PPR 56214. PPR itu belum diperiksa.
  - OSRR 56255 (Family 17h) mencatat instance per core, yang dibagi kedua thread SMT, untuk MTRR, SYS_CFG (kecuali bit 19, yang per thread), IORR, TOP_MEM dan TOM2.
  - Sampai 56214 diperiksa, D = satu LP. Read-back lintas thread dicatat sebagai perbedaan fidelity yang diketahui.
  - Bila cakupan per core terkonfirmasi, D = core. Satu bayangan MTRR per core diperbarui dengan lock per core, sedangkan penyamaran RdMem/WrMem tetap per LP.
- **S2 State.** Semua state tinggal di halaman LapisID yang dilindungi ledger dan tidak dipetakan NPT.
  - **Per D:** bayangan def, fix[11], base[8] dan mask[8], diinisialisasi dari capture yang diterima `lapisid_mtrr_map_build`, serta `pending_D` dan `diverged_D`.
  - **Per LP i:** cap_i, syscfg_i, top_mem_i, top_mem2_i, iorr_i[4], mmio_cfg_i, `open_i`, penghitung tulisan, dan ring catatan berukuran tetap.
- **S3 Tanpa tulisan hardware.**
  - Handler tidak pernah menjalankan WRMSR pada MSR kelas ini. Hardware mempertahankan nilai launch, jadi peta launch, daftar region NPT dan aturan lebar ledger tetap benar.
  - Pemeriksaan integritas: pada setiap exit kelas ini, handler menjalankan RDMSR host untuk register yang diakses dan membandingkannya dengan capture. Register itu sudah dibaca saat capture, jadi pembacaan ini tidak dapat fault.
  - Ketidakcocokan berarti SMM atau firmware mengubahnya di belakang LapisID, dan guest dihentikan.
- **R1–R4 Baca.**
  - RDMSR 0FEh mengembalikan cap_i.
  - RDMSR 200h–20Fh dengan n < VCNT mengembalikan bayangan D.
  - RDMSR fixed range mengembalikan bayangan D. Bit 4:3 setiap byte dibersihkan selama bit 19 syscfg_i = 0 (APM 3.46 §3.2.1).
  - RDMSR 2FFh mengembalikan bayangan D.
  - Pasangan di atau di atas VCNT, atau fixed range selama FIX = 0, menghentikan guest, karena APM tidak menyatakan hasilnya.
- **R5 Intercept baca.**
  - Baca MTRR tetap di-intercept selama sesi.
  - Baris lantai §8.4 untuk 200h–20Fh, 250h, 258h, 259h, 268h–26Fh dan 2FFh berubah dari W menjadi R+W.
  - Bit bacanya dipaku di `test_svm_msrpm_floor`.
- **W1–W2 MTRR yang tidak ada atau baca-saja.**
  - WRMSR 0FEh menginjeksi #GP(0), karena MTRRcap baca-saja (APM 3.46 §7.7.3).
  - Tulisan ke pasangan di atau di atas VCNT, atau ke fixed range selama FIX = 0, menghentikan guest.
- **W3–W4 Fault yang dinyatakan APM.**
  - **Bit MBZ.** Tulisan yang menyetel bit MBZ menginjeksi #GP(0). Bit MBZ-nya:
    - 2FFh: bit 63:12 atau 9:8;
    - PhysBase: bit 63:52 atau 11:8;
    - PhysMask: bit 63:52 atau 10:0.

    Sumbernya APM 3.46 Figure 7-9 sampai 7-11 dan Table 8-6.
  - **Encoding tipe.** Encoding tipe yang tidak valid menginjeksi #GP(0), apa pun nilai E dan V. Yang tidak valid:
    - 2FFh[7:0] atau PhysBase[7:0] di luar {00h, 01h, 04h, 05h, 06h};
    - byte fixed range yang bit 2:0-nya 2, 3 atau 7.
- **W5 Hasil native tidak ditetapkan.** Untuk kasus berikut guest dihentikan dan bayangan tidak berubah. W3 dan W4 diperiksa lebih dulu.
  - tipe 01h di mana pun selama WCcap = 0;
  - bit apa pun di PhysBase[51:W] atau PhysMask[51:W], termasuk pola semua-satu. APM diam soal ini, sedangkan OSRR 56255 menandai bit 63:48 sebagai Error-on-write-1;
  - byte fixed range dengan bit 7:5 diset;
  - byte fixed range dengan bit 4:3 diset selama bit 18 syscfg_i = 0.
- **W6 RdMem/WrMem selama bit 18 syscfg_i = 1.**
  - Bila bit 19 = 0, bit yang ditulis dibuang dan bayangan mempertahankan nilainya sendiri (APM 3.46 §3.2.1 dan §7.9.1). OSRR 56255 justru menyebut error-on-write-1, sehingga kasus ini masuk daftar probe.
  - Bila bit 19 = 1, bit itu disimpan.
- **W7 Simpan.** Selain kasus di atas, nilai disimpan di bayangan D. Bila D adalah core, penyimpanan dilakukan di bawah lock D. Setelah itu:
  - penghitung dinaikkan;
  - {MSR, nilai, CR0.CD guest, RIP guest} ditambahkan ke ring selama masih ada tempat;
  - `pending_D` = 1 bila bayangan berubah;
  - `open_i` = 1 bila CR0.CD guest = 1.
- **W8 Efek samping TLB.**
  - Setiap WRMSR kelas ini yang selesai menyetel TLB_CONTROL ke flush capability untuk VMRUN berikutnya: 03h dengan FlushByAsid, selain itu 01h. Yang selesai mencakup W6, W7 dan penyelesaian tanpa efek K1–K4.
  - Runtime baru menulis 00h setelah VMRUN itu memakai flush-nya (`vmcb.h`).
  - #GP(0) dan penghentian tidak meminta flush.
- **X1 Titik pemeriksaan.** Pemeriksaan berjalan setelah tulisan W7, dan pada setiap #VMEXIT LP i sebelum dispatch:
  - bila CR0.CD guest (VMCB 558h bit 30) = 0, `open_i` dibersihkan;
  - lalu, bila `pending_D` = 1, CR0.CD guest = 0 dan tidak ada LP lain di D yang `open`, aturan C dijalankan.

  Di luar itu biayanya hanya satu pengujian flag. Selama CR0.CD = 1, akses guest tidak di-cache (APM 3.46 §7.6.2 dan §15.25.9), jadi jendela pembaruan standar tidak pernah dinilai di tengah jalan.
- **C1–C2 Dekode.**
  - Bayangan D didekode persis seperti `lapisid_mtrr_map_build` mendekode capture: aturan field yang sama, prioritas §7.7.4, serta SYSCFG dan TOP_MEM2 dari capture untuk Tom2ForceMemTypeWB. E = 0 berarti UC di mana pun.
  - Kombinasi yang ditolak dekoder diberi kelas UNDEFINED. Contohnya mask yang tidak kontigu dari atas, base yang tidak selaras ukurannya, base di atau di atas 2^W, dan overlap yang tidak terdefinisi.
  - Bila bit 19 syscfg_i = 1 dan bit 4:3 byte fixed range mana pun berbeda dari capture, kelasnya ROUTING.
- **C3 Bandingkan.** Tipe hasil dekode dibandingkan dengan peta launch **hanya di dalam daftar region NPT yang dipublikasikan**, yang tidak berubah setelah launch.
  - Di luar daftar region, perbedaan hanya dicatat, karena tidak ada akses guest yang mencapai alamat itu dan akses host memakai MTRR hardware yang tidak berubah.
  - Di dalam daftar region:
    - tipe identik: EQUAL;
    - setiap alamat yang berbeda bertipe launch UC: STRICTER_ACTUAL;
    - selain itu: WEAKER_ACTUAL.
- **C4 Tindakan.**
  - **EQUAL:** `pending_D` = 0 dan `diverged_D` = 0, lalu guest lanjut.
  - **STRICTER_ACTUAL:** `pending_D` = 0 dan `diverged_D` = 1, perbedaan dicatat, lalu guest lanjut. Ini perbedaan fidelity terbuka yang harus diukur.
  - **WEAKER_ACTUAL, UNDEFINED dan ROUTING:** guest berhenti.

  Ketiga kelas terakhir tidak pernah menginjeksi fault dan tidak pernah lanjut diam-diam.
- **I1 INIT dan akhir sesi.**
  - INIT yang diemulasikan tidak mengubah bayangan maupun flag. INIT memang tidak mengubah MTRR, CR0.CD maupun NW (APM 3.46 Table 14-1).
  - RESET, S3, S4 dan S5 mengakhiri sesi. Jalur resume mana pun kelak harus mengambil capture baru dan membangun ulang peta sebelum guest berjalan.
- **K1 SYSCFG C001_0010h.**
  - RDMSR mengembalikan syscfg_i.
  - WRMSR yang sama dengan syscfg_i di ke-64 bit adalah penyelesaian tanpa efek, dengan flush W8. Nilai lain menghentikan guest.
  - Tidak ada #GP yang diinjeksi, karena Figure 3-11 tidak memuat bit khusus implementasi dan PPR 56214 belum diperiksa.
- **K2–K4 Register routing.** Setiap tulisan hanya selesai sebagai tulisan tanpa efek. Nilai lain menghentikan guest, dan RDMSR mengembalikan capture.
  - **K2, TOP_MEM dan TOP_MEM2:** tanpa efek bila bit 51:23 sama dengan capture. Bit lainnya IGN (Figure 7-18).
  - **K3, IORR:** IORRBase tanpa efek bila bit 51:12 dan 4:3 sama dengan capture. IORRMask tanpa efek bila bit 51:12 dan 11 sama dengan capture. Bit lainnya IGN (Figure 7-15 dan 7-16).
  - **K4, C001_0058h:** tanpa efek bila sama dengan capture.
- **T1–T2 Test dan pengukuran.**
  - **Test host-side** ditulis sebelum integrasi, dengan kasus berikut:
    - urutan Linux dengan nilai tidak berubah memberi EQUAL;
    - nilai mentah BSP yang disalin ke AP dengan tipe sama memberi EQUAL;
    - WC atau WB di atas UC launch memberi STRICTER_ACTUAL;
    - UC di atas WB launch memberi WEAKER_ACTUAL, begitu pula E = 0 yang dibiarkan setelah CD = 0;
    - perbedaan WEAKER yang hanya ada di luar daftar region memberi EQUAL dan sebuah catatan;
    - mask tidak kontigu memberi UNDEFINED;
    - PhysMask bit 51:W semua diset menghentikan guest;
    - setiap aturan #GP dan penghentian tidak mengubah state;
    - setiap tulisan yang selesai meminta flush, sedangkan #GP tidak;
    - bila D adalah core, jendela `open` saudaranya menunda pemeriksaan.
  - **Stack.** Setiap frame stack tetap di bawah 4 KiB pada target UEFI MSVC.
  - **Pengukuran.** Jalur baca, tulis, pemeriksaan dan pengujian flag per exit diukur dalam siklus di LP lab pada frekuensi kerja.
- **Ketergantungan.**
  - `check_control` harus menerima encoding EVENTINJ #GP(0). Selesai di §22.
  - Harus ada jalur fatal runtime yang menghentikan semua LP.
  - PAT (277h) diemulasikan lewat G_PAT dengan aturan #GP APM 3.46 §7.8.1, karena VMRUN menolak G_PAT yang tidak valid (§15.25.4).

### 16.5 Akibat gabungan

- **IOMMU ada di jalur kritis.** Tiga aturan bertemu di sini:
  - Keputusan 2 mewajibkan IOMMU menyala (panduan AMD, belum diverifikasi untuk AM4).
  - Keputusan 1 menolak launch selama IVRS mendeskripsikan IOMMU dan tahap IOMMU belum ada. Sejak §21 launch menolak setiap IVRS di akhir langkah 10 (`UNSUPPORTED`).
  - Aturan (g) menolak x2APIC tanpa IVRS sampai divalidasi. Sejak §24 aturan itu ditegakkan di langkah 11.

  Jadi setiap konfigurasi x2APIC ditolak sampai salah satu dari dua hal ini terpenuhi:
  - tahap IOMMU sudah ada, yang memediasi IOMMU milik guest dan memotong ruang registernya (R11);
  - validasi native dengan persetujuan pemilik membuktikan bahwa Windows tetap di x2APIC tanpa interrupt remapping. Hanya dengan validasi itu konfigurasi tanpa IVRS boleh diluncurkan, dan catatan nyata baru boleh membawa validasi itu sesudah perbandingan Q18 ada di C (§24.3).

  Penolakan ini fail-closed, bukan kegagalan diam-diam. Kecuali validasi itu berhasil, tahap IOMMU berada di jalur kritis menuju VMRUN pertama di lab.
- **TPM.** Launch ditolak selama TPM2 atau TCPA ada tanpa handler TPM. Sejak §21 `check_launch` sendiri yang menolaknya (`UNSUPPORTED`).
- **ECAM dan halaman alias port** mengikuti keputusan §8.8 (pilihan A, 2026-12-17, §18): jendela ECAM dan halaman ACPI MMIO FCH hanya READ, dan tulisan ke keduanya mengikuti kebijakan port yang sama (R9, R10).
- **Capture bersama.** TOP_MEM, IORR dan C001_0058h diperlukan oleh D1 R2/R3 maupun oleh D3 S2.
- **Lantai MSRPM.** Baca MTRR masuk lantai (D3 R5).

### 16.6 Tindakan pemilik kelak

Tidak ada yang dijalankan sekarang. Setiap butir memerlukan persetujuan khusus saat dijalankan, dan setiap kegagalan dikembalikan ke nilai yang tercatat.

1. **Inventaris baca-saja.**
   - Catat nilai Local APIC Mode dan opsi IOMMU di setup firmware.
   - Catat baris `x2apicpolicy` dan `uselegacyapicmode` dari `bcdedit /enum {current}` yang dijalankan dengan elevasi. Filter keluarannya agar tidak ada GUID yang tercetak.
   - Catat keadaan BitLocker.
2. **Run UEFI khusus koleksi**, tanpa SVM dan tanpa perubahan firmware atau disk, diulang di beberapa boot. Yang dicatat:
   - memory map dan peta GCD;
   - tabel ACPI;
   - inventaris PCI dengan jendela bridge dan bit hot-plug;
   - SYSCFG, TOP_MEM, TOP_MEM2, IORR dan C001_0058h per LP.

   Hasilnya disimpan ke output lab privat.
3. **Ekspor sisi Windows:** jendela _CRS root bridge, resource PNP0C02 dan mode APIC Windows.
4. **Penandatanganan catatan platform secara lokal**, seperti bundle v2. Alat dan formatnya ada sejak §24 (`tools/lapisid_platform_records.py sign`), dengan key id selain milik fixture. Catatan nyata membawa `x2apic_validation` null sampai Q18 terpenuhi, dan alat menolak yang lain (Q21).
5. **IOMMU lalu x2APIC.** Disetujui pemilik secara prinsip pada 2026-12-17 (§18 E3): dijalankan bertahap saat pekerjaan host-side siap, dan setiap langkah tetap disetujui saat dijalankan. Inventaris butir 1 juga ditunda sampai saat itu.
   1. Tangguhkan BitLocker bila menyala.
   2. Nyalakan IOMMU saja, boot native, pastikan IVRS muncul, lalu jalankan pemeriksaan docs/06.
   3. Setel Local APIC Mode = x2APIC dan boot native. Pastikan MADT memuat entri tipe 9 dan 0Ah. Jalankan pemeriksaan docs/06, reboot, sleep/resume, dan boot USB recovery docs/07 atau WinRE.
   4. Ambil ulang capture baseline lab dan baseline latensi native.
6. **Bukti positif bahwa Windows mempertahankan EXTD = 1** di ke-16 LP setelah inisialisasi HAL. Buktinya dapat berasal dari log aktivasi LapisID pertama atau dari pembacaan ring 0 yang disetujui pemilik. Untuk validasi aturan (g), buktinya harus berasal dari pembacaan ring 0 yang disetujui pemilik pada boot native dengan konfigurasi persis yang dicatat, karena (g) menolak launch pada konfigurasi itu sebelum validasinya tercatat (§24.3 Q9). Log aktivasi hanya berlaku untuk konfigurasi dengan IVRS atau sesudah validasi tercatat. Device Manager dan event log tidak dapat mendeteksi Windows yang diam-diam kembali ke xAPIC.
7. **TPM.** Tunggu handler TPM, atau matikan fTPM untuk milestone lab. Sebelum mengubahnya, periksa dampaknya pada BitLocker dan Windows Hello di Windows produksi. **Diputuskan 2026-12-17 (§18 E4): tunggu handler TPM; fTPM tetap menyala.**
8. **§8.8 (IOIO_PROT).** Keputusan ini juga harus menyatakan apakah ia mencakup ECAM dan halaman alias port FCH. **Diputuskan 2026-12-17 (§18 E1): pilihan A, mencakup keduanya.**
9. **Boot lab pertama (docs/07).**
   - Catatannya menunjukkan apakah Windows menulis MTRR, kapan, dan dengan nilai apa.
   - Probe UEFI opsional dapat menulis lalu memulihkan MTRR. Probe itu menjawab tiga hal: apakah MTRR dibagi antar thread SMT, apakah RdMem/WrMem fault saat MtrrFixDramModEn = 0, dan apakah bit 51:48 fault.
10. **Setelah update BIOS atau perubahan setelan**, koleksi diulang dan catatan ditandatangani ulang. Sejak §24 launch mendeteksi perubahan daftar signature XSDT (langkah 8) dan jumlah LP yang divalidasi (langkah 11). Perubahan lain (identitas firmware, PCI, non-RAM, _CRS, hot-plug) baru terdeteksi sesudah perbandingan Q18 ada (§24.9); sampai itu butir ini prosedur pemilik.

### 16.7 Urutan implementasi host-side

Langkah 1 sampai 3 tidak menunggu pemilik.

1. **Capture register zona.** Tambahkan TOP_MEM dan IORR, lalu periksa MtrrVarDramEn, keseragaman dan IORR V = 0, dan tetapkan batas zona DRAM/MMIO (R2 per LP, R3). C001_0058h menunggu PPR 56214. Selesai host-side di §17.
2. **Lantai MSRPM untuk baca MTRR** (D3 R5). Selesai di §17.7.
3. **Pengklasifikasi memory map.** Memory map dipetakan menjadi range sumber untuk RAM, FIRMWARE_DATA, LEGACY dan LOW_MMIO, ditambah potongan yang tidak bergantung pada catatan platform. Penolakan memory map R13 termasuk di sini. Selesai host-side di §19; pengikatannya ke launch di §20.
4. **Format catatan platform dan pencocokannya.** Data nyatanya butuh tindakan pemilik 2–4, tetapi formatnya dapat diuji dengan data sintetis. Potongan ini juga membawa aturan (g) (§16.3) dan pencocokan signature XSDT persis (R13). Snapshot ACPI yang akan dicocokkan sudah diperiksa launch sejak §21. Selesai host-side di §24 untuk format, pencocokan XSDT dan aturan (g), dan di §27 untuk identitas firmware; perbandingan bagian catatan lainnya ditunda (§24.9).
5. **CONFIG dan PORT_ALIAS**, setelah PPR 56214 diperiksa. §8.8 sudah diputuskan (A, §18), jadi keduanya hanya READ.
6. **Handler bayangan MTRR (D3).** Butuh EVENTINJ #GP(0) di `check_control` (selesai di §22) dan jalur fatal runtime.
7. **Tahap IOMMU**, yang berada di jalur kritis (§16.5). Tahap ini tidak boleh melonggarkan penolakan IOMMU launch (§21) sebelum setiap perbandingan Q18 ada di C (§24.3). Aturan (g) ada sejak §24 dan wajib tetap berlaku untuk setiap konfigurasi tanpa IVRS.

### 16.8 Yang belum diverifikasi

- **PPR 56214 (Model 21h).** Dokumennya kini tersedia (Rev 3.05, §19.9), dan region reservasi teratas sudah dikonfirmasi di §2.1.6.3. Yang belum diperiksa:
  - cakupan instance MSR, per core atau per thread;
  - layout C001_0058h;
  - bit error-on-write;
  - peta bank FCH.
- **Perilaku Windows:**
  - apakah Windows menulis MTRR;
  - apakah Windows tetap di x2APIC tanpa interrupt remapping;
  - cara Windows mengevaluasi _CRS di firmware lab.
- **Perilaku firmware lab:**
  - isi GCD dan aperture-nya;
  - keadaan IOMMU/IVRS;
  - MADT dalam mode x2APIC;
  - jendela TIS TPM 5 × 4 KiB.
- **Lain-lain:**
  - angka TLB Zen 3 untuk leaf 2 MiB;
  - apakah firmware mengunci register peta alamat Data Fabric di extended config space.

## 17. Langkah 4 (desain B) — zona DRAM/MMIO dan lantai baca MTRR (`src/vmm/svm/memory_zones.{h,c}`, `src/vmm/svm/permission_maps.h`)

Bagian ini mengerjakan langkah 1 dan 2 dari §16.7. Semuanya host-side. Tidak ada RDMSR atau WRMSR, dan tidak ada NPT yang dipublikasikan. Zona baru diikat ke `check_launch` di §20, bersama pengklasifikasi memory map (langkah 3), karena zona sendiri tidak menghasilkan region NPT.

### 17.1 Celah yang ditutup

- **Routing DRAM/MMIO (D1, R2 dan R3).** Pengklasifikasi memory map membutuhkan zona DRAM dan MMIO sebelum dapat menilai deskriptor mana pun. Capture belum memuat TOP_MEM dan IORR, dan belum ada yang memeriksa MtrrVarDramEn, bit V IORR, atau keseragaman register zona antar LP. Peta MTRR (§13.5) memang tidak memodelkan routing.
- **Baca MTRR (D3, R5).** Tulisan guest ke MTRR hanya memperbarui bayangan, jadi baca guest harus mengembalikan bayangan itu. Sebelumnya lantai hanya memuat tulisan MTRR.

### 17.2 Sumber

| Fakta | APM Vol. 2 (24593) rev. 3.46 |
|---|---|
| SYSCFG (C001_0010h): MtrrVarDramEn (bit 20) menyalakan TOP_MEM dan IORR variabel, MtrrTom2En (bit 21) menyalakan TOP_MEM2. Selama bitnya 0, registernya mati | §3.2.1, Gambar 3-11 |
| Memori sistem menerima akses dari 0 sampai TOP_MEM − 1 dan dari 1_0000_0000h sampai TOP_MEM2 − 1. Sisanya MMIO. Bila register top-of-memory mati, akses default ke MMIO | §7.9.4 |
| TOP_MEM (C001_001Ah) dan TOP_MEM2 (C001_001Dh) memuat alamat selaras 8 MiB di bit 51:23. Bit lain reserved dan diabaikan | Gambar 7-18 |
| IORRBase n (C001_0016h + 2n) dan IORRMask n (C001_0017h + 2n), n = 0 dan 1: PhysBase/PhysMask bit 51:12, RdMem bit 4, WrMem bit 3, V bit 11 di mask. Bit lain diabaikan | §7.9.2, Gambar 7-15 dan 7-16 |
| IORR yang tumpang tindih bergantung implementasi | §7.9.3 |

### 17.3 Capture

`lapisid_mtrr_lp_capture` mendapat tiga field setelah `apic_base`: `top_mem`, `iorr_base[2]` dan `iorr_mask[2]`. Ukurannya naik dari 248 ke 288 byte. Peta MTRR tidak membaca field baru itu. Konstanta baru di `mtrr_map.h`: `LAPISID_MSR_IORR_BASE0`, `LAPISID_MSR_TOP_MEM`, `LAPISID_IORR_COUNT`, `LAPISID_IORR_MASK_VALID` dan `LAPISID_SYSCFG_MTRR_VAR_DRAM_EN`.

### 17.4 API dan urutan

| Fungsi | Isi |
|---|---|
| `lapisid_memory_zones_build` | Menetapkan zona dari capture setiap LP. Hasilnya `dram_low_end` (TOP_MEM[51:23]) dan `dram_high_end` (TOP_MEM2[51:23] dengan MtrrTom2En, selain itu 4 GiB), ditambah lebar fisik dan jumlah LP capability. 32 byte tanpa padding |
| `lapisid_memory_zones_check` | Memeriksa ulang bahwa zona dapat ditulis build: built 1, reserved 0, lebar 1..52, jumlah LP 1..4096, `dram_low_end` selaras 8 MiB dan paling tinggi min(4 GiB, 2^lebar), `dram_high_end` selaras 8 MiB, paling rendah 4 GiB dan paling tinggi max(4 GiB, 2^lebar) |
| `lapisid_memory_zone_at` | Zona satu alamat dan akhir segmennya, yaitu alamat pertama sesudahnya yang berada di zona lain, atau 2^lebar. Segmen kosong menggabungkan tetangganya |

Build memeriksa dalam urutan ini, dan kegagalan pertama menentukan status dan laporan:

1. Pointer NULL: `INVALID_ARGUMENT`.
2. Capability yang tidak lolos `lapisid_svm_capability_check`: `UNSUPPORTED`.
3. Jumlah capture tidak sama dengan jumlah LP capability, atau `*zones` tumpang tindih dengan input: `INVALID_ARGUMENT`.
4. Per LP menurut urutan indeks, semuanya `AUDIT_REQUIRED` dengan LP itu:
   - a. MtrrVarDramEn 0 (`TOP_MEM_DISABLED`);
   - b. TOP_MEM[51:23] di atas 4 GiB atau di atas 2^lebar (`TOP_MEM_INVALID`);
   - c. dengan MtrrTom2En: TOP_MEM2[51:23] di bawah 4 GiB atau di atas 2^lebar (`TOP_MEM2_INVALID`);
   - d. bit V pasangan IORR 0, lalu pasangan 1 (`IORR_ENABLED`);
   - e. mulai LP 1: `dram_low_end` atau `dram_high_end` berbeda dari LP 0 (`NOT_UNIFORM`).

`*zones` hanya ditulis pada `OK`. `report` boleh NULL. Bila tidak NULL, `report` ditulis pada setiap return, kecuali bila tumpang tindih dengan input atau `*zones`. Pemeriksaan itu mendahului langkah 1, jadi `report` yang tumpang tindih tidak ditulis walaupun ada input NULL, dan hasilnya `INVALID_ARGUMENT`. Field yang tidak menentukan zona tidak dibaca: TOP_MEM2 selama MtrrTom2En 0, field pasangan IORR dengan V 0, dan bit TOP_MEM/TOP_MEM2 di luar 51:23.

### 17.5 Keseragaman: batas zona, bukan nilai mentah

R3 (§16.2) menulis bahwa bit 20–21 SYSCFG, TOP_MEM, TOP_MEM2 dan IORR harus sama di setiap LP. Implementasinya membandingkan batas zona hasil turunan, seperti peta MTRR membandingkan tipe (§13.4). Alasannya:

- NPT dibangun sekali dari zona, jadi yang harus seragam adalah routing-nya.
- Di jalur launch, gate SVM berjalan atas capture yang sama (§15) dan sudah mewajibkan SYSCFG sama di setiap LP, kecuali bit 19. Bit 20–21 karena itu tetap sama.
- Bit di luar 51:23 dan field pasangan IORR dengan V 0 tidak mengubah routing.

Nilai yang dilihat guest lewat RDMSR register ini ditentukan handler. Selama MSRPM berisi FFh di setiap byte, bacanya selalu exit. Lantai §8.4 hanya memuat tulisan untuk register ini, jadi pelewatan baca kelak memerlukan audit sendiri, termasuk keseragaman nilai mentah.

C001_0058h (MmioCfgBaseAddr), yang juga disebut R2 dan R3, belum di-capture. Layout-nya menunggu PPR 56214.

### 17.6 Lebar alamat

- Zona mencakup [0, 2^lebar fisik), sama dengan peta MTRR (§13.8), juga ketika SME mengurangi lebar efektif. NPT space menolak setiap region yang berakhir di atas min(lebar efektif, lebar guest, 48) (`npt_space.h`). Karena itu bagian zona di atas lebar itu tidak memetakan apa pun.
- Dengan lebar 32 atau kurang tidak ada DRAM di atas 4 GiB. MtrrTom2En hanya diterima bila TOP_MEM2 tepat 4 GiB pada lebar 32, dan selalu ditolak pada lebar di bawah 32.
- `lapisid_memory_zone_at` tidak menguji limit terhadap 4 GiB. Alamat selalu di bawah limit, dan selama limit paling tinggi 4 GiB, check hanya mengizinkan `dram_high_end` = 4 GiB. `dram_low_end` mencapai 4 GiB hanya bila limit juga mencapainya.

### 17.7 Lantai baca MTRR (D3, R5)

Lantai mendapat 28 bit baca, yaitu baca 200h–20Fh, 250h, 258h, 259h, 268h–26Fh dan 2FFh. Tabel dan paragraf byte bersama di §8.4 sudah diperbarui. Enam byte kini seluruhnya lantai: 0080h–0083h dan 009Ah–009Bh. `lapisid_svm_msrpm_check` tetap mewajibkan FFh di setiap byte, jadi lantai adalah kontrak untuk peta kelak. Test memaku posisi setiap bit menurut rumus APM dan memastikan pembersihan bit itu ditolak.

### 17.8 Yang dibuktikan dan yang tidak

`OK` dari build berarti:

- MtrrVarDramEn menyala di setiap LP, dan tidak ada IORR yang aktif;
- TOP_MEM dan TOP_MEM2 setiap LP berada dalam batasnya;
- batas zona sama di setiap LP.

Yang tidak dibuktikan:

- **Capture sama dengan hardware.** Tidak ada RDMSR, dan platform layer belum ada.
- **Routing IORR.** Routing itu tidak dimodelkan, jadi IORR yang aktif ditolak.
- **Routing fixed range di bawah 1 MiB** (RdMem/WrMem) tidak dimodelkan. R6 memetakan seluruh 1 MiB pertama sebagai satu kelas, apa pun routing-nya.
- **TOP_MEM 0 diterima.** Seluruh [0, 4 GiB) menjadi MMIO. Pengklasifikasi (langkah 3) wajib menolak deskriptor RAM di zona MMIO (R13).
- **Cakupan instance MSR.** Belum diketahui apakah TOP_MEM, TOP_MEM2 dan IORR per core atau per thread di Model 21h (§16.8). Capture tetap diambil per LP.
- **Launch.** Pada tahap ini zona belum diperiksa `check_launch`. Sejak §20, `check_launch` membangun zona dari capture (langkah 9) dan memakainya untuk memeriksa region terhadap memory map (langkah 10).

### 17.9 Kewajiban platform layer dan runtime

- Di setiap LP (ProcessorNumber i, §10.5), baca TOP_MEM (C001_001Ah) dan IORRBase/Mask 0–1 (C001_0016h–0019h) bersama register MTRR lain (§13.6), sebelum LapisID mengubah register mana pun. SYSCFG diambil dari capture gate SVM.
- Tulisan guest ke SYSCFG, TOP_MEM, TOP_MEM2 dan IORR tetap di-intercept (lantai §8.4). Handler-nya harus menolak setiap perubahan routing, karena NPT desain B tidak berubah setelah launch. Handler itu belum ada.
- Baca guest ke MTRR tetap di-intercept dan dijawab dari bayangan (§16.4). Handler bayangan adalah langkah 6 §16.7.

### 17.10 Bukti

- **Test.** Fungsi baru `test_memory_zones`. Jumlah `REQUIRE` naik dari 2691 ke 2850, dan fungsi test dari 56 ke 57. Yang diuji:
  - fixture (TOP_MEM 3,25 GiB, TOP_MEM2 17 GiB, kedua IORR 0) dengan input yang tidak berubah, dan setiap tepi keempat segmennya dari kedua sisi;
  - nilai mentah yang berbeda antar LP tanpa mengubah zona: bit di luar 51:23, field IORR dengan V 0, dan MtrrFixDramModEn;
  - MtrrTom2En 0 (TOP_MEM2 tidak dibaca), dan LP dengan MtrrTom2En serta TOP_MEM2 4 GiB yang routing-nya sama;
  - batas TOP_MEM 0 dan 4 GiB, serta TOP_MEM2 4 GiB dan 2^48;
  - setiap alasan pada LP yang memilikinya, urutan 4a–4e, dan urutan antar LP;
  - lebar 52 (TOP_MEM2 000F_FFFF_FF80_0000h, setiap bit 51:23 adalah bit alamat), 40, 32 dan 31;
  - SME dengan lebar efektif 43: zona tetap 48 bit, dan TOP_MEM2 di 2^44 diterima;
  - argumen: setiap NULL, NULL dengan jumlah terbesar, capability, jumlah 1 dan 3;
  - penempatan: output di atas setiap input, report di atas input atau output, output 8 byte di bawah capture yang ditimpanya, report 4 byte di bawah output, report yang menimpa capability bersama input NULL, serta penempatan bersebelahan yang tetap lolos;
  - check di setiap batas, termasuk lebar 0 dengan zona (0, 4 GiB) yang hanya ditolak batas lebar, dan lebar 1;
  - `zone_at`: penggabungan segmen kosong dan setiap penolakan tanpa tulisan.

  `test_svm_msrpm_floor` mendapat 28 entri baca MTRR.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_zones.py`, di luar repo. Ada 91 mutan atas `memory_zones.c`: 23 untuk aturan per LP, 25 untuk build, 16 untuk check, 18 untuk `zone_at`, 6 untuk helper overlap dan report, serta 3 untuk urutan. Di Clang 16.0.6 dan GCC 13.2.0 verdict-nya identik: 90 mati (`run19-zones.txt`, `run19-zones-gcc.txt`).
  - Yang bertahan hanya Z87, yang menghapus pemeriksaan ukuran nol di helper overlap. Mutan ini diprediksi ekuivalen sebelum run (`run19-zones-predictions.txt`). Tanpa pemeriksaan itu, range kosong dianggap overlap hanya bila dimulai di dalam range lain, dan tidak ada test yang memberi jumlah 0.
  - Lima mutan mati karena crash, sesuai prediksi: tiga input NULL di build dan dua output NULL di `zone_at`.
  - Z25 menganggap input NULL sebagai range di 0. Mutan ini mati sesuai prediksi, tetapi bergantung pada lingkungan, seperti MT64 di §13.8.
  - **Celah test direproduksi.** Sembilan mutan diprediksi hanya mati oleh test yang ditambahkan di potongan ini. Kesembilannya dijalankan pada salinan yang keempat blok test barunya dibuang (`run19-zones-oldtests.txt`, `run19-zones-oldtests-gcc.txt`). Di GCC kesembilannya bertahan. Di Clang delapan bertahan, dan Z86 mati. Z86 menganggap range yang bersebelahan dari bawah sebagai overlap, dan Clang menaruh variabel lokal `got` tepat 4 byte di bawah `got_end` di `zone_is`. Jadi kematian itu bergantung pada tata letak stack, dan prediksi untuk Z86 meleset. Test baru dengan struct statis mematikannya di kedua compiler (`run19-zones-analysis.txt`).
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 17.11 Risiko terbuka

- **Platform layer belum ada.** Belum ada yang membaca TOP_MEM, TOP_MEM2, IORR dan SYSCFG di setiap LP.
- **PPR 56214** belum diperiksa: C001_0058h dan cakupan instance MSR.
- **Test memakai dua LP**, seperti di §13.9.
- **Zona di launch** — selesai di §20, bersama pengklasifikasi memory map.

## 18. Keputusan pemilik 2026-12-17 (E1–E4) dan IOIO_PROT di baseline (`src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-17: **host-side saja.** Pemilik memilih dari empat pilihan yang dijelaskan dalam bahasa awam, dan keempatnya adalah pilihan yang direkomendasikan. Pilihan itu tidak memberi izin mengubah firmware, TPM, BitLocker, disk atau key. Setiap tindakan itu tetap memerlukan persetujuan khusus saat dijalankan.

### 18.1 Keputusan

| # | Keputusan | Akibat |
|---|---|---|
| E1 | IOIO_PROT: pilihan A (§8.8), mencakup jendela ECAM dan halaman alias port FCH | Baseline vector 3 `9C440008h`, dan `check_control` menolak V3 lain, termasuk `94440008h`. ECAM dan halaman ACPI MMIO FCH hanya READ (§16.2 R9, R10). Handler IOIO belum ada, jadi setiap exit IOIO menghentikan aktivasi. Port yang kelak dilewatkan memerlukan audit per kelas, perangkat dan revisi firmware setelah biaya handler diukur |
| E2 | Profil v2 lab sekarang, dijalankan pemilik (semula `migrate-v1`) | Dikoreksi pada hari yang sama: bundle v1 lab tidak pernah ada, jadi `migrate-v1` tidak berlaku (§18.6). Pemilik menjalankan `python tools/lapisid_lab_reference.py` secara lokal dan melaporkan `[PASS]` atau `[FAIL]`. Agen tidak membaca bundle, payload atau key, dan tidak menjalankan tool itu di host. Run pemilik 2026-12-17: `[PASS]` (§18.7) |
| E3 | IOMMU lalu x2APIC disetujui secara prinsip, dijalankan bertahap saat pekerjaan host-side siap (§16.6 butir 5) | Tidak ada yang diubah sekarang, termasuk inventaris butir 1. Fallback xAPIC (§16.3) tidak dibangun. Tahap IOMMU tetap di jalur kritis (§16.5) |
| E4 | TPM: tunggu handler TPM; fTPM tetap menyala (§16.6 butir 7) | Launch tetap ditolak selama TPM2 ada tanpa handler TPM (§16.5). Handler TPM masuk jalur kritis menuju boot lab pertama (docs/02 §6) |

### 18.2 E1 di kode

- **`vmcb.c`.** `LAPISID_VMCB_BASELINE_V3` memuat `LAPISID_VMCB_V3_IOIO_PROT` (bit 27). Jadi `initialize_control` menulis `9C440008h`, dan `check_control` hanya menerima nilai itu.
- **Komentar `vmcb.h` dan `permission_maps.{h,c}`.** IOPM FFh kini menentukan setiap port. Pemeriksaan virtual-8086, IOPL dan bitmap TSS terjadi sebelum intercept, dan exception lain sesudahnya, sehingga menjadi milik handler (§15.10.2).
- **Tidak ada perubahan lain** di layout atau peta. `check_launch` memanggil `check_control` untuk setiap LP, jadi satu LP tanpa IOIO_PROT membuat launch gagal dan me-rollback semua LP.

### 18.3 Test

- `vmcb_expected_image` menyimpan `9C440008h`.
- `test_svm_permission_maps_with_vmcb`:
  - byte 00Fh bernilai 9Ch;
  - tanpa MSR_PROT ditolak;
  - IOIO_PROT mati (`94440008h`) ditolak, sementara `iopm_check` tetap OK;
  - kembali ke `9C440008h` diterima.

  Kasus yang dulu menolak `9C440008h` kini menolak `94440008h`.
- `test_vmcb_check_launch`: kasus baru menghapus bit 27 di LP terakhir. Hasilnya `AUDIT_REQUIRED` dengan indeks LP 1 dan rollback semua LP.
- Jumlah `REQUIRE` naik dari 2850 ke 2854.

### 18.4 Bukti

- **Mutasi** (`run20-ioio-*.txt`; prediksi ditulis sebelum run):
  - I01 (baseline tanpa IOIO_PROT), I02 (`check_control` mengabaikan bit 27) dan I03 (`initialize` tanpa bit 27) mati di Clang dan GCC.
  - I04 (konstanta bit 26) tercatat bertahan di `run_mutants.py`. Penyebabnya keterbatasan runner: runner hanya mengganti satu objek `.c`, jadi mutan header tidak pernah ikut di-build. Dengan salinan tree penuh dan `tools/test-native.sh`, I04 mati di Clang dan GCC (`run20-ioio-analysis.txt`). Mutan header berikutnya harus memakai build tree penuh.
- **Repro.** Test lama (HEAD `60e89d3`) gagal terhadap source baru. Jadi test berubah bersama keputusan, bukan dilemahkan.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 18.5 Yang tersisa

- **Handler IOIO**, bersama dispatcher exit dan EVENTINJ: dekode EXITINFO1, RIP berikutnya dari EXITINFO2, exception sesudah intercept, serta emulasi atau `#GP(0)` menurut kebijakan port.
- **Kebijakan port** per kelas, perangkat dan revisi firmware, setelah biaya handler diukur.
- **E2** selesai: run pemilik 2026-12-17 menghasilkan `[PASS]` (§18.7). **E3 dan E4** menunggu pekerjaan host-side.

### 18.6 E2 dikoreksi: alat pembuat bundle referensi lab v2 (`tools/lapisid_lab_reference.py`)

Status 2026-12-17: **dijalankan pemilik, `[PASS]` (§18.7).** Sebelum run itu, tool hanya diuji host-side dengan data sintetis. Agen tetap tidak menjalankannya.

**Koreksi.** Perintah E2 semula (`migrate-v1`, §18.1) mengasumsikan bundle v1 lab, key dan key-id lab sudah ada. Pemilik tidak menemukan ketiganya. Pencarian berdasarkan nama file saja, tanpa membuka isi, di folder pengguna, `lab-output` dan drive D juga tidak menemukan apa pun, dan riwayat Git serta dokumen tidak mencatat penandatanganan. Asumsi itu salah, jadi `migrate-v1` tidak berlaku untuk PC lab. `migrate-v1` tetap tersedia untuk bundle v1 di tempat lain (`docs/16` §2).

**Penggantinya.** Pemilik menjalankan `python tools/lapisid_lab_reference.py` dari root repo (`docs/16` §3). Tool itu:

1. mem-build collector CPUID read-only `tools/cpu_reference_capture/lapisid_cpu_capture.c` dengan Clang di folder sementara baru, lalu menjalankannya dengan token run baru;
2. membaca revisi microcode setiap LP dari registry dan identitas BIOS dari SMBIOS type 0;
3. membangun payload v2, dengan topologi dari capture-nya sendiri;
4. membuat key bila belum ada, menandatangani dengan key-id `lab-ref-signer-v1`, menulis `lab-output/ref-profile.json` ke file baru, lalu memverifikasinya dari disk.

Output hanya menyebut langkah, jumlah LP dan nama file. Agen tidak menjalankan tool itu di host (kecuali `--help`), tidak menjalankan collector build sebenarnya, dan tidak membaca bundle, payload atau key.

**Keputusan desain** (didelegasikan pemilik, §14.1):

| Keputusan | Isi | Alasan |
|---|---|---|
| `firmware_sha256` | SHA-256 atas domain `LAPISID-FIRMWARE-SMBIOS0-V1\0` dan string Vendor, BIOS Version dan BIOS Release Date dari satu-satunya struktur SMBIOS type 0, masing-masing diikuti NUL (`docs/16` §1) | Profil terikat ke versi firmware tanpa menyimpan string-nya. Struktur lain, termasuk type 1 yang memuat serial dan UUID, tidak dibaca; tepatnya, dari struktur lain walk memeriksa type, panjang, batas string set dan larangan string kosong, tanpa memasukkan isinya ke digest (`docs/16` §1). Semula belum ada kode C yang membandingkan digest ini; sejak §27 `lapisid_vmcb_check_launch` membandingkannya di langkah 8 |
| Revisi microcode | `Update Revision` harus sama di semua LP. LP yang `Previous Update Revision`-nya tidak ada, nol atau sama dengan revisi yang berjalan tidak menyebut revisi lebih lama. Tepat satu revisi lebih lama berarti revisi firmware; dua yang berbeda ditolak; tanpa revisi lebih lama, revisi yang berjalan dipakai (`docs/16` §3 langkah 2) | Dua thread SMT satu core berbagi satu mesin microcode, jadi thread kedua dapat melaporkan nilai baru atau tidak melaporkan apa pun. Kesimpulan yang salah gagal tertutup di gate launch, sedangkan menolak setiap kasus SMT dapat mencegah bundle dibuat sama sekali. Microsoft tidak mendokumentasikan `Previous Update Revision` |
| Token run dan pipe | Collector hanya berjalan dengan token 32 digit hex di `LAPISID_CAPTURE_RUN` dan standard output berupa pipe. Token itu diulang di output dan diperiksa tool | Collector yang dijalankan tanpa sengaja tidak mencetak nilai register, dan tool hanya menerima capture dari run-nya sendiri. Token tidak membuktikan siapa yang menjalankan collector, jadi agen tidak pernah menyetelnya (`CLAUDE.md`) |
| Penulisan file | Key dan bundle ditulis ke file sementara baru di folder yang sama. Setelah lengkap, dan untuk bundle setelah lolos verifikasi, file itu diganti nama tanpa menimpa. Penghapusan dan rename dicoba ulang selama sekitar satu detik bila Windows melaporkan file sedang dipakai (`docs/16` §3). Sejak §26 keduanya ditulis lewat penulis bersama `tools/lapisid_files.py`, yang mem-flush file ke disk sebelum memberinya nama | Nama akhir hanya pernah berisi file utuh, termasuk saat Ctrl+C, disk penuh atau program lain menahan file, dan sejak §26 juga sesudah mati listrik, selama disk menghormati flush. Sisa file sementara tidak pernah menghalangi run berikutnya |
| Pencarian Clang | Hanya entri PATH absolut; folder kerja tidak dicari | Pencarian program bawaan Windows mencoba folder kerja lebih dulu, sehingga `clang.exe` di sana dapat memalsukan capture |

**Review pertama** (empat sudut pandang: ketepatan, privasi, perilaku Windows/AMD dan kecukupan test, masing-masing dengan verifikator adversarial). Ada 19 temuan: 17 terkonfirmasi, 1 tidak pasti dan 1 dibantah. Dua pasang temuan terkonfirmasi membahas masalah yang sama, jadi ada 15 masalah berbeda, dan semuanya diperbaiki.

- **Kode:**
  - nilai `REG_BINARY` kosong di registry menghasilkan traceback; kini `[FAIL]`;
  - bundle atau key terpotong tertinggal bila penulisan gagal; kini dihapus (dua temuan);
  - Clang dapat ditemukan di folder kerja; kini hanya entri PATH absolut;
  - penjaga konsol collector dapat dilewati di mintty; kini diganti token run dan pemeriksaan pipe (dua temuan).
- **Test:** sebelas celah ditutup, antara lain keacakan key, runner collector, nilai yang bocor di pesan penolakan, bagian akhir tulis/verifikasi, kegagalan collector, `--help` di sandbox, masker leaf 1 yang terikat ke header gate, nilai batas, pembaca host dan `main`, serta daftar fungsi collector yang diizinkan. Jumlah test naik dari 24 ke 57.
- **Tidak pasti:** perilaku `Previous Update Revision` pada SMT. Diputuskan dengan aturan microcode di tabel di atas.
- **Dibantah:** prompt konfirmasi yang harus diketik pemilik. Tidak ditambahkan.
- **Ditemukan sendiri sebelum review:** angka JSON yang melebihi batas digit `int()` menghasilkan traceback; kini `[FAIL]`.

**Mutasi pertama** (`lapisid-work/round17/mutation/run21-labref-*.txt`; prediksi ditulis sebelum run). Dari 74 mutan, 72 mati. Dua bertahan sesuai prediksi karena ekuivalen:

- L52: pemeriksaan tipe `Previous Update Revision`. Untuk `REG_BINARY`, winreg hanya mengembalikan bytes atau `None`, dan pemeriksaan jenis nilai sudah menolak tipe lain.
- C05: batas panjang token di dalam loop. Pemeriksaan panjang akhir tetap menolak token 33 digit.

**Review kedua** (verifikasi perbaikan dan perburuan regresi, masing-masing dengan verifikator adversarial). Ketujuh perbaikan review pertama terkonfirmasi. Ada enam temuan baru: empat terkonfirmasi dan dua dibantah. Semua terkonfirmasi berderajat rendah.

| Temuan | Hasil | Tindak lanjut |
|---|---|---|
| Ctrl+C yang tiba saat `open()` membuat file, atau di antara penulisan dan verifikasi bundle, melewati penghapusan. Key kosong lalu menghalangi setiap run berikutnya | Terkonfirmasi; verifikator mereproduksinya dengan interupsi asinkron sungguhan | File ditulis ke nama sementara dan diganti nama hanya bila utuh dan terverifikasi. Pembersihan memakai nama itu, jadi juga berlaku saat interupsi tiba di dalam `open()` |
| Penghapusan gagal bila program lain membuka file. WinError 32 menggantikan alasan asli, dan file terpotong tertinggal dengan nama akhir | Terkonfirmasi | Penghapusan dan rename dicoba ulang selama sekitar satu detik. Alasan asli dipertahankan, dan sisa file sementara disebut dalam catatan di baris `[FAIL]` |
| Collector hanya memeriksa bentuk token, sehingga klaim "hanya berjalan bila dijalankan tool" terlalu kuat | Terkonfirmasi | Klaim dipersempit di `docs/16` §3 dan header collector. `CLAUDE.md` kini melarang agen menyetel `LAPISID_CAPTURE_RUN` atau menjalankan build sebenarnya. Test memaku batas yang terdokumentasi |
| Bila stdout berupa pipe atau file, `[FAIL]` keluar lebih dulu dan baris langkah menyusul saat proses berakhir | Terkonfirmasi | `main` mem-flush stdout sebelum `[FAIL]`. Test baru menjalankan `main` di proses anak dengan stdout dan stderr pada satu pipe |
| Test registry dapat mencetak nilai sebenarnya bila pembaca kelak mengikat winreg dengan cara lain | Dibantah sebagai defect (kode sekarang tidak dapat mencapai registry) | Tetap dipasang sebagai pengaman: perbandingan tanpa diff, dan fake wajib terbukti dipakai |
| Test dapat mencapai host bila sambungan provider atau flag build berubah | Dibantah sebagai defect | Tetap dipasang sebagai pengaman: sandbox `main` (PATH kosong, `subprocess` ditolak, stand-in winreg dan kernel32) dan pemeriksaan penanda build sintetis sebelum setiap run collector |

Repro (`run22-repro.txt`, data sintetis), kode lama dibanding kode baru:

- Ctrl+C saat file dibuat: kode lama meninggalkan `ref-signing.hex` 0 byte; kode baru tidak meninggalkan apa pun.
- Penulisan gagal sementara program lain membuka file: pada kode lama, WinError 32 menggantikan alasan aslinya dan file 16 byte tertinggal dengan nama akhir. Kode baru tetap melaporkan "No space left on device", disertai catatan berisi nama file sementara, dan nama akhir tetap tidak ada.
- Output pada satu pipe: pada kode lama, `[FAIL]` muncul di baris pertama; pada kode baru, `[FAIL]` di baris terakhir.

Jumlah test naik dari 57 ke 76.

**Mutasi kedua** (`run22-labref-*.txt`; prediksi ditulis sebelum run). Dari 99 mutan, 96 mati. Ada 66 mutan lama untuk kode yang tidak berubah, 30 mutan baru, dan tiga mutan sambungan. Ketiga yang bertahan sudah diprediksi:

- L52 dan C05 ekuivalen, seperti di atas.
- W3 membuat pembaca SMBIOS memuat kernel32 lewat `ctypes.windll`. Kedua cara memuat kernel32 kini mendapat fake, jadi mutan itu membaca tabel palsu. Kalau mutan ini mati, artinya test sempat membaca host; ternyata tidak.

Mutan sambungan W1 (flag build sintetis dibuang) dan W2 (`main` terikat ke provider asli) baru pertama kali dijalankan. Keduanya mati oleh pengaman test tanpa menyentuh host. Pada W1, collector sebenarnya di-link tetapi tidak dijalankan, karena penanda build sintetisnya tidak ditemukan.

Satu prediksi meleset. N12 membuka file sementara dengan mode `wb`, bukan `xb`. Mutan ini diperkirakan ekuivalen, karena nama sementara memuat 128 bit acak sehingga tidak pernah sudah ada. Ternyata ia mati, karena fake penyuntik kegagalan di test hanya bekerja pada file baru yang dibuka dengan mode `x`. Pembuatan eksklusif itu sengaja dipertahankan.

Mutan yang masih dapat menjangkau host bila satu pengaman gagal tidak dijalankan: `import winreg` di tingkat modul, dan perubahan struktur `#if LAPISID_CAPTURE_FAKE`.

**Yang tersisa.**

- Decoder runtime yang mengisi struct profil dari bundle v2 (§12.7), dan pembanding `firmware_sha256` di sisi UEFI. Sejak §27 C membandingkannya; platform layer yang menyalin SMBIOS belum ada (§27.6).

### 18.7 Run pemilik (2026-12-17)

Pemilik menjalankan `python tools/lapisid_lab_reference.py` dari root repo live pada commit `74189e1`, lalu menempelkan seluruh output-nya. Sesuai §18.6, output itu tidak memuat nilai register, revisi, string BIOS, digest atau key.

| Langkah | Output | Artinya |
|---|---|---|
| 1/5 capture CPUID | 16 LP di-capture | Sama dengan jumlah LP di baseline. Tidak ada LP yang melaporkan hypervisor, karena tool menolak capture seperti itu. Ini sesuai catatan baseline bahwa VBS mati (`PROGRESS.md`) |
| 2/5 microcode dan BIOS | "the firmware's microcode revision is the running one" | Catatan `unchanged`: setidaknya satu LP mencatat `Previous Update Revision`, dan setiap nilai yang tercatat sama dengan revisi yang berjalan. Jadi Windows tidak memuat microcode yang lebih baru, dan bundle memuat revisi yang berjalan |
| 3/5 payload | tanpa catatan | Payload lolos validasi v2, termasuk aturan topologi `svm` |
| 4/5 key | key baru ditulis ke `ref-signing.hex` | Key belum ada, jadi dibuat baru |
| 5/5 tanda tangan | `[PASS] lab CPU reference v2 created and verified: ref-profile.json (signed with key-id lab-ref-signer-v1; key in ref-signing.hex)` | Bundle ditandatangani, diverifikasi di memori dan dari file sementara, lalu diberi nama akhir |

**Yang dibuktikan.**

- Fungsi Win32 build sebenarnya (affinity per LP, nomor LP dan jenis handle pipe) serta pembaca registry dan SMBIOS sebenarnya bekerja di PC lab. Sebelumnya semuanya hanya di-link atau diuji dengan tiruan.
- PC lab kini memiliki bundle referensi v2 bertanda tangan di `lab-output/`, yang diabaikan Git. E2 selesai.

**Yang tidak dibuktikan.**

- Agen tidak membaca bundle, payload atau key. Isi bundle hanya diperiksa oleh verifikasi tool itu sendiri, dan tidak ada nilai yang dicatat di repo.
- Belum ada kode C yang memuat bundle ini. Decoder runtime (§12.7) dan pembanding `firmware_sha256` di sisi UEFI belum ada, jadi gate SVM C belum pernah dijalankan dengan profil ini.
- Kesamaan revisi microcode di registry dengan PATCH_LEVEL pada waktu UEFI tetap belum terbukti di hardware (`docs/16` §3 langkah 2). Gate launch akan membandingkan keduanya dan gagal tertutup bila berbeda.

**Pemeliharaan.** Bundle dibuat ulang setelah update BIOS atau microcode firmware dan setelah perubahan jumlah LP aktif. Bundle lama dipindahkan lebih dulu, karena tool tidak menimpanya; key yang ada dipakai ulang (`docs/16` §3).

## 19. Langkah 4 (desain B) — pengklasifikasi memory map UEFI (`src/vmm/svm/npt_sources.{h,c}`)

Status 2026-12-17: **host-side saja.** Bagian ini mengerjakan langkah 3 §16.7. Tidak ada `GetMemoryMap`, pembacaan tabel ACPI, RDMSR atau NPT yang dipublikasikan. Pengikatannya ke `check_launch` ada di §20. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat dengan analisisnya di §19.3. Tidak ada yang memerlukan tindakan pemilik.

### 19.1 Celah yang ditutup

- **Range sumber NPT.** `lapisid_npt_regions_build` memotong range sumber di setiap perubahan tipe MTRR, tetapi belum ada yang menurunkan range sumber dari memory map. Tanpa itu tidak ada yang menjamin bahwa RAM Windows present, halaman ledger dan perangkat tidak present, dan MMIO tidak pernah X.
- **Penolakan memory map R13** belum ada di kode.
- **Pemeriksaan sebelum launch.** Belum ada yang memastikan bahwa daftar region yang akan dipublikasikan memetakan persis byte hasil klasifikasi.

### 19.2 Input dan kelas

| Input | Isi |
|---|---|
| Capability gate | Ruang nested [0, 2^A), dengan A = `lapisid_npt_space_address_bits`, paling rendah 34 (K6) |
| Zona dan peta MTRR | Zona DRAM/MMIO (§17) dan peta MTRR (§13), keduanya dibangun untuk capability yang sama. Halaman APIC diambil dari peta |
| Ledger | Setiap range terlindung dipotong |
| Memory map UEFI | Deskriptor `GetMemoryMap` yang disalin platform layer ke `lapisid_memory_descriptor` (24 byte), paling banyak 4096. Platform layer melangkah sebesar DescriptorSize, yaitu 48 byte di EDK2 X64, bukan `sizeof(EFI_MEMORY_DESCRIPTOR)`, lalu mengurutkan menurut alamat. EDK2 tidak mengurutkan, dan menaruh deskriptor MMIO di akhir |
| Potongan perangkat | Range byte dari platform layer, paling banyak 16, dibulatkan keluar ke 4 KiB (K1) |

| Kelas | Cakupan | Izin |
|---|---|---|
| RAM (R4) | LoaderCode/Data, BootServicesCode/Data, RuntimeServicesCode/Data, ConventionalMemory dan ACPIReclaimMemory di zona DRAM | R\|W\|X, `writable_executable_audited` 1 |
| FIRMWARE_DATA (R5) | ReservedMemoryType di zona DRAM, dan ACPIMemoryNVS, yang hanya boleh ada di sana | R\|W |
| LEGACY (R6) | Byte lain di bawah 1 MiB, dideskripsikan atau tidak | R\|W |
| LOW_MMIO (R7) | Byte lain di zona MMIO di bawah 4 GiB, yaitu [TOP_MEM, 4 GiB), dideskripsikan atau tidak | READ saja (K7) |

Deskriptor yang melintasi batas zona dinilai per sisi (R3). Potongan (R11) diterapkan terakhir dan mengalahkan setiap kelas. Yang tidak present:

- setiap range ledger;
- range interrupt FEE00000h–FEEFFFFFh, dan halaman APIC di basis peta MTRR, di mana pun ia menunjuk;
- halaman TIS FED40000h–FED44FFFh;
- setiap potongan perangkat dan setiap deskriptor UnusableMemory;
- byte yang tidak diambil kelas mana pun: byte zona DRAM yang tidak dideskripsikan mulai 1 MiB, zona MMIO mulai 4 GiB, dan ruang mulai 2^A.

**Sumber potongan perangkat.** Tidak ada tabel ACPI yang memberikannya utuh, jadi platform layer menurunkannya:

- **TPM CRB.** Tabel TPM2 hanya memberi alamat control area, dan layout register CRB memberi ukurannya. Buffer command dan response berada di alamat yang disebut register CMD_LADDR, CMD_HADDR, CMD_SIZE, RSP_ADDR dan RSP_SIZE di control area (TCG PC Client PTP 1.05), yang dibaca dalam snapshot. _CRS perangkat TPM juga menyebut memori. Linux mencatat firmware fTPM AMD yang menaruh buffer di region reserved terpisah dari control area (commit 3ef193822b25), dan memotong buffer ke region _CRS. Karena itu setiap sumber tersebut menjadi potongan.
- **IOMMU.** IVHD hanya memberi basis. Ruang registernya 512 KiB bila IOMMU memiliki performance counter, dan 16 KiB bila tidak (AMD IOMMU 48882; driver Linux memakai 80000h dan 4000h). Potongan 512 KiB mencakup keduanya.

### 19.3 Keputusan delegasi (K1–K9)

| # | Keputusan | Alasan |
|---|---|---|
| K1 | Potongan perangkat adalah range byte dari pemanggil, paling banyak 16, dibulatkan keluar ke 4 KiB, dan mengalahkan setiap kelas | Tidak ada tabel yang memberi range utuh (§19.2). Jumlah tetap menjaga stack terbatas, dan pembulatan keluar mengikuti R12 |
| K2 | Zona DRAM di bawah 4 GiB harus berakhir di atau di bawah FEC00000h (`PLATFORM_MMIO_IN_DRAM`) | Platform AMD menaruh IOAPIC, HPET, TIS TPM, ACPI MMIO FCH, range interrupt dan flash boot di [FEC00000h, 4 GiB). Hanya zona MMIO yang menjaga byte itu di luar kelas RAM dan FIRMWARE_DATA. Batas ini juga menjamin halaman FCH FED80000h berada di LOW_MMIO, seperti yang diasumsikan E1. Pada sampel AM4 publik, TOP_MEM paling tinggi E0000000h |
| K3 | Deskriptor Reserved atau MemoryMappedIO yang seluruhnya di lubang HyperTransport [FD_0000_0000h, 100_0000_0000h) tidak present, dan R8 tidak akan pernah memetakannya. Di tempat lain di zona MMIO mulai 4 GiB, deskriptor itu ditolak (`MMIO_UNCLASSIFIED`) sampai R8 ada | AMD mereservasi range itu (IOMMU 48882 §2.1.2 Table 3), dan firmware AM5 melaporkannya sebagai reserved. Menolaknya tidak menambah perlindungan, karena tanpa deskriptor pun byte itu tidak present. Keputusan ini mengubah R8 (§16.2) |
| K4 | `RAM_CUT` berlaku untuk setiap tipe RAM kecuali RuntimeServicesData | Windows memakai LoaderCode/Data, BootServicesCode/Data, ConventionalMemory dan ACPIReclaimMemory sebagai memori bebas, dan panggilan runtime service mengeksekusi RuntimeServicesCode. Potongan di sana menghentikan guest pada sentuhan pertama. RuntimeServicesData ditinggalkan OS untuk firmware: sentuhan di potongan di sana diteruskan ke handler potongan (R14), atau menghentikan guest bila handler-nya tidak ada. Keputusan ini mengubah kata-kata R13 |
| K5 | Halaman ledger dialokasikan hanya sebagai EfiReservedMemoryType. Image residen LapisID disalin ke halaman seperti itu | Menurut UEFI, OS tidak memakai ReservedMemoryType. Tipe lain diambil Windows sebagai memori bebas (Loader, BootServices, Conventional) atau dipetakan untuk firmware (RuntimeServices), sehingga sentuhan pertama menghentikan guest. Image yang dimuat firmware berada di LoaderCode/Data atau BootServicesCode/Data, jadi tidak dapat tinggal di tempatnya |
| K6 | A paling rendah 34 (`SPACE_TOO_NARROW`) | Ruang nested lalu melewati 4 GiB, tempat kelas di atas berakhir. Pita 12 GiB di bawah 2^E, dengan E ≥ A, juga berada di atas 4 GiB. Prosesor lab memiliki lebar 48 |
| K7 | LOW_MMIO hanya READ, bukan R\|W seperti tertulis di R7 | E1 menjaga jendela ECAM (R9) dan halaman ACPI MMIO FCH (R10) hanya READ, dan keduanya belum dipotong. Sampai R9 dan R10 ada, tulisan guest di zona ini menjadi NPF yang menghentikan guest (R14) |
| K8 | Setiap byte range ledger berada di zona DRAM dan di dalam deskriptor ReservedMemoryType (`LEDGER_NOT_RESERVED`) | Pemeriksaan K5 di launch. Lebih ketat dari R13, yang hanya menolak halaman ledger di deskriptor RAM. Range ledger di zona MMIO berarti memori perangkat, bukan memori LapisID |
| K9 | Potongan perangkat tidak boleh menyentuh range ledger (`DEVICE_IN_LEDGER`) | Handler LapisID kelak menjangkau range perangkat atas nama guest, jadi tidak satu pun boleh berada di memori LapisID |

### 19.4 Urutan

Build memeriksa dalam urutan ini, dan kegagalan pertama menentukan status dan laporan:

1. Pointer NULL, atau `device_cuts` NULL dengan jumlah bukan nol: `INVALID_ARGUMENT`.
2. Capability lolos `lapisid_svm_capability_check` (`UNSUPPORTED`, `CAPABILITY_INVALID`), dan A paling rendah 34 (`UNSUPPORTED`, `SPACE_TOO_NARROW`).
3. Zona lolos `lapisid_memory_zones_check` dan peta lolos `lapisid_mtrr_map_check` (`INVALID_ARGUMENT`). Ledger lolos `lapisid_page_ledger_audit` (statusnya, `LEDGER_INVALID`).
4. Zona dan peta memakai lebar fisik dan jumlah LP capability, dan ledger adalah ledger SVM dengan lebar efektif dan jumlah LP capability (`NOT_BOUND`). Zona DRAM di bawah 4 GiB berakhir di atau di bawah FEC00000h (`PLATFORM_MMIO_IN_DRAM`). Keduanya `AUDIT_REQUIRED`.
5. Jumlah deskriptor 1–4096 dan jumlah potongan 0–16. Array output dan `*source_count` tidak tumpang tindih dengan input mana pun atau satu sama lain (`INVALID_ARGUMENT`).
6. Bentuk setiap deskriptor: selaras 4 KiB, minimal satu halaman, field reserved nol dan berakhir paling tinggi di 2^52 (`DESCRIPTOR_MALFORMED`), serta tidak dimulai sebelum akhir deskriptor sebelumnya (`DESCRIPTOR_OVERLAP`). Lalu bentuk setiap potongan (`DEVICE_CUT_MALFORMED`). Semuanya `INVALID_ARGUMENT`.
7. Kebijakan setiap deskriptor, semuanya `AUDIT_REQUIRED`:
   - tipe (`TYPE_REFUSED`);
   - byte di atau di atas 2^A (`BEYOND_SPACE`), lalu byte di pita teratas (`TOP_RESERVED`);
   - RAM atau NVS di zona MMIO (`RAM_OUTSIDE_DRAM`), MemoryMappedIO di zona DRAM mulai 1 MiB (`MMIO_IN_DRAM`), serta MemoryMappedIO atau Reserved di zona MMIO mulai 4 GiB di luar lubang HyperTransport (`MMIO_UNCLASSIFIED`);
   - potongan di atas RAM selain RuntimeServicesData (`RAM_CUT`).
8. Setiap range ledger di zona DRAM dan di deskriptor Reserved (`LEDGER_NOT_RESERVED`), lalu setiap potongan perangkat di luar ledger (`DEVICE_IN_LEDGER`). Keduanya `AUDIT_REQUIRED`.
9. Minimal satu range present (`AUDIT_REQUIRED`, `NO_RANGE`), dan paling banyak kapasitas output dan 1024 range (`UNSUPPORTED`, `TOO_MANY_RANGES`).

Output hanya ditulis pada `OK`, dan entri sesudah `*source_count` tidak berubah. `report` boleh NULL. Bila `report` tumpang tindih dengan input atau output, hasilnya `INVALID_ARGUMENT` sebelum pemeriksaan lain, dan tidak ada yang ditulis. Record ledger dan potongan perangkat termasuk input.

`lapisid_npt_sources_check` menjalankan langkah 1–4 build. Setelah itu ia memeriksa kedua jumlah seperti langkah 5, bentuk daftar region (`REGIONS_INVALID`: 1–1024 region, selaras 4 KiB, tidak kosong, berakhir paling tinggi 2^A dan naik), lalu langkah 6–8. Terakhir, setiap byte di bawah 2^A harus berada di sebuah region tepat bila build mengklasifikasikannya present, dengan izin dan flag audit kelasnya (`REGIONS_MISMATCH`). Indeksnya adalah region yang memuat byte berbeda pertama, atau jumlah region di bawah byte itu. Indeks PAT, potongan di perubahan tipe MTRR dan byte reserved tidak dibandingkan, karena itu tugas `lapisid_npt_regions_check` dan `lapisid_npt_space_build`.

### 19.5 Yang dibuktikan dan yang tidak

`OK` dari build berarti:

- setiap deskriptor berbentuk benar, terurut, tidak tumpang tindih, bertipe yang diterima, berakhir di bawah 2^A dan di luar pita teratas;
- RAM dan NVS hanya di zona DRAM, sedangkan MemoryMappedIO dan Reserved hanya di tempat yang diizinkan langkah 7;
- tidak ada potongan yang mengambil RAM selain RuntimeServicesData;
- setiap range ledger berada di zona DRAM dan di deskriptor Reserved, dan tidak ada potongan perangkat yang menyentuh ledger;
- range sumber naik, disjoint dan digabung bila izinnya sama, dan setiap byte present mendapat izin kelasnya.

`OK` dari check berarti daftar region memetakan persis byte itu dengan izin dan flag audit kelasnya.

Yang tidak dibuktikan:

- **Deskriptor sama dengan firmware.** Belum ada `GetMemoryMap` maupun platform layer.
- **Peta GCD (R2).** Aperture PCI 64-bit ada di peta GCD, bukan di `GetMemoryMap`, jadi lolos langkah ini. Guest berhenti pada akses pertamanya di sana (R14), alih-alih launch menolaknya (R8). Pada sampel AM4 publik dengan 5700X, jendela root 64-bit [10_2000_0000h, 80_0000_0000h) dan BAR 0 GPU di 7C_0000_0000h tidak ada di memory map.
- **Memori yang belum diuji.** Di snapshot, memori itu ReservedMemoryType, jadi FIRMWARE_DATA. Bila alokasi sesudah snapshot tidak menemukan memori bebas di bawah batasnya, atau mengalokasikan alamat di dalamnya, DXE core menjadikannya ConventionalMemory. Kode yang dimuat Windows di sana menghentikan guest pada fetch pertama. Ini masalah liveness, bukan keamanan.
- **Reserved milik LapisID dan milik firmware.** Langkah 8 tidak dapat membedakan keduanya. Platform layer hanya menyerahkan range miliknya sendiri.
- **Pembaca TPM2, _CRS dan IVRS** belum ada. Penolakan perangkat R13 ada sejak §21: `check_launch` menolak platform yang snapshot ACPI-nya menamai tabel TPM atau deskripsi IOMMU, apa pun potongan yang diberikan.
- **HIGH_MMIO (R8), CONFIG (R9) dan PORT_ALIAS (R10)** belum dibangun. R9 kelak wajib menolak jendela ECAM yang menyentuh zona DRAM.
- **Launch.** Sejak §20, `check_launch` menjalankan `lapisid_npt_sources_check`. Platform layer yang mengisi buktinya dari firmware belum ada.

### 19.6 Kewajiban platform layer

- Salin deskriptor `GetMemoryMap` dengan langkah DescriptorSize, lalu urutkan menurut alamat.
- Ambil snapshot setelah alokasi terakhir LapisID (R1), dan serahkan hanya range Reserved milik LapisID sebagai ledger.
- Alokasikan halaman ledger, termasuk salinan image residen, sebagai EfiReservedMemoryType di zona DRAM (K5, K8).
- Turunkan potongan perangkat dari control area CRB, register CMD/RSP-nya, setiap memori _CRS perangkat TPM, dan setiap basis IVHD dengan ukuran 512 KiB (K1).
- Serahkan snapshot ACPI (§21.6). Penolakan TPM2 dan IVRS kini dilakukan `check_launch` (§21), bukan platform layer.

### 19.7 Pengikatan `check_launch`

Selesai host-side di §20. Bukti launch membawa memory map dan potongan perangkat. `check_launch` membangun zona dari capture, lalu menjalankan `lapisid_npt_sources_check` atas `space->regions` sesudah `lapisid_npt_regions_check`.

### 19.8 Bukti

- **Test.** Delapan fungsi test baru: `test_npt_sources` dan tujuh sub-test-nya (`_build`, `_arguments`, `_refusals`, `_limits`, `_check`, `_device_cuts` dan `_borders`). Fungsi test naik dari 57 ke 65, dan `REQUIRE` dari 2854 ke 3194. Yang diuji:
  - fixture 24 deskriptor (TOP_MEM 3,25 GiB, TOP_MEM2 17 GiB, dua range ledger di deskriptor Reserved, EBDA, BIOS, ECAM, IOAPIC, TIS, FCH, APIC, flash dan UnusableMemory). Hasilnya 12 range sumber, dan 17 region setelah `lapisid_npt_regions_build`: LEGACY dipecah di lima run MTRR fixed range, dan LOW_MMIO di D8000000h (WC lalu UC);
  - setiap alasan penolakan di deskriptor, potongan atau range yang memilikinya, serta urutan antarlangkah;
  - argumen: setiap NULL, jumlah di luar batas, serta output dan report di atas setiap input, termasuk record ledger dan potongan perangkat, maupun bersebelahan dengannya;
  - batas: 16 potongan, 4096 deskriptor dan 1024 region, di build maupun check;
  - check: setiap field region dan indeks `REGIONS_MISMATCH`;
  - potongan perangkat: pembulatan keluar, potongan di atas setiap kelas, dan potongan di RuntimeServicesData;
  - tepi (`_borders`): array kosong dengan pointer bukan NULL, yang tidak dianggap tumpang tindih; deskriptor yang tumpang tindih satu halaman; Reserved yang melintasi 4 GiB; Reserved yang melintasi TOP_MEM2 tepat di tepi bawah lubang HyperTransport; potongan perangkat di RuntimeServicesData; dan region tambahan di akhir.
- **Mutasi.** Alatnya `lapisid-work/round17/mutation/run_mutants_sources.py`, di luar repo, dengan 181 mutan atas `npt_sources.c`. Prediksi ditulis sebelum run (`run23-sources-predictions.txt`). Di Clang 16.0.6 dan GCC 13.2.0, verdict setiap mutan identik, termasuk cara matinya: 172 mati (`run23-sources.txt`, `run23-sources-gcc.txt`).
  - **Yang bertahan** tepat sembilan mutan yang diprediksi ekuivalen. Contohnya: pembanding flag audit saat penggabungan (hanya RAM yang berizin 7, dan hanya RAM yang memiliki flag itu), `>` menjadi `>=` di batas FEC00000h (zona selaras 8 MiB, sedangkan FEC00000h tidak), dan fallback zona yang tidak terjangkau. Alasan kesembilannya ada di berkas prediksi.
  - **Cara mati.** 159 mutan mati oleh `REQUIRE`, 8 oleh crash (akses NULL) dan 5 oleh timeout (walk yang tidak maju). Empat prediksi cara mati meleset, tetapi mutannya tetap mati. U102 dan U138 diperkirakan berputar tanpa akhir, ternyata menolak lebih dulu. U114 diperkirakan gagal `REQUIRE`, ternyata berputar tanpa akhir. U170 diperkirakan gagal `REQUIRE`, ternyata crash (`run23-sources-analysis.txt`).
  - **Celah test direproduksi.** Sepuluh mutan diprediksi hanya mati oleh `_borders`. Kesepuluhnya dijalankan pada salinan tanpa `_borders`, dengan kode yang sama, dan semuanya bertahan di Clang maupun GCC (`run23-sources-oldtests*.txt`). Dengan test baru, kesepuluhnya mati di kedua compiler.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 19.9 Risiko terbuka

- **Pita teratas di bawah SME.** PPR 56214 Rev 3.05 §2.1.6.3 (Model 21h), seperti 56569 dan 55898, mereservasi FFFD_0000_0000h–FFFF_FFFF_FFFFh, yaitu pita ini bila E = 48. Pergeserannya ke bawah 2^E saat SME aktif hanya bersumber dari pihak kedua, commit Linux c8cc43c1eae2 (selftest KVM). Dengan E < 48, region PPR berada di atau di atas 2^A dan ditolak sebagai `BEYOND_SPACE`. Jadi kode selalu menolak seluruh region PPR.
- **PPR 56214 kini tersedia** di amd.com (`56214-B0-PUB.zip`, Rev 3.05, 22 April 2021). Butir §16.8 yang bergantung padanya, yaitu layout C001_0058h, cakupan instance MSR, bit error-on-write dan peta bank FCH, belum diperiksa.
- **Platform AM5.** Sampel AM5 publik ditolak `MMIO_UNCLASSIFIED` di deskriptor EfiMemoryMappedIO 10_8000_0000h di atas TOP_MEM2, sampai R8 ada. Lab memakai AM4. Sampel AM4 publik tidak ditolak dan tidak mendeskripsikan apa pun di atas TOP_MEM2.
- **Log publik berbentuk e820.** Proyeksi itu membuang tipe OEM/OS dan menggabungkan Reserved dengan RuntimeServices, jadi `TYPE_REFUSED` di lab belum dapat dikesampingkan. Run koleksi (§16.6 butir 2) akan menjawabnya.
- **Deskriptor nol halaman.** Linux memangkasnya sebagai FW_BUG dan memakai sisa peta, sedangkan LapisID menolak seluruh peta (`DESCRIPTOR_MALFORMED`). Lebih ketat, tetapi sesuai spesifikasi.
- **LOW_MMIO hanya READ.** Windows menulis MMIO di bawah 4 GiB, misalnya IOAPIC dan BAR PCI 32-bit. Jadi boot lab pertama membutuhkan R9 dan R10 agar sisa zona dapat R\|W, serta R8 untuk BAR 64-bit.
- **Test memakai dua LP**, seperti §13.9 dan §17.11.

## 20. Langkah 4 (desain B) — pengikatan zona dan pengklasifikasi memory map ke launch (`src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-17: **host-side saja.** Bagian ini menyelesaikan langkah 3 §16.7 sampai ke launch (§19.7). Tidak ada `GetMemoryMap`, RDMSR atau NPT yang dipublikasikan. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat di §20.3. Tidak ada yang memerlukan tindakan pemilik.

### 20.1 Celah yang ditutup

Sebelumnya `check_launch` memeriksa tipe memori dan indeks PAT setiap region (`lapisid_npt_regions_check`), tetapi tidak memeriksa byte mana yang dipetakan region dan dengan izin apa. Fixture launch lama sendiri contohnya. Daftar regionnya, dari fixture MTRR, memetakan LEGACY R|X, MMIO R|W termasuk halaman TIS dan sisa rentang interupsi, serta 256 MiB MMIO di atas TOP_MEM2. Daftar itu lolos launch, padahal pengklasifikasi §19 menolaknya.

Sekarang tabel yang dipublikasikan setiap LP hanya mencapai byte yang diklasifikasikan present:

- langkah 6 (`lapisid_npt_space_check_binding`) mengaudit setiap entri tabel dari `space->regions` dan ledger;
- langkah 10 (`lapisid_npt_sources_check`) memeriksa bahwa `space->regions` memuat tepat byte yang present menurut memory map, zona, peta MTRR, ledger dan potongan perangkat, dengan izin dan flag audit kelasnya.

### 20.2 Perubahan

- **Bukti** (`lapisid_svm_launch_evidence`, 72 byte tanpa padding; 80 sejak §21) mendapat `descriptors`, `device_cuts`, `descriptor_count` dan `device_cut_count`. Deskriptornya memory map UEFI yang sudah diurutkan, dan potongan perangkatnya range yang diturunkan platform layer (§19.2, §19.6). `device_cuts` boleh NULL hanya bila jumlahnya 0.
- **Langkah 2.** `descriptors` NULL, atau `device_cuts` NULL dengan jumlah bukan nol, ditolak `INVALID_ARGUMENT` sebelum grup diperiksa.
- **Langkah 9.** Sesudah peta MTRR, zona DRAM/MMIO dibangun dari capture yang sama (`lapisid_memory_zones_build`). Penolakannya dicatat terhadap LP yang dinamai laporannya.
- **Langkah 10.** Sesudah `lapisid_npt_regions_check`, `lapisid_npt_sources_check` dijalankan atas `space->regions` dengan zona dan peta itu, ledger, serta memory map dan potongan perangkat dari bukti. Penolakannya dicatat terhadap `LAPISID_LP_INDEX_UNKNOWN`.
- Nomor langkah tidak berubah, karena §16.3 merujuk "langkah 11" (x2APIC).

### 20.3 Keputusan delegasi (L1–L5)

| ID | Keputusan | Alasan |
|---|---|---|
| L1 | Zona dibangun di `check_launch` dari capture, bukan diterima sebagai hasil | Sama seperti capability dan peta MTRR (§15): bukti dihitung ulang, bukan dipercaya. Biayanya 40 byte frame untuk zona dan laporannya |
| L2 | Urutan: peta MTRR, zona, `regions_check`, `sources_check`, x2APIC, lalu VMCB per LP | Peta lebih dulu, agar penolakan capture yang sudah diuji tetap berasal dari pemeriksaan yang sama. Zona sebelum region karena penolakannya per LP. `regions_check` sebelum `sources_check` mengikuti §19.7, dan keduanya hanya membaca region. x2APIC (`UNSUPPORTED`, penolakan konfigurasi) tetap sesudah pemeriksaan integritas, agar bukti yang rusak tidak tertutup penolakan konfigurasi |
| L3 | Penolakan `sources_check` dicatat terhadap LP tidak dikenal | Memory map dan potongan perangkat diambil sekali untuk platform, bukan per LP |
| L4 | `descriptors` NULL, dan `device_cuts` NULL dengan jumlah bukan nol, ditolak di langkah 2 | Sama seperti array bukti lain, argumen yang rusak ditolak sebelum grup dibaca. `device_cuts` NULL dengan jumlah 0 sah, sesuai kontrak `npt_sources.h` |
| L5 | Laporan `sources_check` tidak diteruskan | Catatan kegagalan grup hanya memuat LP dan status. Alasan dan indeksnya dapat diperoleh dengan menjalankan ulang pemeriksaan yang deterministik itu atas bukti yang sama |

### 20.4 Fixture test launch

- Space launch kini diturunkan dari fixture memory map §19.8 (24 deskriptor) lewat `lapisid_npt_sources_build`, lalu `lapisid_npt_regions_build` dengan PAT launch. Hasilnya 17 region, sama dengan region yang diharapkan test §19, dan 26 tabel menurut `lapisid_npt_space_required_tables`.
- Zona yang dibangun dari capture launch sama dengan zona fixture memory map: TOP_MEM D0000000h dan TOP_MEM2 17 GiB.
- Range B ledger pindah dari 64 GiB ke 8 GiB, ke deskriptor Reserved fixture, karena range ledger di luar zona DRAM ditolak (K8). Ledger dan pool mendapat 28 halaman tabel. Dua sisanya untuk varian yang memetakan lebih banyak.
- Kapasitas array tabel NPT test naik dari 24 ke 32 (`NPT_TEST_POOL_CAPACITY`). Test NPT lain tetap memakai 24 tabel.
- Varian 1–4, yang ditolak `regions_check`, dipetakan ulang ke daftar baru. Varian 5–8 lolos `regions_check` tetapi ditolak `sources_check`: RAM tanpa izin eksekusi, firmware data di bawah TOP_MEM dihilangkan, halaman TIS dipetakan, dan 256 MiB MMIO dari TOP_MEM2 dipetakan. Varian 9 mengklasifikasikan memory map dengan halaman I/O APIC sebagai potongan perangkat.

### 20.5 Bukti

- **Test.** `REQUIRE` naik dari 3194 ke 3249. Yang diuji:
  - positif: launch dengan memory map fixture; dengan `device_cuts` NULL dan jumlah 0; space varian 9 dengan potongan I/O APIC di bukti; dan jalur SME (lebar efektif 43);
  - NULL: `descriptors` (juga dengan jumlah 0), dan `device_cuts` dengan jumlah 1, untuk grup VMX (sebelum grup) dan grup SVM;
  - region: varian 5–8, dengan alasan `REGIONS_MISMATCH` dan indeksnya dipaku lewat pemanggilan langsung; space varian 9 tanpa potongan di bukti, dan space fixture dengan potongan di bukti;
  - bukti memory map: sembilan perubahan, dari deskriptor yang dijadikan UnusableMemory sampai 17 potongan, masing-masing dengan alasan dan indeks klasifikasinya;
  - zona: empat penolakan per LP (TOP_MEM tidak seragam, IORR valid, TOP_MEM di atas 4 GiB, MtrrVarDramEn mati) dan dua zona yang diterima tetapi tidak cocok dengan memory map (TOP_MEM E0000000h dan FF000000h);
  - urutan: tujuh pasangan, yaitu peta sebelum zona, daftar firmware sebelum zona, zona sebelum PAT dan sebelum memory map, PAT sebelum memory map, serta memory map sebelum x2APIC dan sebelum VMCB. Ditambah jumlah yang ditolak pemeriksaan memory map (tanpa deskriptor, satu deskriptor terlalu banyak, satu potongan terlalu banyak), masing-masing sesudah penolakan region check dan sesudah penolakan zona, sehingga jumlah itu terbukti tidak ditolak di langkah 2.
- **Stack**, -O1 x86-64:
  - frame `check_launch` 2416 byte (GCC 13.2) dan 2376 (Clang 16, juga target MSVC), naik 80 byte;
  - rantai terdalam tetap lewat `lapisid_mtrr_map_build`, 5896 byte;
  - lewat `lapisid_npt_sources_check` 3688 (GCC), 3400 (Clang) dan 3416 (MSVC); lewat `lapisid_memory_zones_build` 2552 dan 2512;
  - tidak ada frame yang mencapai 4 KiB. Alatnya `lapisid-work/round17/stack/measure.sh`.
- **Review.** Tiga sudut pandang (kode dan kontrak, kecukupan test, desain), masing-masing dengan verifikator adversarial. Hasilnya sembilan temuan, semuanya terkonfirmasi, tanpa cacat kode:
  - dua celah test, keduanya direproduksi lewat mutan yang bertahan pada test lama. `descriptors` NULL hanya diuji dengan jumlah 24 (T1), dan tidak ada test yang memaku bahwa jumlah memory map dan potongan ditolak di langkah 10, bukan di langkah 2 (T2). Keduanya ditutup dengan test di atas;
  - `check_launch` belum dapat menolak platform dengan tabel TPM2 (E4) atau IVRS, dan kontraknya tidak menyebutnya (C2, D1). Kini kontrak `vmcb.h` langkah 10 menyatakannya, dan penolakannya menjadi potongan berikutnya (§20.6);
  - teks: angka stack target MSVC (C1), rujukan langkah di `npt_sources.h` (C4), `npt_regions.h` yang masih menyebut range sumber sebagai keputusan platform layer (D2), serta §13.6, §15.4, §15.5 dan §17 yang masih menyatakan keadaan sebelum §20 (C3, D3).
- **Uji mutasi** (`lapisid-work/round17/mutation/run24-binding-*` dan `run24b-binding-*`). Ada 27 mutan pada baris pengikatan di `vmcb.c`: 22 sebelum review dan 5 dari review. Prediksi setiap kelompok ditulis sebelum run-nya.
  - Hasil Clang 16 dan GCC 13 sama: 26 mati oleh `REQUIRE` yang gagal, tanpa timeout atau crash.
  - Satu bertahan, yaitu B21 (status zona dipaksa `AUDIT_REQUIRED`). Mutan ini sudah diprediksi ekuivalen, karena pada langkah 9 `lapisid_memory_zones_build` hanya bisa mengembalikan `OK` atau `AUDIT_REQUIRED`.
  - Kelima mutan review (B23–B27) bertahan pada test sebelum review di kedua compiler, dan mati pada test baru. Jadi kedua celah T1 dan T2 nyata dan sudah ditutup.
  - Dua mutan mati di kasus yang lebih awal daripada kasus yang diprediksi: B05 di kasus `device_cuts` NULL dengan jumlah 0, dan B18 di kasus xAPIC. Dengan test baru, B17 mati di pasangan jumlah varian 1, lebih awal daripada di loop urutan.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 20.6 Yang belum

- **Platform layer** yang mengisi bukti dari firmware: `GetMemoryMap`, RDMSR TOP_MEM/TOP_MEM2/IORR per LP, serta potongan perangkat dari TPM2, _CRS dan IVRS.
- **Penolakan TPM2 dan IVRS.** Selesai di §21.
- **HIGH_MMIO, CONFIG dan PORT_ALIAS** (§19.5). Sampai ketiganya ada, launch menolak deskriptor MMIO di atas TOP_MEM2 di luar lubang HyperTransport, dan LOW_MMIO hanya READ.
- **Test memakai dua LP**, seperti §19.9.

## 21. Langkah 4 (desain B) — snapshot ACPI dan penolakan TPM/IOMMU di launch (`src/firmware/acpi/acpi_tables.{h,c}`, `src/firmware/acpi/madt.{h,c}`, `src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-17: **host-side saja.** Bagian ini menutup butir "Penolakan TPM2 dan IVRS" di §20.6. Tidak ada pembacaan tabel ACPI firmware, RDMSR, atau NPT yang dipublikasikan. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat di §21.4. Tidak ada yang memerlukan tindakan pemilik sekarang.

### 21.1 Celah yang ditutup

Sebelumnya `check_launch` tidak melihat tabel ACPI selain daftar prosesor MADT, dan daftar itu pun tidak terikat ke byte tabel mana pun. Kontrak `vmcb.h` langkah 10 menyerahkan penolakan TPM2 dan IVRS kepada pemanggil (§20.6). Akibatnya:

- platform dengan TPM (E4: fTPM tetap menyala, belum ada handler TPM) atau dengan IOMMU yang tidak dimediasi dapat lolos launch bila pemanggil lupa menolaknya;
- daftar MADT yang dinilai `lapisid_svm_firmware_lp_match` dapat berbeda dari MADT yang kelak dibaca Windows, tanpa ada pemeriksaan yang melihatnya (§11.5 "Asal tabel").

Sekarang `check_launch` sendiri yang menolak:

- snapshot ACPI yang tidak membentuk satu himpunan tabel berakar RSDP dan XSDT, dengan checksum yang benar dan tepat satu MADT;
- daftar prosesor MADT di bukti yang tidak sama persis dengan struktur prosesor MADT di snapshot itu;
- platform yang snapshot-nya menamai tabel antarmuka TPM atau deskripsi IOMMU.

### 21.2 Bukti dan API

- **Bukti** (`lapisid_svm_launch_evidence`, kini 80 byte tanpa padding) mendapat pointer `acpi` ke `lapisid_acpi_snapshot`: salinan RSDP (`rsdp`, `rsdp_length`) dan array `lapisid_acpi_table` (`tables`, `table_count`). Record 0 adalah XSDT. Record j adalah tabel yang dinamai entri XSDT bukan-nol ke-j. Setiap record membawa byte salinan, alamat fisik asal salinan, panjang salinan, dan satu word reserved yang harus 0.
- **`lapisid_acpi_snapshot_check`** (`acpi_tables.{h,c}`, modul baru bergaya `madt.c`) memeriksa snapshot dan, bila `OK`, mengembalikan inventaris `{madt, tpm, iommu}`: indeks MADT, indeks tabel TPM pertama dan indeks deskripsi IOMMU pertama, atau `LAPISID_ACPI_INDEX_NONE`. Laporan opsionalnya memuat alasan (17 nilai) dan indeks tabel.
- **`lapisid_madt_check`** (`madt.{h,c}`) membuktikan bahwa daftar prosesor bukti sama persis dengan struktur tipe 00h dan 09h MADT itu, berurutan, per field (tipe, ID, flags). Fungsi ini berjalan tanpa buffer: ia memakai langkah 2 dan 3 yang sama dengan `lapisid_madt_parse` (header dan struktur, kapasitas `LAPISID_MADT_PROCESSOR_MAX`), lalu membandingkan sambil berjalan. Alasan baru: `LAPISID_MADT_PROCESSORS_MISMATCH` (11, `AUDIT_REQUIRED`). `lapisid_madt_parse` kini memakai fungsi langkah 2 yang sama (`check_table`), tanpa perubahan perilaku.
- **Sumber layout:** ACPICA a918446f (`actbl.h`, `acconfig.h`, `tbutils.c`, `utascii.c`, `actbl1-3.h`), AMD 48882 rev 3.10 §5.2, dan TCG ACPI 1.4 rev 15. Spesifikasi ACPI dan UEFI sendiri tidak dapat dibaca (HTTP 403), jadi layout diambil dari ACPICA dan EDK2, seperti `madt.h`.

### 21.3 Urutan

`lapisid_acpi_snapshot_check`, kegagalan pertama menang:

1. laporan yang tumpang tindih dengan input mana pun atau dengan inventaris: `INVALID_ARGUMENT`, tanpa tulisan;
2. argumen: snapshot, `rsdp`, `tables` atau inventaris NULL; `table_count` 0 atau di atas 257; inventaris yang tumpang tindih dengan input; lalu record tanpa byte atau dengan reserved bukan nol, dengan indeksnya (`INVALID_ARGUMENT`);
3. RSDP: `rsdp_length` di bawah 20; signature "RSD PTR "; checksum 20 byte; Revision 0 (ACPI 1.0, `UNSUPPORTED`) atau selain 2; `rsdp_length` dan Length tepat 36; checksum 36 byte; Reserved 33–35 nol; XsdtAddress bukan nol dan sama dengan alamat record 0;
4. XSDT: panjang record minimal 36; signature "XSDT"; Length sama dengan panjang record dan checksum benar; minimal satu entri utuh; paling banyak 256 entri, termasuk entri nol (`UNSUPPORTED`); jumlah entri bukan nol sama dengan `table_count − 1`;
5. setiap entri bukan nol, berurutan: alamatnya alamat record-nya; panjang minimal 36; signature "FACS" atau "S3PT" ditolak (`TABLE_SIGNATURE`, J16); Length dan checksum; signature valid menurut `AcpiUtValidNameChar`; "APIC" kedua ditolak (`MADT_REPEATED`);
6. tidak ada "APIC": `MADT_MISSING`.

Semua penolakan selain yang disebut berstatus `AUDIT_REQUIRED`. Inventaris hanya ditulis bila `OK`.

Di `check_launch`, nomor langkah tidak berubah (§20.2):

- **Langkah 2** juga menolak `acpi`, `acpi->rsdp` atau `acpi->tables` yang NULL (`INVALID_ARGUMENT`). Jumlah di snapshot dinilai pemeriksaan yang membacanya, bukan langkah 2 (seperti T2 di §20.5).
- **Langkah 8** kini diawali `lapisid_acpi_snapshot_check`, lalu `lapisid_madt_check` atas MADT yang ditemukan inventaris, baru kemudian `lapisid_svm_firmware_lp_match`. Kedua pemeriksaan ACPI dicatat terhadap `LAPISID_LP_INDEX_UNKNOWN`, karena menilai platform.
- **Langkah 10** diakhiri, sesudah `lapisid_npt_sources_check`, dengan penolakan platform yang inventarisnya memuat tabel TPM atau deskripsi IOMMU (`UNSUPPORTED`, LP tidak dikenal).

### 21.4 Keputusan delegasi (J1–J16)

Rancangan dipilih lewat panel tiga desain independen dan penilai (skor 8,4 untuk desain record-ready, dengan cangkokan dari desain minimal dan rule-complete). Prefiks J dipakai karena M sudah dipakai untuk mutan (§9, §11) dan untuk temuan docs/08.

| ID | Keputusan | Alasan |
|---|---|---|
| J1 | Bukti membawa snapshot ACPI mentah (RSDP, XSDT, setiap tabel yang dinamainya, dengan alamat asal), dan kode yang diuji host memvalidasinya | Penolakan hanya membaca byte yang dilindungi checksum dan terikat ke XSDT dan RSDP. Daftar signature yang dibuat platform layer tidak terikat ke apa pun. Catatan platform, handler TPM dan tahap IOMMU kelak butuh byte yang sama |
| J2 | Snapshot dan `madt_check` membuka langkah 8; penolakan perangkat menutup langkah 10; tanpa penomoran ulang | Pemeriksaan integritas mendahului konsumen pertama daftar MADT (L1). Penolakan konfigurasi datang sesudah semua pemeriksaan integritas (L2). Rujukan "langkah 10" dan "langkah 11" tetap berlaku |
| J3 | Penolakan perangkat `UNSUPPORTED` di LP tidak dikenal; R13 "Perangkat" diubah agar menyebut status itu | Konvensi kode: konfigurasi well-formed yang tidak ditangani LapisID (wakeup mailbox, MP disabled, Online Capable, xAPIC) adalah `UNSUPPORTED`. `AUDIT_REQUIRED` untuk bukti yang bertentangan |
| J4 | Tolak setiap TPM2, TCPA, IVRS, DMAR, IORT, RIMT, IOVT dan VIOT; IVRS belum di-parse | TCPA juga antarmuka TPM (docs/02 §6). Menurut 48882 §5.2 setiap IVRS yang well-formed mendeskripsikan minimal satu IOMMU. Deskripsi lain mendeskripsikan unit DMA remapping yang juga tidak dapat dimediasi |
| J5 | Entri XSDT nol dilewati; entri bukan nol ke-j mengikat record j; kapasitas 256 menghitung semua entri | ACPICA melewati entri NULL. Kapasitas membatasi kedua loop |
| J6 | Hanya RSDP Revision 2 dengan Length 36; Revision 0 `UNSUPPORTED`, lainnya `AUDIT_REQUIRED` | Fail-closed untuk revisi yang tidak dikenal. LapisID hanya membaca XSDT, yang juga dipilih Windows |
| J7 | Checksum wajib untuk RSDP, XSDT dan setiap tabel | Checksum satu-satunya pelindung byte signature yang dibaca penolakan terhadap salinan yang salah baca. ACPICA hanya memberi peringatan; itu dicatat sebagai risiko liveness |
| J8 | Aturan bentuk nama `AcpiUtValidNameChar` untuk setiap tabel | Menurunkan peluang header salah baca lolos tanpa terklasifikasi |
| J9 | Tepat satu "APIC" | MADT ganda membuat pengikatan prosesor ambigu. Tabel perangkat tidak butuh aturan keunikan karena keberadaannya saja sudah ditolak |
| J10 | `lapisid_madt_check` mengikat daftar ke MADT snapshot secara streaming | Hitung ulang, bukan percaya (L1). Buffer `LAPISID_MADT_PROCESSOR_MAX` entri akan butuh frame 96 KiB |
| J11 | Inventaris `{madt, tpm, iommu}`, indeks pertama tiap kelas | Bentuk terkecil yang dibutuhkan keputusan, dan indeksnya dapat diperoleh lewat run ulang (L5) |
| J12 | Aturan (g) ditunda ke potongan catatan platform, di langkah 11 sesudah pemeriksaan mode x2APIC. Aturan (h) dianggap selesai | (g) sekarang akan menyisakan nol konfigurasi yang dapat diluncurkan, atau jalan keluar tanpa autentikasi. (h): APIC_BASE ada di capture MTRR (langkah 9), tipe entri MADT di byte MADT snapshot (langkah 8), keberadaan IVRS di inventaris |
| J13 | Kewajiban platform layer: RSDP dari entri `EFI_ACPI_20_TABLE_GUID`; salin RSDP dan setiap tabel yang dinamai XSDT dalam satu snapshot, selambat mungkin, ke memori milik LapisID; `madt_processors` dari salinan MADT yang sama | Langkah 8 harus membaca satu himpunan yang beku. Pointer ke memori ACPI firmware dapat berubah oleh callback boot services |
| J14 | Laporan tidak diteruskan; `check_launch` memberi NULL ke kedua pemeriksaan ACPI | L5: catatan grup hanya memuat LP dan status |
| J15 | Keputusan ini dicatat sebagai J1–J16 | Menghindari ambiguitas dengan nomor mutan |
| J16 | FACS dan S3PT yang dinamai XSDT ditolak berdasarkan signature, sesudah pemeriksaan panjang minimal dan sebelum Length dan checksum (`TABLE_SIGNATURE`). Diputuskan sesudah review (§21.7) | Keduanya tabel tanpa checksum: ACPICA memeriksanya tanpa checksum (`utcksum.c` `AcpiUtVerifyChecksum`), dan XSDT tidak menamai keduanya (FADT menamai FACS, FPDT menamai S3PT). Sebelumnya hasilnya bergantung pada jumlah byte salinan: ditolak `TABLE_CHECKSUM`, atau lolos sebagai tabel tanpa kelas bila jumlahnya kebetulan 0 (temuan F2/DG5). Menolak lebih dulu membuat hasilnya deterministik dan tetap fail-closed. Tabel tanpa checksum lain masih bergantung pada jumlah byte-nya, dan kontrak menyebutnya |

Satu penyimpangan dari rancangan penilai, diputuskan saat implementasi: pemeriksaan tumpang tindih menghitung array record dalam `table_count` entri utuh, juga di atas batas 257 (konvensi `madt.c`). Hanya penelusuran byte tabel yang dibatasi ke 257 record pertama, yaitu record yang dibaca pemeriksaan. Jadi laporan di record ke-258 dari hitungan yang terlalu besar ditolak tanpa tulisan, bukan ditulis.

### 21.5 Yang dibuktikan dan yang tidak

`OK` dari `check_launch` kini juga berarti:

- salinan ACPI di bukti membentuk satu himpunan berakar RSDP Revision 2 dan XSDT, dengan checksum benar, nama tabel valid, tanpa FACS atau S3PT, dan tepat satu MADT;
- daftar prosesor yang dinilai pencocokan daftar firmware sama persis dengan struktur prosesor MADT itu;
- snapshot tidak menamai TPM2, TCPA, IVRS, DMAR, IORT, RIMT, IOVT atau VIOT.

Yang tidak dibuktikan:

- **Asal salinan.** Tidak dibuktikan bahwa salinan sama dengan memori firmware atau dengan tabel yang kelak dilihat Windows. Tabel yang dipasang sesudah snapshot (misalnya saat ExitBootServices), SSDT yang dimuat AML, tabel yang hanya ada di RSDT, dan perangkat yang hanya dideskripsikan di namespace (misalnya TPM MSFT0101) tidak dinilai. Pengikatan jumlah, alamat, checksum dan nama mengurangi risiko ini, tetapi tidak menghapusnya. Sejak §24 XSDT juga harus menamai persis signature catatan platform bertanda tangan. Itu mengikat daftar tabel ke deskripsi pemilik, bukan salinan ke memori firmware.
- **Denylist dan namespace.** Penolakan hanya melihat signature tabel yang dinamai XSDT. Tidak terlihat: TPM atau IOMMU yang hanya dideskripsikan namespace ACPI (DSDT atau SSDT, misalnya MSFT0101 atau PNP0C31), yang memakai signature yang tidak didefinisikan ACPICA a918446f, atau yang tabelnya dipasang sesudah snapshot. Kontrak `acpi_tables.h` dan `vmcb.h` langkah 10 kini menyebutnya (temuan DG3). Sejak §24 tabel dengan signature baru ditolak di langkah 8 (`AUDIT_REQUIRED`) kecuali catatan bertanda tangan menamainya, dan alat hanya menandatangani signature di luar ACPICA a918446f bila penanda tangan menyebutnya dengan `--accept-unknown-signature` (§24.4).
- **Isi IVRS dan TPM2.** Tidak di-parse. Setiap kehadiran ditolak.
- **Aturan (g).** Diterapkan sejak §24 (Q8). Kasus fixture di `test_vmcb_check_launch_acpi` (x2APIC di kedua LP, tanpa deskripsi IOMMU) kini `AUDIT_REQUIRED` untuk LP tidak dikenal bila catatan tidak memuat validasi untuk kedua LP, dan `OK` dengan validasi itu (Q19). Guest yang keluar dari x2APIC kelak dihentikan aturan APIC_BASE runtime; runtime itu belum ada.

### 21.6 Kewajiban platform layer

- Ambil RSDP dari entri `EFI_ACPI_20_TABLE_GUID` (8868e871-e4f1-11d3-bc22-0080c73c8881) di configuration table UEFI, bukan dari entri ACPI 1.0.
- Salin RSDP, XSDT dan setiap tabel yang dinamai entri XSDT bukan nol, sekali dan selambat mungkin (R1), ke memori milik LapisID. Catat alamat fisik asal setiap salinan.
- Parse `madt_processors` dari salinan MADT yang sama dengan `lapisid_madt_parse`.
- Jangan mengubah salinan sampai `check_launch` selesai. Apakah salinan disimpan lebih lama, misalnya untuk handler TPM atau tahap IOMMU, belum diputuskan (§21.8).

### 21.7 Bukti

- **Test.** `REQUIRE` naik dari 3249 ke 3498. Yang diuji:
  - `lapisid_acpi_snapshot_check`: fixture tujuh record (`acpi_test_inputs`) yang dibangun byte demi byte dari layout ACPICA, dengan nama OEM dan creator sintetis. Mencakup entri nol di awal, tengah, akhir dan seluruhnya; 256 entri `OK` dan 257 `UNSUPPORTED`; jumlah record kurang dan lebih; setiap argumen NULL dan setiap record cacat; RSDP (panjang, Revision 0, 1, 3 dan FFh, Length 35, 37, 124h dan 01000024h, setiap byte signature, checksum terpisah, Reserved, XsdtAddress 0 dan bit 0, 32, 63); XSDT (panjang, signature, Length, termasuk Length yang hanya berbeda di byte 5, 6 atau 7, checksum byte terakhir, 36, 43 dan 48 byte); setiap tabel (alamat, panjang, Length, juga di byte tinggi saja, checksum, urutan di dalam tabel dan antar tabel); karakter nama di setiap posisi, termasuk batas setiap rentang dan '!' hanya di posisi 3; "APIC" kedua, tidak ada, pertama dan terakhir; kedelapan signature perangkat di awal dan akhir, dua dari satu kelas, dua kelas sekaligus, near-miss dan signature lain; serta tumpang tindih laporan dan inventaris dengan setiap input, di kedua ujungnya, dan batas penelusuran byte tabel pada hitungan UINT32_MAX (laporan di byte record 256 ditolak tanpa tulisan, di byte record 257 tidak dibaca). Sesudah review juga: lebar 8 byte setiap alamat (entri di 2_0000_0000h dengan dword rendah nol dan di 7FF0_5000h dengan dword tinggi nol, bit 40 dan 63 di byte RSDP dan XSDT sendiri, bukan hanya di record); FACS dan S3PT dengan checksum benar dan rusak, dengan panjang record yang bukan Length-nya, 35 byte, dan near-miss satu byte di setiap posisi; tabel 36 byte yang hanya header (lolos) dan XSDT 36 byte (sampai ke signature); serta urutan yang statusnya sama: record cacat berindeks terendah, Reserved sebelum XsdtAddress, checksum XSDT sebelum entri sebagian, kapasitas sebelum hitungan yang juga salah, dan `rsdp_length` 20 yang tidak membaca byte 20 ke atas;
  - `lapisid_madt_check`: setiap field setiap entri, satu entri kurang (dengan slot berikutnya benar) dan lebih, urutan tertukar, wakeup dan checksum sebelum daftar, tanpa prosesor, hitungan `LAPISID_MADT_PROCESSOR_MAX` dan satu lebih, NULL, dan tumpang tindih laporan. Selain itu setiap tabel yang ditolak test parser juga ditolak `madt_check` dengan cara yang sama, dan setiap daftar yang diberikan parse `OK` diterima, serta ditolak bila satu entri kurang atau lebih;
  - launch: fixture snapshot (FACP, MADT dari daftar bukti, HPET); tiga lubang NULL baru (`acpi`, `rsdp`, `tables`), masing-masing untuk grup VMX dan SVM; enam penolakan snapshot; hitungan 0 dengan grup VMX (bukan langkah 2); urutan pemeriksaan capability (langkah 7) sebelum snapshot (revisi SVM berbeda dengan RSDP ACPI 1.0: `AUDIT_REQUIRED`, bukan `UNSUPPORTED`); empat penolakan pengikatan, termasuk struktur tipe 9 di daftar di tempat tipe 0 di MADT dan struktur prosesor absen yang hanya ada di MADT, keduanya lolos pencocokan daftar firmware sendiri; MADT yang dinamai pertama; delapan tabel perangkat dan satu SSDT; enam pasangan urutan; varian space 1–8 dengan TPM2; serta xAPIC dengan TPM2 (urutan keduanya tidak teramati). Kasus daftar firmware 4–6 kini membangun ulang MADT snapshot dari daftar yang diubah.
- **Stack**, -O1 x86-64:
  - frame `check_launch` 2432 byte (GCC 13.2) dan 2392 (Clang 16, juga target MSVC), naik 16 byte;
  - rantai terdalam lewat `lapisid_mtrr_map_build`, 5912 byte;
  - lewat `lapisid_npt_sources_check` 3704 (GCC), 3416 (Clang) dan 3432 (MSVC);
  - lewat `lapisid_acpi_snapshot_check` 2680, 2536 dan 2536; lewat `lapisid_madt_check` 2728, 2576 dan 2576;
  - tidak ada frame yang mencapai 4 KiB.
- **Review.** Workflow empat dimensi: modul ACPI, `madt_check` dan launch, kecukupan test, dan celah desain. Setiap dimensi diverifikasi secara adversarial. Hasilnya 24 temuan: 22 terkonfirmasi dan 2 dibantah.
  - Yang dibantah: kata "not read" di kontrak `acpi_tables.h` (modul ACPI F1), yang mengikuti konvensi `madt.h` untuk field header yang dijumlahkan checksum tetapi tidak ditafsirkan; dan DG6, komentar "recomputed rather than trusted" di `vmcb.c`, yang dimaknai `vmcb.h` dengan benar.
  - Tidak ada temuan yang membuat penolakan TPM/IOMMU dapat dilewati pada input yang sesuai kontrak. Fuzzing diferensial seorang reviewer terhadap model independen yang ditulis dari teks `acpi_tables.h` (sekitar 4,8 juta kasus, 12 seed, GCC -O1 dan Clang -O2) tidak menemukan satu pun selisih status, alasan, indeks, inventaris, atau imutabilitas input.
  - Diperbaiki di kode: F2/DG5. Hasil untuk FACS bergantung pada jumlah byte salinan, jadi sekarang ditolak lebih dulu (J16).
  - Diperbaiki di test:
    - ML-T1/F7: urutan langkah 7 (`capability_equal`) terhadap snapshot tidak teramati. Mutan O1/O1b bertahan di kedua compiler.
    - Test F1: lebar 8 byte setiap alamat. Delapan mutan bertahan.
    - Test F8: kasus 0 loop pengikatan tidak dapat mengamati `madt_check`, karena pencocokan daftar firmware sudah menolak bit 31 flags lebih dulu. Probe dengan `madt_check` dihapus dan loop dipotong ke kasus 0: stage lolos sampai pasangan urutan berikutnya, tree mati di kasus 0.
    - Test F2, F4, F6 dan F10 (tiga urutan yang statusnya sama).
    - F3 dan F5 sudah ditutup test run 25b.
  - Diperbaiki di dokumen:
    - §21 ditulis (ML-D1/DG2) dan R13 diperbarui (ML-D2/DG1);
    - komentar `npt_sources.h` (ML-C1);
    - §15.2, §19.5, §19.6, §20.6, CHECKPOINT dan PROGRESS (ML-D3);
    - komentar aturan (g) di test (ML-D4/F9/DG4);
    - titik buta namespace di kontrak (DG3).
- **Uji mutasi** (`lapisid-work/round17/mutation/run25-slicec-*`, `run25b-slicec-*` dan `run26-slicec-*`; prediksi setiap run ditulis sebelum run-nya; analisis di `run25-slicec-analysis.txt`):
  - Run 25, 107 mutan atas `acpi_tables.c` (A), `madt.c` (D) dan `vmcb.c` (C): verdict Clang 16.0.6 dan GCC 13.2.0 identik. 102 mati, 100 di antaranya oleh `REQUIRE` dan 2 oleh crash dereferensi NULL yang diprediksi (D13, C01), tanpa timeout. Kelima yang bertahan persis yang diprediksi: A29, A29b dan A51 (celah test) serta C11 dan C22 (ekuivalen).
  - Satu mutan urutan, C21 (penolakan perangkat sesudah loop per-LP), ternyata cacat bentuk karena kesalahan alat: bloknya masuk ke dalam `if` terakhir loop, sehingga setiap launch ditolak di LP 0. Verdict run 25-nya tidak dihitung. C21 dibangun ulang dan mati di kasus yang diprediksi di kedua compiler.
  - Run 25b: dua mutan baru untuk batas penelusuran byte, A51b (256 record) dan A51c (258), bertahan pada test sebelum penutupan di kedua compiler. Jadi ada lima celah nyata. Test penutupnya (Length yang hanya berbeda di byte 5, 6 atau 7, dan hitungan UINT32_MAX dengan laporan di byte record 256 dan 257) mematikan kelimanya di kedua compiler, di kasus yang diprediksi.
  - Mutan yang mati di kasus lebih awal daripada yang diprediksi, lewat jalur yang sama: A30a (fixture sendiri memuat "APIC" dan "ASF!"), A28 (kasus XSDT berjalan sebelum kasus tabel), serta D06, D07, D09 dan D15 (pemeriksaan silang `madt_parses_in` berjalan sebelum `test_madt_check`).
  - Run 26 (review): 27 mutan baru. R01–R16 adalah mutan para reviewer yang dipindahkan ke alat ini, R20–R30 untuk aturan FACS/S3PT.
    - Pada test lama, R01–R16 bertahan di Clang dan GCC, sesuai prediksi.
    - Pada test baru, seluruh 136 mutan dijalankan: verdict kedua compiler identik, 134 mati, dan hanya C11 dan C22 yang tersisa.
    - Setiap mutan R mati di baris yang diprediksi, kecuali R25 (perbandingan tiga byte). R25 sudah mati di pass pertama fixture, karena tabel "FACP" (FADT) fixture berbagi "FAC" dengan "FACS". Mekanismenya sama dengan yang diprediksi (tabrakan prefiks), hanya kasusnya lebih awal.
    - Probe F8 dijalankan terpisah karena mengubah dua file (§21.7 Review).
  - Yang tersisa hanya C11 dan C22. C11 ekuivalen karena `madt_check` hanya membaca Length byte, Length sama dengan panjang record sesudah pemeriksaan snapshot, dan launch tidak memberi laporan. C22 ekuivalen karena kedua penolakan berstatus `UNSUPPORTED` di LP tidak dikenal.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 21.8 Yang belum

- **Platform layer** yang mengambil RSDP, menyalin tabel dan mengisi bukti (§21.6).
- **Catatan platform dan aturan (g)** (§16.7 langkah 4): pencocokan signature XSDT persis dan atestasi (g) selesai host-side di §24. Identitas firmware dan bagian catatan lainnya menunggu (§24.9).
- **Handler TPM** (E4) dan **tahap IOMMU** (§16.5). Tahap IOMMU tidak boleh melonggarkan penolakan IOMMU sebelum setiap perbandingan Q18 ada (§24.3).
- **Pertanyaan terbuka**, tidak memblokir pekerjaan host-side:
  - apakah firmware lab tetap menerbitkan IVRS saat IOMMU dimatikan;
  - apakah XSDT lab lolos aturan ketat ini (Revision 2 dan Length 36, setiap checksum, nama valid, tanpa FACS di XSDT, paling banyak 256 entri). Hanya run koleksi pemilik (§16.6 butir 2) yang dapat menjawabnya sebelum dry run pertama;
  - bila entri GUID ACPI 1.0 dan 2.0 menunjuk RSDP berbeda, apakah platform layer juga harus menolak;
  - apakah RSDP Revision di atas 2 tetap `AUDIT_REQUIRED` atau diterima seperti ACPICA;
  - berapa lama salinan disimpan dan di tipe memori apa;
  - apa persisnya yang diikat atestasi (g) (dijawab §24.3 Q9);
  - apakah BDS vendor lab memberi sinyal ReadyToBoot sebelum memuat boot option, seperti EDK2. Jawabannya membatasi seberapa lambat snapshot dapat diambil.

## 22. Langkah 5 (persiapan) — allowlist EVENTINJ #GP(0) dan #DB di `check_control` (`src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-17: **host-side saja.** Potongan ini menutup ketergantungan "`check_control` harus menerima encoding EVENTINJ #GP(0)" dari handler bayangan MTRR (§16, langkah 6 di §16.7) dan relaksasi yang dicatat §8.6. Handler exit MSR dan IOIO, dispatcher exit dan jalur fatal runtime belum ada, dan tidak ada VMRUN. Keputusannya didelegasikan pemilik (§14.1) dan dicatat di §22.3. Tidak ada yang memerlukan tindakan pemilik.

### 22.1 Celah yang ditutup

`lapisid_vmcb_check_control` menolak setiap EVENTINJ yang bukan nol, karena encoder injeksi belum ada. Padahal:

- §8.6 dan §16 (D3) menuntut handler MSR dapat menaikkan `#GP(0)`, dan dapat menyelesaikan emulasi dengan trap single-step `#DB` bila RFLAGS.TF guest 1;
- `check_control` dijalankan sebelum setiap VMRUN (§8.5).

Tanpa relaksasi, handler bayangan MTRR tidak dapat dibangun di atas pemeriksaan ini.

### 22.2 Yang diubah

- **`vmcb.h`** mendapat dua konstanta dari Figure 15-5 dan Table 15-11 (APM 3.46 §15.20):
  - `LAPISID_SVM_EVENTINJ_GP0` = `0000_0000_8000_0B0Dh`: vector 0Dh, TYPE 3 (exception), EV dan V, error code 0;
  - `LAPISID_SVM_EVENTINJ_DB` = `0000_0000_8000_0301h`: vector 01h, TYPE 3 dan V.
- **`lapisid_vmcb_check_control`** menerima EVENTINJ 0, atau tepat salah satu dari kedua nilai itu. Sejak §22.6, `#GP(0)` diterima dalam encoding untuk CR0.PE guest: nilai di atas bila CR0.PE 1, dan `LAPISID_SVM_EVENTINJ_GP0_REAL_MODE` (`0000_0000_8000_030Dh`, tanpa EV) bila 0.
  - Nilai lain tetap `AUDIT_REQUIRED`: vector, TYPE, EV, error code atau bit reserved yang lain, NMI dan interrupt eksternal, termasuk event EXITINTINFO yang hendak diinjeksi ulang runtime.
  - Yang diperiksa encoding-nya, bukan apakah runtime memilih injeksi yang benar. `#GP(0)` membutuhkan RIP yang tetap di instruksi, dan `#DB` membutuhkan DR6 dan RFLAGS yang sesuai. Keduanya field state-save yang tidak diperiksa fungsi ini, sama seperti TLB_CONTROL dan interrupt shadow.
- **`lapisid_vmcb_check_launch` langkah 12** kini mewajibkan EVENTINJ 0 di setiap LP. Belum ada instruksi guest yang berjalan, jadi belum ada emulasi yang dapat menaikkan sesuatu. Sebelumnya hal ini hanya tersirat dari `check_control`.
- **Catatan NMI di `vmcb.h`** disesuaikan: injeksi NMI tetap ditolak, dan rute NMI tetap self-IPI.
- **Catatan stack di `vmcb.h`** diperbarui (§22.4).

### 22.3 Keputusan delegasi (N1–N4)

Prefiks N dipakai karena D, E, J, K dan M sudah dipakai.

| ID | Keputusan | Alasan |
|---|---|---|
| N1 | Allowlist berupa persis dua nilai 64-bit, bukan aturan per field (misalnya "TYPE 3 dengan vector apa pun") | §8.6 hanya membutuhkan dua encoding. Setiap encoding tambahan memperluas apa yang dapat dikirim runtime ke guest tanpa pemeriksaan. Encoding lain, misalnya reinjeksi #AC bila intercept #AC (§7) kelak ada, ditambahkan saat dibutuhkan beserta test-nya. #DB yang dipantulkan berbagi encoding dengan trap single-step, jadi untuk #DB allowlist tidak menuntut perubahan baru (§22.6) |
| N2 | NMI dan interrupt eksternal tetap ditolak | NMI yang diinjeksi tidak memblokir NMI berikutnya (§15.20). Rute NMI yang dipilih adalah self-IPI (catatan NMI `vmcb.h`) |
| N3 | Launch mewajibkan EVENTINJ 0 | VMRUN pertama menjalankan instruksi guest pertama, jadi injeksi sebelum itu tidak punya instruksi asal. Ini sejalan dengan TLB_CONTROL yang dipaku ke flush pertama |
| N4 | Test lama "`#GP(0)` ditolak sampai encoder injeksi ada" diganti | Test itu menguji kontrak lama, dan hanya test itu yang gagal terhadap kode baru (§22.4). Penggantinya menolak setiap perubahan satu bit dari nilai yang diterima, dan sejak §22.6 juga setiap nilai bit 11:0 lain, jadi tidak melemahkan negative test. Test hingga tidak dapat memaku himpunan 64-bit secara persis (§22.6) |

### 22.4 Bukti

- **Test.** `REQUIRE` naik dari 3498 ke 3506.
  - `test_vmcb_control_check`:
    - kedua nilai lolos;
    - setiap perubahan satu bit dari keduanya (64 bit masing-masing) ditolak;
    - NMI (TYPE 2), interrupt eksternal (vector 20h), vector 0Dh dengan EV sebagai TYPE 4, dan `#UD` ditolak;
    - kedua konstanta dipaku;
    - sweep satu bit seluruh halaman tetap berlaku, jadi setiap EVENTINJ satu bit dari 0 ditolak.
  - `test_vmcb_check_launch`: `#GP(0)` di LP 1 dan `#DB` di LP 0 masing-masing lolos `check_control`, tetapi ditolak launch di LP itu, dengan rollback seluruh LP.
- **Test lama terhadap kode baru** gagal, dan hanya di kasus `#GP(0)` lama (baris 5869 di live). Jadi perubahan test memang dituntut keputusan, bukan pelemahan.
- **Mutasi** (run 27, `lapisid-work/round17/mutation/run27-sliceE-*`; prediksi ditulis sebelum run). Ada 15 mutan atas `vmcb.c`, dan verdict Clang 16.0.6 dan GCC 13.2.0 identik.
  - 14 mati, masing-masing di baris yang diprediksi.
  - E13 bertahan, sesuai prediksi. Mutan ini membuat launch hanya membandingkan dword rendah EVENTINJ, dan ekuivalen: `check_control`, yang berjalan lebih dulu di langkah 12, sudah membatasi EVENTINJ ke 0, `#GP(0)` dan `#DB`, yang dword tingginya semua 0.
  - Dua probe header (nilai konstanta diubah) mati di pin konstanta.
- **Stack**, -O1 x86-64:
  - frame `check_launch` 2416 byte dengan GCC 13.2, turun 16 byte, dan tetap 2392 dengan Clang 16 (juga target MSVC);
  - rantai terdalam 5896 byte (GCC) dan 5912 (Clang);
  - lewat `lapisid_npt_sources_check` 3688 (GCC), 3416 (Clang) dan 3432 (MSVC);
  - lewat kedua pemeriksaan ACPI paling dalam 2712;
  - tidak ada frame yang mencapai 4 KiB.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 22.5 Yang belum

- Handler exit MSR dan IOIO yang menaikkan `#GP(0)` atau menyelesaikan emulasi (§8.6), dispatcher exit, dan jalur fatal runtime yang menghentikan semua LP.
- Reinjeksi event dari EXITINTINFO. Apakah dibutuhkan, dan untuk encoding apa, dinilai bersama dispatcher exit: exit mana yang dapat terjadi selama penyampaian event dengan intercept yang ada. Setiap encoding tambahan masuk allowlist bersama test-nya (N1).

### 22.6 Tindak lanjut review komit `fe980c9` (2026-12-17)

Review adversarial dua dimensi, yaitu kesesuaian APM dan kode, serta test dan dokumen, masing-masing diikuti verifikator, menghasilkan empat temuan. Dua terkonfirmasi dan dua dibantah. Tidak ada yang kritis: handler yang menginjeksi belum ada.

- **F1, terkonfirmasi: `#GP(0)` di real mode tidak membawa error code.**
  - Di real mode, exception hanya mendorong FLAGS, CS dan IP (APM §8.6, Figure 8-7), sedangkan EV = 1 berarti "push an error code onto the stack" (§15.20). Jadi `#GP(0)` real mode adalah `0000_0000_8000_030Dh`, yang ditolak allowlist lama.
  - Real mode terjangkau. INIT yang diemulasikan memulai AP di real mode pada vector SIPI (catatan INIT `vmcb.h`). VMRUN memaksa CPL 0 di real mode (§15.5.1), dan intercept MSR diperiksa sebelum exception khusus MSR, misalnya MSR yang tidak diimplementasikan atau bit reserved (§15.11). Jadi RDMSR/WRMSR yang ditolak di trampolin AP sampai ke handler.
  - Dengan allowlist lama, handler hanya punya dua pilihan yang salah: encoding yang benar ditolak `check_control`, atau EV = 1 di real mode, yang hasilnya tidak didefinisikan §15.20.
- **F2, dibantah: reinjeksi #DB dari ICEBP.** ICEBP tidak memicu intercept #DB (§15.12.2, Table 15-7), jadi loop yang digambarkan tidak terjadi. Namun teks N1 yang menyebut reinjeksi #DB sebagai encoding baru memang longgar: #DB yang dipantulkan sama dengan encoding `#DB`. N1 dan §8.6 kini menyebutnya.
- **TD-1, terkonfirmasi: test belum menolak exception lain.** Tujuh mutan yang menambah satu exception lain dengan error code 0 ke allowlist bertahan di Clang dan GCC, misalnya `#AC(0)` `0000_0000_8000_0B11h` dan `#PF(0)`. Jadi klaim "memaku himpunan yang diterima secara persis" (N4, CHECKPOINT, PROGRESS) terlalu kuat.
- **TD-2, dibantah: penempatan pin konstanta.** Kedua konstanta juga terpaku lewat literal di `test_vmcb_control_check`, dan probe yang menghapus pin eksplisit tetap mati.

**Keputusan N5 (delegasi, §14.1): `#GP(0)` dalam encoding mode guest.**

| | |
|---|---|
| Pilihan | `check_control` menerima `LAPISID_SVM_EVENTINJ_GP0` (`0000_0000_8000_0B0Dh`) bila CR0.PE state-save (558h = 400h + Table B-2 158h) bernilai 1, dan `LAPISID_SVM_EVENTINJ_GP0_REAL_MODE` (`0000_0000_8000_030Dh`) bila 0. `#DB` tidak berubah, karena tidak membawa error code di mode mana pun |
| Alasan | VMRUN memuat CR0 dari state-save sebelum menyampaikan event (§15.20), jadi CR0.PE di sana adalah mode penyampaiannya. EV = 1 di real mode tidak didefinisikan §15.20, dan EV = 0 di protected mode membuat handler #GP guest kehilangan error code-nya. Keduanya kini `AUDIT_REQUIRED` sebelum VMRUN, bukan diserahkan ke runtime |
| Ditolak | (a) Menerima kedua encoding tanpa melihat CR0 dan menyerahkan pilihan EV ke handler: allowlist melebar, dan kesalahan handler sampai ke hardware. (b) Menjadikan `#GP(0)` real mode jalur fatal: melanggar "#GP(0) di mana pun prosesor menaikkannya" (TST-CPU-003) di trampolin AP |
| Akibat kontrak | Dari area state-save hanya CR0.PE yang diperiksa, dan bit itu hanya menentukan encoding `#GP(0)` mana yang lolos (`vmcb.h`). RIP, DR6 dan RFLAGS tetap tidak diperiksa |

**Test (TD-1).** Diuji dengan empat nilai CR0: 60000010h (saat reset) dan setiap bit kecuali PE, lalu PE saja dan PE dengan PG.
- Nilai yang diterima di mode itu lolos, dan setiap perubahan satu bit-nya ditolak.
- Setiap nilai bit 11:0 dengan V 0 atau 1 (8192 nilai per CR0) lolos hanya bila sama dengan 0, `#DB` atau `#GP(0)` mode itu. Jadi tidak ada exception lain, dengan atau tanpa EV, dan tidak ada TYPE lain.
- Keempat event yang ditolak tetap ditolak.
- Di launch, `#GP(0)` protected mode di LP 1 (CR0.PE 1), `#DB` di LP 0 dan `#GP(0)` real mode di LP 1 (CR0.PE 0) masing-masing lolos `check_control`, tetapi ditolak launch di LP itu.

Test hingga tidak dapat memaku himpunan 64-bit secara persis. Misalnya, `#GP` dengan error code 18h, yang berbeda dua bit dari nilai yang diterima, tetap lolos test (mutan G20). Karena itu kata "persis" di N4 dan CHECKPOINT diganti, dan catatan PROGRESS sebelumnya diberi koreksi.

**Bukti.**
- **Test lama terhadap kode baru** gagal hanya di kasus `#GP(0)` dengan CR0 0 (baris 5885). **Test baru terhadap logika lama**, dengan konstanta baru saja, gagal di `#GP(0)` real mode (baris 5902). Hasilnya sama di Clang dan GCC.
- **`REQUIRE`** naik dari 3506 ke 3507: tiga loop baru berada di dalam baris yang sudah ada, dan sweep menambah satu baris.
- **Mutasi run 28** (`lapisid-work/round17/mutation/run28-sliceE2-*`; prediksi ditulis sebelum run): 20 mutan atas `vmcb.c`, verdict Clang 16.0.6 dan GCC 13.2.0 identik.
  - 17 mati, semuanya di `REQUIRE` yang diprediksi. Untuk G18 dan G19, nomor barisnya 5789, bukan 5788 seperti diprediksi, karena pin konstanta baru menggeser baris sweep halaman sejauh satu.
  - G16 dan G17 (CR0 dibaca 4 atau 1 byte) bertahan sebagai ekuivalen, karena hanya bit 0 yang dipakai.
  - G20 bertahan sebagai batas test yang disebut di atas.
  - Probe header H3 (konstanta real mode diubah) mati di pin konstanta: baris 5566 di Clang dan 5564 di GCC.
- **Stack tidak berubah.** Frame `check_launch` 2416 byte (GCC) dan 2392 (Clang dan MSVC), rantai terdalam 5896 dan 5912.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

## 23. Langkah 4 (desain B) — rendezvous peluncuran seluruh LP dan VMRUN probe (`src/vmm/svm/launch_rendezvous.{h,c}`)

Status 2026-12-17: **host-side saja.** Modul baru ini hanya menghitung pemeriksaan dan keputusan protokol launch atas memori yang diberikan pemanggil. Ia tidak menjalankan IPI, akses MSR, CLGI, STGI, VMRUN, PAUSE atau loop tunggu, dan tidak mengalokasikan apa pun. Runtime yang menjalankan langkah-langkahnya (§23.3) belum ada, jadi tetap tidak ada yang menjalankan VMRUN. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat di §23.2. Tidak ada yang memerlukan tindakan pemilik sekarang.

### 23.1 Celah yang ditutup

Sebelum potongan ini, §9.4 dan §9.7 menyisakan protokol launch tanpa kode:

- laporan LP ke grup P7a harus diserialisasi, karena P7a tidak memakai operasi atomik ("serialisasi belum", §9.4 langkah 2);
- `check_launch` memutuskan sekali untuk semua LP, tetapi tidak ada aturan bagaimana setiap LP mengetahui keputusan itu, dan apa yang terjadi bila satu LP gagal sesudah dilepas;
- `mark_active` dijalankan "hanya setelah VMRUN-nya berhasil", tanpa definisi berhasil dan tanpa cara BSP mengetahuinya;
- isi MSRPM dan IOPM tidak diperiksa ulang di rendezvous, dan host save area (VM_HSAVE_PA) setiap LP tidak termasuk pemeriksaan launch (§9.7 butir 2);
- kewajiban host §9.5 (EFER.NXE, CR4.LA57, PAT) belum diperiksa kode (§9.7 butir 3).

Potongan ini menutup sisi host-side protokol itu:

- slot laporan 64 byte per LP, yang ditulis hanya oleh LP itu;
- satu word keputusan, yang ditulis hanya oleh BSP;
- penerapan laporan ke grup oleh BSP menurut urutan indeks;
- pelepasan yang memeriksa ulang peta izin dan halaman probe;
- pemeriksaan setiap LP tepat sebelum dan sesudah VMRUN pertamanya;
- commit atau abort untuk semua LP sekaligus;
- pemeriksaan cleanup yang dipakai `lapisid_lp_group_rollback`.

### 23.2 Keputusan delegasi (RV1–RV20)

Rancangan dipilih lewat panel tiga desain independen dan seorang penilai, yang memeriksa setiap klaim desain terhadap repo. Ketiga desain itu: minimal, protokol lengkap, dan risk-first. Risk-first menang dengan skor 47 dari 60, protokol lengkap 42 dan minimal 41, dan dipakai dengan cangkokan dari dua yang lain. Fakta APM dan UEFI yang menjadi dasarnya diperiksa terpisah sebelum kode ditulis (§23.9). Prefiks RV (rendezvous) dipakai untuk keputusan dan GW untuk jendela GIF 0, karena D, E, J, K, L, M, N, S, U dan W sudah dipakai di dokumen ini, dan Q dicadangkan untuk catatan platform (§24). Langkah A1–A11 dan B1–B6 di §23.3 adalah langkah protokol, bukan ID mutan; mutan run 29 disebut "mutan" beserta ID-nya.

| ID | Keputusan | Alasan |
|---|---|---|
| RV1 | Satu modul, `launch_rendezvous.{h,c}`. Hanya BSP yang menulis grup P7a dan word keputusan. Setiap LP hanya menulis slot 64 byte miliknya dan VMCB-nya | P7a tidak memakai operasi atomik. Dengan satu penulis per word, urutan TSO x86-64 cukup |
| RV2 | VMRUN pertama di setiap LP menjalankan probe minimal yang terpisah, bukan konteks Windows. Probe berjalan di protected mode 32-bit tanpa paging, CPL 0, IF 0 dan IDTR limit 0, tanpa injeksi, dengan VMMCALL sebagai instruksi pertama | Cakupan event di probe (§23.3, §23.9): INTR tertahan oleh IF 0; NMI dan exception selain #MC berakhir lewat IDTR limit 0 sebagai triple fault dan #VMEXIT(SHUTDOWN); #MC dengan CR4.MCE 0 adalah shutdown event, jadi exit SHUTDOWN (atau #VMEXIT(MC) bila CPUID melaporkan HOST_MCE_OVERRIDE dan CR4.MCE host 1; lab tidak melaporkannya) atau shutdown prosesor untuk error yang tidak dapat dibatasi; INIT memberi #VMEXIT(INIT); SMI menjalankan firmware SMM dan kembali ke probe, dan di bawah SMMLOCK tidak dapat di-intercept. Jadi tidak ada instruksi guest selain VMMCALL yang berjalan sebelum keputusan. Firmware SMM dapat berjalan, seperti di host; perubahan state yang membuat probe tidak berakhir di VMMCALL pada `probe_rip` gagal di `check_exit`, dan state probe lain tidak dipakai sesudahnya. Rollback seluruh LP tetap terjadi sebelum instruksi guest pertama. Konteks Windows milik P8 |
| RV3 | Tidak ada LP yang mengubah state prosesor (MSR, CR, IDT, GIF) sebelum melihat RELEASE dari epoch-nya. Persiapan hanya menulis VMCB dan slot LP itu | Abort sebelum pelepasan tidak membutuhkan pemulihan state prosesor |
| RV4 | Aturan anti-split: LP hanya bertindak atas word persis dari epoch-nya, dan word lain berarti menunggu. Di titik AT_ABORT, LP hanya bertindak atas ABORT dan tidak pernah lanjut. LP tidak punya timeout; hanya BSP yang punya deadline | Word yang rusak tidak pernah dibaca sebagai ABORT. Jadi tidak ada LP yang kembali ke native sementara LP lain menjalankan guest sesudah COMMIT. Desain risk-first semula membaca word asing sebagai ABORT |
| RV5 | Interlock word keputusan: release hanya dari COLLECTING, commit hanya dari RELEASE, dan abort dari COLLECTING, RELEASE atau ABORT (idempoten). Tidak pernah di atas COMMIT atau word yang tidak dikenal. Kode 3Ch, 5Ah, A5h dan C3h saling berjarak Hamming paling sedikit 4 | Satu kesalahan bit tidak mengubah satu kode menjadi kode lain |
| RV6 | Modul ini tidak pernah menulis ke grup ACTIVE dan tidak pernah menimpa COMMIT. Kegagalan sesudah commit milik teardown P8 | Sesudah COMMIT, LP sudah menjalankan guest. Abort di sana hanya akan mengubah word yang tidak lagi dibaca siapa pun |
| RV7 | BSP tidak pernah membaca field VMCB yang ditulis #VMEXIT LP lain. Setiap LP menyalin bukti exit ke slotnya, dan aturan payload slot mengikatnya ke exit probe. Commit berjalan dua pass: semua slot diperiksa dulu, baru semua record ditandai aktif | Visibilitas tulisan #VMEXIT ke VMCB bagi LP lain tidak diverifikasi APM. Dengan dua pass, tidak ada record yang menjadi ACTIVE saat commit ditolak |
| RV8 | Status slot hanya 1, 3 atau 4 (`INVALID_ARGUMENT`, `UNSUPPORTED`, `AUDIT_REQUIRED`). LP memetakan status lain ke 4 | Di grup, `NOT_INITIALIZED` selalu berarti LP yang diam, dan `BOOT_NOT_AVAILABLE` selalu berarti dry run |
| RV9 | Dry run sampai P8: sesudah wait(ENTRY) `COMPLETE`, runtime memanggil abort(LP tidak dikenal, `BOOT_NOT_AVAILABLE`) dan tidak pernah memanggil commit. Ini kewajiban runtime (O7), tidak dipaksakan kode | Commit harus tetap teruji host-side untuk P8. Flag build hanya menambah konfigurasi yang tidak teruji (OQ14) |
| RV10 | Memori protokol dibebaskan hanya bila setiap slot CLEANED, grup `ROLLED_BACK`, dan WaitEvent MP services sudah menyala. Selain itu memorinya tidak pernah dibebaskan | AP yang masih membaca slot tidak boleh melihat memori yang sudah dipakai ulang |
| RV11 | Periksa dulu, baru tulis. Image state-save ditulis saat persiapan, sebelum `check_launch`, jadi butir terakhir §9.5 tetap benar. Tiga byte probe ditulis release hanya sesudah NPT membuktikan halamannya memori guest executable yang identity-mapped | Release tidak pernah menulis ke halaman yang tidak dipetakan untuk guest, misalnya halaman ledger |
| RV12 | Urutan memori dijaga oleh akses volatile per field dan compiler barrier eksplisit di atas TSO x86-64, tidak oleh batas unit translasi atau ketiadaan LTO | Kebenaran protokol tidak boleh bergantung pada cara build |
| RV13 | Host view memuat VM_HSAVE_PA. Nilainya harus bukan 0, selaras 4 KiB, dan tidak terjangkau guest: lookup READ di space harus gagal. Sesudah review (§23.8), nilainya juga harus di bawah lebar alamat fisik efektif space, dan bukan halaman LapisID yang terlihat oleh `check_entry`: N_CR3, halaman pool space (tabel dan halaman cadangan), serta halaman VMCB, MSRPM dan IOPM layout LP itu | VMRUN menyimpan state host di VM_HSAVE_PA. Di luar SEV-SNP, APM tidak mendefinisikan VMRUN dengan nilai 0 (§23.9). Dengan SME, alamat di atas lebar efektif dapat menjadi alias halaman yang dipetakan, dan tulisan state host ke tabel NPT, VMCB atau peta izin merusak halaman yang dipercaya. Halaman LP lain dan sisa host menunggu klaim ledger HOST_STATE (O11, OQ8) |
| RV14 | BSP adalah LP b dari WhoAmI, tidak diasumsikan 0. Urutan indeks mengikuti nomor prosesor MP services, sama seperti pencocokan daftar LP firmware (§10), jadi slot i, record i dan capture i adalah LP yang sama | WhoAmI memberi nomor handle MP services, yang 0 hanya bila BSP punya APIC ID terendah (OQ16) |
| RV15 | Satu percobaan per boot, dan satu epoch baru yang bukan 0 per percobaan | Epoch baru sesudah abort membutuhkan epoch yang dipegang setiap LP sebagai parameter publish dan lp_decision (OQ1) |
| RV16 | `group_is_ready` juga mewajibkan `states` dan policy grup bukan NULL. Ini tambahan atas rancangan penilai, diputuskan saat implementasi | Grup rusak ditolak `AUDIT_REQUIRED`, bukan dibaca lewat pointer NULL di loop record |
| RV17 | `check_entry` juga mewajibkan root space sama dengan N_CR3 layout, dan EVENTINJ 0. Ini juga tambahan saat implementasi | Lookup VM_HSAVE_PA hanya bermakna untuk space yang benar-benar di-walk VMCB itu. `check_control` juga menerima `#GP(0)` dan `#DB` (§22), yang tidak boleh diterima probe |
| RV18 | Abort memakai daftar fase yang diizinkan (`PREPARING`, `ROLLBACK_REQUIRED`, `ROLLBACK_FAILED`), bukan "bukan `ROLLED_BACK`". Status `lapisid_lp_group_fail` dikembalikan, dan word ABORT selalu ditulis | Fase ACTIVE dan fase yang tidak dikenal ditolak dengan aturan yang sama. Menulis ulang ABORT di atas ABORT tidak mengubah apa pun, jadi pemeriksaan "bila belum ABORT" dari rancangan dihapus |
| RV19 | Publish tidak memeriksa batas atas kind di langkah argumen. Kind di atas CLEANUP_FAILED tidak cocok dengan payload apa pun, jadi tetap ditolak `INVALID_ARGUMENT` tanpa tulisan, oleh aturan payload | Hasilnya sama dengan pemeriksaan terpisah, dengan satu aturan lebih sedikit |
| RV20 | Nama: field rendezvous `logical_processor_count` (rancangan: `count`), dan parameter bukti exit di publish dan check_exit `evidence` (rancangan: `exit`) | Konsisten dengan `lp_state.h`, dan menghindari bentrok dengan nama field `exit` di slot |

**Jawaban pertanyaan terbuka penilai** (juga keputusan delegasi, kecuali yang disebut milik pemilik):

- **OQ1, percobaan ulang:** satu percobaan per boot (RV15).
- **OQ2, deadline:** nilainya diukur di mesin lab Zen 3, mulai dari 100 ms per tahap dengan TSC BSP. Belum ada di kode.
- **OQ3, hasil fatal: halt atau ResetSystem.** Ini **keputusan pemilik**, karena menyentuh firmware dan keamanan. Belum dibutuhkan sebelum runtime ada.
- **OQ4, sesudah dry run yang berhasil:** ditunda ke penempatan P8. Sampai itu tidak ada yang berjalan.
- **OQ5, INIT yang tertahan di GW2:** fail-closed untuk dry run. INIT itu menjadi INIT native saat STGI di B6, LP itu hilang, grup berakhir `ROLLBACK_FAILED` dan boot berhenti (O8). R_INIT dengan handler #SX LapisID ditunda.
- **OQ6, NMI selama probe:** fail-closed untuk dry run. Hasilnya #VMEXIT(SHUTDOWN), lalu ENTRY_FAILED dan abort, dan NMI itu hilang bagi host. Penyampaian ulang lewat rute self-NMI ditunda.
- **OQ7, probe terpisah:** dipertahankan, dan ditinjau lagi di P8.
- **OQ8, pemeriksaan klaim HOST_STATE untuk VM_HSAVE_PA:** ditunda. Pilihannya pemeriksaan di sisi LP sebelum CLGI, atau oleh BSP, yang membutuhkan PA itu di slot yang sudah penuh. Sejak review, `check_entry` sudah menolak halaman yang dapat dilihatnya (RV13). Yang masih menunggu OQ8: halaman VMCB LP lain, halaman rendezvous dan slot, serta kewajiban bahwa halaman itu berada di rentang terproteksi ledger dan diklaim HOST_STATE untuk LP itu.
- **OQ9, `check_launch` mencatat ke grup ACTIVE:** `check_launch` tidak pernah dipanggil sesudah commit (kewajiban O3). Mengubahnya agar menolak grup ACTIVE sebelum mencatat adalah potongan berikutnya.
- **OQ10, penempatan di alur boot:** sebelum ExitBootServices, karena protokol membutuhkan MP services (O12). Penempatan persisnya milik P8.
- **OQ11, halaman probe:** RAM guest WB di bawah 4 GiB, satu halaman untuk semua LP. Tipe alokasi dan pembersihan tiga byte sesudahnya ditunda.
- **OQ12, barrier untuk MSVC sungguhan:** `_ReadWriteBarrier` diterima untuk sekarang. Gate hanya membangun dengan Clang dan GCC, dan target MSVC memakai Clang. Ditinjau lagi bila cl.exe dipakai.
- **OQ13, biaya `apply_prepared`:** O(N²) karena pemindaian duplikat di `mark_prepared`, sekitar 8 juta perbandingan pada 4096 LP, di luar jendela GIF 0. Diterima.
- **OQ14, aturan dry run di kode:** tetap kewajiban (RV9).
- **OQ15, probe yang macet:** IPI NMI ke LP yang melewati deadline ENTRY ditunda. Bila ada, IDTR limit 0 akan mengubahnya menjadi exit SHUTDOWN.
- **OQ16, urutan indeks:** nomor prosesor MP services (RV14).

### 23.3 Protokol runtime (belum diimplementasikan)

BSP adalah LP b (RV14) dan menjalankan sendiri langkah LP untuk slot b.

**Langkah BSP:**

- **A1.** Bangun ledger, space, kedua peta, layout, halaman HOST_STATE dan grup, lalu `initialize`.
- **A2.** `StartupAllAPs` dengan prosedur LP, SingleThread FALSE, WaitEvent bukan NULL, TimeoutInMicroseconds 0 dan argumen rendezvous. Lalu B1 untuk slot b.
- **A3.** Poll `wait(PREPARE)`. Bila `FAILED` atau `EXPIRED`, lanjut ke A9 dengan nilai progress.
- **A4.** `apply_prepared`. Selain `OK`: A9 dengan (LP tidak dikenal, status).
- **A5.** `check_launch` dengan `rv->host_pat`. Selain `OK`: A9.
- **A6.** `release`. Selain `OK`: A9.
- **A7.** B3 dan B4 untuk slot b, lalu poll `wait(ENTRY)` di dalam GW2 milik BSP sendiri. Bila `FAILED` atau `EXPIRED`: A9.
- **A8.** Bila `COMPLETE`: sampai P8, A9 dengan (LP tidak dikenal, `BOOT_NOT_AVAILABLE`). Sesudah P8: `commit`, lalu continuation.
- **A9.** `abort`. Bila abort menolak: halt (O8). Selain itu, bila BSP sudah menjalankan B3.1 (CLI) atau langkah sesudahnya untuk slot b, ia menjalankan B6 apa pun hasil `check_entry`-nya. Hanya bila BSP belum memulai B3, ia publish CLEANED langsung.
- **A10.** Poll `wait(CLEANED)`, lalu `lapisid_lp_group_rollback(group, lapisid_svm_launch_cleanup_check, rv)`.
- **A11.** Bila wait `COMPLETE`, rollback berakhir `ROLLED_BACK` dan WaitEvent sudah menyala, bebaskan memori (RV10) dan lanjut menurut kebijakan (OQ4). Selain itu halt (OQ3).

**Langkah LP i.** map(s) mempertahankan status 1, 3 atau 4 dan mengubah status lain menjadi 4 (RV8).

- **B1. Persiapan.** `initialize_control`, `check_control`, `check_npt_ownership(i)` dan `probe_write`. Lalu publish PREPARED(0, `layout.vmcb_pa`, tanpa exit), atau PREPARE_FAILED(map(s), 0, tanpa exit). Bila publish sendiri menolak, kembali dari prosedur; tidak ada state prosesor yang berubah.
- **B2. Menunggu.** Spin dengan PAUSE atas `lp_decision`: AT_RELEASE sesudah PREPARED, AT_ABORT sesudah PREPARE_FAILED. Bila ABORT, publish CLEANED dan kembali. Bila PROCEED, lanjut ke B3.
- **B3. Masuk.**
  1. CLI. Firmware dapat memasuki prosedur AP dengan IF 1 (§23.9).
  2. CPUID, sebagai instruksi serialisasi, karena byte probe ditulis LP lain.
  3. Simpan PAT, VM_HSAVE_PA dan EFER.
  4. Tulis PAT = `host_pat`, VM_HSAVE_PA = halaman HOST_STATE milik LP itu, dan EFER.SVME = 1.
  5. CLGI.
  6. Baca balik EFER, CR4, PAT dan VM_HSAVE_PA ke host view.
  7. `check_entry`. Bila menolak: publish ENTRY_FAILED(map(s), `vmcb_pa`, exit nol). AP lanjut ke B5 di AT_ABORT. BSP tidak pernah spin di B5, karena hanya BSP yang menulis word keputusan: ia lanjut ke poll `wait(ENTRY)` di A7. Bila lolos: VMRUN dengan RAX = `vmcb_pa`.
- **B4. Sesudah #VMEXIT.** `check_exit`, lalu publish ENTERED, atau ENTRY_FAILED dengan bukti exit itu. Sampai keputusan B5: tidak ada IRET, exception atau STGI.
- **Publish yang menolak sesudah CLGI** (B3.7 atau B4). LP tidak pernah kembali dari prosedur pada GIF 0, seperti yang diizinkan B1. AP lanjut ke B5 di AT_ABORT. BSP membaca slot yang masih PREPARED sebagai UNPUBLISHED di tahap ENTRY, jadi wait berakhir `EXPIRED` dan BSP menulis ABORT. BSP sendiri lanjut ke A7.
- **B5. Menunggu keputusan.** Spin atas `lp_decision`: AT_COMMIT sesudah ENTERED, AT_ABORT sesudah ENTRY_FAILED. PROCEED berarti continuation P8, yang belum pernah terjadi sebelum P8. ABORT: lanjut ke B6.
- **B6. Jalur abort.**
  1. IRET ke diri sendiri, untuk membersihkan mask NMI yang mungkin ditinggalkan probe.
  2. STGI.
  3. EFER.SVME = 0, hanya sesudah STGI.
  4. VM_HSAVE_PA = 0, dan PAT = nilai yang disimpan.
  5. Baca balik ketiganya.
  6. Pulihkan IF.
  7. Publish CLEANED, atau CLEANUP_FAILED(4) bila pembacaan balik tidak cocok.
  8. Kembali.

**Jendela GIF 0:**

- GW1: dari CLGI sampai VMRUN.
- GW2: dari #VMEXIT sampai STGI di B6, atau sampai VMRUN continuation.
- GW3: dari CLGI sampai STGI di B6 pada jalur penolakan `check_entry`, tanpa VMRUN.

GW2 dan GW3 dibatasi deadline ENTRY ditambah keputusan BSP. Selama GW1–GW3, INTR, NMI, SMI eksternal dan INIT tertahan.

**Di dalam probe:**

- IF 0 menahan INTR.
- NMI atau exception selain #MC berakhir lewat IDTR limit 0 sebagai triple fault, lalu #VMEXIT(SHUTDOWN).
- #MC tidak pernah mencapai IDT. Dengan CR4.MCE 0 di probe, ia adalah shutdown event: #VMEXIT(SHUTDOWN), atau #VMEXIT(MC) di prosesor yang melaporkan HOST_MCE_OVERRIDE dengan CR4.MCE host 1 (lab: Fn8000_000A_EDX = 101BBCFFh, bit 23 0), atau shutdown prosesor untuk error yang tidak dapat dibatasi (§15.12.18). Tidak satu pun exit probe.
- INIT memberi #VMEXIT(INIT).
- SMI menjalankan firmware SMM dan kembali ke probe. Di bawah SMMLOCK, intercept SMI diabaikan (§15.13.3).

### 23.4 Struktur dan API

Semua struktur tanpa padding, dan ukuran serta offset-nya dipaku `test_svm_launch_layout`.

| Struktur | Byte | Isi |
|---|---|---|
| `lapisid_svm_launch_exit` | 32 | EXITCODE (VMCB 070h), EXITINTINFO (088h), RIP state-save (578h) dan nRIP (0C8h) |
| `lapisid_svm_launch_slot` | 64, selaras 64 | seal kepala, status, reserved, `vmcb_pa`, bukti exit, seal ekor |
| `lapisid_svm_launch_rendezvous` | 48 | pointer slot, word keputusan, pointer byte probe, `probe_rip`, `host_pat`, jumlah LP, epoch |
| `lapisid_svm_launch_view` | 56 | salinan payload slot, kind, status, verdict, reserved 0 |
| `lapisid_svm_launch_progress` | 16 | verdict wait, jumlah slot `PUBLISHED_OK`, LP dan status kegagalan |
| `lapisid_svm_launch_host_view` | 32 | EFER, CR4, PAT dan VM_HSAVE_PA yang dibaca balik LP |

- Seal: `(epoch << 32) | (lp << 8) | kind`.
- Word keputusan: `(epoch << 32) | kode`. Kodenya COLLECTING 3Ch, RELEASE 5Ah, COMMIT A5h dan ABORT C3h.

Ada 13 fungsi, dan kontrak lengkapnya di `launch_rendezvous.h`:

- milik BSP: `initialize`, `wait`, `apply_prepared`, `release`, `commit`, `abort`, dan `cleanup_check` (bertipe `lapisid_lp_cleanup_fn`, dengan rendezvous sebagai context);
- milik LP: `probe_write`, `publish`, `lp_decision`, `check_entry` dan `check_exit`;
- untuk keduanya: `classify`.

Hanya `apply_prepared`, `release`, `commit` dan `abort` yang menerima grup.

### 23.5 Aturan bersama dan urutan pemeriksaan

**Rendezvous valid:**

- slot bukan NULL dan selaras 64 byte;
- jumlah LP 1..4096;
- epoch bukan 0;
- pointer byte probe bukan NULL;
- `probe_rip` 1000h..FFFF_FFFCh dengan offset halaman paling tinggi FFDh, jadi ketiga byte berada di satu halaman dan nRIP tidak melewati 4 GiB;
- setiap byte `host_pat` adalah tipe memori 00h, 01h, 04h, 05h, 06h atau 07h.

Tumpang tindih hanya diperiksa `initialize`.

**Seal valid** untuk (epoch, LP): `seal >> 32` adalah epoch, bit 31:8 adalah LP (jadi bit 31:20 nol), dan bit 7:0 adalah kind 1..7.

**Payload per kind.** Reserved selalu 0. "VMCB valid" berarti bukan 0, selaras 4 KiB dan di bawah 2^52.

| Kind | Status | `vmcb_pa` | Exit |
|---|---|---|---|
| EMPTY, CLEANED | 0 | 0 | nol |
| PREPARED | 0 | valid | nol |
| PREPARE_FAILED, CLEANUP_FAILED | 1, 3 atau 4 | 0 | nol |
| ENTERED | 0 | valid | EXITCODE 81h di 64 bit, EXITINTINFO.V 0, RIP `probe_rip`, nRIP `probe_rip` + 3 |
| ENTRY_FAILED | 1, 3 atau 4 | valid | apa pun |

**Pendahulu yang diizinkan:**

- PREPARED dan PREPARE_FAILED hanya dari EMPTY;
- ENTERED dan ENTRY_FAILED hanya dari PREPARED;
- CLEANED dan CLEANUP_FAILED dari kind apa pun selain keduanya.

Kind hanya pernah naik, jadi tidak ada seal yang berulang dalam satu epoch.

**Seqlock:**

- Penulis: seal kepala, barrier, payload, barrier, seal ekor.
- Pembaca: seal ekor, barrier, payload, barrier, seal kepala.
- Bacaan dengan seal berbeda dianggap robek dan dihitung UNPUBLISHED di setiap tahap.

**Verdict per tahap** (tabel di kontrak `classify`). Contohnya, EMPTY di tahap ENTRY adalah MALFORMED, karena LP yang dilepas pasti sudah melewati PREPARED. Setiap kind di tahap CLEANED selain dua kind cleanup adalah UNPUBLISHED.

**Image probe** (VMCB 400h..FFFh). Setiap byte lain 0, termasuk ES, DS, FS, GS, GDTR, LDTR, TR, IDTR, CPL, CR3, CR4, RSP, RAX, DBGCTL dan SPEC_CTRL.

| Offset | Field | Nilai |
|---|---|---|
| 410h | CS selector, atribut, limit, base | 0008h, C9Bh, FFFF_FFFFh, 0 |
| 420h | SS selector, atribut, limit, base | 0010h, C93h, FFFF_FFFFh, 0 |
| 4D0h | EFER | 1000h (SVME saja) |
| 558h | CR0 | 11h (PE dan ET) |
| 560h | DR7 | 400h |
| 568h | DR6 | FFFF_0FF0h |
| 570h | RFLAGS | 2 |
| 578h | RIP | `probe_rip` |
| 668h | G_PAT | 0007_0406_0007_0406h (nilai reset PAT) |

Untuk `probe_rip` 7000h, image itu tepat 29 byte bukan nol.

**Urutan pemeriksaan.** Kegagalan pertama menang, dan penolakan tidak menulis apa pun selain yang disebut.

- **`initialize`** (BSP, sekali per boot, sebelum AP mana pun dimulai). Menolak dengan `INVALID_ARGUMENT`, berurutan:
  1. rv, slot atau byte probe NULL;
  2. jumlah LP 0 atau di atas 4096;
  3. epoch 0;
  4. slot tidak selaras 64 byte;
  5. aturan RIP probe;
  6. PAT;
  7. tumpang tindih antara array slot, `*rv` dan tiga byte probe.

  Bila `OK`, ia menulis field rendezvous, lalu setiap slot (payload nol, kedua seal EMPTY), lalu barrier, dan terakhir COLLECTING. Byte probe tidak ditulis.
- **`probe_write`** (LP, untuk VMCB-nya sendiri, sesudah `initialize_control`, `check_control` dan `check_npt_ownership`):
  1. NULL atau rendezvous tidak valid: `INVALID_ARGUMENT`;
  2. halaman VMCB tumpang tindih dengan `*rv`, slot atau byte probe: `INVALID_ARGUMENT`;
  3. keputusan bukan COLLECTING: `AUDIT_REQUIRED`.

  Bila `OK`, hanya 400h..FFFh yang ditulis.
- **`publish`** (hanya LP pemilik slot):
  1. Argumen, semua `INVALID_ARGUMENT`: rv NULL atau tidak valid, indeks di luar jumlah LP, atau kind di bawah PREPARED.
  2. Bukti exit, semua `INVALID_ARGUMENT`: bukti NULL untuk ENTERED dan ENTRY_FAILED, bukan NULL untuk kind lain, atau tumpang tindih dengan array slot.
  3. Aturan payload, `INVALID_ARGUMENT`.
  4. Slot sendiri, `AUDIT_REQUIRED`: robek, ber-seal epoch, LP atau kind lain, payload-nya tidak cocok, atau kind baru tidak boleh mengikuti kind-nya.

  Bila `OK`, ia menulis dengan urutan seqlock.
- **`classify`** dan **`wait`**: argumen NULL, rendezvous tidak valid, indeks atau tahap di luar rentang, atau output yang tumpang tindih dengan `*rv` atau slot memberi `INVALID_ARGUMENT` tanpa tulisan. `wait` membaca semua slot dalam satu pass tanpa berhenti di tengah, dan tidak pernah loop. Prioritasnya:
  1. `FAILED`: indeks terendah yang `PUBLISHED_FAILED` atau MALFORMED, dengan status slot itu, atau 4 untuk MALFORMED;
  2. `COMPLETE`;
  3. `EXPIRED` bila `now >= deadline`: indeks UNPUBLISHED terendah, dengan status 2;
  4. `CONTINUE`.
- **`lp_decision`**: membaca word sekali. PROCEED hanya untuk RELEASE dari epoch-nya di AT_RELEASE, dan COMMIT di AT_COMMIT. ABORT untuk ABORT dari epoch-nya, di titik mana pun. Selain itu WAIT, termasuk untuk rendezvous NULL atau tidak valid dan titik yang tidak dikenal.
- **`apply_prepared`, `release`, `commit`.** Ketiganya berawal sama:
  1. grup NULL: `INVALID_ARGUMENT`, tanpa tulisan;
  2. grup ACTIVE: `AUDIT_REQUIRED`, tanpa tulisan;
  3. rv NULL atau tidak valid (untuk `release` juga space, MSRPM atau IOPM NULL): `INVALID_ARGUMENT`;
  4. word yang salah (COLLECTING untuk dua yang pertama, RELEASE untuk commit), atau grup yang tidak siap: `AUDIT_REQUIRED`. Grup siap berarti SVM, jumlah LP sama, ada states dan policy, `PREPARING`, dengan 0 LP prepared untuk `apply_prepared` atau semua LP prepared untuk dua yang lain, dan tidak ada yang aktif.

  Mulai langkah 3, setiap penolakan dicatat dengan `lapisid_lp_group_fail` terhadap LP yang gagal, atau LP tidak dikenal, dan catatan itu mempertahankan kegagalan pertama. Per LP menurut urutan indeks:
  - slot UNPUBLISHED memberi `NOT_INITIALIZED`;
  - slot `PUBLISHED_FAILED` memberi status slot itu;
  - slot MALFORMED memberi `AUDIT_REQUIRED`.

  Lanjutannya per fungsi:
  - `apply_prepared` lalu menandai LP itu PREPARED dengan VMCB dari slotnya, dalam satu pass. LP yang sudah ditandai tetap PREPARED dan di-rollback seperti LP lain.
  - `release` mewajibkan record i PREPARED dengan VMCB slot itu. Lalu root space harus root grup, kemudian `lapisid_svm_msrpm_check`, `lapisid_svm_iopm_check`, dan lookup EXECUTE halaman probe, yang harus memetakan halaman itu ke dirinya sendiri. Bila `OK`, ia menulis 0F 01 D9, lalu barrier, lalu RELEASE.
  - `commit` menilai slot untuk tahap ENTRY dan memeriksa record seperti `release` (pass pertama). Pass kedua `mark_active` untuk setiap LP. Lalu barrier dan COMMIT.
- **`check_entry`** (LP, sesudah tulisan MSR dan CLGI; hanya membaca):
  1. Argumen: `INVALID_ARGUMENT`.
  2. Word bukan RELEASE: `AUDIT_REQUIRED`.
  3. Slot sendiri bukan laporan PREPARED yang stabil, atau VMCB-nya bukan `layout->vmcb_pa`: `AUDIT_REQUIRED`.
  4. Host, semua `AUDIT_REQUIRED`: SVME 0, NXE 0, LA57 1, PAT bukan `host_pat`, VM_HSAVE_PA 0 atau tidak selaras, atau root space bukan N_CR3 layout.
  5. Lookup READ VM_HSAVE_PA di space: `OK` memberi `AUDIT_REQUIRED`, `AUDIT_REQUIRED` lolos, dan status lain dikembalikan.
  6. Halaman VMRUN menulis state host, semua `AUDIT_REQUIRED` (sejak review): bit di atau di atas lebar efektif space; sama dengan N_CR3; salah satu halaman pool space, `pool[0..pool_capacity)`; atau di dalam halaman VMCB, MSRPM (8 KiB) atau IOPM (12 KiB) layout. Lookup langkah 5 sudah memeriksa bentuk space, jadi lebarnya 1..52 dan pergeserannya terdefinisi. Selisih unsigned membuat setiap uji rentang tepat tanpa overflow.
  7. `check_control`: statusnya dikembalikan.
  8. TLB_CONTROL bukan flush capability, atau EVENTINJ bukan 0: `AUDIT_REQUIRED`.
  9. Byte bukan nol di 068h..08Fh atau 0C8h..0DFh: `AUDIT_REQUIRED`.
  10. Byte 400h..FFFh yang berbeda dari image: `AUDIT_REQUIRED`.
  11. Byte probe bukan 0F 01 D9: `AUDIT_REQUIRED`.
- **`check_exit`** (LP, tepat sesudah VMRUN kembali):
  1. Argumen, atau bukti yang tumpang tindih dengan VMCB, `*rv`, array slot atau tiga byte probe (dua yang terakhir sejak review): `INVALID_ARGUMENT`, tanpa tulisan.
  2. Salin EXITCODE, EXITINTINFO, RIP dan nRIP ke bukti, apa pun hasilnya.
  3. `AUDIT_REQUIRED` kecuali exit probe. Jadi VMEXIT_INVALID (−1), SHUTDOWN (7Fh), INIT (63h) dan NPF (400h) gagal.
- **`abort`** (semua atau tidak sama sekali; setiap penolakan tidak menulis apa pun):
  1. NULL, rendezvous tidak valid, kegagalan di luar 1..5, atau LP di luar jumlah LP dan bukan LP tidak dikenal: `INVALID_ARGUMENT`.
  2. Word bukan COLLECTING, RELEASE atau ABORT dari epoch-nya: `AUDIT_REQUIRED`. Ini mencakup COMMIT.
  3. Grup bukan SVM dengan jumlah LP sama, atau tidak `PREPARING`, `ROLLBACK_REQUIRED` atau `ROLLBACK_FAILED`: `AUDIT_REQUIRED`. Ini mencakup ACTIVE.
  4. `lapisid_lp_group_fail`, lalu barrier dan ABORT.
- **`cleanup_check`**:
  1. NULL, rendezvous tidak valid, atau indeks di luar rentang: `INVALID_ARGUMENT`.
  2. Record bukan milik LP itu, atau word bukan ABORT: `AUDIT_REQUIRED`.
  3. Verdict tahap CLEANED: `OK`, `NOT_INITIALIZED`, status slot, atau `AUDIT_REQUIRED`.

### 23.6 Kewajiban runtime

- **O1. Penempatan memori.** Rendezvous dan slot berada di memori image LapisID (klaim HYPERVISOR_IMAGE, WB, tidak pernah terjangkau guest). Halaman probe adalah RAM guest WB di bawah 4 GiB, dan pointer byte probe adalah view VA = PA dari byte di `probe_rip`. TSO dan atomisitas 8 byte hanya dijamin untuk memori cacheable (§23.9).
- **O2. `StartupAllAPs`:** TimeoutInMicroseconds 0, karena timeout yang habis membuat firmware menghentikan AP yang belum selesai (EDK2 mengirim INIT-SIPI-SIPI); SingleThread FALSE; mode non-blocking dengan WaitEvent.
- **O3. Urutan launch.** `check_launch` dipanggil dengan `rv->host_pat`, release hanya sesudah `check_launch` `OK`, dan BSP mengikuti word yang ditulisnya sendiri. `check_launch` tidak pernah dipanggil sesudah commit (OQ9).
- **O4.** Pointer VMCB, MSRPM dan IOPM yang diberikan adalah halaman di `layout.vmcb_pa`, `msrpm_pa` dan `iopm_pa` (VA = PA).
- **O5.** Langkah B1–B6 diikuti persis.
- **O6.** map(s) diterapkan ke setiap status yang dipublikasikan LP.
- **O7.** Dry run (RV9).
- **O8. Hasil fatal:** abort menolak, wait CLEANED tidak `COMPLETE`, rollback tidak berakhir `ROLLED_BACK`, atau WaitEvent tidak pernah menyala. Sesudahnya runtime tidak mem-boot Windows dan tidak membebaskan apa pun (OQ3).
- **O9.** Satu percobaan per boot, dengan epoch bukan 0 yang baru untuk boot itu.
- **O10.** Deadline diambil dari TSC BSP.
- **O11.** VM_HSAVE_PA adalah halaman yang diklaim HOST_STATE untuk LP itu. `check_entry` menolak halaman LapisID yang dapat dilihatnya (RV13), tetapi klaim itu sendiri, halaman VMCB LP lain dan halaman rendezvous belum diperiksa (OQ8).
- **O12.** Protokol berjalan selama MP services ada, yaitu sebelum ExitBootServices.
- **O13.** Semua permintaan MP services non-blocking harus selesai sebelum READY_TO_BOOT (`MpService.h`). Ini kewajiban penempatan P8: prosedur AP yang tidak pernah kembali, misalnya yang masuk ke guest, tidak boleh tetap berjalan sebagai permintaan non-blocking yang terbuka.
- **O14.** Prosedur AP menjalankan CLI sendiri (B3) dan memulihkan IF saat kembali. EDK2 stok memasuki prosedur dengan IF 0, tetapi firmware dengan debug agent memasukinya dengan IF 1, dan spesifikasi PI tidak menetapkannya.
- **O15.** Sesudah INIT apa pun, runtime menulis flush capability ke TLB_CONTROL sebelum VMRUN berikutnya. APM bertentangan tentang apakah INIT mengosongkan TLB: Table 14-1 menyebut "not modified", sedangkan §5.5.3 menyebut invalidasi penuh.
- **O16.** VMMCALL yang kelak diemulasikan dilanjutkan di nRIP, bukan di RIP + 3. Di guest non-SEV-ES, VMGEXIT (F2/F3 0F 01 D9) bekerja sebagai VMMCALL 4 byte.
- **O17.** DebugCtl selama probe adalah milik host, karena VMRUN hanya memuat DBGCTL dengan virtualisasi LBR, yang tidak dinyalakan baseline. Dengan TF 0, BTF tidak berpengaruh. BLCKDB hanya berlaku di CPL di atas 0, sedangkan probe berjalan di CPL 0.
- **O18.** SPEC_CTRL guest (6E0h) selalu dimuat VMRUN pada prosesor dengan Fn8000_000A_EDX bit 20 (lab: 1). Untuk kebanyakan guest, nilai efektifnya OR dari nilai host dan guest, jadi 0 di image berarti nilai host. Pengecualiannya guest SNP dengan BTB isolation, yang ditolak gate.

### 23.7 Yang dibuktikan dan yang tidak

Bila runtime mengikuti §23.3 dan §23.6, kode yang diuji host menjamin:

- tidak ada LP yang dilepas ke VMRUN sebelum setiap slot `PUBLISHED_OK` untuk tahap PREPARE, grup menerima tepat VMCB dari slot-slot itu, dan `check_launch` dijalankan;
- tidak ada byte probe yang ditulis ke halaman yang tidak dipetakan guest sebagai executable dan identity-mapped;
- setiap LP memeriksa state host-nya (SVME, NXE, LA57, PAT, dan VM_HSAVE_PA termasuk lebar efektif dan halaman LapisID yang terlihat), VMCB-nya (`check_control`, flush pertama, EVENTINJ 0, field exit nol, image probe) dan byte probe tepat sebelum VMRUN;
- commit hanya terjadi bila setiap LP melaporkan exit probe yang tepat. Bila tidak, setiap LP di-rollback sesudah melaporkan CLEANED;
- tidak ada word yang rusak atau dari epoch lain yang dibaca sebagai keputusan;
- tidak ada tulisan ke grup ACTIVE, dan tidak ada abort di atas COMMIT.

Yang tidak dibuktikan:

- **Urutan memori.** Test host berjalan satu thread. Mutan yang membalik urutan seqlock, menghapus barrier atau menghapus volatile tidak dapat dibunuh di sana (§23.8). Kebenarannya bersandar pada TSO x86-64 dan pada review. Seqlock slot kini diuji dengan thread nyata (§25); word keputusan dan pengujian on-target belum.
- **Probe di hardware.** Cakupan event di probe (RV2: INTR tertahan, NMI dan exception selain #MC sebagai exit SHUTDOWN, #MC sebagai shutdown event, INIT sebagai exit INIT, SMI lewat SMM dan kembali) berasal dari APM (§23.9), bukan dari pengukuran. Demikian juga RIP tersimpan = RIP VMMCALL, yang disimpulkan dari §15.7 dan §15.7.1. Nasib mask NMI sesudah #VMEXIT(SHUTDOWN) tidak dinyatakan APM, sehingga IRET di B6 bersifat defensif. Semua ini harus diukur di mesin lab sebelum desain bergantung padanya; bila salah, `check_exit` gagal tertutup.
- **Klaim HOST_STATE** dari VM_HSAVE_PA (OQ8), alokasi dan pembersihan halaman probe (OQ11), serta deadline (OQ2).
- **Jalur sesudah commit** dan continuation Windows (P8).

### 23.8 Bukti

- **Test.** `REQUIRE` naik dari 3507 ke 4127, dan fungsi test dari 75 ke 92: 16 test dan satu payung, `test_svm_launch_rendezvous`. Yang diuji:
  - layout, seal, word dan jarak Hamming kode;
  - setiap penolakan `initialize`, dengan RIP di bawah minimum 0 dan 0FFDh, ujung halaman 0FFFh dan 1FFEh, serta batas 1000h, 1FFDh, FFFF_FFFCh, FFFF_FFFDh dan 1_0000_0000h, byte PAT 02h, 03h, 08h dan 86h, serta tumpang tindih di kedua ujungnya;
  - image slot yang tepat untuk setiap kind;
  - setiap aturan payload dan pendahulu;
  - ke-21 verdict tahap;
  - bacaan robek dan seal rusak;
  - prioritas `wait` di ketiga tahap;
  - tabel `lp_decision` 3 titik × 11 word;
  - setiap penolakan `apply_prepared`, `release`, `commit`, `abort` dan `cleanup_check`, dengan status dan LP yang tepat, tanpa tulisan;
  - image probe 29 byte sebagai literal;
  - setiap langkah `check_entry` dan `check_exit`;
  - alur dry run end to end, termasuk rollback;
  - 4096 LP;
  - sejak review: aturan VM_HSAVE_PA dengan fixture SME (lebar efektif 43) dan dengan space yang root-nya tidak sama dengan N_CR3, flush capability 01h tanpa FlushByAsid, `published_ok` di setiap `wait`, tumpang tindih bukti `check_exit` dengan array slot dan byte probe, seal dengan bit kind 7:4, urutan penolakan `publish`, perataan `vmcb_pa` lewat bit 11, dan abort yang tidak menulis apa pun selain word.
- **Celah test sebelum mutasi.** Analisis mutan sebelum run pertama menemukan empat celah, yang ditutup sebelum run. Dua celah lagi ditemukan run 29 dan ditutup sesudahnya: batas bawah RIP (mutan A11, kini dengan RIP 0 dan 0FFDh) dan area kontrol `probe_write` yang berisi sampah (mutan P21, kini dengan halaman yang area kontrolnya 5Ah semua).
  - Penolakan tumpang tindih bukti di `publish` tertutup penolakan payload, karena bukti yang ditolak bukan exit probe. Sekarang setiap bukti yang ditolak berisi exit probe, jadi hanya letaknya yang menolak.
  - Klausa kind di `check_entry` tidak teramati tanpa slot robek dengan layout VMCB 0.
  - Ukuran tumpang tindih output tidak terpaku di sisi output (`classify`, `wait`, `check_exit`) dan di sisi rendezvous dan slot (`probe_write`). Sejak itu setiap batas diuji dengan tumpang tindih terkecil yang diizinkan perataan objeknya (8 byte; 64 untuk array slot; 4 untuk progress `wait`; 1 untuk byte probe) dan dengan objek yang tepat bersebelahan. Untuk progress `wait` dan ujung akhir halaman VMCB, kasus itu baru ditambahkan sesudah review (TD-1, TD-2).
  - Byte PAT 86h ditambahkan, untuk membedakan mask tipe 0Fh dan 7Fh dari FFh.
- **Stack**, -O1 x86-64 (`lapisid-work/round17/stack/measure.sh`). Rantai terdalam dari setiap fungsi baru paling tinggi 472 byte (`release`, GCC 13.2) dan 304 (Clang 16). Rantai `check_launch` tidak berubah: 5896 (GCC) dan 5912 (Clang dan MSVC). Tidak ada frame yang mencapai 4 KiB.
- **Review.** Tiga reviewer independen (protokol dan APM, kontrak dan kode, test dan dokumen). Setiap temuan diperiksa ulang oleh verifikator yang mencoba membantahnya dengan harness sendiri di Clang 16 dan GCC 13. Hasilnya 21 temuan:
  - **F1 (sedang, terkonfirmasi, diperbaiki).** `check_entry` menganggap VM_HSAVE_PA tidak terjangkau guest bila lookup READ menolaknya. Di space dengan SME, alamat dengan bit di atas lebar efektif (misalnya halaman guest ditambah 2^47) ditolak lookup, padahal itu alias dari halaman yang dipetakan guest. Sekarang bit di atau di atas lebar efektif ditolak (RV13, §23.5 `check_entry` langkah 6).
  - **F2 (sedang, terkonfirmasi, diperbaiki).** Tidak ada test yang gagal bila `wait` berhenti di slot gagal pertama. Sekarang `published_ok` diperiksa di setiap `wait`, dan dua kasus per tahap menaruh slot gagal sebelum slot `PUBLISHED_OK`.
  - **F3 (dibantah verifikator, tetap diperkeras).** Bukti `check_exit` yang menimpa slot LP lain atau byte probe melanggar aturan penulis, dan setiap hasilnya gagal tertutup. Penolakan tetap ditambahkan untuk kedua tumpang tindih itu, dengan kasus tumpang tindih terkecil dan tepat bersebelahan.
  - **F4 (rendah, sebagian, diperbaiki).** Tiga kalimat header: "tidak pernah menimpa COMMIT" bergantung pada syarat initialize sekali per boot; definisi rendezvous tidak valid kini mengecualikan aturan tumpang tindih yang hanya diterapkan initialize; komentar RIP_MAX menyebut nRIP, probe_rip + 3, paling tinggi FFFF_FFFFh.
  - **D-PROT-1 (rendah, sebagian, diperbaiki di teks).** §23.3 tidak menyatakan jalan BSP bila `check_entry`-nya sendiri menolak. Bacaan yang setia tidak berakhir deadlock, tetapi teksnya kini eksplisit: BSP kembali ke A7 dan tidak pernah menjalankan B5, A9 menjalankan B6 bila BSP sudah memulai B3, dan jendela GW3 ditambahkan.
  - **D-PROT-2 (rendah, terkonfirmasi, diperbaiki).** Rujukan §15.25.5 untuk NXE dan LA57 salah; diganti §15.25.8, §15.25.3 dan §15.25.4.
  - **D-PROT-3 dan TD-11 (rendah, terkonfirmasi, diperbaiki).** RV2 melebih-lebihkan cakupan probe: #MC tidak melewati IDT dan dengan CR4.MCE 0 menjadi shutdown event, sedangkan SMI menjalankan firmware SMM lalu kembali. Header, RV2 dan §23.9 diperbaiki.
  - **D-PROT-4 (info, sebagian, diterapkan).** VM_HSAVE_PA di halaman VMCB, MSRPM, IOPM, N_CR3 atau pool NPT lolos, karena halaman LapisID memang tidak dipetakan NPT. Kontrak lama tidak menjanjikannya, tetapi aturannya kini diterapkan (RV13). Klaim HOST_STATE, halaman LP lain dan halaman rendezvous tetap OQ8.
  - **TD-1 sampai TD-13 (celah test dan dokumen; TD-2 dan TD-3 sedang, sisanya rendah atau info).** Semuanya diterapkan: tumpang tindih 4 byte untuk progress `wait` (TD-1), tumpang tindih di ujung halaman VMCB (TD-2), seal dengan bit kind 7:4 (TD-3), capability flush 01h tanpa FlushByAsid (TD-4), urutan penolakan `publish` (TD-5), perataan `vmcb_pa` lewat bit 11 (TD-6), kalimat batas tumpang tindih (TD-7), angka dan daftar batas RIP (TD-8), prefiks label RV dan GW (TD-9), dua baris tabel §23.9 dan sumber UEFI (TD-10), O16 dan O18 (TD-12), serta abort yang tidak menulis apa pun selain word (TD-13).
- **Uji mutasi** (`lapisid-work/round17/mutation/run29-sliceD-*` dan `run29b-sliceD-*`). Prediksi ditulis sebelum setiap run, dan Clang 16 serta GCC 13 memberi verdict yang identik.
  - **Run 29** (sebelum review): 461 mutan, 436 mati. Dari 25 yang bertahan, 23 sudah diprediksi bertahan:
    - 13 mutan urutan memori: barrier atau volatile dihapus, atau urutan seal atau keputusan dibalik (C17, C18, C19, C20, C20b, I40, U29, U29b, U30, E26, E27, M13, Z26). Test host berjalan satu thread, jadi mutan seperti ini tidak dapat dibunuh di sana (§23.7). C17 dan U30 kini terbunuh oleh stress test dengan thread nyata (§25).
    - 10 mutan ekuivalen (A01, A51, C13, P13, P14, P15, U23, T17, M10, Z21), masing-masing dengan alasan tertulis di file prediksi.
  - Dua sisanya, A11 dan P21, adalah celah test (lihat "Celah test" di atas). Sesudah test ditambahkan, 12 mutan di sekitarnya (A10–A16, P19–P23) dijalankan ulang dan mati semua di kedua compiler.
  - 37 mutan mati karena crash akses NULL (exit C0000005h), bukan karena `REQUIRE`. 33 di antaranya memang diprediksi crash, karena mutan itu menerima pointer NULL. Empat lainnya (U02, R05, E04 dan M04: pemeriksaan rv dihapus di `publish`, `apply_prepared`, `release` dan `commit`) diprediksi mati oleh `REQUIRE`, tetapi mati karena crash. Kematian lewat crash bergantung pada platform yang menjebak akses NULL.
  - Header: 30 probe konstanta dan layout, semua mati, sebagian sudah saat build.
  - **Run 29b** (sesudah perbaikan review): 41 mutan untuk aturan dan kasus baru: 19 aturan VM_HSAVE_PA (E01–E19, termasuk memindahkan aturan ke sebelum lookup), flush pertama tetap 03h (T01), 9 tumpang tindih `check_exit` (X05, X06, X15–X21), 3 ujung halaman `probe_write` (P01–P03), 4 `wait` (W01–W04; W04 berhenti di kegagalan pertama, F2), mask kind seal 0Fh dan 7Fh (K01, K02), perataan VMCB hanya bit 0 (V01), urutan `publish` (O01), dan abort yang menghapus byte probe (B01). Semua mati di kedua compiler di fungsi test yang diprediksi, tanpa crash.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 23.9 Verifikasi APM dan UEFI

Sebelum kode ditulis, fakta yang dipakai rancangan diperiksa terhadap APM Vol. 2 rev 3.46 dan Vol. 3 rev 3.39. Vol. 3 yang ada di workspace ternyata rev 3.10 (2005), yang belum memuat SVM, jadi rev 3.39 diunduh dari portal dokumentasi AMD. Pemeriksaan UEFI memakai EDK2 MpInitLib, dan teks protokol MP services dibaca dari `MpService.h` EDK2 (edk2-stable202611), karena unduhan spesifikasi PI dari uefi.org ditolak (HTTP 403).

| Fakta | Hasil |
|---|---|
| Kode exit: VMMCALL 81h, INIT 63h, SHUTDOWN 7Fh, NPF 400h, VMEXIT_INVALID −1 di EXITCODE 64 bit (Table C-1) | Terkonfirmasi. Kode intercept sama dengan posisi bit flag-nya (81h = vector 4 bit 1) |
| Encoding VMMCALL 0F 01 D9, VMRUN 0F 01 D8, VMLOAD 0F 01 DA (Vol. 3) | Terkonfirmasi |
| RIP tersimpan = instruksi yang di-intercept; nRIP (0C8h) = instruksi berikutnya untuk VMMCALL dengan NRIPS (§15.7.1) | Sebagian. nRIP terkonfirmasi, dan gate mewajibkan NRIPS. RIP tersimpan disimpulkan dari §15.7 (intercept terjadi sebelum hasil instruksi di-commit) dan §15.7.1 (state tersimpan adalah state saat intercept terjadi); bila salah, `check_exit` gagal tertutup |
| EXITINTINFO.V bit 31, field lain bermakna hanya bila V 1 (§15.7.2) | Terkonfirmasi |
| Format segmen VMCB, atribut C9Bh dan C93h, limit yang diekspansi, CPL di 4CBh (Table B-2) | Terkonfirmasi |
| State probe lolos pemeriksaan konsistensi VMRUN (§15.5.1); kegagalan memberi #VMEXIT(INVALID) | Terkonfirmasi. G_PAT diperiksa hanya dengan NP_ENABLE |
| VMRUN memuat DBGCTL hanya dengan virtualisasi LBR; SPEC_CTRL hanya bila virtualisasinya menyala | Sebagian. DBGCTL benar. SPEC_CTRL salah: dengan Fn8000_000A_EDX bit 20 selalu dimuat (O18) |
| Fault VMRUN; VM_HSAVE_PA = 0 | Sebagian. #UD juga di real dan virtual-8086 mode. VMRUN dengan VM_HSAVE_PA 0 hanya didefinisikan untuk SEV-SNP (#GP), jadi di luar SNP tidak didefinisikan. Karena itu `check_entry` menolak 0 (RV13) |
| CLGI/STGI dengan SVME 0; GIF 0 menahan INTR, NMI, INIT dan SMI | Sebagian. STGI tidak #UD dengan SVME 0 bila SKINIT atau SVM-Lock ada (lab: SVML 1). SMI internal hilang, dan #MC ditahan hanya bila implementasinya bisa. Efek menghapus SVME saat GIF 0 tidak didefinisikan, jadi B6 menjalankan STGI lebih dulu |
| Nested walk dengan paging guest mati: linear guest = fisik guest lewat N_CR3; NXE dan PAT dari host (§15.25) | Sebagian. Fetch juga butuh U/S 1 di setiap level dan tidak ada bit reserved. Peran LA57 host hanya disimpulkan dari "same paging mode as the VMM" |
| Event di protected mode dengan IDTR limit 0: #GP, #DF, lalu shutdown tanpa push; dengan intercept SHUTDOWN menjadi #VMEXIT(SHUTDOWN) | Terkonfirmasi untuk NMI dan exception selain #MC. #MC tidak melewati IDT (baris berikut) |
| #MC di guest dengan CR4.MCE 0 (§15.12.18) | Ditambahkan oleh review. Shutdown event; #VMEXIT(MC) hanya di prosesor yang melaporkan Fn8000_000A_EDX[HOST_MCE_OVERRIDE] (bit 23) dengan CR4.MCE host 1. Lab: EDX 101BBCFFh, bit 23 0. Error yang tidak dapat dibatasi boleh mematikan prosesor. Tidak satu pun exit probe |
| Mask NMI sesudah NMI yang berakhir sebagai #VMEXIT(SHUTDOWN) | Tidak dapat diverifikasi: APM tidak menyatakannya. IRET membersihkannya (§8.2.3), dan Table 15-13 hanya menyebut NMI "taken normally". Rujukan di catatan NMI `vmcb.h` diperbaiki |
| INTR mengikuti RFLAGS.IF guest tanpa V_INTR_MASKING dan intercept INTR (§15.21.1) | Terkonfirmasi |
| SMI di guest tanpa intercept SMI melewati SMM dan kembali ke guest | Terkonfirmasi |
| INIT dengan intercept INIT memberi #VMEXIT(INIT), tetap pending sampai STGI, dan menjadi INIT native dengan R_INIT 0 | Terkonfirmasi |
| Tanpa #DB sebelum intercept VMMCALL dengan TF 0, DR7 400h | Sebagian. DebugCtl host yang berlaku, bukan DBGCTL VMCB (O17) |
| Nilai reset DR6, DR7, RFLAGS dan CR0.ET | Terkonfirmasi |
| TLB: VMRUN tidak mem-flush saat CR0/CR3/CR4/EFER berubah; makna 01h dan 03h; INIT | Sebagian. Kedua bagian pertama benar, jadi continuation P8 butuh flush lagi. Untuk INIT, APM bertentangan (O15) |
| Urutan memori TSO dan atomisitas 8 byte (§7.1–§7.3) | Sebagian. Hanya untuk memori cacheable. Ukuran cache line dibaca dari CPUID, tidak tetap |
| Kode yang dimodifikasi LP lain butuh instruksi serialisasi; CPUID serialisasi (§7.6) | Sebagian. WRMSR ke x2APIC, SPEC_CTRL dan PRED_CMD tidak serialisasi, jadi CPUID dipakai (B3) |
| Tipe PAT valid 0, 1, 4..7 (§7.8.1) | Terkonfirmasi |
| Posisi bit EFER, CR4, CR0, RFLAGS dan EXITINTINFO | Terkonfirmasi |
| Field yang ditulis #VMEXIT: 060h, 068h, 070h–08Fh, 0C8h, 0D0h–0DFh | Sebagian. Untuk exit VMMCALL hanya byte 0D0h yang ditulis di 0D0h..0DFh. #VMEXIT juga mengosongkan EVENTINJ |
| A20 untuk RIP probe dengan bit 20 | Sebagian. Tidak ada masking A20 untuk alamat fisik guest di bawah NPT (§15.25.12) |
| UEFI: timeout `StartupAllAPs` dan perilaku saat habis; WhoAmI; IF saat prosedur AP dimulai | Sebagian. Timeout dan WhoAmI terkonfirmasi (O2, O13, RV14). PI tidak menetapkan IF saat prosedur AP dimulai, dan firmware dengan debug agent memberi IF 1 (O14) |

### 23.10 Yang belum

- **Runtime launcher** (§23.3): pemanggilan `StartupAllAPs`, prosedur LP, tulisan MSR, CLGI, VMRUN, STGI, poll wait dengan TSC, dan halt untuk hasil fatal (OQ3, milik pemilik).
- **P8:** continuation Windows, flush kedua dan TLB_CONTROL 00h, commit di runtime, serta jalur fatal dan teardown seluruh LP sesudah commit.
- **Emulasi INIT**, R_INIT dengan handler #SX LapisID, dan rute self-NMI.
- **Pemeriksaan klaim HOST_STATE** VM_HSAVE_PA (OQ8), dan alokasi, tipe memori dan pembersihan halaman probe (OQ11).
- **`check_launch` menolak grup ACTIVE** sebelum mencatat (OQ9).
- **Nilai deadline** yang diukur di mesin lab (OQ2).
- **Stress test word keputusan** multi-thread (mutan I40, E26, E27, M13 dan Z26 run 29), dan pengukuran mask NMI sesudah exit SHUTDOWN di hardware. Seqlock slot sudah diuji dengan thread nyata (§25).
- **Pasangan VMX** protokol ini, dengan bagian generik dipindah ke core.
- **Entri TLB ASID 1** yang tersisa sesudah teardown dry run.

## 24. Langkah 4 (desain B) — catatan platform bertanda tangan, pencocokan XSDT dan aturan (g) di launch (`src/firmware/platform_record/platform_record.{h,c}`, `src/vmm/svm/vmcb.{h,c}`, `tools/lapisid_platform_records.py`)

Status 2026-12-17: **host-side saja.** Bagian ini menyelesaikan §16.7 langkah 4 untuk format catatan platform, pencocokan signature XSDT persis (R13) dan aturan (g) (§16.3). Tidak ada catatan nyata yang dikumpulkan atau ditandatangani, tidak ada tabel ACPI firmware yang dibaca, dan C tidak memeriksa MAC apa pun. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat di §24.3. Tidak ada yang memerlukan tindakan pemilik sekarang. Keputusan pemilik kelak ada di §24.7.

### 24.1 Celah yang ditutup

Sebelumnya launch tidak membandingkan snapshot ACPI dengan deskripsi platform apa pun, dan aturan (g) ditunda (§21.4 J12, §21.5). Akibatnya:

- tabel dengan signature yang tidak ada di denylist langkah 10 lolos launch, misalnya deskripsi DMA remapping atau TPM dengan signature baru (§21.5 "Denylist dan namespace");
- tabel yang ditambah atau dihilangkan firmware, misalnya sesudah update BIOS atau perubahan setelan, tidak terlihat oleh launch;
- platform x2APIC tanpa deskripsi IOMMU lolos launch tanpa validasi native bahwa Windows tetap di x2APIC tanpa interrupt remapping (§16.3 (g)).

Sekarang `check_launch`:

- menolak bukti tanpa catatan platform di langkah 2 (`INVALID_ARGUMENT`, Q5);
- di langkah 8, tepat sesudah `lapisid_acpi_snapshot_check`, mewajibkan XSDT menamai persis signature yang dicatat, berurutan dan dengan jumlah yang sama. Selisih memberi `AUDIT_REQUIRED` dan catatan yang bentuknya rusak memberi `INVALID_ARGUMENT`, keduanya terhadap LP tidak dikenal;
- di langkah 11, tepat sesudah pemeriksaan mode x2APIC, mewajibkan catatan mengatestasi validasi native x2APIC tanpa deskripsi IOMMU untuk persis `logical_processor_count` LP (`AUDIT_REQUIRED`, LP tidak dikenal).

Signature yang tidak dinamai catatan kini ditolak. Signature yang dinamai catatan tetap melewati denylist langkah 10: catatan adalah allowlist signature yang diiris dengan denylist itu, dan tidak pernah mengalahkannya (Q7).

### 24.2 Struktur dan API

- **`lapisid_platform_record`** (`platform_record.h`, 1032 byte tanpa padding):
  - `xsdt_signature_count`, 1–256;
  - `x2apic_validated_lp_count`, 0 bila tidak ada validasi (g) dan selain itu 1–4096;
  - `xsdt_signatures[256][4]`. Slot k memuat signature tabel yang dinamai entri XSDT bukan nol ke-(k+1), yaitu record snapshot k+1. Setiap byte slot mulai dari `xsdt_signature_count` harus 0, agar satu daftar punya satu bentuk di memori.

  Struct ini hanya bagian catatan yang dinilai C. Catatan lengkap R2 ada di format alat (§24.4).
- **`lapisid_platform_record_validate`** memeriksa bentuk saja: NULL, jumlah 0 atau di atas 256, jumlah LP di atas 4096, dan byte bukan nol di ekor (slot berurutan, lalu byte). Semuanya `INVALID_ARGUMENT`. Nama di slot terpakai tidak dinilai (Q11).
- **`lapisid_platform_record_check_xsdt`**, kegagalan pertama menang:
  0. laporan tumpang tindih dengan input: `*record`, `*snapshot`, byte RSDP, array `tables` dalam entri utuh (juga di atas setiap batas), atau byte salah satu dari paling banyak 257 tabel pertama. Hasilnya `INVALID_ARGUMENT` tanpa tulisan;
  1. `record` atau `snapshot` NULL: `INVALID_ARGUMENT`, alasan `INVALID_ARGUMENT`;
  2. `validate` menolak catatan: `INVALID_ARGUMENT`, alasan `MALFORMED`;
  3. `lapisid_acpi_snapshot_check` menolak snapshot: status pemeriksaan itu, alasan `ACPI_INVALID`, dengan indeks tabel dari laporannya. Snapshot diperiksa ulang di sini, tidak dipercaya (Q12);
  4. `table_count − 1` bukan `xsdt_signature_count`: `AUDIT_REQUIRED`, `XSDT_COUNT`;
  5. tabel pertama dalam urutan XSDT yang signature-nya berbeda dari slotnya: `AUDIT_REQUIRED`, `XSDT_SIGNATURE`, dengan indeks tabelnya.

  Laporan `{reason, table}` (8 byte) boleh NULL, dan bila tidak NULL ditulis pada setiap return kecuali langkah 0. Alasannya `OK` 0, `INVALID_ARGUMENT` 1, `MALFORMED` 2, `ACPI_INVALID` 3, `XSDT_COUNT` 4 dan `XSDT_SIGNATURE` 5 (Q10).
- **Bukti launch** (`lapisid_svm_launch_evidence`) mendapat pointer kesembilan `platform_record` dan kini 88 byte tanpa padding. `check_launch` memberi laporan NULL (J14). Langkah 9 kini menyebut tiga pemeriksaan ACPI di langkah 8, semuanya dicatat terhadap LP tidak dikenal.

### 24.3 Keputusan delegasi (Q1–Q21)

Rancangan dipilih lewat panel tiga desain independen (minimal-first, format-first dan adversary-first) dan seorang penilai yang memeriksa setiap klaim desain terhadap repo. Minimal-first menang dengan skor 33 dari 40, format-first 29 dan adversary-first 27. Dari format-first diambil isi catatan, laporan dan pengikatan jumlah LP. Dari adversary-first diambil digest konfigurasi, penolakan kunci publik dan analisis jangkar runtime. Fakta eksternal (ACPICA, EDK2, panduan AMD) dan klaim kode diperiksa terpisah, dan cacat desain yang ditemukan verifikator diterapkan sebelum kode ditulis. Q1–Q20 berasal dari penilai, dengan koreksi verifikator pada Q7, Q18 dan Q20; Q21 diputuskan saat implementasi. Prefiks Q dicadangkan untuk potongan ini (§23.2).

| ID | Keputusan | Alasan |
|---|---|---|
| Q1 | Cakupan potongan pertama: C hanya menilai daftar signature XSDT dan jumlah LP aturan (g). Format bertanda tangan membawa seluruh catatan R2 | §16.7 langkah 4 meminta format, pencocokan, aturan (g) dan pencocokan XSDT persis, dan snapshot yang dicocokkan sudah ada (§21). Identitas firmware butuh SHA-256 atau salinan SMBIOS di C. Perbandingan PCI, _CRS, non-RAM dan hot-plug butuh bukti yang belum dikumpulkan platform layer. Struct C untuk data yang tidak dibandingkan hanya menambah byte mati di TCB tanpa test yang dapat gagal |
| Q2 | Modul freestanding baru `src/firmware/platform_record/platform_record.{h,c}`, dipanggil `check_launch` | Catatan akan tumbuh melampaui ACPI (PCI, SMBIOS, non-RAM). Modul dengan alasan dan laporannya sendiri dapat diuji terpisah, seperti `acpi_tables` dan `madt` |
| Q3 | Struct tetap 1032 byte tanpa pointer; slot yang tidak terpakai nol; kapasitas `LAPISID_ACPI_TABLE_MAX` | Tanpa alokasi, dan tanpa permukaan NULL atau tumpang tindih tambahan. 256 slot memuat setiap snapshot yang diterima pemeriksaan ACPI. Ekor nol memberi satu bentuk per daftar |
| Q4 | Pencocokan XSDT di langkah 8, tepat sesudah `lapisid_acpi_snapshot_check` dan sebelum `lapisid_madt_check`; statusnya diteruskan dan dicatat terhadap LP tidak dikenal | Selisih dengan catatan bertanda tangan berarti bukti bertentangan dengan deskripsi pemilik (`AUDIT_REQUIRED`, J3). Di tempat ini selisih itu tidak dapat tertutup `UNSUPPORTED` dari `madt_check` (wakeup mailbox, kapasitas) atau dari pencocokan daftar firmware (MP disabled atau unhealthy, Online Capable). Hanya `UNSUPPORTED` pemeriksaan snapshot sendiri (RSDP Revision 0, kapasitas) yang datang lebih dulu, karena pencocokan butuh snapshot yang sudah diperiksa |
| Q5 | Catatan NULL ditolak di langkah 2 (`INVALID_ARGUMENT`). Penolakan R13 untuk catatan yang tidak ada, tidak bertanda tangan atau gagal autentikasi menjadi kewajiban platform layer (§24.6) | C tidak pernah melihat MAC, jadi tidak dapat membedakan catatan bertanda tangan dari yang tidak. Satu-satunya penolakan ketiadaan yang jujur di C adalah pemeriksaan argumen, dan setiap pointer bukti lain kecuali `device_cuts` sudah ditolak di langkah 2 |
| Q6 | Pencocokan persis: jumlah dulu, lalu byte setiap slot dengan tabel yang dinamai entri XSDT bukan nol ke-j, berurutan. Entri nol dilewati (J5). Selisih pertama dilaporkan | R13 meminta pencocokan persis. EDK2 memasang tabel dengan menambahkannya di akhir, dengan FADT selalu di entri 0, jadi urutan mencerminkan pemasangan dan urutan yang berubah berarti ada yang berubah. Kelipatan juga dihitung, karena platform dapat punya dua SSDT. Alamat, field OEM dan panjang tidak termasuk, karena berubah oleh sebab yang dicakup identitas firmware. Bila run koleksi berulang menunjukkan urutan tidak stabil, cadangannya perbandingan multiset, yang diputuskan dan dicatat saat itu |
| Q7 | Catatan adalah allowlist signature yang diiris dengan denylist langkah 10, dan tidak pernah mengalahkannya. Catatan menamai apa pun yang dinamai XSDT, termasuk TPM2 | Dengan fTPM menyala (E4), XSDT lab menamai TPM2. Catatan nyata harus menamainya agar cocok, dan launch tetap `UNSUPPORTED` di langkah 10 sampai handler TPM ada. docs/02 §6 melarang passthrough TPM, dan tahap IOMMU belum ada. Test urutan menunjukkan pembagiannya: TPM2 hanya di snapshot memberi `AUDIT_REQUIRED` dari pencocokan, TPM2 di keduanya memberi `UNSUPPORTED` dari denylist |
| Q8 | Aturan (g) inline di langkah 11, tepat sesudah pemeriksaan x2APIC: `x2apic_validated_lp_count` yang bukan `logical_processor_count` memberi `AUDIT_REQUIRED` terhadap LP tidak dikenal. Aturan ini tanpa syarat, karena langkah 10 sudah menolak setiap deskripsi IOMMU. Langkah yang kelak melonggarkan langkah 10 wajib mempertahankan (g) untuk setiap konfigurasi tanpa IVRS | J12 dan §16.3 menetapkan tempat dan statusnya. Validasi yang tidak ada adalah celah audit yang ditutup validasi tercatat, bukan konfigurasi yang tidak ditangani. Satu perbandingan mencakup "tidak ada validasi" (0 tidak pernah sama dengan 1–4096) dan "validasi untuk jumlah LP lain" (SMT atau core diubah). Syarat `acpi.iommu` akan selalu benar sekarang, jadi mutannya ekuivalen |
| Q9 | Yang diikat atestasi (g). Di C: catatan secara utuh (yang diautentikasi platform layer), daftar XSDT persisnya (bersama langkah 10 berarti tanpa deskripsi IOMMU) dan jumlah LP grup. Di alat: `x2apic_validation` = `{validation_id, logical_processor_count, configuration_sha256}`, dengan `configuration_sha256` = SHA-256(`LAPISID-PLATFORM-CONFIG-V1\0` ‖ konfigurasi kanonik) dari payload yang sama. Alat menolak validasi di catatan yang menamai IVRS, DMAR, IORT, RIMT, IOVT atau VIOT | Menjawab §21.8 "apa persisnya yang diikat atestasi (g)": "konfigurasi persis itu" berarti seluruh konfigurasi. Pemilik mencatat digest saat validasi dengan `config-digest`, sehingga penandatanganan ulang konfigurasi yang berubah tidak dapat diam-diam membawa atestasi lama. Digest membuktikan konfigurasi mana yang dinamai atestasi, bukan bahwa validasi terjadi; itu tetap tindakan pemilik §16.6 butir 6 |
| Q10 | Alasan dan laporan seperti §24.2. Laporan ditulis pada setiap return kecuali tumpang tindih. Helper tumpang tindih disalin dari `acpi_tables.c`, seperti `acpi_tables.c` menyalin milik `madt.c` | Konvensi repo (`acpi_tables.h`, `madt.h`, `firmware_lp_match.h`). Alasan membedakan `XSDT_COUNT` dari `XSDT_SIGNATURE`, yang statusnya sama: tanpa itu mutan yang menghapus perbandingan jumlah lolos pada catatan yang kurang satu entri |
| Q11 | `validate` memeriksa struktur saja | Nama tidak valid, "FACS", "S3PT" atau empat byte nol di slot terpakai tidak pernah sama dengan tabel yang diterima pemeriksaan snapshot (J8, J16), jadi `check_xsdt` tidak pernah memberi `OK` untuk catatan yang memuatnya. Alasannya `XSDT_SIGNATURE` bila snapshot dan jumlahnya lolos; bila tidak, alasan pemeriksaan yang lebih awal yang dilaporkan: `INVALID_ARGUMENT` untuk snapshot NULL, `MALFORMED` untuk catatan yang juga rusak, `ACPI_INVALID` atau `XSDT_COUNT` (review QC-3, QD-7; verifikasi ronde 2, F6). Alat menolak nama seperti itu sebelum menandatangani. Aturan ekor menangkap decoder yang menulis melewati jumlah |
| Q12 | `check_xsdt` menjalankan `lapisid_acpi_snapshot_check` sendiri atas inventaris dan laporan lokal | `OK`-nya berdiri sendiri, dan modul aman dipanggil sendirian (L1). Biayanya satu pass checksum tambahan atas tabel saat launch, dan frame `check_xsdt` sendiri (§24.8) |
| Q13 | Envelope `{schema_version 1, payload, authentication {algorithm "HMAC-SHA256", key_id, mac}}`. MAC = HMAC-SHA256(K, `LAPISID-PLATFORM-RECORD-V1\0` ‖ payload kanonik), dengan JSON kanonik dan pembaca ketat yang sama dengan bundle CPU | Pola bundle CPU v2 (docs/16 §1). Domainnya berbeda dari `LAPISID-CPU-REFERENCE-V2\0` mulai byte 8, jadi tidak ada MAC yang berlaku lintas jenis bundle. Kedua bundle dipisah karena berubah oleh sebab berbeda: referensi CPU oleh microcode, catatan platform oleh firmware dan perangkat |
| Q14 | Payload = `{record_id, sensitivity, firmware, acpi, root_bridges, pnp0c02, non_ram, pci_functions, hotplug_ports, tunnel_hosts, x2apic_validation}` | Persis enam butir R2 ditambah (g): jendela _CRS per root bridge seperti yang dievaluasi Windows (R8 butuh jendela per bridge), resource PNP0C02 sebagai himpunan kanonik, non-RAM yang dibagi menjadi bagian memory map dan bagian GCD, identitas PCI tanpa serial (tanpa DSN dan subsystem ID), serta port hot-plug dan host tunnel sebagai rujukan ke inventaris. Kasus R13 "tanpa jendela _CRS" ditolak alat lewat syarat minimal satu jendela memori |
| Q15 | Tidak ada jalur runtime yang memercayai HMAC catatan. Sebelum launcher ada, pemilik memilih jangkarnya (§24.7). Kunci HMAC tidak pernah berada di tempat yang dapat dibaca administrator guest: tidak di ESP, tidak di USB, dan tidak di variabel boot services selama Secure Boot mati | HMAC simetris: siapa pun yang dapat membaca kunci dapat memalsukan catatan apa pun, dan administrator guest adalah lawan yang dihadapi LapisID. Jadi `OK` dari C hanya berarti "catatan yang diserahkan ke LapisID mendeskripsikan snapshot ini". Secure Boot dan penanganan kunci butuh persetujuan pemilik |
| Q16 | `sensitivity` bernilai `synthetic-public` atau `host-private`. `host-private` mewajibkan `firmware_sha256` bukan nol. Alat menolak menandatangani atau memverifikasi catatan `host-private` dengan kunci test publik (byte 00h–1Fh) atau dengan key id fixture `lab-platform-signer-v1`. Fixture sintetis memakai ulang `tests/fixtures/cpu-reference-signing.lab.hex` | Mencerminkan alat CPU dan mencegah data nyata ditandatangani dengan kunci publik. Satu file kunci publik cukup karena domainnya berbeda |
| Q17 | Angka adalah integer JSON. Setiap range alamat berukuran minimal 1 dan berakhir paling tinggi di 2^52; range I/O paling tinggi di 10000h. Daftar harus kanonik: terurut, disjoint, dan tetangga bertipe sama sudah digabung. Alat menolak input yang tidak kanonik, tidak menormalkannya | Integer sesuai skema CPU, dan batas 2^52 membuat setiap nilai eksak di double IEEE-754. Bentuk kanonik memberi satu encoding per himpunan, jadi satu MAC per himpunan. Penanda tangan yang menormalkan akan menandatangani sesuatu yang tidak ditulis kolektor. Skema memakai minimum/maximum sebagai dokumentasi; Python yang menegakkan rentangnya |
| Q18 | Tidak ada relaksasi langkah 10 (handler TPM, tahap IOMMU), dan tidak ada catatan nyata dengan `x2apic_validation` bukan null, sebelum C membandingkan setiap bagian yang dicakup atestasi (g): identitas firmware, daftar non-RAM, inventaris PCI dengan port hot-plug dan host tunnel, cakupan _CRS (R8), dan pengikatan CPU (Q21). Kontrak `vmcb.h` langkah 10 dan 11 menyebutnya, sesudah koreksi review QC-1 | Tanpa itu, platform yang perangkat atau resource-nya berubah sementara daftar XSDT, identitas firmware dan jumlah LP tetap sama (kartu PCIe atau host USB4 ditambah, Above-4G decoding diubah, perangkat onboard dimatikan) akan lolos `check_launch`, termasuk (g), dengan atestasi untuk konfigurasi lain. Penandatanganan ulang sesudah update BIOS (§16.6 butir 10) hanya prosedur. Langkah 10 bukan penjaga (g): ia hanya membaca signature XSDT, jadi di platform yang XSDT-nya tidak menamai tabel TPM atau IOMMU ia tidak menolak apa pun. Sampai §27, yang menahan atestasi basi atau sintetis ada di luar C: alat tidak menandatangani atau memverifikasi catatan `host-private` yang membawa atestasi (Q21), dan platform layer wajib menolak catatan sintetis dan catatan di bawah kunci publik (§24.6). Sejak §27 langkah 11 sendiri juga menolak atestasi yang mencakup bagian yang belum dibandingkan C, lewat kata `attested_parts` (FW13); catatan sintetis dan catatan di bawah kunci publik tetap hanya ditolak di luar C, karena C tidak melihat MAC (Q5, Q15) (review kedua FZ-D-10). Di PC lab fTPM tetap menyala (E4), jadi langkah 10 tetap `UNSUPPORTED` di sana |
| Q19 | Catatan fixture launch menamai "FACP", "APIC", "HPET" dan memvalidasi 2 LP, sehingga setiap `OK` yang ada tetap `OK`. Kasus J12 tanpa validasi kini `AUDIT_REQUIRED`. `launch_acpi_add` ikut menambah nama ke catatan, dan pertukaran MADT-pertama ikut menukar catatan | Churn minimal di test CRLF yang besar, sambil memenuhi kewajiban J12 (§21.5) secara eksplisit. `launch_expect_with` sudah membandingkan `launch_data` dengan memcmp, jadi imutabilitas catatan ikut teruji |
| Q20 | Uji mutasi run 31 untuk C dan run 30 untuk alat, dengan prediksi ditulis sebelum run dan verdict Clang 16 dan GCC 13 dibandingkan. Keputusan dicatat sebagai Q1–Q21 di §24, dan R12, R13, §16.3, §16.5–§16.7, §21.5 dan §21.8 merujuk ke sini | Praktik repo (§21.7, §22.6, §23.8). Rancangan penilai menyebut run 29, yang ternyata sudah dipakai §23 |
| Q21 | Diputuskan saat implementasi: semua bagian yang dicakup atestasi (`ATTESTED_PARTS`, yaitu setiap bagian konfigurasi ditambah CPU) harus sudah dibandingkan C (`C_COMPARED_PARTS`: semula hanya `acpi`, sejak §27 `acpi` dan `firmware`) sebelum catatan `host-private` boleh membawa atestasi. Format v1 tidak mengikat CPU | Menegakkan Q18 di alat, bukan hanya di prosedur: alat menolak menandatangani atau memverifikasi catatan `host-private` dengan `x2apic_validation` bukan null. Sampai §27, atestasi (g) di C mengikat jumlah LP saja, jadi penggantian CPU dengan jumlah LP yang sama, atau SMT mati dibanding separuh core dengan jumlah yang sama, akan mewarisi atestasi, sementara bundle CPU ditandatangani ulang terpisah dari catatan platform. Sejak §27 langkah 11 juga menolak cakupan yang memuat bagian yang belum dibandingkan C, termasuk `cpu`, jadi setiap atestasi v1 ditolak (FW13). Pengikatan CPU (misalnya signature model dan Fn8000_0008_ECX dibandingkan dengan profil di langkah 11) menjadi bagian perbandingan yang ditunda. Setiap commit yang memasang perbandingan menambahkan bagiannya ke `C_COMPARED_PARTS` dan ke `LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED` (§27, FW14) |

### 24.4 Format catatan, alat dan fixture

- **Skema** `schemas/platform-record.schema.json` dan **alat** `tools/lapisid_platform_records.py` (hanya stdlib, pembaca JSON proyek dan penulis bersama `tools/lapisid_files.py`, §26). Alat tidak mengakses hardware dan tidak membaca path `lab-output` dengan sendirinya. Perintahnya:
  - `sign PAYLOAD --key-file K --key-id ID --output OUT [--force] [--accept-unknown-signature SIG ...]`: memvalidasi payload, menandatangani dan memverifikasinya kembali, lalu menulis bundle utuh atau tidak sama sekali (review QT-5, verifikasi ronde 2 QF-1 sampai QF-6):
    - `--output` yang tidak menamai file ditolak sebelum apa pun ditulis: nama kosong (juga `.`), `..`, folder yang sudah ada, dan di Windows nama dengan `:`, yang menunjuk stream NTFS file lain. Sejak §26 (WR6) juga nama lain yang tidak disimpan Windows sebagaimana diberikan, dan sejak WR17 nama yang berakhiran pemisah folder atau `.`. Penolakannya terjadi sebelum folder apa pun dibuat;
    - teksnya ditulis ke file baru `.lapisid-<128 bit acak dalam hex>.tmp` di folder output, yang dibuat eksklusif. Panjang namanya tetap, jadi nama output sampai 255 karakter tetap dapat ditulis. Teks di-flush dari buffer Python dan di-fsync ke disk, baru kemudian file itu diberi nama akhir;
    - tanpa `--force` file yang sudah ada tidak pernah diganti. Di Windows dipakai `os.rename`, yang menolak nama yang sudah ada. Di luar Windows dipakai hard link. Di filesystem tanpa hard link (`EPERM`, `ENOTSUP`, `EOPNOTSUPP` atau, sejak §26 (WR19), `ENOSYS`: FAT, exFAT, sebagian share jaringan, FUSE tanpa operasi link) teksnya ditulis ke file baru yang hanya dibuat bila namanya bebas, dan file itu dihapus lagi bila penulisannya gagal;
    - dengan `--force` bundle lama baru diganti sesudah yang baru lengkap (`os.replace`);
    - penggantian nama dan penghapusan yang ditolak Windows karena file sedang dibuka proses lain dicoba hingga 10 kali seluruhnya (9 percobaan ulang berjeda 0,1 detik);
    - pada kegagalan apa pun, termasuk interupsi, file sementara dihapus. Bila penghapusan itu juga gagal, baris `[FAIL]` menyebut nama file yang tertinggal, hanya bila file itu memang ada;
    - bundle baru bermode 0600 di sistem yang memakai mode, dan bundle yang diganti `--force` mempertahankan mode bundle lama di POSIX. Di Windows keduanya mendapat ACL warisan folder, bukan ACL yang dipasang manual pada bundle lama (QF-1);
  - `verify BUNDLE --key-file K [--key-id ID]`: autentikasi lalu validasi. Tanpa `--key-id` key id apa pun diterima, kecuali key id fixture untuk catatan `host-private`;
  - `config-digest PAYLOAD`: mencetak digest konfigurasi untuk atestasi (g), tanpa kunci. Payload `host-private` ditolak selama catatan nyata belum boleh membawa atestasi (Q21), karena digestnya sidik jari platform yang belum berguna (review QT-4). Teks bantuannya menyebut penolakan itu (QF-7).

  Pada payload yang membawa atestasi, alasan cakupan (Q21) dilaporkan lebih dulu daripada deskripsi IOMMU dan digest yang berbeda, karena `config-digest` menolak payload seperti itu sehingga digest-nya tidak dapat diperbaiki pemilik (QF-8). Alat-alat Python ini butuh Python 3.11 atau lebih baru (`BaseException.add_note`, QF-9).

  File kunci berisi tepat 64 digit hex yang boleh dikelilingi spasi, dan boleh diawali BOM UTF-8 (yang ditulis Windows PowerShell 5.1 dengan `-Encoding utf8`) sebelum spasi apa pun. BOM sesudah spasi ditolak (verifikasi ronde 2, F9). File yang tidak dapat dibaca dilaporkan sebagai itu, tanpa isinya (review QT-8).
- **Payload** (Q14): `firmware.firmware_sha256`; `acpi.xsdt_signatures`; `root_bridges` dengan segment, rentang bus, jendela memori dan I/O; `pnp0c02` (memori dan I/O); `non_ram` (`memory_map` bertipe UEFI non-RAM dan selaras halaman, serta `gcd`); `pci_functions` (segment, bus, device, function, vendor, device, class, revision, header type); `hotplug_ports` dan `tunnel_hosts` sebagai rujukan ke inventaris; dan `x2apic_validation` (Q9) atau null. `firmware_sha256` adalah digest SMBIOS type 0 dari docs/16 §1: SHA-256 atas `LAPISID-FIRMWARE-SMBIOS0-V1\0`, lalu Vendor, BIOS Version dan BIOS Release Date yang masing-masing diikuti NUL. Nilainya sama dengan yang dihitung `tools/lapisid_lab_reference.py` untuk bundle CPU v2 dari firmware yang sama (review QT-7).
- **Aturan alat** di luar skema:
  - integer dan daftar kanonik (Q17);
  - signature XSDT: empat karakter nama ACPI, tanpa "FACS" dan "S3PT" (J16), paling banyak 256. Signature di luar 84 nama entri XSDT yang didefinisikan ACPICA a918446f (`actbl.h`, `actbl1.h`–`actbl3.h`: 91 nilai empat karakter tanpa `ACPI_UNDEFINED_TABLES`, dipaku utuh oleh test, dikurangi DSDT, RSDT, XSDT, XXXX, FACS, S3PT dan CDAT). CDAT dilaporkan perangkat CXL lewat mailbox DOE dan tidak punya header ACPI (`ACPI_TABLE_CDAT` diawali Length), dan `utcksum.c` menyatakan CDAT tidak ada di RSDT/XSDT (review QT-3) hanya ditandatangani bila penanda tangan menyebutnya dengan `--accept-unknown-signature` sesudah menilai tabelnya. Penerimaan yang tidak sesuai satu pun signature tak dikenal di payload juga ditolak, agar tidak ada daftar penerimaan tetap. Tujuannya agar catatan tidak dapat meloloskan tabel yang tidak dikenal denylist (§21.5) tanpa penilaian;
  - tepat satu "APIC" di daftar XSDT, seperti J9;
  - root bridge naik menurut segment lalu bus awal, dengan rentang bus disjoint per segment. Jendela memori dan I/O kanonik per bridge, disjoint antar bridge, setiap jendela memori, PNP0C02 dan non-RAM berakhir paling tinggi di 2^52 dan setiap range I/O paling tinggi di 10000h. Minimal satu jendela memori di seluruh root bridge (R13 "tanpa jendela _CRS");
  - fungsi PCI naik ketat menurut BDF (jadi unik), dengan vendor 0001h–FFFEh, layout header 0, 1 atau 2, dan bus di dalam rentang root bridge segment-nya. Rujukan hot-plug dan tunnel naik, unik dan menunjuk fungsi yang ada; port hot-plug harus berlayout header 1 (bridge PCI-ke-PCI);
  - `x2apic_validation` (Q9, Q21) dan sensitivitas (Q16).
- **Fixture** `tests/fixtures/platform-record.lab.json`: keluaran `make_lab_payload()` yang ditandatangani kunci publik dengan key id `lab-platform-signer-v1`, `sensitivity` `synthetic-public`: 6 signature XSDT, satu root bridge, empat fungsi PCI dengan vendor 1234h, satu port hot-plug, dan validasi x2APIC untuk 4 LP. Test `test_committed_fixture_matches_generator` memastikan isinya sama persis dengan generator. Regenerasi dari root repo:

  ```
  python -c "import sys; sys.path.insert(0, 'tools'); from lapisid_platform_records import make_lab_payload, build_signed_record, load_platform_key, FIXTURE_KEY_ID; from lapisid_profiles import write_json_lf; write_json_lf('tests/fixtures/platform-record.lab.json', build_signed_record(make_lab_payload(), load_platform_key('tests/fixtures/cpu-reference-signing.lab.hex'), FIXTURE_KEY_ID))"
  ```

  Perintah ini menghasilkan file yang identik byte demi byte dengan fixture yang di-commit (diperiksa 2026-12-17). Verifikasinya: `python tools/lapisid_platform_records.py verify tests/fixtures/platform-record.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-platform-signer-v1`.
- **Privasi.** Catatan nyata berisi BDF, ID perangkat dan alamat jendela, jadi bersifat `host-private`: hanya di `lab-output`, tidak pernah di Git, test, dokumen atau prompt. Keluaran `config-digest` atas payload nyata adalah sidik jari platform yang stabil dan diperlakukan seperti identifier. Selama Q21 menolak atestasi di catatan nyata, `config-digest` menolak payload `host-private` sama sekali. Agen tidak membaca catatan nyata maupun kunci penandatanganannya.

### 24.5 Yang dibuktikan dan yang tidak

`OK` dari `check_launch` kini juga berarti:

- bukti membawa catatan platform yang bentuknya valid;
- XSDT snapshot menamai, lewat entri bukan nolnya dan berurutan, persis signature catatan, termasuk yang berulang;
- catatan mencatat validasi (g) untuk persis jumlah LP grup.

Yang tidak dibuktikan:

- **Keaslian catatan.** C tidak memeriksa MAC. Sampai jangkar runtime ada (Q15, §24.7), catatan hanya sepercaya penyimpanan kuncinya, dan `OK` hanya berarti catatan yang diserahkan ke LapisID mendeskripsikan snapshot ini.
- **Bagian catatan lainnya.** Daftar non-RAM, inventaris PCI, port hot-plug, host tunnel, cakupan _CRS dan pengikatan CPU belum dibandingkan (Q1, Q18, Q21). Identitas firmware dibandingkan sejak §27.
- **Asal snapshot.** Pencocokan mempersempit, tetapi tidak menutup, celah §21.5: tabel yang dipasang sesudah snapshot dan perangkat yang hanya ada di namespace tetap tidak terlihat.
- **Bahwa validasi terjadi.** Digest konfigurasi membuktikan konfigurasi mana yang dinamai atestasi, bukan bahwa validasi native dilakukan (§16.6 butir 6).

### 24.6 Kewajiban platform layer

- Autentikasi catatan sebelum mendekode bagian C-nya, dan tolak dengan `AUDIT_REQUIRED` sebelum `check_launch`: catatan yang tidak ada, tidak bertanda tangan atau gagal autentikasi; catatan `synthetic-public`; catatan yang MAC-nya berlaku di bawah kunci test publik (byte 00h–1Fh); dan catatan dengan key id fixture `lab-platform-signer-v1` (Q5, Q16). Catatan nyata wajib memakai key id lain.
- Dekode bagian C apa adanya: signature dalam urutan `acpi.xsdt_signatures`, ekor nol, dan `x2apic_validated_lp_count` dari `x2apic_validation.logical_processor_count`, atau 0 bila null.
- Jangan mengubah catatan sampai `check_launch` selesai.
- Sampai jangkar Q15 ada, tidak ada jalur runtime yang boleh memperlakukan MAC yang lolos sebagai bukti keaslian.

### 24.7 Keputusan pemilik kelak: jangkar runtime (Q15)

Tidak diputuskan di potongan ini dan tidak memblokir pekerjaan host-side. Pilihannya, untuk dinilai pemilik sebelum launcher ada:

1. catatan dikompilasi ke loader yang ditandatangani Secure Boot;
2. tanda tangan asimetris yang diverifikasi loader;
3. kunci yang di-seal ke TPM pada PCR 7 (Secure Boot) dan pengukuran loader, dengan PCR di-extend sesudah unseal.

Satu keputusan harus mencakup kedua jenis bundle: decoder runtime bundle CPU v2 (§12.7) punya kelemahan kunci simetris yang sama, sehingga pengikatan topologi GATE4-01 tetap dapat dipalsukan walaupun catatan platform sudah berjangkar. Ketiga pilihan menyentuh Secure Boot, TPM atau kunci, jadi masing-masing butuh persetujuan pemilik.

### 24.8 Bukti

- **Test native.** `REQUIRE` naik dari 4127 ke 4257, dan fungsi test dari 92 ke 98. Yang diuji:
  - `test_platform_record_layout`: ukuran 1032 dan 8 byte, offset, konstanta dan nilai alasan;
  - `test_platform_record_validate`: jumlah 1, 255 dan 256 diterima, 0, 257 dan UINT32_MAX ditolak; jumlah LP 0, 1 dan 4096 diterima, 4097 dan UINT32_MAX ditolak; setiap byte slot pertama sesudah jumlah, byte 3 slot terakhir, dan byte 0 slot terakhir pada jumlah 255; catatan nol dan NULL. Setiap kasus juga memeriksa bahwa tidak ada yang ditulis;
  - `test_platform_record_match`, atas fixture snapshot ACPI tujuh record (§21.7) dan catatan enam nama: entri XSDT nol di awal, tengah, akhir dan ketiganya; nama berulang; jumlah kurang satu dan lebih satu, dan tabel ketujuh yang belum dinamai catatan; bit 0 setiap byte setiap nama; urutan tertukar di catatan, di snapshot, dan di keduanya; dua nama berbeda (yang pertama dilaporkan); tabel snapshot yang berganti nama dengan checksum benar; nama yang tidak dinilai `validate` ("FACS", huruf kecil, empat byte nol); serta 256 tabel, nama terakhir berbeda, 255 nama, dan entri XSDT ke-257 yang ditolak pemeriksaan snapshot. Setiap kasus diperiksa dengan dan tanpa laporan, beserta alasan, indeks tabel dan imutabilitas input;
  - `test_platform_record_refusals`: NULL, catatan rusak, penolakan snapshot dengan status dan indeksnya, serta urutan (snapshot NULL sebelum catatan rusak, catatan rusak sebelum XSDT rusak, XSDT rusak sebelum jumlah yang berbeda, jumlah sebelum nama). Sesudah analisis mutan ditambah: array tabel NULL dengan jumlah tabel fixture (7; dengan jumlah 0 loop tumpang tindih tidak pernah membaca array itu, jadi R13 run 31 lolos), dan laporan yang berada 4 byte sebelum tabel pertama pada jumlah 0;
  - `test_platform_record_overlaps`, dengan penempatan selaras 4 byte: laporan yang masuk 4 byte ke setiap input dari depan dan dari belakang ditolak tanpa tulisan, dan yang bersentuhan di kedua ujungnya ditulis. Inputnya catatan (1032 byte utuh), record snapshot, RSDP menurut `rsdp_length`, record tabel, XSDT dan MADT menurut panjang record-nya. Record tabel dihitung dalam entri utuh juga di atas batas (laporan di record 257 dari hitungan 300 ditolak), dan byte paling banyak 257 record dibaca (pada hitungan UINT32_MAX, laporan di byte record 256 ditolak, di byte record 257 mendapat penolakan hitungan dari pemeriksaan snapshot);
  - launch: catatan NULL di langkah 2 untuk grup VMX dan SVM; selisih jumlah dan nama (`AUDIT_REQUIRED`) dan catatan rusak (`INVALID_ARGUMENT`) di langkah 8; aturan (g) dengan 0, 1, 3, 4096 dan 4097 LP; urutan (g) terhadap penolakan TPM, zona, x2APIC dan VMCB; TPM2 di catatan dan snapshot (`UNSUPPORTED`) dibanding hanya di snapshot (`AUDIT_REQUIRED`); serta rollback setiap LP pada setiap penolakan. Sesudah review ditambah: struktur MADT ketiga dengan Flags 0 (prosesor yang tidak ada), sehingga daftar MADT berisi 3 untuk grup 2 LP, dengan validasi 2 LP yang diluncurkan dan 3 LP yang ditolak (QC-2); dan catatan tanpa nama (jumlah 0) untuk grup SVM di langkah 8 (`INVALID_ARGUMENT`, QD-5).
- **Test Python.** 44 test baru di `tests/unit/test_platform_records.py` (total 232; empat ditambah verifikasi ronde 2, di bawah): fixture dan generator, pemisahan domain MAC, tamper, kunci, skema ketat, signature XSDT, integer, range I/O, daftar kanonik pada granularitas byte, batas daftar, tipe memory map dan GCD, root bridge, inventaris PCI, rujukan, validasi x2APIC, digest konfigurasi, `host-private`, CLI, pembaca ketat, bentuk kanonik, konstanta yang sama dengan C, tidak ada field identifier di payload, cakupan atestasi (Q21), key id fixture, daftar signature ACPICA, signature tak dikenal, payload hasil verify yang terlepas dari dokumen input, dan input rusak yang ditolak tanpa traceback. Delapan di antaranya ditambah sesudah review: kunci test publik yang sama dengan file kunci yang di-commit (QT-1), `config-digest` yang menolak payload `host-private` (QT-4), bundle yang ditulis utuh atau tidak sama sekali di bawah kegagalan yang disuntikkan (QT-5), percobaan ulang saat file dipegang proses lain, batas setiap integer skema yang dibaca dari skema itu sendiri (QT-6), `record_id` (QT-6), key id fixture tanpa `--key-id` (QD-3), serta pola digest firmware dan minimum inventaris PCI (QD-4). Test lama ikut diperketat: `verify` lewat CLI dengan key id lain (QT-2), BOM dan file kunci yang tidak terbaca (QT-8), CDAT dan teks NOTE (QT-3), serta seluruh daftar ACPICA (QT-6).
- **Stack**, -O1 x86-64 (`lapisid-work/round17/stack/measure.sh`):
  - rantai lewat `lapisid_platform_record_check_xsdt` 2808 byte (GCC 13.2) dan 2624 (Clang 16, juga target MSVC): frame `check_launch` 2416 dan 2392, ditambah `check_xsdt` 392 dan 232 (frame sendiri 144 dan 88, ditambah `lapisid_acpi_snapshot_check`);
  - rantai terdalam tidak berubah, lewat `lapisid_mtrr_map_build`: 5896 (GCC) dan 5912 (Clang);
  - tidak ada frame yang mencapai 4 KiB.
- **Review.** Tiga reviewer independen (kontrak C, alat dan skema, test dan dokumen) memeriksa potongan ini dengan mutan dan harness sendiri di salinan terpisah, dan setiap temuan diuji verifikator yang mencoba membantahnya. Yang diterapkan:
  - **QC-1** (terbukti sebagian, rendah): kontrak langkah 10 `vmcb.h` mengklaim langkah 10 mencegah peluncuran dengan atestasi untuk konfigurasi lain. Itu salah, karena langkah 10 hanya membaca signature XSDT. Kontrak langkah 10 dan 11 serta Q18 kini menyebut penjaga yang sebenarnya, yaitu alat dan platform layer. Opsi kedua reviewer, kata "bagian yang diatestasi" di struct C, ditunda (§24.9): opsi itu mengubah layout 1032 byte yang dipaku, sementara C belum membandingkan bagian non-ACPI apa pun;
  - **QC-2/QD-2** (terbukti): aturan (g) yang dibandingkan dengan `madt_processor_count` lolos seluruh test, karena setiap kasus memakai MADT dua struktur untuk dua LP. Test baru memakai struktur ketiga dengan Flags 0;
  - **QC-3, QD-7, QD-8** (terbukti, info): kalimat kontrak yang kurang tepat di `platform_record.h`, `vmcb.h` langkah 2 dan README fixture. Kewajiban platform layer kini ditulis sebagai kewajiban yang belum dibangun;
  - **QD-1**: sudah tertutup oleh test celah R13 run 31, karena reviewer memeriksa pohon sebelum test itu. Test gandanya tidak dipertahankan;
  - **QD-3 sampai QD-6**: key id fixture tanpa `--key-id`, pola `firmware_sha256` dan minimum `pci_functions`, catatan tanpa nama untuk grup SVM, serta teks bantuan CLI;
  - **QT-1 sampai QT-8** (terbukti, kecuali QT-7 yang terbukti sebagian dan tertutup oleh §24 ini): §24.4 dan test Python di atas. Repro: test review ini dijalankan terhadap alat sebelum perbaikan dan gagal 13 kali (9 failure dan 4 error), tepat di CDAT, `config-digest`, penulisan bundle (termasuk percobaan ulangnya) dan pemuat kunci (verifikasi ronde 2, F3).

  Kelemahan yang sama dengan QT-5 dan QT-8 juga ada di `tools/lapisid_reference_profiles.py` (`_write_new_json` dan `load_reference_key`). Kelemahan itu sudah ada sebelum potongan ini, dicatat di §24.9 dan diperbaiki di §26.
- **Verifikasi ronde 2.** Tiga pemeriksa independen (perbaikan kode, dokumen, test) memeriksa perbaikan review di atas, masing-masing dengan verifikator yang mencoba membantah temuannya. Semua temuan terbukti, dan tidak ada yang dibantah. Yang diterapkan:
  - **QF-1 sampai QF-6** (rendah dan info, penulisan bundle): file sementara `.<output>.<hex>.tmp` dari perbaikan QT-5 membuat nama output 218 sampai 255 karakter gagal (QF-3), `--output .` berakhir dengan traceback (QF-4), catatan sisa file muncul juga untuk file yang tidak pernah dibuat dan nama stream NTFS lolos (QF-2), filesystem POSIX tanpa hard link menolak setiap bundle baru (QF-5), dan folder sebagai output mendapat petunjuk `--force` yang menyesatkan (QF-6). Penulisnya kini seperti di §24.4. Mode dan ACL bundle yang diganti `--force` (QF-1) didokumentasikan di sana: mode lama dipertahankan di POSIX, sedangkan di Windows ACL warisan folder yang berlaku;
  - **QF-7 dan QF-8**: teks bantuan `config-digest`, dan alasan cakupan yang dilaporkan lebih dulu;
  - **QF-9**: `BUILD.md` kini menyebut Python 3.11. Syarat itu sudah ada sebelum potongan ini, karena `tools/lapisid_lab_reference.py` juga memakai `add_note`;
  - **F1 dan QF-10** (rendah dan info): perbaikan QC-1 tanpa sengaja melemahkan kontrak langkah 10 `vmcb.h` menjadi "selama C hanya membandingkan bagian XSDT", syarat yang gugur pada perbandingan kedua, yaitu identitas firmware. Kontrak itu kembali ke syarat Q18, yaitu setiap bagian yang dicakup atestasi. Komentar struct bukti kini menyebut platform layer sebagai lapisan yang belum dibangun;
  - **F2 sampai F6** (info, dokumen): angka dan mekanisme di Q11 dan di bukti ini;
  - **celah test F1 sampai F9**: flush sebelum fsync, cabang POSIX, jeda dan jumlah percobaan ulang untuk rename dan hapus, interupsi, catatan sisa file, `multipleOf` skema, komentar test celah R13, dan BOM dengan spasi. Test baru: `test_cli_sign_output_names`, `test_cli_sign_long_output_name`, `test_cli_sign_posix_publish` dan `test_create_new_closes_its_descriptor_on_failure`. Test POSIX menjalankan cabang hard link di host mana pun lewat proxy `os` yang bernama "posix" (NTFS juga punya hard link). Test penulisan, percobaan ulang, kunci, batas skema, cakupan atestasi dan `config-digest` diperketat.

  Repro: terhadap alat sebelum ronde 2, test baru gagal 18 kali (16 failure dan 2 error) di delapan fungsi test, tepat di temuan di atas. `test_keys` dan `test_schema_integer_bounds` lulus di alat lama, karena keduanya menutup celah test, bukan defect; buktinya mutan K1 dan S23 sampai S26 run 30c. Saat mutan disiapkan, dua kode mati ikut dibuang: klausa `"."` di pemeriksaan output (pathlib memberi nama kosong untuk `.`) dan klausa `FileExistsError` di `_link_new` (EEXIST tidak termasuk `NO_LINK_ERRNOS`, jadi galat itu sudah diteruskan).
- **Uji mutasi** (`lapisid-work/round17/mutation/run30-prec-tool*`, `run30b-prec-tool*`, `run30c-prec-tool*`, `run30d-gap2.txt`, `run31-sliceQ-*`, `run31b-sliceQ-*`; prediksi setiap run ditulis sebelum run-nya; analisis di `run31-sliceQ-analysis.txt`). ID mutan hanya unik per run: mutan R13 run 31 bukan aturan R13.
  - **Run 30**, alat Python: 94 mutan atas alat dan skema. 93 mati, dan setiap test yang diprediksi termasuk test yang membunuh mutannya. Satu-satunya yang bertahan, T70 (sign tanpa verifikasi balik), diprediksi ekuivalen: verify memeriksa subset dari yang sudah diperiksa `build_signed_record`, dengan kunci dan key id yang sama.
  - **Run 31**, C: 61 mutan, R01–R46 atas `platform_record.c` dan L01–L15 atas `vmcb.c`. Verdict Clang 16.0.6 dan GCC 13.2.0 identik: 59 mati, 54 oleh `REQUIRE` dan 5 oleh crash access violation yang diprediksi, tanpa timeout: akses NULL (R09, R13, R18, R21) dan baca di luar batas pada slot UINT32_MAX, sekitar 16 GiB sesudah catatan (R41; verifikasi ronde 2, F4). Setiap kill terjadi di fungsi test yang diprediksi. Kedua yang bertahan diprediksi ekuivalen: R02, karena pada alamat sama dengan basis kedua cabang melaporkan tumpang tindih; dan L15, karena langkah 2 sudah menolak grup yang jumlah LP-nya bukan `logical_processor_count`.
  - **Bukti celah.** Analisis sebelum run menemukan dua celah: array tabel NULL dengan jumlah bukan nol (R13; verifikasi ronde 2, F2) dan array kosong yang ikut dihitung dalam pemeriksaan tumpang tindih (R01). Pada test sebelum penutupan keduanya bertahan, dan dengan dua test baru keduanya mati.
  - **Probe header**, H01–H07 atas `platform_record.h` dan susunan bukti di `vmcb.h`: 7 dari 7 mati. H01 (kapasitas 255) dihentikan Clang saat build oleh `-Warray-bounds` di `test_platform_record_validate`, sebelum `REQUIRE` layout yang diprediksi sempat berjalan. Dengan GCC, H01 mati di `REQUIRE` layout itu, seperti diprediksi.
  - **Run 31b** (sesudah review, C): R47 (urutan `validate` dan pemeriksaan snapshot ditukar), L16 (aturan (g) terhadap jumlah struktur MADT) dan L17 (langkah 8 melewati catatan tanpa nama). Ketiganya mati di Clang dan GCC, di fungsi test yang diprediksi. Bukti celah: L16 dan L17 bertahan di pohon sebelum test review dan mati dengan test baru.
  - **Run 30b** (sesudah review, alat Python di pohon akhir): 122 mutan. Isinya 90 mutan run 30 yang kodenya masih ada, T59b (T59 untuk himpunan pengecualian yang kini memuat CDAT), dan 31 mutan baru untuk perbaikan review; T63, T64 dan T67 dipensiunkan karena kodenya diganti perbaikan. 120 mati, setiap test yang diprediksi termasuk pembunuhnya, dan 35 juga dibunuh test lain. Dua yang bertahan diprediksi ekuivalen: T70, seperti di run 30, dan T102 (file sementara dibuka tanpa create eksklusif), karena nama file sementara membawa 128 bit acak sehingga tidak ada test yang bertemu file yang sudah ada.
  - **Run 30c** (sesudah verifikasi ronde 2, alat Python di pohon akhir, `run_mutants_platform_tool3.py`): 158 mutan. Isinya 114 mutan run 30b yang kodenya masih ada, dan 44 mutan baru atas penulis bundle, pemeriksaan output, urutan pemuat kunci, langkah `multipleOf` skema, urutan alasan cakupan dan bantuan `config-digest`. Delapan mutan penulis lama (T91, T92, T94–T96, T98, T101, T102) dipensiunkan karena kodenya ditulis ulang; padanannya di kode baru ikut di 44 mutan itu. 156 mati, semuanya sesuai prediksi, dan setiap test yang diprediksi termasuk pembunuhnya. Dua yang bertahan diprediksi ekuivalen: T70, seperti sebelumnya, dan D2 (penghapusan yang menolak file yang tidak ada), karena `_discard` lalu memberi False tetapi `_note_leftover` hanya mencatat nama yang ada. T102 run 30b kini mati sebagai T3 (tanpa `O_EXCL`), karena test POSIX memeriksa flag pembuatan file.
  - **Bukti celah ronde 2** (`run_mutants_platform_gap2.py`): bentuk kode ronde 1 dari 13 mutan run 30c (W1, R2, R4, P2, D1, W6, M2, P4, K1, S23–S26) dijalankan dengan test ronde 1, di pohon sebelum ronde 2. Ke-13 bertahan di sana, dan padanannya mati di run 30c. Jadi celah test F1 sampai F7 dan F9 nyata dan tertutup.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 24.9 Yang belum

- **Platform layer**: koleksi catatan oleh pemilik (§16.6 butir 2–4), autentikasi dan dekode (§24.6).
- **Perbandingan C yang ditunda** (Q18): daftar non-RAM, inventaris PCI dengan port hot-plug dan host tunnel, cakupan _CRS (R8), dan pengikatan CPU (Q21). Identitas firmware selesai di §27. Ketika daftar non-RAM dibandingkan, range ledger LapisID sendiri harus dikecualikan, dan deskriptor bukti harus dikanonikkan (tetangga bertipe sama digabung) agar setara dengan daftar alat.
- **Jangkar runtime** (Q15, §24.7), keputusan pemilik.
- **Kata bagian yang diatestasi di C** (opsi kedua review QC-1), selesai di §27 (FW13): ditambahkan bersama perbandingan non-ACPI pertama, agar C sendiri menolak atestasi yang mencakup bagian yang belum dibandingkannya.
- **Alat CPU** (`tools/lapisid_reference_profiles.py`), selesai di §26: kelemahan QT-5 dan QT-8 di `_write_new_json` dan `load_reference_key`, yang sudah ada sebelum potongan ini, diperbaiki dengan penulis dan pemuat kunci bersama untuk ketiga alat.
- **Pemicu format v2**: nomor urut anti-rollback; string identitas firmware bila digest tidak cukup; atribut _CRS dan memory map; field yang dibutuhkan perbandingan yang ditunda.
- **Pertanyaan terbuka**, tidak memblokir pekerjaan host-side:
  - apakah urutan dan keanggotaan XSDT lab stabil antar boot, warm reset, S3 dan S4 (run koleksi berulang, §16.6 butir 2). Bila tidak, beralih ke perbandingan multiset (Q6);
  - apakah firmware lab tetap menerbitkan IVRS saat IOMMU dimatikan. Catatan tanpa IVRS, dan karena itu (g), hanya ada bila tidak;
  - apakah atestasi (g) juga mencatat baris BCD `x2apicpolicy` dan `uselegacyapicmode` (§16.6 butir 1);
  - bagaimana C kelak mendapat identitas firmware: dijawab di §27, SHA-256 di C atas salinan SMBIOS tipe 0 (FW1);
  - bagaimana Windows mengevaluasi _CRS dan PNP0C02 di firmware lab, dan apa persisnya yang dibaca kolektor sisi Windows (§16.8);
  - apakah papan lab punya port Hot-Plug Capable atau host USB4/Thunderbolt sama sekali.

## 25. Langkah 4 (desain B) — stress test seqlock slot rendezvous dengan thread nyata (`tests/stress/test_launch_seqlock.c`, `tools/test-stress.sh`)

Status 2026-12-17, direvisi 2026-12-18 sesudah dua ronde review adversarial (§25.6): **host-side saja, di luar gate freestanding dan di luar kelima gate wajib.** Bagian ini menutup sebagian butir stress test di §23.10 (dulu "Stress test seqlock multi-thread"): seqlock slot kini diuji dengan thread nyata, word keputusan belum. Tidak ada VMRUN, MSR, firmware atau query sistem; semua nilai dibuat oleh test.

### 25.1 Celah yang ditutup

Test unit berjalan satu thread, jadi mutan yang membalik urutan seqlock slot tidak dapat dibunuh di sana (§23.8, run 29: C17 dan U30, serta mutan barrier dan volatile C18, C19, C20, C20b, U29 dan U29b). Urutan itu hanya berarti terhadap penulis atau pembaca yang berjalan bersamaan. Test ini menjalankan `lapisid_svm_launch_publish` dan `lapisid_svm_launch_classify` yang terkompilasi di thread host nyata, pada perangkat keras TSO yang menjadi target protokolnya. Di luar x86-64, test menolak dikompilasi.

### 25.2 Desain

- **Peran.** Thread penulis masing-masing memegang dua slot LP dan mempublikasikan ke slotnya sendiri saja. Thread utama, sebagai BSP, dan thread pembaca tambahan membaca setiap slot berulang kali dengan `classify`, yang hanya membaca memori bersama. Pembaca tambahan ditambahkan sesudah run 32, ketika GCC dengan satu pembaca meloloskan S2 dan S3. Itu pengamatan dari satu sesi, bukan mekanisme yang terbukti: dengan versi test yang direview dan tanpa pembaca tambahan, reviewer membunuh S2 dan S3 di 40 dari 40 percobaan, dan verifikatornya di 20 dari 20 (review EV-1, `lapisid-work/round17/mutation/stress-review/round1-verdicts.txt`).
- **Epoch.** Setiap epoch mewakili satu boot baru. BSP memanggil `initialize` dengan epoch baru selagi semua thread menunggu di barrier; protokol nyata menjalankan satu epoch per boot (RV15, O9). Lalu setiap penulis menjalankan urutan kind untuk slotnya, dipilih dari hash (LP, epoch) di antara 16 baris tabel. Bersama-sama baris itu memakai ke-14 transisi yang diizinkan aturan pendahulu `publish`:
  - jalur sukses PREPARED, ENTERED, CLEANED (6 dari 16 baris);
  - jalur abort §23.3: PREPARED atau PREPARE_FAILED lalu CLEANED (B2); ENTERED atau ENTRY_FAILED lalu CLEANED atau CLEANUP_FAILED (B6); CLEANED langsung dari EMPTY (A9, untuk slot b bila publish B1 menolak); PREPARED lalu CLEANUP_FAILED (B6 sesudah publish ditolak di balik CLGI);
  - dua transisi yang diizinkan `publish` tetapi tidak diambil langkah runtime mana pun: PREPARE_FAILED lalu CLEANUP_FAILED, dan CLEANUP_FAILED langsung dari EMPTY.

  Di antara dua publikasi ada jeda acak 0–63 instruksi PAUSE.
- **Payload.** Setiap payload adalah fungsi (LP, epoch, kind), dan payload setiap kind berbeda dari payload kind sebelumnya. Transisi antara EMPTY, PREPARE_FAILED, CLEANED dan CLEANUP_FAILED hanya mengubah status; transisi lain juga mengubah `vmcb_pa` atau exit. Status CLEANUP_FAILED sesudah PREPARE_FAILED atau ENTRY_FAILED selalu berbeda dari status sebelumnya. Satu-satunya pengecualian adalah EMPTY lalu CLEANED: aturan payload membuat keduanya nol, jadi campuran keduanya tidak terlihat, dan juga tidak berbahaya. `vmcb_pa` sengaja berbeda per kind agar campuran terlihat; protokol nyata memakai VMCB yang sama, tetapi `publish` dan `classify` tidak membandingkannya.
- **Invarian pada setiap bacaan:**
  - `classify` mengembalikan `OK` dan `reserved` 0;
  - kind 0 (bacaan robek): verdict `UNPUBLISHED` dan payload nol semua;
  - kind 1–7: payload persis sama dengan yang dipublikasikan penulis slot itu dengan kind tersebut di epoch ini (milik `initialize` untuk EMPTY), dan verdict sesuai tabel tahap di `launch_rendezvous.h`;
  - per slot dan epoch, kind dari bacaan yang tidak robek adalah kind yang dipublikasikan penulisnya dan tidak pernah mundur. Ini pemeriksaan kewajaran: di hardware yang koheren, mutan yang mengambil kind dari seal tidak dapat melanggarnya.
- **Akhir epoch**, dengan semua penulis diparkir: setiap slot memuat kind terakhir urutannya dengan payload yang tepat, `reserved` 0 dan verdict tahap CLEANED. `wait(CLEANED)` harus memberi `COMPLETE`, atau `FAILED` di LP terendah yang urutannya berakhir di CLEANUP_FAILED, dengan status LP itu dan dengan jumlah slot `PUBLISHED_OK` sama dengan jumlah slot yang berakhir di CLEANED.
- **Hasil test.** Exit 0 PASS, 1 FAIL (invarian dilanggar atau `publish` menolak laporan yang sah), 2 kesalahan setup, 3 INCONCLUSIVE: epoch minimum atau bacaan robek minimum belum tercapai sebelum batas waktu, atau nomor epoch habis. Pesan INCONCLUSIVE menyebut keduanya ("epochs X of Y, torn reads A of B"). Kekuatan test datang dari jumlah epoch minimum; minimum bacaan robek hanya memastikan bacaan benar-benar tumpang tindih dengan tulisan. Batas waktu memakai jam monotonic yang mulai sesudah semua thread dibuat. Baris ringkasan mencetak lama run, epoch per detik dan bacaan per epoch, supaya run yang melambat terlihat.
- **Argumen** hanya bilangan desimal dalam rentangnya, paling banyak lima. Selain itu, exit 2.
- **Sinkronisasi test sendiri** memakai atomik C11 seq_cst (barrier spin, penghitung penulis selesai, bendera stop dan gagal). Akses slot tetap akses volatile milik kode yang diuji, di unit terjemahan lain. Pembaca dan BSP, yang juga membaca, memanggil yield setiap 1024 bacaan, dan setiap thread yang menunggu di barrier setiap 1024 putaran, supaya penulis yang berbagi LP tetap berjalan.
- **Kontrol positif** (`tools/test-stress.sh`). Script membangun dua program dengan compiler dan flag yang sama: test, dan kontrol yang `launch_rendezvous.c`-nya memuat seal kepala dulu dan seal ekor terakhir. Itu mutan S3, mutan urutan yang paling lambat dibunuh di run 32b dan 32d. Edit kontrol hanya menukar dua baris yang masing-masing harus muncul tepat sekali (CR di akhir baris diterima, untuk checkout CRLF); bila tidak, exit 2. Kontrol berjalan lebih dulu dengan seperlima epoch minimum, lalu test dengan argumen yang sama. Verdict script ada di baris terakhir:
  - 0 PASS: test PASS, dan kontrol tertangkap dalam epochnya;
  - 1 FAIL: test FAIL, atau test berakhir dengan exit lain yang tidak dikenal, misalnya crash;
  - 2 setup: argumen salah, build gagal, edit kontrol tidak berlaku lagi, program hasil build tidak dapat dijalankan, run tidak dapat mulai, atau kontrol berakhir dengan cara yang tidak terduga (crash, atau baris FAIL tanpa epoch);
  - 3 INCONCLUSIVE: kontrol tidak tertangkap dalam epochnya, atau test INCONCLUSIVE;
  - 129, 130, 131, 137 atau 143 INTERRUPTED: sinyal (HUP, INT, QUIT, KILL atau TERM) menghentikan script atau salah satu run; tidak ada verdict.

  Sebelum run, setiap program hasil build harus menolak jumlah penulis 0 dengan exit 2. Program yang tidak dapat dijalankan sama sekali (format salah, DLL hilang, folder yang melarang program) menjadi kesalahan setup, bukan FAIL. Galat setup test dan script dicetak sebagai baris `[ERROR]`.

  FAIL test selalu menang. Jadi PASS script berarti: di sesi yang sama dan dengan compiler yang sama, bug urutan seal yang diketahui tertangkap dalam seperlima epoch minimum, dan kode asli lolos epoch minimum itu.
- **Sinyal.** HUP, INT, QUIT dan TERM yang diterima script menghentikan program test yang sedang berjalan dengan SIGKILL, menunggunya, menghapus folder build, lalu mengakhiri script dengan sinyal yang sama, sehingga shell atau loop pemanggil melihat interupsinya (status 129, 130, 131 atau 143). SIGKILL dipakai karena di MSYS (Git Bash) SIGINT sampai ke program Windows native sebagai event Ctrl+C, yang diabaikan program itu bila ia tidak punya terminal pengendali atau berjalan sebagai job latar belakang, dan sesudah itu program tersebut juga mengabaikan SIGTERM. Ctrl+C di terminal, dengan script di depan, tidak terkena. Sinyal yang dikirim ke script saja selama build menunggu compiler selesai, karena shell menjalankan trap sesudah perintah di depannya berakhir. Script yang dimulai sebagai job latar belakang shell non-interaktif mewarisi SIGINT dan SIGQUIT yang diabaikan (aturan POSIX) dan tidak dapat memasang trap untuk keduanya, jadi SIGINT ke script saja tidak berpengaruh. Run yang berakhir dengan status sinyal tanpa script ikut dihentikan, misalnya sinyal ke program saja, atau SIGINT ke seluruh grup proses saat script mengabaikannya, menghasilkan `[INTERRUPTED]` dengan status itu. Di MSYS program yang menerima SIGINT melaporkan 130 walau berjalan sampai selesai, jadi verdictnya tidak diketahui.

### 25.3 Perintah

`sh tools/test-stress.sh [penulis [pembaca-tambahan [epoch-minimum [robek-minimum [batas-detik]]]]]`, default 4, 7, 5.000.000, 1000 dan 120. Argumen ditulis tanpa nol di depan. Compiler dipilih dengan `CC` (default `clang`), dan optimasi dengan `LAPISID_STRESS_OPT`: `-O2` (default, sama dengan flag compile UEFI di `BUILD.md`), `-O1` atau `-O3`. GCC 13.2 menolak `-Os`, karena `-Wmaybe-uninitialized` memberi false positive di `mtrr_map.c`: keempat field `types` yang diperingatkan (`limit`, `tom2_end`, `range_count` dan `default_type`) hanya dibaca sesudah `decode_lp` mengembalikan OK, dan OK hanya keluar sesudah field itu diisi. Di Windows (`_WIN32`: MinGW atau Clang target MSVC) thread memakai `CreateThread`; di tempat lain pthread. `-pthread` hanya flag link dan tidak dipakai di MinGW.

Run default memakai 12 thread yang semuanya spin, jadi butuh 12 LP yang menganggur dan harus berjalan sendirian, tidak bersamaan dengan stress test atau run mutasi lain. Di mesin lab yang menganggur, run default berlangsung sekitar 35 detik per compiler, termasuk kedua build dan kontrol. Dengan LP lebih sedikit laju epoch turun puluhan kali (sekitar 10 sampai 110 kali dengan 10 sampai 1 LP di mesin lab, menurut review ulang), dan bisa ratusan sampai ribuan kali bila mesin juga sibuk; run default lalu berakhir INCONCLUSIVE. Mesin yang lambat tidak menghasilkan PASS palsu: test tetap harus mencapai epoch minimum, dan kontrol tetap harus tertangkap di sesi yang sama. Di host yang lebih kecil, kurangi thread, misalnya `sh tools/test-stress.sh 2 1`; kontrol menunjukkan apakah kekuatannya masih cukup.

### 25.4 Bukti

- **Uji mutasi** (`lapisid-work/round17/mutation/run_mutants_seqlock_stress.py`, file `run32-*`, `run32b-*`, `run32c-*`, `run32d-*` dan `probe-s2s3-*`). Setiap mutan hanya mengubah `launch_rendezvous.c`. Prediksi ditulis sebelum setiap run, kecuali probe.
  - Mutan urutan, yang tidak dapat dibunuh test satu thread:
    - S1: `publish` menyimpan seal ekor tepat sesudah seal kepala, sebelum payload;
    - S2: `publish` menyimpan seal ekor dulu dan seal kepala terakhir (U30 di run 29);
    - S3: `slot_read` memuat seal kepala dulu dan seal ekor terakhir (C17);
    - S4: `slot_read` memuat kedua seal sebelum payload;
    - S11: `publish` menyimpan payload sebelum seal kepala.
  - Mutan logika S5: pemeriksaan robek membandingkan ekor dengan bacaan ekor kedua, bukan dengan kepala. Test unit juga membunuhnya, lewat kasus slot robek di `test_svm_launch_classify` (review, §25.6). Prediksi run 32 salah menggolongkannya sebagai mutan urutan.
  - Mutan pertahanan berlapis, diprediksi ekuivalen: S6, kedua barrier `publish` dihapus (U29 dan U29b); S7, kedua barrier `slot_read` dihapus (C18 dan C19); S8, `store64` dan `store32` tanpa volatile (C20b); S9, `load64` dan `load32` tanpa volatile (C20).
  - S10, semua akses tanpa volatile dan semua barrier dihapus, tidak ekuivalen dengan GCC: GCC 13.2 menyusun ulang aksesnya di -O2, -O3 dan -Os, dan tidak di -O1 (assembly, review EV-3, `stress-review/round1-verdicts.txt`). Clang 16.0.6 mempertahankan urutan program di keempat tingkat, demikian juga LLVM 23.1.7 dengan flag UEFI `BUILD.md`.
  - **Run 32** (satu pembaca, 4 penulis, 200.000 epoch, -O2). Clang: keenam mutan urutan dan logika mati (epoch 28 sampai 37.181), S6–S10 bertahan. GCC: S1, S4, S5 dan S11 mati, tetapi **S2 dan S3 bertahan 200.000 epoch**, padahal diprediksi mati, dan **S10 mati di epoch 11**, padahal diprediksi bertahan. Prediksi S10 mencatat bahwa hasilnya bergantung compiler, tetapi verdict dan alasannya salah, jadi run 32 punya tiga prediksi GCC yang meleset. Sesudah itu pembaca tambahan ditambahkan. Probe dengan 7 pembaca tambahan dan paling banyak 1.000.000 epoch membunuh S2 dan S3 di kedua compiler (epoch 5.615 sampai 109.152).
  - **Run 32b** (4 penulis, 7 pembaca tambahan, minimal 2.000.000 epoch, -O2, tabel 8 baris sebelum review). Setiap mutan urutan dan logika dicoba 5 kali per compiler dan **mati di 60 dari 60 percobaan**. Epoch saat mati:

    | Mutan | Clang 16.0.6 | GCC 13.2.0 |
    |---|---|---|
    | S1 | 241, 434, 390, 572, 2.951 | 117, 241, 708, 668, 2.276 |
    | S2 | 665, 22.393, 23.461, 25.688, 79.583 | 18.719, 174, 12.841, 10.240, 1.662 |
    | S3 | 247.160, 218.818, 340.017, 110.365, 20.290 | 368, 54.139, 114.433, 121.429, 7.197 |
    | S4 | 3, 7, 2, 4, 2 | 4, 1, 8, 25, 4 |
    | S5 | 1.308, 646, 1.994, 3.008, 2.781 | 19, 11.073, 705, 186, 6.447 |
    | S11 | 2.552, 7.783, 491, 447, 68 | 6.927, 560, 6.447, 2.858, 3.918 |

    Sekali per compiler: S0 (tanpa mutan) PASS dengan 2.000.000 epoch, yaitu 1,33 miliar bacaan dengan 1.598.610 bacaan robek yang dilaporkan sebagai `UNPUBLISHED` (Clang). Di GCC tercatat 3,35 miliar bacaan dengan 1.433.261 bacaan robek; itu run yang melambat, karena S6–S9 dengan argumen yang sama memerlukan sekitar 1,3 miliar. S6–S9 bertahan di kedua compiler. S10 mati di GCC (epoch 6) dan bertahan di Clang. Semua sesuai prediksi run 32b, yang ditulis sesudah hasil run 32.
  - Epoch kematian terlama di run 32b adalah 340.017 (S3, Clang). Itu angka satu sesi: review menjalankan ulang kode yang sama dan mendapat rata-rata kematian S3 (Clang) 6.100 sampai 22.500 epoch, 8 sampai 30 kali lebih cepat dari rata-rata run 32b (187.000). Epoch kematian bergantung pada beban dan penjadwalan. Karena itu ukuran default tidak lagi bersandar pada satu sesi saja: script menuntut kontrol S3 tertangkap di sesi yang sama (§25.2).
  - **Run 32c** (-O1, tingkat optimasi test unit): sekali per compiler. S0 PASS di kedua compiler, keenam mutan urutan dan logika mati di kedua compiler (epoch 3 sampai 26.722), dan S10 bertahan di kedua compiler. Menurut assembly, S10 di -O1 mempertahankan urutan seqlock dengan kedua compiler, jadi hasil itu mengikuti dari kode, bukan kebetulan.
  - **Run 32d** (sesudah perbaikan review: tabel 16 baris, aturan status CLEANUP_FAILED, yield, pemeriksaan akhir epoch; argumen `4 7 5000000 1000 120`, -O2). Prediksi di `run32d-predictions.txt`, perbandingan di `run32d-summary.txt`. Versi test setiap run disimpan di `stress-test-versions/` (versi run 32 tidak tersimpan); di tengah run 32d satu komentar test berubah, dan kode yang dikompilasi tetap sama. Kelima mutan urutan dan S5 mati di 60 dari 60 percobaan (5 per mutan per compiler). Epoch saat mati:

    | Mutan | Clang 16.0.6 | GCC 13.2.0 |
    |---|---|---|
    | S1 | 494, 853, 787, 113, 4.413 | 415, 5.820, 580, 6.612, 26.661 |
    | S2 | 8.496, 889, 6.595, 24.300, 54.952 | 170.577, 8.684, 37.379, 180.997, 144.733 |
    | S3 | 101.080, 24.945, 29.812, 113.854, 290.377 | 147.728, 183.670, 124.835, 225.131, 141.431 |
    | S4 | 2, 15, 2, 4, 5 | 5, 13, 4, 21, 14 |
    | S5 | 6.760, 2.669, 125, 897, 8 | 915, 16.095, 17.622, 6.830, 678 |
    | S11 | 1.238, 623, 231, 502, 1.324 | 547, 125, 30, 23.912, 15.336 |

    Sekali per compiler dengan 5.000.000 epoch: S0, S6, S7, S8 dan S9 PASS di kedua compiler, masing-masing sekitar 25 detik dengan 2,95 sampai 3,14 miliar bacaan dan 3,2 sampai 3,7 juta bacaan robek. S10 mati di GCC (epoch 11) dan bertahan di Clang. Ke-72 verdict sesuai prediksi. Epoch kematian terlama 290.377 (S3, Clang), di bawah anggaran kontrol 1.000.000, dan S3 tetap mutan yang rata-rata paling lambat dibunuh di kedua compiler. Jadi S3 tetap kontrol yang paling menuntut.
  - **Ukuran default.** Default 5.000.000 epoch dipilih agar kontrol mendapat 1.000.000 epoch. Dengan model eksponensial dan rata-rata kematian S3 yang paling lambat sejauh ini (187.000, Clang run 32b), kontrol 400.000 epoch dari default lama akan meleset sekitar 12% dari run, sedangkan kontrol 1.000.000 epoch sekitar 0,5%. Itu perkiraan titik dari lima kematian. Di batas atas interval 95% rata-rata sesi itu (sekitar 577.000) kontrol 1.000.000 epoch meleset sekitar 18%; dengan ke-20 kematian S3 di run 32b dan 32d (rata-rata sekitar 131.000, batas atas sekitar 214.000) sekitar 1% (`stress-review/rereview/f13.py`). Kontrol yang meleset berakhir INCONCLUSIVE, bukan PASS.
- **Pemeriksaan script** (2026-12-18, script final di pohon kerja; keluaran di `lapisid-work/round17/mutation/stress-script-checks/`):
  - pohon asli dengan argumen default: PASS dengan Clang (kontrol tertangkap di epoch 16.412; test 5.000.000 epoch dalam 25,4 detik, 2,98 miliar bacaan, 3,78 juta bacaan robek) dan GCC (epoch 3.401; 26,5 detik, 2,92 miliar bacaan, 3,26 juta bacaan robek), masing-masing 34 detik termasuk kedua build;
  - pohon dengan S2 di sumbernya, argumen `4 7 1000000 1000 60`: FAIL dengan GCC (epoch 846) dan Clang (1.273). Kontrolnya (S2 ditambah S3) tidak tertangkap, karena kedua pembalikan saling meniadakan;
  - pohon dengan S3 di sumbernya: FAIL dengan GCC (epoch 169.169) dan Clang (52.503). Di pohon itu edit kontrol justru mengembalikan urutan yang benar, jadi kontrol tidak tertangkap, dan FAIL test menang;
  - exit 2: edit kontrol yang tidak berlaku (baris kepala muncul dua kali), build gagal (`CC=false`), compiler yang tidak ada, program hasil build yang tidak dapat dijalankan (compiler palsu yang menulis file teks, dengan sh dan dash), enam bentuk argumen salah di script, dan jumlah penulis 0 di test;
  - exit 3: kontrol tidak tertangkap (epoch minimum 5), dan test terpotong batas waktu 3 detik;
  - sinyal, dengan program test berjalan dan script di grup prosesnya sendiri tanpa terminal (`set -m`): SIGINT ke seluruh grup mengakhiri script dalam sekitar 0,07 detik, dan shell induknya ikut berhenti; SIGQUIT ke grup sama. SIGINT, SIGTERM, SIGHUP dan SIGQUIT ke script saja memberi 130, 143, 129 dan 131 dalam sekitar 0,07 detik (SIGINT, SIGTERM dan SIGQUIT juga dengan dash). Loop dua run berhenti sesudah SIGINT ke grup, tanpa run kedua (sh dan dash). Bila SIGINT diabaikan sejak awal, SIGINT ke grup memberi `[INTERRUPTED]` dengan status 130 sesudah batas waktu, bukan FAIL. Sinyal ke program test saja memberi `[INTERRUPTED]` dengan status 130 (INT, dan QUIT, yang di MSYS juga berakhir 130) atau 143 (TERM);
  - tidak ada folder build, program, atau file stackdump yang tersisa di semua kasus.
- **Mutan run 29.** C17 (= S3) dan U30 (= S2) kini terbunuh. C18, C19, C20, C20b, U29 dan U29b tidak di-stress satu per satu; lewat mutan gabungan S6–S9 mereka tetap bertahan dengan kedua compiler ini, sesuai prediksi bahwa di TSO masing-masing pengaman cukup sendirian. Assembly (review EV-9, `stress-review/round1-verdicts.txt`; untuk -O2 juga `stress-review/rereview/asm-O2/`) membuatnya deterministik untuk compiler dan tingkat ini: S6, C18, U29 dan U29b umumnya menghasilkan kode yang identik dengan S0, dan sisanya tetap mempertahankan urutan seal; hanya akses di dalam payload yang berpindah. S10 menunjukkan bahwa ini bergantung pada adanya salah satu pengaman.
- **Privasi.** Test tidak membaca data host apa pun dan hanya mencetak hitungan miliknya sendiri.

### 25.5 Yang dibuktikan dan yang tidak

- PASS test berarti: di antara bacaan yang dilakukan, tidak ada bacaan yang diterima dengan payload yang berbeda dari payload yang dipublikasikan bersama kind seal-nya. Campuran EMPTY dan CLEANED tidak terlihat dan tidak berbahaya. Itu bukti statistik, bukan bukti formal.
- Epoch kematian satu binary berbeda 8 sampai 30 kali antar sesi, menurut beban dan penjadwalan. Karena itu PASS script menuntut kontrol positif di sesi yang sama. Kontrol membuktikan kekuatan terhadap satu bug yang diketahui, bukan terhadap setiap urutan yang salah.
- Thread host bukan LP di lingkungan UEFI. Waktu, jumlah core dan prosedur `StartupAllAPs` berbeda; tipe memori hanya berbeda bila runtime melanggar O1, yang mewajibkan WB seperti yang dipakai test. Protokol mengandalkan TSO, akses 8 byte selaras yang atomik dan memori WB (§23.2 RV12, §23.6 O1, §23.9, dan paragraf Ordering di header `launch_rendezvous.h`). Test hanya berjalan di bawah asumsi itu di host ini, dalam mode pengguna, dengan memori WB biasa; ia tidak memeriksa ketergantungan pada WB atau atomisitas.
- Peran dan siklus hidupnya berbeda dari §23.3–23.4:
  - BSP nyata juga mempublikasikan slot b-nya sendiri (A2, A7, A9); thread utama test hanya membaca.
  - Di runtime hanya BSP yang membaca slot LP lain, lewat `wait`, `apply_prepared`, `records_match_slots` dan `cleanup_check`. Semuanya memakai `slot_read` yang sama dengan `classify`, jadi cakupan `classify` berlaku juga untuk mereka. Test membaca bersamaan hanya lewat `classify`, dan memanggil `wait` sekali per epoch dengan penulis diparkir.
  - Test meng-initialize ulang setiap epoch, sedangkan protokol menjalankan satu epoch per boot.
  - Setiap penulis memegang dua slot bersebelahan, sedangkan LP nyata satu. Ketujuh pembaca tambahan tidak punya padanan runtime.
  - Sinkronisasi test sendiri tidak menutupi urutan kode yang diuji: load atomiknya menjadi MOV biasa, instruksi ber-lock hanya ada di batas epoch dan di jalur gagal, dan yield pembaca terjadi di antara panggilan `classify`, tidak di dalam `slot_read`; yield sendiri tidak dijamin sebagai barrier memori.
- Binary yang diuji adalah build mode pengguna MinGW dari Clang 16.0.6 dan GCC 13.2.0, bukan toolchain UEFI (LLVM 23.1.7, freestanding). Pemeriksaan assembly di review menunjukkan LLVM 23.1.7 dengan flag `BUILD.md` mempertahankan urutan seqlock untuk S0, bahkan untuk S10, tetapi stress test sendiri tidak menjalankan kode itu.
- Mutan yang hanya menghapus barrier atau hanya menghapus volatile (S6–S9) diprediksi ekuivalen di TSO, karena masing-masing pengaman sendirian sudah mencegah compiler memindahkan akses payload melewati seal (dengan barrier saja, akses di dalam payload boleh berpindah). Stress test dan assembly tidak membantahnya untuk compiler dan tingkat ini, tetapi itu bukan bukti untuk compiler atau versi lain. GCC menyusun ulang aksesnya bila keduanya hilang (S10), jadi keduanya dipertahankan.
- Word keputusan tidak diuji di sini: mutan I40, E26, E27, M13 dan Z26 (run 29) tetap tidak terbunuh. E26, E27 dan M13 menyangkut urutan word terhadap byte probe (`release`) dan penandaan grup (`commit`). I40 menyangkut urutan slot terhadap COLLECTING sebelum AP berjalan (`initialize`). Z26 menyangkut urutan kegagalan grup terhadap ABORT (`abort`). Masing-masing butuh skenario sendiri, dengan rangkaian lengkap atau di target.

### 25.6 Review adversarial (2026-12-18)

**Ronde 1.** Tiga reviewer memeriksa kode test, script dan dokumen, serta bukti mutasinya; setiap temuan lalu diperiksa verifikator yang berusaha membantahnya. Hasilnya 33 temuan: H1–H7, SPD-1 sampai SPD-12, dan EV-1 sampai EV-14. Semuanya terkonfirmasi (SPD-9, SPD-10 dan EV-6 sebagian), tidak ada yang terbantah, dan tidak ada yang berat. Tidak satu pun menunjukkan PASS palsu dengan argumen default. Tingkat di bawah adalah tingkat sesudah verifikasi; vonisnya ada di `lapisid-work/round17/mutation/stress-review/round1-verdicts.txt`.

- **Sedang (3):**
  - H1: INCONCLUSIVE juga terjadi karena epoch kurang, tetapi pesan dan semua deskripsi hanya menyebut bacaan robek, dan minimum bacaan robek 1000 tidak dikalibrasi: dengan hanya batas itu, mutan yang diketahui buruk bisa PASS.
  - SPD-1: run default runtuh menjadi INCONCLUSIVE di mesin yang sibuk, karena pembaca dan BSP tidak pernah yield.
  - EV-1: epoch kematian satu binary berbeda 8 sampai 30 kali antar sesi, sedangkan ukuran default dan penjelasan pembaca tambahan masing-masing bersandar pada satu sesi.
- **Ringan (18):** pesan INCONCLUSIVE yang hanya menyebut bacaan robek (SPD-2, EV-5); pembaca dan BSP tidak pernah yield (H2); klaim payload salah untuk tiga transisi (H3, SPD-8, EV-6); build atau `mktemp` yang gagal keluar dengan 1, yang berarti FAIL (H4, SPD-4); CHECKPOINT menyebut "60 dari 60" untuk run 32, 32b dan 32c bersama, padahal itu hanya run 32b (SPD-3, EV-7); `-Werror` berlaku di tingkat -O stress, dan GCC 13.2 gagal di -Os (SPD-5); trap sinyal tidak keluar (SPD-6); argumen negatif, overflow dan berlebih diterima (SPD-7); rujukan yang salah atau basi (SPD-9); S10 di run 32 disajikan sebagai prediksi yang tepat (EV-2); "hanya di -O2" untuk S10 (EV-3); S5 salah golongan (EV-4); toolchain UEFI tidak diuji (EV-8).
- **Info (12):** tabel hanya memakai 10 dari 14 transisi (H5); nilai tak terinisialisasi di pesan akhir epoch dan field yang belum diperiksa (H6); epoch yang bisa berputar, jam dinding, tanpa penjaga arsitektur (H7); istilah dan label output (SPD-10); jejak bukti (SPD-11, EV-12); `-pthread` (SPD-12); bukti run 29 tidak langsung (EV-9); rujukan dan alasan I40/Z26 (EV-10); perbedaan pemakaian nyata (EV-11); angka GCC 3,35 miliar (EV-13); PROGRESS (EV-14).

**Ronde 2 (review ulang).** Dua reviewer (kode test dan script; dokumen dan bukti) dan dua verifikator memeriksa ronde perbaikan pertama. Hasilnya 18 temuan: CS-1 sampai CS-4 dan F1 sampai F14. Tidak ada yang berat, tidak satu pun tetap sedang sesudah verifikasi, dan tidak ada yang menunjukkan PASS palsu.

- **Ringan (6):**
  - CS-1 (sebagian; diajukan sebagai sedang): di MSYS, SIGINT ke seluruh grup proses tidak menghentikan program test bila program itu tidak punya terminal pengendali atau berjalan sebagai job latar belakang, dan program yang sudah menerima SIGINT juga mengabaikan SIGTERM dari trap. Script lalu menunggu sampai batas waktu; bila SIGINT diabaikan sejak script dimulai, status 130 program itu dilaporkan sebagai FAIL (exit 1). Ctrl+C di terminal, dengan script di depan, tidak terkena (verifikator mengujinya lewat pty mintty).
  - CS-2: program hasil build yang tidak dapat dijalankan (exit 126 atau 127) dilaporkan sebagai FAIL.
  - CS-3: trap keluar dengan 128+n alih-alih mengakhiri script dengan sinyal yang sama, jadi loop pemanggil berlanjut sesudah Ctrl+C.
  - F1: §25.6 memakai tingkat sebelum verifikasi, dan melewatkan H2, SPD-5 dan EV-7.
  - F2: "semuanya diperbaiki" melebihi kenyataan: default runner mutasi, salinan versi test setiap run dan label galat setup test belum dikerjakan, dan CHECKPOINT menghilangkan kualifikasinya.
  - F3 (sebagian): kalimat ringkasan pemilik di PROGRESS: sebab pembaca tambahan, "tidak pernah PASS palsu" yang mutlak, SIGINT tanpa kualifikasi, dan "6 sampai 30".
- **Info (12):** komentar CR yang salah untuk sed MSYS (CS-4); "ribuan kali" berlebihan bila hanya LP-nya yang sedikit, walau tercapai bila mesin juga sibuk (F4, sebagian); angka pemeriksaan script dari versi script sebelum final (F5); "6 sampai 30" seharusnya "8 sampai 30" (F6); rujukan 40/40, 20/20 dan header test, serta assembly yang tidak disimpan (F7, sebagian); "menyusun ulang akses slot" (F8); kalimat fence yang tidak lengkap (F9, sebagian); kalimat tipe memori (F10, sebagian); 16 baris tabel adalah 10 urutan berbeda (F11); daftar exit 2 yang tidak lengkap, dan sinyal ke script selama build (F12); 12% dan 0,5% sebagai perkiraan titik (F13, sebagian); empat field di peringatan GCC -Os (F14).

Bagian yang terbantah tidak diubah: kata "membuktikan" di ringkasan pemilik (F3), rujukan § tanpa nama dokumen di CHECKPOINT dan "(sejak H8)" di `BUILD.md` (F7), serta "karena" di run 32b (F10).

**Perbaikan.** Semua temuan kedua ronde diperbaiki di kode, script atau dokumen ini. Perbaikan CS-1 diperluas: trap juga menangani QUIT, dan run yang berakhir dengan status sinyal dilaporkan `[INTERRUPTED]`. Default runner mutasi kini `4 7 5000000 1000 120`. Versi test run 32c dan 32d disimpan di `stress-test-versions/` (run 32b memakai kode run 32c sebelum konstanta default dan komentarnya diubah); versi run 32 tidak tersimpan dan tidak dapat dipulihkan. Galat setup test kini dicetak sebagai `[ERROR]`. Ronde perbaikan kedua hanya mengubah teks pesan dan komentar test, jadi bukti run 32d tetap berlaku untuk versi sekarang; pemeriksaan script ada di §25.4.

Yang tetap belum, keduanya opsional: pemeriksaan urutan assembly `slot_read` dan `publish` untuk LLVM 23.1.7 sebagai bagian gate (EV-8, EV-9), dan header lingkungan di setiap file hasil (SPD-11; untuk run 32d argumen dan compiler dicatat di file prediksinya). Bukti run 32b tetap berlaku untuk versi test saat itu.

### 25.7 Yang belum

- Stress test word keputusan terhadap byte probe, penandaan grup, COLLECTING dan ABORT (I40, E26, E27, M13, Z26).
- Pemeriksaan urutan assembly `slot_read` dan `publish` untuk toolchain UEFI (LLVM 23.1.7) sebagai bukti deterministik, di samping stress test.
- Pengukuran di target, dengan LP UEFI nyata, dan pengukuran mask NMI sesudah exit SHUTDOWN (§23.10).

## 26. Penulis file bersama untuk ketiga alat pemilik (`tools/lapisid_files.py`)

Status 2026-12-18: **host-side, alat Python saja.** Tidak ada kode C yang berubah. Agen tidak menjalankan alat pada data nyata; semua test memakai data sintetis dan kunci test publik. Gate hanya menjalankan Python 3.14; Python 3.11 sampai 3.13 tidak diuji (review T16).

### 26.1 Celah yang ditutup

- **Alat CPU** (`tools/lapisid_reference_profiles.py`) punya kelemahan yang sama dengan QT-5 dan QT-8 alat catatan platform, yang sudah ada sebelum potongan §24 (§24.8, §24.9):
  - `sign` dan `migrate-v1` menulis langsung ke nama output. Kegagalan atau Ctrl+C di tengah penulisan meninggalkan bundle setengah jadi dengan nama akhir, dan file itu lalu menghalangi run berikutnya. Dengan `--force`, bundle lama sudah terpotong sebelum yang baru lengkap, jadi keduanya hilang.
  - Tidak ada flush ke disk, jadi mati listrik sesudah run dapat meninggalkan bundle bernama yang kosong.
  - `--output` berupa `.`, `..` atau folder berakhir dengan `[FAIL] [Errno 13] Permission denied: '<path seperti diketik>'` (misalnya `'.'`) di Windows: alasannya menyesatkan, dan bila path diberikan lengkap, pesan itu memuat nama akun.
  - File kunci yang tidak dapat dibaca dilaporkan sebagai "must contain exactly 32 bytes as hex". File kunci ber-BOM UTF-8, yang ditulis Windows PowerShell 5.1 dengan `-Encoding utf8`, ditolak dengan pesan yang sama.
- **Alat lab** (`tools/lapisid_lab_reference.py`, §18.6): penulisnya tidak melakukan flush ke disk sebelum memberi nama. Padahal docstring-nya dan `docs/16` §3 menjanjikan bahwa mati listrik tidak pernah meninggalkan file setengah jadi dengan nama akhir. Key juga dibuat dengan mode bawaan, yang di POSIX dapat dibaca akun lain. Alat ini hanya berjalan di Windows, tempat mode tidak berlaku, jadi bagian kedua tidak berdampak pada run pemilik.
- **Alat catatan platform** (`tools/lapisid_platform_records.py`), penulis verifikasi ronde 2 (§24.8): `_create_new` memanggil `os.open`, lalu `os.fdopen` di dalam `try`. CPython memeriksa sinyal yang tertunda tepat saat panggilan builtin kembali, dan baris `os.open` berada di luar `try`. Jadi Ctrl+C yang tiba saat `os.open` kembali menghilangkan descriptor. Di Windows file sementara lalu tidak dapat dihapus selama proses hidup, dan run berakhir dengan file sisa. Regresi ini ditemukan saat kode dipindahkan ke modul bersama; repro di §26.4. Review menemukan jendela kedua (W7): interupsi saat `os.fdopen` kembali, di dalam `try`, membuang stream, yang menutup descriptor, lalu `os.close` menutupnya sekali lagi. `EBADF` lalu menggantikan KeyboardInterrupt, sehingga CLI mencetak `[FAIL] [Errno 9] Bad file descriptor`, dan penutupan ganda dapat mengenai descriptor yang sudah dipakai ulang thread lain. WR4 menutup keduanya.
- **Ditemukan review potongan ini** (§26.6), di kode ronde pertama potongan ini atau sebelumnya:
  - W1: di fallback POSIX tanpa hard link, Ctrl+C saat `open()` kembali meninggalkan file kosong dengan nama akhir, yang menolak setiap run berikutnya tanpa `--force`.
  - W2: baris `[FAIL]` dapat memuat path lengkap, termasuk nama akun Windows: OSError dari Python (misalnya file input yang tidak ada), penolakan alat lab bila `ref-profile.json` sudah ada, baris galat compiler collector, dan keenam penolakan `read_utf8_json` (UTF-16 atau UTF-32, UTF-8 tidak sah, kunci ganda, JSON rusak, nesting terlalu dalam, angka terlalu panjang). Penolakan pembaca JSON itu ditemukan saat menulis mutan run 33d (J-1 sampai J-6).
  - W3: Ctrl+C di jeda percobaan ulang penghapusan file sementara keluar tanpa catatan, walau file sementara tertinggal.
  - W4: `FileExistsError` dari pembuatan file sementara, yaitu nama acak 128 bit yang kebetulan sudah dipakai, diterjemahkan menjadi "already exists" untuk output, lalu file milik penulis lain itu dihapus.
  - W5 dan W8: di Windows, nama perangkat (`NUL`, `CON`, `COM1`, juga dengan ekstensi), nama berakhiran titik atau spasi, dan karakter yang ditolak Windows lolos pemeriksaan output. Repro: `NUL` ditolak sebagai "NUL already exists; nothing was replaced (--force replaces it)", juga ketika `--force` dipakai, dan titik di akhir nama dibuang Windows tanpa pemberitahuan, sehingga file mendapat nama lain dari yang diminta.
  - W10: pemuat kunci membaca file tanpa batas, jadi perangkat atau file raksasa sebagai `--key-file` dapat menggantung alat atau menghabiskan memori.
- **Ditemukan review ulang** (§26.6), di kode ronde review atau sebelumnya:
  - RW-1: Ctrl+C pada alat CPU dan alat platform berakhir dengan traceback Python. Setiap frame-nya menyebut lokasi lengkap file program, dan dengan `--output` absolut baris PermissionError yang terantai memuat path lengkap file sementara dan output. Catatan file sisa hanya muncul sebagai baris terakhir traceback. Ini sudah ada sebelum potongan ini; hanya alat lab yang menangkap Ctrl+C.
  - RW-2: baris galat compiler collector punya dua celah.
    - Redaksinya hanya mengganti tiga string persis. Object sementara clang di `%TEMP%`, yang berada di bawah folder akun, dan toolchain yang dipasang per pengguna lolos.
    - Keluaran compiler didekode ketat dengan code page ANSI (cp1252). `Ł` (UTF-8 `C5 81`) di sebuah path menghentikan thread pembaca subprocess dengan traceback, sehingga stderr menjadi `None` dan `AttributeError` lolos dari `main`. `é` berubah menjadi mojibake yang lolos penggantian persis.
  - RW-3: `describe` mencetak `str(exc)` untuk OSError tanpa nama file. Galat `tempfile` "No usable temporary directory found in [...]" mendaftar setiap folder yang dicoba, termasuk folder akun.
  - RW-4: `--output` yang berakhiran pemisah atau `/.` (`newdir/`, `newdir/.`, `x/./y/.`) ditulis sebagai file bernama folder itu, karena pathlib membuang pemisah dan `.` di akhir. Akibat terburuknya: `--output lab-output/` yang diberikan sebelum folder itu ada menulis bundle ke file `lab-output`, yang tidak tercakup pola folder `lab-output/` di `.gitignore`. Ini sudah ada sebelum potongan ini.
  - RW-5: sesudah sebuah kegagalan, satu Ctrl+C di beberapa titik handler pembersihan meninggalkan file sementara tanpa catatan, atau di fallback POSIX file parsial dengan nama akhir. Titik di awal handler adalah kembalinya `close()`, masuknya `note_leftover`, dan dua frame pathlib yang membangun nama untuk catatan. Bila penghapusan file yang ditahan terbuka gagal, ada lima titik lagi di akhir handler, sebelum catatannya ditambahkan. Sweep §26.4 terhadap modul sebelum RW-5 menandai 4 titik pada output yang ada, 4 pada `check` yang gagal, 9 pada `check` yang gagal sementara file ditahan terbuka (4 di awal handler, 5 di akhirnya), dan 7 pada fallback POSIX yang gagal menulis (3 file parsial, 4 file sementara) (review akhir FT-8).
  - RW-6: `ENOSYS` tidak termasuk errno "tanpa hard link". Filesystem FUSE tanpa operasi `link` (misalnya sshfs tanpa ekstensi hard link, di Linux sebelum 6.15 tanpa backport) menolak setiap `sign` tanpa `--force`. Ini aman, tetapi tidak sesuai komentar modul.
  - RW-7: nama tanpa bagian terakhir (`Q:`, akar share) tampil sebagai `''` di baris `[FAIL]`.
  - RW-8: `--force` alat CPU kini mengganti file, bukan menulis-tembus. Link diganti, dan di POSIX bundle read-only ikut diganti. Bantuan dan dokumen tidak menyebutnya. Selain itu, sejak penolakan `read_utf8_json` hanya menyebut nama file, penolakan `lapisid_diff` atas dua input yang bernama sama (`before/baseline.json`, `after/baseline.json`) tidak lagi menyebut input mana yang gagal.
- **Ditemukan review akhir** (§26.6), di kode ronde review ulang atau sebelumnya:
  - FC-1: perbaikan RW-1 hanya menangkap Ctrl+C di dalam `try` `main` alat CPU dan alat platform. Import modul, `configure_console`, pembacaan argumen, `print` kedua handler dan baris `[PASS]` terakhir berada di luar `try` itu. Ctrl+C di titik-titik itu masih berakhir dengan traceback yang menyebut folder program dan instalasi Python, dengan exit 130 atau `0xC000013A`, bukan 2. Pada run `sign` yang hangat, bagian di luar `try` lebih panjang daripada `try` itu sendiri. Alat lab punya susunan yang sama sejak sebelum potongan ini.
  - FC-2: di fallback POSIX tanpa hard link, bila penulisan akhir gagal dan file parsial tidak dapat dihapus, Ctrl+C di jeda percobaan ulang penghapusan file sementara menyembunyikan catatan file parsial. Catatan itu menempel di exception yang lebih awal dalam rantai `__context__`, sedangkan baris `[FAIL]` hanya membaca catatan exception teratas. Baris itu juga menyatakan "--output is only ever written complete", padahal file parsial tertinggal dengan nama akhir.
  - FC-3: `lapisid_diff` membaca input profil tanpa peran. OSError-nya dan penolakan "profile must be a JSON object" mencetak path seperti diketik, begitu juga OSError output perintah `fixture`.
  - FC-4: `describe` menulis folder kerja (`.` atau nama kosong) sebagai `<drive or share root>`. Pathlib juga tidak memberi bagian terakhir untuk kedua nama itu.
- **Ditemukan review perbaikan review akhir** (§26.6), di kode ronde review akhir (blok ini ditambahkan atas review perbaikan kedua FY-D-17):
  - FX-C-1: `exception_notes` juga membaca konteks yang disembunyikan `raise ... from None`. Baris `[FAIL]` `migrate-v1` atas payload bersarang dalam lalu membawa catatan encoder json yang menyebut nama field JSON input, celah sejenis W2. Versi itu tidak pernah sampai ke repo live (WR23).
  - FX-C-2 dan FX-C-3: hook gagal sendiri pada stdout `None` dan pada Ctrl+C kedua di flush-nya, dengan "Error in sys.excepthook", traceback yang menyebut folder, dan exit 0xC000013A.
  - FX-C-4: `from __future__ import annotations` berjalan sebelum hook.
  - FX-C-7: pipe stdout tanpa pembaca berakhir dengan exit 120 dan "Exception ignored while flushing sys.stdout" sesudah baris `[FAIL]`.
- **Ditemukan review perbaikan kedua** (§26.6), di kode ronde perbaikan review akhir:
  - FY-C-1: penjagaan WR24 hanya ada di hook dan `_fail` alat lab. Ctrl+C yang ditangkap handler `main` alat CPU atau platform sesudah baris stdout di dalam `try` (`[PASS]` `migrate-v1`, `[NOTE]` alat platform, digest `config-digest`), dengan pembaca stdout yang sudah pergi, masih berakhir dengan baris `[FAIL]`, lalu "Exception ignored while flushing sys.stdout" dan exit 120. Jalur itu ada sejak RW-1.
  - FY-C-2: hook membentuk barisnya (`fail_line`) di dalam penjagaan cetaknya. Ctrl+C kedua saat catatan dibaca ikut tertelan bersama cetakan itu, sehingga run berakhir dengan exit 2 tanpa baris `[FAIL]`.
- **Ditemukan review perbaikan ketiga** (§26.6), di kode ronde perbaikan kedua:
  - WZ-C-1: bila flush hook gagal karena pembaca stdout sudah pergi, Ctrl+C kedua yang tiba saat `fileno()` atau `os.open()` cabang pengalihan kembali ditelan klausa `except` cabang itu, sehingga stdout tidak dialihkan. Baris `[FAIL]` tetap tertulis, tetapi flush Python saat keluar gagal lagi: "Exception ignored while flushing sys.stdout" dan exit 120. Ctrl+C yang ditekan selama flush yang gagal juga muncul di titik itu. Perilakunya sudah ada sejak ronde perbaikan review akhir; janji exit 2 di docstring dan WR22 dipertegas ronde perbaikan kedua.

### 26.2 Keputusan (WR1–WR24, didelegasikan pemilik)

WR menandai keputusan penulis (*writer*) potongan ini.

| # | Keputusan | Alasan |
|---|---|---|
| WR1 | Satu modul bersama, `tools/lapisid_files.py`, hanya dengan library standar, dipakai ketiga alat | Satu implementasi untuk direview dan dimutasi. Dasarnya penulis alat catatan platform, yang sudah dua kali direview dan diuji mutasi (run 30c) |
| WR2 | File sementara `.lapisid-<128 bit acak dalam hex>.tmp` di folder output, untuk ketiga alat | Panjang nama tetap, jadi nama output sampai 255 karakter tetap dapat ditulis (QF-3). Folder yang sama membuat rename tidak pernah pindah volume |
| WR3 | Data di-flush ke disk (`flush`, lalu `fsync`) sebelum file diberi nama. Bila `fsync` gagal, juga karena filesystem tidak mendukungnya, penulisan gagal dan file sementara dihapus | Janji "nama akhir hanya berisi file utuh" kini berlaku juga saat mati listrik, selama disk menghormati flush. Pengecualiannya fallback POSIX tanpa hard link (FAT, exFAT, sebagian share jaringan, FUSE tanpa operasi link): di sana data ditulis langsung ke nama akhir, jadi mati listrik di tengah penulisan itu dapat meninggalkan file setengah jadi (`link_new`). Alat CPU dan lab dulu menulis tanpa fsync, jadi di filesystem yang tidak mendukung fsync mereka dulu berhasil dan kini menolak. Filesystem seperti itu tidak tersedia untuk diuji (review W9) |
| WR4 | `create_new` membuka dengan `open(path, "xb", opener=functools.partial(os.open, mode=0o600))` | Eksklusif, mode 0600 di POSIX, dan tidak ada kode Python di antara pembuatan file dan stream yang memiliki descriptor-nya. Interupsi yang tiba saat `open()` kembali membuang stream itu, yang menutup file, sehingga file sementara masih dapat dihapus. Tidak ada `os.close` kedua yang dapat menutup descriptor dua kali (W7) |
| WR5 | Output yang sudah ada ditolak dengan "`<nama>` already exists; nothing was replaced". Petunjuk " (--force replaces it)" ditambahkan hanya bila `--force` tidak dipakai, dan hanya oleh `sign` alat CPU dan alat platform | `migrate-v1` dan alat lab tidak punya `--force` |
| WR6 | Output yang tidak menamai file ditolak sebelum apa pun ditulis dan sebelum folder apa pun dibuat, di ketiga alat: nama kosong, `.`, `..`, folder yang ada, dan di Windows nama yang tidak disimpan Windows sebagaimana diberikan. Yang terakhir mencakup karakter `<>:"/\|?*` dan karakter kontrol (`:` menunjuk NTFS stream file lain), nama berakhiran titik atau spasi, dan nama perangkat seperti `NUL`, `CON` atau `COM1`, dengan atau tanpa ekstensi | Karakter diperiksa modul sendiri, tidak diserahkan ke library, sehingga Python 3.11 sampai 3.14 menolak nama yang sama. Nama perangkat diperiksa `ntpath.isreserved` (3.13 ke atas) atau `PureWindowsPath.is_reserved` (3.11, 3.12). Alat lab memakai nama tetap, jadi di sana penolakan ini hanya terjadi bila folder dengan nama itu dibuat di tengah run. Pesannya lalu menyebut `--output`, walau alat lab tidak punya opsi itu; dicatat, tidak diubah |
| WR7 | Satu pemuat kunci: tepat 64 digit hex, boleh dikelilingi whitespace ASCII (spasi, tab, CR, LF, VT, FF) dan boleh diawali BOM UTF-8. File lebih dari 4096 byte ditolak: pemuat meminta paling banyak 4097 byte, satu byte melewati batas, dan stream ber-buffer dapat mengambil satu buffer dari disk (review akhir FD-14). File kunci yang tidak dapat dibaca dilaporkan hanya dengan alasannya, tanpa path: "cannot read the `<jenis>` key file (`<alasan>`)" | Isi file dan path-nya tidak pernah muncul di pesan. Batas baca mencegah perangkat atau file raksasa sebagai `--key-file` menggantung alat (W10). Pemuat CPU lama menerima `\x1c` sampai `\x1f` di sekitar digit (aturan `str.strip`); kini karakter itu ditolak |
| WR8 | Baris `[FAIL]` alat CPU kini membawa catatan file sisa, seperti dua alat lain | Pemilik tahu file mana yang harus dihapus |
| WR9 | Tidak ada fsync folder sesudah rename di POSIX, dan tidak ada write-through di Windows | Sesudah mati listrik, nama baru dapat hilang, sehingga yang tersisa keadaan lama: tidak ada file, atau file lama. File setengah jadi tetap tidak pernah muncul dengan nama akhir, kecuali di fallback WR3. NTFS men-journal rename, jadi rename itu atomik, tetapi tidak langsung tahan mati listrik; di Windows pun nama baru dapat hilang, dengan akibat yang sama |
| WR10 | Baris `[FAIL]` ketiga alat hanya menyebut nama file, tidak pernah foldernya. `describe` menulis OSError yang membawa nama file sebagai kode, alasan dan bagian terakhir setiap nama. Pesan alat sendiri dibangun dari nama file. Baris galat compiler collector menyebut sumber dan program dengan namanya, dan folder build sebagai `<build folder>`. Keenam penolakan `read_utf8_json` menyebut nama file | Pemilik dapat menempel baris `[FAIL]` ke chat, dan folder dapat memuat nama akun Windows (W2). Validator profil sintetis (`tools/lapisid_profiles.py validate`) tetap mencetak path seperti diketik; alat itu hanya dipakai untuk fixture repo |
| WR11 | `FileExistsError` hanya diterjemahkan menjadi penolakan output di sekitar pemberian nama (`publish`). Nama sementara yang ternyata sudah dipakai dilaporkan apa adanya, dan file di sana dibiarkan | File itu bukan milik run ini (W4). Peluangnya 2^-128 per run |
| WR12 | Interupsi selama penghapusan file sementara dilaporkan di tempat error semula, dengan catatan yang menyebut file sisa bila file itu masih ada. Bila stream belum tertutup, yaitu blok `with` belum sempat berjalan atau interupsi tiba sebelum `__exit__`-nya menutup file, handler menutupnya sebelum menghapus (review akhir FD-16) | Pemilik tahu file mana yang harus dihapus (W3). Windows menolak menghapus file yang masih terbuka (W6) |
| WR13 | `.lapisid-*.tmp` diabaikan Git di seluruh repo, bukan hanya di `lab-output/` | Sisa dari alat CPU atau platform di folder lain repo tidak ikut ter-commit. Nama bersama tidak lagi menunjukkan sisa mana yang berisi key baru; sisa seperti itu dikenali dari ukurannya, tepat 65 byte (W9) |
| WR14 | Ctrl+C di dalam `try` `main` alat CPU dan alat platform berakhir dengan satu baris `[FAIL]` dan exit 2, seperti di alat lab. Perintah yang menulis `--output` (`sign`, dan `migrate-v1` alat CPU) mencetak "interrupted; --output is only ever written complete", kecuali bila sebuah catatan menyebut file parsial dengan nama akhir (WR23); `verify` dan `config-digest` mencetak "interrupted". Catatan file sisa mengikutinya, dipisah `; `. Ctrl+C di luar `try` itu ditangani WR22 | Traceback memuat folder, dan catatan file sisa hanya menjadi baris terakhirnya (RW-1). Di dalam `try`, kedua alat mencetak ke stdout hanya sesudah output ditulis (`[NOTE]` alat platform, `[PASS]` `migrate-v1`) atau sebagai hasil `config-digest` (digest-nya). Ctrl+C tepat sesudah baris seperti itu menambahkan baris `[FAIL]`, dan baris yang sudah dicetak tetap benar. Sejak ronde perbaikan kedua kedua baris `[FAIL]` `main` dicetak lewat `print_fail` (WR24), yang lebih dulu mem-flush stdout, seperti `_fail` alat lab. Baris `[FAIL]` kini tampil sesudah baris stdout juga pada satu pipe, dan pembaca stdout yang sudah pergi tidak lagi mengubah exit 2 menjadi 120. Sebelumnya stdout tidak di-flush lebih dulu: pada satu pipe baris `[FAIL]` dapat tampil lebih dulu (review akhir FD-17), dan tanpa pembaca stdout run berakhir dengan exit 120 (review perbaikan kedua FY-C-1) |
| WR15 | clang dijalankan dengan TMP, TEMP dan TMPDIR menunjuk folder build. Keluaran clang dan collector dibaca sebagai UTF-8, dengan byte yang tidak terdekode diganti. Sesudah tiga penggantian persis (sumber, program, folder build), folder home (`Path.home()`, tanpa beda huruf besar-kecil, dengan kedua pemisah) diganti `<home>`; tanpa home yang diketahui, atau bila home adalah akar drive, langkah itu dilewati | Object sementara clang ikut terhapus bersama folder build dan tercakup `<build folder>`. LLVM menulis UTF-8 ke pipe, dan dekode yang tidak pernah gagal menjamin baris `[FAIL]`, bukan traceback (RW-2). Verifikator menolak redaksi path absolut generik, karena aturan yang memotong di spasi membocorkan sebagian `C:\Users\First Last\...`. Bentuk pendek 8.3 folder home (`FIRSTL~1`) tidak dikenali (§26.7) |
| WR16 | Galat `TemporaryDirectory` tanpa nama file menjadi "no usable temporary folder for the collector build". Galat yang menyebut nama file diteruskan dan ditulis `describe` | Pesan `tempfile` mendaftar setiap folder yang dicoba (RW-3). Mengubah `describe` menjadi `os.strerror` ditolak, karena pesan khas Windows hilang. Docstring `describe` kini menyebut bahwa OSError yang dibangun kode library dapat memuat lebih dari kode dan alasan |
| WR17 | `--output` ditolak bila bagian terakhirnya seperti diberikan, yaitu `os.path.basename` sebelum pathlib menormalkannya, kosong, `.` atau `..`. Nama berakhiran pemisah punya bagian terakhir kosong, jadi tercakup tanpa aturan sendiri. `check_output` menerima str, bytes atau path dan mengembalikan `Path`. `.gitignore` kini memakai pola `lab-output` tanpa garis miring | RW-4. Review ulang mengusulkan aturan "berakhiran pemisah" terpisah. `basename` sudah `''` untuk nama seperti itu, di `ntpath` (kedua pemisah) maupun `posixpath`, jadi aturan itu redundan dan dihapus sebelum run 33g (diperiksa pada 14 nama dengan kedua modul). Verifikator RW-4 menunjukkan akibat terburuknya: `--output lab-output/` menulis bundle host-private sebagai file `lab-output` di akar repo, yang tidak tercakup pola folder `lab-output/`. Penolakan nama menutup jalur itu. Pola baru juga mengabaikan file bernama `lab-output` yang ditulis dengan sengaja, dan tidak ada file ter-track yang terkena (`git ls-files -ci --exclude-standard` kosong). Komponen folder yang dinormalkan Windows, seperti `sub./out.json`, tetap diterima: file ditulis ke `sub\out.json`, nama yang sama bagi Windows |
| WR18 | Catatan file sisa dibangun begitu namanya tetap, sebelum file dibuat (`leftover_note`). Handler pembersihan diawali `try` yang mencakup penutupan stream (hanya bila stream belum tertutup), penghapusan dan penambahan catatan. Interupsi di dalamnya keluar dengan catatan bila file masih ada | Tidak ada kode Python di antara kegagalan dan `try` itu yang dapat dihentikan interupsi (RW-5). Sisa jendela, yaitu Ctrl+C kedua dalam mikrodetik di klausa `except` pembersihan itu sendiri, atau sebelum stream ada, dicatat di docstring `leftover_note` dan §26.7 |
| WR19 | `ENOSYS` termasuk `NO_LINK_ERRNOS` | RW-6. Aman: `link(2)` melaporkan `EEXIST` sebelum operasi filesystem berjalan, dan fallback tetap membuka dengan `O_EXCL` |
| WR20 | Nama tanpa bagian terakhir yang punya anchor (drive, akar share, `/`) ditulis `<drive or share root>`. Folder kerja, yaitu `.` atau nama kosong, ditulis `'.'` (review akhir FC-4) | RW-7. Pathlib tidak memberi bagian terakhir untuk `.` dan nama kosong juga; tanpa pemeriksaan anchor, folder kerja disebut akar drive |
| WR21 | Bantuan `--force` kedua alat menyebut bahwa file diganti, bukan ditulis-tembus: link diganti, di POSIX file baru mengambil mode lama dan bundle read-only ikut diganti, dan Windows menolak bundle read-only. Penolakan `lapisid_diff` diawali peran input (`baseline`, `active`, `before`, `after`, dan sejak review akhir `profile`), dan OSError-nya ditulis `describe`. OSError output perintah `fixture` diawali `output`, dan penolakan `load_profile` atas profil yang bukan objek JSON hanya menyebut nama file (FC-3) | RW-8. Penggantian atomik memang kontrak `--force`, dan alat platform sudah begitu sejak ronde 2; yang kurang hanya bantuannya. Sebelumnya `lapisid_diff` mencetak OSError input dengan path lengkap. Profil, yang dibaca `compare`, `persistence`, `self-test` dan `fixture`, semula berada di luar pembungkus RW-8 (FC-3) |
| WR22 | Setiap alat memasang `sys.excepthook` sendiri (`_interrupted`) sebagai kode pertamanya sesudah docstring dan `import sys`, sebelum import lain, hanya bila dijalankan sebagai program (`__name__ == "__main__"`). Ketiga salinannya identik. KeyboardInterrupt yang lolos dari `main`, yaitu saat alat dimuat atau membaca argumen, saat handler mencetak baris `[FAIL]`, atau sesudah baris terakhir dicetak, berakhir dengan baris `[FAIL] interrupted` di stderr dan exit 2. Begitu `lapisid_files` termuat, baris itu dibentuk `fail_line` dan membawa catatan rantai exception-nya (WR23). Hook lebih dulu mem-flush stdout, jadi baris itu yang terakhir. Stdout yang gagal di-flush sementara punya descriptor diarahkan ke null device (WR24); bila pengalihan itu tidak terlaksana, karena stream tidak punya descriptor atau Ctrl+C kedua menghentikannya, `sys.stdout` dijadikan `None`, yang dilewati Python saat keluar. Baris dibentuk lebih dulu, di blok `try` sendiri, lalu dicetak di blok berikutnya. Ctrl+C kedua saat flush yang gagal atau saat pengalihannya berakhir dengan baris `[FAIL]` dan exit 2; saat baris dibentuk, dengan `[FAIL] interrupted` tanpa catatan dan exit 2; saat baris dicetak, dengan exit 2, dan baris itu dapat hilang. Ctrl+C kedua yang memotong flush itu sendiri membiarkan output yang tertunda untuk flush Python saat keluar, yang menulisnya (§26.7). Exception lain diteruskan ke hook sebelumnya, sehingga bug tetap berakhir dengan traceback | FC-1; fix review FX-C-2 sampai FX-C-4 dan FX-T-6; review perbaikan kedua FY-C-2 dan FY-T-1; review perbaikan ketiga WZ-C-1 dan WZ-D-1. Pengalihan yang tidak terlaksana tidak dibiarkan: stdout itu sudah gagal di-flush, jadi output di buffernya tidak lagi sampai ke pembaca, dan menjadikannya `None` mencegah flush kedua saat keluar. Klausa flush sendiri tidak mengubah stdout: flush Python saat keluar menulis output yang tertunda secara eksplisit. Membuang stdout di sana juga tidak kehilangan output, karena Python masih menulis buffer stream aslinya saat finalisasi (run 33o, O2 ekuivalen), tetapi itu bergantung pada finalisasi. Satu blok kode di tiap alat mencakup seluruh bagian di luar `try` `main`, termasuk import. Alternatif yang ditolak: membungkus `raise SystemExit(main())` saja, yang tidak mencakup import; memindahkan import ke dalam `main`; dan mengabaikan SIGINT sampai `main` siap, yang membuat alat yang macet saat dimuat tidak dapat dihentikan dengan Ctrl+C. Baris hook tidak menyebut `--output`, karena di luar `try` `main` tidak ada file yang sedang ditulis. Ia membawa catatan rantai, karena Ctrl+C di handler `main` lolos dengan kegagalan yang sedang dilaporkan sebagai konteksnya; catatan file sisa kegagalan itu tidak boleh hilang (FX-T-6). Baris dibentuk sebelum dicetak, dengan `[FAIL] interrupted` sebagai cadangan, agar Ctrl+C kedua saat catatan dibaca tidak ikut menelan baris itu; sebelumnya `fail_line` dipanggil di dalam penjagaan cetak, sehingga run berakhir dengan exit 2 tanpa baris apa pun (FY-C-2). `from __future__ import annotations` dibuang dari ketiga alat: tidak ada yang memakai anotasi, dan import itu berjalan sebelum hook (FX-C-4). Python sendiri mem-flush stdout sebelum memanggil hook bila alat dijalankan sebagai file (`python tools/<alat>.py`), tetapi tidak lewat `python -m` atau `python -c`; di sana flush hook yang menjaga urutan (run 33i, 33j). Jendela yang tersisa dicatat di §26.7 |
| WR23 | Baris `[FAIL]` membawa catatan dari rantai exception yang ditampilkan traceback (`exception_notes`): exception itu sendiri, lalu `__cause__`-nya bila ada, dan bila tidak, `__context__`-nya kecuali disembunyikan `raise ... from None`, dan seterusnya. Setiap catatan muncul sekali, dan rantai yang berputar tetap berhenti, juga bila putarannya tidak kembali ke exception awal (review perbaikan kedua FY-T-4). `interrupted_line` hanya menyatakan "--output is only ever written complete" bila tidak ada catatan, di posisi mana pun, yang menyebut file parsial dengan nama akhir. Alat lab memakai `fail_line` yang sama | FC-2; fix review FX-C-1. Catatan menyebut file yang tertinggal, di mana pun dalam rantai yang ditampilkan traceback catatan itu ditambahkan (review perbaikan kedua FY-D-19). Ronde review akhir juga membaca konteks yang disembunyikan `from None`. Itu dibatalkan: alat menyembunyikan konteks justru agar isi input tidak tampil, dan di Python 3.14 encoder json menambahkan catatan yang menyebut nama field JSON input. `migrate-v1` atas payload sintetis bersarang 12.000 tingkat mencetak satu baris 333 KB dengan 9.303 nama field JSON. Versi itu (commit stage `3b66b96`) tidak pernah sampai ke repo live, jadi tidak pernah dijalankan pemilik; alat CPU live sebelum potongan ini mencetak `[FAIL] {exc}` tanpa catatan (review perbaikan kedua FY-D-2). Tidak ada catatan file sisa di konteks tersembunyi: setiap `from None` di ketiga alat dan modul bersama membungkus exception tanpa catatan file sisa (diperiksa verifikator). Sejak ronde perbaikan kedua, sweep §26.4 membaca rantai dengan aturan yang sama, sehingga catatan file sisa penulis bersama yang jatuh ke konteks tersembunyi ditandai sweep (FY-D-19). Alternatif yang ditolak: menyalin catatan ke exception yang lebih baru di kedua handler pembersihan, karena menambah kode di klausa `except` pembersihan dan memperlebar jendela WR18; dan mengambil dari konteks tersembunyi hanya catatan berbentuk `leftover_note`, yang menambah aturan tanpa kasus yang membutuhkannya |
| WR24 | Baris `[FAIL]` penutup `main` alat CPU dan alat platform dan `_fail` alat lab dicetak lewat `print_fail` di `lapisid_files`; baris hook `_interrupted` dicetak hook sendiri. `print_fail` lebih dulu mem-flush stdout. Bila flush itu gagal sementara stdout punya file descriptor (pembacanya sudah pergi, atau galat I/O), descriptor itu diarahkan ke null device, lalu descriptor null device milik `print_fail` ditutup lagi. Descriptor stdout diminta lebih dulu, jadi stream tanpa descriptor, misalnya stream yang sudah ditutup, tidak membuka apa pun. Stdout `None`, yaitu Python yang dimulai tanpa stdout, tidak di-flush. Baris `[FAIL]` tetap ditulis ke stderr, dan exit 2. Stream tanpa descriptor yang gagal di-flush dibiarkan `print_fail`, dan flush Python saat keluar lalu gagal lagi; stdout alat selalu punya descriptor (review perbaikan ketiga WZ-C-2). Hook `_interrupted` memegang salinan penjagaan ini di blok kodenya sendiri, karena hook harus berjalan sebelum `lapisid_files` dimuat. Salinan itu sengaja berbeda: ia tidak menutup descriptor null device, karena proses segera keluar; ia menelan Ctrl+C kedua (`except BaseException`), sedangkan `print_fail` hanya menangkap `Exception`, sehingga Ctrl+C kedua sampai ke hook, yang mem-flush lagi; ia menjadikan `sys.stdout` `None` bila pengalihan tidak terlaksana (WR22); dan cetakannya dijaga (WZ-D-3) | Fix review FX-C-2, FX-C-7 dan FX-T-3; review perbaikan kedua FY-C-1, FY-C-3 dan FY-T-3. Tanpa itu, flush Python saat keluar gagal lagi: exit 120 dan pesan "Exception ignored while flushing sys.stdout" sesudah baris `[FAIL]`. Sebelum ronde perbaikan review akhir, stdout `None` bahkan berakhir dengan "Error in sys.excepthook", traceback yang menyebut folder, dan exit 130 (0xC000013A di Windows). Flush Python saat keluar melewati stdout `None` dan stream yang sudah ditutup, jadi keduanya tidak perlu dialihkan. Penjagaan semula hanya ada di hook dan `_fail`, sehingga Ctrl+C yang ditangkap `main` sesudah baris stdout masih berakhir dengan exit 120 (FY-C-1); kini satu helper dipakai ketiga alat. Dokumentasi Python menganjurkan pengalihan ke null device untuk BrokenPipeError. Alternatif yang ditolak: `os._exit(2)` sesudah baris `[FAIL]`, yang melewati pembersihan `atexit`, termasuk penghapusan folder sementara build collector alat lab (FX-C-6). Output yang masih di buffer stdout hilang, karena tidak ada lagi yang membacanya. Pembaca stderr yang pergi tetap berakhir dengan exit 120 dari Python (§26.7) |

### 26.3 Implementasi

- `tools/lapisid_files.py` (baru) memuat `write_new_file`, `create_new`, `write_synced`, `publish`, `link_new`, `keep_mode`, `check_output`, `is_reserved_on_windows`, `retry`, `discard`, `leftover_note`, `read_hex_key`, `describe`, `exception_notes`, `fail_line`, `interrupted_line` dan `print_fail`. Baris `[FAIL]` memakai konstanta `INTERRUPTED`, `INTERRUPTED_WRITING`, `PARTIAL_FILE` dan `NO_LAST_PART` modul ini. Alurnya sama dengan penulis alat platform di §24.4: periksa output, buat folder, tulis ke file sementara eksklusif, flush ke disk, jalankan `check(file sementara)` bila diberikan, lalu beri nama. Tanpa `--force`, Windows memakai rename yang menolak tujuan yang ada; POSIX memakai hard link, dengan fallback untuk filesystem tanpa hard link. Fallback itu menghapus file akhirnya sendiri bila penulisan gagal atau terinterupsi, juga saat `open()` kembali (W1), kecuali nama itu ternyata sudah diambil proses lain. Dengan `--force`, `os.replace` mengganti file lama dalam satu langkah, dan di POSIX file baru lebih dulu mengambil mode file lama. Pada kegagalan apa pun, termasuk interupsi, file sementara dihapus. Bila penghapusan itu juga gagal, error membawa catatan yang menyebut file sisanya; catatan itu dibangun sebelum file dibuat (WR18).
- **Alat CPU:** `_write_new_json` dan `load_reference_key` kini memanggil modul bersama, dan `main` mencetak `describe(exc)` beserta catatan error. `sign` memakai petunjuk `--force`, sedangkan `migrate-v1` tidak. `main` menangkap Ctrl+C dan mencetak `interrupted_line` (WR14, WR23), alat memasang hook `_interrupted` untuk Ctrl+C di luar `try` itu (WR22), dan bantuan `--force` menyebut penggantian (WR21). Kedua baris `[FAIL]` `main` dicetak lewat `print_fail` (WR24).
- **Alat platform:** penulis dan pemuat kuncinya dipindahkan ke modul bersama, dan `main` mencetak `describe(exc)`. Perilakunya tidak berubah, kecuali keputusan modul bersama yang kini berlaku untuknya: WR4, WR6, WR7 (batas 4096 byte), WR10, WR11, WR12 dan WR17 sampai WR20 (review akhir FD-7). `main` menangkap Ctrl+C dan mencetak `interrupted_line` (WR14, WR23), alat memasang hook `_interrupted` (WR22), dan bantuan `--force` menyebut penggantian (WR21). Kedua baris `[FAIL]` `main` dicetak lewat `print_fail` (WR24).
- **Alat lab:** `_write_new_file` kini satu panggilan ke `write_new_file` tanpa petunjuk `--force`. Konstanta dan fungsi percobaan ulang miliknya dihapus. Nama file sementaranya berubah dari `.<nama>.<hex>.tmp` menjadi `.lapisid-<hex>.tmp` (WR2). Baris `[FAIL]`, penolakan bundle yang sudah ada dan baris galat compiler mengikuti WR10. `build_collector` dan `run_collector_program` membaca UTF-8 dengan penggantian, clang mendapat TMP, TEMP dan TMPDIR folder build, dan `redact_build_line` juga mengganti folder home (WR15). `build_and_run_collector` menerjemahkan galat `TemporaryDirectory` tanpa nama file (WR16). Alat lab juga memasang hook `_interrupted` (WR22), dan `_fail` membentuk barisnya dengan `fail_line`, yang membawa catatan dari rantai exception yang ditampilkan traceback (WR23), lalu mencetaknya lewat `print_fail` (WR24; review perbaikan kedua FY-D-16).
- **`tools/lapisid_profiles.py`:** keenam penolakan `read_utf8_json` kini menyebut nama file, tidak lagi path-nya (W2). Penolakan `load_profile` atas profil yang bukan objek JSON juga (FC-3).
- **`tools/lapisid_diff.py`:** `read_evidence` membungkus `read_json`, dan `read_profile` membungkus `load_profile`, sehingga penolakan diawali peran input dan OSError ditulis `describe`. OSError output perintah `fixture` diawali `output` (WR21).
- **`.gitignore`:** `.lapisid-*.tmp` (WR13), dan `lab-output` tanpa garis miring (WR17).
- **`tests/unit/interrupt_probe.py` (baru):** helper test, bukan test, yang menjalankan sebuah alat sebagai `__main__` dengan satu Ctrl+C tiruan di titik yang dipilih (§26.4). Test hanya memberinya input sintetis, dan untuk alat lab hanya `--help`.
- **Ronde perbaikan review akhir** (fix review `wf_1472383c-48c`, §26.6):
  - `exception_notes` mengikuti rantai seperti traceback dan tidak lagi membaca konteks yang disembunyikan `from None` (WR23, FX-C-1).
  - Ketiga alat tanpa `from __future__ import annotations`; hook kini kode pertama sesudah `import sys` (FX-C-4). Flush-nya dijaga untuk stdout `None` dan untuk Ctrl+C kedua, stdout yang gagal di-flush diarahkan ke null device (WR24), dan barisnya dibentuk `fail_line` begitu `lapisid_files` termuat (FX-C-2, FX-C-3, FX-T-6).
  - `_fail` alat lab mendapat penjagaan yang sama untuk stdout `None` dan null device (WR24).
  - `migrate-v1` tidak berubah. Konteks `from None`-nya kini tetap tersembunyi juga di baris `[FAIL]`.
  - `tests/unit/interrupt_probe.py` mendapat opsi `--stdout-none`, `--flush-interrupts` dan `--noted-failure NAME`, memasang handler SIGINT Python sebelum profil, dan `main()`-nya hanya berjalan sebagai `__main__`. Docstring-nya kini menyebut bahwa `signal.raise_signal` memunculkan KeyboardInterrupt langsung di dalam fungsi profil (FX-T-10).
- **Ronde perbaikan kedua** (review perbaikan kedua `wf_7d1ae194-dd3`, §26.6):
  - `lapisid_files.print_fail` (baru) memegang penjagaan stdout WR24 dan menutup lagi descriptor null device-nya (FY-T-3). `_fail` alat lab dan kedua baris `[FAIL]` `main` alat CPU dan alat platform memakainya (FY-C-1).
  - Hook ketiga alat membentuk barisnya lebih dulu, dengan `[FAIL] interrupted` sebagai cadangan, lalu mencetaknya di blok `try` berikutnya (FY-C-2). Ketiga salinannya tetap identik.
  - Docstring hook, `_fail` dan `print_fail` kini menyebut bahwa hanya stdout yang punya descriptor dan gagal di-flush yang dialihkan, apa yang terjadi pada Ctrl+C kedua di setiap langkah hook, dan bahwa Ctrl+C kedua saat hook mulai atau saat `SystemExit` dibuat masih dapat berakhir dengan "Error in sys.excepthook" (FY-C-3).
  - `tests/unit/interrupt_probe.py`: setiap gangguan di hook kini terpasang bila `_interrupted` ada di mana pun di stack, tidak hanya sebagai pemanggil langsung, dan gangguan yang tidak pernah terjadi dilaporkan di stderr saat probe selesai ("interrupt_probe: OPTION did not fire"), sehingga test atas stderr persis gagal, tidak lulus diam-diam (FY-T-2). Opsi baru: `--fileno-interrupts` (flush gagal dengan EINVAL, lalu Ctrl+C kedua saat descriptor stdout diminta), `--notes-interrupt` (Ctrl+C kedua saat hook membaca catatan) dan `--print-interrupts` (Ctrl+C kedua saat hook mencetak barisnya) (FY-T-1, FY-C-2).
- **Ronde perbaikan ketiga** (review perbaikan ketiga `wf_a5ff9fe9-3b7`, §26.6):
  - Hook ketiga alat: klausa `except` cabang pengalihan kini menjadikan `sys.stdout` `None` bila pengalihan ke null device tidak terlaksana (WZ-C-1). Ketiga salinannya tetap identik.
  - Docstring hook menyebut perilaku itu, dan bahwa Ctrl+C kedua yang memotong flush itu sendiri membiarkan output untuk Python. Docstring `print_fail` menyebut bahwa hanya stdout `None` atau tertutup yang dilewati Python saat keluar (WZ-C-2), dan bedanya dengan salinan hook (WZ-D-3).
  - `tests/unit/interrupt_probe.py`: teks `--fileno-interrupts` menyebut bahwa flush tanpa isi tidak pernah gagal, jadi run yang memperlihatkan flush saat keluar butuh baris di buffer dan pembaca yang sudah pergi (WZ-T-1).

### 26.4 Repro dan test

- **Test Python ronde pertama** (data sintetis dan kunci test publik):
  - `tests/unit/test_reference_profiles.py`: test baru `test_cli_sign_writes_complete_or_nothing` menguji fsync yang gagal (`[FAIL]` dan folder output tetap kosong), folder output yang dibuat, bundle yang byte-identik, penolakan output yang sudah ada beserta petunjuk `--force`, catatan file sisa, `--force` yang gagal (bundle lama tetap) dan yang berhasil (bundle diganti), output `.`, `..` dan folder, serta `migrate-v1` yang menolak tanpa petunjuk. Test pemuat kunci kini menguji file yang tidak dapat dibaca (pesan berisi alasan saja), serta BOM dan spasi dalam urutan yang diterima dan yang ditolak.
  - `tests/unit/test_lab_reference.py`: dua test baru. `test_data_reaches_the_disk_before_the_name` memeriksa urutan fsync lalu nama, ukuran file saat fsync, dan bahwa fsync yang gagal tidak meninggalkan file. `test_new_files_are_created_owner_only` memeriksa pembukaan eksklusif dengan mode 0600. Helper test kini mengikuti file sementara lewat `lab.write_new_file`, karena nama sementara tidak lagi memuat nama akhir. Test percobaan ulang, hapus dan hard link kini menguji modul bersama.
  - `tests/unit/test_platform_records.py`: `test_create_new_closes_its_descriptor_on_failure` (§24.8) diganti `test_create_new_opens_through_a_c_opener`. Test itu memeriksa mode `xb`, opener berupa `functools.partial` dari `os.open` dengan mode 0600, stream yang dibuang lalu menutup file, dan interupsi saat `open()` kembali di dalam penulis, yang tidak meninggalkan file maupun catatan. Spy `os.open` kini meneruskan argumen keyword, dan test kunci memaku pesan file yang tidak dapat dibaca ke alasannya saja.
- **Repro ronde pertama:** test baru dijalankan terhadap kode lama (commit live `61b3322`). Outputnya dicatat di draf ini saat itu, tidak disimpan sebagai file.
  - Alat lab: kedua test baru gagal. Tanpa flush, urutan yang tercatat hanya `[('name', 'key.hex')]`. Karena kode lama tidak membuka file lewat `os.open`, tidak ada pembukaan 0600 yang tercatat (0, bukan 1).
  - Alat CPU: dua test gagal. `sign` melaporkan `[PASS]` walau fsync gagal, karena fsync tidak pernah dipanggil. File kunci yang hilang dilaporkan sebagai "must contain exactly 32 bytes as hex". Dijalankan langsung, `--output` berupa `.`, `..` atau folder menghasilkan `[FAIL] [Errno 13] Permission denied: '<path seperti diketik>'`.
  - Penulis ronde 2: simulasi interupsi saat `os.open` kembali meninggalkan descriptor yang terbuka, file sementara yang tidak dapat dihapus, dan catatan "could not be removed". Simulasinya memakai `os.open` pengganti yang membuka file lalu melempar KeyboardInterrupt, di titik tempat CPython memeriksa sinyal sesudah panggilan builtin. Simulasi itu tidak dapat diterapkan pada kode baru, karena di sana tidak ada kode Python di antara pembuatan file dan stream; test memeriksa strukturnya.
- **Test ronde review** (2026-12-18):
  - `tests/unit/test_files.py` (baru, 25 test) menguji kontrak modul bersama: fallback hard link (W1, T5, T7), `--force` dengan mode lama dan ke nama yang belum ada (T3, T4), interupsi saat penghapusan dan sebelum blok `with` (W3, W6), nama sementara yang sudah dipakai (W4), nama yang tidak disimpan Windows (W5, W8), output tanpa nama file juga di POSIX tiruan (run 33d, F-C3), folder bertingkat dan urutan periksa-sebelum-folder (T9), batas baca dan whitespace ASCII pemuat kunci (W10), dan `describe` (W2).
  - `tests/unit/test_platform_records.py`: `test_cli_sign_posix_publish` kini menguji `--force` ke nama yang belum ada (T3), mode lama lewat `stat` pengganti (T4), errno tanpa hard link sebagai daftar literal (T5), ukuran file saat fsync di fallback, dan catatan file parsial (T7). `test_cli_sign_output_names` menguji nama perangkat dan nama berakhiran titik atau spasi lewat CLI, dengan dan tanpa `--force` (W5, W8). Test kunci kini mencari nama folder sementara itu sendiri, yang juga menemukan path dalam bentuk repr OSError (T6). `test_cli_missing_input_names_the_file` (baru) memaku baris `[FAIL]` input yang tidak ada (W2).
  - `tests/unit/test_reference_profiles.py`: pemeriksaan CLI file kunci yang tidak dapat dibaca (T6) dan input yang tidak ada (W2).
  - `tests/unit/test_lab_reference.py`: baris `[FAIL]` untuk OSError bernama file, folder output yang terhalang file (W2), pesan penolakan bundle yang sudah ada secara persis, dan baris compiler yang memuat path lengkap.
  - `tests/unit/test_profiles.py`: `test_refusals_name_the_file_not_its_folder` untuk keenam penolakan pembaca JSON (W2).
- **Repro ronde review:** `test_files.py` dijalankan terhadap modul sebelum review (`lapisid-work/round17/writer-evidence/review-repro/`): 96 test dan subtest gagal. Kegagalan perilakunya:
  - file akhir kosong tertinggal (W1);
  - interupsi tanpa catatan (W3);
  - nama sementara milik penulis lain ditolak sebagai output yang sudah ada (W4);
  - stream yang tidak ditutup meninggalkan file sementara. Butir ini bukan repro W6 (review ulang RR-T2): `test_interrupt_before_the_with_block` gagal pada modul lama hanya karena frame `__enter__` tiruannya menahan stream tetap terbuka, dan dengan interupsi nyata pintu masuk modul lama sehat. Test itu memaku penutupan yang dibutuhkan bentuk dua pernyataan modul baru. Repro W6 yang sebenarnya, jendela keluar, adalah `test_interrupt_as_the_with_block_ends`, yang ditambahkan sesudah review ulang;
  - `NUL` dan nama perangkat lain ditolak sebagai "already exists ... (--force replaces it)", juga dengan `--force` (W5);
  - `out.json.`, `out.json ` dan `out.json. ` ditulis sebagai `out.json`, atau dengan `--force` mengganti `out.json`, karena Windows membuang titik dan spasi di akhir nama (W8);
  - nama dengan `?`, `*`, `<`, `>`, `"`, `|` atau karakter kontrol baru gagal saat pemberian nama, sesudah folder dibuat, dengan OSError yang memuat path lengkap (W5, W2).

  Sisanya galat API yang belum ada (`describe`, `KEY_FILE_MAX`, `WINDOWS_RESERVED_CHARACTERS`). Kegagalan perilaku W2 dan W10 lainnya dibuktikan oleh mutan run 33d yang mengembalikan bentuk lama.
- **Test ronde review ulang** (2026-12-18), atas temuan RR-T1 sampai RR-T5 dan RW-1 sampai RW-8:
  - `tests/unit/test_files.py` (kini 38 test):
    - nama mirip drive (`x:out.json`, `a:b`) digabung sebagai teks, sehingga pathlib tetap membacanya sebagai bagian terakhir (RR-T1);
    - `FileExistsError` dari `check` (RR-T3);
    - di Windows, `--force` ke file read-only dan penolakan output yang ada tanpa jeda percobaan ulang (RR-T4);
    - batas ukuran kunci yang menghitung BOM (RR-T5);
    - jendela keluar W6 (RR-T2);
    - `ENOSYS` dan fallback-nya (RW-6);
    - interupsi saat file parsial dihapus, dan catatan yang dibangun sebelum kegagalan (RW-5);
    - nama berakhiran pemisah atau `.`, sebagai str dan bytes (RW-4);
    - nama tanpa bagian terakhir (RW-7);
    - `InterruptSweepTests`. Lewat `sys.monitoring`, setiap run menerima satu Ctrl+C di satu titik tempat CPython dapat memunculkan interupsi: masuknya fungsi Python, kembalinya panggilan C, atau lompatan mundur. Satu run dijalankan per titik, untuk enam skenario: output baru, output yang ada, `--force`, `check` yang gagal, `check` yang gagal sementara file ditahan terbuka, dan fallback POSIX yang gagal menulis. Jumlah titiknya bergantung pada kedalaman folder sementara: setiap komponen path tambahan menambah dua titik per skenario. Dengan folder sementara gate akhir (`lapisid-work/round18/gates_writer_final`, delapan komponen termasuk drive) jumlahnya 197, 208, 197, 195, 265 dan 197; angka 199, 210, 199, 197, 267 dan 199 yang dicatat sebelumnya berlaku untuk satu tingkat lebih dalam (review akhir FD-13, FT-7). Tidak boleh ada output yang hilang, file yang masih terbuka, atau file lain. Hanya file yang disebut catatan yang boleh tertinggal: file sementara, atau di fallback POSIX file parsial dengan nama akhir (FD-12). Sejak review akhir sweep membaca catatan dari rantai exception, dan juga menandai catatan yang menyebut file yang sudah tidak ada (FT-3). Sejak ronde perbaikan kedua rantai itu dibaca dengan aturan baris `[FAIL]`: `__cause__` bila ada, selain itu `__context__` kecuali disembunyikan `from None`. Sebelumnya oracle-nya, `chain_notes`, mengikuti `__context__` saja, termasuk konteks yang disembunyikan, sehingga catatan file sisa di konteks tersembunyi, yang tidak tampil di baris `[FAIL]`, tetap diterima (review perbaikan kedua FY-D-19).
  - `tests/unit/test_reference_profiles.py`: `test_cli_interrupt_is_one_fail_line` mencakup `sign --force` dengan file sementara yang ditahan dan Ctrl+C di jeda pertama, `migrate-v1` dan `verify` (RW-1). `test_cli_force_help_says_the_bundle_is_replaced` (RW-8). Nama berakhiran pemisah, `/.` dan `x/./y/.` lewat CLI dengan path absolut, dengan dan tanpa `--force` (RW-4). Helper `run_main` kini menggagalkan test bila Ctrl+C lolos dari `main`. Sebelumnya interupsi yang lolos menghentikan seluruh run test.
  - `tests/unit/test_platform_records.py`: test yang sama untuk `sign`, `verify` dan `config-digest`, serta nama berakhiran pemisah di `test_cli_sign_output_names`. `test_cli_sign_writes_complete_or_nothing` sejak ronde 2 memaku bahwa Ctrl+C lolos dari `main`, yaitu perilaku yang menghasilkan traceback. Kini test itu mengharapkan baris `[FAIL]` dan bundle lama yang utuh.
  - `tests/unit/test_lab_reference.py`:
    - argumen keyword kedua run: UTF-8, `errors="replace"`, TMP, TEMP dan TMPDIR folder build, sisa environment tetap;
    - dekode lewat proses anak Python nyata yang menulis `é`, `Ł` dan byte UTF-8 tidak sah, dengan argumen keyword milik alat;
    - redaksi folder home buatan dalam huruf besar dan dengan pemisah yang ditukar;
    - tidak ada pola home bila `Path.home` gagal atau home adalah akar drive;
    - folder sementara yang tidak dapat dipakai, di tingkat fungsi dan `main` (RW-2, RW-3);
    - `FailingStream` kini punya `closed`, seperti stream sebenarnya yang dibaca handler.
  - `tests/unit/test_differential.py`: `test_cli_refusal_names_the_input_by_role_and_file_only` mencakup dua input bernama `baseline.json` di dua folder, untuk keempat peran, ditambah input yang tidak ada (RW-8).
- **Repro ronde review ulang:** setiap perbaikan RW dan RR-T dikembalikan sebagai mutan di run 33f dan 33g (§26.5). Setiap mutan yang bukan ekuivalen mati, kecuali G13, yang bertahan di run 33g karena celah test dan mati di run 33h sesudah test-nya diperbaiki (review akhir FD-5). Untuk dekode compiler, test baru juga dijalankan terhadap bentuk lama (`text=True`, code page cp1252). Hasilnya 2 error `AttributeError` (stderr `None` sesudah thread pembaca mati, untuk `Ł` dan byte tidak sah) dan 1 kegagalan karena mojibake `é` yang lolos redaksi.
- **Celah test yang ditemukan saat menulis prediksi run 33:** test pemuat kunci hanya memeriksa awal pesan file yang tidak dapat dibaca. Mutan F-K4, yang mencetak path lengkap, bertahan pada test sebelum pengetatan (run 33b) dan mati pada test baru. Prediksi celah run 33b ditulis sebagai catatan bebas yang tidak dapat diperiksa `compare_platform_tool.py`; prediksi celah berikutnya ditulis `EQUIVALENT-GAP:` (review T12).
- **Test ronde review akhir** (2026-12-18), atas temuan FC-1 sampai FC-4 dan FT-1 sampai FT-8. Suite unit kini 301 test.
  - `tests/unit/test_files.py` (kini 45 test):
    - `FailLineTests` (baru, 5 test): catatan sepanjang rantai, masing-masing sekali; `__cause__` dan konteks yang disembunyikan; rantai yang berputar; tanpa exception; serta `interrupted_line` dan konstantanya (FC-2);
    - `test_an_interrupt_in_the_later_cleanup_keeps_the_partial_file_note` (FC-2): skenario reviewer dengan fungsi percobaan ulang dan penghapusan modul sendiri. Fallback POSIX, penulisan akhir gagal dengan `ENOSPC`, penghapusan selalu ditolak `EACCES`, dan Ctrl+C di jeda pertama penghapusan file sementara. Test memaku rantai KeyboardInterrupt → PermissionError → OSError, kedua catatan, dan baris `[FAIL]` tanpa klaim penulisan utuh;
    - `test_a_partial_file_that_stays_is_named`: dua kasus file parsial yang sudah hilang, sekali saat penghapusannya gagal dan sekali saat penghapusannya terinterupsi. Keduanya tanpa catatan (FT-3);
    - `InterruptSweepTests`: lihat di atas (FT-3), dan docstring-nya mencatat jumlah titik sebelum RW-5 (FT-8);
    - `test_a_name_without_a_last_part`: akar share hanya diperiksa di Windows; di POSIX nama itu ditulis utuh, karena di sana ia satu nama file (FT-1);
    - `test_the_working_folder_is_not_a_root` (baru): `.`, nama kosong, `b"."` dan `Path(".")`, serta OSError nyata dari folder kerja, ditulis `'.'` (FC-4).
  - `tests/unit/test_reference_profiles.py` dan `tests/unit/test_platform_records.py`:
    - `test_cli_interrupt_names_every_leftover` (baru): Ctrl+C dengan catatan di dua tingkat rantai menghasilkan satu baris `[FAIL]` dengan kedua catatan (FC-2);
    - `test_cli_interrupt_outside_main_is_one_fail_line` (baru), lewat `tests/unit/interrupt_probe.py` (FC-1). Alat berjalan sebagai `__main__` dengan satu Ctrl+C tiruan (`signal.raise_signal(SIGINT)`) saat modul `lapisid_profiles` atau `lapisid_files` mulai dimuat, saat `parse_args` mulai, atau sesudah `print` di `main` kembali. Hasil yang dipaku: exit 2 dan satu baris `[FAIL] interrupted`, dan baris `[PASS]` yang sudah dicetak tetap ada, juga bila stdout dan stderr berbagi satu pipe. Kasus pipe bersama dijalankan juga dari `python -c` (run 33i, H4). Error lain tetap berakhir dengan traceback dan exit 1. Alat platform juga diuji untuk Ctrl+C sesudah digest `config-digest` dicetak (FD-17).
  - `tests/unit/test_lab_reference.py`:
    - `test_every_failure_ends_in_a_fail_line`: KeyboardInterrupt dengan catatan di dua tingkat rantai (FC-2);
    - `test_cli_interrupt_outside_main_is_one_fail_line` (baru): seperti di atas, tetapi hanya dengan `--help`, PATH kosong dan `--output-dir` sementara yang tidak pernah dibuat (FC-1);
    - `test_build_line_without_the_home_folder`: folder home buatan dengan karakter regex (`J.Doe (Work)`, `svc$`, `a^b{2}`) (FT-2);
    - `test_a_long_line_is_cut_once_the_home_folder_is_replaced` (baru): baris compiler lebih dari 300 karakter dengan folder home yang melintasi karakter ke-300 (FT-5);
    - `test_a_build_or_run_error_is_not_the_temporary_folder` (baru): OSError tanpa nama file dari build atau dari run, dengan folder sementara nyata, diteruskan apa adanya, bukan pesan folder sementara (FT-4).
  - `tests/unit/test_differential.py`: `test_cli_refusal_names_the_input_by_role_and_file_only` mencakup profil yang tidak ada untuk `compare`, `self-test` dan `fixture`, profil yang bukan objek JSON untuk `persistence`, dan output `fixture` berupa folder (FC-3).
- **Repro ronde review akhir:** test baru dijalankan terhadap alat sebelum perbaikan (commit stage `78b3613`). Hasilnya 25 kegagalan dan 6 error dari 274 test kelima modul, disimpan di `lapisid-work/round17/writer-evidence/finalreview-repro/`.
  - FC-1: di alat CPU, platform dan lab, setiap titik Ctrl+C di luar `try` berakhir dengan exit 130 dan traceback 19 sampai 45 baris, 3 sampai 12 di antaranya menyebut folder akun (`fc1_old_tools.txt`).
  - FC-2: alat CPU, platform dan lab mencetak catatan exception teratas saja.
  - FC-3: kelima kasus profil dan output `lapisid_diff` gagal.
  - FC-4: folder kerja ditulis `<drive or share root>`.
  - Keenam error adalah fungsi yang belum ada (`exception_notes`, `PARTIAL_FILE`).
  - Temuan FT-1 sampai FT-5 adalah celah test atas kode yang sudah benar. Buktinya mutan reviewer yang bertahan pada test lama, dan mutan run 33i yang mati pada test baru (§26.5).
- **Test ronde perbaikan review akhir** (2026-12-18), atas temuan FX-C-1 sampai FX-C-4, FX-C-7 dan FX-T-1 sampai FX-T-10. Suite unit kini 310 test.
  - Probe alat CPU, platform dan lab dijalankan dengan stdin null device, batas waktu 120 detik, dekode `backslashreplace` dan `NO_COLOR=1`. Path non-ASCII dan `FORCE_COLOR` tidak lagi menggagalkan test secara palsu, dan regresi menggagalkan test, tidak menggantung gate (FX-T-2, FX-T-7).
  - `test_cli_interrupt_outside_main_is_one_fail_line` ketiga alat kini juga memberi Ctrl+C saat `argparse`, import pustaka standar pertama alat, mulai dimuat (FX-T-1).
  - `test_cli_interrupt_hook_survives_its_own_failures` (baru, alat CPU dan platform; untuk alat lab di dalam test probe-nya): stdout `None`, Ctrl+C kedua di flush hook, dan stdout berupa pipe yang ujung bacanya ditutup sebelum run. Ketiganya berakhir dengan satu baris `[FAIL] interrupted` dan exit 2 (FX-C-2, FX-C-3, FX-T-3).
  - `test_cli_interrupt_in_the_fail_line_keeps_the_leftover` (baru, alat CPU dan platform): `write_new_file` diganti fungsi yang gagal dengan `ENOSPC` dan catatan file sementara. Tanpa Ctrl+C, baris `main` membawa catatan itu. Dengan Ctrl+C saat `fail_line` mulai, baris hook juga membawanya (FX-C-3, FX-T-6).
  - `test_cli_migrate_v1_hidden_error_shows_none_of_the_input` (baru, alat CPU): `_canonical_payload` diganti fungsi yang memunculkan RecursionError dengan catatan encoder json. Baris `[FAIL]` tetap "v1 bundle payload cannot be canonicalized" tanpa catatan itu (FX-C-1).
  - Alat platform: bagian `config-digest` kini juga menjalankan `main` di proses test, dengan `print` yang memunculkan Ctrl+C sesudah digest dicetak. Komentarnya tidak lagi mengklaim lebih dari yang diuji (FX-T-9a).
  - `tests/unit/test_files.py` (kini 47 test):
    - `test_the_chain_that_a_traceback_shows` menggantikan test konteks tersembunyi lama: `raise ... from cause`, `raise ... from None` dan konteks biasa lewat `raise` sungguhan; konteks milik cause, terlihat dan disembunyikan, disetel langsung pada atributnya (FX-C-1; review perbaikan kedua FY-D-8);
    - `test_a_loop_in_the_chain_ends` menjalankan penelusuran di proses anak dengan batas 30 detik, dan juga menguji putaran lewat `__cause__` (FX-T-7). Thread tidak cukup, karena thread yang terus berputar memperlambat setiap test berikutnya (run 33k, N13);
    - `test_interrupted_line`: catatan file parsial lebih dulu, lalu file sementara (FX-T-4);
    - `HookPlacementTests` (baru, 2 test): AST ketiga alat (docstring, `import sys`, lalu blok hook dengan `_interrupted` dan pemasangannya, ketiganya identik, tanpa `__future__`), dan proses anak yang mengimpor ketiga alat tanpa mengganti hook yang terpasang sebelum import itu (FX-T-1, FX-T-5, FX-C-4). Semula test itu membandingkan dengan `sys.__excepthook__`, sehingga gagal palsu di instalasi Python yang memasang hook sendiri saat mulai, misalnya lewat `sitecustomize` (review perbaikan kedua FY-T-5).
  - `tests/unit/test_lab_reference.py`:
    - `test_a_blocked_build_ends_in_its_own_text` (baru): FT-4 lewat `main`, dengan `build_and_run_collector` yang sebenarnya dan folder sementara nyata. Assertion `describe` di test FT-4 lama, yang benar menurut definisinya sendiri, dibuang (FX-T-9b);
    - `test_a_stdout_without_a_reader_is_pointed_at_the_null_device` (baru): `_fail` mengarahkan pipe yang ujung bacanya sudah ditutup ke null device, sehingga flush sesudahnya tidak gagal. Stdout proses test tidak disentuh (WR24);
    - `test_fail_line_despite_a_broken_stdout`: stdout tanpa file descriptor tidak membuat null device dibuka (WR24).
- **Repro ronde perbaikan review akhir:** test baru dijalankan terhadap alat sebelum perbaikan (commit stage `3b66b96`, test dan probe baru), dengan clang dibuang dari PATH seperti di run mutasi. 9 test gagal (17 kegagalan termasuk subtest, dan 1 error) dari keempat modul (`lapisid-work/round18/repro_fix/`):
  - FX-C-1: baris `[FAIL]` `migrate-v1` membawa "when serializing dict item 'k9298'"; `exception_notes` mengembalikan catatan konteks yang disembunyikan.
  - FX-C-2, FX-C-3: stdout `None` dan Ctrl+C kedua di flush berakhir dengan "Error in sys.excepthook" dan exit 0xC000013A di ketiga alat.
  - FX-C-7: pipe stdout tanpa pembaca berakhir dengan exit 120 dan "Exception ignored while flushing sys.stdout" sesudah baris `[FAIL]`, di ketiga alat; `_fail` alat lab membiarkan flush berikutnya gagal (error).
  - FX-T-6: Ctrl+C saat `fail_line` mulai mencetak `[FAIL] interrupted` tanpa catatan file sementara.
  - FX-C-4: ketiga alat masih memuat `from __future__ import annotations` sebelum hook.
  - Temuan FX-T-1, FX-T-4, FX-T-5, FX-T-7 dan FX-T-9 adalah celah test atas kode yang sudah benar. Test barunya lulus pada kode lama, kecuali test AST `HookPlacementTests`, yang gagal karena FX-C-4. Buktinya mutan run 33k (H7, H8, N9, L3) dan run 33l (N13); bagian `config-digest` FX-T-9 tidak punya mutan (§26.5; review perbaikan kedua FY-D-10).
  - Pohon repro semula memuat versi antara `test_files.py`, yang menjalankan test putaran di thread. Sejak review perbaikan kedua pohon itu memakai `test_files.py` commit `80f136e` (versi antara disimpan sebagai `test_files.intermediate.py`). Run ulang memberi angka yang sama, 232 test dengan 17 kegagalan dan 1 error (`output_old_tools_final_tests.txt`), dan file keluaran yang hanya memuat galat shell dihapus (FY-D-18).
- **Test ronde perbaikan kedua** (2026-12-18), atas temuan FY-C-1 sampai FY-C-3 dan FY-T-1 sampai FY-T-6. Suite unit kini 311 test.
  - `test_cli_interrupt_hook_survives_its_own_failures` (alat CPU dan platform) dan test probe alat lab menjalankan setiap gangguan hook dari satu daftar, `HOOK_FAULTS`, yang sama di ketiga modul: stdout `None`, Ctrl+C kedua di flush, flush yang gagal lalu Ctrl+C kedua saat descriptor stdout diminta, Ctrl+C kedua saat catatan dibaca, dan Ctrl+C kedua saat baris dicetak. Semuanya berakhir dengan exit 2 tanpa traceback; yang terakhir tanpa baris, sisanya dengan tepat `[FAIL] interrupted` (FY-T-1, FY-C-2).
  - `test_cli_interrupt_in_main_after_a_stdout_line` (baru, alat CPU): Ctrl+C sesudah `[PASS]` `migrate-v1`, di dalam `try` `main`, pada satu pipe untuk stdout dan stderr, dan dengan pembaca stdout yang sudah pergi. Hasil yang dipaku: `[PASS]` lebih dulu, lalu `[FAIL] interrupted; --output is only ever written complete`, dan exit 2, bukan 120 (FY-C-1).
  - Alat platform: bagian `config-digest` di `test_cli_interrupt_outside_main_is_one_fail_line` kini juga memberi Ctrl+C sesudah digest pada satu pipe dan dengan pembaca stdout yang sudah pergi (FY-C-1).
  - `test_a_stdout_without_a_reader_is_pointed_at_the_null_device` (alat lab) memaku bahwa null device dibuka tepat sekali dan descriptor-nya ditutup lagi (FY-T-3).
  - `test_a_loop_in_the_chain_ends` juga menguji rantai berbentuk rho, yang putarannya tidak kembali ke exception awal; catatan kedua exception dalam putaran muncul masing-masing sekali (FY-T-4).
  - `test_an_import_installs_no_hook` membandingkan dengan hook yang terpasang sebelum import (FY-T-5).
  - `run_tool` alat CPU dan platform, run `--help` alat lab, dan run CLI langsung di kedua modul test alat itu kini memakai stdin null device dan batas waktu 120 detik; `run_child` alat lab mendapat stdin null device (FY-T-6).
  - `chain_notes`, oracle `InterruptSweepTests`, kini mengikuti aturan baris `[FAIL]` (FY-D-19, lihat sweep di atas).
- **Repro ronde perbaikan kedua:** test baru dijalankan terhadap alat ronde perbaikan review akhir (commit stage `80f136e`, dengan test dan probe baru), dengan clang dibuang dari PATH. 5 dari 233 test keempat modul gagal (`lapisid-work/round18/repro_fy/`):
  - FY-C-2: Ctrl+C kedua saat hook membaca catatan (`--notes-interrupt`) berakhir dengan exit 2 tanpa baris `[FAIL]`, di alat CPU, platform dan lab.
  - FY-C-1: `migrate-v1` dan `config-digest` pada satu pipe mencetak baris `[FAIL]` sebelum baris stdout. Dengan pembaca stdout yang sudah pergi, kedua perintah berakhir dengan exit 120 dan "Exception ignored while flushing sys.stdout"; dengan kode baru, exit 2 dan satu baris `[FAIL]` (`gone_reader_output.txt`).
  - Temuan FY-T-1 sampai FY-T-4 adalah celah test atas kode yang sudah benar; buktinya mutan run 33m dan 33n atas test lama (§26.5). FY-T-5 dan FY-T-6 mengubah cara test gagal (gagal palsu, atau menggantung), bukan apa yang diuji. FY-T-6 tidak punya mutan; H7B (FY-T-5) mati atas test lama maupun baru, jadi ia membuktikan bahwa test import tetap menemukan hook yang dipasang saat diimpor, bukan sebuah celah (review perbaikan ketiga WZ-D-2).
  - FY-D-19, oracle sweep: eksperimen di `lapisid-work/round18/fixwriter_fy/oracle_d19/`, dengan prediksi (sha256 `e8bb7104…1069`) ditulis pukul 21:02:37 sebelum run. Dua mutan menaruh catatan file sisa di konteks tersembunyi: MH1 di jalur interupsi pembersihan `write_new_file`, MH2 di akhir handler pembersihannya. Dengan oracle lama keduanya lolos keenam test sweep. Dengan oracle baru MH1 gagal di 4 test sweep (output yang ada, `check` yang gagal, `check` yang gagal sementara file ditahan, dan fallback POSIX) dan MH2 di 2 (dua yang terakhir). Kode asli lulus dengan kedua oracle. Keenam hasil persis sesuai prediksi.
- **Test ronde perbaikan ketiga** (2026-12-18), atas temuan WZ-C-1, WZ-C-2, WZ-T-1 dan WZ-T-2. Suite unit tetap 311 test.
  - `test_cli_interrupt_hook_survives_its_own_failures` (alat CPU dan platform) dan test probe alat lab kini juga menjalankan dua keadaan dengan baris yang masih di buffer. Pertama, pembaca stdout pergi dan Ctrl+C kedua tiba saat pengalihan meminta descriptor (`--fileno-interrupts`): exit 2 dan tepat satu baris `[FAIL] interrupted`. Kedua, pembaca masih ada dan Ctrl+C kedua memotong flush itu sendiri (`--flush-interrupts`): baris stdout tetap sampai, lalu exit 2. Run gangguan di `parse_args`, sebelum apa pun dicetak, tidak dapat memperlihatkan flush saat keluar, karena flush tanpa isi tidak pernah gagal, juga bila pembacanya pergi (WZ-C-1, WZ-T-1).
  - Di alat lab, Ctrl+C pertama kedua run itu tiba saat `exit` argparse mulai, sesudah teks bantuan masuk buffer. Dengan opsi gangguan, probe membungkus `sys.stdout`, sehingga `write` menjadi kode Python dan titik `creturn:_print_message.write` tidak pernah tercapai. Versi pertama test memakai titik itu; probe melaporkan "did not fire" dan run berakhir dengan exit 120, sehingga test gagal dan diperbaiki sebelum gate.
  - `CollectorTests`: `run_direct` mendapat stdin null device. `test_write_failure_is_reported` kini menjalankan collector sintetis dengan stdout yang pembacanya sudah pergi sebelum run, stdin null device dan batas waktu 60 detik, bukan `Popen` yang membaca stderr tanpa batas waktu (WZ-T-2).
- **Repro ronde perbaikan ketiga:** test baru dijalankan terhadap alat ronde perbaikan kedua (commit stage `80e8a8d`), dengan clang dibuang dari PATH. 3 dari 233 test keempat modul gagal, yaitu test hook alat CPU, platform dan lab, masing-masing dengan exit 120 dan "Exception ignored while flushing sys.stdout" (`lapisid-work/round18/repro_wz/`). WZ-T-2 mengubah cara regresi gagal (menggantung menjadi gagal), bukan apa yang diuji, dan tidak punya mutan.

### 26.5 Mutasi (run 33 sampai 33o)

- **Run 33** (`lapisid-work/round17/mutation/run_mutants_writer.py`, hasil `run33-writer.txt`, prediksi `run33-writer-predictions.txt` ditulis sebelum hasilnya diketahui): 64 mutan, 53 atas modul bersama (berawalan `F-`; 36 di antaranya mutan penulis run 30c dengan huruf yang sama, 17 baru) dan 11 atas pembungkus ketiga alat (`L-`, `R-`, `PL-`). Setiap mutan menjalankan ketiga modul test alat.
  - Hasil: 64 dari 64 mati, semuanya di test yang diprediksi; 27 juga dimatikan test lain. Tidak ada mutan yang diprediksi ekuivalen.
  - F-D2 (hapus yang menolak file yang sudah tidak ada) ekuivalen di run 30c. Kini ia mati, karena test alat lab memanggil `discard` langsung.
  - F-O2 memakai pola ronde 2 (`os.open` lalu `os.fdopen`) tanpa penjaga `try`-nya. Kode ronde 2 yang sebenarnya lolos test ronde 2, dan pola itu kini dimatikan test opener (review T8). Runner, prediksi dan hasil run 33d masih memakai label lama, "the round 2 code" (review ulang RR-T7); label itu tidak diubah, supaya tetap cocok dengan hash prediksinya.
- **Run 33b** (bukti celah, `run33b-gap.txt`, pohon celah di `writer-evidence/gapK4-tests.tar`): F-K4 bertahan pada test kunci sebelum pengetatan, sesuai prediksi tertulis.
- **Run 33c** (`run33c-writer.txt`): sesudah kasus interupsi ujung-ke-ujung ditambahkan, delapan mutan opener dan pembersihan dijalankan ulang. Kedelapannya mati sesuai prediksi.
- **Run 33d** (`run_mutants_writer_33d.py`, hasil `run33d-writer.txt`, prediksi `run33d-writer-predictions.txt` ditulis sebelum run dan sha256-nya disimpan di `run33d-writer-predictions.sha256`): kode sesudah perbaikan review. Mutan run 33 dibawa ke kode baru dengan nama yang sama bila perilakunya sama, ditambah mutan untuk setiap perbaikan review. Totalnya 114 mutan:
  - 89 atas modul bersama (`F-`);
  - 25 atas pemanggilnya: panggilan penulis alat lab (`L-`, 5), baris `[FAIL]` dan pesan alat lab (`LB-`, 5), alat CPU (`R-`, 5), alat platform (`PL-`, 4), dan penolakan `read_utf8_json` (`J-`, 6).

  Setiap mutan menjalankan lima modul test (`test_files`, ketiga modul test alat dan `test_profiles`). clang dibuang dari PATH proses anak (review T13), jadi test collector dilewati dan collector sebenarnya tidak pernah di-link.
  - Hasil: 109 mati, 5 bertahan. 113 sesuai prediksi, dan 40 juga dimatikan test di luar prediksinya. Mutan yang mengembalikan bentuk kode sebelum review mati, misalnya F-L5 (fallback W1), F-N1, F-N3 dan F-D3 (W3), F-S3 (W4), F-S1 (W6), F-K7 sampai F-K11 (W10), serta mutan `F-DS`, `LB-`, `J-`, R-5 dan PL-3 (W2).
  - Empat yang bertahan sudah diprediksi ekuivalen: F-N4, F-N6, F-N8 dan F-H3 (yang terakhir dijelaskan di butir berikut). F-N4 dan F-N6 membuang pemeriksaan karakter dan pemeriksaan titik atau spasi di akhir nama, dan F-N8 membuat cabang Python 3.11 dan 3.12 selalu menjawab "tidak". Prediksinya menyatakan bahwa di Python 3.13 ke atas `ntpath.isreserved` menolak nama yang sama, sehingga ketiganya hanya terlihat di versi yang tidak dijalankan gate (T16).
  - Untuk F-N4 pernyataan itu salah (review ulang RR-T1). `ntpath.isreserved` di 3.14 membuang drive lebih dulu, sehingga `x:out.json` dibaca sebagai drive `x:` ditambah `out.json` dan lolos. Pathlib justru menyimpan nama itu sebagai bagian terakhir path yang lebih panjang. Di bawah F-N4, `sub/x:out.json` membuat folder `sub` dan file sementara, lalu gagal di rename dengan `WinError 87`, padahal nama seperti itu seharusnya ditolak sebelum apa pun dibuat. Test tidak melihatnya karena loop-nya menggabungkan nama sebagai path, dan gabungan itu mengubah `x:out.json` menjadi path relatif-drive. Celahnya ditutup di run 33f. Untuk F-N6 dan F-N8 pernyataan itu benar di 3.14. F-H3 mencetak petunjuk `--force` juga ketika `--force` dipakai. Ekuivalen karena dengan `--force` pemberian nama memakai `os.replace`, yang tidak melempar `FileExistsError` untuk nama yang lolos `check_output`. Alasan tertulis di prediksinya ("`os.replace` tidak pernah melempar `FileExistsError`") terlalu luas: repro review menunjukkan `os.replace` ke `NUL` melemparnya di Windows, tetapi nama itu kini ditolak `check_output` lebih dulu.
  - Satu tidak sesuai prediksi: F-C3, yang meloloskan `..` dari pemeriksaan nama, bertahan, padahal diprediksi mati di `test_cli_sign_output_names` dan `test_no_file_name_is_refused_before_anything_is_made`. Di Windows, `..` juga berakhiran titik, jadi `is_reserved_on_windows` menolaknya, dan entri `..` di pemeriksaan hanya berpengaruh di POSIX. Kedua test itu berjalan di Windows. Celahnya ditutup `test_no_file_name_is_refused_on_posix_too` di `test_files.py`, dengan `os` POSIX tiruan: nama kosong dan `sub/..` ditolak, sedangkan `NUL.json` dan `out.json.` lolos `check_output` di POSIX.
- **Run 33e** (`run_mutants_writer_33e.py`, hasil `run33e-writer.txt`, prediksi `run33e-writer-predictions.txt` ditulis dulu dan sha256-nya disimpan): F-C3 diulang dengan prediksi baru, bersama F-C1 (nama kosong lolos) sebagai pembanding. Keduanya mati sesuai prediksi; F-C3 hanya oleh test baru.

- **Apa yang dibuktikan catatan waktu** (review ulang RR-T6):
  - File `.sha256` ditulis di folder yang sama dan dalam detik yang sama dengan prediksinya. File itu hanya dapat menunjukkan suntingan sesudahnya, bukan urutan prediksi dan hasil.
  - Urutannya bersandar pada waktu lahir file. Di run 33d prediksi lahir sekitar 3 detik sebelum hasil, dan runner yang memuat prediksi itu sekitar 10 detik lebih awal lagi. Run percobaan sebelum itu tidak dapat disingkirkan dari waktu file. Meleset di F-C3 justru menunjukkan prediksinya tidak dicocokkan dengan hasil.
  - Prediksi F-C3 di run 33e menyebut test yang ditulis untuk mematikannya, jadi itu konfirmasi, bukan prediksi buta. Hal yang sama berlaku untuk run 33f sampai 33h.
  - Sampai review ulang, alat CPU dan alat platform hanya berubah di docstring sesudah run 33d dan 33e. Perbaikan RW-1 sampai RW-8 dan perbaikan review akhir sesudahnya mengubah kode ketiga alat, modul bersama dan `lapisid_diff`. Bagian itu diuji run 33f sampai 33j; mutan run 33d tidak dijalankan ulang atas kode akhir (review akhir FD-6).
  - Mulai run 33g hash prediksi juga disalin ke `lapisid-work/round18/`, bersama waktu penulisannya.
  - Saat review akhir, `tests/unit/test_files.py` terakhir disunting pukul 14:36, sesudah run 33g dan 33h. Reviewer akhir menjalankan ulang ke-43 mutan run 33g pada pohon itu: himpunan pembunuhnya sama, kecuali G13 yang kini mati (FT-6). Perbaikan review akhir mengubah file itu lagi, dan run 33i berjalan atas versi barunya. Kedua file hasil run 33h identik byte demi byte dan tidak mencatat environment-nya; hanya namanya yang membedakan run dengan dan tanpa TMPDIR. Mulai run 33i runner mencetak TMP, TEMP dan TMPDIR mana yang disetel, tanpa nilainya.
- **Run 33f** (`run_mutants_writer_33f.py`, hasil `run33f-writer.txt`, prediksi dan sha256 ditulis sebelum run): celah yang ditemukan review ulang (RR-T1 sampai RR-T5), sesudah test penutupnya ditambahkan. Totalnya 12 mutan:
  - F-N4 dan Y-03 (pemeriksaan karakter melewati dua karakter pertama), RR-T1;
  - X-01 dan X-02, `FileExistsError` dari `check` (RR-T3);
  - X-03 dan X-04, S10 dan S11 review T9 di Windows (RR-T4);
  - X-11, batas ukuran dan BOM (RR-T5);
  - X-10, X-12 dan F-S1, penutupan eksplisit di jendela masuk dan keluar W6 (RR-T2);
  - F-N6 dan F-N8 sebagai kontrol yang diprediksi ekuivalen.
  
  Hasil: 10 mati dan 2 bertahan, semuanya persis sesuai prediksi; F-N6 dan F-N8 bertahan sebagai ekuivalen. Mutan X dan Y adalah mutan reviewer, tanpa perubahan.
- **Run 33g** (`run_mutants_writer_33g.py`, hasil `run33g-writer.txt`, prediksi `run33g-writer-predictions.txt` dengan sha256 `e5c5ae70…a934c`, juga di `lapisid-work/round18/run33g-writer-predictions.sha256`): perbaikan RW-1 sampai RW-8 dan test-nya. Modul `test_differential` ikut dijalankan (`D.`). Totalnya 43 mutan:
  - G01 sampai G09: Ctrl+C di alat CPU dan platform (RW-1);
  - G10 sampai G20: dekode UTF-8, folder sementara compiler dan redaksi folder home (RW-2);
  - G22 sampai G24: pesan folder sementara (RW-3);
  - G25, G26 dan G45: bagian terakhir nama seperti diketik (RW-4);
  - G28 sampai G32: catatan yang dibangun lebih dulu dan pembersihan yang dimulai dengan `try` (RW-5);
  - G33 (RW-6), G34 (RW-7), G35 sampai G40 dan G44 (RW-8);
  - G41 sampai G43: catatan di baris `[FAIL]` lain.
  
  Hasil: 41 mati dan 2 bertahan. 42 sesuai prediksi, dan 3 juga dimatikan test di luar prediksinya (G26, G42, G43).
  - G28 (stream ditutup lagi walaupun blok `with` sudah menutupnya) bertahan sesuai prediksi ekuivalen. Pemeriksaan `closed` hanya membuang satu titik interupsi di dalam `try` pembersihan; interupsi di titik itu meninggalkan file sementara yang disebut catatan, dan sweep mengizinkannya.
  - **Satu tidak sesuai prediksi: G13** (build tidak memindahkan TMPDIR) bertahan, padahal diprediksi mati di `test_output_is_read_as_utf8_and_temporary_files_stay_in_the_build_folder`. Test itu menaruh program di `tempfile.gettempdir()`, yaitu folder pertama yang dapat dipakai di antara TMPDIR, TEMP dan TMP (review akhir FT-6). Setiap nama yang diwarisi dan sudah menunjuk folder itu tidak dapat dibedakan dari nama yang dipindah. Run 33g, seperti gate, berjalan dengan TMP, TEMP dan TMPDIR menunjuk folder yang sama, jadi TMPDIR yang diwarisi sama dengan nilai yang diharapkan. Test kini memaku ketiga nama yang diwarisi ke folder lain dan menaruh program di subfolder sendiri.
  - Bukti dengan test lama, di salinan pohon kerja: di environment gate, mutan yang tidak memindahkan TMPDIR, TMP saja atau TEMP saja ketiganya lolos. Di environment Windows biasa (tanpa TMPDIR, dengan TMP dan TEMP sama-sama folder temp pengguna) mutan TMP dan TEMP lolos, dan hanya mutan TMPDIR yang mati.
- **Run 33h** (`run_mutants_writer_33h.py`, prediksi `run33h-writer-predictions.txt` dengan sha256 `e1c0ef56…8018e`, juga di `lapisid-work/round18/`): G13 diulang, ditambah mutan yang sama untuk TMP saja (G13a) dan TEMP saja (G13b), dengan G12 dan G14 sebagai kontrol. Run ini dijalankan dua kali, dengan TMPDIR disetel (`run33h-writer-tmpdir.txt`) dan tanpa TMPDIR (`run33h-writer-notmpdir.txt`). Hasil di kedua environment: 5 dari 5 mati, semuanya persis sesuai prediksi dan hanya oleh test yang diprediksi.
- **Run 33i** (`run_mutants_writer_33i.py`, hasil `run33i-writer.txt`, prediksi `run33i-writer-predictions.txt` dengan sha256 `39e632dc…73ce`, ditulis pukul 16:42:47 sebelum run dan juga disalin ke `lapisid-work/round18/`): perbaikan review akhir dan test-nya. Runner ini punya `main` sendiri, karena satu mutan dapat mengubah beberapa tempat di satu file. Run test yang menggantung dihentikan sesudah 240 detik dan dihitung mati oleh TIMEOUT. Totalnya 43 mutan, tanpa yang diprediksi ekuivalen:
  - H1 sampai H6 di ketiga alat (18 mutan): hook tidak dipasang, dipasang sesudah import, menangkap setiap error, tanpa flush stdout, tanpa exit 2, dan baris yang menjanjikan penulisan utuh (FC-1, WR22);
  - N1 sampai N8: `exception_notes`, `fail_line` dan `interrupted_line` (FC-2, WR23). N5 membuang penjaga rantai yang berputar dan diprediksi TIMEOUT;
  - D1 dan D2: folder kerja dan akar drive di `describe` (FC-4);
  - G1 dan G2: pemeriksaan "file sudah hilang" di `link_new` (FT-3);
  - F1 sampai F5: peran profil dan output di `lapisid_diff`, dan penolakan `load_profile` (FC-3);
  - L1 sampai L4: pola folder home tanpa escape (FT-2), pemotongan sebelum redaksi (FT-5), pesan folder sementara untuk OSError apa pun (FT-4), dan baris `[FAIL]` alat lab dengan catatan exception teratas saja (FC-2);
  - M1R, M2R, M1P dan M2P: baris Ctrl+C lama di `main` alat CPU dan alat platform (FC-2).

  Hasil: 40 mati dan 3 bertahan. 40 sesuai prediksi, dan 2 juga dimatikan test di luar prediksinya (N7, M2P).
  - **Tiga tidak sesuai prediksi: H4R, H4P dan H4L** (hook tanpa flush stdout) bertahan, padahal diprediksi mati di `test_cli_interrupt_outside_main_is_one_fail_line` alat masing-masing, lewat kasus pipe bersama. Bila Python menjalankan sebuah file skrip, ia mem-flush stdout dan stderr sebelum memanggil `sys.excepthook` untuk exception yang lolos. Probe berjalan sebagai file skrip, jadi flush milik hook tidak pernah terlihat. Lewat `python -c` atau `python -m`, Python tidak mem-flush lebih dulu. Percobaan kecil memastikannya: skrip yang mencetak `[PASS]` lalu memunculkan KeyboardInterrupt, dengan hook tanpa flush, menghasilkan `[PASS]` lebih dulu bila dijalankan sebagai file, dan `[FAIL]` lebih dulu lewat `-c` maupun `-m` (`writer-evidence/finalreview-repro/h4_flush_order.txt`). Kasus pipe bersama kini juga dijalankan dari `python -c` (`PROBE_FROM_C`), dan flush hook dipertahankan untuk `python -m`.
- **Run 33j** (`run_mutants_writer_33j.py`, hasil `run33j-writer.txt`, prediksi `run33j-writer-predictions.txt` dengan sha256 `72484b96…1e53`, ditulis pukul 16:56:50 sebelum run): H4R, H4P dan H4L diulang atas test baru. Hasil: 3 dari 3 mati, persis sesuai prediksi dan hanya oleh test yang diprediksi. Run 33i berlaku sebagai bukti celahnya: mutan yang sama bertahan pada test tanpa kasus `python -c`.
- **Pencatatan run 33i dan 33j** (review perbaikan FX-T-8): "40 sesuai prediksi" di run 33i menghitung status mati. Menurut set test pembunuh, 38 persis sesuai; dua lainnya adalah N7 dan M2P di atas. Test alat CPU, platform dan lab diubah sesudah run 33i (kasus `python -c`) dan sebelum run 33j, yang hanya mengulang H4. Verifikator review perbaikan menjalankan ulang ke-43 mutan run 33i atas pohon yang direview (commit stage `3b66b96`), dengan modul test W, R, P, D dan J serta `MainTests` dan `RunnerTests` alat lab (tanpa test yang memberi token run ke environment proses anak), tanpa compiler di PATH (`lapisid-work/round18/review4/verify-tests/`). Hasilnya semuanya mati dengan set pembunuh yang sama, kecuali dua perbedaan: L2 juga dimatikan `L.test_failure_relays`, karena folder sementaranya lebih dalam, dan H4R, H4P serta H4L kini mati oleh test hook-nya. Atas pohon ronde perbaikan review akhir hasil itu tidak berlaku lagi: N3 dan N8 hanya dimatikan test yang kemudian diganti `test_the_chain_that_a_traceback_shows`. N11 run 33k menggantikan N3, dan N8 (catatan konteks sebelum catatan cause) tidak berlaku lagi, karena konteks tidak dibaca bila ada cause (review perbaikan kedua FY-D-7).
- **Run 33k** (`run_mutants_writer_33k.py`, hasil `run33k-writer.txt`, prediksi `run33k-writer-predictions.txt` dengan sha256 `46882157…c9b3`, ditulis pukul 18:36:34 sebelum run; prediksi dan hasilnya juga di `lapisid-work/round18/`): perbaikan review perbaikan dan test-nya. Runner ini memakai mesin run 33i, tetapi satu mutan dapat mengubah beberapa file. Mutan hook mengubah ketiga salinan sekaligus, sehingga asersi bahwa ketiga salinan identik tidak melihat perubahannya. Yang menemukannya adalah test perilaku dan pemeriksaan struktur AST di `W.test_the_hook_comes_first`: H7 dan H8 (juga dimatikan test lain), serta H14, satu-satunya yang hanya mati oleh pemeriksaan itu (review perbaikan ketiga WZ-D-4). H13L mengubah salinan lab saja, dan hanya asersi identik yang menemukannya (review perbaikan kedua FY-D-9). Totalnya 18 mutan, satu diprediksi ekuivalen:
  - H7 sampai H14: hook dipasang juga saat diimpor (FX-T-5), di bawah import pustaka standar (FX-T-1), flush tanpa penjaga (FX-T-3), tanpa pemeriksaan `None` (diprediksi ekuivalen), tanpa null device (WR24), Ctrl+C kedua di flush yang melewatkan baris `[FAIL]` (FX-C-3), baris tetap tanpa catatan (FX-T-6), baris tetap di salinan lab saja, dan `from __future__` sebelum hook (FX-C-4);
  - N9, N10, N11 dan N13: `interrupted_line` yang hanya melihat catatan terakhir (FX-T-4), konteks tersembunyi yang dibaca lagi (FX-C-1), cause yang tidak diikuti, dan tanpa penjaga putaran (FX-T-7);
  - C1: `migrate-v1` tanpa `from None`;
  - L3 run 33i, diulang terhadap test FT-4 lewat `main` (FX-T-9), serta L5 sampai L7: `_fail` yang membuka null device sebelum meminta descriptor, tanpa null device, dan flush tanpa penjaga (WR24).

  Hasil: 17 mati dan 1 bertahan. 17 sesuai prediksi: 16 mati persis oleh test yang diprediksi, tanpa pembunuh tambahan, dan H10 bertahan sesuai prediksi ekuivalen. Tanpa pemeriksaan `None`, AttributeError masuk cabang yang dijaga, `fileno()` gagal lagi, dan tidak ada yang dibuka. Pemeriksaan itu tetap ada untuk kejelasan.
  - **Satu tidak sesuai prediksi: N13** mati oleh TIMEOUT runner (240 detik), bukan oleh `W.test_a_loop_in_the_chain_ends`. Test itu menjalankan penelusuran di thread daemon dan gagal sesudah `join`, tetapi thread itu terus berputar dan memperlambat setiap test berikutnya. Di bawah N13, `test_files` dengan test versi thread masih berjalan sesudah 600 detik. Test kini menjalankan penelusuran di proses anak dengan batas 30 detik; di bawah N13 modul itu (versi commit `80f136e`) selesai dalam 32,5 detik, dengan test tersebut sebagai satu-satunya error, dan tanpa mutan dalam 2,5 detik. Ketiga waktu diukur ulang saat review perbaikan kedua dan disimpan di `lapisid-work/round18/n13exp/timings.txt` (FY-D-18).
- **Run 33l** (`run_mutants_writer_33l.py`, hasil `run33l-writer.txt`, prediksi `run33l-writer-predictions.txt` dengan sha256 `aebf6c62…3119`, ditulis pukul 18:56:40 sebelum run; prediksi dan hasilnya juga di `lapisid-work/round18/`): N11 dan N13 diulang atas test baru. Hasil: 2 dari 2 mati, persis sesuai prediksi dan hanya oleh test yang diprediksi.
- **Run 33m** (`run_mutants_writer_33m.py`, hasil `run33m-writer.txt` dan `run33m-old.txt`, prediksi `run33m-writer-predictions.txt` dengan sha256 `105ce088…aa46` dan `run33m-old-predictions.txt` dengan sha256 `d10cdfbe…d784`, keduanya ditulis pukul 20:36:18 sebelum run; semuanya juga di `lapisid-work/round18/`): perbaikan review perbaikan kedua dan test-nya. Setiap mutan dijalankan atas test baru dan, dengan `--old`, atas test dan probe commit `80f136e`, masing-masing dengan prediksinya sendiri, sehingga satu run juga membuktikan celah test lama. Totalnya 14 mutan:
  - M1, M4, M6 dan M12, sama di ketiga salinan hook: cetakan baris tanpa penjaga (FY-T-1), flush tanpa klausa Ctrl+C kedua, `fileno()` dan null device yang hanya dijaga terhadap `Exception` (FY-T-1), dan catatan yang dibaca di dalam penjagaan cetak, seperti sebelum FY-C-2;
  - M2, M7, M8 dan M9 di `print_fail`: descriptor null device yang tetap terbuka (FY-T-3), flush tanpa penjaga, tanpa null device, dan null device yang dibuka sebelum descriptor stdout diminta;
  - M3: `exception_notes` yang hanya berhenti pada putaran yang kembali ke awal (FY-T-4);
  - M10, M10E, M11 dan M13: handler `main` dan `_fail` alat lab yang mencetak tanpa `print_fail` (FY-C-1). M10E, handler error `main` alat CPU, diprediksi ekuivalen: tidak ada perintah alat CPU yang menyisakan baris stdout di buffer saat handler itu berjalan;
  - H7B: hook yang juga dipasang saat diimpor, atas test import yang kini membandingkan dengan hook sebelum import (FY-T-5).

  FY-T-6 tidak punya mutan: ia mengubah cara regresi gagal, bukan apa yang diperiksa. Hasil atas test baru: 13 mati, masing-masing persis oleh test yang diprediksi, dan M10E bertahan sesuai prediksi ekuivalen. Hasil atas test lama: 6 mati (M4, M7, M8, M9, M13 dan H7B) dan 8 bertahan (M1, M2, M3, M6, M10, M11, M12 dan M10E), semuanya persis sesuai prediksi. Ketujuh mutan yang bertahan selain M10E adalah celah test yang ditutup ronde ini.
- **Run 33n** (`run_mutants_writer_33n.py`, hasil `run33n-writer.txt` dan `run33n-old.txt`, prediksi dengan sha256 `460e90d3…a09d` dan `cc6b8362…f2e3`, ditulis pukul 20:43:33 sebelum run): M4 run 33m mati juga atas test lama, karena flush tanpa klausa itu masih dipanggil langsung oleh hook, dan `--flush-interrupts` lama hanya terpasang untuk pemanggil langsung. M4N memindahkan flush itu ke fungsi bersarang tanpa klausa Ctrl+C kedua; M4NC melakukan hal yang sama dengan klausa itu, sebagai kontrol ekuivalen. Atas test baru M4N mati oleh test hook ketiga alat dan M4NC bertahan; atas test lama keduanya bertahan, karena gangguan lama tidak pernah terpasang (FY-T-2). Semuanya persis sesuai prediksi.
- Run 33m dan 33n berjalan atas pohon sebelum oracle sweep diubah (FY-D-19, §26.4); perubahan itu hanya menyentuh `chain_notes` di `test_files.py`. Keduanya diulang atas pohon akhir dengan runner dan prediksi yang sama (`run33m-writer-final.txt`, `run33n-writer-final.txt`, juga di `lapisid-work/round18/`). Hasilnya sama baris demi baris: setiap mutan mendapat status dan set pembunuh yang sama.
- **Run 33o** (`run_mutants_writer_33o.py`, hasil `run33o-writer.txt` dan `run33o-old.txt`, prediksi `run33o-writer-predictions.txt` dengan sha256 `99bb02f1…bc2c` dan `run33o-old-predictions.txt` dengan sha256 `2b8d6012…5cde`, ditulis pukul 22:53:46 sebelum run; juga di `lapisid-work/round18/`): perbaikan review perbaikan ketiga dan test-nya, dengan mesin run 33m dan pohon test lama `80e8a8d` (`lapisid-work/round18/fixwriter_wz/oldtests_tree`). O1 mengembalikan klausa cabang pengalihan ke `pass`, seperti sebelum WZ-C-1; O2 juga membuang stdout sesudah Ctrl+C kedua yang memotong flush itu sendiri. Keduanya mengubah ketiga salinan hook. Hasil atas test baru: O1 mati persis oleh test yang diprediksi, yaitu test hook alat CPU, platform dan lab. **O2 tidak sesuai prediksi:** diprediksi mati oleh run `--flush-interrupts` dengan baris di buffer, tetapi bertahan. Menjadikan `sys.stdout` `None` tidak membuang output yang tertunda: saat finalisasi Python tetap menutup stream aslinya (`sys.__stdout__`), dan penutupan itu menulis buffer-nya bila pembacanya masih ada; bila pembacanya sudah pergi, galatnya dibuang tanpa pesan, juga dalam dev mode. Percobaan kecil tanpa kode proyek memastikannya (`lapisid-work/round18/fixwriter_wz/o2_equivalence/`). Jadi O2 ekuivalen secara perilaku. Kode tetap membiarkan stdout di klausa flush, karena flush Python saat keluar menulis output itu secara eksplisit, sedangkan O2 bergantung pada finalisasi. Hasil atas test lama: keduanya bertahan, sesuai prediksi; O1 bertahan di sana karena test lama tidak menjalankan keadaan dengan baris di buffer dan pembaca yang sudah pergi (WZ-T-1).

### 26.6 Review

- **Review pertama** (workflow `wf_edc78a04-20f`, atas ronde pertama potongan ini): tiga reviewer, yaitu kebenaran kode, test dan mutasi, serta dokumen. Masing-masing diikuti verifikator yang mencoba membantah setiap temuan. Hasilnya 46 temuan: W1–W10 (kode), T1–T16 (test dan mutasi) dan DOC-01 sampai DOC-20 (dokumen).
  - Sesudah verifikasi: 1 sedang (DOC-01), 19 rendah dan 26 info. DOC-10 dibantah, dan W5 serta DOC-13 hanya dikonfirmasi sebagian. Reviewer menilai W1, W2, T1, T2 dan T3 sedang; verifikator menurunkan kelimanya ke rendah.
  - DOC-01: ringkasan untuk pemilik menyatakan pesan error tidak lagi mencetak path lengkap. Itu keliru, karena OSError, penolakan bundle alat lab dan baris galat compiler masih memuatnya (W2, T2). Kode kini memenuhi klaim itu (WR10), dan ringkasannya ditulis ulang.
  - Temuan kode dan test yang dikonfirmasi ditangani di ronde review, yaitu ronde perbaikan pertama (§26.1, WR4, WR6, WR7, WR10 sampai WR13, dan test di §26.4), kecuali T16 (gate hanya Python 3.14), yang dicatat di §26.7. Review ulang menilai lima di antaranya baru tertutup sebagian; sisanya ditutup di ronde review ulang (butir berikut, review akhir FD-10). Temuan info yang tidak menuntut perubahan (T11, T14, T15) dicatat saja. Temuan dokumen diperbaiki di dokumen ini, `docs/16` §2 dan §3, `BUILD.md`, `CHECKPOINT.md` dan `PROGRESS.md`. Bukti repro dan percobaan reviewer disimpan di `lapisid-work/round17/writer-evidence/` (DOC-17).
- **Review ulang** (workflow `wf_c26bf620-3f6`, atas ronde perbaikan): dua reviewer, yaitu kebenaran kode serta test dan mutasi, masing-masing diikuti verifikator. Hasilnya 15 temuan, dan tidak satu pun dibantah:
  - RW-1 sampai RW-8 (kode): 3 rendah (RW-1, RW-2 dan RW-4) dan 5 info (RW-3, RW-5 sampai RW-8). RW-2 dan RW-8 hanya dikonfirmasi sebagian. Verifikator menurunkan RW-3 dan RW-5 dari rendah ke info (review akhir FD-18).
  - RR-T1 sampai RR-T7 (test dan mutasi): 4 rendah (RR-T1, yang diturunkan dari sedang, serta RR-T2 sampai RR-T4) dan 3 info (RR-T5 sampai RR-T7).
  - Kedua reviewer juga memeriksa ulang temuan review pertama: 12 oleh reviewer kode (W1–W10, T1, T2) dan 16 oleh reviewer test (T1–T16).
    - Sebagian: W2, W8, T8 dan T9. Sisa W2 adalah RW-1 sampai RW-3, sisa W8 adalah RW-4, sisa T8 adalah RR-T7, dan sisa T9 (S10 dan S11) adalah RR-T4. Semuanya ditutup di ronde review ulang.
    - Sebagian juga W9: bagian (3), pola `.lapisid-*.tmp` di `.gitignore`, sudah dikerjakan. Bagian (1), fsync yang kini wajib, dan (2), sisa key yang dikenali dari ukurannya, adalah butir dokumen dan dicatat di WR3 dan WR13 serta `docs/16` §3 (review akhir FD-9).
    - W7 di luar cakupan, karena penulis ronde 2 yang dijelaskannya sudah tidak ada.
    - Belum: T16. Mutan S13 (`bytes.fromhex` langsung atas bytes) tetap bertahan di Python 3.14, yang menerima bytes di sana; §26.7.
  - Semua temuan RW dan RR-T diperbaiki di ronde review ulang (§26.1, WR14 sampai WR21, dan test di §26.4), kecuali bagian README bukti dari RR-T2, yang baru dikerjakan di ronde review akhir (review akhir FD-8). RR-T6 dan RR-T7 dijawab di §26.5. Bukti repro dan percobaan reviewer disimpan di `lapisid-work/round17/writer-evidence/rereview-experiments/`.
- **Review akhir** (workflow `wf_018d1a02-381`, atas ronde review ulang): tiga reviewer, yaitu kebenaran kode, test dan mutasi, serta dokumen, masing-masing diikuti verifikator. Hasilnya 31 temuan. Tidak satu pun dibantah, dan tidak ada yang tinggi atau sedang:
  - FC-1 sampai FC-4 (kode): 3 rendah dan 1 info (FC-4).
  - FT-1 sampai FT-8 (test dan mutasi): 6 rendah dan 2 info (FT-7, FT-8).
  - FD-1 sampai FD-19 (dokumen): 6 rendah (FD-1, FD-3, FD-5 sampai FD-8) dan 13 info. FD-10 dan FD-12 hanya dikonfirmasi sebagian. Verifikator menurunkan FD-2, FD-4, FD-9 dan FD-10 dari rendah ke info.
  - Yang terpenting: Ctrl+C di luar `try` `main` masih berakhir dengan traceback yang menyebut folder akun (FC-1), padahal dokumen menjanjikan satu baris `[FAIL]` dan menyebut traceback hanya muncul karena bug (FD-1).
  - Semua temuan ditangani di ronde review akhir: kode di §26.1, WR20 sampai WR23 dan perubahan WR7, WR12 dan WR14; test di §26.4; dokumen di dokumen ini, `docs/16` §2 dan §3, `CHECKPOINT.md`, `PROGRESS.md` dan README bukti di `lapisid-work/round17/writer-evidence/` (FD-8). Yang tersisa dicatat di §26.7: jendela awal Python sebelum hook terpasang (FC-1), pesan untuk folder bernama perangkat (FC-4), dan baris sukses `fixture` (FC-3). Uji mutasinya run 33i dan 33j (§26.5). Hasil review dan percobaan reviewer disimpan di `lapisid-work/round18/finalreview/`.
- **Review perbaikan review akhir** (workflow `wf_1472383c-48c`, atas commit stage `3b66b96`): dua reviewer, yaitu kebenaran kode serta test dan mutasi, masing-masing diikuti verifikator. Hasilnya 18 temuan. Tidak satu pun dibantah, dan FX-T-3 hanya dikonfirmasi sebagian:
  - FX-C-1 sampai FX-C-8 (kode): 3 rendah (FX-C-1, FX-C-2 dan FX-C-5) dan 5 info. Reviewer menilai FX-C-1 sedang; verifikator menurunkannya ke rendah, dan FX-C-3 serta FX-C-4 dari rendah ke info. FX-C-5 sudah ada sebelum potongan ini.
  - FX-T-1 sampai FX-T-10 (test dan mutasi): 1 sedang (FX-T-1), 4 rendah (FX-T-2, FX-T-3, FX-T-4 dan FX-T-6) dan 5 info. Verifikator menurunkan FX-T-5 dari rendah ke info. Untuk FX-T-3, exit 120 bukan berasal dari hook: run sukses ke pipe tanpa pembaca juga berakhir begitu, dan exit 120 serta pesan Python itu hanya muncul bila output masih ada di buffer stdout (review perbaikan kedua FY-D-14).
  - Yang terpenting: `exception_notes` membaca konteks yang disembunyikan `from None`, sehingga baris `[FAIL]` `migrate-v1` dapat membawa nama field JSON input (FX-C-1). Juga, letak hook sebelum import pustaka standar tidak diuji, padahal memindahkannya ke bawah import itu mengembalikan traceback FC-1 (FX-T-1).
  - Penanganan: kode di §26.3, WR22 dan WR23 yang diubah, dan WR24 baru; test di §26.4; pencatatan mutasi di §26.5 (FX-T-8). Yang tersisa dicatat di §26.7: FX-C-5 sampai FX-C-8 dan salinan helper probe (FX-T-10). Uji mutasinya run 33k dan 33l. Hasil review dan percobaan reviewer disimpan di `lapisid-work/round18/review4/`.
- **Review perbaikan kedua** (workflow `wf_7d1ae194-dd3`, atas commit stage `80f136e`): tiga reviewer, yaitu kebenaran kode, test dan mutasi, serta dokumen, masing-masing diikuti verifikator. Hasilnya 28 temuan. Tidak satu pun dibantah, FY-D-11 dan FY-D-15 hanya dikonfirmasi sebagian, dan tidak ada yang tinggi atau sedang:
  - FY-C-1 sampai FY-C-3 (kode): 3 info. Verifikator menurunkan FY-C-1 dari rendah ke info.
  - FY-T-1 sampai FY-T-6 (test dan mutasi): 2 rendah (FY-T-1, FY-T-2) dan 4 info. Verifikator menurunkan FY-T-3, FY-T-4 dan FY-T-5 dari rendah ke info.
  - FY-D-1 sampai FY-D-19 (dokumen): 4 rendah (FY-D-1, FY-D-2, FY-D-7 dan FY-D-10) dan 15 info. Verifikator menurunkan FY-D-1 dari sedang ke rendah, dan FY-D-3, FY-D-4, FY-D-5, FY-D-6, FY-D-8 serta FY-D-9 dari rendah ke info. Untuk FY-D-11, kata "tertutup" untuk stdout `None` dinilai tepat; yang berlebihan hanya klaim bahwa stream yang tertutup dialihkan.
  - Yang terpenting: ringkasan untuk pemilik menyatakan Ctrl+C tetap berakhir dengan satu baris `[FAIL]` saat jendela atau program penerima output sudah ditutup. Itu keliru: menutup jendela menghentikan proses seketika tanpa hook, dan pembaca stderr yang pergi membuat baris itu tidak dapat ditulis (FY-D-1). Ringkasan itu juga tidak menyebut bahwa celah FX-C-1 hanya ada di commit stage yang belum pernah dijalankan pemilik (FY-D-2). Di kode, penjagaan WR24 tidak mencakup baris `[FAIL]` `main` alat CPU dan platform (FY-C-1), dan Ctrl+C kedua saat hook membaca catatan menelan barisnya (FY-C-2).
  - Penanganan: kode di §26.1, §26.3, WR14, WR22 dan WR24; test di §26.4, termasuk oracle sweep (FY-D-19); mutasi run 33m dan 33n di §26.5; dokumen di dokumen ini, `PROGRESS.md` dan `CHECKPOINT.md`. Hasil run 33k dan 33l kini juga disalin ke `lapisid-work/round17/mutation/` (FY-D-6), dan bukti repro FX diperbarui (FY-D-18). Yang tersisa dicatat di §26.7. Bahan review, percobaan reviewer, temuan dan verdict-nya disimpan di `lapisid-work/round18/review5/`.
- **Review perbaikan ketiga** (workflow `wf_a5ff9fe9-3b7`, atas commit stage `80e8a8d`): dua reviewer, yaitu kode dan test, serta klaim dokumen ronde perbaikan kedua, masing-masing diikuti verifikator. Keluaran workflow menomori temuannya FZ-…, nomor yang juga dipakai review kedua potongan firmware (§27.7); di sini nomornya WZ-…, dengan angka yang sama. Hasilnya 10 temuan. Tidak satu pun dibantah, dan tidak ada yang tinggi atau sedang:
  - WZ-C-1 dan WZ-C-2 (kode): 1 rendah (WZ-C-1) dan 1 info.
  - WZ-T-1 dan WZ-T-2 (test): 1 rendah (WZ-T-1) dan 1 info. WZ-T-2 sudah ada sebelum potongan ini.
  - WZ-D-1 sampai WZ-D-6 (dokumen): 2 rendah (WZ-D-1, WZ-D-2) dan 4 info.
  - Yang terpenting: Ctrl+C kedua saat pengalihan ke null device masih dapat berakhir dengan exit 120, padahal docstring, WR22 dan §26.7 menjanjikan exit 2 (WZ-C-1, WZ-D-1); test `--fileno-interrupts` menjalankan keadaan yang tidak dapat terjadi, karena flush tanpa isi tidak pernah gagal (WZ-T-1); dan §26.4 menyatakan FY-T-5 tanpa mutan, padahal H7B ada (WZ-D-2).
  - Penanganan: kode di §26.1, §26.3, WR22 dan WR24; test di §26.4; mutasi run 33o di §26.5; dokumen di dokumen ini, `PROGRESS.md` dan `CHECKPOINT.md`. Bahan review, percobaan reviewer, temuan dan verdict-nya disimpan di `lapisid-work/round18/review6/`.

### 26.7 Yang belum

- Fsync folder sesudah rename di POSIX, dan write-through di Windows (WR9).
- Pesan WR6 di alat lab menyebut `--output`; hanya tercapai bila folder dibuat dengan nama output di tengah run.
- Gate hanya menjalankan Python 3.14. Pemeriksaan karakter WR6 menyamakan 3.11 sampai 3.14, tetapi cabang 3.11 dan 3.12 tidak pernah dijalankan (T16). Mutan S13 (`bytes.fromhex(data)` tanpa dekode ASCII) bertahan karena 3.14 menerima bytes di sana; di 3.11 sampai 3.13 mutan itu akan gagal dengan TypeError untuk setiap file kunci, yang berakhir sebagai traceback (review akhir FD-19).
- `tools/lapisid_profiles.py validate` mencetak path seperti diketik (WR10).
- Jendela interupsi yang tersisa (WR18): Ctrl+C kedua dalam mikrodetik sesudah yang pertama dapat meninggalkan file sementara tanpa catatan. Itu terjadi bila interupsi kedua jatuh di klausa `except` pembersihan, atau di `write_new_file` antara kegagalan sebelum stream file sementara ada dan `try` pembersihan. Menekan tombol tidak menghasilkan dua interupsi secepat itu. Sweep di §26.4 menyuntikkan satu interupsi per run, jadi jendela ini di luar jangkauannya. Sisa seperti itu adalah file sementara `.lapisid-*.tmp`, yang diabaikan Git, atau di fallback POSIX tanpa hard link file parsial dengan nama akhir, yang tidak diabaikan Git dan menolak run berikutnya tanpa `--force` (review akhir FD-11).
- Jendela Ctrl+C yang tersisa (WR14, WR22):
  - Ctrl+C saat Python sendiri masih mulai, sebelum alat memasang hook-nya, dapat berakhir dengan traceback atau pesan Python. Jendela itu mencakup start-up Python dan kompilasi file alat, sekitar 9 sampai 11 ms dan 2 sampai 5 ms di mesin lab, dan traceback kompilasi dapat menyebut path skrip (FX-C-4). Saat itu belum ada yang dibaca atau ditulis, dan jendela ini tidak dapat ditutup dari dalam alat.
  - Ctrl+C kedua yang tiba di hook di luar blok `try`-nya, yaitu saat hook mulai, sebelum flush, atau tepat saat `SystemExit` dibuat, masih dapat berakhir dengan "Error in sys.excepthook" dan traceback, seperti jendela WR18 (FX-C-3). Di dalam ketiga blok itu Ctrl+C kedua berakhir dengan exit 2: saat flush yang gagal atau saat pengalihannya, dengan baris `[FAIL]`; saat catatan dibaca, dengan `[FAIL] interrupted` tanpa catatan file sisa; saat baris dicetak, tanpa jaminan baris itu tertulis (WR22; review perbaikan kedua FY-C-2, FY-D-12; review perbaikan ketiga WZ-C-1, WZ-D-1). Ctrl+C kedua yang memotong flush itu sendiri membiarkan output yang tertunda untuk flush Python saat keluar; bila pembaca stdout pergi di antara keduanya, run berakhir dengan exit 120 dan pesan Python. Membuang stdout di klausa itu juga, seperti O2 run 33o, akan menutup jendela ini, tetapi bergantung pada finalisasi Python.
  - Dengan `PYTHONINSPECT=1` (tanpa `-I`), Python tidak keluar pada `SystemExit` dari hook: sesudah baris `[FAIL]` ia mencetak "Error in sys.excepthook", traceback `SystemExit`, lalu traceback KeyboardInterrupt asli yang menyebut folder alat dan instalasi Python, dan masuk mode interaktif; exit-nya bukan 2. Variabel itu pengaturan debugging (review perbaikan kedua FY-D-4). Ctrl+C saat callback `atexit` berjalan, misalnya finalizer folder sementara alat lab, berakhir dengan pesan "Exception ignored in atexit callback" dan traceback yang menyebut folder Python. Jendelanya mikrodetik di akhir run (FX-C-6). Hook tidak memakai `os._exit`, karena itu melewati pembersihan tersebut.
  - Ctrl+C tepat sesudah baris hasil terakhir dicetak (`[PASS]`, `[NOTE]`, digest `config-digest`, atau baris `[FAIL]` lain) menambahkan baris `[FAIL] interrupted` dan exit 2, juga bila pembaca stdout sudah pergi (WR24). Baris yang sudah dicetak tetap benar.
  - Hook hanya terpasang bila alat dijalankan sebagai program. Kode yang mengimpor alat sebagai modul, seperti test, menangani Ctrl+C sendiri.
- Pembaca stderr yang sudah pergi: baris `[FAIL]` tidak dapat ditulis, dan sesudah hook Python keluar dengan exit 120 tanpa traceback. Run sukses yang pembaca stdout-nya sudah pergi juga berakhir dengan exit 120 dan pesan Python; itu perilaku Python untuk setiap program, tidak khusus alat ini (FX-C-7, FX-T-3). Ctrl+C yang ditangkap handler `main` sesudah baris stdout dulu juga berakhir begitu; sejak `print_fail` run itu berakhir dengan exit 2 (review perbaikan kedua FY-C-1).
- Menutup jendela konsol, seperti Ctrl+Break atau mati listrik, menghentikan proses seketika: hook tidak berjalan, tidak ada baris `[FAIL]`, dan file sementara dapat tertinggal (`docs/16` §3; review perbaikan kedua FY-D-1).
- `lapisid_diff.py` dan `lapisid_profiles.py` tidak memasang hook: Ctrl+C di sana berakhir dengan traceback yang menyebut folder Python dan alat. Keduanya alat repo, bukan alat pemilik; dicatat sebagai pekerjaan lanjutan bersama butir `validate` di atas dan butir baris sukses `fixture` di bawah (FX-C-5; review perbaikan kedua FY-D-15).
- `describe` menulis nama kosong sebagai `'.'` dan `C:` sebagai `<drive or share root>`. Nama file berupa bytes yang bukan UTF-8 memunculkan UnicodeDecodeError, tetapi ketiga alat hanya memberi nama str atau Path, jadi kasus itu tidak tercapai. Tidak ada folder yang tampil (FX-C-8).
- `PROBE_FROM_C` dan helper probe disalin di ketiga modul test alat (`run_probe` di test CPU dan platform, `probe()` di test lab), agar setiap modul tetap mandiri. Salinannya dapat berbeda bila hanya satu yang diubah (FX-T-10). `HOOK_FAULTS` juga disalin di ketiga modul itu.
- Hook `_interrupted` memegang salinan penjagaan stdout `print_fail` (WR24), karena hook harus berjalan sebelum `lapisid_files` dimuat. Kedua salinan sengaja berbeda (WR24): menyamakan salinan hook dengan `print_fail` akan mengembalikan perilaku mutan M6 dan O1. Test hook ketiga alat dan test `_fail` alat lab memaku perilaku masing-masing (review perbaikan ketiga WZ-D-3).
- `--output` di bawah folder bernama perangkat di Windows (misalnya `x/NUL/out.json`) berakhir dengan "[Errno 2] No such file or directory" yang menyebut file sementara `.lapisid-<hex>.tmp`, yang tidak pernah ada. Tidak ada yang dibuat (review akhir FC-4).
- Baris sukses `lapisid_diff.py fixture` ("Synthetic fixture written to ...") menyebut output seperti diketik. Alat itu hanya dipakai untuk fixture repo, seperti `validate` (FC-3).
- Redaksi folder home tidak mengenali bentuk nama pendek 8.3 (misalnya `FIRSTL~1`) bila compiler mencetak path dalam bentuk itu (WR15).

## 27. Langkah 4 (desain B) — identitas firmware di C: snapshot SMBIOS, SHA-256, digest catatan dan profil, serta cakupan atestasi (g) (`src/crypto/sha256/sha256.{h,c}`, `src/firmware/smbios/firmware_identity.{h,c}`, `src/firmware/platform_record/platform_record.{h,c}`, `src/cpu/reference_profile/reference_profile.h`, `src/vmm/svm/vmcb.{h,c}`)

Status 2026-12-18: **host-side saja.** Bagian ini menutup butir pertama Q18 (identitas firmware) dan pertanyaan terbuka §24.9 tentang cara C mendapat identitas firmware. Tidak ada tabel SMBIOS firmware yang dibaca, tidak ada catatan atau bundle nyata yang dibuat, dan platform layer yang menyalin tabel belum ada. Keputusan desainnya didelegasikan pemilik (§14.1) dan dicatat di §27.3. Tidak ada yang memerlukan tindakan pemilik sekarang.

### 27.1 Celah yang ditutup

Sebelumnya:

- launch tidak membandingkan identitas firmware sama sekali. Catatan platform membawa `firmware.firmware_sha256` (docs/16 §1), tetapi struct C tidak memuatnya dan tidak ada kode C yang menghitung digest itu. Firmware lain dengan daftar XSDT dan jumlah LP yang sama lolos langkah 8;
- digest firmware di bundle CPU v2 (`model.firmware_sha256`) tidak dibandingkan apa pun (docs/16 §1). Bundle CPU yang dibuat untuk firmware lain, dipasangkan dengan catatan platform baru, tidak terlihat;
- cakupan atestasi (g) hanya dijaga alat dan platform layer (Q21). Opsi kedua review QC-1, kata bagian yang diatestasi di C, ditunda ke "perbandingan non-ACPI pertama" (§24.9).

Sekarang `check_launch`:

- menolak snapshot SMBIOS NULL atau tabelnya yang NULL di langkah 2 (`INVALID_ARGUMENT`);
- di langkah 8, sebagai pemeriksaan pertama, menghitung ulang digest docs/16 §1 dari salinan entry point SMBIOS 32-bit dan tabel struktur yang dinamainya, lalu membandingkannya dengan `firmware_sha256` catatan (`lapisid_firmware_identity_check`). Sesudah itu `firmware_sha256` profil CPU harus sama dengan milik catatan. Selisih atau snapshot yang rusak memberi `AUDIT_REQUIRED`, byte reserved yang bukan nol memberi `INVALID_ARGUMENT`, keduanya terhadap LP tidak dikenal;
- di langkah 11 menolak atestasi (g) yang mencakup bagian catatan yang belum dibandingkan C (`AUDIT_REQUIRED`, LP tidak dikenal). `lapisid_platform_record_validate` menolak kata bagian yang memuat bit di luar sembilan bagian, atau yang tidak sejalan dengan jumlah validasi.

### 27.2 Struktur dan API

- **`src/crypto/sha256/sha256.{h,c}`**: SHA-256 FIPS 180-4 yang freestanding. Konteksnya 112 byte tanpa padding: `state` di 0, `length` (byte, 64 bit) di 32, `block` di 40, `used` di 104 dan `reserved` di 108. `lapisid_sha256_init`, `_update` dan `_final` tidak mengembalikan status; prasyaratnya ditulis di header (konteks yang sudah di-init, data tidak NULL kecuali panjangnya 0, panjang total di bawah 2^61 byte). Test mencapai 2^29 byte (SHA2_Additional #11); tidak ada test yang mencapai 2^32 byte atau lebih, dan satu-satunya pemanggil, pemeriksaan identitas, meng-hash paling banyak sekitar 28 + 3 × 65.5xx byte. Header menyebut keduanya. Modul ini tidak menghapus konteks, tidak membandingkan dalam waktu konstan, dan tidak memanggil fungsi pustaka. Kode dan data konstan objek target MSVC -O1 (`llvm-size`, .text dan .rdata) berjumlah 1147 byte, tanpa simbol luar.
- **`src/firmware/smbios/firmware_identity.{h,c}`**:
  - `lapisid_smbios_snapshot`, 56 byte tanpa padding: `table` (salinan tabel struktur milik LapisID), `table_physical_address` (DWORD 18h entry point, diperluas nol), `table_length` (WORD 16h), `entry_point[1Fh]` (salinan entry point) dan `reserved[5]` (nol);
  - `lapisid_firmware_identity_report`, 8 byte: `reason` dan `offset` struktur (`LAPISID_FIRMWARE_ID_OFFSET_NONE` bila tidak ada);
  - 18 alasan, 0..17: `OK`, `INVALID_ARGUMENT`, `ANCHOR`, `ENTRY_LENGTH`, `ENTRY_CHECKSUM`, `ENTRY_REVISION`, `TABLE_ADDRESS`, `TABLE_LENGTH`, sembilan alasan walk (`HEADER_TRUNCATED`, `STRUCTURE_LENGTH`, `STRINGS_UNTERMINATED`, `STRING_EMPTY`, `TYPE0_REPEATED`, `TYPE0_LENGTH`, `TYPE0_STRING_MISSING`, `TYPE0_STRING_NUMBER`, `TYPE0_MISSING`) dan `DIGEST`;
  - `lapisid_firmware_identity_check(snapshot, expected[32], report)`. Urutannya:
    0. laporan yang tumpang tindih dengan input (`*snapshot`, `table_length` byte tabel, 32 byte `expected`): `INVALID_ARGUMENT` tanpa tulisan;
    1. snapshot, tabel atau `expected` NULL, atau byte reserved bukan nol: `INVALID_ARGUMENT`;
    2. entry point: anchor `_SM_` dan `_DMI_`, panjang 05h = 1Fh, kedua checksum (1Fh byte dan 0Fh byte dari 10h), revisi 0Ah = 00h, DWORD 18h bukan nol dan sama dengan `table_physical_address`, WORD 16h sama dengan `table_length`. Versi, ukuran struktur maksimum, formatted area 0Bh–0Fh, jumlah struktur dan revisi BCD tidak dibaca;
    3. walk tabel, aturan demi aturan sama dengan `smbios_type0_strings` (§27.4), dengan offset struktur di laporan;
    4. tanpa struktur type 0: `TYPE0_MISSING`;
    5. SHA-256 atas domain 28 byte dan tiga string type 0 (Vendor 04h, BIOS Version 05h, BIOS Release Date 08h), masing-masing dengan NUL-nya, dibandingkan dengan `expected`: `DIGEST` atau `OK`.

    Langkah 2–5 memberi `AUDIT_REQUIRED`. Modul ini tidak pernah memberi `UNSUPPORTED`. Laporan ditulis pada setiap return kecuali langkah 0. Kode dan data konstan objek target MSVC -O1 (`llvm-size`) berjumlah 1524 byte, dan simbol luarnya hanya tiga fungsi SHA-256.
- **`lapisid_platform_record`**: dari 1032 menjadi 1068 byte. `firmware_sha256[32]` ada di offset 1032 dan `attested_parts` (u32) di 1064; offset lama tidak berpindah. Bit bagian mengikuti urutan `CONFIG_KEYS` alat lalu `cpu`: `FIRMWARE` 001h, `ACPI` 002h, `ROOT_BRIDGES` 004h, `PNP0C02` 008h, `NON_RAM` 010h, `PCI_FUNCTIONS` 020h, `HOTPLUG_PORTS` 040h, `TUNNEL_HOSTS` 080h dan `CPU` 100h. `LAPISID_PLATFORM_RECORD_PARTS_ALL` = 1FFh dan `LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED` = `FIRMWARE | ACPI` = 003h. `validate` menolak bit di luar `ALL`, kata nol dengan validasi bukan nol, dan kata bukan nol tanpa validasi. Digest tidak dinilai `validate`: setiap 32 byte berbentuk sah (seperti Q11).
- **`lapisid_cpuid_reference_profile`**: `firmware_sha256[32]` sebagai member terakhir, dari `model.firmware_sha256` bundle v2. Hanya langkah 8 `check_launch` yang membacanya; `validate`, `capture_matches` dan pengikatan profil tidak menilainya.
- **`lapisid_svm_launch_evidence`**: dari 88 menjadi 96 byte. Pointer ke-10, `const lapisid_smbios_snapshot *smbios`, ada sesudah `platform_record`.

### 27.3 Keputusan delegasi (FW1–FW19)

Rancangan dipilih lewat panel tiga desain independen (minimal-first, equivalence-first dan adversary-first) dan seorang penilai yang memeriksa setiap klaim desain terhadap repo dan menjalankan ulang prototipenya. Minimal-first menang dengan skor 35 dari 40, equivalence-first 30 dan adversary-first 28. Dari equivalence-first diambil lemma kesetaraan, daftar aturan normatif docs/16 dan diferensial langsung di gate. Dari adversary-first diambil kejujuran `OK` (§27.5), serta disiplin salinan, pengawasan event group GUID dan kewajiban privasi platform layer. Fakta eksternal (DSP0134 3.8.0, EDK2, FIPS 180-4) dan klaim kode diperiksa terpisah, dan cacat desain yang ditemukan verifikator diterapkan sebelum kode ditulis. Prefiks FW dipakai karena F1–F9 sudah menjadi ID temuan §24.8 dan F1–F14 ID temuan §25.6, dan "FI1" mudah terbaca sebagai F11.

Tiga keputusan penilai diubah saat implementasi, dengan alasan di tabel: FW12 dan FW13 dibalik (digest profil dan kata bagian ditambahkan sekarang), dan nomor bagian serta run mutasi bergeser (FW16, FW19) karena §25 dan §26 sudah terpakai.

| ID | Keputusan | Alasan |
|---|---|---|
| FW1 | C menghitung ulang digest docs/16 §1 dari salinan tabel SMBIOS milik LapisID dan membandingkannya dengan `firmware_sha256` 32 byte di catatan platform bertanda tangan. Digest = SHA-256(`LAPISID-FIRMWARE-SMBIOS0-V1\0` ‖ Vendor ‖ `\0` ‖ BIOS Version ‖ `\0` ‖ BIOS Release Date ‖ `\0`), definisi yang sama dengan `firmware.firmware_sha256` catatan | Menjawab pertanyaan terbuka §24.9 tanpa perubahan format: skema dan docstring alat sudah mendefinisikan nilai catatan sebagai digest docs/16, dan docs/16 §1 mewajibkan sisi UEFI menghitung digest yang sama dengan aturan yang sama. Menghitung ulang mengikuti aturan repo (hitung ulang, jangan percaya), dan catatan tidak menyimpan string. Ditolak: string di catatan (butuh format v2), digest dari platform layer (dipercaya, tidak dihitung ulang), digest seluruh tabel (mengikat UUID dan serial type 1), digest V2 seluruh formatted area type 0 (butuh domain dan capture pemilik baru) |
| FW2 | Bukti mendapat pointer ke-10 `smbios` sesudah `platform_record` (88 menjadi 96 byte). Snapshot 56 byte {`table`, `table_physical_address`, `table_length`, `entry_point[1Fh]`, `reserved[5]`} | J1: C menilai bukti mentah bersama byte yang mengikatnya. Bentuknya mengikuti `lapisid_acpi_table` dan `lapisid_acpi_snapshot`, dan entry point berukuran tetap sehingga disalin di dalam struct. Ditolak: hanya salinan tabel (tanpa entry point, alamat dan panjang salinan tidak terikat ke apa yang diterbitkan firmware), pointer entry point dengan panjang (satu aturan NULL dan panjang lagi), snapshot dua sumber. Entry point hanya mengikat alamat dan panjang: SMBIOS 2.x tidak punya checksum atas tabel struktur, jadi isi salinan tetap kewajiban platform layer (§27.5, §27.6) |
| FW3 | Hanya entry point 32-bit dari entri tabel konfigurasi `SMBIOS_TABLE_GUID` yang dipakai. SMBIOS3 diabaikan, tidak ada aturan kesesuaian dua tabel, dan F0000h tidak pernah dipindai. Entri yang tidak ada ditolak platform layer dengan `UNSUPPORTED`, dan entri ganda dengan `AUDIT_REQUIRED` | DSP0134 §5.2: implementasi sebaiknya menyediakan entry point 32-bit, kedua entry point melaporkan versi yang sama, dan tabel 32-bit adalah subset yang konsisten dari tabel 64-bit. Digest hanya mengikat type 0. Entry point 32-bit memberi panjang persis dan dua checksum, sedangkan 3.0 hanya memberi batas maksimum (Table 2). EDK2 menerbitkan keduanya secara default. Bila tabel 32-bit berbeda dari tabel yang dibaca Windows pada tiga string type 0, bila type 0-nya tidak ada atau berulang, atau bila walk menolaknya, hasilnya `AUDIT_REQUIRED` (`DIGEST`, alasan walk atau `TYPE0_MISSING`). Perbedaan lain (struktur lain, field type 0 lain, urutan struktur atau string) memberi `OK`. LapisID tidak memeriksa bahwa kedua tabel sepakat; DSP0134 §5.2 yang mewajibkannya. Pemicu untuk meninjau ulang: firmware lab tanpa entri `SMBIOS_TABLE_GUID`, atau bukti bahwa RSMB mengembalikan tabel 3.0 dengan type 0 yang lain |
| FW4 | Urutan pemeriksaan entry point: anchor `_SM_` dan `_DMI_`; 05h = 1Fh; kedua checksum; revisi 0Ah = 00h; DWORD 18h bukan nol dan sama dengan alamat salinan; WORD 16h sama dengan panjang salinan. Versi, ukuran struktur maksimum, formatted area, jumlah struktur dan revisi BCD tidak dibaca | Itulah byte yang mengikat salinan. Panjang menentukan rentang checksum, jadi diperiksa lebih dulu, dan checksum mendahului field yang dilindunginya. Revisi 00h satu-satunya format yang terdefinisi, dan J6 membuat revisi yang tidak dikenal `AUDIT_REQUIRED`. Alamat 0 ditolak seperti alamat XSDT 0. Field yang tidak dibaca tidak punya padanan di Python |
| FW5 | `table_length` dibatasi FFFFh lewat kesamaannya dengan WORD. Platform layer menyalin persis sebanyak itu. Tabel 0 byte memberi `TYPE0_MISSING`. Langkah tumpang tindih menghitung tabel byte demi byte | WORD adalah batas firmware sendiri (EDK2 `SMBIOS_TABLE_MAX_LENGTH`), jadi satu pemeriksaan memberi batas sekaligus pengikatan. Python memperlakukan tabel kosong dengan cara yang sama. Ditolak: konstanta maksimum tersendiri atau alasan `CAPACITY` (kode mati di jalur 32-bit), penolakan tersendiri untuk panjang 0 (berbeda dari Python) |
| FW6 | Walk sama dengan `smbios_type0_strings`, aturan demi aturan dan dalam urutan yang sama (§27.4). Laporannya offset struktur, dan string di-hash di tempatnya, masing-masing dengan NUL-nya. Type 127 mengakhiri walk sesudah pemeriksaannya sendiri, dan tabel tanpa type 127 diterima | Digest pemilik berasal dari fungsi itu (docs/16 §3). Diferensial penilai menemukan 0 selisih pada 337.258 tabel, dan diferensial gate (§27.7) menjalankan setiap tabel sampai 6 byte atas tujuh simbol ditambah 20.000 tabel acak. Tabel sampai 6 byte hanya mencapai lima penolakan walk; `OK`, `DIGEST` dan aturan string type 0 hanya dicapai tabel acak dan baris kurasi, jadi bagian lengkap itu bukan bukti lengkap untuk aturan type 0 (review FR-T9). Ditolak: `END_MISSING` (menolak tabel yang diterima Python), handle unik, panjang type 0 18h dari Annex A, pemeriksaan jumlah, dan buffer string (butuh batas panjang yang tidak ada di Python) |
| FW7 | `INVALID_ARGUMENT` untuk tumpang tindih, NULL atau byte reserved. `AUDIT_REQUIRED` untuk setiap kegagalan entry point, walk, type 0 yang tidak ada dan digest. Modul ini tidak pernah memberi `UNSUPPORTED`. Entry point 1Eh memberi `AUDIT_REQUIRED`, pengecualian eksplisit dari J3 dan J6 | J3. DSP0134 Table 4 mewajibkan type 0. §16.2 Keputusan 1 membuat setiap perbedaan revisi firmware `AUDIT_REQUIRED`, kecuali bila penolakan lain mendahuluinya. Contohnya firmware lain yang juga memuat revisi microcode lain selama profil CPU masih menyebut microcode lama, yang ditolak gerbang SVM dengan `UNSUPPORTED` (`MODEL_MISMATCH`, LP 0) sebelum langkah 8 (§27.5), dan firmware tanpa entri `SMBIOS_TABLE_GUID`, yang ditolak platform layer dengan `UNSUPPORTED` (FW3, §27.6 butir 1) (review kedua FZ-D-6, FZ-C-2). Panjang 1Eh adalah erratum SMBIOS 2.1 yang sudah diperbaiki 2.2, jauh sebelum metode lokasi GUID ada; tidak ada bukti lab tentangnya, dan aturan checksum kedua hanya akan mengubah statusnya. Entry point 3.0 yang sebenarnya gagal di `ANCHOR` (`_SM3_`, bukan `_SM_`); 05h = 18h hanya diuji sebagai panjang yang salah |
| FW8 | SHA-256 di modul sendiri, `src/crypto/sha256/sha256.{h,c}`. `init`, `update` dan `final` tidak mengembalikan status dan prasyaratnya ditulis. Konteks 112 byte, `update` bekerja byte demi byte dengan jadwal `w[64]`, tidak ada yang dihapus, dan tidak ada fungsi pustaka yang dipanggil | FIPS 180-4 apa adanya, diuji dengan vektor NIST. Empat potongan di-stream tanpa buffer gabungan. Setiap pemanggil internal, jadi status hanya menambah cabang yang tidak dapat dicapai test. Ditolak: API gather sekali jalan dengan pemeriksaan tumpang tindih, konteks dengan state fase, jalur cepat, kode pihak ketiga |
| FW9 | Satu entry point, `lapisid_firmware_identity_check(snapshot, expected[32], report)`, dengan 18 alasan dan laporan 8 byte. Helper disalin ke modul ini. `lapisid_checksum8` tidak dipakai ulang | `expected` sebagai parameter membuat perbandingan profil cukup satu loop lagi. `checksum8` menghitung byte yang membuat jumlah nol dan mengembalikan status: ia tidak memverifikasi apa pun, dan menautkan pembangun Type 1 ke jalur launch menambah TCB yang tidak terkait. Ditolak: walker publik (tidak ada pemanggil kedua), wrapper `lapisid_platform_record_check_firmware` (digest tidak butuh validasi catatan), laporan dengan offset string |
| FW10 | `lapisid_platform_record` mendapat `firmware_sha256[32]` di offset 1032 dan, dengan FW13, `attested_parts` di 1064 (1068 byte). `check_xsdt` tidak berubah | Offset lama tetap, dan test layout memakunya. Setiap nilai 32 byte berbentuk sah, seperti Q11. Skema sudah mewajibkan member itu. Angka 1032 di §24 adalah ukuran sebelum bagian ini |
| FW11 | Pemeriksaan identitas berjalan pertama di langkah 8, sebelum `lapisid_acpi_snapshot_check`, dengan laporan NULL dan LP tidak dikenal. Langkah 2 menolak `smbios` atau tabelnya yang NULL. Urutan langkah 8: identitas firmware, digest profil, pemeriksaan snapshot ACPI, `check_xsdt`, pemeriksaan MADT, pencocokan LP firmware | Prinsip Q4: kontradiksi dengan catatan bertanda tangan tidak boleh tertutup penolakan konfigurasi. Q4 hanya mengizinkan pemeriksaan snapshot ACPI lebih dulu karena pencocokan XSDT butuh snapshot yang sudah diperiksa; pemeriksaan SMBIOS tidak butuh bukti ACPI. Setiap bagian lain catatan mendeskripsikan firmware ini (R2). Tidak ada langkah yang dinomori ulang (J2). Ini mengubah pemeriksaan pembuka J2: konsekuensi yang dicatat, catatan rusak yang digest-nya juga berbeda memberi `AUDIT_REQUIRED`, bukan `INVALID_ARGUMENT`, dan selisih digest menutup setiap `INVALID_ARGUMENT` langkah 8 yang datang sesudahnya. Keduanya tetap menolak |
| FW12 | **Dibalik saat implementasi.** Profil CPU mendapat `firmware_sha256[32]` sebagai member terakhir sekarang, dan langkah 8 membandingkannya dengan milik catatan tepat sesudah pemeriksaan identitas (`AUDIT_REQUIRED`, LP tidak dikenal). Decoder bundle v2 (§12.7) wajib mengisinya dari `model.firmware_sha256` | Penilai menunda field ini sampai decoder ada. Tetapi CHECKPOINT.md mencantumkan pengikatan digest profil sebagai bagian langkah ini, bundle v2 sudah menandatangani nilai itu, dan tanpa perbandingan, bundle CPU yang dibuat untuk firmware lain lolos bersama catatan baru (risiko terakhir rancangan penilai). Field di akhir struct tidak menggeser offset profil, dan tidak di dalam `lapisid_processor_model` yang 24 byte. Perbandingan profil dengan catatan, bukan profil dengan snapshot, cukup karena catatan sudah dibandingkan dengan snapshot satu langkah sebelumnya |
| FW13 | **Dibalik saat implementasi.** Kata `attested_parts` ditambahkan sekarang. `validate`: bit di luar `ALL` dan kata yang tidak sejalan dengan `x2apic_validated_lp_count` (nol jika dan hanya jika nol) adalah `INVALID_ARGUMENT`. Langkah 11: bit di luar `C_COMPARED` adalah `AUDIT_REQUIRED` terhadap LP tidak dikenal. Decoder format v1 menulis `ALL` untuk catatan dengan `x2apic_validation`, karena v1 tidak menandatangani cakupan dan Q21 menyatakan atestasinya mencakup setiap bagian | §24.9 mencatat kata ini "ditambahkan bersama perbandingan non-ACPI pertama", dan bagian ini adalah perbandingan itu; layout catatan berubah juga. Dengan kata ini C sendiri menolak atestasi yang mencakup bagian yang belum dibandingkannya, tidak hanya alat dan platform layer (QC-1). Akibatnya C menolak setiap atestasi v1. Itu keadaan yang jujur: Q18 dan Q21 sudah melarang catatan nyata membawa atestasi sebelum C membandingkan setiap bagian. Jalur `OK` aturan (g) tetap teruji lewat fixture dengan kata `C_COMPARED` |
| FW14 | `C_COMPARED_PARTS` alat menjadi {`acpi`, `firmware`}. Docstring modul alat kini menyebut yang dinilai C: Signature XSDT, jumlah LP aturan (g) beserta cakupannya, dan digest firmware; komentar di atas `ATTESTED_PARTS` juga diperbarui. Di Q21, klausa "kini hanya `acpi`" menjadi "semula hanya `acpi`, sejak §27 `acpi` dan `firmware`"; kalimat "atestasi (g) di C mengikat jumlah LP saja" dibatasi "sampai §27" dan ditambah bahwa sejak §27 setiap atestasi v1 ditolak (FW13); kalimat terakhirnya menjadi "setiap commit yang memasang perbandingan menambahkan bagiannya". `ATTESTED_PARTS`, skema dan fixture tidak berubah | `firmware` hanya punya satu properti, jadi membandingkan digest berarti membandingkan seluruh bagian. Perilaku alat tidak berubah: bagian lain dan `cpu` belum dibandingkan, jadi setiap atestasi `host-private` tetap ditolak |
| FW15 | Referensi Python dibekukan dan mendefinisikan kesetaraan. Mengubah aturan di salah satu sisi berarti domain baru (V2) dan capture pemilik baru. docs/16 §1 menjadi daftar aturan normatif yang berurutan dan menyebut kedua implementasi | Bundle pemilik dibuat dengan fungsi itu, termasuk keanehannya: Vendor wajib, dan panjang type 0 12h diterima |
| FW16 | Tiga lapis test: vektor kurasi di `test_native.c`, dijalankan ketiga build native dan dinilai ulang Python di gate; diferensial langsung di gate (dilewati tanpa clang di PATH; jumlah skip dicatat di tabel gate `PROGRESS.md`); serta uji mutasi run 34 (C) dan run 35 (Python), bukan run 32 dan 33 rancangan, yang sudah dipakai §25 dan §26. Sesudah review: setiap tabel kurasi dan diferensial juga dinilai rapat di depan dan di belakang halaman yang tidak dapat dibaca, dan run 36–38 | Vektor tidak butuh jembatan C–Python dan mencakup target MSVC. Diferensial menangkap selisih di luar set kurasi; `CollectorTests` sudah membangun C di gate. Mutasi memberi volume. Buffer statis tidak dapat memperlihatkan pembacaan di luar tabel, halaman penjaga dapat (review FR-I2, FR-T2) |
| FW17 | Jawaban yang diketahui hanya dari NIST dan CAVP: pesan kosong dan pesan 63 byte CAVP SHA256ShortMsg (Len = 0 dan Len = 504), "abc", pesan 448 bit, dan SHA2_Additional #1–#11 termasuk #11 di setiap run gate. Setiap vektor kecuali #11 diberikan dalam enam cara dari konteks berisi A5h; #11 sebagai 512 update 1 MiB | Pesan 63 byte menaruh 80h di byte terakhir blok, kasus padding yang tidak dicapai vektor lain (review FR-S1). #11 punya panjang 2^32 bit, jadi memaku separuh atas field panjang 64 bit di padding. Tanpa itu, mutan yang menyimpan panjang dalam 32 bit lolos (H27 run 34). Separuh atas hitungan byte konteks, mulai 2^32 byte, tidak dicapai test mana pun. Kontrak 2^61 byte tetap, karena satu-satunya pemanggil jauh di bawah batas itu; pemanggil HMAC kelak meninjaunya ulang (review FR-S3, FR-T8). Biayanya beberapa detik per build |
| FW18 | Kewajiban platform layer di §27.6 | C tidak dapat memeriksa satu pun, sama seperti ACPI (§21.6). EDK2 memberi sinyal pada event group GUID saat instal, ubah dan hapus, dan SmbiosDxe memasang ulang tabel sesudah setiap perubahan |
| FW19 | Dokumen: §27 ini dengan FW1–FW19, ditambah suntingan terarah. §18.7 yang bertanggal tidak berubah. §18.6 mendapat penunjuk ke §27 di sel `firmware_sha256` dan di butir yang tersisa, seperti §12.7, §16.7 dan §24, karena kalimat "belum ada kode C yang membandingkan digest ini" di sana tidak lagi benar (review kedua FZ-C-1, FZ-D-3) | Praktik repo: setiap potongan mencatat keputusannya. Rancangan penilai menyebut §25, yang ternyata sudah dipakai stress test seqlock, dan §26 dipakai penulis bersama |

### 27.4 Sumber dan kesetaraan

**Pernyataan.** Untuk setiap tabel T, `lapisid_firmware_identity_check` atas snapshot yang entry point-nya sah dan menamai T memberi `OK` dengan digest d jika dan hanya jika `firmware_digest(*smbios_type0_strings(rsmb(T)))` = d. Bila Python menolak dengan pesan m, C memberi `AUDIT_REQUIRED` dengan alasan yang dipetakan dari m (tabel `MESSAGES` di `tests/unit/test_firmware_identity.py`). Dua pesan Python tidak punya padanan, yaitu buffer terlalu pendek dan panjang tabel melebihi buffer: keduanya menilai header RSMB, sedangkan C menilai entry point.

**Lemma** (e = indeks NUL pertama dari pasangan NUL pertama mulai string set s, n = panjang tabel):

- **L-empty.** Hasil split `t[s:e]` memuat bagian kosong jika dan hanya jika e > s dan `t[s]` = 0. Bagian kosong di dalam atau di akhir blob akan memberi indeks pasangan NUL yang lebih kecil, bertentangan dengan minimalitas e. Jadi pemeriksaan C `end != set && table[set] == 0` sama dengan `any(not value for value in strings)`.
- **L-count.** Jumlah string adalah 0 bila e = s, dan 1 ditambah jumlah NUL di [s, e) bila tidak. C menghitung NUL di [s, e] satu kali.
- **L-locate.** String ke-k (1 ≤ k ≤ jumlah) dimulai sesudah NUL ke-(k−1) dan berakhir di NUL berikutnya. String itu tidak kosong dan tanpa NUL, jadi penolakan `firmware_digest` tidak pernah tercapai, dan C meng-hash byte yang sama dengan Python.
- **L-prefix.** Walk tidak pernah membaca byte pada atau sesudah e + 2 dari struktur type 127 pertama yang dicapainya. Jadi untuk setiap sufiks X, walk(T[:e+2] + X) = walk(T).
- **L-term.** `offset` bertambah paling sedikit 6 per struktur. Setiap indeks di bawah n, dan `offset + formatted` serta `end + 2` paling besar n. Tidak ada aritmetika uint32 yang dapat meluap, karena n ≤ FFFFh sesudah langkah 2. Test memeriksa batas ini dengan halaman penjaga (§27.7).

**Yang diperiksa satu sisi saja.** C memeriksa entry point (FW4), yang tidak ada di buffer RSMB. Python memeriksa header RSMB. Selebihnya, C membaca setiap nomor string sekali dan meng-hash hanya rentang string yang ditemukan walk, jadi pembacaannya terbatas pada tabel. Setiap tabel kurasi dan diferensial juga dinilai rapat di depan dan di belakang halaman yang tidak dapat dibaca, sehingga pembacaan di luar tabel menghentikan test.

**Fakta yang tidak dapat diverifikasi:** tabel mana yang dikembalikan RSMB Windows bila kedua entry point ada (dokumentasi Microsoft hanya memberi layout `RawSMBIOSData`); teks spesifikasi UEFI sendiri (uefi.org memberi tantangan Cloudflare, jadi sumber EDK2 yang dipaku dipakai); dan entry point mana yang diterbitkan firmware lab serta apakah firmware itu mengubah SMBIOS sesudah ReadyToBoot (tidak ada query host).

### 27.5 Yang dibuktikan dan yang tidak

`OK` dari pemeriksaan ini berarti: salinan entry point 32-bit sah (anchor, panjang 1Fh, kedua checksum, revisi 00h), dan DWORD 18h serta WORD 16h-nya sama dengan alamat dan panjang salinan tabel; tabel salinan memuat tepat satu struktur type 0 menurut aturan Python, dan tiga string-nya memberi digest catatan; profil CPU menyebut digest yang sama.

`OK` tidak membuktikan:

- **keaslian catatan atau profil.** C tidak melihat MAC (Q5, Q15);
- **asal salinan.** Tidak dibuktikan bahwa salinan tabel sama dengan memori firmware di alamat DWORD, atau dengan tabel yang kelak dibaca Windows (RSMB). SMBIOS 2.x tidak punya checksum atas tabel struktur, jadi entry point hanya mengikat alamat dan panjang. Kesamaan dengan byte firmware saat penyalinan adalah kewajiban platform layer (§27.6 butir 2 dan 4–6). Perubahan sesudahnya hanya terlihat bila lewat API (butir 2). Tulisan langsung, dan kesamaan dengan tabel yang dibaca Windows (RSMB), tidak diperiksa siapa pun (FW3, §27.8), seperti asal salinan ACPI di §21.5, yang kewajibannya di §21.6 (review kedua FZ-D-4);
- **integritas firmware.** Identitas mencakup tiga string saja. Perubahan setelan, flash ulang versi yang sama, image yang diubah tetapi mempertahankan string-nya, option ROM, serta firmware AGESA, PSP dan EC tidak terdeteksi. Jangan menyebut pemeriksaan ini "verifikasi firmware";
- **perlindungan dari kode yang berjalan lebih dulu.** Kode sebelum LapisID dapat menulis ulang tabel secara konsisten: Secure Boot mati di tahap 1, dan guest dapat menulis entri Driver####;
- **anti-rollback dan keunikan.** Firmware lama dengan string yang sama, atau dua papan dengan firmware yang sama, memberi digest yang sama;
- **apa pun tentang tabel SMBIOS3**, yang tidak dibaca (FW3).

Status yang dilaporkan bergantung pada microcode. Pembaruan firmware yang juga mengubah revisi microcode yang dimuat firmware ditolak gerbang SVM lebih dulu selama profil CPU masih menyebut microcode lama, dengan `UNSUPPORTED` (`MODEL_MISMATCH`, LP 0), saat capability dibuat; langkah 7 `check_launch` menjalankan gerbang itu lagi dengan hasil yang sama. Bila profil CPU sudah ditandatangani ulang untuk firmware baru tetapi catatan platform belum, gerbang lolos, dan pemeriksaan identitas memberi `AUDIT_REQUIRED` (`DIGEST`) tanpa LP. Pemeriksaan identitas memberi `AUDIT_REQUIRED` hanya bila microcode yang dimuat sama dengan yang disebut profil CPU. Semuanya menolak launch dan me-rollback setiap LP; yang berbeda hanya status yang dilaporkan (review FR-L3; review kedua FZ-C-2).

"Identitas firmware" di sini bukan "tahap identitas" R11, yaitu penyajian identitas logis ke guest.

### 27.6 Kewajiban platform layer

Belum dibangun. C tidak dapat memeriksa satu pun, sama seperti ACPI (§21.6). Modul C hanya membaca argumennya: ia tidak memanggil layanan firmware, tidak mencari tabel dan tidak memetakan memori.

1. **Lokasi.** Sesudah event butir 2 dibuat, telusuri `gST->ConfigurationTable[0 .. NumberOfTableEntries)` sekali.
   - Tanpa entri `SMBIOS_TABLE_GUID` {EB9D2D31-2D88-11D3-9A16-0090273FC14D}: tolak launch dengan `UNSUPPORTED` sebelum `check_launch` (J3). C sendiri hanya melihat snapshot NULL, yang ditolak langkah 2 dengan `INVALID_ARGUMENT`, seperti Q5 untuk catatan.
   - Dua entri `SMBIOS_TABLE_GUID`, atau `VendorTable` 0: tolak dengan `AUDIT_REQUIRED`. EDK2 menyimpan satu entri per GUID, jadi entri kedua berarti tulisan langsung.
   - Entri `SMBIOS3_TABLE_GUID` tidak pernah dibaca untuk identitas, dan F0000h–FFFFFh tidak pernah dipindai (EDK2 `Guid/SmBios.h`).
2. **Pengawasan.** Sebelum penelusuran butir 1, buat satu event di event group `SMBIOS_TABLE_GUID` dan satu di `SMBIOS3_TABLE_GUID` (`CreateEventEx`, `EVT_NOTIFY_SIGNAL`, `TPL_CALLBACK`), yang fungsi notify-nya hanya menyetel flag. Event yang dibuat sesudah penelusuran tidak melihat pemasangan ulang di antaranya, dan salinan lalu membaca `VendorTable` yang sudah diganti. Baca flag sesudah `check_launch` kembali dan sesudah TPL turun di bawah `TPL_CALLBACK`, sehingga notify yang tertunda sudah berjalan; bila salah satu tersetel, tolak dengan `AUDIT_REQUIRED`. Tulisan langsung ke memori tabel tidak memberi sinyal apa pun.
3. **Alokasi lebih dulu.** Alokasikan memori milik LapisID untuk sampai FFFFh byte tabel sebelum menaikkan TPL. Ambil juga memory map UEFI, dengan buffer yang dialokasikan lebih dulu, sesudah alokasi terakhir dan sebelum menaikkan TPL: `GetMemoryMap` hanya boleh sampai `TPL_NOTIFY`. Pakai snapshot yang sama dengan deskriptor memory map bukti launch (§19, §20). Di dalam jendela butir 4 hanya ada loop atas deskriptor yang sudah disalin.
4. **Salin sekali, di `TPL_HIGH_LEVEL`**, hanya dengan loop byte di antaranya:
   - salin tepat 1Fh byte dari `VendorTable` ke `entry_point`, apa pun isi byte 05h;
   - periksa anchor, panjang dan kedua checksum salinan itu sebelum mengikuti DWORD-nya, sehingga alamat yang tidak berasal dari entry point yang sah tidak pernah dibaca. Bila pemeriksaan itu gagal, jangan ikuti DWORD; serahkan salinan 1Fh byte dengan `table` = buffer yang sudah dialokasikan, `table_length` = 0, `table_physical_address` = 0 dan `reserved` = 0, sehingga C memberi `AUDIT_REQUIRED` dengan alasannya. Tabel NULL atau byte reserved bukan nol akan menjadi `INVALID_ARGUMENT`, kelas kesalahan pemanggil;
   - ambil WORD 16h dan DWORD 18h dari salinan, tidak pernah lagi dari memori firmware. Rentang [DWORD, DWORD + WORD) harus berada di dalam satu deskriptor memory map UEFI yang bukan MMIO; bila tidak, tolak dengan `AUDIT_REQUIRED`;
   - salin tepat WORD byte dari alamat DWORD ke buffer tabel, lalu setel `table_physical_address` = DWORD, `table_length` = WORD dan `reserved` = 0;
   - jangan menilai isi tabel di sini; C yang menilai.

   Entry point ditemukan lewat tabel konfigurasi, jadi tidak ada aturan perataan. UEFI (x64) mewajibkan memori yang dideskripsikan memory map UEFI dipetakan identitas selama boot services, dan aturan memory map di atas menaruh rentang tabel di dalamnya (teks spesifikasi tidak diperiksa di sini). EDK2 menaruh entry point dan tabel di `EfiRuntimeServicesData`, dan DxeIpl memetakan seluruh ruang fisik 1:1.
5. **Waktu.** Salin di jendela akhir yang sama dengan snapshot ACPI (R1): sesudah alokasi terakhir LapisID, selambat mungkin sebelum Windows Boot Manager, selama boot services masih ada.
6. **Tanpa perubahan.** Jangan ubah salinan sampai `check_launch` kembali. C membaca sebagian tabel lebih dari sekali (walk, letak string type 0, hash).
7. **Dekode.** Sesudah catatan diautentikasi (§24.6), dekode `firmware.firmware_sha256` ke `platform_record->firmware_sha256`, dengan byte i dari digit hex 2i dan 2i+1, dan `x2apic_validation` ke `attested_parts`: 0 untuk null, `LAPISID_PLATFORM_RECORD_PARTS_ALL` untuk format v1 dengan atestasi (FW13). Sesudah bundle CPU diautentikasi (§12.7), dekode `model.firmware_sha256` ke `profile->firmware_sha256` dengan aturan yang sama.
8. **Privasi.** Tabel yang disalin juga memuat UUID, nomor seri dan asset tag type 1, 2, 3, 4, 17, 22 dan 39, string OEM type 11 dan 12, dan mungkin type 42. Jangan pernah mencatat, mencetak, menyimpan atau mengirim byte tabel, tiga string atau digest yang dihitung. Diagnostik hanya membawa nama alasan dan offset.
9. **Tanpa penyembunyian.** Tidak ada di sini yang menyembunyikan SMBIOS dari guest. "Tahap identitas" R11 adalah tahap lain yang lebih lambat.

### 27.7 Bukti

- **Test native.** `REQUIRE` naik dari 4257 ke 4424, dan fungsi test dari 98 ke 105. Yang diuji:
  - `test_sha256`: layout konteks; pesan kosong dan pesan 63 byte CAVP SHA256ShortMsg (Len = 0 dan Len = 504), "abc" dan pesan 448 bit, serta SHA2_Additional #1–#10, masing-masing utuh dan dalam potongan 1, 3, 63, 64 dan 65 byte dari konteks yang diisi A5h sebelum `init`. Jadi setiap kasus padding (55, 56, 57, 63 dan 64 byte; pada 63 byte, 80h mengakhiri blok dan panjang masuk blok kedua berisi nol), blok padding kedua, dan potongan di dalam dan melintasi blok dihitung. #11, 2^29 byte 5Ah, sebagai 512 update 1 MiB dari konteks yang hanya di-init: panjang bitnya, 2^32, memaku separuh atas field panjang 64 bit di padding. Tidak ada test yang mencapai separuh atas hitungan byte konteks, pada 2^32 byte;
  - `test_firmware_identity_layout`: ukuran 56 dan 8 byte, offset, konstanta dan 18 nilai alasan;
  - `test_firmware_identity_vectors`: 45 vektor kurasi (16 `OK`, 29 penolakan, setiap alasan walk) di balik entry point-nya sendiri. Empat di antaranya ditambahkan sesudah review (FR-T3): struktur OEM 80h dan FEh sebelum type 0, type 0 1Ah dan 20h byte (ketiganya `OK`), dan struktur OEM di antara dua type 0 (`TYPE0_REPEATED`). Dua ditambahkan sesudah review kedua (FZ-T-1): type 0 dengan 256 string dan dengan 259 string, string 1–3 milik vektor `ok` dan string 257–259 lain, keduanya `OK` dengan digest vektor `ok`. Penghitung string satu byte, yang berputar di 256, menolak yang pertama dan meng-hash string 257–259 yang kedua. Penolakan diberi digest vektor `ok`, sehingga walk yang meloloskan tabel akan mencapai perbandingan. Untuk setiap `OK`, bit 0 setiap byte digest dibalik bergantian dan harus memberi `DIGEST`. Setiap kasus juga memeriksa bahwa snapshot, tabel dan `expected` tidak berubah dan laporan NULL memberi status yang sama. Setiap vektor juga disalin rapat ke akhir dan ke awal ruang 64 KiB yang diapit halaman yang tidak dapat dibaca (`VirtualProtect` di Windows, `mprotect` di tempat lain), dan harus memberi hasil yang sama di kedua tempat: pembacaan di luar tabel menghentikan test (FR-I2, FR-T2);
  - `test_firmware_identity_entry_point`: 14 field (anchor, panjang 1Eh, 20h dan 18h, revisi 01h dan FFh, alamat, bit 31, WORD), 12 byte yang tidak dibaca dibalik dan disegel ulang (`OK`), kedua checksum termasuk byte terakhir rentang antara dan byte sebelum rentang itu, sisi snapshot (alamat 0, bit 32, panjang 10000h lebih dan satu byte kurang), dan urutan setiap pasangan pemeriksaan. Sesudah review (FR-I1, FR-T1): tabel di alamat dengan bit 31 (DA6A1000h) yang diterima, serta tabel 8000h dan FFFFh byte yang diterima, masing-masing rapat di depan dan di belakang halaman penjaga, sehingga DWORD dan WORD diperluas nol;
  - `test_firmware_identity_arguments`: NULL, setiap byte reserved, argumen sebelum entry point yang rusak, tabel 0 byte, dan laporan di dalam, sebelum, sesudah dan bersentuhan dengan snapshot, tabel dan `expected`, dengan penempatan selaras 4 byte. Sesudah analisis mutan ditambah: laporan yang melintasi awal tabel kosong ditulis (I01), dan laporan yang tumpang tindih `expected` ditolak tanpa tulisan juga bersama snapshot atau tabel NULL (I77). Sesudah review (FR-D6): `expected` di byte 8–40 sebuah buffer, laporan di 0 dan di 40 yang bersentuhan dan ditulis, dan laporan di 4 dan di 36 yang masuk 4 byte dari kedua ujung dan ditolak tanpa satu byte pun berubah;
  - `test_vmcb_check_launch_firmware`: fixture yang meluncur; digest catatan dan profil, byte pertama dan terakhir, dan keduanya berubah sama; urutan terhadap gerbang (LP 1), RSDP revisi 0, catatan tanpa nama, `tables[1].reserved`, MADT wakeup, daftar MADT melebihi batas, MP disabled, TOP_MEM, TPM2 dan TLB_CONTROL; snapshot yang rusak (checksum, revisi, panjang, byte Vendor, byte reserved bersama RSDP revisi 0, bersama kegagalan gerbang, dan bersama digest profil yang berubah); tabel lain dengan string yang sama (`ok_fields_reordered`) yang meluncur; `smbios` dan tabelnya NULL dengan capability yang ditolak langkah 3; serta cakupan (g) dengan setiap bagian yang tidak dibandingkan, `ALL`, `FIRMWARE`, `ACPI`, `C_COMPARED`, bit 9, kata nol, dan tempatnya terhadap TPM2 dan TLB_CONTROL. Sesudah review: kesamaan capability langkah 7 sebelum pemeriksaan identitas (capability yang hanya berbeda revisi SVM bersama byte reserved snapshot: `AUDIT_REQUIRED` langkah 7, bukan `INVALID_ARGUMENT` pemeriksaan identitas; FR-L1, FR-T4), dan kontras microcode (digest catatan dan profil berubah sama: `AUDIT_REQUIRED` tanpa LP; bila revisi microcode kedua LP juga naik, gerbang menolak lebih dulu dengan `MODEL_MISMATCH`, `UNSUPPORTED` untuk LP 0; FR-L3). Sesudah review kedua (FZ-C-2): pembaruan yang sama sesudah profil CPU ditandatangani ulang dengan microcode baru tetapi catatan belum. Dengan catatan tetap ia meluncur, jadi gerbang dan kesamaan capability langkah 7 lolos pada keadaan ini, dan penolakan lengan kedua bukan dari langkah 7. Dengan digest catatan yang basi launch ditolak dengan `AUDIT_REQUIRED` tanpa LP. `DIGEST` untuk digest catatan dan `OK` untuk digest profil dipaku pada panggilan langsung pemeriksaan identitas. Di dalam `check_launch`, perbandingan digest profil dengan catatan juga menolak keadaan ini dengan status yang sama, jadi lengan itu tidak membedakan keduanya. Kehadiran pemeriksaan identitas dipaku kasus lama dengan digest catatan dan profil yang berubah sama, dan urutannya sebelum perbandingan profil dipaku kasus byte reserved bersama digest profil yang berubah (review ketiga FV-1). Setiap penolakan me-rollback setiap LP;
  - `test_vmcb_check_launch_acpi`: aturan (g) sesudah pemeriksaan mode x2APIC. Kedua LP dalam mode xAPIC dengan validasi 2 LP dan kata `ALL` memberi `UNSUPPORTED` tanpa LP, bukan `AUDIT_REQUIRED` cakupan (FR-L1, FR-T5);
  - catatan platform: ukuran 1068, offset 1032 dan 1064, konstanta bagian; `validate` untuk setiap bit sendiri, `C_COMPARED`, digest FFh, bit 9, bit 31, seluruh bit, kata tanpa validasi dan validasi tanpa kata; `check_xsdt` menolak catatan dengan kata tanpa validasi (`MALFORMED`); probe tumpang tindih 1068 byte;
  - fixture launch: catatan dan profil membawa digest vektor `ok`, kata `C_COMPARED`, dan setiap kasus aturan (g) lama menyetel kata yang sejalan dengan jumlahnya; susunan bukti 96 byte; NULL `smbios` dan tabelnya di kedua loop lubang NULL.
- **Test Python.** 12 test di `tests/unit/test_firmware_identity.py` (suite unit kini 324 test): baris vektor dibaca dari `test_native.c` dan dinilai ulang Python (45 baris, nama unik, setiap alasan walk, digest `ok` = digest BIOS `test_lab_reference.py`). Jumlah baris dihitung juga dengan pola longgar dan dibandingkan dengan `REQUIRE(FWID_TEST_VECTORS == 45u)` di C, jadi baris yang tidak terbaca pola menggagalkan test, tidak terlewat (FR-T7); setiap pesan penolakan Python punya alasan C (dibaca dari sumber dengan `ast`); nama dan nilai alasan, domain, panjang type 0 minimum dan field type 0 sama dengan C; diferensial lewat `tests/unit/firmware_identity_driver.c` yang dibangun dengan `lab.find_clang()`: setiap tabel sampai 6 byte atas tujuh simbol (137.257 tabel), 20.000 tabel acak dengan seed 20261217 dan 45 baris kurasi, tanpa selisih. Driver menilai setiap tabel dua kali, rapat di belakang dan di depan halaman penjaga, di alamat DA5F3000h yang bit 31-nya menyala (FR-I1, FR-I2). Bagian lengkap hanya mencapai lima penolakan walk (`HEADER_TRUNCATED`, `STRUCTURE_LENGTH`, `STRINGS_UNTERMINATED`, `TYPE0_LENGTH` dan `TYPE0_MISSING`); `OK`, `DIGEST`, `STRING_EMPTY`, `TYPE0_REPEATED` dan aturan string type 0 hanya dicapai tabel acak (1.573 `OK`) dan baris kurasi (FR-T9). Kontrol: driver yang sengaja membaca byte sesudah dan sebelum tabel berakhir dengan baris `[FAIL]`, jadi halaman penjaga bekerja; driver menolak korpus yang hasilnya tidak diberikan C, baik tabel yang diterima C tetapi diberi label penolakan maupun tabel yang ditolak C tetapi diberi label `OK` (FR-T6). Diferensial dilewati, bukan gagal, bila clang tidak ada di PATH; jumlah skip dicatat di tabel gate `PROGRESS.md` (FR-T3). Di `tests/unit/test_platform_records.py`, `test_attestation_scope` kini memaku `C_COMPARED_PARTS` = {`acpi`, `firmware`}. `test_parts_mirror_platform_record_h` (baru) membaca `platform_record.h` dan menuntut:
  - bit bagian C dalam urutan `CONFIG_KEYS` lalu `cpu`, masing-masing 1 << indeks;
  - `PARTS_ALL` = gabungan semua bit;
  - ekspresi `PARTS_C_COMPARED` hanya menyebut bagian dan menyebut tepat bagian `C_COMPARED_PARTS`.
  
  Empat kerusakan diperiksa sebelum run 35 dan semuanya tertangkap: konstanta Python lama, header dengan ACPI saja, nilai bit tertukar, dan token asing di ekspresi.
- **Stack**, -O1 x86-64 (`lapisid-work/round17/stack/measure.sh`, kini dengan kedua modul):
  - rantai lewat `lapisid_firmware_identity_check` 3152 byte (GCC 13.2) dan 3104 (Clang 16, juga target MSVC): frame `check_launch` 2416 dan 2392, ditambah pemeriksaan 304 dan 296, `lapisid_sha256_update` 80 dan 72, dan kompresi 352 dan 344;
  - frame `check_launch` dan setiap rantai lama tidak berubah; rantai terdalam tetap lewat `lapisid_mtrr_map_build`: 5896 (GCC) dan 5912 (Clang);
  - tidak ada frame yang mencapai 4 KiB.
- **Uji mutasi.** Prediksi setiap run ditulis dan di-hash sebelum run (`lapisid-work/round17/mutation`). Hasil run 36–38 dibuat di `lapisid-work/round18/` dan disalin ke `round18/mutation_fw_fix/`; hasil run 39 dibuat di folder itu. Sejak review kedua semuanya juga disalin ke folder pertama (review ketiga FV-3).
  - **Run 34 (Clang) dan 34b (GCC), sisi C** (`run_mutants_fwid.py`): 139 mutan, yaitu 33 atas `sha256.c` (H), 82 atas `firmware_identity.c` (I), 5 atas aturan kata bagian di `validate` (R) dan 19 atas tiga tempat potongan ini di `check_launch` (L). 129 mati dan 10 bertahan, semuanya sudah diprediksi bertahan beserta alasannya: H01 (OR untuk XOR di rotasi; kedua paruh tidak berbagi bit), H18 (panjang per panggilan 32 bit; update terbesar 1 MiB), I02, I24, I26, I27, I41, I42, I51 dan I60. Tidak ada prediksi yang meleset, dan verdict Clang dan GCC identik. Prediksi: sha256 `bfcd84f0…9841`, 2026-12-18 02:41:19. Empat celah yang ditemukan saat merencanakan mutan ditutup dengan test baru sebelum prediksi ditulis: I01 (tabel kosong dihitung di pemeriksaan tumpang tindih), I45 (penjaga tanpa string, lewat vektor baru), I77 (laporan tumpang tindih bersama snapshot atau tabel NULL) dan L13 (digest profil dibandingkan sebelum identitas). I60 membaca satu byte sesudah tabel, hanya ketika penolakan yang sama menyusul; test tidak dapat melihat pembacaan itu, jadi bertahannya bukan bukti bahwa pembacaan semacam itu aman.
  - **Run 35, sisi Python** (`run_mutants_fw_35.py`): 22 mutan, yaitu 15 atas referensi beku di `tools/lapisid_lab_reference.py` (K01–K15), 3 atas `C_COMPARED_PARTS` (K16–K18) dan 4 atas bit bagian di `platform_record.h` yang dibaca test cermin (K19–K22). Semuanya mati oleh test yang diprediksi, tanpa prediksi yang meleset; 16 juga dimatikan test lain, yaitu diferensial kurasi dan acak serta test ujung-ke-ujung alat lab yang memaku digest BIOS sintetis. Clang tetap di PATH karena diferensial butuh driver C. Prediksi: sha256 `95d83098…e286`, 2026-12-18 17:31:37.
  - **Run 36, sesudah review** (`run_mutants_fw_36.py`, Clang dan GCC): 6 mutan atas test perbaikan. S01–S03 salah mengisi padding sisa 63 byte (do-while dan loop tulis-lalu-periksa dari review, keduanya menulis `block[64]`, serta satu yang terdefinisi); O01–O03 memindahkan cakupan (g) sebelum pemeriksaan x2APIC, dan pemeriksaan identitas, sendiri atau bersama digest profil, sebelum kesamaan langkah 7. Terhadap test sebelum perbaikan keenamnya bertahan (repro). Dengan perbaikan, Clang mematikan keenamnya; GCC mematikan lima, dan S01 bertahan seperti diprediksi: perilakunya tidak terdefinisi, dan GCC -O1 kebetulan memberi digest yang benar. 0 prediksi meleset di ketiga run. Prediksi: sha256 `4db46cc0…495a` (Clang), `dbcd1b8c…ca71` (GCC) dan `406bb012…004b` (repro), 2026-12-18 19:23:03.
  - **Run 37, sesudah review** (`run_mutants_fw_37.py`, Clang dan GCC): 7 mutan yang semula lolos ketiga build native. W01 dan W02 sebenarnya sudah dimatikan diferensial acak Python (`test_seeded_tables`) sebelum perbaikan, bila clang ada di PATH; diferensial itu dilewati tanpa clang (FR-T3) (review kedua FZ-D-1). G01 membaca `table[length]` di pencarian pasangan NUL; E01 memperluas tanda byte atas DWORD, E02 menyusun DWORD dalam `int`, E03 memperluas tanda WORD; W01 mengakhiri walk di type OEM; W02 menolak type 0 yang lebih dari 18h; A01 menghitung `expected` 33 byte. Terhadap test native sebelum perbaikan ketujuhnya bertahan; repro itu hanya menjalankan suite native, jadi prediksi "tidak ada test yang dapat melihatnya" keliru untuk W01 dan W02; dengan perbaikan, ketujuhnya mati di kedua compiler oleh test yang diprediksi (G01 lewat halaman penjaga, sebagai crash C0000005h). 0 prediksi meleset. Prediksi: sha256 `87ca3e07…7939` (Clang dan GCC) dan `942cb2f5…7f51` (repro), 2026-12-18 19:42:11.
  - **Run 38, sesudah review** (`run_mutants_fw_38.py`, Python): D01 membuat cabang `OK` driver tidak pernah gagal, R01 menulis satu baris dengan spasi sesudah kurung kurawal, R02 membuat C menghitung satu baris lebih. Ketiganya mati oleh test yang diprediksi. Prediksi: sha256 `8c4571e0…13d4`, 2026-12-18 19:43:58. D01 bertahan terhadap test sebelum perbaikan (DM1, FR-T6). R01 dan R02 hanya memeriksa test baru: suntingan yang sama atas baris yang sudah ada juga dimatikan test lama, R01 oleh jumlah baris yang tertulis di test Python dan R02 oleh `REQUIRE` native. Celah FR-T7 yang sebenarnya, baris baru berspasi bersama jumlah C yang dinaikkan, tidak dijalankan di run 38 (review kedua FZ-D-2).
  - **Run 39, sesudah review kedua** (`run_mutants_fw_39.py` untuk build native, `run_mutants_fw_39py.py` untuk diferensial Python dan `run39_msvc.py` untuk target MSVC): N1 menyimpan penghitung string type 0 dalam `uint8_t`, yang berputar di 256; N2 menambahkan bahwa kecocokan pertama dipertahankan, sehingga dari kedua baris hanya set 256 string yang membedakannya. Umumnya N2 berbeda dari referensi pada set S string dengan S ≥ 256 dan S mod 256 di bawah nomor string terbesar yang disebut. Docstring runner, yang di-hash bersama prediksinya sehingga tidak diubah, menyebut "exactly 256 strings (or 512, ...)", yang juga tidak lengkap (review ketiga FV-4). Tidak ada compiler yang memberi peringatan untuk keduanya. Dengan test baru keduanya mati di Clang dan GCC (`test_firmware_identity_vectors`), di target MSVC, dan di diferensial Python (`test_curated_rows`). Terhadap test sebelum perbaikan (stage `3d11323`) keduanya bertahan, di suite native maupun di diferensial. 0 prediksi meleset. Prediksi: sha256 `11ab864a…4ea4` (Clang dan GCC), `ffdeaf1b…7335` (repro native), `f95306b5…7b2f` (MSVC), `829b674d…5810` (Python) dan `716b8398…1f32` (repro Python), 2026-12-18 21:40:26. Helper MSVC ditulis sesudah prediksi itu; hash-nya disimpan terpisah.
- **Review.** Review adversarial atas potongan ini, dengan lima reviewer (SHA-256, launch, identitas, dokumen dan test) dan satu verifikator terpisah untuk temuan setiap reviewer, memberi 33 temuan dan tidak ada yang tinggi: 5 medium (FR-S1, FR-I1, FR-I2, FR-T1 dan FR-T2), 20 low dan 8 info, menurut tingkat dari verifikator (FR-T3 diturunkan dari medium ke low). Semuanya terkonfirmasi, lima di antaranya sebagian (FR-I1, FR-I3, FR-T3, FR-D12 dan FR-D13). Beberapa tumpang tindih: FR-T1 dengan FR-I1, FR-T2 dengan FR-I2, FR-T4 dan FR-T5 dengan FR-L1, serta FR-T8 dengan FR-S2, FR-S3 dan FR-D8. Penanganannya:
  - **kode modul tidak berubah.** Tidak ada temuan yang menunjukkan hasil C yang salah; yang kurang adalah test dan teks;
  - **test:** vektor CAVP 63 byte (FR-S1); halaman penjaga di test native dan driver, dengan kontrol positifnya (FR-I2, FR-T2); kasus bit 31 serta tabel 8000h dan FFFFh yang diterima, dan driver di DA5F3000h (FR-I1, FR-T1); empat baris kurasi (FR-T3); dua kasus urutan launch dan kontras microcode (FR-L1, FR-T4, FR-T5, FR-L3); `expected` di batas laporan (FR-D6); jumlah baris yang dibaca dari C (FR-T7); satu kontrol negatif baru untuk cabang `OK` driver (FR-T6), di samping kontrol label penolakan yang sudah ada (review kedua FZ-D-8). Run 36–38 menunjukkan bahwa perbaikan test mematikan mutan yang sebelumnya lolos: S, O, G01, E01–E03 dan A01, W01 dan W02 di build native, serta D01. R01 dan R02 hanya memeriksa test baru, dan kontras microcode FR-L3 tidak punya mutan (review kedua FZ-D-2);
  - **teks:** komentar test SHA-256 dan FW17 (FR-S2, FR-D8); rentang yang diuji di `sha256.h` dan §27.2, dengan kontrak 2^61 byte tetap (FR-S3, FR-T8); docstring alat catatan platform (FR-L2); klausa Q21 (FR-L4); FW3 (FR-D1); arti `OK` dan asal salinan di §27.5, serta FW2 (FR-D2, FR-I3); butir 1–4 kewajiban platform layer (FR-D3, FR-D4, FR-D5); status microcode di §27.5 dan FW7 (FR-L3); prefiks FW (FR-D10); ukuran objek (FR-D11); pemetaan identitas (FR-D12); pembacaan berulang (FR-D13); pertanyaan terbuka 1Eh (FR-D9); jangkauan bagian lengkap diferensial (FR-T9); ringkasan pemilik di `PROGRESS.md` (FR-D7). Suntingan `docs/16` §1 dan §3 (FW15) masuk commit yang sama dengan perbandingan C (FR-I4);
  - **tidak diubah, dengan alasan:** langkah 8 `vmcb.h` memakai kata ideal yang sama dengan bagian ACPI-nya, dan header modul yang dirujuknya memuat penyangkalan (FR-I3, sebagian); label "bit 31" di `test_firmware_identity_entry_point` tetap, karena verifikator menunjukkan kasus itu memang memaku bit 31, dan `FWID_TEST_ADDRESS` tetap 7F6A1000h karena kasus bit 31 yang diterima kini ada di sampingnya (FR-I1, sebagian). Alasan semula untuk §18.6, "yang bertanggal tidak berubah (FW19)", keliru: FW19 menyebut §18.7, dan sel `firmware_sha256` §18.6 menyatakan belum ada kode C yang membandingkan digest itu. Sejak review kedua §18.6 mendapat penunjuk ke §27 (FZ-C-1, FZ-D-3).
- **Review kedua** (workflow `wf_a59f7276-bf3`, atas commit stage `3d11323`): tiga reviewer, yaitu test dan harness baru, dokumen, serta penutupan ke-33 temuan, masing-masing diikuti satu verifikator. Hasilnya 15 temuan. Tidak satu pun dibantah, FZ-D-9 hanya dikonfirmasi sebagian, dan tidak ada yang tinggi: 1 medium (FZ-T-1), 8 low (FZ-D-1 sampai FZ-D-6, FZ-C-1 dan FZ-C-2) dan 6 info (FZ-T-2, FZ-D-7 sampai FZ-D-11). Komputer mati saat verifikator berjalan; workflow dilanjutkan dari cache, jadi ketiga reviewer tidak dijalankan ulang dan ketiga verifikator berjalan dari awal. Penanganannya:
  - **test:** baris kurasi 256 dan 259 string (FZ-T-1), dibuktikan run 39; alasan deklarasi kernel32 di komentar test (FZ-T-2); dua lengan microcode untuk profil yang ditandatangani ulang tanpa catatan (FZ-C-2). Kode modul tidak berubah;
  - **teks:** FW7 dan §27.5 untuk status microcode dan batas lain `AUDIT_REQUIRED` (FZ-D-6, FZ-C-2); asal salinan di §27.5 (FZ-D-4); FW19 dan penunjuk §18.6 (FZ-C-1, FZ-D-3); catatan run 37 dan 38 (FZ-D-1, FZ-D-2); `docs/16` §1 dan §3 (FZ-D-5, FZ-D-11); Q18 (FZ-D-10); jumlah test Python di `CHECKPOINT.md` (FZ-D-7); kontrol negatif driver (FZ-D-8); kalimat verifikator (FZ-D-9);
  - hasil run 36–39 juga disalin ke `lapisid-work/round17/mutation/`. Hasil review dan percobaan reviewer disimpan di `lapisid-work/round18/fwreview2/`.
- **Review ketiga** (workflow `wf_16e400bc-9d1`, atas commit stage `935159a`): satu reviewer atas delta test, run 39 dan dokumen ronde review kedua, diikuti satu verifikator. Hasilnya 4 temuan dokumen, semuanya terkonfirmasi: 1 low (FV-1) dan 3 info (FV-2 sampai FV-4). Tidak ada temuan kode atau test: mutan lebar dan wrap reviewer atas `locate_type0_strings` dan hash, serta mutan urutan dan perbandingan launch, semuanya mati, kecuali penghitung string `uint16_t`, yang ekuivalen karena tabel FFFFh byte memuat kurang dari 32.768 string. Penanganan: kalimat lengan microcode di butir `test_vmcb_check_launch_firmware` (FV-1), sel §18.6 di `apply_fw_docs.py` dan daftar penunjuk di `PROGRESS.md` (FV-2), tempat hasil run 36–39 (FV-3), dan uraian N2 run 39 (FV-4). Hasil review disimpan di `lapisid-work/round18/fwreview3/`.
- **Gate wajib.** Hasilnya di `PROGRESS.md`.

### 27.8 Yang belum

- **Platform layer**: salinan, pengawasan, dekode dan penolakan §27.6.
- **SMBIOS3** (entry point 64-bit) dan aturan kesesuaian dua tabel. Pemicu: firmware lab tanpa entri `SMBIOS_TABLE_GUID`, tabel 32-bit target tanpa type 0, atau bukti bahwa RSMB mengembalikan tabel 3.0 dengan string type 0 yang lain. Sketsa: salinan kedua 18h byte, revisi 01h, `TableMaximumSize` hanya sebagai batas salinan, type 127 wajib di tabel itu, dan ketiga string harus sama bila kedua tabel ada.
- **Sisa Q18**: daftar non-RAM, inventaris PCI dengan port hot-plug dan host tunnel, cakupan _CRS (R8), dan pengikatan CPU.
- **Digest V2** atas seluruh formatted area type 0, termasuk byte rilis 14h/15h dan EC 16h/17h: butuh domain baru, perubahan alat dan skema, dan capture pemilik baru. Pemicu: keputusan pemilik bahwa tiga string tidak cukup (pemicu format v2 §24.9).
- **SHA-256 lanjutan**: pemakaian ulang untuk HMAC di decoder bundle (dengan penghapusan konteks dan perbandingan sendiri), dan jalur cepat per blok.
- **Salinan SMBIOS sesudah launch**: disimpan atau dibebaskan, dan penyembunyian SMBIOS dari guest (tahap identitas R11).
- **Pertanyaan terbuka**, tidak memblokir pekerjaan host-side:
  - apakah firmware lab menerbitkan `SMBIOS_TABLE_GUID`, `SMBIOS3_TABLE_GUID` atau keduanya (pemilik dapat memeriksanya di luar sesi agent, misalnya dari log live-boot Linux);
  - tabel mana yang dikembalikan RSMB bila kedua entry point ada;
  - apakah firmware lab mengubah SMBIOS sesudah ReadyToBoot;
  - apakah entry point 1Eh (erratum SMBIOS 2.1) sebaiknya `UNSUPPORTED` seperti RSDP revisi 0 di J6 (FW7). Revisi entry point bukan nol sudah dijawab J6: `AUDIT_REQUIRED`;
  - apakah `tools/lapisid_platform_records.py` sebaiknya membandingkan digest catatan dengan digest bundle CPU saat penandatanganan;
  - kapan format v2 membawa daftar bagian yang diatestasi secara bertanda tangan.
