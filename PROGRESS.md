# Progress

> Log hasil aktual, entri terbaru di atas. Rencana dan status tugas berikutnya ada di [`CHECKPOINT.md`](CHECKPOINT.md): papan tugas, keputusan yang menunggu pemilik, dan laporan checkpoint terkini. Entri baru menyebut ID tugasnya di judul, misalnya `#3.2` ([aturan](CHECKPOINT.md#6-integrasi-dengan-progressmd)).

## 2026-12-15 — #3.1, #3.2, #3.3, #3.4 selesai (laporan pemilik); K2 diputuskan; langkah #3.5–#3.7 di `instruksi-kamu-sekarang.txt`

- **Laporan pemilik:** "langkah 1 sampai 4 selesai" untuk versi 2026-12-14 dari [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt). Isinya:
  - 3.4: USB installer Windows 10 boot sampai layar Windows Setup di mesin lab. Tidak ada penolakan Secure Boot yang dilaporkan.
  - 3.1: catatan persetujuan pemilik disimpan di komputer pemilik. Agen tidak membuka isinya.
  - 3.2: backup dibuat dan uji restore berhasil.
  - 3.3: foto setelan BIOS tersimpan di HP pemilik; bagian lain sudah dicatat agen di catatan lokal (2026-12-14).

  Keempatnya ditandai `selesai` berdasarkan laporan pemilik; agen tidak bisa memeriksa foto BIOS, backup, atau uji boot sendiri.
- **K2 diputuskan pemilik: lepas fisik.** Pemilik menegaskannya di chat ("ssd utama dicabut fisik"), sejalan dengan butir 2 templat catatan persetujuan ("Selama eksperimen, SSD utama dicabut dari PC"). Agen tidak membuka catatan persetujuan itu.
- **3.13:** penundaan UEFI shell berlaku sejak 3.4 selesai.
- **Instruksi baru:** [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt) kini berisi langkah 3.5–3.7:
  - tukar SSD: shut down penuh, cabut SSD utama, pasang SSD lab di slot yang sama, dan pastikan tidak ada disk lain;
  - setelan BIOS: mode RAID penyimpanan dimatikan bila foto BIOS menunjukkan aktif (butir 3 catatan persetujuan), disimpan, lalu SSD lab dicari di BIOS; setelan lain, termasuk Secure Boot, tidak diubah;
  - instal Windows 10 Pro dari USB berawalan "UEFI", tanpa internet sampai desktop muncul, dengan hanya satu disk kosong di daftar disk dan akun lokal. Bila daftar disk kosong, pemilik berhenti dan tidak memakai "Load driver";
  - siapkan Windows lab: Windows Update, Git, Python, VS Code dan Claude Code, lalu clone repo. Folder `lab-output` tidak dibuka di VS Code;
  - kembali ke PC kerja: setelan BIOS dikembalikan sesuai foto **selagi SSD lab masih terpasang**, baru SSD utama dipasang lagi. Dengan urutan ini Windows kerja tidak menyala dengan setelan yang salah, dan setelan hanya diubah saat SSD utama tidak terpasang (§3 CHECKPOINT);
  - kembali ke Windows lab untuk sesi berikutnya: SSD utama dicabut dulu, baru setelan BIOS diubah lagi;
  - bagian untuk agen di Windows lab: folder catatan lokal, cek tanpa nilai (BitLocker oleh pemilik, dan harus mati di SSD lab), pre-flight 3.11, gate, lalu collector dan `summary` oleh pemilik.
- **Review:** satu reviewer independen menemukan 13 hal, dan semuanya diterapkan. Yang terpenting: urutan kembali ke PC kerja, jalan kembali ke Windows lab, larangan "Load driver" saat daftar disk kosong, nama setelan RAID yang generik di file publik, dan K2 yang sempat ditulis sebagai simpulan sampai pemilik menegaskannya di chat. Reviewer kedua memastikan ke-13 perbaikan itu benar, tanpa temuan keselamatan, dan menemukan 5 hal lagi yang juga sudah diterapkan:
  - baris K2 di CHECKPOINT kini mengutip templat catatan persetujuan, bukan catatan pemilik yang tidak dibuka agen;
  - Langkah 2 merujuk butir 3 catatan persetujuan (izin mengubah mode penyimpanan BIOS) dan berhenti bila butir itu tidak ada;
  - jalan kembali ke PC kerja dimulai dengan shut down Windows lab;
  - langkah bila daftar disk kosong kini lengkap: matikan PC, periksa setelan, pasang ulang SSD lab, atau kembali ke PC kerja;
  - pre-flight 3.11 dijalankan agen secara read-only, sedangkan keputusannya tetap di tangan pemilik.

  Agen juga menambahkan pilihan "Set up for personal use" di layar penyiapan Windows.
- **Tidak ada perubahan kode.** Tingkat bukti tetap L0/L1.
- **Pemeriksaan:** unittest 75 OK, self-test PASS, validate PASS, gate PASS, 191 link relatif tanpa yang rusak, 14 rujukan `selesai` di CHECKPOINT cocok dengan judul PROGRESS, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #3.3, #3.4 Langkah pemilik di `instruksi-kamu-sekarang.txt`; USB installer dibuat, catatan lokal 3.3 dimulai

- **3.4:** pemilik melaporkan USB installer Windows 10 sudah dibuat. Uji boot belum dilakukan, jadi 3.4 tetap `berjalan` sampai USB terbukti bisa boot di mesin lab.
- **3.3:** agen mencatat bagian yang bisa dibaca dari Windows di SSD utama (read-only, tanpa hak administrator) ke catatan lokal di luar repo: versi Windows, mode firmware, status Secure Boot dan VBS, serta vendor CPU. Nilainya tidak ditulis di repo. Foto setelan BIOS (boot order, Secure Boot, mode penyimpanan) masih dikerjakan pemilik, jadi 3.3 `berjalan`.
- **Instruksi pemilik:** file baru [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt) memuat langkah singkat yang dikerjakan sebelum SSD lab dipasang:
  - uji boot USB lewat Advanced startup, dengan entri berawalan "UEFI" (3.4);
  - templat catatan persetujuan yang mengikuti panduan mode penyimpanan BIOS di CHECKPOINT §3 dan K3 tahap 1, termasuk larangan meng-*initialize* disk dan membuat atau menghapus array RAID (3.1);
  - backup dengan uji restore (3.2);
  - foto setelan BIOS lewat UEFI Firmware Settings, dengan peringatan agar tidak menekan F10 atau memilih Load Defaults (3.3).

  File ini juga memperingatkan agar tidak mengklik "Reset this PC". Isinya sengaja tanpa detail perangkat atau setelan mesin lab; catatan persetujuan, foto BIOS, dan backup tetap di luar repo.
- **Review:** satu reviewer independen menemukan 7 hal kecil, dan semuanya diterapkan: peringatan F10/Load Defaults dan "Reset this PC", entri boot "UEFI", uji restore yang sungguhan, catatan bahwa butir 2 templat adalah keputusan K2, bagian 3.3 yang dicatat agen, serta alasan dan larangan RAID di templat.
- **Status lain:** SSD lab sudah ada tetapi belum dipasang (3.5). K2 belum diputuskan; templat persetujuan mengusulkan pelepasan fisik SSD utama.
- **Tidak ada perubahan kode.** Tingkat bukti tetap L0/L1.
- **Pemeriksaan:** unittest 75 OK, self-test PASS, validate PASS, gate PASS, 188 link relatif tanpa yang rusak, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #H3, #H4 Perapihan repo: branch audit lama dihapus, rujukan `../01.md` diganti

- **Keputusan pemilik (K6):** "ya hapus branch lama dan ganti rujukan 01.md lalu push".
- **H3:** branch `audit/windows-readonly-ps51` dihapus dari GitHub. Sebelum dihapus dicek: ujungnya (`9c84ce2`) sudah tercakup di `main` (0 commit yang belum ada di `main`), repo tidak punya Pull Request, dan tidak ada dokumen yang menautkan branch itu. Sesudahnya GitHub hanya punya branch `main`. Branch kerja lokal yang sudah tercakup di `main` juga dihapus dengan `git branch -d`, yang menolak menghapus branch yang belum tergabung. Merge commit `ea74b96` dan penyebutan nama branch di catatan lama tetap ada sebagai riwayat.
- **H4:** [PROJECT_BRIEF.md](PROJECT_BRIEF.md) tidak lagi merujuk `../01.md`, yang tidak ada di repo. Kalimat pembukanya kini menyatakan bahwa dokumen sumber asli (brief) disimpan di luar repo, dan ringkasan di PROJECT_BRIEF.md adalah versi yang mengikat implementasi `lapisid/`. Isi sasaran, prinsip wajib, sekuens kerja, dan pelaporan tidak berubah.
- **Tidak ada perubahan kode.** Collector dan gate tidak berubah. Collector hanya memeriksa keberadaan PROJECT_BRIEF.md sebagai penanda root repo, bukan isinya. Tingkat bukti tetap L0/L1.
- **Pemeriksaan:** unittest 75 OK, self-test PASS, validate PASS, gate PASS (collector tetap `25453797…`), 182 link relatif tanpa yang rusak, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #H1, #H2, #H5 Perapihan dokumen: diagram runtime, keluaran `summary`, hitungan korpus

- **H1:** [docs/00](docs/00-ikhtisar.md) mendapat bagian baru "Susunan saat Windows berjalan" dengan diagram: hardware, lalu LapisID ring -1, Hyper-V/VBS nested, Windows kernel, dan driver pendamping ring 0 yang hanya memverifikasi. Isinya mengikuti [docs/02](docs/02-architecture.md) §Runtime stack sasaran, dan statusnya tetap desain.
- **H2:** deskripsi keluaran `summary` disamakan dengan [README differential checker](tools/differential_checker/README.md) di CLAUDE.md, AGENTS.md, README.md, README collector, dan docs/09. Keluaran `summary` dan `baseline` tanpa nilai observasi, tetapi keduanya mencetak `case_id` acak per run, dan `baseline` serta baris status collector mencetak digest file evidence. Keduanya boleh dilaporkan, tetapi `case_id` dan digest itu tidak ditulis ke file repo atau di-commit. README differential checker mendapat kalimat yang sama, dan daftar keluaran `baseline` di README itu, docs/09, dan README collector kini menyebut `case_id`.
- **H5:** baris korpus di [docs/10](docs/10-windows-runtime-audit-2026-12-14.md) §5 kini berjudul "Korpus negatif: 117 file"; hitungan awal 116 tetap dijelaskan di isinya.
- **Tidak ada perubahan kode.** Tingkat bukti tetap L0/L1.
- **Pemeriksaan:** unittest 75 OK, self-test PASS, validate PASS, gate PASS, 181 link relatif tanpa yang rusak, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #3.9 selesai: pemilik menyetujui toolchain UEFI dan strategi Secure Boot

- **Keputusan pemilik:** "setuju semua" untuk kelima butir [docs/11](docs/11-uefi-toolchain-secure-boot.md) §9:
  1. toolchain: Clang dan `lld-link` dari LLVM 23.1.7 yang sudah terpasang; GCC MinGW-w64 hanya pembanding; EDK2 nanti bila perlu;
  2. K3: tahap 1, Secure Boot dimatikan sementara oleh pemilik secara manual, dengan persetujuan tertulis per sesi, hanya selama sesi lab dengan SSD lab; tahap 2, sertifikat lab sendiri ditambahkan ke db, dan semua entri Microsoft tetap;
  3. K5: tidak ada instalasi baru sekarang; alat tanda tangan (tahap 2) dan EDK2 (bila UEFI shell dibangun sendiri) ditanyakan nanti;
  4. K7: header UEFI buatan sendiri dulu; lisensi proyek dipilih sebelum header pihak ketiga disalin;
  5. 3.13: UEFI shell ditunda, dan penundaan itu berlaku setelah 3.4 selesai.
- **3.9 `selesai`:** [BUILD.md](BUILD.md) kini memuat toolchain, versi, opsi build yang diuji, metadata build reprodusibel, dan keputusan signing. CHECKPOINT §4 mencatat K3 dan K7 sebagai keputusan pemilik, dan K5 untuk toolchain UEFI.
- **Yang tidak berubah:**
  - Persetujuan tertulis untuk setiap sesi lab dengan Secure Boot mati tetap dicatat pemilik (3.1, [docs/07](docs/07-recovery.md) butir 5).
  - Agen tidak mengubah setelan firmware dan tidak menjalankan `Set-SecureBootUEFI` atau `bcdedit`.
  - Belum ada build script loader (5.1), dan tidak ada yang di-boot. Tingkat bukti tetap L0/L1.
- **Pemeriksaan:** unittest 75 OK, self-test PASS, validate PASS, gate PASS, 175 link relatif tanpa yang rusak, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #3.9 Usulan toolchain UEFI dan strategi Secure Boot (menunggu keputusan pemilik)

- **Usulan ditulis di [docs/11](docs/11-uefi-toolchain-secure-boot.md).** Keputusannya di tangan pemilik (docs/11 §9): pilihan toolchain, K3 (Secure Boot dan signing), K7 (lisensi; baru diperlukan bila header pihak ketiga mau disalin), dan penundaan UEFI shell (3.13). K5 baru dibutuhkan nanti: untuk alat tanda tangan tahap 2, atau EDK2 bila UEFI shell dibangun sendiri. 3.9 menjadi `berjalan`, belum `selesai`, karena syarat selesainya mencakup keputusan signing di BUILD.md.
- **Toolchain yang diusulkan:** Clang dan `lld-link` dari LLVM 23.1.7 resmi yang sudah terpasang (#3.10). GCC MinGW-w64 hanya pembanding, EDK2 nanti bila perlu, gnu-efi dan POSIX-UEFI tidak dipakai. Tahap pertama tidak butuh instalasi baru.
- **Uji build** (di folder sementara di luar repo, lalu dihapus; image tidak dijalankan dan tidak di-boot): `uefi_loader.c` dan `vmm_core.c` dari `c309258`.
  - LLVM 23.1.7: PE32+ AMD64, subsystem `EFI_APPLICATION`, section `.text` dan `.rdata`, 0 import, 0 base relocation, `NX_COMPAT` bawaan `lld-link`, 2048 byte, tanpa string path.
  - Dengan `-Brepro`, build dari repo dan dari salinan sumber di folder lain identik byte demi byte. Tanpa `-Brepro`, header memuat waktu build sehingga hasilnya berbeda.
  - GCC 13.2: image EFI bertipe DLL dengan section tambahan. Identik antar-folder hanya dengan `-Wl,--disable-auto-image-base -Wl,--exclude-all-symbols`.
  - Jebakan Git Bash: MSYS mengubah opsi `lld-link` berawalan `/` (`/nodefaultlib`, `/Brepro`) menjadi path, sehingga link gagal. Pakai awalan `-` untuk semua opsi.
- **Secure Boot (K3), usulan:** tahap 1, Secure Boot dimatikan sementara oleh pemilik secara manual dengan persetujuan tertulis, tanpa menyentuh PK/KEK/db/dbx. Tahap 2, sertifikat lab sendiri ditambahkan ke db; semua entri Microsoft tetap.
  - Koreksi K3: model Secure Boot UEFI tidak punya mode test-signing (temuan negatif riset), jadi pilihan "mode test-signing" dihapus. `testsigning` BCD adalah kebijakan Windows yang berlaku setelah firmware memverifikasi boot manager.
  - Sertifikat Microsoft 2011 sudah kedaluwarsa (KB5062710), dan mitigasi BlackLotus (KB5025885) bisa mencabut boot manager lama. Karena itu loader selalu memuat boot manager yang terpasang di ESP dan tidak membawa salinannya.
- **Riset dan review:** 2 agen riset dan 2 verifier adversarial (medium). Draf docs/11 lalu diperiksa 2 reviewer independen: 16 temuan, tidak ada yang menghalangi, semuanya diperbaiki. Yang terpenting: draf menyebut USB recovery 3.4 sudah ada, padahal belum dibuat, dan beberapa klaim tertulis terlalu pasti. Satu verifier memastikan ke-16 perbaikan dan merapikan 3 catatan kecil. Klaim yang hanya bersumber dari cuplikan pencarian atau belum diverifikasi didaftar di docs/11 §10.
- **Perubahan lain:**
  - CHECKPOINT: 3.9 `berjalan`; K3 ditulis ulang; K5 diperbarui; K7 baru; catatan Secure Boot di 3.4; usulan menunda UEFI shell di 3.13.
  - BUILD.md (bagian toolchain UEFI), README (indeks dan paragraf build), CLAUDE.md, docs/07 butir 5, dan docs/09 (rujukan ke docs/11).
  - `.gitignore` sekarang menolak kunci, sertifikat, dan image EFI lab.
- **Tingkat bukti tetap L0/L1.** Tidak ada perubahan kode. Pemeriksaan: unittest 75 OK, self-test PASS, validate PASS, gate PASS, 167 link relatif tanpa yang rusak, dan scan nilai host 0 kecocokan.

## 2026-12-14 — #3.4 K4 diputuskan: Windows 10 22H2 untuk instalasi lab

- **K4 diputuskan pemilik: Windows 10 22H2** untuk instalasi lab (3.7). Ini sesuai rencana #5: tahap pertama diuji tanpa VBS, dan Windows 10 22H2 mematikan VBS/HVCI secara bawaan pada instalasi bersih.
- **Konsekuensi yang dicatat:**
  - Update keamanan hanya lewat ESU konsumen sampai 12 Oktober 2027, dan ESU harus didaftarkan.
  - Status VBS di instalasi lab tetap dicek dan dicatat sebelum eksperimen #5 pertama, bukan diasumsikan.
  - Nested VBS (5.7) tetap tahap terpisah sebelum ada klaim untuk host ber-VBS.
- **3.4 `berjalan`:** pemilik sudah menyiapkan flashdisk. Menurut pencarian web 2026-12-14, halaman unduhan Windows 10 Microsoft masih menawarkan Media Creation Tool. Di alat itu, pilih pembuatan media untuk PC lain, bukan *Upgrade this PC now*. 3.4 selesai bila USB terbukti bisa boot di mesin lab.
- Tetap L0/L1: belum ada yang dipasang atau di-boot.

## 2026-12-14 — #H8 Perbaikan kode C dari sapuan review: SMBIOS Type 1, checksum, prototipe

- **Asal:** review independen atas #5.5/#5.9 ikut menyapu kode C lain dan menemukan 11 hal. Verifier kedua mengonfirmasi 9 dan mengonfirmasi sebagian 2. Rujukan SMBIOS dicocokkan dengan teks DMTF DSP0134 3.8.0, bukan dari ingatan. Kode dan tag TPM tidak diubah.
- **SMBIOS Type 1 (`src/firmware/smbios/smbios_table_builder.c/.h`):**
  - UUID semua-00h dan semua-FFh kini ditolak. Menurut DSP0134 §7.2.1 keduanya berarti UUID tidak ada (FFh: belum di-set), jadi bukan identitas logis. Ini selaras dengan `validate`, yang menolak keduanya, dan collector, yang mencatat keduanya sebagai `unavailable`.
  - Handle 0FF00h–0FFFFh kini ditolak karena dicadangkan (§6.1.2).
  - Offset 18h (Wake-up Type) dulu diisi 00h, yang artinya Reserved. Field ini bukan identitas, jadi kini pemanggil meneruskan nilai fisiknya, dan builder hanya menerima 01h atau 03h–08h (§7.2.2 Table 12). 02h Unknown juga ditolak, karena Type 1 tidak boleh melaporkan Unknown (§6.2 Table 4). Offset 19h–1Ah (indeks string SKU Number dan Family) tetap 0, artinya tanpa string (§6.1.3).
  - Semua pemeriksaan kini selesai sebelum byte pertama ditulis. Saat gagal, `*written` = 0 dan buffer pemanggil tidak berubah. Dulu UUID cacat baru ketahuan sesudah header dan string ditulis.
  - `uuid_text` NULL kini ditolak di builder, offset field memakai konstanta bernama, dan kode mati di parser UUID dibuang.
- **`lapisid_checksum8`** kini mengembalikan status dan menulis hasilnya lewat pointer. Dulu input NULL mengembalikan 0, yang tidak bisa dibedakan dari checksum sah. Kini data NULL, pointer hasil NULL, dan ukuran 0 mendapat `INVALID`, dengan `*checksum` = 0.
- **Prototipe:** `tpm_command_policy.c` kini meng-include header-nya sendiri. Ketiga stub tahap (VMX, SVM, isolasi memori) kini punya prototipe di `lapisid_vmm.h`, ikut dikompilasi di test, dan harus mengembalikan `NOT_INITIALIZED`. Ketiga script C memakai `-Wmissing-prototypes`, jadi fungsi tanpa prototipe kini menggagalkan build. Komentar `lapisid_vmm_activate` dikoreksi: skeleton tidak pernah mengembalikan `OK`, tetapi statusnya tidak selalu `BOOT_NOT_AVAILABLE`.
- **Pengaman cabang MSVC:** `test-native-msvc-target.sh` mendefinisikan `LAPISID_TEST_REQUIRE_MSVC_CPUID`. Bila target MSVC tidak lagi memilih `__cpuidex`, build gagal dengan `#error`, jadi script ini tidak bisa lulus di cabang yang salah.
- **Dokumen:**
  - README `src/identity/profile_controller` kini menyebut bahwa `src/identity` belum berisi kode, dan status setiap gate disebut sesuai kodenya.
  - [docs/02](docs/02-architecture.md) §Vertical slice SMBIOS butir 3 dikoreksi: serialisasi SMBIOS membalik urutan byte tiga field pertama UUID, bukan hanya field pertama. Kode dan test sudah begitu sejak awal.
  - Catatan "reserved tail offset 24-26" di [docs/08](docs/08-audit-2026-12-14.md) diberi koreksi, dan [BUILD.md](BUILD.md) §Host Windows mencatat pengaman MSVC serta `-Wmissing-prototypes`.
- **Test baru di `tests/unit/test_native.c`:**
  - UUID: ketiga sentinel (00h, ff, FF) ditolak tanpa mengubah output; nilai yang hampir sentinel diterima.
  - Checksum: dua nilai benar; data NULL, ukuran 0, dan pointer hasil NULL ditolak.
  - Type 1: Wake-up Type, SKU/Family, keempat string, terminator, tidak ada tulisan melewati struktur, kapasitas pas, dan kapasitas kurang satu byte.
  - 19 kasus batas dan penolakan: batas handle, Wake-up Type 00h/02h/09h/FFh, string kosong dan 65 byte, pointer NULL, UUID cacat, dan sentinel. Setiap penolakan harus membiarkan buffer utuh dengan `written` = 0.
  - Dispatch VM-exit untuk nilai enum tak dikenal dan untuk mediasi identitas, serta ketiga stub tahap.
- **Hasil dari Git Bash di host Windows:**

  | Pemeriksaan | Hasil |
  |---|---|
  | `compile-check.sh`, LLVM 23.1.7 dan Clang 16.0.6 | PASS |
  | `test-native.sh`, Clang 16.0.6 dan GCC 13.2.0 | PASS |
  | `test-native-msvc-target.sh`, Clang 16.0.6 | PASS |
  | Python unittest, `self-test`, `validate`, gate | 75 OK, PASS, PASS, PASS |

- **Uji mutasi** (19 mutan di salinan sementara; salinan tanpa mutasi lulus):
  - 17 mutan perilaku tertangkap ketiga build test: pemeriksaan sentinel dihapus atau dilemahkan, batas handle dihapus atau bergeser satu, Wake-up Type 00h/02h diterima atau ditulis 0, header ditulis sebelum pemeriksaan, `written` di-nol-kan terlambat, tiga mutan checksum, SKU/Family tidak ditulis, terminator hilang, ukuran tanpa NUL akhir, stub melapor `OK`, dan dispatch meneruskan nilai tak dikenal.
  - Dua mutan gagal saat kompilasi: header TPM tidak di-include (`-Wmissing-prototypes`, termasuk di compile-check), dan pemeriksaan sentinel dihapus sehingga variabelnya tak terpakai. Versi kedua yang tetap terkompilasi tertangkap test saat runtime di ketiga build.
  - Pengaman MSVC: dengan `_MSC_VER` dihapus, build gagal dengan pesan `#error` yang dimaksud.
- **Batas dan konsekuensi:**
  - Firmware yang melaporkan Wake-up Type 00h, 02h, atau di atas 08h membuat build Type 1 gagal tertutup. Bila itu terjadi di lab, catat sebagai temuan kompatibilitas ([docs/06](docs/06-test-plan.md)); jangan mengarang nilai.
  - Builder C menerima UUID versi apa pun selain sentinel. Syarat UUIDv4 huruf kecil diperiksa `tools/lapisid_profiles.py`.
  - Karakter kontrol di string SMBIOS belum ditolak; dicatat, belum diubah.
  - `LAPISID_SMBIOS_OVERFLOW` praktis tidak terjangkau dengan string maksimum 64 byte, tetapi pemeriksaannya tetap ada.
  - Gate TPM belum memeriksa tag maupun batas atas ukuran perintah. Gate-nya tetap fail-closed (tidak ada yang diteruskan), dan pemeriksaan itu dicatat sebagai syarat parser di [docs/04](docs/04-tpm-command-coverage.md) §Tahap implementasi butir 3. Kode TPM tidak diubah di H8.
  - Build macOS belum dijalankan ulang, dan cl.exe tidak terpasang. Tetap L0/L1.
- **Review independen** (2 agen, effort medium):
  - Kode dan test: 0 temuan. Reviewer menjalankan ulang ketiga script C, ditambah syntax-only untuk aarch64 Linux, riscv64, dan i686 MSVC; semuanya lulus.
  - Dokumen: semua kutipan DSP0134 3.8.0 dicocokkan dengan teks PDF-nya, dan contoh UUID di §7.2.1 sama persis dengan ekspektasi test. Satu catatan kecil diperbaiki: README `profile_controller` terlalu umum soal `INVALID_ARGUMENT`, karena gate TPM belum memeriksa tag.
- **Status:** H8 `selesai`.

## 2026-12-14 — #5.5 dan #5.9: CPUID read-through dan status keluar UEFI fail-closed

- **#5.5, `cpuid_policy.c`.** Sebelumnya build cl.exe diam-diam memakai stub nol. cl.exe mendefinisikan `_M_X64`, bukan `__x86_64__`, sehingga `lapisid_cpuid_read_through` mengembalikan register nol seolah-olah data hardware.
  - API baru: `lapisid_status lapisid_cpuid_read_through(leaf, subleaf, *output)`. Hasilnya `OK` hanya bila instruksi CPUID benar-benar berjalan: lewat `__cpuidex` (`<intrin.h>`) di MSVC, atau inline assembly di GCC/Clang. Compiler atau arsitektur lain mendapat `UNSUPPORTED` dengan output nol. Output NULL mendapat `INVALID_ARGUMENT`. Fungsi ini belum punya pemanggil lain, jadi perubahan API tidak memecah kode lain.
  - Cabang MSVC diperiksa lebih dulu, jadi Clang dengan target MSVC juga memakai `__cpuidex`.
- **#5.9 (dipecah dari 5.2), `efi_main`.** Sebelumnya `efi_main` mengembalikan status internal mentah. `AUDIT_REQUIRED` (4) terbaca firmware sebagai `EFI_WARN_BUFFER_TOO_SMALL`, yaitu warning, bukan error.
  - Header baru `src/boot/uefi_loader/uefi_loader.h` berisi konstanta `EFI_STATUS` x64. Encoding-nya dicocokkan dengan EDK2 `MdePkg/Include/Base.h` (commit `ac772745bed8`), bukan dari ingatan: error = high bit | kode status UEFI.
  - `lapisid_uefi_exit_status` memetakan setiap status ke EFI error: `INVALID_ARGUMENT` → `EFI_INVALID_PARAMETER`, `NOT_INITIALIZED` → `EFI_NOT_READY`, `UNSUPPORTED` → `EFI_UNSUPPORTED`, `AUDIT_REQUIRED` → `EFI_ACCESS_DENIED`, `BOOT_NOT_AVAILABLE` → `EFI_NOT_STARTED`, dan nilai lain → `EFI_ABORTED`. `OK` pun menjadi `EFI_NOT_STARTED`, karena belum ada handoff ke Windows Boot Manager.
  - Switch-nya sengaja tanpa label `default`. Status baru yang belum dipetakan menggagalkan build lewat `-Wswitch`, dan nilai di luar enum tetap berakhir di `EFI_ABORTED`.
  - Backend VMX di `efi_main` masih hard-coded. Komentarnya kini menandainya sebagai placeholder untuk 5.3.
- **Test:**
  - `tests/unit/test_native.c` menjalankan CPUID leaf 0 di host (user mode, read-only, nilainya tidak dicetak). Di build x86 statusnya harus `OK`, `eax` ≥ 1, string vendor tidak nol, dan keempat register sama persis dengan hasil `<cpuid.h>` milik compiler. Di build non-x86 statusnya harus `UNSUPPORTED` dengan output nol.
  - Status UEFI: nilai literal setiap pemetaan dipin, high bit harus selalu menyala, dan `efi_main` harus mengembalikan `EFI_ACCESS_DENIED`.
  - `tools/test-native.sh` ikut mengompilasi `uefi_loader.c`. Komentarnya diperbarui karena test ini kini menjalankan instruksi CPUID.
  - Script baru `tools/test-native-msvc-target.sh` (khusus Windows): `src/` dikompilasi Clang dengan target `x86_64-pc-windows-msvc`, sehingga cabang `_MSC_VER` seperti `__cpuidex` ikut dibangun dan dijalankan. Program test-nya di-link lewat MinGW-w64 karena butuh C runtime. Ini bukan build cl.exe.
- **Hasil dari Git Bash di host Windows:**

  | Pemeriksaan | Hasil |
  |---|---|
  | `compile-check.sh`, LLVM 23.1.7 dan Clang 16.0.6 | PASS |
  | `test-native.sh`, Clang 16.0.6 dan GCC 13.2.0 | PASS |
  | `test-native-msvc-target.sh`, Clang 16.0.6 | PASS |

- **Cabang yang terpilih** (dicek dengan `-E -dM`): Clang dengan target MSVC (LLVM 23 dan Clang 16) memakai `__cpuidex`; Clang 16 dan GCC 13 MinGW memakai inline assembly; aarch64 (Windows MSVC, Linux, macOS) memakai fallback `UNSUPPORTED`. Semua file `src/` lulus syntax-only `-Werror` di ketiga target aarch64 dan di target macOS x86_64.
- **Fallback juga dijalankan di host ini.** `test_native.c` lengkap, dengan semua makro x86-64 dihapus, lulus. `-E -dM` memastikan build itu memang memakai cabang fallback dan ekspektasi non-x86. Menghapus `__x86_64__` saja ternyata tidak cukup, karena header MinGW mendefinisikan ulang `_M_X64` dari `__x86_64`.
- **Uji mutasi** (12 mutan di salinan sementara; salinan tanpa mutasi lulus):
  - Stub nol di cabang MSVC hanya tertangkap oleh `test-native-msvc-target.sh`. Itulah syarat selesai 5.5. Paksaan `UNSUPPORTED` dan konstanta palsu di cabang MSVC juga hanya tertangkap di sana.
  - Stub nol, konstanta palsu, dan paksaan `UNSUPPORTED` di cabang GNU tertangkap `test-native.sh` dengan Clang dan GCC.
  - Enam mutan UEFI tertangkap ketiga build: `AUDIT_REQUIRED` menjadi warning 4, nilai tak dikenal menjadi sukses, `OK` menjadi sukses, `efi_main` mengembalikan status mentah, bit error salah, dan satu `case` dihapus. Yang terakhir gagal saat kompilasi karena `-Wswitch`.
- **Batas:**
  - Cabang MSVC dijalankan lewat Clang dengan target MSVC; cl.exe tidak terpasang.
  - Build macOS belum dijalankan ulang sesudah perubahan ini.
  - `efi_main` tetap skeleton non-bootable, jadi status UEFI baru diuji sebagai fungsi C di host, bukan di firmware. Tetap L0/L1.
- **Status:** 5.5 `selesai`, 5.9 `selesai`. Tugas 5.2 kini tinggal handoff ke Windows Boot Manager.

## 2026-12-14 — #3.10 Clang di Windows: compile-check dan test-native PASS

- **K5 untuk C toolchain selesai.** Pemilik mengizinkan pemasangan LLVM/Clang, lalu memasang sendiri C runtime MinGW-w64.
- **LLVM 23.1.7 resmi (dipasang agen):** paket portable `clang+llvm-23.1.7-x86_64-pc-windows-msvc.tar.zst` dari rilis GitHub `llvmorg-23.1.7`, di `%LOCALAPPDATA%\Programs\LLVM\23.1.7`. Tanpa hak Administrator, tanpa installer, dan PATH tidak diubah; skrip dipanggil dengan `CC=<folder LLVM>/bin/clang.exe`.
  - SHA-256 arsip cocok dengan digest rilis di GitHub (`525654af…c5322`). Tanda tangan GPG-nya valid terhadap kunci rilis LLVM dari releases.llvm.org (`VALIDSIG FFB3368980F3E6BB5737145A316C56D064CACBA5`).
  - Arsipnya memakai jendela zstd 1 GiB (`window_log` 30), di atas batas bawaan modul zstd Python (27). Percobaan pertama gagal dengan "Frame requires too much memory for decoding"; percobaan kedua dengan `window_log_max=30` dan `tarfile` `filter='data'` berhasil.
  - Paket ini tidak membawa C runtime, jadi `test-native.sh` pertama gagal (exit 1): `'stdio.h' file not found`.
- **C runtime (dipasang pemilik):** installer InstallC, yang memasang WinLibs GCC 13.2.0 + LLVM/Clang 16.0.6 + MinGW-w64 UCRT 11.0.0 (r1, posix-seh) ke `C:\MinGW` dan menambahkannya ke PATH. Sebelum compiler-nya dijalankan, isinya dicocokkan dengan arsip rilis resmi WinLibs (tag `13.2.0-16.0.6-11.0.0-ucrt-r1`):
  - SHA-256 dan SHA-512 arsip cocok dengan file hash yang dipublikasikan di rilis yang sama.
  - 11.074 dari 11.074 file identik byte demi byte. File tambahan hanya uninstaller dari installer (`unins000.*`).
  - Binary WinLibs tidak bertanda tangan Authenticode; itu normal untuk distribusi ini.
- **Temuan GCC, diperbaiki:** dengan GCC 13.2, `test-native.sh` gagal karena `-Werror=stringop-overread` di `tests/unit/test_native.c:25` ("reading 37 bytes from a region of size 6"). Penyebabnya prototipe `lapisid_smbios_uuid_bytes(const char uuid_text[37], ...)`. Batas array itu menjanjikan buffer 37 byte, padahal fungsinya menerima string ber-NUL apa pun dan menolak input pendek tanpa membaca melewati NUL (fail-closed). Tidak ada pembacaan berlebih yang nyata.
  - Perbaikan: prototipe menjadi `const char *uuid_text`, dengan komentar kontrak di header. Perilaku dan ABI tidak berubah.
  - Test baru: input 37 karakter (terlalu panjang) harus ditolak.
  - Uji mutasi di salinan sementara: menghapus pemeriksaan terminator `uuid_text[36]` membuat test baru gagal (exit 1), sedangkan test lama tetap lolos (exit 0).
- **Hasil akhir dari Git Bash:**
  - `sh tools/compile-check.sh`: **PASS** dengan LLVM 23.1.7 dan dengan Clang 16.0.6 (WinLibs).
  - `sh tools/test-native.sh`: **PASS** dengan Clang 16.0.6 dan dengan GCC 13.2.0 (WinLibs).
  - Ini run C native pertama di Windows. Hasil PASS macOS sebelumnya berlaku untuk kode sebelum perubahan prototipe.
- **Status 3.10:** `selesai`. Sisa K5: toolchain UEFI (3.9).
- Tetap L0/L1: test-native hanya memakai data sintetis, dan compile-check hanya memeriksa sintaks. Tidak ada boot, dan hardware tidak disentuh.

## 2026-12-14 — #3.5 SSD lab dibeli; keputusan K1

- Pemilik membeli **satu** SSD NVMe M.2 untuk lab. Kapasitasnya cukup untuk Windows lab; detail perangkat hanya ada di catatan lokal (docs/09 §A). Status 3.5 menjadi `berjalan`, karena SSD belum dipasang.
- **K1 diputuskan: satu SSD dulu.** SSD ini menjadi disk OS lab untuk #3 dan #5. SSD NVMe kedua yang kosong dibeli sebelum #4, sehingga #5 boleh mendahului #4. SSD consumer umumnya hanya mendukung satu namespace, jadi satu SSD tidak bisa sekaligus menjadi disk OS lab dan target #4 yang kosong.
- **Panduan SSD (CHECKPOINT.md §3) dikoreksi:**
  - Saran kapasitas "256 GB ke atas" terlalu tinggi. Minimum Microsoft adalah 32 GB untuk Windows 10 x64 dan 64 GB untuk Windows 11, jadi 128 GB ke atas sudah cukup.
  - Bagian mode penyimpanan BIOS ditambah dua hal. Pertama, mode baru boleh diubah setelah backup disk utama terbukti bisa di-restore (3.2). Kedua, larangan meng-*initialize* disk, membuat atau menghapus array, dan memformat partisi disk lain.
- **K4 diperjelas untuk instalasi lab (3.7):**
  - Windows 10 22H2 mematikan VBS/HVCI secara bawaan. Dukungannya berakhir 14 Oktober 2025; sesudah itu update keamanan hanya lewat ESU, yang untuk konsumen berlaku sampai 12 Oktober 2027 dan perlu didaftarkan.
  - Windows 11 menyalakan memory integrity, dan karena itu VBS, secara bawaan pada instalasi bersih bila hardware memenuhi syarat.
  - Keputusannya masih menunggu pemilik.
- **Sumber:** riset web read-only oleh 2 agen. Sumbernya halaman Microsoft (spesifikasi Windows 11, persyaratan hardware minimum Windows 10, pengaktifan HVCI oleh OEM, akhir dukungan Windows 10, ESU konsumen), dokumentasi vendor tentang mode penyimpanan BIOS, dan tabel dukungan namespace dari komunitas. Klaim yang belum dipastikan sumber resmi ditulis sebagai kemungkinan.
- **3.4 dipecah:** USB installer Windows, yang juga berisi alat perbaikan Windows, harus dibuat selagi disk utama masih terpasang. Karena itu K4 diputuskan sebelum 3.4. Media boot UEFI shell menjadi tugas baru 3.13 dan baru dibutuhkan sebelum #5.
- **Review independen sebelum push:** 2 should-fix dan 3 nit, semuanya diperbaiki di entri ini dan di CHECKPOINT.md. Sumber riset kini ditulis generik, supaya tidak menyiratkan setelan BIOS mesin lab. Tanggal ESU diperjelas. Prasyarat #4 tidak bergantung pada 3.13. Baris 3.4 memakai "diisolasi (3.6, K2)" dan menyebut docs/07 butir 4. Satu usulan reviewer tidak dipakai: ESU konsumen tidak berakhir 13 Oktober 2026, karena halaman ESU Microsoft menyebut 12 Oktober 2027.
- Tetap L0/L1: belum ada yang dipasang atau di-boot.

## 2026-12-14 — Checkpoint CP-1: rencana tugas berikutnya

Menambah [`CHECKPOINT.md`](CHECKPOINT.md) sebagai pasangan log ini. Isinya:
- laporan checkpoint CP-1;
- papan tugas roadmap #3 → #4 → #5, dengan pelaksana dan syarat selesai tiap tugas;
- garis besar setelah #5;
- perapihan tanpa hardware (H1–H7);
- keputusan yang menunggu pemilik (K1–K6);
- panduan memilih SSD lab.

Mulai sekarang, status tugas diperbarui di CHECKPOINT.md. Hasil aktualnya tetap dicatat di sini, dengan ID tugas di judul entri (CHECKPOINT.md §6).

- **Basis:** `main` @ `ea74b96`. Branch `audit/windows-readonly-ps51` (8 commit) di-push lalu digabung ke `main` lewat merge commit, karena `main` di GitHub sudah memuat 2 commit lain yang lebih awal (`da1c9af`, `5bf518d`: ikhtisar `docs/00`). Satu-satunya konflik ada di file ini, yaitu urutan entri. Konflik itu diselesaikan dengan entri terbaru di atas, tanpa membuang teks.
- **Pemeriksaan pra-push (hasil aktual):**
  - gate PASS; suite gate 188 cek / 180 mutan; unit collector 100; unittest 75 OK; self-test PASS; validate PASS; working tree bersih.
  - Scan tanpa nilai: nilai host dicocokkan dengan semua baris yang ditambahkan di 8 commit serta pesan commit-nya. Nilai yang dicek: nama komputer, serial, PnP ID, CPU ID, MAC, UUID SMBIOS (urutan byte BE dan LE), MachineGuid, dan GUID adapter. Hasilnya 0 kecocokan. Tidak ada key, token, atau path lokal pengguna.
  - Review independen (2 reviewer + 1 verifier): 0 blocker. Ada 4 catatan info; dua di antaranya menjadi H2 dan H6.
- **Hasil gabungan:** tree `ea74b96` sama dengan branch audit ditambah tepat 5 perubahan dari 2 commit `main`: docs/00 baru, plus link di README.md, CLAUDE.md, AGENTS.md, dan PROGRESS.md. Tidak ada file kode yang berbeda dari commit yang sudah diuji penuh. Gate, unittest, self-test, dan validate lulus pada hasil gabungan.
- **Kebijakan mesin lab berubah (keputusan pemilik, 2026-12-14).** PC Windows yang dipakai untuk audit read-only menjadi mesin lab karena tidak memuat data penting, dan tetap dipakai sebagai PC kerja. Rumusan lama "mesin lab khusus yang kosong, jangan di mesin utama" (CLAUDE.md, docs/09) dilonggarkan menjadi tiga syarat:
  - mesin lab tidak memuat data penting dan bukan PC produksi;
  - eksperimen boot/loader hanya pada disk lab khusus yang tidak memuat data penting;
  - disk OS utama diisolasi selama eksperimen, paling aman dengan dilepas secara fisik (docs/07 butir 7).
- **Dokumen yang disesuaikan bersama checkpoint ini:**
  - docs/09: kalimat pembuka dan §B mengikuti kebijakan di atas, menggantikan rumusan lama "bukan Mac utama"; ada butir baru tentang isolasi disk OS utama.
  - docs/09 §C: butir baru agar controller NVMe lab tampil sebagai NVMe standar, bukan lewat RAID/RST/VMD vendor.
  - docs/07 §Pra-syarat deployment: butir 7, isolasi disk OS utama selama eksperimen.
  - README.md (indeks), CLAUDE.md (urutan baca, aturan update, keselamatan), dan AGENTS.md (rujukan).
  - Entri "Fase 1" di bawah: item 1 di "Pekerjaan berikutnya" diberi status, dan daftar itu kini merujuk ke CHECKPOINT.md.
- **Pengamatan mesin lab:** pengamatan tanpa nilai disampaikan ke pemilik dan tidak dicatat di repo (docs/09 §A).
- **Verifikasi dokumen:** satu verifier independen memeriksa CHECKPOINT.md dan perubahan terkait. Ada 16 temuan dan semuanya diperbaiki. Contohnya: ID keputusan diganti menjadi K1–K6 agar tidak bentrok dengan ID temuan D1–D15 di docs/10; #4 dikerjakan pada SSD NVMe kedua yang kosong, yaitu controller yang nanti dimediasi, sehingga #5 boleh mendahului #4; dan ada tugas baru 3.12 (image instalasi lab) serta 5.8 (cara menjalankan loader tanpa mengubah boot variable).
- **Belum dilakukan:** semua tugas #3–#5 dan H1–H7. Tingkat bukti tetap L0/L1: tidak ada yang mem-boot, dan tidak ada mediasi.

## 2026-12-14 — Run elevated collector v0.2.1 oleh pemilik host

Sesudah perbaikan A-3, pemilik host mengulang kedua run elevated dengan collector v0.2.1 dari Windows PowerShell 5.1 64-bit "Run as Administrator". Di sesi yang sama ia lebih dulu menjalankan gate. Yang dilaporkan hanya baris status dan keluaran `summary`; agen tidak menjalankan run elevated. Rincian: [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §5. Tetap **L0/L1**; tidak ada boot, VMM, atau mediasi.

| Pemeriksaan | Hasil |
|---|---|
| Gate (pemilik host) | **PASS**, sha256(LF) `25453797…`; 125 perintah, 91 pemanggilan member, 2 blok C# |
| Elevated tanpa opt-in (`baseline.v021.elevated.json`) | 74 observasi: observed 49, unavailable 13, unsupported 12, error 0, absent 0; `collection_complete=true`; sha256 sumber sama dengan digest gate |
| Elevated + ketiga switch opt-in (`baseline.v021.optin.json`) | 74 observasi: observed 51, unavailable 14, unsupported 9, error 0, absent 0; `collection_complete=true`; sha256 sumber sama dengan digest gate. `rsmb_crosscheck` dan `tpm.ek.rsa_public` `observed`; `tpm.cert.metadata` `unavailable` |
| `summary` (pemilik host) / `baseline` (agen) | PASS / exit 0 "syntax-valid; scope and hardware success not evaluated", pada kedua file |
| Dibandingkan dengan run v0.2.0 yang setara (lewat keluaran `summary`, tanpa nilai) | pada kedua pasangan, 74 pasangan status/path **identik** dan note per path sama (selisih 0) |

Jadi perbaikan A-3 tidak mengubah hasil koleksi di host ini, sesuai harapan. Ketiga run v0.2.1 (non-elevated oleh agen, dua elevated oleh pemilik host) kini sudah ada. `case_id` dan digest evidence sengaja tidak dicantumkan.

Sekalian dikoreksi di `docs/10` §5: tertulis "ketiga blok C# opt-in", padahal hanya ada **dua** blok C# (`FirmwareTable`, `TpmPublic`); switch ketiga memakai cmdlet.

## 2026-12-14 — Collector v0.2.1: perbaikan A-3 + `#Requires`

Pemilik host memilih memperbaiki A-3 daripada membiarkannya sebagai batas yang diketahui. Perbaikan itu pasti mengubah digest collector, jadi perubahan collector yang sudah direncanakan digabung dalam satu revisi: **v0.2.0 `b90c2fa1…` → v0.2.1 `25453797…`**. Jalur koleksi tidak berubah. Rincian ada di [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §3.5, bagian "Perbaikan A-3". Tetap **L0/L1**; tidak ada boot, VMM, atau mediasi.

- **Collector:**
  - `$ErrorActionPreference = "Stop"` kini statement pertama, sebelum refusal LanguageMode. Sebelumnya, di ConstrainedLanguage refusal itu terlewati bila pemanggil memakai `-ErrorAction SilentlyContinue`/`Ignore`, atau bila preferensi `SilentlyContinue` diwarisi lewat `&`. Pada kasus warisan, pemanggil bahkan tidak menerima exception.
  - Baris baru `#Requires -Version 5.1 -PSEdition Desktop`: PowerShell 7 kini menolak skrip sebelum binding parameter, dengan pesan PowerShell sendiri. Guard pre-flight tetap ada sebagai lapis kedua.
  - Pesan penolakan PS 7 kini "PowerShell 7 was audited and is deliberately rejected (docs/10)".
- **Gate:**
  - aturan baru R0: collector wajib mendeklarasikan `#Requires -Version 5.1 -PSEdition Desktop`, tanpa klausa `#Requires` lain (allowlist atas properti `ScriptRequirements`);
  - R2 mengunci urutan pre-flight baru, dan melaporkan statement pertama yang menyimpang.
- **Review adversarial** (2 reviewer + 1 verifier, effort medium, ±2 menit):
  - reviewer kode tidak menemukan cacat; probenya mencakup bentuk A-3 lain dan varian `#Requires` di `pwsh`;
  - D-1 (info, dikonfirmasi): docs menyebut R0 mewajibkan *tepat* deklarasi itu, padahal klausa tambahan seperti `-RunAsAdministrator` lolos. Diperbaiki di **kode** (R0 kini menolak klausa lain), bukan dengan melemahkan kalimatnya.
- **Dikunci regresi:**
  - 6 mutan baru: `language-mode-before-eap`, `requires-dropped`, `requires-version-lowered`, `requires-edition-core`, `requires-run-as-administrator`, `requires-shellid`. Masing-masing ditolak dengan tepat satu pelanggaran, dari aturan sasarannya. `language-mode-before-eap` (urutan v0.2.0) masih lolos gate `1cfecad`. Selain itu 5 mutan disesuaikan ke urutan baru.
  - Unit collector:
    - `refuse-powershell7` kini mengharapkan penolakan `#Requires`, dan badan skrip tidak jalan;
    - `refuse-powershell7-engine-guard` menguji lapis kedua pada salinan tanpa `#Requires`;
    - 3 varian ConstrainedLanguage baru: `-ErrorAction SilentlyContinue`, `-ErrorAction Ignore`, dan preferensi warisan. Menurut probe, ketiganya gagal pada v0.2.0, jadi ketiganya *load-bearing*.
- **Belum diuji:** engine di bawah 5.1. Engine PowerShell 2.0 tidak bisa berjalan di host ini karena .NET 2.0/3.5 tidak terpasang.
- **Belum dilakukan:** pemilik host mengulang kedua run elevated (tanpa opt-in, dan dengan ketiga switch opt-in) memakai v0.2.1. *(Dilakukan kemudian; hasilnya identik per status/path. Lihat entri di atas.)*

**Verifikasi (Windows 10, Windows PowerShell 5.1, 2026-12-14):**

| Pemeriksaan | Hasil |
|---|---|
| Gate, perintah terdokumentasi | **PASS** pada v0.2.1 (`25453797…`): 125 perintah, 91 pemanggilan member, 2 blok C# |
| `tests/powershell/Test-ReadOnlyGate.ps1` | **PASS 188 cek / 180 mutan**, dari host PowerShell dan dari Git Bash |
| `tests/powershell/Test-CollectorUnits.ps1` | **PASS 100 cek**, dari host PowerShell dan dari Git Bash (`TERM=xterm-256color`) |
| 117 sampel negatif parse-only | semua ditolak (exit 2 = 111, exit 3 = 6), tanpa crash |
| unittest / `self-test` / `validate` | 75 OK / PASS_NEGATIVE_CONTROLS (11 kontrol) / PASS |
| Run non-elevated v0.2.1 (agen) | exit 0, 74 observasi: observed 48, unavailable 13, unsupported 12, error 1, absent 0; `collection_complete=true`. sha256 sumber sama dengan digest gate. Pasangan status/path identik dengan run v0.2.0 (dibandingkan lewat keluaran `summary`, tanpa nilai). `summary` dan `baseline` PASS. |

## 2026-12-14 — Pengerasan guard runtime-engine (PS7-05) + review adversarial

Perbaikan PS7-05 di commit `61f4e91` hanya mencari **teks** guard `$PSVersionTable` di collector. Self-check sesudah commit membuktikan itu lemah: terhadap gate `61f4e91`, **9 dari 10** mutan yang mematikan guard tetap PASS (exit 0). Contohnya guard yang hanya ada di komentar, di cabang mati, tanpa `throw`, atau dipindah ke sesudah query host. Gate kini memeriksa guard secara **struktural** (seksi 5), dan aturan itu lalu direview adversarial. **Collector tidak diubah**: sha256(LF) tetap `b90c2fa1…`, yang terikat ke evidence run pemilik host. Rincian: [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §3.5. Tetap **L0/L1**; tidak ada boot, VMM, atau mediasi.

- **Aturan gate sekarang:**
  - tepat satu `if (<kondisi terreview>) { throw <pesan> }` top-level (satu klausa, tanpa else/trap), dengan pesan yang hanya menggabungkan literal string;
  - sebelumnya **persis** urutan pre-flight terreview: refusal LanguageMode, pin `PSModulePath`, `Set-StrictMode -Version Latest`, `$ErrorActionPreference = "Stop"` *(sejak v0.2.1 `$ErrorActionPreference = "Stop"` menjadi yang pertama; lihat entri di atas)*;
  - tanpa blok `begin`/`process`/`dynamicparam`, dan binding parameter hanya menjalankan default CaseId terreview;
  - tidak ada parameter yang membayangi `$PSVersionTable`/`$ExecutionContext`, dan nama parameter ber-scope ditolak.
- **Review adversarial** (2 reviewer + 2 verifier, effort medium): 7 temuan, semuanya dikonfirmasi. Enam ditutup:
  - A-1: assignment `$ErrorActionPreference` di dalam pesan `throw` membuat Windows PowerShell 5.1 melewati `throw` itu.
  - A-2: `$ErrorActionPreference = "Stop"` boleh hilang atau dipindah, sehingga `-ErrorAction SilentlyContinue` dari pemanggil melewati guard.
  - A-4: nama parameter ber-scope lolos cek pembayangan.
  - B-1: dari Git Bash, `pwsh` mengeluarkan escape ANSI sehingga `refuse-powershell7` gagal palsu; kini `NO_COLOR=1` dan escape yang tersisa dibuang.
  - B-2/B-3: angka dan kalimat yang usang atau tidak akurat di docs.
- **Terbuka — A-3 (collector, low, sudah ada sebelumnya):** refusal LanguageMode berjalan sebelum `$ErrorActionPreference = "Stop"`, jadi bisa dilewati dengan `-ErrorAction SilentlyContinue` di ConstrainedLanguage. Di FullLanguage tidak berdampak. Perbaikannya mengubah collector (digest berubah), sehingga run evidence pemilik host perlu diulang. **Menunggu keputusan pemilik.** *(Kemudian diperbaiki di collector v0.2.1; lihat entri di atas.)*
- **Dikunci regresi:** 20 mutan guard (10 pengerasan + 10 dari review). Terhadap gate `61f4e91`, 9 dari 10 mutan review lolos. Di gate sekarang semuanya ditolak, umumnya dengan satu pelanggaran saja, yaitu aturan sasarannya.
- **Catatan:** pesan `throw` collector ("PowerShell 7 is not audited yet") sengaja tidak diubah agar digest tetap sah. Revisi collector berikutnya sebaiknya menambah `#Requires -Version 5.1 -PSEdition Desktop`. Ini terverifikasi: PS 7 menolak sebelum binding parameter, dan gate tetap PASS. *(Dikerjakan di v0.2.1; lihat entri di atas.)*

**Verifikasi (Windows 10, Windows PowerShell 5.1, 2026-12-14):**

| Pemeriksaan | Hasil |
|---|---|
| Gate, perintah terdokumentasi | **PASS** pada collector yang tidak berubah (`b90c2fa1…`) |
| `tests/powershell/Test-ReadOnlyGate.ps1` | **PASS 182 cek / 174 mutan**, dari host PowerShell dan dari Git Bash |
| `tests/powershell/Test-CollectorUnits.ps1` | **PASS 96 cek**, dari host PowerShell dan dari Git Bash (`TERM=xterm-256color`) |
| 117 sampel negatif parse-only | semua ditolak (exit 2 = 111, exit 3 = 6), tanpa crash |
| unittest / `self-test` / `validate` | 75 OK / PASS_NEGATIVE_CONTROLS (11 kontrol) / PASS |

## 2026-12-14 — Audit PowerShell 7: diaudit, ditolak secara sadar (keep rejecting)

`pwsh` (Core 7.6.6) dipasang pemilik host setelah audit 5.1, lalu **diaudit**: probe empiris langsung di kedua engine (bebas nilai) + workflow 2 auditor + 1 verifier adversarial. Verifier mengonfirmasi semua temuan, membantah nol. **Keputusan: tetap menolak PS 7** (bukan "belum diuji"). Rincian: [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §3.5. Tetap **L0/L1**; tidak ada boot, VMM, atau mediasi.

- **Kenapa ditolak, bukan didukung:** di PS 7 `CimCmdlets` ter-resolve native, jadi collector **tidak** inert dan akan query host (F2); modul CDXML `NetAdapter`/`TrustedPlatformModule` tidak ada di `$PSHOME\Modules` PS 7, dan melebarkan `PSModulePath` memicu WinPS Compatibility shim yang mematahkan proteksi module-shadowing (F1); bukti allowlist gate bersifat engine-scoped — `??` memetakan ke `BinaryExpressionAst` yang ada di allowlist bila diparse PS 7 (F5), jadi gate wajib jalan di 5.1.
- **Terverifikasi di host (bebas nilai):** gate di bawah `pwsh` → exit 1 "No verdict"; collector di bawah `pwsh` → ditolak pre-flight, **tidak ada file ditulis**.
- **Celah yang ditutup (PS7-05):** gate dulu tidak mengunci guard runtime-engine collector, jadi mutan yang menghapusnya tetap PASS. Gate kini mewajibkan guard `$PSVersionTable` (Desktop/5.1) ada **verbatim**. *(Cek teks ini kemudian terbukti lemah dan diganti aturan struktural; lihat entri di atas.)*
- **Dikunci regresi:** mutan `drop-engine-guard`, plus cek `refuse-powershell7-gate` (gate) dan `refuse-powershell7` (collector), keduanya di-skip bila `pwsh` tidak ada. Gate suite kini **162 cek / 154 mutan**; unit collector **96 cek**. Semua pemeriksaan hijau.
- Mengaktifkan PS 7 nanti butuh: strategi `PSModulePath` untuk modul CDXML tanpa compat shim, review ulang C# tertanam di bawah Roslyn, dan validasi ulang allowlist AST gate di bawah PS 7.

## 2026-12-14 — Catatan desain: runtime stack sasaran + driver ring 0 (verifier)

Atas permintaan pemilik, [`docs/02`](docs/02-architecture.md) ditambah bagian "Runtime stack sasaran (ring layering)": LapisID ring -1 memediasi command hardware mentah; Hyper-V/VBS berjalan **nested** di atasnya (syarat keras untuk host ber-VBS, dan bukan "mengganti arsitektur"); driver pendamping ring 0 dibatasi sebagai **verifier konsistensi yang fail-closed** — tidak menulis ulang atau meng-hook WMI/registry, karena itu melanggar batas keras anti-stealth / no-hook / satu sumber logis. Desain saja; diblokir hardware; tidak ada yang berjalan.

## 2026-12-14 — Run elevated collector oleh pemilik host (tanpa dan dengan opt-in)

Pemilik host menjalankan collector v0.2.0 dari Windows PowerShell 5.1 64-bit "Run as Administrator" (UAC), dengan perintah terdokumentasi dan tanpa switch opt-in. Yang dilaporkan hanya baris status dan keluaran `summary`, tanpa nilai. Agen tidak menjalankan run elevated. Rincian: [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §5. Tetap **L0/L1**; tidak ada boot, VMM, atau mediasi.

- Selesai normal: `collection_complete=true`, `elevated=true`, tanpa baris `Aborted sections` (exit code tidak tercantum di laporan).
- 74 observasi: **observed 49, unavailable 13, unsupported 12, error 0, absent 0**.
- sha256 sumber di evidence (`b90c2fa1…`) sama dengan digest gate.
- `summary`: PASS, `evidence_kind=host-collected`. `baseline` (dijalankan agen, keluaran tanpa nilai): "syntax-valid; scope and hardware success not evaluated".
- Satu-satunya perbedaan dengan run non-elevated: `wmi.tpm.properties` berubah dari `error` (AccessDenied) menjadi `observed`. Path `unavailable` dan `unsupported` sama persis.
- Evidence tetap privat di `lab-output/` dan tidak dibuka ke konteks AI.

Run kedua pemilik host menambah ketiga switch opt-in (elevated): 74 observasi — **observed 51, unavailable 14, unsupported 9, error 0, absent 0**. Tepat tiga jalur opt-in berpindah dari `unsupported`: `raw.smbios.rsmb_crosscheck` dan `tpm.ek.rsa_public` → `observed` (kedua blok C# berjalan di hardware nyata); `tpm.cert.metadata` → `unavailable` (host tanpa sertifikat EK). Rincian: [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §5.

PowerShell 7 kini sudah **diaudit dan sengaja ditolak** (keep rejecting) — lihat entri teratas (2026-12-14) dan [`docs/10`](docs/10-windows-runtime-audit-2026-12-14.md) §3.5.

## 2026-12-14 — Audit runtime Windows PowerShell 5.1: collector, gate, tooling Python

Roadmap #2 dikerjakan pada host Windows 10 x64 nyata, non-elevated: Windows PowerShell 5.1.19041 dan Python 3.14.3. Rincian lengkap, termasuk tabel temuan, ada di [`docs/10-windows-runtime-audit-2026-12-14.md`](docs/10-windows-runtime-audit-2026-12-14.md). Semua hasil di bawah adalah **L0/L1**; tidak ada boot, VMM, atau mediasi.

**Temuan.**
- Probe langsung menemukan 8 masalah (L1–L8). Yang terberat:
  - perintah gate yang didokumentasikan gagal di PS 5.1;
  - C# SMBIOS di collector tidak terkompilasi, sehingga **collector mati tanpa output**;
  - header SMBIOS 8 byte tidak dilewati;
  - `raw.smbios.table` tercatat ganda;
  - execution policy bawaan `Restricted` menolak semua perintah dokumentasi;
  - nama NCrypt EK salah.
- Workflow audit 4 dimensi (finder + verifier adversarial + completeness critic) menghasilkan 55 temuan bernomor. Semua terkonfirmasi kecuali D7, yang dibantah.
- Klaim lama "gate fail-closed, kompatibel PS 5.1/7" **tidak benar**: gate memakai denylist yang bisa diakali, dan PS 7 tidak pernah diuji. Koreksi dicatat di `docs/08`.

**Perbaikan.**
- **Collector v0.2.0**, hanya Windows PowerShell 5.1 Desktop:
  - SMBIOS mentah dari WMI `MSSmBios_RawSMBiosTables`, diparse di PowerShell sesuai DSP0134, sehingga run default tidak mengompilasi kode;
  - RSMB dan EK publik (`PCP_EKPUB`) hanya lewat switch opt-in;
  - `PSModulePath` dipin dan semua perintah ditulis lengkap dengan nama modul;
  - mode bahasa dicek paling awal (sejak v0.2.1 didahului `$ErrorActionPreference = "Stop"`, A-3); PowerShell 7, OS non-x64, dan proses PowerShell 32-bit ditolak;
  - setiap path tepat satu kali dengan status eksplisit; kegagalan hanya membatalkan seksinya;
  - pengaman `-OutputPath`: UNC ditolak, wajib `lab-output\` di dalam repo, `-Force` untuk menimpa;
  - provenance: `source_sha256_lf`, runtime, switch;
  - status VBS/hypervisor dicatat.
- **Gate** didesain ulang menjadi allowlist statis:
  - perintah lengkap dengan nama modul beserta parameter, dan query CIM (namespace/kelas/filter);
  - member, tipe, receiver, dan assignment yang dipin;
  - pin `PSModulePath`;
  - lexer C# dengan allowlist identifier, ditambah pin SHA-256 untuk setiap blok C# yang sudah direview;
  - allowlist jenis statement/ekspresi (41 tipe node AST) dan larangan pipeline;
  - menolak runtime selain PS 5.1 Desktop;
  - mencetak sha256 sumber.
- **Python** (tetap kompatibel 3.9):
  - reader JSON bersama yang menolak kunci duplikat dan UTF-16/32;
  - validasi status dan nilai kosong;
  - klasifikasi kejujuran ketat (`host-collected` hanya bila keempat syarat terpenuhi);
  - perintah baru `summary` yang tidak pernah mencetak nilai;
  - `baseline` FAIL untuk evidence host yang tidak lengkap;
  - MAC ketat (menerima format `PermanentAddress`);
  - EK dibandingkan lewat SPKI SHA-256;
  - `persistence` mewajibkan `case_id` berbeda dan waktu lebih lambat;
  - writer LF dan fixture deterministik.
- **Repo:**
  - `.gitattributes` (`*.sh` LF) dan `.vscode/` di-ignore;
  - aturan baru di `CLAUDE.md`/`AGENTS.md`: evidence host **tidak pernah** dibaca ke konteks AI;
  - perintah Windows memakai `powershell -NoProfile -ExecutionPolicy RemoteSigned` dan `python`.

**Review akhir.**
- Workflow review (3 reviewer dan 1 verifier, effort medium) menemukan 8 masalah. Semuanya terkonfirmasi dan sudah diperbaiki.
- Dua di antaranya berderajat tinggi, dan keduanya membuat gate tetap PASS:
  - objek yang di-pipe bisa mengisi `-ComputerName`/`-Namespace`/`-Filter` pada `Get-CimInstance` tanpa terlihat oleh pin;
  - `switch -File` bisa membaca path apa pun.
- Empat variasi C# yang hanya memakai identifier yang diizinkan juga lolos gate. Karena itu setiap blok C# kini dipin dengan SHA-256 teksnya.
- Putaran serangan kedua oleh dua agent AI dihentikan oleh pemeriksaan keamanan platform sebelum menjalankan gate, jadi tidak ada data. Jalur yang bisa mengubah variabel tanpa assignment biasa diperiksa lewat pembacaan kode, lalu empat mutan regresi ditambahkan.
- Rincian ada di `docs/10` §3.4.

**Verifikasi (Windows, 2026-12-14; angka terkini, sesudah collector v0.2.1).**

| Pemeriksaan | Hasil |
|---|---|
| Gate, perintah terdokumentasi | **PASS**: 125 perintah, 91 pemanggilan member, 2 blok C#; sha256(LF) collector v0.2.1 `25453797…` (sebelumnya v0.2.0 `b90c2fa1…`, juga PASS) |
| `tests/powershell/Test-ReadOnlyGate.ps1` (baru) | **PASS 188 cek**: 180 mutan ditolak dengan alasan yang ditargetkan (termasuk `drop-engine-guard`, 26 mutan guard runtime-engine dari pengerasan PS7-05, review-nya, dan perbaikan A-3 beserta review-nya, serta `refuse-powershell7-gate` dari audit PS 7) |
| 117 sampel negatif sintetis parse-only | semua ditolak (exit 2 = 111, exit 3 = 6), tanpa crash |
| `tests/powershell/Test-CollectorUnits.ps1` (baru) | **PASS 100 cek**, tanpa query host |
| `validate` | PASS |
| unittest | **75 OK** (sebelumnya 30), juga di bawah `-W error -X dev` |
| `self-test` | **11 kontrol** (sebelumnya 10) |

**Run terkontrol collector** (non-elevated, tanpa opt-in):
- Versi final: exit 0, 74 observasi: observed 48, unavailable 13, unsupported 12, error 1, absent 0.
- Run pertama sebelum review akhir memberi 73 observasi dan 11 `unsupported`. Selisihnya hanya baris `tpm.cert.metadata` yang baru.
- Satu-satunya `error` adalah `wmi.tpm.properties` (AccessDenied tanpa elevasi). `collection_complete=true`.
- `summary`/`baseline`: PASS, `evidence_kind=host-collected`.
- Perbandingan boolean tanpa nilai:
  - serial SMBIOS mentah = WMI;
  - UUID mentah = WMI **hanya** bila dibaca little-endian.
- Evidence tetap privat di `lab-output/` dan tidak pernah dibuka ke konteks AI.

**Belum diuji (tidak diklaim):**
- **PowerShell 7:** kemudian diaudit dan **sengaja ditolak** (lihat entri teratas, `docs/10` §3.5); collector dan gate menolaknya.
- **Run elevated** dan **ketiga switch opt-in:** kemudian dijalankan pemilik host (lihat entri di atas).
- **`test-native.sh`/`compile-check.sh` di Windows:** tanpa Clang; kode C tidak berubah.
- **`compare`/`persistence`:** path collector belum dipetakan ke binding profil, dan memang belum boleh dijalankan sebelum ada mediasi.
- **Aturan struktural baru di gate** (allowlist tipe node, larangan pipeline, pin SHA-256 C#) belum diserang secara independen; lihat `docs/10` §3.4.

**Masih terbuka:**
- ACL evidence (dokumentasi saja);
- stub CPUID MSVC;
- binding USB/NIC di comparator (`devices[0]`/`adapters[0]`).

Masih diblokir hardware (tidak dikerjakan, tidak diklaim): #3, #4, #5.

## 2026-12-14 — Ikhtisar visual (onboarding manusia)

Menambah [`docs/00-ikhtisar.md`](docs/00-ikhtisar.md): penjelasan ramah-pemula "apa yang dilakukan LapisID" dengan analogi resepsionis + 3 diagram Mermaid (dua lapisan, urutan boot, keputusan mediasi), tabel sebelum/sesudah, prinsip, dan batas ("bukan apa"). GitHub me-render Mermaid langsung. Di-link dari `README.md` (callout + indeks), `CLAUDE.md`, dan `AGENTS.md`. Hanya dokumentasi; tidak ada perubahan kode.

## 2026-12-14 — Publikasi GitHub + dokumentasi onboarding agen AI

Repo diinisialisasi sebagai Git dan dipublikasikan ke GitHub publik: <https://github.com/multi-moon-project/lapisid>.

- **Dokumentasi onboarding agen AI.** `CLAUDE.md` (dibaca otomatis Claude Code) + `AGENTS.md`: orientasi, batas keras (dari `PROJECT_BRIEF.md`), disiplin kerja (pelaporan jujur, sintetis-saja, fail-closed, selalu update dokumentasi), langkah read-only yang bisa dijalankan di Windows sekarang, dan daftar yang diblokir hardware. `README.md` menambah pointer ke keduanya.
- **Audit pra-publikasi** (workflow 4 dimensi + verifikasi adversarial). Secrets: bersih (hanya public key, diverifikasi). Personal/host-data: bersih (fixtures terbukti sintetis; tanpa email/IP/hostname nyata). Dual-use: layak dipublikasikan sebagai riset keamanan auditable (tidak ada kemampuan bypass/stealth yang diimplementasikan). Packaging: 3 temuan dokumentasi diperbaiki — `pwsh`→`powershell` pada langkah Windows (stock 5.1), href `docs/08…` yang 404 di PROGRESS, dan catatan dependency `cryptography` di CLAUDE.md.
- **Identitas commit:** email noreply GitHub agar alamat asli tidak masuk histori publik.

Verifikasi (macOS) tetap hijau setelah perubahan dokumentasi: unittest 30 OK; validate/self-test/test-native.sh/compile-check/gate PASS. Tidak ada perubahan kode sumber pada langkah ini.

## 2026-12-14 — Tindak lanjut: tutup celah test host + checklist kesiapan Windows

Menyelesaikan sisa pekerjaan yang bisa dikerjakan tanpa hardware sebelum pindah ke host Windows.

- **Celah test host ditutup (+2 unit test → 30).** `check_persistence` (stabilitas lintas-reboot) dan immutability `pair_same` sebelumnya tidak punya unit test. Ditambahkan di `tests/unit/test_differential.py`: `test_persistence_stable_then_detects_drift` (dua pembacaan active identik lolos; drift pada `wmi.system.uuid` gagal-tertutup) dan `test_functional_fields_must_not_change` (perubahan `storage.geometry`/`gpu.pci_functional_ids` ditolak). Keduanya meng-assert dua arah sehingga non-vacuous.
- **Checklist kesiapan lab (dokumen).** `docs/09-lab-readiness-checklist.md`: pre-flight Windows/lab yang menggabungkan prasyarat keselamatan ([07](docs/07-recovery.md)), pemilihan controller NVMe ([05](docs/05-storage-command-coverage.md)), langkah read-only yang bisa dijalankan sekarang (gate → collector → fingerprint baseline), dan pengingat acceptance gate + tingkat bukti. Jujur: observasi read-only adalah L0/L1, bukan bukti mediasi.

Verifikasi (macOS): unittest **30** OK; validate/self-test/test-native.sh/compile-check PASS; gate collector PASS. Dokumentasi diperbarui: `docs/09` (baru), `README.md` (indeks docs), `PROGRESS.md`.

Masih diblokir hardware (tidak dikerjakan, tidak diklaim): #3 host UEFI + signing + recovery + disk lab + backup; #4 pemilihan controller NVMe + command/response aktual; #5 boot/reboot/stability gate. Lihat `docs/09` untuk checklist saat pindah ke Windows.

## 2026-12-14 — Tindak lanjut: gate read-only collector + host-test CPUID

Melanjutkan "Pekerjaan berikutnya". Dua item yang bisa dikerjakan tanpa hardware diselesaikan; sisanya tetap menunggu host Windows/UEFI dan controller lab.

- **#2 (review collector read-only) → gate otomatis.** `tools/audit-collector-readonly.ps1`: parser AST PowerShell (kompatibel 5.1 dan 7) yang **fail-closed** — exit non-zero bila ada cmdlet/anggota/P-Invoke yang bukan read-only. Hasil: PASS pada collector; FAIL saat `Set-ItemProperty`/`Clear-Tpm`/`.Put()` disuntikkan ke salinan uji. Penulisan file `-OutputPath` dan P-Invoke (`GetSystemFirmwareTable`, NCrypt Open/Export/Free) dilaporkan sebagai informasi untuk review. **Audit runtime pada Windows PS 5.1/7 nyata tetap belum dilakukan.**
- **#5 (irisan yang bisa diuji) → CPUID policy diuji.** `cpuid_policy.c` sebelumnya tidak ikut dikompilasi di `test-native.sh`. Kini dikompilasi dan diuji: `lapisid_cpuid_policy_evaluate` fail-closed (`AUDIT_REQUIRED`), menolak argumen null, dan tidak menyalin input→output diam-diam.

Masih diblokir hardware (tidak dikerjakan, tidak diklaim): #3 host UEFI + signing + recovery + disk lab + backup; #4 pemilihan controller NVMe + dokumentasi command/response aktual; #5 boot/reboot/stability gate.

Verifikasi (macOS): `test-native.sh` PASS (termasuk test CPUID); gate collector PASS + non-vacuity terbukti; unittest 28 OK; validate/self-test/compile-check PASS. Dokumentasi diperbarui: `README.md`, `tools/baseline_collector/README.md`, `docs/06-test-plan.md`, `docs/08-audit-2026-12-14.md`.

## 2026-12-14 — Audit internal fondasi dan perbaikan bug

Audit dua lapis (independen menyeluruh + cross-check 16 agen: review + verifikasi adversarial) atas kode Fase 1. Hasil: PROGRESS akurat dan tidak melebih-lebihkan; ditemukan beberapa bug nyata pada kode, semuanya **diperbaiki dan dikunci regression test**. Rincian: [`docs/08-audit-2026-12-14.md`](docs/08-audit-2026-12-14.md).

Diperbaiki:

- **TPM** (`tpm_command_policy.c`, `docs/04`): label `TPM2_ReadPublic` dikoreksi `0x149`→`0x173` (0x149 sebenarnya `TPM_CC_PolicyNV`); ReadPublic kini masuk audited-set, PolicyNV fail-closed ke UNSUPPORTED.
- **Collector** (`Collect-LapisIdBaseline.ps1`): SMBIOS Type 2 serial offset `8`→`7` (offset 8 = Asset Tag); `Win32_Tpm` dibaca di namespace `root/cimv2/Security/MicrosoftTpm`.
- **Validator** (`lapisid_profiles.py` + schema): `re.fullmatch` (menutup celah trailing-newline), `controller_selector` di-anchor, `const` sadar-tipe, scan private-key meliputi semua varian PEM.
- **Differential** (`lapisid_diff.py`): gate sertifikat `internal-lab` menjadi exact-match issuer (field baru `tpm.certificate_issuer`); validasi MAC ketat hanya pada nilai active (baseline fisik universally-administered tidak lagi error).

Verifikasi ulang (macOS): validate PASS; unittest **28** OK (+2 regression); self-test 10 kontrol; test-native.sh PASS; compile-check PASS; collector parse bersih (PowerShell 7.7) dan tetap read-only; generator valid. Perbaikan collector (M2/L1) diverifikasi lewat parse statik, belum run di Windows.

## 2026-12-14 — Fase 1: fondasi (in progress)

### Tujuan

Membangun repository, kontrak profil, collector read-only, comparator fail-closed, negative controls sintetis, rancangan vertical slice, dan kerangka UEFI/VMM tanpa mengklaim pengujian hardware.

### File dan implementasi

- `README.md`, `PROJECT_BRIEF.md`, `.gitignore`, `docs/`: batas proyek, matriks identitas, arsitektur, test plan, recovery, dan coverage.
- `schemas/identity-profile.schema.json`, `tests/fixtures/`: schema profil dan data sepenuhnya sintetis.
- `tools/lapisid_profiles.py`: validasi schema dan semantic invariants profil.
- `tools/baseline_collector/`: collector PowerShell read-only Windows.
- `tools/lapisid_diff.py`, `tests/unit/`: baseline comparison, negative control checker, dan unit test.
- `src/boot/uefi_loader/`, `src/vmm/`: antarmuka early activation; belum menjadi loader bootable.

### Build dan pengujian — hasil aktual 2026-12-14

Host pengembangan macOS, Python 3.9.6 dan Clang tersedia; PowerShell/Windows/UEFI lab tidak tersedia.

- `python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json`: **PASS**, termasuk parse RSA-2048 public test material, UUID, locally administered unicast MAC dan semantic invariants.
- `python3 -m unittest discover -s tests/unit -v`: **PASS, 30 tests** (termasuk 2 regression audit + 2 test persistence/immutability 2026-12-14). Fixture publik sintetis tidak memuat private key atau hasil inventory host.
- `python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json`: **PASS_NEGATIVE_CONTROLS**, 10 kasus terdeteksi (UUID, SMBIOS, storage/derived storage, USB, EK/certificate, dan MAC).
- `sh tools/test-native.sh`: **PASS** pada UUID field-order, Type 1 string/length/termination/checksum helper, serta fail-closed TPM/NVMe/request gates. Ini tidak melakukan boot atau mengaktifkan hypervisor.
- `sh tools/compile-check.sh`: **PASS**, `-target x86_64-unknown-windows-msvc -ffreestanding -fsyntax-only -Wall -Wextra -Werror -Wconversion`. Tidak menghasilkan UEFI image atau binary deployment.
- Bug yang ditemukan dan diperbaiki selama test: nested schema-reference, algoritma derived fixture, pasangan hex setelah hyphen UUID, overwrite reserved field pada tail UUID Type 1, serta representasi transformed EK.

**Tidak diuji:** eksekusi/parsing collector pada Windows PowerShell 5.1/PowerShell 7, UEFI build/link, boot Windows, reboot, sleep/resume, EPT/NPT isolation, TPM/storage/USB/NIC/GPU mediation dan kompatibilitas aplikasi. Keberhasilan test di atas tidak dapat dipakai sebagai bukti hardware.

### Cakupan dan batas

- Controller untuk vertical slice pertama: **belum dipilih / hardware laboratorium belum tersedia**. Coverage NVMe masih template; tidak boleh ditandai tervalidasi.
- VMM, EPT/NPT, UEFI loader dan semua mediator: desain/kerangka, tidak tervalidasi hardware.
- Nilai repository bersifat sintetis. Collector mungkin memunculkan informasi perangkat nyata hanya di output lokal pengguna.

### Pekerjaan berikutnya

> Status terkini dan rincian tiap tahap ada di [`CHECKPOINT.md`](CHECKPOINT.md) (CP-1, 2026-12-14). Daftar di bawah dipertahankan sebagai rencana asli.

1. Selesaikan dan uji komponen fondasi serta perbaiki temuan unit test. **Status 2026-12-14: dinilai selesai untuk L0/L1 pada checkpoint CP-1** (`CHECKPOINT.md` §1).
2. Audit collector pada Windows PowerShell 5.1 dan PowerShell 7; review semua query tetap read-only. **Status 2026-12-14: selesai (L0/L1).** Windows PowerShell 5.1 (`docs/10`): non-elevated oleh agen, dua run elevated oleh pemilik host (tanpa opt-in 0 `error`, dan dengan ketiga switch opt-in). PowerShell 7 diaudit dan **sengaja ditolak** (`docs/10` §3.5).
3. Sediakan host UEFI development, tool-chain/signing, recovery USB, disk laboratorium kosong dan backup terverifikasi.
4. Pilih satu controller NVMe laboratorium, dokumentasikan revision serta command/response aktual sebelum menulis mediator.
5. Implementasikan UEFI loader minimal dengan CPUID read-through; boot/reboot/stability gate wajib lulus sebelum mediator.
