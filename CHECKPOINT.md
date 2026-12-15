# CHECKPOINT — tugas berikutnya dan laporan status

> Pasangan [`PROGRESS.md`](PROGRESS.md):
> - **PROGRESS.md** mencatat apa yang **sudah terjadi**: log bertanggal, entri terbaru di atas, berisi hasil aktual.
> - **CHECKPOINT.md** mencatat apa yang **dikerjakan berikutnya**: papan tugas, keputusan yang menunggu pemilik, dan laporan checkpoint terkini.
>
> Cara memperbarui keduanya ada di [§6](#6-integrasi-dengan-progressmd). Dokumen ini tidak membuktikan apa pun di hardware. Semua hasil sampai checkpoint ini adalah **L0/L1** ([06 — Test plan](docs/06-test-plan.md) §Tingkat bukti).

## Ringkas

- **Posisi sekarang:** roadmap #1 (fondasi) dan #2 (audit collector read-only di Windows) selesai di tingkat L0/L1. Loader UEFI, hypervisor, dan semua mediator masih kerangka inert: belum ada yang mem-boot atau memediasi identitas.
- **Berikutnya, berurutan:**
  1. #3 siapkan mesin lab.
  2. #4 pilih satu controller NVMe dan rekam faktanya secara read-only.
  3. #5 buat loader UEFI minimal dengan CPUID read-through yang lulus gate boot, reboot, dan stabilitas.

  #5 boleh dikerjakan sebelum #4 bila SSD NVMe kedua untuk #4 belum ada (§3, K1). Mediator apa pun baru boleh ditulis setelah #5 lulus.
- **Berikutnya untuk pemilik:** persiapan #3.1–#3.4 selesai (laporan pemilik, 2026-12-15). K2 disimpulkan dari catatan persetujuan pemilik: SSD utama dilepas secara fisik (konfirmasi eksplisit pemilik masih ditunggu). Langkah memasang SSD lab dan Windows lab (#3.5–#3.7) ada di [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt).
- **Bisa dikerjakan kapan saja:**
  - pre-flight host (#3.11);
  - perapihan opsional H6 dan H7.
- **Sudah diputuskan untuk #5** (#3.9, [docs/11](docs/11-uefi-toolchain-secure-boot.md)): Clang + `lld-link` dari LLVM 23.1.7, Secure Boot dua tahap (K3), header UEFI buatan sendiri (K7), dan UEFI shell ditunda setelah 3.4 selesai (3.13).
- **Mesin lab:** PC Windows 10 Pro yang dipakai untuk audit read-only (tanpa data penting), ditambah satu SSD NVMe M.2 lab yang sudah dibeli (K1). PC ini tetap dipakai sebagai PC kerja, jadi disk OS utamanya diisolasi selama eksperimen boot/loader (3.6, K2). Detail perangkatnya hanya dicatat di catatan lokal, bukan di repo ([docs/09](docs/09-lab-readiness-checklist.md) §A).

## 1. Laporan checkpoint CP-1 — 2026-12-14

| Butir | Isi |
|---|---|
| Basis | `main` @ `ea74b96` (merge branch `audit/windows-readonly-ps51`) |
| Tingkat bukti | L0/L1 saja. L2–L4 belum dimulai karena butuh hardware lab. |
| Roadmap selesai | #1 fondasi, sebatas tujuan di entri PROGRESS "Fase 1" (dinilai selesai pada checkpoint ini). Celah yang terbawa: stub MSVC `cpuid_policy.c` (#5.5, ditutup sesudah CP-1), test C native di Windows (#3.10, ditutup sesudah CP-1), dan lapisan binding (temuan docs/10 D4). #2 audit collector read-only Windows ([docs/10](docs/10-windows-runtime-audit-2026-12-14.md)). |
| Roadmap berikutnya | #3 → #4 → #5 (§2); #5 boleh mendahului #4 (K1) |

**Hasil aktual terakhir.** Sumbernya: [PROGRESS.md](PROGRESS.md) entri "Collector v0.2.1" dan "Run elevated collector v0.2.1", serta [docs/10](docs/10-windows-runtime-audit-2026-12-14.md) §5.

| Pemeriksaan | Hasil |
|---|---|
| Gate read-only pada collector v0.2.1 (`25453797…`) | PASS: 125 perintah, 91 pemanggilan member, 2 blok C# |
| Suite mutasi gate | 188 cek; 180 mutan ditolak |
| Unit collector (tanpa query host) | 100 cek |
| Korpus negatif (parse-only) | 117 file ditolak (exit 2 = 111, exit 3 = 6) |
| Python | unittest 75 OK; self-test 11 kontrol; validate PASS |
| Collector v0.2.1, non-elevated (agen) | observed 48 / unavailable 13 / unsupported 12 / error 1 / absent 0. Satu-satunya error: `wmi.tpm.properties`, yang butuh elevasi. |
| Collector v0.2.1, elevated (pemilik) | 49 / 13 / 12 / 0 / 0. Dengan 3 switch opt-in: 51 / 14 / 9 / 0 / 0. |
| v0.2.0 dibanding v0.2.1 | identik per status/path pada ketiga pasangan run |

**Publikasi repo (2026-12-14).** Sebelum branch audit di-push lalu digabung ke `main`, tiga pemeriksaan dijalankan:
- Test dijalankan ulang pada commit yang di-push: gate, suite gate (188/180), unit collector (100), unittest 75, self-test, dan validate. Semuanya hijau. Korpus negatif tidak dijalankan ulang. Hasilnya berasal dari commit `6488422`, dan sejak itu gate maupun collector tidak berubah. Pada hasil merge dijalankan gate, unittest, self-test, dan validate.
- Nilai identitas host dicocokkan, tanpa mencetak nilainya, dengan semua baris yang dipublikasikan. Ini mencakup commit perantara dan pesan commit. Hasilnya 0 kecocokan.
- Review independen tidak menemukan blocker.

`main` di GitHub ternyata sudah memuat 2 commit lain yang lebih awal (ikhtisar `docs/00`). Keduanya digabung lewat merge commit `ea74b96` tanpa membuang teks.

**Belum diuji dan celah yang diketahui** (rincian di [docs/10](docs/10-windows-runtime-audit-2026-12-14.md) §6):
- Test C native di Windows: ditutup sesudah CP-1 oleh #3.10. `compile-check.sh` dan `test-native.sh` PASS di Windows.
- Jalur proyeksi metadata sertifikat EK belum teruji dengan sertifikat nyata, karena host tidak punya sertifikat EK.
- Penolakan engine PowerShell di bawah 5.1 dirancang lewat `#Requires -Version 5.1`, tetapi belum diuji: PowerShell 2.0 tidak bisa dijalankan di host ini.
- Aturan struktural gate belum pernah diserang secara independen. Putaran serangan kedua tidak menghasilkan data.
- Gate hanya bukti statis. Asumsi read-only pada P/Invoke (`GetSystemFirmwareTable`, `NCrypt*`) tetap bergantung pada review manual.
- Pengaman jaringan collector tidak mendeteksi junction/symlink lokal yang menunjuk ke share. `Get-NetAdapter` tidak punya timeout.
- Lapisan binding dari path collector ke `binding_id` profil (temuan docs/10 D4) belum didesain. USB/NIC di comparator masih memakai perangkat pertama di profil.
- Build MSVC `cpuid_policy.c` diam-diam menjadi stub nol: ditutup sesudah CP-1 oleh #5.5. Build MSVC kini memakai `__cpuidex`, dan arsitektur lain mendapat status `UNSUPPORTED` eksplisit.
- Evidence `lab-output/` hanya dilindungi `.gitignore`, tanpa ACL. Mitigasinya baru berupa dokumentasi.

**Diblokir hardware:** #3, #4, #5. `compare`, `persistence`, dan build/boot UEFI belum boleh dijalankan (§5).

## 2. Papan tugas

- **Status:** `belum`, `berjalan`, `selesai` (hanya bila ada entri PROGRESS sebagai bukti), `diblokir`, `batal`.
- **Pelaksana:**
  - **pemilik**: hardware, BIOS/UEFI, persetujuan, perintah elevated;
  - **agen**: dokumen, kode, test, dan analisis tanpa nilai;
  - **keduanya**.

### #3 — Setup mesin lab (berikutnya)

Sumber: [docs/09](docs/09-lab-readiness-checklist.md) §A–§B, §D langkah 0; [docs/07](docs/07-recovery.md) §Pra-syarat deployment. Persiapan sebelum SSD dipasang (3.1–3.4) selesai pada 2026-12-15. Langkah pemilik yang sedang berjalan: [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt). Tugas 3.9–3.11 bisa dikerjakan kapan saja.

| ID | Tugas | Pelaksana | Selesai bila | Status |
|---|---|---|---|---|
| 3.1 | Persetujuan tertulis pemilik untuk perubahan boot chain lab | pemilik | ada catatan persetujuan (lokal) | selesai (PROGRESS 2026-12-15, "#3.1, #3.2, #3.3, #3.4 selesai"): catatan persetujuan pemilik tersimpan lokal (laporan pemilik) |
| 3.2 | Backup Windows/file penting dan kunci recovery BitLocker (terenkripsi, bila ada), disimpan di luar mesin | pemilik | restore sudah **diuji**, bukan hanya dibuat | selesai (PROGRESS 2026-12-15, "#3.1, #3.2, #3.3, #3.4 selesai"): backup dibuat dan uji restore berhasil (laporan pemilik) |
| 3.3 | Catat konfigurasi UEFI/Secure Boot, boot order, mode penyimpanan BIOS (RAID/AHCI/NVMe), vendor CPU (menentukan backend #5.3), dan build Windows | pemilik; agen bisa menyiapkan probe tanpa nilai | catatan lokal sensitif lengkap, tidak masuk repo | selesai (PROGRESS 2026-12-15, "#3.1, #3.2, #3.3, #3.4 selesai"): foto setelan BIOS tersimpan di HP pemilik (laporan pemilik); versi Windows, mode firmware, status Secure Boot dan VBS, serta vendor CPU dicatat agen di catatan lokal |
| 3.4 | USB installer Windows resmi untuk 3.7, sesuai versi K4. Media ini juga berisi alat perbaikan Windows, jadi sekaligus menjadi Windows recovery USB yang diminta [docs/07](docs/07-recovery.md) butir 4. Buat selagi disk utama masih terpasang, karena setelah disk utama diisolasi (3.6, K2) tidak ada Windows untuk membuatnya. Beri label dan simpan terpisah. Di Media Creation Tool, pilih pembuatan media untuk PC lain (*Create installation media … for another PC*), jangan *Upgrade this PC now*. Bila firmware menolak USB itu saat Secure Boot menyala, jangan mengubah setelan Secure Boot (K3 tahap 1 hanya berlaku saat yang terpasang hanya SSD lab); catat kejadiannya dan laporkan ([docs/11](docs/11-uefi-toolchain-secure-boot.md) §7.4). | pemilik | USB terbukti bisa boot di mesin lab | selesai (PROGRESS 2026-12-15, "#3.1, #3.2, #3.3, #3.4 selesai"): USB boot sampai layar Windows Setup di mesin lab (laporan pemilik) |
| 3.5 | Sediakan SSD lab (panduan §3) | pemilik | SSD terpasang dan terlihat di firmware | berjalan: SSD lab siap dipasang; langkahnya di [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt) langkah 1–2 |
| 3.6 | Isolasi disk OS utama selama eksperimen boot/loader (K2) | pemilik | saat eksperimen, hanya disk lab yang terlihat oleh firmware dan Windows | belum; K2: lepas fisik (disimpulkan dari catatan persetujuan, konfirmasi pemilik ditunggu), langkahnya di [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt) langkah 1 |
| 3.7 | Pasang Windows x64 bersih di SSD lab, dengan versi sesuai K4 dan hanya SSD lab yang terpasang; clone repo dan pasang Python; jalankan gate, collector (elevated, oleh pemilik), lalu `summary` | keduanya | baseline fisik instalasi lab ada di evidence lokal; status dilaporkan tanpa nilai | belum; langkahnya di [instruksi-kamu-sekarang.txt](instruksi-kamu-sekarang.txt) langkah 3–4 dan bagian UNTUK AGEN |
| 3.12 | Buat image/snapshot instalasi Windows lab yang bersih sesudah 3.7, disimpan di luar SSD lab ([docs/06](docs/06-test-plan.md) §Orang, perangkat, dan safety gate) | pemilik | restore image sudah **diuji**; dikerjakan sebelum eksperimen loader pertama | belum |
| 3.8 | Latih recovery dan rollback [docs/07](docs/07-recovery.md) di mesin lab: boot dari media recovery, pilih Windows Boot Manager asli, pastikan Windows pulih | pemilik | latihan berhasil dan dicatat (status saja) | belum |
| 3.13 | Media boot UEFI shell (removable), berlabel dan disimpan terpisah, untuk recovery dan untuk menjalankan loader (5.8) | keduanya: agen menyiapkan langkahnya, pemilik membuatnya | media terbukti bisa boot di mesin lab. Tidak wajib sebelum #5 selama 3.4 selesai (keputusan pemilik 2026-12-14) | belum; ditunda (keputusan pemilik 2026-12-14, [docs/11](docs/11-uefi-toolchain-secure-boot.md) §8): loader tahap pertama dijalankan sebagai `\EFI\BOOT\BOOTX64.EFI` lewat menu boot sekali pakai (5.8), dan recovery memakai USB 3.4. Penundaan berlaku sejak 3.4 selesai (2026-12-15). |
| 3.9 | Pilih toolchain UEFI dan strategi signing/Secure Boot (K3), lalu dokumentasikan di [BUILD.md](BUILD.md) | agen mengusulkan, pemilik memutuskan | BUILD.md memuat toolchain, versi, metadata build reprodusibel, dan keputusan signing | selesai (PROGRESS 2026-12-14, "#3.9 selesai"): pemilik menyetujui usulan [docs/11](docs/11-uefi-toolchain-secure-boot.md); toolchain, versi, opsi build, metadata reprodusibel, dan keputusan signing tercatat di [BUILD.md](BUILD.md) |
| 3.10 | Pasang LLVM/Clang di PC Windows audit/lab (K5), lalu jalankan `tools/test-native.sh` dan `tools/compile-check.sh` dari Git Bash | agen, setelah instalasi disetujui pemilik | keduanya PASS di Windows, atau kegagalannya tercatat | selesai (PROGRESS 2026-12-14, "#3.10 Clang di Windows"): `compile-check.sh` PASS dengan LLVM 23.1.7 dan Clang 16; `test-native.sh` PASS dengan Clang 16 dan GCC 13 (WinLibs, dipasang pemilik) |
| 3.11 | Pre-flight host: kebijakan logging PowerShell dan lokasi evidence privat | pemilik | keputusan tercatat (lokal) | belum |

### #4 — Satu controller NVMe, direkam secara read-only

Sumber: [docs/05](docs/05-storage-command-coverage.md) §Target slice pertama dan §Command coverage awal; [docs/09](docs/09-lab-readiness-checklist.md) §C; [docs/01](docs/01-requirements.md) STO-001; [docs/06](docs/06-test-plan.md) TST-STO-001.

- **Prasyarat:** #3 selesai, terutama 3.6–3.8; 3.13 hanya dibutuhkan untuk #5. SSD NVMe yang akan menjadi target mediator storage sudah terpasang, dengan namespace kosong milik lab (K1).
- **Controller target:** allowlist mediator terikat pada controller dan revisi firmware yang persis ([docs/05](docs/05-storage-command-coverage.md) §Kontrak mediator). Jadi #4 dikerjakan pada controller yang nanti dimediasi, bukan pada disk OS lab. Bila controller target berganti, 4.1–4.4 diulang untuk controller baru.
- **Aturan nilai:** nilai nyata tetap di evidence lokal, dan status di repo tetap `lab-unselected`.

| ID | Tugas | Pelaksana | Selesai bila | Status |
|---|---|---|---|---|
| 4.1 | Tetapkan **satu** controller NVMe lab. Pastikan controller tampil sebagai NVMe standar, bukan lewat driver RAID/RST/VMD vendor (jalur RAID: *Unsupported*). Mengubah mode penyimpanan BIOS termasuk perubahan konfigurasi RAID, jadi butuh persetujuan tertulis khusus pemilik ([docs/06](docs/06-test-plan.md) §Orang, perangkat, dan safety gate). | keduanya | controller dipilih; mode BIOS dan persetujuan perubahannya tercatat (lokal) | belum |
| 4.2 | Catat secara lokal: PCI segment/bus/device/function, hardware ID, revisi firmware, model, attachment, boot path, dan versi driver stack | pemilik; agen menyiapkan probe tanpa nilai | butir [docs/09](docs/09-lab-readiness-checklist.md) §C terisi di evidence lokal, kecuali mekanika admin queue dan DMA (4.5) | belum |
| 4.3 | *(Usulan, belum tertulis di docs/05.)* Jalur Identify read-only yang diaudit dan opt-in untuk collector: Identify Controller (CNS 01h) dan Identify Namespace (CNS 00h). Respons 4096 byte disimpan hanya di evidence lokal. | agen; dijalankan elevated oleh pemilik | gate dan regression test lulus; tidak ada perintah tulis; laporan tanpa nilai | belum |
| 4.4 | Isi tabel coverage [docs/05](docs/05-storage-command-coverage.md) untuk controller itu: status, field, dan offset dari spesifikasi NVMe, tanpa nilai | agen | tabel disetujui pemilik; tidak ada status `observed` tanpa trace nyata | belum |
| 4.5 | Rekam mekanika admin queue (doorbell, CID, korelasi completion queue) dan DMA PRP/SGL | keduanya | butuh pengamatan dari hypervisor, jadi baru bisa setelah #5 (L2) | diblokir |

### #5 — Loader UEFI minimal dengan CPUID read-through

Sumber: [docs/01](docs/01-requirements.md) BOOT-001–004 dan CPU-001; [docs/06](docs/06-test-plan.md) TST-BOOT-001, TST-CPU-001, TST-MEM-001; [docs/07](docs/07-recovery.md); [docs/02](docs/02-architecture.md) §Runtime stack sasaran.

- **Prasyarat:** #3 selesai, dan recovery sudah dilatih (3.8).

| ID | Tugas | Pelaksana | Selesai bila | Status |
|---|---|---|---|---|
| 5.1 | Pipeline build UEFI sesuai pilihan 3.9: image EFI, metadata build reprodusibel, signing sesuai K3 | agen | build tercatat dan bisa diulang | belum |
| 5.8 | Cara menjalankan loader di mesin lab: mulai dari media removable atau UEFI shell (3.13), tanpa mengubah boot variable firmware. Bila entry boot baru diperlukan, snapshot variable dulu, lalu ubah hanya setelah administrator (pemilik) menyetujui variable/file target ([docs/07](docs/07-recovery.md) §Rollback desain langkah 3). Repo tidak menjalankan `bcdedit` atau `efibootmgr`. | keduanya | metode tercatat di BUILD.md atau docs/07 dan disetujui pemilik sebelum boot pertama lewat loader (5.2) | belum |
| 5.9 | `efi_main` mengembalikan `EFI_STATUS` error yang valid (high bit set) untuk setiap kegagalan, dan tidak pernah sukses atau warning selama belum ada handoff ([docs/08](docs/08-audit-2026-12-14.md) §Ditolak saat verifikasi). Dipecah dari 5.2; tanpa boot. | agen | test memetakan setiap status ke nilai EFI yang dipin dan menolak sukses maupun warning; mutan pemetaan tertangkap | selesai (PROGRESS 2026-12-14, "#5.5 dan #5.9") |
| 5.2 | Handoff ke Windows Boot Manager. Status error UEFI yang valid sudah dikerjakan di 5.9; status sukses baru boleh dikembalikan setelah handoff ini ada. *(Usulan tahap antara: tanpa hypervisor dulu.)* | keduanya: agen menulis kode, pemilik menjalankan boot di mesin lab | Windows lab boot lewat loader | belum |
| 5.3 | Backend virtualisasi sesuai CPU mesin lab: VMX (Intel SDM) atau SVM (AMD APM Vol. 2). Mencakup semua logical processor dan peta memori EPT/NPT. Tanpa mediasi apa pun. | keduanya: agen menulis kode, pemilik menjalankan boot di mesin lab | Windows lab boot di atas hypervisor | belum |
| 5.4 | CPUID read-through di semua logical processor. Kelak hanya brand string yang boleh dimediasi. | keduanya: agen menulis kode, pemilik menjalankan boot di mesin lab | TST-CPU-001: family/model/stepping, topologi, cache, xstate, dan flag fitur tidak berubah | belum |
| 5.5 | `cpuid_policy.c`: build MSVC tidak boleh diam-diam menjadi stub nol (fail-closed) | agen | test menangkap stub di build MSVC; build Clang (macOS, atau Windows setelah 3.10) tetap lulus | selesai (PROGRESS 2026-12-14, "#5.5 dan #5.9"): stub nol di cabang MSVC tertangkap `tools/test-native-msvc-target.sh` (Clang dengan target MSVC, bukan cl.exe); `test-native.sh` dengan Clang 16 dan GCC 13 tetap PASS. Build macOS belum dijalankan ulang. |
| 5.6 | Gate: boot, reboot berulang, stabilitas, shutdown normal, sleep/resume bila didukung, recovery terverifikasi | keduanya | TST-BOOT-001, TST-MEM-001, TST-CPU-001, dan BOOT-001–004 lulus dengan catatan hasil lengkap ([docs/06](docs/06-test-plan.md) §Matriks hasil dan rilis). Untuk BOOT-004, ini termasuk fault injection kegagalan aktivasi yang berakhir pada state fail-closed terdokumentasi, serta latihan recovery. Tingkat bukti menjadi **L2**. | belum |
| 5.7 | Hyper-V/VBS nested, wajib untuk host ber-VBS ([docs/02](docs/02-architecture.md)) | keduanya | dirancang dan diuji sebelum ada klaim untuk host ber-VBS (K4) | belum |

### Setelah #5 — garis besar (belum dinomori di roadmap)

Mediator baru boleh ditulis setelah gate #5 lulus. Urutan dan cakupannya diputuskan di checkpoint berikutnya.
- **Slice storage NVMe** untuk controller #4. Mengikuti kontrak 6 syarat di [docs/05](docs/05-storage-command-coverage.md) §Kontrak mediator. Uji dilakukan pada namespace kosong milik lab (K1).
- **Slice SMBIOS**: Type 0–4, satu sumber UUID, endianness konsisten ([docs/02](docs/02-architecture.md) §Vertical slice SMBIOS).
- **TPM**: header TCG berlisensi, trace transport read-only, lalu parser ([docs/04](docs/04-tpm-command-coverage.md)). Tidak pernah memakai TPM2_Clear.
- **USB, NIC/MAC, dan nama display GPU** ([docs/03](docs/03-identity-matrix.md)):
  - MAC logis memakai alamat locally administered;
  - PCI ID tidak diubah.
- **Runtime**: profile store yang terautentikasi dan isolasi memori EPT/NPT ([docs/02](docs/02-architecture.md)).
- **Driver verifier ring 0**: hanya baca dan verifikasi, fail-closed, tanpa menulis ulang dan tanpa hook ([docs/02](docs/02-architecture.md) §Runtime stack sasaran).
- **Pengujian lanjutan**: lapisan binding path (temuan docs/10 D4), lalu `compare`/`persistence` untuk L3, kemudian matriks kompatibilitas untuk L4.

### H — Perapihan tanpa hardware (bisa kapan saja)

| ID | Tugas | Pelaksana | Status |
|---|---|---|---|
| H1 | Diagram [docs/00](docs/00-ikhtisar.md): tampilkan Hyper-V/VBS nested dan driver verifier ring 0 (dari [docs/02](docs/02-architecture.md) §Runtime stack sasaran) | agen | selesai (PROGRESS 2026-12-14, "#H1, #H2, #H5") |
| H2 | Samakan deskripsi keluaran `summary` di CLAUDE.md, AGENTS.md, README.md, dan README collector dengan README differential checker. Keluarannya tanpa nilai hardware, tetapi mencetak `case_id` acak per run, yang tidak boleh di-commit. | agen | selesai (PROGRESS 2026-12-14, "#H1, #H2, #H5") |
| H3 | Hapus branch `audit/windows-readonly-ps51`, yang isinya sudah tercakup di `main` | pemilik memutuskan | selesai (PROGRESS 2026-12-14, "#H3, #H4") |
| H4 | [PROJECT_BRIEF.md](PROJECT_BRIEF.md) merujuk `../01.md`, yang ada di luar repo | pemilik memutuskan | selesai (PROGRESS 2026-12-14, "#H3, #H4") |
| H5 | [docs/10](docs/10-windows-runtime-audit-2026-12-14.md) §5: judul baris "116 sampel negatif lama" berbeda dengan 117 file yang ada sekarang | agen | selesai (PROGRESS 2026-12-14, "#H1, #H2, #H5") |
| H6 | *(Opsional)* Perhalus kalimat tentang putaran serangan kedua yang dihentikan pemeriksaan keamanan platform ([docs/10](docs/10-windows-runtime-audit-2026-12-14.md) §3.4, PROGRESS) | agen | belum |
| H7 | *(Opsional)* Uji API Python 3.9 dengan interpreter 3.9. Sekarang baru grammar-nya yang diperiksa. | agen | belum |
| H8 | Perbaikan kode C dari sapuan review #5.5/#5.9: SMBIOS Type 1 (UUID sentinel, handle cadangan, Wake-up Type, tidak menulis saat gagal), status `lapisid_checksum8`, prototipe dan `-Wmissing-prototypes`, pengaman cabang MSVC | agen | selesai (PROGRESS 2026-12-14, "#H8") |

## 3. Panduan memilih SSD lab (#3.5)

Dasar dari repo:
- Slice storage pertama adalah **satu controller NVMe** ([docs/05](docs/05-storage-command-coverage.md) §Target slice pertama).
- SATA, SCSI, dan bridge USB masih *design only*.
- Jalur RAID vendor berstatus *Unsupported*.

Butir bertanda *(saran)* adalah inferensi, bukan aturan repo.

- **NVMe M.2 (PCIe).** SSD untuk controller #4 harus NVMe; SATA dan SSD eksternal USB tidak cocok untuk slice #4. Disk OS lab sebaiknya juga NVMe, kecuali slot M.2-nya kurang (lihat butir Slot).
- **Slot.** Pastikan motherboard punya slot M.2 NVMe yang bisa dipakai untuk SSD lab. Untuk dua SSD lab (K1), dibutuhkan dua slot yang bisa dipakai bersamaan saat disk utama dilepas. Bila hanya ada satu slot M.2, disk OS lab boleh SSD SATA, karena syarat NVMe hanya berlaku untuk controller #4. Cek manualnya, karena sebagian slot berbagi jalur dengan port SATA. *(saran)*
- **Mode penyimpanan BIOS.** Controller #4 harus tampil di Windows sebagai controller NVMe standar, bukan lewat driver RAID/RST/VMD vendor ([docs/09](docs/09-lab-readiness-checklist.md) §C). Pasang Windows lab dengan mode yang sama sejak awal, supaya tidak perlu dipasang ulang. *(saran)* Panduan berikut berlaku untuk mesin mana pun; setelan BIOS mesin lab sendiri hanya dicatat di catatan lokal (3.3). Bila BIOS sebuah mesin memakai mode RAID untuk NVMe, mengubahnya bisa membuat Windows di disk utama gagal boot. Mengubah mode itu juga termasuk perubahan konfigurasi RAID, yang butuh persetujuan tertulis khusus pemilik ([docs/06](docs/06-test-plan.md) §Orang, perangkat, dan safety gate). Langkah amannya: *(saran, kecuali persetujuan di langkah 2)*
  1. Catat setelan awal (3.3).
  2. Minta dan catat persetujuan tertulis khusus untuk perubahan itu.
  3. Ubah hanya saat disk utama sudah dilepas (3.6), dan hanya setelah backup disk utama terbukti bisa di-restore (3.2).
  4. Kembalikan setelan itu sebelum memakai disk utama lagi.

  Di utilitas RAID firmware atau vendor, jangan pernah meng-*initialize* disk atau membuat/menghapus array. Di Windows Setup, jangan menghapus atau memformat partisi disk lain. Tindakan seperti itulah yang menghapus data dan metadata RAID, bukan sakelar modenya. Mengembalikan mode kemungkinan besar memulihkan boot disk utama, tetapi sumber resmi tidak memastikannya. Karena itu langkah 3 mensyaratkan backup yang sudah diuji.
- **DRAM.** Untuk SSD controller #4, utamakan SSD dengan DRAM sendiri. SSD tanpa DRAM biasanya memakai Host Memory Buffer (HMB), yang menambah perintah admin (Set Features) yang harus diaudit sebelum mediator ditulis. *(saran)*
- **Kapasitas.** Minimum Microsoft adalah 32 GB untuk Windows 10 x64 dan 64 GB untuk [Windows 11](https://www.microsoft.com/en-us/windows/windows-11-specifications), ditambah ruang untuk update, Python, dan repo. Disk OS lab berkapasitas 128 GB ke atas sudah cukup. SSD controller #4 boleh lebih kecil, karena namespace-nya dibiarkan kosong. Keduanya tidak boleh berisi data penting. *(saran, kecuali angka minimum)*
- **Satu atau dua SSD.** Satu SSD NVMe cukup untuk #3 dan #5, sebagai disk OS lab. #4 butuh SSD NVMe **kedua** yang kosong, karena:
  - controller #4 harus controller yang nanti dimediasi, sebab allowlist mediator terikat pada controller dan revisi firmware yang persis ([docs/05](docs/05-storage-command-coverage.md) §Kontrak mediator);
  - target mediator butuh namespace **kosong** milik lab ([docs/09](docs/09-lab-readiness-checklist.md) §C), dan disk OS lab tidak memenuhi syarat itu;
  - SSD consumer umumnya hanya mendukung satu namespace, jadi satu SSD tidak bisa dibagi menjadi disk OS lab dan target kosong.

  #5 tidak bergantung pada #4, jadi bisa dikerjakan lebih dulu sambil menunggu SSD kedua (K1).

## 4. Keputusan yang menunggu pemilik

| ID | Keputusan | Pilihan dan saran | Dibutuhkan untuk |
|---|---|---|---|
| K1 | Peran SSD baru | **Diputuskan pemilik (2026-12-14): satu SSD dulu.** SSD NVMe M.2 yang sudah dibeli menjadi disk OS lab untuk #3 dan #5. SSD NVMe kedua yang kosong dibeli sebelum #4. Pilihan lain yang tidak diambil: dua SSD sekaligus. | 3.5, 4.1 |
| K2 | Cara mengisolasi disk OS utama | **Disimpulkan (2026-12-15): lepas secara fisik.** SSD utama (M.2) dicabut selama eksperimen boot/loader. Dasarnya butir 2 templat catatan persetujuan pemilik (3.1): "Selama eksperimen, SSD utama dicabut dari PC". Agen tidak membuka catatan itu, jadi konfirmasi eksplisit pemilik masih ditunggu. Pilihan lain yang tidak diambil: menonaktifkan slot di BIOS, yang hanya boleh dengan persetujuan tertulis dan tercatat. Mengandalkan boot order saja tidak cukup. | 3.6 |
| K3 | Strategi Secure Boot dan signing untuk loader lab | **Diputuskan pemilik (2026-12-14), sesuai usulan [docs/11](docs/11-uefi-toolchain-secure-boot.md) §7:** **tahap 1**, Secure Boot dimatikan sementara oleh pemilik secara manual, dengan persetujuan tertulis per sesi, hanya selama sesi lab dengan SSD lab; PK, KEK, db, dan dbx tidak disentuh. **Tahap 2**, sertifikat lab sendiri ditambahkan ke db lewat menu firmware; PK, KEK, dan semua entri Microsoft tetap. Tidak disarankan: mengganti PK/KEK, shim + MOK, atau tanda tangan Microsoft. Riset tidak menemukan mode test-signing di model Secure Boot UEFI (temuan negatif); opsi `testsigning` BCD adalah kebijakan Windows yang berlaku setelah firmware memverifikasi boot manager, jadi driver ring 0 nanti butuh keputusan terpisah ([docs/11](docs/11-uefi-toolchain-secure-boot.md) §7.3). Tidak pernah otomatis ([docs/07](docs/07-recovery.md) butir 5). | 3.9, 5.1 |
| K4 | Versi Windows dan VBS pada instalasi lab | **Diputuskan pemilik (2026-12-14): Windows 10 22H2** untuk instalasi lab (3.7). Rencana tetap: uji #5 dulu tanpa VBS, lalu nested VBS sebagai tahap terpisah sebelum ada klaim untuk host ber-VBS. Windows 10 22H2 mematikan VBS/HVCI secara bawaan pada instalasi bersih; sebelum eksperimen #5 pertama, status VBS tetap dicek dan dicatat, bukan diasumsikan. Dukungannya berakhir 14 Oktober 2025; sesudah itu update keamanan hanya lewat program ESU, yang untuk konsumen berlaku sampai 12 Oktober 2027 dan perlu didaftarkan ([Microsoft](https://www.microsoft.com/en-us/windows/extended-security-updates)). Pilihan lain yang tidak diambil: **Windows 11**, yang masih didukung, tetapi pada instalasi bersih menyalakan memory integrity (HVCI, dan karena itu VBS) secara bawaan bila hardware memenuhi syarat ([Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/oem-hvci-enablement)). Mematikan VBS hanya boleh sebagai konfigurasi tahap pertama di instalasi lab, bukan cara untuk mendukung host ber-VBS ([docs/02](docs/02-architecture.md)). | 3.4, 3.7, 5.6, 5.7 |
| K5 | Izin memasang software build di PC Windows audit/lab | **C toolchain diputuskan pemilik (2026-12-14):** LLVM/Clang resmi dipasang agen, dan C runtime MinGW-w64 (WinLibs, lewat installer InstallC) dipasang pemilik (3.10). Toolchain UEFI (3.9) diputuskan pemilik (2026-12-14): LLVM 23.1.7 yang sudah terpasang, tanpa instalasi baru ([docs/11](docs/11-uefi-toolchain-secure-boot.md)). Izin baru dibutuhkan nanti untuk alat tanda tangan tahap 2 K3 (Windows SDK `signtool` atau `osslsigncode`) dan untuk EDK2 BaseTools bila UEFI shell dibangun sendiri (3.13). | 3.9, 3.10, 3.13 |
| K6 | Perapihan repo | **Diputuskan pemilik (2026-12-14):** branch `audit/windows-readonly-ps51` dihapus dari GitHub, karena isinya sudah tercakup di `main` (H3). Rujukan `../01.md` di PROJECT_BRIEF.md diganti dengan catatan bahwa dokumen sumber asli disimpan di luar repo, dan ringkasan di PROJECT_BRIEF.md adalah versi yang mengikat (H4). | H3, H4 |
| K7 | Lisensi proyek dan header UEFI pihak ketiga | **Diputuskan pemilik (2026-12-14):** tahap pertama memakai definisi UEFI buatan sendiri yang dicocokkan dengan spesifikasi UEFI 2.11 ([docs/11](docs/11-uefi-toolchain-secure-boot.md) §5), jadi belum perlu keputusan lisensi. Repo belum punya file LICENSE. Bila nanti header EDK2 `MdePkg` (BSD-2-Clause-Patent) mau disalin ke repo, pilih lisensi proyek lebih dulu dan simpan file pihak ketiga beserta lisensinya secara terpisah. | 5.1 |

## 5. Yang tidak boleh dilakukan sekarang

- Eksperimen loader atau boot sebelum #3 selesai, atau pada disk OS utama kapan pun ([docs/07](docs/07-recovery.md); [CLAUDE.md](CLAUDE.md) §Keselamatan).
- Menjalankan `lapisid_diff.py compare` dan `persistence` sebelum ada mediasi nyata. Pada evidence mentah, hasilnya selalu FAIL tertutup dan tidak bermakna.
- Menulis mediator apa pun sebelum gate #5 lulus, atau menandai status `observed` tanpa trace nyata ([docs/05](docs/05-storage-command-coverage.md)).
- Memakai Clear TPM, atau mengubah NVRAM, EEPROM, endorsement seed, atau konfigurasi RAID, sebagai pemulihan otomatis ([docs/07](docs/07-recovery.md) butir 6).
- Membuka evidence `lab-output/` di asisten AI, atau memasukkan nilai perangkat ke repo, termasuk ke dokumen ini.
- Menambah kemampuan stealth atau evasi, atau memakai KVM/QEMU/Hyper-V/VMware/VirtualBox/swtpm sebagai pengganti arsitektur ([PROJECT_BRIEF.md](PROJECT_BRIEF.md)).

## 6. Integrasi dengan PROGRESS.md

1. **Satu ID per tugas.** Saat memulai atau menyelesaikan tugas:
   - ubah kolom Status di §2;
   - tulis entri baru di **atas** PROGRESS.md dengan ID tugas di judulnya, misalnya `## 2026-12-16 — #3.10 Clang di Windows: test-native PASS`. Isinya hasil aktual, bukan klaim.
2. **Status `selesai` butuh bukti.** Status itu hanya boleh dipakai bila ada entri PROGRESS yang mencatat hasilnya. Tulis rujukan entri tersebut di kolom Status, misalnya `selesai (PROGRESS 2026-12-16)`.
3. **Tugas baru** masuk papan dengan ID berikutnya di bagiannya, misalnya 3.14 atau H8. Baris boleh diletakkan sesuai urutan kerja, seperti 3.12 sesudah 3.7, 3.13 sesudah 3.8, dan 5.8 sesudah 5.1. ID tidak dipakai ulang. Tugas yang batal ditandai `batal` beserta alasannya.
4. **Checkpoint baru (CP-2, dan seterusnya)** dibuat saat satu tahap roadmap selesai atau rencana berubah:
   - pindahkan ringkasan laporan lama ke §7;
   - tulis laporan baru di §1;
   - tambahkan entri PROGRESS "Checkpoint CP-n".
5. **Tanpa nilai perangkat.** Kedua file ini publik. Detail mesin lab (vendor CPU, setelan BIOS, model SSD, serial) hanya dicatat di catatan lokal ([docs/09](docs/09-lab-readiness-checklist.md) §A).

## 7. Riwayat checkpoint

| CP | Tanggal | Basis | Ringkasan |
|---|---|---|---|
| CP-1 | 2026-12-14 | `main` @ `ea74b96` | #1 dan #2 selesai (L0/L1); berikutnya #3, setup lab. Entri PROGRESS: "Checkpoint CP-1". |
