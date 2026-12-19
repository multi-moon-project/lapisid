# Reference bundle dan latency gates

Dokumen ini melengkapi `docs/02-architecture.md` dan `docs/15-analisis-deteksi-ring-minus-1.md`. Coverage di sini adalah tooling host-side dan policy deterministik; tidak ada image hypervisor atau pengukuran guest aktif di dalamnya.

## 1. Format reference bundle

`schemas/cpu-reference.schema.json` menetapkan format v2 secara struktural melalui envelope dengan `schema_version: 2` (sejak 2026-12-17).

| Bagian | Isi |
|---|---|
| `model` | `profile_id`, label sensitivitas, 12 byte vendor literal, signature CPUID, microcode revision, backend `vmx`/`svm`, dan SHA-256 firmware |
| `capture.leaf0/leaf1` | Empat register `uint32` dari capture yang dipasangkan dengan model |
| `interface_responses` | Tepat 256 entri: leaf `0x40000000 + index` secara terurut, subleaf nol, dan satu hasil register lengkap per leaf |
| `topology` | `logical_processor_count`, yaitu jumlah LP yang dijalankan platform referensi (1..4096), dan `address_leaf_ecx`, yaitu CPUID Fn8000_0008_ECX yang dilaporkan setiap LP referensi (`uint32`) |
| `authentication` | `HMAC-SHA256`, `key_id`, dan MAC 32 byte lowercase hex |

**Topologi (v2).** Gate SVM membandingkan jumlah LP yang di-capture dan Fn8000_0008_ECX-nya dengan `topology` (`docs/18` §12). Tool menolak jumlah LP di luar 1..4096 dan ECX yang bukan `uint32`, untuk setiap backend. Untuk backend `svm`, tool juga menolak topologi yang tidak akan pernah diterima gate bersama `capture.leaf1` payload yang sama (AMD64 APM Vol. 3 Table E-5, E.4.7, E.5.2):

- dengan HTT (Fn0000_0001_EDX[28]) set, NC (ECX[7:0]) harus paling sedikit 1, dan NC+1 harus sama dengan LogicalProcessorCount (Fn0000_0001_EBX[23:16]);
- dengan HTT clear, NC harus 0;
- 2^ApicIdSize (ECX[15:12]) harus paling sedikit NC+1, sehingga ApicIdSize 0 hanya untuk satu LP per package;
- jumlah LP harus berupa package utuh, yaitu kelipatan NC+1.

Bit ECX lain tidak ditafsirkan tool, tetapi ikut dibandingkan gate. Untuk `vmx`, ECX tidak ditafsirkan. Tool tidak mengikat backend ke vendor; gate SVM menolak vendor selain AMD.

**Tanpa downgrade.** Bundle v1 ditolak karena v1 tidak menandatangani topologi. Pesan penolakannya menunjuk ke `migrate-v1` (§2). Payload tanpa `topology` tidak dapat ditandatangani. Domain HMAC ikut berganti (di bawah), sehingga MAC v1 tidak pernah berlaku untuk bundle v2.

Model menyimpan vendor bytes dalam urutan literal yang sama dengan ekspansi register CPUID `EBX, EDX, ECX`. Signature model harus sama dengan `leaf1.eax`. `leaf1.ecx[31]` harus nol sebagai indikasi capture referensi tanpa hypervisor. Flag tersebut bukan pembuktian independen mengenai rantai boot atau provenance; pengambilan data tetap memerlukan prosedur lab yang terkontrol.

**Firmware digest (`firmware_sha256`, sejak 2026-12-17).** Untuk referensi `host-private` yang dibuat `tools/lapisid_lab_reference.py` (§3), nilainya adalah SHA-256 atas `b"LAPISID-FIRMWARE-SMBIOS0-V1\x00"` yang diikuti tiga string struktur SMBIOS type 0: Vendor (offset 04h), BIOS Version (05h) dan BIOS Release Date (08h). Setiap string diambil byte demi byte seperti tersimpan di string set, lalu diikuti satu NUL. Dari struktur lain, termasuk type 1 yang memuat serial dan UUID, hanya type, panjang, batas string set dan larangan string kosong (aturan 4) yang diperiksa; isinya tidak masuk digest. Digest ini mengikat profil ke versi firmware tanpa menyimpan string-nya.

Dua implementasi menghitung digest dengan aturan yang sama: `smbios_type0_strings` dan `firmware_digest` di `tools/lapisid_lab_reference.py`, yang membuat bundle pemilik, dan `lapisid_firmware_identity_check` di `src/firmware/smbios/firmware_identity.c`, yang di launch menghitung ulang digest dari salinan SMBIOS milik LapisID dan membandingkannya dengan `firmware_sha256` catatan platform; `check_launch` lalu menuntut digest profil CPU sama dengan milik catatan (`docs/18` §27). Aturan berikut normatif dan berurutan. Implementasi Python adalah referensi yang dibekukan: mengubah aturan di salah satu sisi berarti domain baru (V2) dan capture pemilik baru (`docs/18` §27.3, FW15).

1. Walk dimulai di offset 0 tabel struktur dan berjalan selama offset masih di dalam tabel.
2. Struktur yang header 4 byte-nya terpotong oleh akhir tabel ditolak.
3. Panjang formatted area (byte 01h) di bawah 4, atau yang melewati akhir tabel, ditolak.
4. String set berakhir di pasangan NUL pertama mulai akhir formatted area; tanpa pasangan itu, ditolak. String set yang langsung berupa pasangan NUL berisi nol string. String kosong di dalam string set ditolak.
5. Untuk type 0 (DMTF DSP0134 §7.1): struktur type 0 kedua ditolak, lalu formatted area di bawah 12h byte ditolak. Nomor string Vendor (04h), BIOS Version (05h) dan BIOS Release Date (08h), dalam urutan itu: 0 ditolak (string tidak ada), dan nomor yang melebihi jumlah string ditolak.
6. Sesudah pemeriksaan di atas, struktur type 127 mengakhiri walk. Selain itu struktur berikutnya mulai dua byte sesudah awal pasangan NUL penutup.
7. Tabel tanpa struktur type 0 ditolak.

Tabel tanpa type 127 diterima. Pemeriksaan di luar walk berbeda per sisi: alat memeriksa header buffer `RSMB` (buffer terlalu pendek, panjang tabel melebihi buffer), sedangkan C memeriksa entry point SMBIOS 32-bit yang menamai salinan tabel (`docs/18` §27.2). Tool menuntut nilai nonzero untuk `host-private`.

Tabel tidak mengandung nilai nol generik. Setiap entri merupakan hasil model prosesor tersebut untuk exact leaf/subleaf nol. Leaf/result register wajib unsigned 32-bit, termasuk saat JSON memuat angka negatif, boolean, atau nilai lebih besar dari `0xffffffff`. Subleaf nonzero ditolak sampai formatnya memiliki capture terpisah; tidak boleh diisi dengan mapping subleaf nol.

### Canonical authentication

Untuk key `K`, MAC dihitung sebagai:

```text
HMAC-SHA256(K, b"LAPISID-CPU-REFERENCE-V2\x00" + canonical_payload)
```

Format v1 memakai domain `b"LAPISID-CPU-REFERENCE-V1\x00"` dan tidak lagi diterima.

`canonical_payload` adalah payload JSON tanpa envelope auth, dengan object keys diurutkan secara rekursif, separator `,`/`:`, dan escape ASCII. Dengan demikian variasi whitespace/field order pada dokumen tidak mengubah semantic payload yang diverifikasi. Duplicate JSON keys ditolak reader agar reviewer dan parser tidak melihat nilai berbeda. Versi envelope dan algoritma ditetapkan secara eksplisit; tidak ada downgrade ke algoritma `none`.

`tests/fixtures/cpu-reference.lab.json` adalah fixture public lengkap 256 entri. Kunci `tests/fixtures/cpu-reference-signing.lab.hex` berisi byte 00 sampai 1f untuk test publik; **itu bukan credential produksi dan bukan nilai yang boleh digunakan sebagai secret lab aktual**.

## 2. Operasi tooling

Verifikasi fixture publik:

```sh
python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json \
  --key-file tests/fixtures/cpu-reference-signing.lab.hex \
  --key-id lab-reference-signer-v1
```

Menandatangani unsigned payload yang sudah divalidasi:

```sh
python tools/lapisid_reference_profiles.py sign ./lab-output/ref-payload.json \
  --key-file ./lab-output/ref-signing.hex --key-id lab-ref-signer-v1 \
  --output ./lab-output/ref-profile.json
```

- **Bundle v1 yang sudah ada.** Pemilik memigrasikannya dengan `migrate-v1`, bukan dengan menandatangani ulang payload unsigned:

  ```sh
  python tools/lapisid_reference_profiles.py migrate-v1 ./lab-output/ref-profile.json \
    --key-file ./lab-output/ref-signing.hex --key-id lab-ref-signer-v1 \
    --logical-processor-count <jumlah LP> --address-leaf-ecx <Fn8000_0008_ECX, mis. 0x...> \
    --output ./lab-output/ref-profile-v2.json
  ```

  Tool memverifikasi MAC v1 (domain v1, key dan key-id yang sama) sebelum memakai payload. Setelah itu ia menambahkan `topology`, menjalankan seluruh validasi v2 (termasuk aturan topologi `svm` di §1), menandatangani dengan domain v2, memverifikasi hasilnya, lalu menulis ke file baru. Output yang sudah ada tidak pernah ditimpa (`migrate-v1` tidak punya `--force`), dan bundle v1 tidak diubah. Simpan bundle v1 sampai bundle v2 lolos `verify`. Nilai topologi adalah jumlah LP yang dijalankan platform referensi dan Fn8000_0008_ECX dari capture referensi, yang harus sama di setiap LP.

  Nilai topologi harus diambil dari capture bundle v1 itu sendiri. Aturan topologi menolak NC + 1 yang tidak sama dengan LogicalProcessorCount di `capture.leaf1`.

  **Koreksi 2026-12-17: PC lab tidak memiliki bundle v1.** Catatan sebelumnya mengasumsikan ada bundle v1 lab, dan asumsi itu salah. Pencarian berdasarkan nama file, tanpa membuka isi, di folder pengguna, `lab-output` dan drive D tidak menemukan bundle, payload maupun key. Riwayat Git dan dokumen juga tidak mencatat penandatanganan. Jadi `migrate-v1` tidak berlaku untuk PC lab. Bundle v2 lab dibuat langsung dengan `tools/lapisid_lab_reference.py` (§3), yang mengambil topologi dari capture-nya sendiri. Untuk PC lab (Ryzen 7 5700X; `PROGRESS.md`, fakta mesin lab) hasilnya diharapkan 16 LP dan Fn8000_0008_ECX `400Fh`. `migrate-v1` tetap tersedia untuk bundle v1 di tempat lain (`docs/18` §18.6).

  Alasan tidak memakai `sign`: `sign` menandatangani payload apa pun yang lolos validasi. Payload unsigned (`ref-payload.json` pada contoh di atas) yang berubah sejak ditandatangani sebagai v1 akan ikut ditandatangani tanpa terdeteksi. `migrate-v1` hanya memindahkan data yang MAC v1-nya terverifikasi. `migrate-v1` bukan jalur downgrade: `verify` tetap menolak setiap bundle v1. Agen tidak membaca payload, bundle maupun key.
- Key file berisi tepat 32 byte sebagai 64 digit hex, yang boleh dikelilingi whitespace ASCII dan boleh diawali BOM UTF-8 (ditulis Windows PowerShell 5.1 dengan `-Encoding utf8`). File lebih dari 4096 byte ditolak. File kunci yang tidak dapat dibaca dilaporkan hanya dengan alasannya, tanpa path. Nilai key tidak pernah dicetak tool.
- Simpan key aktual di protected provisioning store atau file `lab-output/` yang tidak dibaca ke konteks agen. Pemilik menjalankan penandatanganan secara lokal. Jangan pernah menaruh secret aktual di `tests/fixtures/` atau commit Git.
- Output yang sudah ada tidak ditimpa tanpa `--force`. Bundle ditulis utuh atau tidak sama sekali: lebih dulu ke file sementara `.lapisid-<32 digit hex acak>.tmp` di folder output, di-flush ke disk, baru kemudian diberi nama. Pengecualiannya POSIX pada filesystem tanpa hard link (FAT, exFAT, sebagian share jaringan, FUSE tanpa operasi link): di sana bundle ditulis langsung ke nama akhir, jadi penghentian paksa atau mati listrik di tengah penulisan dapat meninggalkan bundle setengah jadi, yang ditolak `verify`. Dengan `--force`, bundle lama diganti dalam satu langkah sesudah yang baru lengkap, jadi tetap utuh bila penulisan gagal atau dihentikan. Ctrl+C berakhir dengan satu baris `[FAIL]` dan exit 2, kecuali saat Python sendiri baru mulai, sebelum tool memasang penangannya; saat itu belum ada yang dibaca atau ditulis. `--output` yang tidak menamai file ditolak sebelum apa pun ditulis, termasuk nama yang berakhiran pemisah folder atau `.`, dan di Windows nama perangkat seperti `NUL` serta nama berakhiran titik atau spasi. Baris `[FAIL]` hanya menyebut nama file, tidak pernah foldernya (`docs/18` §26). Tool menandai hasil dengan `[PASS]` atau `[FAIL]` secara eksplisit; kegagalan tidak pernah menghasilkan PASS.
- `sign` memvalidasi payload dan self-verification sebelum menulis bundle. Verifikasi runtime selanjutnya wajib dilakukan dengan key dan key-id yang ditentukan provisioning.
- `host-private` harus memiliki firmware digest nonzero. Evidence dan bundle aktual disimpan di `lab-output/`. Agen hanya boleh membaca `baseline*.json` untuk field hardware tugas sesuai `CLAUDE.md`; bundle, payload, dan key tidak dibaca. Nilai asli tidak disalin sebagai fixture atau dokumen.
- Negative fixtures juga menguji wrong key, changed MAC, wrong signer-id, missing/duplicate/ordered leaf, wrong model/microcode, bad capture, out-of-range registers, malformed metadata, dan output overwrite refusal. Untuk v2 ada test tambahan: bundle v1 (asli dan yang dilabel ulang), MAC dengan domain v1, payload tanpa topologi, batas dan tipe field topologi, topologi yang diubah setelah penandatanganan, setiap aturan topologi `svm` di atas, dan bit ECX/EBX di luar field yang dibaca aturan itu. Untuk `migrate-v1`: payload atau MAC yang diubah, key atau key-id lain, MAC dengan domain v2, envelope dan blok autentikasi yang tidak tepat bentuk v1, payload yang sudah memiliki topologi, topologi yang ditolak aturan v2, output yang sudah ada (termasuk bundle v1 itu sendiri), dan tidak ada file output setelah penolakan. Angka JSON dengan digit lebih banyak dari batas `int()` interpreter ditolak sebagai `[FAIL]` oleh `sign`, `verify` dan `migrate-v1`, bukan traceback.

HMAC hanya menyatakan integritas dan penguasaan key sesuai trust path; bukan pengukuran bahwa nilai register tersebut berasal dari hardware. Bundel signed tidak boleh menggantikan model binding dan capture-state gate.

## 3. Pengumpulan capture di lab

Pemrosesan reference bundle membutuhkan provenance yang menyatakan bahwa capture didapat pada platform referensi yang disetujui tanpa lapisan hypervisor aktif. Untuk PC lab, pemilik menjalankan satu perintah dari root repo, di PowerShell atau Git Bash:

```sh
python tools/lapisid_lab_reference.py
```

Tool ini dijalankan pemilik, bukan agen. Ia tidak membutuhkan hak administrator, tidak memakai `RDMSR`/`WRMSR` atau driver, tidak memodifikasi `IA32_BIOS_SIGN_ID`, dan tidak menulis apa pun ke platform. Output hanya menyebut langkah, jumlah LP dan nama file. Tidak ada nilai register, revisi microcode, string BIOS, digest atau key yang dicetak. Langkahnya:

1. **Capture CPUID.** Tool mencari Clang hanya di entri PATH yang absolut; folder kerja tidak pernah dicari, karena pencarian program bawaan Windows mencoba folder itu lebih dulu. Tool mem-build `tools/cpu_reference_capture/lapisid_cpu_capture.c` di folder sementara yang baru, lalu menjalankannya di sana. Collector hanya mengeksekusi CPUID.
   - Tool memberi collector token acak baru untuk setiap run (16 byte, 32 digit hex) lewat variabel environment `LAPISID_CAPTURE_RUN`, lalu membaca output lewat pipe tanpa mencetaknya. Tanpa token yang berbentuk sah, atau bila standard output bukan pipe, collector menolak sebelum CPUID dieksekusi. Jadi collector yang dijalankan tanpa sengaja tidak mencetak nilai register. Collector menyertakan token itu di output-nya, dan tool hanya menerima capture yang memuat token run-nya sendiri.
   - Token hanya mengikat output ke run; ia bukan bukti bahwa tool yang menjalankan collector. Pemanggil yang sengaja menyetel `LAPISID_CAPTURE_RUN` dan membaca pipe tetap mendapat capture. Karena itu agen tidak pernah menyetel variabel itu atau menjalankan build sebenarnya dari collector (`CLAUDE.md`).
   - Ia mengunci thread ke setiap LP aktif secara bergantian dengan `SetThreadAffinityMask`. Sebelum dan sesudah capture, `GetCurrentProcessorNumberEx` harus menunjukkan bahwa thread berjalan di LP itu.
   - Per LP ia merekam leaf 0, 1, 80000000h dan 80000008h, lalu 256 interface leaf 40000000h..400000FFh, semuanya dengan subleaf 0.
   - Hanya satu processor group yang didukung, dan proses harus boleh berjalan di setiap LP aktif. Platform yang tidak memenuhi itu ditolak, bukan di-capture sebagian, karena profil dari platform yang kehilangan LP akan meloloskan capture yang sama (`docs/18` §12.4).
   - Kegagalan collector diteruskan sebagai satu alasan `[FAIL]` tanpa nilai register.
2. **Revisi microcode.** Tool membaca nilai registry `Update Revision` dan `Previous Update Revision` di `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\N`.
   - Subkey harus tepat 0..N-1, dengan N sama dengan jumlah LP yang di-capture. `Update Revision` harus `REG_BINARY` 8 byte dengan tepat satu doubleword nonzero, dan harus sama di semua LP. `Previous Update Revision` boleh tidak ada; bila ada, ia juga harus `REG_BINARY`. Nilai kosong atau nol dianggap tidak ada.
   - LapisID berjalan sebelum Windows, jadi profil harus memuat revisi yang dimuat firmware, bukan revisi yang mungkin dimuat Windows sesudahnya. Windows mencatat revisi sebelum update-nya sendiri sebagai `Previous Update Revision`. Pada prosesor SMT, kedua thread satu core berbagi satu mesin microcode. Thread yang dicapai Windows sesudah saudaranya mungkin sudah melaporkan revisi baru di sana, atau tidak punya nilai sama sekali. Karena itu LP yang `Previous Update Revision`-nya tidak ada atau sama dengan revisi yang berjalan tidak menyebut revisi lebih lama. Bila tidak ada LP yang menyebutnya, revisi firmware adalah revisi yang berjalan. Bila tepat satu revisi lebih lama disebut, itulah revisi firmware. Dua revisi lebih lama yang berbeda ditolak.
   - Microsoft tidak mendokumentasikan isi `Previous Update Revision`, dan kesamaan hasilnya dengan PATCH_LEVEL pada waktu UEFI belum terbukti di hardware. Gate launch membandingkan profil dengan revisi yang dibaca per LP sebelum Windows berjalan, jadi kesimpulan yang salah gagal tertutup di sana, dan bundle dibuat ulang.
3. **Identitas firmware.** Tool membaca tabel SMBIOS lewat `GetSystemFirmwareTable('RSMB')` dan menghitung `firmware_sha256` dari struktur type 0 (§1). Dari struktur lain hanya type, panjang, batas string set dan larangan string kosong (aturan 4 di §1) yang diperiksa; isinya tidak masuk digest. Sejak `docs/18` §27, launch menghitung ulang digest yang sama dari salinan SMBIOS milik LapisID, membandingkannya dengan `firmware_sha256` catatan platform, lalu menuntut digest profil ini sama dengan milik catatan.
4. **Payload.**
   - Tidak ada LP yang boleh melaporkan hypervisor (Fn0000_0001_ECX[31]).
   - Leaf 0, 80000000h, 80000008h dan setiap interface leaf harus sama persis di semua LP.
   - Leaf 1 harus sama di luar field per-LP yang juga dimask gate SVM, yaitu APIC ID awal, OSXSAVE, bit hypervisor dan EDX.APIC. APIC ID awal harus berbeda antar LP. `capture.leaf1` diambil dari LP terendah.
   - `topology` berisi jumlah LP yang di-capture dan Fn8000_0008_ECX.
   - Sensitivitasnya `host-private`, dengan profile-id `lab-reference-svm` kecuali diganti `--profile-id`.
   - Payload lalu melewati seluruh validasi v2 di §1, termasuk aturan topologi `svm`.
5. **Key.** Bila `lab-output/ref-signing.hex` belum ada, tool membuat key baru berisi 32 byte acak dari modul `secrets` di file baru, dan hanya setelah payload valid. Key yang sudah ada dipakai apa adanya dan tidak pernah ditimpa. Agen tidak membaca file ini, karena key yang masuk konteks model dianggap terekspos dan harus dirotasi.
6. **Tanda tangan.** Tool menandatangani dengan key-id `lab-ref-signer-v1` (dapat diganti `--key-id`) dan memverifikasi hasilnya di memori. Lalu ia menulis bundle ke file sementara, memverifikasinya dari file itu, dan baru kemudian memberinya nama `lab-output/ref-profile.json`. Bundle yang sudah ada ditolak sebelum capture dimulai.

**Penulisan file.** Key dan bundle ditulis lebih dulu ke file baru di folder yang sama, dengan nama sementara `.lapisid-<32 digit hex acak>.tmp`, lalu di-flush ke disk. Setelah itu, dan untuk bundle setelah lolos verifikasi dari file itu, file diberi nama akhirnya tanpa menimpa apa pun: rename Windows menolak tujuan yang sudah ada. Ketiga alat pemilik memakai penulis yang sama (`docs/18` §26).

- Jadi `ref-signing.hex` dan `ref-profile.json` hanya pernah ada dalam keadaan utuh, juga sesudah mati listrik, selama disk menghormati flush. Bundle hanya ada setelah lolos verifikasi. File yang sudah ada sebelumnya tidak pernah disentuh.
- Bila run gagal atau dihentikan dengan Ctrl+C, file sementara dihapus lagi, termasuk bila Ctrl+C tiba tepat saat file itu dibuat.
- Windows menolak menghapus atau mengganti nama file yang sedang dibuka program lain, misalnya antivirus, backup atau indexer. Penolakan itu biasanya hanya sebentar, jadi keduanya dicoba ulang selama sekitar satu detik. Bila penghapusan tetap ditolak, `[FAIL]` tetap menyebut alasan aslinya, lalu menyebut nama file sementara yang tersisa supaya dapat dihapus.
- Menutup jendela, Ctrl+Break atau mati listrik dapat meninggalkan file sementara `.lapisid-<hex>.tmp`. File itu tidak menghalangi run berikutnya dan boleh dihapus. Sisa yang berukuran tepat 65 byte adalah file sementara key, berisi key yang belum pernah dipakai: hapus, jangan dibagikan. Sisa dari versi alat sebelum `docs/18` §26 bernama `.<nama>.<hex>.tmp`.
- Bundle yang ada setelah run terinterupsi selalu utuh dan terverifikasi. Periksa dengan `verify` di bawah, atau pindahkan lalu jalankan ulang tool.

Baris terakhir output adalah `[PASS] …` atau `[FAIL] <alasan tanpa nilai>`, juga bila output disalurkan ke file atau pipe dan bila run dihentikan dengan Ctrl+C. Pengecualiannya Ctrl+C saat Python sendiri baru mulai, sebelum tool memasang penangannya (`docs/18` §26, WR22): run itu dapat berakhir dengan traceback Python, dan saat itu belum ada yang dibaca atau ditulis. Ctrl+C tepat sesudah baris `[PASS]` menambahkan baris `[FAIL] interrupted` sesudahnya; `[PASS]` itu tetap berlaku. Pemeriksaan ulang terpisah:

```sh
python tools/lapisid_reference_profiles.py verify lab-output/ref-profile.json \
  --key-file lab-output/ref-signing.hex --key-id lab-ref-signer-v1
```

Test host-side (`tests/unit/test_lab_reference.py`) menjalankan collector hanya dalam build sintetis `LAPISID_CAPTURE_FAKE`, dengan kegagalan yang disuntikkan per langkah.

- Sebelum setiap run, test memeriksa bahwa program memuat penanda build sintetis (nama variabel `LAPISID_CAPTURE_FAKE_FAIL`, yang hanya dibaca build itu). Jadi build sebenarnya tidak dijalankan meskipun flag build salah.
- `main()` diuji di dalam sandbox: PATH kosong, `subprocess` ditolak, dan `winreg` serta kedua cara memuat kernel32 diganti stand-in yang gagal keras. Dengan begitu, salah sambung provider tidak pernah mencapai host.
- Build sebenarnya di-link dengan flag dan folder yang sama seperti run pemilik, tetapi tidak pernah dijalankan.

Fungsi Win32 build sebenarnya (affinity, nomor LP dan jenis handle) serta pembaca registry dan SMBIOS sebenarnya pertama kali dijalankan pada run pemilik 2026-12-17, dan run itu lolos (`[PASS]`, `docs/18` §18.7). Setiap run tetap gagal tertutup bila salah satu syarat itu tidak terpenuhi.

Capture diambil dengan Hyper-V dan VBS mati; tool menolak capture yang melaporkan hypervisor. Bundle dibuat ulang setelah update BIOS atau microcode firmware dan setelah perubahan jumlah LP aktif. Bundle lama dipindahkan lebih dulu, karena tool tidak menimpanya. Tidak ada scanner atau filler otomatis: setiap entri berasal dari leaf yang benar-benar dieksekusi, dan kegagalan diperbaiki sebagai input yang hilang, bukan diisi nol. Jangan menempelkan hasil mentah atau identifier capture ke komunikasi atau repo. Agen hanya boleh membaca `baseline*.json` sesuai `CLAUDE.md`, sedangkan bundle, payload dan key tidak dibuka. Perbandingan di gate deployment memakai `lapisid_reference_capture_matches()` dan feature mask native antar LP.

Untuk `sign` manual (§2), pemilik dapat membuat key di sesi lokalnya, bukan lewat keluaran terminal yang masuk transcript:

```sh
python -c "from pathlib import Path; from secrets import token_hex; stream=Path('lab-output/ref-signing.hex').open('x', encoding='ascii'); stream.write(token_hex(32)+'\n'); stream.close()"
```

Jangan membaca file tersebut dengan Read/cat/Get-Content dari sesi AI. Perintah di atas dijalankan pemilik lokal, bukan agen. Primitive `lapisid_cpuid_read_through()` tetap dipakai test native untuk leaf 0 user mode tanpa mencetak nilai.

Scaffold C di `src/cpu/reference_profile/` bekerja pada struct in-memory yang sudah lengkap dan dibinding ke prosesor; bukan parser JSON/authenticated-runtime decoder. Sejak 2026-12-17, struct itu memuat topologi profil v2: jumlah LP (1..4096, divalidasi) dan Fn8000_0008_ECX, yang diikat gate SVM (`docs/18` §12). Bundle v2 di §1 membawa dan menandatangani field yang sama. Belum ada decoder runtime yang mengisi struct dari bundle. Loader runtime berikutnya harus mengautentikasi bundle melalui trusted provisioning path, memvalidasi kembali model dan length, membentuk immutable per-model table di protected memory, dan menolak seluruh LP yang tidak matching. Jangan membawa string input host atau parser umum ke guest exit hot path.

## 4. Latency policy

`src/vmm/vmexit/latency_policy.c` mengolah samples yang sudah terkumpul, tanpa mengeksekusi RDTSC/RDTSCP, timer, MSR, interrupt, atau hardware measurement apa pun.

- Tepat **32 samples**, semuanya satu operation dan satu unit; caller mempertahankan raw data dalam evidence privat.
- Caller mengontrol warmup, affinity, power/frequency, serta mencatat interupsi dan migrasi. Pengurutan hanya terjadi pada array lokal; input samples tidak dimodifikasi.
- Output: median lower-rank, `q1`, `q3`, `p95`, `p99`. Robust spread dinyatakan sebagai `q3 - q1`.
- `lapisid_latency_budget_check()` membandingkan median, p95, dan p99 terhadap masing-masing reference metric ditambah allowance yang sama. Penambahan batas saturates at uint64 maximum agar overflow tidak menjadi bypass.
- Short sample window, pointer null dan invalid count gagal tanpa mengubah output. Budget exceeded dikembalikan sebagai audit-required, bukan sukses.
- Test memakai sequences naik/turun, duplicate, nilai batas `uint64`, tail outliers dan overflow budget. Tidak ada klaim hasil native atau guest aktual.

Sebelum pengukuran hardware, tentukan fixed sample blocks, measurement serialization overhead, workload identik dan native reference. Lengkapi paired comparison per model CPU serta seluruh LP sesuai acceptance criteria `docs/15`. Policy ini hanya memutuskan apakah data memenuhi anggaran yang dipilih; ia tidak mengklasifikasikan keberadaan hypervisor dan tidak mengubah guest clocks.
