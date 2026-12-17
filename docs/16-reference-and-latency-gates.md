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

  Untuk PC lab (Ryzen 7 5700X, 16 LP; `PROGRESS.md`, fakta mesin lab) nilainya `--logical-processor-count 16 --address-leaf-ecx 0x400F`. Nilai ini berlaku bila capture v1 diambil dengan 16 LP aktif. Bila capture diambil dengan konfigurasi lain, nilainya harus diambil dari capture itu; aturan topologi menolak NC + 1 yang tidak sama dengan LogicalProcessorCount di `capture.leaf1`. Pemilik memutuskan pada 2026-12-17 untuk menjalankan migrasi ini sekarang (`docs/18` §18 E2).

  Alasan tidak memakai `sign`: `sign` menandatangani payload apa pun yang lolos validasi. Payload unsigned (`ref-payload.json` pada contoh di atas) yang berubah sejak ditandatangani sebagai v1 akan ikut ditandatangani tanpa terdeteksi. `migrate-v1` hanya memindahkan data yang MAC v1-nya terverifikasi. `migrate-v1` bukan jalur downgrade: `verify` tetap menolak setiap bundle v1. Agen tidak membaca payload, bundle maupun key.
- Key file harus tepat 32 byte yang direpresentasikan dalam 64 hex bytes. Nilai key tidak pernah dicetak tool.
- Simpan key aktual di protected provisioning store atau file `lab-output/` yang tidak dibaca ke konteks agen. Pemilik menjalankan penandatanganan secara lokal. Jangan pernah menaruh secret aktual di `tests/fixtures/` atau commit Git.
- Output baru tidak ditimpa tanpa `--force`. Tool menandai hasil dengan `[PASS]` atau `[FAIL]` secara eksplisit; kegagalan tidak pernah menghasilkan PASS.
- `sign` memvalidasi payload dan self-verification sebelum menulis bundle. Verifikasi runtime selanjutnya wajib dilakukan dengan key dan key-id yang ditentukan provisioning.
- `host-private` harus memiliki firmware digest nonzero. Evidence dan bundle aktual disimpan di `lab-output/`. Agen hanya boleh membaca `baseline*.json` untuk field hardware tugas sesuai `CLAUDE.md`; bundle, payload, dan key tidak dibaca. Nilai asli tidak disalin sebagai fixture atau dokumen.
- Negative fixtures juga menguji wrong key, changed MAC, wrong signer-id, missing/duplicate/ordered leaf, wrong model/microcode, bad capture, out-of-range registers, malformed metadata, dan output overwrite refusal. Untuk v2 ada test tambahan: bundle v1 (asli dan yang dilabel ulang), MAC dengan domain v1, payload tanpa topologi, batas dan tipe field topologi, topologi yang diubah setelah penandatanganan, setiap aturan topologi `svm` di atas, dan bit ECX/EBX di luar field yang dibaca aturan itu. Untuk `migrate-v1`: payload atau MAC yang diubah, key atau key-id lain, MAC dengan domain v2, envelope dan blok autentikasi yang tidak tepat bentuk v1, payload yang sudah memiliki topologi, topologi yang ditolak aturan v2, output yang sudah ada (termasuk bundle v1 itu sendiri), dan tidak ada file output setelah penolakan. Angka JSON dengan digit lebih banyak dari batas `int()` interpreter ditolak sebagai `[FAIL]` oleh `sign`, `verify` dan `migrate-v1`, bukan traceback.

HMAC hanya menyatakan integritas dan penguasaan key sesuai trust path; bukan pengukuran bahwa nilai register tersebut berasal dari hardware. Bundel signed tidak boleh menggantikan model binding dan capture-state gate.

## 3. Pengumpulan capture di lab

Capture CPUID leaf 0 dan 1 dapat dilakukan user mode dengan primitive `lapisid_cpuid_read_through()` pada core yang dipilih. Ia read-only dan tidak mencetak nilai identitas host. Pemrosesan reference bundle membutuhkan provenance yang menyatakan bahwa capture didapat pada reference image yang disetujui tanpa lapisan hypervisor aktif.

Untuk satu model:

1. Catat model prosesor, stepping, revision microcode dan firmware melalui mekanisme lab/OS yang disetujui. Jangan memakai `RDMSR`/`WRMSR`, driver privilege baru, atau modifikasi `IA32_BIOS_SIGN_ID` dari user mode. Readback revisi microcode memerlukan lapisan OS yang disetujui dan tidak disediakan tooling ini.
2. Peroleh response leaf 0 dan leaf 1 serta seluruh 256 interface leaf pada setiap LP referensi melalui prosedur lab yang disetujui. Untuk `topology`, catat jumlah LP yang dijalankan platform referensi dan Fn8000_0008_ECX setiap LP. Nilai ECX harus sama di semua LP. Platform referensi harus lengkap: profil yang dibuat dari platform yang kehilangan LP akan meloloskan capture yang sama (`docs/18` §12.4). Jangan menempelkan hasil mentah/identifier capture ke komunikasi atau repo. Perbandingan memakai `lapisid_reference_capture_matches()` dan feature mask native antar LP di gate deployment. Hanya `baseline*.json` yang boleh dibaca agen sesuai `CLAUDE.md`; bundle capture tidak dibuka.
3. Isi table entry secara indeks; tidak ada scanner atau filler otomatis untuk leaf yang tidak berhasil direkam. Kegagalan harus diperbaiki sebagai missing input, bukan diisi nol.
4. Pemilik lab menyiapkan key aktual di file protected, bukan lewat keluaran terminal yang masuk transcript. Salah satu mekanisme pembuatan key lokal di sesi owner adalah:

   ```sh
   python -c "from pathlib import Path; from secrets import token_hex; stream=Path('lab-output/ref-signing.hex').open('x', encoding='ascii'); stream.write(token_hex(32)+'\n'); stream.close()"
   ```

   Jangan membaca file tersebut dengan Read/cat/Get-Content dari sesi AI; key yang masuk konteks model dianggap terekspos dan harus dirotasi. Perintah di atas dijalankan pemilik lokal, bukan agen.
5. Sign dan verifikasi bundle sebelum menyimpannya sebagai input future trusted profile bundle. Perbandingkan model/backend/microcode/firmware target sebelum dipilih.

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
