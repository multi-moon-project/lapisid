# 10 — Audit runtime Windows PowerShell 5.1 + PowerShell 7 (2026-12-14)

Catatan historis: aturan "jangan membaca evidence sama sekali" adalah aturan yang berlaku pada tanggal audit. Mulai 2026-12-16, pemilik memberi pengecualian terbatas untuk `lab-output/baseline*.json` sesuai `CLAUDE.md`; key dan bundle tetap tidak dibaca. Revisi ini hanya memperbarui rujukan privacy boundary, bukan hasil pengukuran historis di bawah.

Status: **bukti L0/L1 saja.** Dokumen ini mencatat audit dan perbaikan tooling read-only (collector, gate, tooling Python, dokumentasi) pada host Windows nyata. Tidak ada boot, VMM, atau mediasi yang dijalankan. Hasilnya tidak membuktikan apa pun tentang LapisID di hardware selain bahwa collector membaca dan mencatat sumber Windows sesuai desain. Lihat [06 — Test plan](06-test-plan.md) §Tingkat bukti.

Roadmap #2 ("Audit collector pada Windows PowerShell 5.1 dan PowerShell 7") **selesai** untuk tahap read-only (L0/L1):

- **Windows PowerShell 5.1:** satu run non-elevated oleh agen, dan dua run elevated oleh pemilik host (tanpa opt-in, dan dengan ketiga switch opt-in). Ketiganya dijalankan dengan collector v0.2.0, lalu diulang dengan v0.2.1 sesudah perbaikan A-3 (§3.5). Hasil tiap pasangan identik per status/path (§5).
- **PowerShell 7:** diaudit (§3.5). Keputusannya **menolak PS7 secara sadar** (keep rejecting). Collector menolaknya lewat `#Requires` sejak v0.2.1, dengan guard pre-flight sebagai lapis kedua; gate menolaknya dengan pesan eksplisit. Penolakan itu kini dikunci regression test. Bukan "belum diuji", melainkan "diuji dan sengaja ditolak".

## 1. Lingkungan

| Item | Keadaan |
|---|---|
| OS | Windows 10 Pro x64, build 19045 |
| PowerShell | Windows PowerShell 5.1.19041.6456 (Desktop), proses 64-bit |
| Python | 3.14.3, `cryptography` 51.0.1 |
| Hak akses | **tidak elevated** (bukan Administrator). Run elevated di §5 dijalankan pemilik host lewat UAC. |
| Execution policy bawaan | `Restricted` |
| Tidak tersedia | `clang`, `gcc`, dan C runtime tidak ada saat audit awal. Sesudahnya dipasang (CHECKPOINT #3.10): LLVM 23.1.7 resmi oleh agen dengan izin pemilik, dan WinLibs GCC 13.2.0 + Clang 16.0.6 oleh pemilik. PowerShell 7 (`pwsh`) tidak ada saat audit awal; dipasang pemilik host sesudahnya (Core 7.6.6), lalu diaudit (§3.5) dan tetap ditolak secara sadar. |

## 2. Metode

1. **Probe langsung** pada host (temuan L1–L8, §3.1).
2. **Workflow audit 4 dimensi**, masing-masing dengan satu finder lalu satu verifier adversarial, ditambah satu *completeness critic*:
   - A: SMBIOS/TPM pada collector (C# tertanam dan parser).
   - B: alur kontrol dan status collector.
   - C: gate read-only.
   - D: dokumentasi dan tooling Python di Windows.
3. **Perbaikan** dengan desain tunggal yang menggabungkan semua dimensi, lalu regression test.
4. **Run terkontrol non-elevated** (§5).
5. **Review akhir** (3 reviewer + 1 verifier adversarial, §3.4). Setelah perbaikannya, semua pemeriksaan dan run terkontrol diulang; angka di §5 adalah hasil versi final.
6. **Audit PowerShell 7** (§3.5): probe empiris langsung di kedua engine (bebas nilai), lalu workflow 2 auditor + 1 verifier adversarial.

**Aturan privasi selama audit:**
- Probe hanya mencetak tipe, jumlah, panjang, kode status, dan boolean.
- Tidak ada nilai identitas host (serial, UUID, MAC, EK, hostname, PnP ID) yang masuk ke percakapan agen, log, atau repo.
- File evidence tidak pernah dibuka. Yang dibaca hanya baris status collector serta keluaran `lapisid_diff.py summary` dan `baseline`.

## 3. Temuan

### 3.1 Probe langsung

| ID | Temuan | Dampak sebelum perbaikan |
|---|---|---|
| L1 | Gate: `$PSScriptRoot` kosong di nilai default `param()` saat skrip `[CmdletBinding()]` dijalankan lewat `-File` (PS 5.1). | Perintah gate seperti yang didokumentasikan gagal (exit 1). |
| L2 | C# `RawSmbios` tidak terkompilasi (`using System;` tidak ada), dan `Add-Type`-nya berada di luar `try`. | **Collector berhenti total** tanpa menulis output. |
| L3 | Parser SMBIOS tidak melewati header `RawSMBIOSData` 8 byte. | Semua field SMBIOS mentah keliru atau error. |
| L4 | `raw.smbios.table` tercatat dua kali bila langkah SMBIOS mentah gagal. | `lapisid_diff.py baseline` menolak file. |
| L5 | Execution policy bawaan Windows adalah `Restricted`. | Semua perintah `powershell -File …` di dokumentasi ditolak. |
| L6 | Nama provider/key NCrypt salah. | `-IncludeTpmPublic` tidak mungkin berhasil. Rute yang benar adalah properti `PCP_EKPUB` pada "Microsoft Platform Crypto Provider". |
| L7 | Working tree ber-CRLF (`core.autocrlf=true`, tanpa `.gitattributes`), termasuk `tools/*.sh`. | `sh` POSIX yang ketat (dash) gagal pada CRLF. |
| L8 | `clang` dan `pwsh` tidak terpasang. | Pemeriksaan C native dan uji PowerShell 7 tidak bisa dijalankan di host ini. Sesudah audit: `pwsh` diaudit (§3.5); Clang dan C runtime dipasang (CHECKPOINT #3.10), dan kedua pemeriksaan C native PASS. |

### 3.2 Workflow audit

Ada 55 temuan bernomor: A1–A13, B1–B16, C1–C11, dan D1–D15. Semuanya dikonfirmasi verifier kecuali **D7**, yang dibantah. Mekanisme pergeseran zona waktu yang diklaim D7 tidak terjadi, dan perbaikan yang diusulkannya justru salah satu hari di zona waktu barat UTC. Masalah nyatanya (B6, perbedaan representasi tanggal PS 5.1 vs PS 7) diperbaiki dengan `ToUniversalTime()`.

Temuan utama dan statusnya:

| ID | Inti temuan | Status |
|---|---|---|
| A1, L2 | C# SMBIOS tidak terkompilasi; collector mati. | **Diperbaiki.** SMBIOS mentah default dibaca dari WMI `root/wmi:MSSmBios_RawSMBiosTables` dan diparse di PowerShell, sehingga run default tidak mengompilasi kode. |
| A2, L3 | Header 8 byte tidak dilewati. | **Diperbaiki.** Tabel WMI tidak ber-header. Jalur RSMB (opt-in) membaca header secara eksplisit dan hanya mencatat perbandingan byte-identik. |
| A3, B1, L4 | Path tercatat dua kali; path turunan hilang. | **Diperbaiki.** Setiap path tepat satu kali; `Add-Observation` menolak path ganda, juga beda huruf besar/kecil. |
| A4 | Nomor string di luar rentang membaca string struktur berikutnya sebagai `observed`. | **Diperbaiki.** Batas struktur/string-set diperiksa; pelanggaran → `InvalidDataException` → `error`. |
| A5 | Hanya Type 2/3/4 pertama yang dibaca. | **Diperbaiki.** Semua instance dibaca, dengan sufiks `.k`. |
| A6 | Byte UTF-8 tidak valid diganti diam-diam (U+FFFD). | **Diperbaiki.** Decoding UTF-8 ketat; byte tidak valid → `error`. |
| A7, L6 | NCrypt EK publik tidak mungkin berhasil. | **Diperbaiki** (opt-in): `PCP_EKPUB`, hanya bagian publik; tidak ada private key. |
| A8, B4 | `tpm.cert.metadata` non-elevated tercatat `observed` dengan nilai kosong; saat elevated men-dump objek ±130 KB. | **Diperbaiki.** Non-elevated → `error`. Elevated → hanya field sertifikat terproyeksi. |
| A10 | Format EK collector (BCRYPT_RSAKEY_BLOB) tidak pernah cocok dengan PEM profil. | **Diperbaiki.** EK dibandingkan lewat SHA-256 SubjectPublicKeyInfo (`spki-sha256:`). |
| A11, C2–C7 | Gate berbasis denylist sehingga bisa diakali: `Process.Start`, invocation dinamis, `Add-Type` bebas, C# tertanam, assignment/redirection, verb-prefix, `using module`. | **Diperbaiki.** Gate dirancang ulang menjadi allowlist (§4.2). |
| A12 | `wmi.baseboard.asset_tag` berisi kunci CIM `Tag`, bukan Asset Tag SMBIOS. | **Diperbaiki.** Asset Tag diambil dari SMBIOS mentah (`raw.smbios.type2.asset_tag`). |
| B2 | Query top-level dan penulisan akhir tanpa guard: satu exception membuang semua observasi. | **Diperbaiki.** Kegagalan hanya membatalkan seksinya: tercatat `collector.aborted.<seksi>`, `collection_complete=false`, exit 1, file tetap ditulis. |
| B3 | `cpu.topology.N` selalu `error` (`Win32_Processor` tidak punya properti `Model`). | **Diperbaiki.** |
| B5 | Pemeriksaan "kosong" salah dua arah (`0`/`false` dianggap kosong; dict yang semua isinya null dianggap nilai). | **Diperbaiki** di collector (`Test-EmptyEvidence`) dan dicerminkan di Python. |
| B6 | `wmi.bios` `release_date` bergantung versi PowerShell. | **Diperbaiki.** `ToUniversalTime().ToString("yyyy-MM-dd")`. |
| B7, D6 | `-OutputPath` relatif di-resolve terhadap CWD proses, bukan lokasi PowerShell. | **Diperbaiki.** Hanya FileSystem provider; UNC/drive jaringan ditolak **sebelum** disentuh; di dalam repo wajib di bawah `lab-output\`. |
| B10 | File evidence lama ditimpa diam-diam. | **Diperbaiki.** Wajib `-Force`. |
| B11, D12 | Dokumentasi menjanjikan ringkasan error di layar yang tidak pernah dicetak. | **Diperbaiki.** Collector mencetak jumlah per status; dokumentasi diselaraskan. |
| B13 | Format `PermanentAddress` Windows (12 hex) ditolak `mac_normalize`. | **Diperbaiki.** |
| B14 | Di bawah ConstrainedLanguage (WDAC/AppLocker), collector mati dengan error yang tidak jelas. | **Diperbaiki.** Mode bahasa diperiksa di awal pre-flight, dengan pesan eksplisit. Sejak v0.2.1 cek ini didahului `$ErrorActionPreference = "Stop"`, agar penolakannya tidak bisa dilewati (A-3, §3.5). |
| C1, L1 | Gate gagal tanpa `-Path`. | **Diperbaiki.** Path default dihitung di badan skrip. |
| C8 | PASS vacuous pada target kosong; hasil gate tidak terikat ke isi collector. | **Diperbaiki.** Target kosong = pelanggaran; gate mencetak sha256 LF-normalised yang sama dengan yang dicatat collector di evidence. |
| C9, D1, L5 | Execution policy `Restricted` menolak perintah dokumentasi. | **Diperbaiki** di dokumentasi: `-ExecutionPolicy RemoteSigned` (hanya untuk proses itu; kebijakan mesin tidak diubah). |
| C11 | Dokumentasi mengklaim gate "fail-closed, kompatibel PS 5.1/7". | **Diperbaiki.** Teks dikoreksi dengan angka aktual ([06](06-test-plan.md), README, CLAUDE.md). |
| D2 | Perintah dokumentasi memakai `python3`/`sh`/`pwsh`, yang gagal di Windows bawaan. | **Diperbaiki.** Perintah Windows memakai `python` dan `powershell`. |
| D3, L7 | CRLF memecah `sh` POSIX. | **Diperbaiki.** `.gitattributes` (`*.sh text eol=lf`). |
| D4 | Path collector tidak cocok dengan path comparator. | **Terbuka.** `compare`/`persistence` atas evidence mentah selalu FAIL closed sampai lapisan binding didesain ([differential checker](../tools/differential_checker/README.md)). |
| D5 | README collector menulis ke `$env:TEMP` lalu membaca dari root repo (tidak di-ignore). | **Diperbaiki.** Semua contoh memakai `lab-output\`. |
| D8 | Reader JSON menerima kunci duplikat (profil berisi `"physical_identity_fallback": true` tetap PASS). | **Diperbaiki.** Kunci duplikat ditolak di semua kedalaman. |
| D10 | BOM UTF-8 dan UTF-16 ditolak dengan error codec yang membingungkan. | **Diperbaiki.** BOM UTF-8 diterima; UTF-16/32 ditolak dengan pesan jelas. |
| D11 | Digest `baseline` disebut "fingerprint host", padahal mencakup `case_id` acak dan `collected_at`. | **Diperbaiki** di dokumentasi: digest mengidentifikasi isi file, bukan host. |
| D13 | Status `unsupported` pada `tpm.cert.endorsement` dilaporkan sebagai leak. | **Diperbaiki.** Dilaporkan "absence not proven". |
| D14, D15 | Fixture ditulis CRLF; generator crash bila folder belum ada; test memakai code page locale. | **Diperbaiki.** |

Rincian lengkap tiap temuan disimpan di luar repo, karena memuat catatan probe; ringkasan di atas sudah mencakup isinya.

### 3.3 Completeness critic

Critic menemukan celah integrasi dan privasi yang tidak terlihat per dimensi:

| Celah | Status |
|---|---|
| Perbaikan antar-dimensi saling bertabrakan (gate tiap dimensi menolak collector dimensi lain). | **Diperbaiki.** Satu desain kanonis; allowlist gate diturunkan ulang dari collector hasil gabungan. |
| Tidak ada aturan yang mencegah agen AI membaca `lab-output/*` ke dalam konteks model. | **Diperbaiki.** Aturan keras di `CLAUDE.md`, `AGENTS.md`, `docs/09`; perintah baru `lapisid_diff.py summary` yang tidak pernah mencetak nilai. |
| Sumber SMBIOS mentah tanpa `Add-Type` (`MSSmBios_RawSMBiosTables`) belum dipertimbangkan. | **Diadopsi** sebagai sumber default. |
| `Add-Type` di PS 5.1 selalu gagal bila path `%TEMP%` memuat karakter di luar code page ANSI. | **Diperbaiki.** Diperiksa sebelum `Add-Type`; bila tidak lolos, baris dicatat `error` dengan catatan "Not attempted". |
| Module shadowing: modul di folder Documents pengguna bisa menggantikan cmdlet yang sudah disertifikasi gate. | **Diperbaiki.** `PSModulePath` dipin ke `$PSHOME\Modules` sebelum perintah pertama, dan semua perintah ditulis lengkap dengan nama modul. |
| Klasifikasi kejujuran `lapisid_diff` gagal-terbuka (selain label `synthetic-public` dianggap host). | **Diperbaiki.** `host-collected` hanya bila keempat syarat terpenuhi. |
| Tidak ada regression test PowerShell/C# di repo. | **Diperbaiki.** `tests/powershell/` (§4.3). |
| Evidence tidak mencatat collector mana yang membuatnya. | **Diperbaiki.** Blok `collector`: `source_sha256_lf`, versi, edisi PowerShell, `process_64bit`, `language_mode`, switch, daftar perintah. |
| Status hypervisor/VBS tidak tercatat. | **Diperbaiki.** `platform.hypervisor_present`, `platform.device_guard`, `cpu.virtualization.N`. |
| Efek samping logging PowerShell (Module Logging dapat merekam PnP ID dari pipeline). | **Dikurangi.** Tidak ada pipeline atas objek CIM/observasi. Pemeriksaan kebijakan logging ditambahkan ke pre-flight ([09](09-lab-readiness-checklist.md) §D). |
| Python melaporkan FAIL palsu pada path non-ANSI saat stdout di-pipe. | **Diperbaiki.** stdout dikonfigurasi ulang. |
| Evidence tanpa ACL; hanya dilindungi `.gitignore`. | **Terbuka.** Hanya dokumentasi (simpan di folder privat, tidak tersinkron). |
| Build MSVC `cpuid_policy.c` diam-diam menjadi stub nol. | **Ditutup** sesudah audit oleh `CHECKPOINT.md` #5.5. Build MSVC memakai `__cpuidex`. Arsitektur tanpa jalur CPUID yang ditinjau mendapat `UNSUPPORTED` eksplisit. Target macOS (arm64 dan x86_64) lulus syntax-only `-Werror`, tetapi build dan test di macOS belum dijalankan ulang. Stub nol di cabang MSVC tertangkap `tools/test-native-msvc-target.sh`. |

### 3.4 Review akhir

Setelah perbaikan, satu workflow review menemukan 8 masalah. Workflow itu terdiri dari 3 reviewer (collector, gate, serta dokumentasi dan test) dan 1 verifier adversarial. Semua temuan dikonfirmasi verifier dan sudah diperbaiki:

| ID | Temuan | Perbaikan |
|---|---|---|
| GATE-1 (tinggi) | Objek yang di-pipe ke `Get-CimInstance` bisa mengisi `-ComputerName`, `-Namespace`, atau `-Filter` lewat binding *by property name*. Akibatnya pin parameter dan query terlewati, dan gate tetap PASS. | Gate menolak setiap pipeline yang meneruskan input ke perintah. Collector sendiri tidak memakai pipeline. |
| GATE-2 (tinggi) | `switch -File <path>` membaca path apa pun, termasuk UNC, dan gate tetap PASS. | Gate kini memakai allowlist jenis statement/ekspresi: hanya 41 tipe node AST yang dipakai collector. `switch`, `trap`, `do`, `$using:`, redirection, dan jenis lain ditolak. |
| COL-1 (sedang) | Klaim "satu-satunya yang ditulis adalah file evidence" tidak benar untuk switch opt-in, karena `Add-Type` menulis lalu menghapus file compiler sementara di `%TEMP%`. | Deskripsi collector dan README dikoreksi. |
| COL-2 (rendah) | PowerShell 32-bit (SysWOW64) lolos pre-flight, karena yang dicek hanya arsitektur OS. | Collector menolak proses 32-bit; ada unit test baru. |
| COL-3 (rendah) | `tpm.cert.metadata` tidak punya baris sama sekali bila switch-nya tidak dipakai. | Kini tercatat `unsupported`, sama seperti opt-in lain. |
| DOC-1 (rendah) | `docs/09` dan README menyebut runtime tidak didukung = exit 3, padahal gate keluar dengan exit 1. | Kode exit gate didokumentasikan ulang. |
| DOC-2 (rendah) | Exit 1 collector hanya dijelaskan sebagai "koleksi tidak lengkap", padahal penolakan pre-flight juga exit 1 dan tidak menulis file. | Semua arti exit 1 kini didokumentasikan: pre-flight, penulisan akhir ditolak, dan koleksi tidak lengkap. |
| DOC-3 (rendah) | Rincian jumlah cek unit di §4.3 salah: kasus SMBIOS ada 31, bukan 32, dan penolakan ConstrainedLanguage terpisah dari proses anak. | Dikoreksi (§4.3). |

**Celah tambahan dari pengujian ulang gate.** Saat memperbaiki GATE-1/2, ditemukan empat variasi C# yang lolos gate walau hanya memakai identifier yang sudah diizinkan:
- pointer hasil aritmetika (`IntPtr.Zero + 4096`);
- `Marshal.Copy` dengan arah terbalik;
- `cbOutput` yang lebih besar dari buffer;
- variabel `buffer` yang diganti sebelum dipakai.

Keempatnya membuat kode native menulis di luar buffer yang dimaksud, yaitu di memori proses collector sendiri.

Perbaikannya: setiap blok C# kini dipin dengan SHA-256 teksnya yang sudah direview, sehingga perubahan C# apa pun butuh review ulang. Keempat variasi itu, ditambah 8 mutan untuk aturan baru di atas, masuk ke suite mutasi.

**Putaran serangan kedua tidak menghasilkan data.** Dua agent AI ditugasi mencari mutan collector yang tidak read-only tetapi tetap PASS di gate yang sudah diperketat. Keduanya dihentikan oleh pemeriksaan keamanan platform sebelum menjalankan gate satu kali pun.

Sebagai gantinya, aturan gate untuk jalur yang bisa mengubah variabel tanpa assignment biasa diperiksa dengan membaca kode. Hasilnya:
- **Sudah ditolak:**
  - variabel loop `foreach`;
  - parameter yang membayangi variabel pin;
  - assignment dengan cast atau prefix scope (`[string]$target`, `$global:target`);
  - `[ref]` diikuti `.Value =` (assignment ke member ditolak);
  - common parameter seperti `-OutVariable` dan `-ErrorVariable` (nama parameter di-allowlist persis per perintah);
  - panggilan statis lewat variabel yang menyimpan tipe;
  - data section.
- **Tidak ditolak, tetapi tidak berdampak:** `++`/`--` pada variabel pin tidak dihitung sebagai assignment. Semua variabel pin berupa string, koleksi, atau objek encoder/hash, dan di PowerShell 5.1 operator itu gagal pada tipe tersebut (diuji: string path, string angka, dan `List`). Akibatnya target tulis tidak bisa diubah lewat jalur ini.
- **Argumen method C#:** dua method C# yang boleh dipanggil (`ReadRsmb()`, `Export()`) tidak menerima argumen, dan nama provider, tabel serta properti tertanam di C# yang di-pin.

Empat mutan regresi ditambahkan untuk jalur yang belum punya mutan: `asg-target-outvariable`, `asg-target-errorvariable`, `asg-target-ref-value`, dan `asg-target-global-scope`.

### 3.5 Audit PowerShell 7

`pwsh` (Core 7.6.6) dipasang pemilik host setelah audit 5.1. Pertanyaannya: haruskah PS 7 didukung, dan apakah penolakannya sekarang benar dan terkunci? Metode: probe empiris langsung di kedua engine (hanya mencetak tipe, versi, jumlah, panjang, boolean — tanpa nilai host), lalu workflow 2 auditor + 1 verifier adversarial. Verifier **mengonfirmasi semua temuan dan tidak membantah satu pun**.

**Perbedaan runtime yang terukur (probe, bebas nilai):**

| Aspek | Windows PowerShell 5.1 | PowerShell 7 |
|---|---|---|
| Edisi / versi | Desktop / 5.1.19041.6456 | Core / 7.6.6 |
| `[Text.Encoding]::Default` | Windows-1252 | utf-8 |
| `$PSHOME` | `…\WindowsPowerShell\v1.0` | `…\PowerShell\7` |
| `NetAdapter` di `$PSHOME\Modules` | ada | **tidak ada** |
| `TrustedPlatformModule` di `$PSHOME\Modules` | ada | **tidak ada** |
| `CimCmdlets` di `$PSHOME\Modules` | ada | ada |

**Perilaku penolakan (sudah fail-closed, terverifikasi di host):**
- Gate dijalankan di bawah `pwsh` → **exit 1**, "[ERROR] … No verdict."
- Collector dijalankan di bawah `pwsh` → **ditolak** di pre-flight, **tidak ada file ditulis**.
- Operator khusus PS 7 (`&&`, ternary `?:`, `??`) adalah **parse error** di 5.1 → gate exit 3 (fail-closed). Di PS 7 ketiganya ter-parse: `&&`→`PipelineChainAst`, `?:`→`TernaryExpressionAst` (keduanya **di luar** allowlist AST gate), tetapi `??`→`BinaryExpressionAst` yang **ada** di allowlist.

**Temuan:**

| ID | Temuan | Status |
|---|---|---|
| F0 | Kedua tool menolak PS 7 dengan bersih **sebelum** query host atau penulisan file apa pun. | Dikonfirmasi; dikunci regresi. |
| F1 | Pin `PSModulePath` ke `$PSHOME\Modules` membuang path WinPS v1.0, sehingga modul CDXML (`NetAdapter`, `TrustedPlatformModule`) tak ter-resolve di PS 7. Melebarkan path akan memicu WinPS Compatibility shim (objek terdeserialisasi lewat remoting), yang justru mematahkan proteksi module-shadowing. | Blocker bila PS 7 diaktifkan. |
| F2 | `CimCmdlets` ter-resolve native di PS 7, jadi **sebagian besar collector akan tetap jalan dan query host** — PS 7 **tidak inert**. Penolakan eksplisit itulah yang mencegahnya. | Blocker bila PS 7 diaktifkan. |
| F3 | `[Text.Encoding]::Default`→utf-8 hanya memengaruhi guard `$addTypeTempUsable` (yang vacuous); decode SMBIOS memakai UTF-8 ketat (`strictUtf8`), tidak terpengaruh. | Info. |
| F4 | `Add-Type` memakai Roslyn (.NET Core) di PS 7 vs `csc.exe` (C# 5) di 5.1. Gate sudah menolak raw/verbatim string C# 11 (lexer C#), dan teks C# dipin SHA-256. | Minor. |
| F5 (PS7-04) | Bukti gate bersifat **engine-scoped**: allowlist AST diturunkan di bawah 5.1 dan tidak otomatis sahih di PS 7 (mis. `??` memetakan ke `BinaryExpressionAst` yang ada di allowlist). Karena itu gate **wajib** dijalankan di 5.1. | Didokumentasikan sebagai batas (§6). |
| PS7-05 | Gate **tidak** mengunci guard runtime-engine milik collector: mutan yang menghapus guard `$PSVersionTable` (Desktop/5.1) tetap lolos gate, padahal PASS read-only hanya sah untuk engine yang mem-parse. | **Diperbaiki, lalu diperkeras dua kali** (lihat di bawah): guard kini diperiksa **secara struktural**, bukan teks; review adversarial atas pengerasan itu menutup tiga celah lagi (A-1, A-2, A-4). Temuan di collector (A-3) diperbaiki di collector v0.2.1, bersama `#Requires -Version 5.1 -PSEdition Desktop` (lihat di bawah). |

Hal yang dimunculkan verifier sebagai "mungkin terlewat", lalu diperiksa: cek byte non-ASCII di gate sudah mendahului divergensi decode 5.1-vs-7; `CreateDirectory` adalah mutasi filesystem pertama (sesudah `throw`); delta `ConvertTo-Json` antar-edisi akan mengubah bentuk evidence bila PS 7 diaktifkan; `Set-StrictMode -Version Latest` jalan sebelum cek edisi (tidak berdampak, karena guard tetap menolak).

**Pengerasan PS7-05 (self-check sesudah commit pertama).** Perbaikan pertama hanya mencari **teks** kondisi guard di source. Probe parse-only (mutan tidak pernah dijalankan) membuktikan itu lemah: **4 dari 5** mutan yang mematikan guard tetap PASS — teks guard hanya di komentar, guard di cabang mati `if ($false) { … }`, guard tanpa `throw`, dan guard dipindah ke sesudah semua query host. (Yang kelima, guard di fungsi yang tak pernah dipanggil, sudah ditolak aturan helper lama.) Penggantinya adalah aturan struktural di gate (seksi 5):

- **R1 — bentuk:** tepat satu statement top-level badan skrip (berjalan tanpa syarat, berurutan) berbentuk `if (<kondisi terreview>) { throw <pesan> }`: satu klausa, tanpa `else`/`elseif`, tanpa `trap`, badan satu `throw`. Pesannya hanya boleh menggabungkan literal string (tanpa variabel atau subexpression) dengan `+` dan kurung; penolakan LanguageMode boleh membaca `$ExecutionContext.SessionState.LanguageMode`. Tidak boleh ada assignment, konversi, method, atau perintah di dalamnya (A-1, lihat review di bawah).
- **R2 — urutan:** sebelum guard harus ada **persis** urutan pre-flight terreview, tidak lebih dan tidak kurang (A-2). Sejak v0.2.1 urutannya `$ErrorActionPreference = "Stop"`, penolakan LanguageMode (bentuk sama dengan R1), pin `PSModulePath`, lalu `Set-StrictMode -Version Latest` (A-3). Sebelumnya `$ErrorActionPreference = "Stop"` berada di urutan terakhir.
- **R3:** tidak ada blok `begin`/`process`/`dynamicparam` (jalan sebelum badan skrip).
- **R4 — binding parameter:** default parameter hanya default CaseId terreview (`[guid]::NewGuid()`); tidak ada script block atau perintah di blok param.
- **R5:** tidak ada parameter yang membayangi `$PSVersionTable` atau `$ExecutionContext` (input kedua penolakan pre-flight). Nama parameter dibandingkan tanpa scope, dan nama ber-scope seperti `$script:X` ditolak (A-4).

Dikunci oleh **10 mutan** `engine-guard-*` (plus `drop-engine-guard`). Terhadap gate commit `61f4e91`, **9 dari 10** mutan itu lolos (exit 0); hanya `engine-guard-param-validatescript` yang ditolak, oleh allowlist atribut. Analisis *load-bearing* (daftar pelanggaran lengkap per mutan pada gate sekarang): R1, R2, R3, R5, dan pin default R4 masing-masing menjadi **satu-satunya** penangkap mutannya. Dua mutan mewakili perubahan yang tampak wajar, bukan bentuk serangan buatan: query CIM yang sah dipindah ke **sebelum** guard (R2), dan default CaseId diganti `[Environment]::MachineName` (R4). Yang kedua juga akan menulis **hostname** ke `case_id` evidence, padahal CaseId tidak boleh memuatnya. Klausa script block/perintah R4 bersifat *defense-in-depth*: `ValidateScript` sudah ditolak allowlist atribut, dan perintah di default sudah ditolak aturan "pin `PSModulePath` sebelum perintah pertama". Semua 117 file korpus negatif tetap ditolak gate yang diperkeras (exit 2 = 111, exit 3 = 6; tidak ada exit 1/crash).

Sekalian ditemukan kerapuhan harness: suite menangkap output lewat `Out-String`, yang membungkus baris panjang pada lebar host (±120 kolom saat di-redirect), sehingga pola `Expect` di ujung baris panjang tidak pernah cocok. Penangkapan output gate (in-process dan proses terpisah) dan output collector pada uji penolakan kini memakai `Out-String -Width 4096`.

**Review adversarial atas pengerasan** (2 reviewer + 2 verifier, effort medium, ±8 menit). Ada 7 temuan dan semuanya dikonfirmasi verifier; tidak ada yang dibantah:

| ID | Tingkat | Temuan | Status |
|---|---|---|---|
| A-1 | high | Pesan `throw` guard boleh memuat assignment, mis. `throw ($ErrorActionPreference = "SilentlyContinue")`, juga bentuk cast. Windows PowerShell 5.1 melewati `throw` tingkat skrip bila preferensinya `SilentlyContinue`/`Ignore`, jadi guard tidak menolak, tetapi gate tetap PASS. Probe parser menemukan bentuk lain tanpa kurung: `throw $ErrorActionPreference = "Ignore"`. Refusal LanguageMode punya celah yang sama. | **Ditutup** (R1: pesan hanya dari literal). |
| A-2 | medium | Aturan pre-flight lama tidak mewajibkan ada dan urutan. `$ErrorActionPreference = "Stop"` bisa dihapus, dipindah ke sesudah guard, atau diganti `SilentlyContinue` dan gate tetap PASS. Akibatnya `-ErrorAction SilentlyContinue` dari pemanggil (skrip `[CmdletBinding()]`), atau preferensi yang diwarisi skrip yang dijalankan dengan `&`, membuat guard terlewati. | **Ditutup** (R2: urutan persis). |
| A-3 | low (sudah ada sebelumnya) | Di **collector**, refusal LanguageMode (statement pertama) berjalan **sebelum** `$ErrorActionPreference = "Stop"` (statement keempat). Dengan `-ErrorAction SilentlyContinue` di ConstrainedLanguage, refusal itu terlewati; verifier mengonfirmasinya dengan skrip mainan di ConstrainedLanguage. | **Diperbaiki di collector v0.2.1**: `$ErrorActionPreference = "Stop"` kini statement pertama, dan gate mengunci urutan baru (R2). Lihat "Perbaikan A-3" di bawah. |
| A-4 | info | Cek parameter memakai nama ber-scope: `$script:PSVersionTable` lolos cek pembayangan. Tidak berbahaya saat runtime (binding gagal karena variabel read-only). | **Ditutup** (R5: nama tanpa scope; nama ber-scope ditolak). |
| B-1 | medium | Dijalankan dari Git Bash (`TERM=xterm-256color`), `pwsh` mewarnai error view dengan escape ANSI (terukur: 53 byte ESC per run; 0 dengan `NO_COLOR=1`), sehingga `refuse-powershell7` gagal palsu (95/96). Gagalnya ke arah aman (fail-closed). | **Ditutup**: uji penolakan menjalankan `pwsh` dengan `NO_COLOR=1` dan membuang escape yang tersisa. Kedua suite kini lulus dari host PowerShell **dan** dari Git Bash. |
| B-2 | low | Angka korpus usang ("116 … exit 2 = 110") di `PROGRESS.md` dan `docs/06`. | **Diperbaiki.** |
| B-3 | info | Paragraf di atas menyebut "Dua di antaranya…" lolos gate lama, padahal 9 dari 10; dan "Ketiga penangkapan output gate", padahal satu di antaranya menangkap output collector. | **Diperbaiki** (angka diukur ulang, lihat di atas). |

Dikunci oleh **10 mutan tambahan**:
- A-1: `engine-guard-throw-assign-eap`, `-throw-cast-assign-eap`, `-throw-bare-assign-eap`, `-throw-subexpression`, dan `language-mode-throw-assign-eap`.
- A-2: `engine-guard-eap-after`, `-eap-removed`, `-eap-continue`.
- A-4: `engine-guard-param-shadow-scoped`, `param-scope-qualified-name`.

Terhadap gate commit `61f4e91`, 9 dari 10 mutan ini lolos (exit 0); hanya `-throw-subexpression` yang ditolak, oleh aturan global tipe node `SubExpressionAst`. Pada gate sekarang semuanya ditolak, dan aturan barunya menjadi **satu-satunya** penangkap untuk 8 dari 10. Dua pengecualian:
- `-throw-subexpression` juga kena aturan `SubExpressionAst`.
- `-param-shadow-scoped` kena aturan nama ber-scope dan aturan pembayangan. `Expect`-nya mengunci aturan pembayangan, sehingga regresi ke nama ber-scope tetap ketahuan.

Keputusan desain: bentuk yang aman tetapi bukan literal murni (mis. string expandable `"$CaseId …"`) **sengaja ikut ditolak** di pesan guard. String expandable bisa memuat subexpression yang menjalankan kode, dan pesan penolakan tidak butuh nilai dinamis selain mode bahasa.

**Perbaikan A-3 dan `#Requires` (collector v0.2.1).** Pemilik host memilih memperbaiki A-3 daripada membiarkannya sebagai batas. Karena perbaikan itu pasti mengubah digest collector, dua perubahan collector yang sudah direncanakan digabung dalam satu revisi. Digest berubah dari v0.2.0 `b90c2fa1…` menjadi v0.2.1 `25453797…`. Selain nomor versi dan komentar, perubahannya hanya tiga:

- **`$ErrorActionPreference = "Stop"` menjadi statement pertama**, sebelum refusal LanguageMode. Refusal itu tidak memanggil perintah apa pun, jadi urutan baru tidak melonggarkan aturan "pin `PSModulePath` sebelum perintah pertama".
- **Baris `#Requires -Version 5.1 -PSEdition Desktop` ditambahkan.** PS 7 kini menolak skrip **sebelum** binding parameter, dengan pesan PowerShell sendiri ("…contained a "#requires" statement for PowerShell editions 'Desktop'…", exit 1). Default parameter dan badan skrip tidak sempat jalan. Guard runtime-engine di pre-flight tetap ada sebagai lapis kedua. Engine di bawah 5.1 secara desain juga ditolak, tetapi **tidak diuji**: engine PowerShell 2.0 tidak bisa berjalan di host ini karena .NET 2.0/3.5 tidak terpasang.
- **Pesan penolakan PS 7** berubah dari "PowerShell 7 is not audited yet" menjadi "PowerShell 7 was audited and is deliberately rejected (docs/10)", sesuai keputusan di bawah.

Jalur koleksi tidak berubah. Run non-elevated v0.2.1 (§5) menghasilkan 74 pasangan status/path yang sama persis dengan run v0.2.0.

Probe A-3 dijalankan di runspace ConstrainedLanguage dengan repo sintetis. Pada kedua versi, file marker tidak berubah dan tidak ada file yang ditulis:

| Pemanggilan | v0.2.0 | v0.2.1 |
|---|---|---|
| polos | refusal LanguageMode | refusal LanguageMode |
| `-ErrorAction SilentlyContinue` | refusal **terlewati**; skrip baru berhenti belakangan oleh error tipe khas ConstrainedLanguage | refusal LanguageMode |
| `-ErrorAction Ignore` | refusal **terlewati**, sama seperti baris di atas (ditambah satu error lain soal nilai `Ignore`) | refusal LanguageMode |
| `$ErrorActionPreference = "SilentlyContinue"` diwarisi lewat `&` | refusal **terlewati**, dan pemanggil **tidak menerima exception sama sekali** | refusal LanguageMode |
| warisan yang sama, tetapi pemanggil memakai `try/catch` | refusal tertangkap | refusal tertangkap |

Perubahan di gate:
- **R0 (baru):** collector wajib mendeklarasikan `#Requires -Version 5.1 -PSEdition Desktop`, dan **tidak boleh** ada klausa `#Requires` lain. Aturannya berupa allowlist atas properti `ScriptRequirements`: selain versi dan edisi, semua properti wajib kosong, dan properti yang tidak dikenal dianggap terisi. Larangan klausa lain ditambahkan sesudah review (D-1, di bawah).
- **R2** mengunci urutan baru dan kini melaporkan statement **pertama** yang menyimpang ("statement N should be: …"). Satu perubahan menghasilkan satu pelanggaran, bukan berantai.
- Gate PASS pada v0.2.1 dengan ringkasan yang sama: 125 perintah, 91 pemanggilan member, 2 blok C#.

Dikunci oleh:
- **6 mutan baru:** `language-mode-before-eap` (urutan v0.2.0), `requires-dropped`, `requires-version-lowered`, `requires-edition-core`, `requires-run-as-administrator`, dan `requires-shellid`. Masing-masing ditolak dengan tepat satu pelanggaran, dari aturan sasarannya. `language-mode-before-eap` masih **lolos** gate commit `1cfecad` (exit 0); jadi mutan itu memang mewakili celah A-3 yang kini tertutup.
- **5 mutan yang disesuaikan ke urutan baru:** `engine-guard-eap-after`, `-eap-removed`, `-eap-continue`, `language-mode-throw-assign-eap`, dan `engine-guard-after-host-query`.
- **Unit collector:**
  - `refuse-powershell7` kini mengharapkan penolakan `#Requires`, sekaligus memastikan teks "No data was collected" **tidak** muncul, yang berarti badan skrip tidak jalan;
  - `refuse-powershell7-engine-guard` menjalankan salinan collector tanpa `#Requires` untuk menguji lapis kedua;
  - 3 varian ConstrainedLanguage baru (`-ErrorAction SilentlyContinue`, `-ErrorAction Ignore`, dan preferensi warisan). Ketiganya *load-bearing*: menurut probe di atas, ketiganya gagal pada v0.2.0.

**Review adversarial atas perbaikan A-3** (2 reviewer + 1 verifier, effort medium, ±2 menit):
- **Reviewer kode: tidak ada cacat.** Probenya memakai skrip sintetis dengan bentuk pre-flight yang sama. Bentuk A-3 lain tetap berujung penolakan: `$PSDefaultParameterValues` dengan `*:ErrorAction`, `-ErrorAction Inquire`, dot-source dengan preferensi `Ignore`, dan preferensi `SilentlyContinue` yang ReadOnly/AllScope. Bila pemanggil memakai `trap { continue }` atau `try/catch`, penolakan tertangkap di sisi pemanggil, dan badan skrip tetap tidak lanjut. Varian `#Requires` juga diuji di `pwsh`: huruf kecil, dua baris terpisah, di dalam fungsi atau scriptblock, di dalam komentar blok atau here-string. Setiap bentuk yang diloloskan R0 memang ditolak PowerShell 7; bentuk di dalam komentar atau here-string ditolak R0, dan `pwsh` memang menjalankannya. Bentuk duplikat dan kontradiktif adalah parse error (gate exit 3). Satu catatan: R0 menolak `#Requires -Version 5.1.0` yang setara. Ini ketat ke arah aman, jadi dibiarkan.
- **D-1 (info, dikonfirmasi verifier):** dokumen menyebut R0 mewajibkan *tepat* deklarasi itu, padahal kode hanya mengecek versi dan edisi, sehingga `#Requires -RunAsAdministrator` tambahan lolos. Tidak berdampak keamanan, karena klausa tambahan hanya menambah syarat. **Yang diperbaiki kodenya, bukan kalimatnya**, sesuai prinsip allowlist proyek: R0 kini menolak klausa lain (lihat R0 di atas), dikunci `requires-run-as-administrator` dan `requires-shellid`. Perubahan ini hanya di gate; digest collector tidak berubah.

Konsekuensinya, kedua run elevated pemilik host di §5 (v0.2.0) perlu diulang dengan v0.2.1. Pemilik host sudah mengulangnya, dan hasilnya identik per status/path dengan run v0.2.0 (§5).

**Keputusan: tetap menolak PowerShell 7.** Mengaktifkannya menuntut, minimal: (a) strategi `PSModulePath` untuk modul CDXML yang tidak ada di path PS 7 tanpa memicu compat shim (F1/F2), (b) review ulang C# tertanam di bawah Roslyn (F4), dan (c) validasi ulang allowlist AST gate di bawah PS 7 (F5). Sampai itu dikerjakan, kedua tool menolak PS 7 sesuai desain, kini dikunci regression test (bukan sekadar spesifikasi).

## 4. Perubahan

### 4.1 Collector `Collect-LapisIdBaseline.ps1` v0.2.1

- **Runtime:** hanya Windows PowerShell 5.1 Desktop x64. Sejak v0.2.1 skrip mendeklarasikan `#Requires -Version 5.1 -PSEdition Desktop`, sehingga PowerShell 7 menolaknya sebelum binding parameter. Guard runtime-engine di pre-flight, dengan pesan eksplisit (diaudit; ditolak secara sadar — §3.5), menjadi lapis kedua.
- **Pre-flight**, berurutan:
  1. `$ErrorActionPreference = "Stop"`, agar setiap penolakan di bawahnya benar-benar menghentikan skrip (sejak v0.2.1, A-3).
  2. ConstrainedLanguage ditolak.
  3. `PSModulePath` dipin.
  4. StrictMode.
  5. Cek edisi, arsitektur OS, dan proses 64-bit (PowerShell 32-bit ditolak).
  6. Validasi `-CaseId`.
  7. Resolusi `-OutputPath` lewat lokasi PowerShell, hanya FileSystem provider.
  8. UNC/drive jaringan ditolak sebelum ada akses.
  9. Di dalam repo, wajib di bawah `lab-output\`.
  10. File yang sudah ada wajib `-Force`.
- **Sumber default:** CIM dengan `-OperationTimeoutSec 120`, `NetAdapter\Get-NetAdapter -IncludeHidden` (tanpa timeout), dan SMBIOS mentah dari WMI yang diparse di PowerShell sesuai DSP0134.
- **Run default tidak mengompilasi kode.** `Add-Type` hanya dipakai pada opt-in `-IncludeFirmwareTableApi` (RSMB cross-check) dan `-IncludeTpmPublic` (`PCP_EKPUB`).
- **Tulisan:** run default hanya menulis file evidence dan foldernya. Dua switch `Add-Type` juga membuat compiler C# menulis lalu menghapus file sementara di `%TEMP%`, berisi sumber C# yang sudah direview dan assembly-nya, tanpa data host.
- **Status:** setiap path tercatat tepat satu kali dengan status eksplisit (`observed`/`unavailable`/`unsupported`/`error`/`absent`). Nilai kosong tidak pernah tercatat `observed`.
- **Hasil:** collector mencetak jumlah per status, sha256 evidence, dan sha256 sumbernya.
- **Exit 1** punya tiga arti:
  - pre-flight menolak ("No data was collected"): tidak ada file yang ditulis;
  - penulisan akhir ditolak karena file evidence muncul selama koleksi dan `-Force` tidak dipakai: hasil run tidak ditulis;
  - koleksi tidak lengkap (`collector.aborted.<seksi>`): file tetap ditulis, tetapi tidak boleh dipakai sebagai baseline.

### 4.2 Gate `audit-collector-readonly.ps1`

Gate tetap **statis**: mem-parse collector dengan AST PowerShell dan tidak pernah menjalankannya. Gate kini berupa **allowlist**; semua hal berikut harus tercantum persis:

- perintah lengkap dengan nama modul, beserta parameternya;
- query CIM sebagai kombinasi namespace, kelas, dan filter;
- tipe .NET;
- pemanggilan member statis dan instance, dengan argumen path dipin;
- receiver untuk `GetString`, `GetBytes`, dan `ComputeHash`;
- target assignment;
- pin `PSModulePath`: tepat satu, top-level, sebelum perintah pertama;
- guard runtime-engine collector (penolakan `$PSVersionTable` Desktop/5.1), diperiksa **secara struktural** (PS7-05, §3.5):
  - tepat satu `if (<kondisi terreview>) { throw … }` top-level, dengan pesan yang hanya menggabungkan literal string;
  - collector mendeklarasikan `#Requires -Version 5.1 -PSEdition Desktop`, tanpa klausa `#Requires` lain (R0, sejak v0.2.1);
  - sebelumnya persis urutan pre-flight terreview, yang diawali `$ErrorActionPreference = "Stop"` (sejak v0.2.1);
  - tanpa blok `begin`/`process`/`dynamicparam`;
  - binding parameter tidak menjalankan apa pun selain default CaseId terreview;
  - tanpa parameter yang membayangi `$PSVersionTable`/`$ExecutionContext`, dan tanpa nama parameter ber-scope.

  Tanpa itu, PASS read-only tidak sah karena hanya berlaku untuk engine yang mem-parse;
- jenis statement/ekspresi: hanya 41 tipe node AST yang dipakai collector;
- tidak ada pipeline yang meneruskan input ke perintah;
- DLL, `extern`, dan identifier C# tertanam (lexer C#, pasangan DllImport/extern, 80 identifier);
- teks setiap blok C#, dipin dengan SHA-256 versi yang sudah direview.

Selain itu = pelanggaran (exit 2). Error parse = exit 3. Runtime tidak didukung atau target tidak ditemukan = exit 1, tanpa verdict. Redirection, invocation dinamis non-literal, dan `using module` ditolak. Gate juga menolak runtime selain Windows PowerShell 5.1 Desktop, dan mencetak sha256 LF-normalised collector.

### 4.3 Test baru dan tooling Python

- `tests/powershell/Test-ReadOnlyGate.ps1`: suite mutasi. Collector asli harus PASS, dan setiap mutan harus ditolak dengan alasan yang ditargetkan. Total **188 cek**: 180 mutan (termasuk `drop-engine-guard` dan 26 mutan guard runtime-engine untuk PS7-05, review-nya, dan perbaikan A-3 beserta review-nya), 3 varian positif, perintah default terdokumentasi, dan 4 cek exit code/runtime (termasuk `refuse-powershell7-gate`: gate di bawah `pwsh` → exit 1; di-skip bila `pwsh` tidak ada). Mode mutan `REPLACE` menerima edit kedua opsional (`Find2`/`Text2`) untuk memindah statement atau menutup blok. Output gate ditangkap dengan `Out-String -Width 4096` agar baris panjang tidak terbungkus.
- `tests/powershell/Test-CollectorUnits.ps1`: **100 cek** tanpa query host:
  - helper collector;
  - 31 kasus parser SMBIOS sintetis;
  - kompilasi kedua blok C# (namespace diganti);
  - 9 kasus `TpmPublic.CheckRsaPublic` sintetis (Export tidak pernah dipanggil);
  - 10 penolakan pre-flight lewat proses anak di repo sintetis sementara, termasuk proses PowerShell 32-bit dan dua kasus PowerShell 7: `refuse-powershell7` (ditolak `#Requires`) dan `refuse-powershell7-engine-guard` (salinan tanpa `#Requires`, menguji guard lapis kedua). Kasus 32-bit dan PS 7 di-skip bila SysWOW64/`pwsh` tidak ada; pada host §1 semuanya jalan. Proses anak dijalankan dengan `NO_COLOR=1`, dan escape ANSI yang tersisa dibuang sebelum pesan dicocokkan (B-1). Karena itu suite juga lulus bila dijalankan dari Git Bash, tempat `TERM` diset;
  - 4 penolakan ConstrainedLanguage lewat runspace: polos, `-ErrorAction SilentlyContinue`, `-ErrorAction Ignore`, dan preferensi `SilentlyContinue` yang diwarisi lewat `&` (A-3).
- Python (tetap kompatibel 3.9):
  - reader JSON bersama: tolak kunci duplikat dan UTF-16/32;
  - validasi status dan nilai kosong;
  - klasifikasi kejujuran yang ketat;
  - perintah `summary`;
  - `baseline` FAIL untuk evidence host yang tidak lengkap;
  - normalisasi MAC ketat;
  - EK via SPKI SHA-256;
  - `persistence` mewajibkan `case_id` berbeda dan `collected_at` lebih lambat;
  - writer LF;
  - fixture deterministik dari profil yang sudah di-commit.
- Hasilnya unit test 30 → **75**, dan negative control self-test 10 → **11**.

## 5. Hasil aktual (2026-12-14, host §1)

| Pemeriksaan | Hasil |
|---|---|
| Gate, perintah terdokumentasi tanpa `-Path` | **PASS**, exit 0. Ringkasan: 125 perintah, 91 pemanggilan member, 2 blok C#. sha256(LF) collector v0.2.1 `254537972fa5e971dc793fcbbdf6a63d7067ed2450310dee7cc658d7ed6ef738`. Sebelum perbaikan A-3, gate juga PASS pada v0.2.0 (`b90c2fa1bd22e1588230f63fcf910527162ecedc9e1456061de7594a06833281`). |
| `Test-ReadOnlyGate.ps1` | **PASS** 188 cek; 180 mutan ditolak dengan alasan yang ditargetkan (termasuk `drop-engine-guard` dan 26 mutan guard runtime-engine dari pengerasan PS7-05, review-nya, dan perbaikan A-3 beserta review-nya), plus `refuse-powershell7-gate` (gate di bawah `pwsh` → exit 1). Lulus dari host PowerShell dan dari Git Bash. |
| Korpus negatif: 117 file (parse-only, tidak pernah dieksekusi) | Run awal menghitung 116 sampel. Semuanya ditolak, baik oleh gate sebelum review akhir maupun gate final: exit 2 = 110, exit 3 = 6 pada kedua run. Sampel ditulis untuk desain lama, jadi sebagian ditolak karena alasan insidental. Setelah pengerasan PS7-05, gate dijalankan ulang atas seluruh **117 file** di folder korpus (folder juga memuat probe file kosong dan parse-error): semua ditolak, exit 2 = 111, exit 3 = 6, **tanpa exit 1** (aturan baru tidak crash pada bentuk AST tak lazim). Hasilnya sama setelah perbaikan review (A-1/A-2/A-4) dan setelah perbaikan A-3 (R0 dan urutan R2 baru). |
| `Test-CollectorUnits.ps1` | **PASS** 100 cek. Termasuk `refuse-powershell7`: collector di bawah `pwsh` ditolak `#Requires` (exit 1), badan skrip tidak jalan, dan tidak ada file ditulis. Juga termasuk 4 penolakan ConstrainedLanguage (A-3). Lulus dari host PowerShell dan dari Git Bash (`TERM=xterm-256color`). |
| `lapisid_profiles.py validate` | **PASS** |
| `python -m unittest discover -s tests/unit` | **75 OK**; juga OK di bawah `-W error -X dev`. |
| `lapisid_diff.py self-test` | **PASS_NEGATIVE_CONTROLS**, 11 kontrol. |
| `compare` fixture leak (`--allow-fixtures`) | **FAIL** (exit 1) sesuai harapan: leak NIC permanent terdeteksi. |
| Kompatibilitas Python 3.9 | Tata bahasa OK: 5 file diparse dengan `ast.parse(feature_version=(3, 9))`. API pustaka hanya diperiksa manual; tidak ada interpreter 3.9 di host ini. |

**Run terkontrol collector (non-elevated, tanpa opt-in, collector v0.2.0).**

Perintah: `powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.nonelevated.json`. Run final menambahkan `-Force`, karena file dari run pertama sudah ada.

- Exit 0, ±10 detik.
- 74 observasi: **observed 48, unavailable 13, unsupported 12, error 1, absent 0**.
- `collection_complete=true`, `elevated=false`.
- sha256 sumber di evidence (`b90c2fa1…`) sama dengan digest gate.
- Run pertama, sebelum review akhir (sumber `c5533ee6…`), memberi 73 observasi dengan 11 `unsupported`. Selisihnya hanya baris `tpm.cert.metadata` yang baru (COL-3).

Rincian status:
- **1 `error`:** `wmi.tpm.properties` (AccessDenied). Ini wajar tanpa elevasi.
- **13 `unavailable`:**
  - `raw.smbios.type2.asset_tag`: firmware mengosongkan field ini.
  - 12 baris `nic.active.N`/`nic.permanent.N`: adapter tersembunyi tanpa alamat MAC.
- **12 `unsupported`:**
  - jalur yang memang belum diimplementasi: 4 protokol storage, PSN CPU, command TPM, raw NV sertifikat TPM, USB descriptor, NIC EEPROM;
  - tiga jalur opt-in yang switch-nya tidak dipakai: `raw.smbios.rsmb_crosscheck`, `tpm.ek.rsa_public`, `tpm.cert.metadata`.

`lapisid_diff.py summary` dan `baseline` atas file itu: **PASS**, `evidence_kind=host-collected`.

**Konsistensi tanpa nilai.** Skrip pembanding mencetak boolean saja. Pembandingan ini dihitung pada run pertama; kode SMBIOS dan WMI tidak berubah sesudahnya.
- serial SMBIOS mentah Type 1/2/3 sama persis dengan nilai WMI;
- Type 4 Version sama dengan `cpu.brand_string.0`;
- `raw.smbios.uuid_le` sama dengan `wmi.system.uuid` **hanya** bila tiga field pertamanya dibaca little-endian (dibaca big-endian: tidak sama).

Ini konsisten dengan DSP0134 2.6+ dan dengan aturan endianness proyek. Ini bukti L1 (perangkat lunak atas data nyata), **bukan** bukti mediasi.

Nilai digest evidence sengaja tidak dicantumkan. File evidence tetap privat di `lab-output/` (di-ignore Git).

**Run ulang non-elevated dengan collector v0.2.1 (agen).** Sesudah perbaikan A-3 (§3.5), agen menjalankan perintah yang sama dari sesi non-elevated dengan `-OutputPath .\lab-output\baseline.v021.nonelevated.json` (file baru, tanpa `-Force`).

- Exit 0, ±9 detik.
- 74 observasi: **observed 48, unavailable 13, unsupported 12, error 1, absent 0**; `collection_complete=true`, `elevated=false`.
- sha256 sumber di evidence (`25453797…`) sama dengan digest gate; `collector.version` = 0.2.1.
- 74 pasangan status/path **sama persis** dengan run v0.2.0. Pembandingannya memakai keluaran `summary`, yang tidak memuat nilai; selisihnya 0. Satu-satunya `error` tetap `wmi.tpm.properties` (AccessDenied).
- `summary`: **PASS**. `baseline`: exit 0, "syntax-valid; scope and hardware success not evaluated".

**Run elevated oleh pemilik host (tanpa opt-in, collector v0.2.0).** Pemilik host menjalankan perintah terdokumentasi dari Windows PowerShell 5.1 64-bit "Run as Administrator" (UAC), dengan `-OutputPath .\lab-output\baseline.elevated.json`. Yang dilaporkan hanya baris status dan keluaran `summary`. Agen tidak menjalankan run elevated.

- Selesai normal: `collection_complete=true`, `elevated=true`, tanpa baris `Aborted sections`. Exit code tidak tercantum di laporan.
- 74 observasi: **observed 49, unavailable 13, unsupported 12, error 0, absent 0**.
- sha256 sumber di evidence (`b90c2fa1…`) sama dengan digest gate; ketiga switch opt-in `false`.
- `summary`: **PASS**, `evidence_kind=host-collected`. `baseline` (dijalankan agen; keluaran tanpa nilai): exit 0, "syntax-valid; scope and hardware success not evaluated".
- Satu-satunya perbedaan dengan run non-elevated: `wmi.tpm.properties` berubah dari `error` (AccessDenied) menjadi `observed`. Path `unavailable` dan `unsupported` sama persis, termasuk tiga jalur opt-in yang tetap `unsupported` karena switch-nya tidak dipakai.

**Run elevated + ketiga switch opt-in oleh pemilik host (collector v0.2.0).** Pemilik host mengulang perintah terdokumentasi dengan `-OutputPath .\lab-output\baseline.optin.json -IncludeFirmwareTableApi -IncludeTpmPublic -IncludeTpmCertificateMetadata`, elevated. Yang dilaporkan hanya baris status dan keluaran `summary`.

- Selesai normal: `collection_complete=true`, `elevated=true`, tanpa baris `Aborted sections`.
- 74 observasi: **observed 51, unavailable 14, unsupported 9, error 0, absent 0**.
- sha256 sumber di evidence (`b90c2fa1…`) sama dengan digest gate; ketiga switch opt-in `true`.
- `summary`: **PASS**, `evidence_kind=host-collected`.
- Perbedaan dengan run elevated tanpa opt-in — tepat tiga jalur opt-in berpindah dari `unsupported`:
  - `raw.smbios.rsmb_crosscheck` → **observed**: tabel SMBIOS dari `GetSystemFirmwareTable('RSMB')` cocok dengan tabel WMI (note kosong, tanpa flag selisih). Blok C# `FirmwareTable` berjalan di hardware nyata.
  - `tpm.ek.rsa_public` → **observed**: EK publik RSA dibaca via `PCP_EKPUB` (bagian publik saja). Blok C# `TpmPublic` berjalan di hardware nyata.
  - `tpm.cert.metadata` → **unavailable** ("Query returned no value"): host ini tidak memuat sertifikat EK, jadi proyeksi field sertifikat (perbaikan A8/B4) belum teruji dengan sertifikat nyata. Jalur ini gagal-aman ke `unavailable`, bukan `error` atau dump objek.
- Jadi kedua blok C# opt-in (`FirmwareTable` dan `TpmPublic`; switch ketiga memakai cmdlet, bukan C#) kini sudah dikompilasi **dan** berjalan sekali di hardware nyata. Sebelumnya keduanya hanya diuji kompilasi, dan `CheckRsaPublic` diuji dengan data sintetis. Asumsi read-only P/Invoke tetap review manual.

**Run ulang elevated dengan collector v0.2.1 oleh pemilik host.** Kedua run elevated di atas memakai collector v0.2.0 (`b90c2fa1…`). Perbaikan A-3 tidak mengubah jalur koleksi, tetapi digest sumber berubah, jadi pemilik host mengulang kedua run dengan v0.2.1 dari Windows PowerShell 5.1 64-bit "Run as Administrator". Di sesi yang sama ia lebih dulu menjalankan gate. Yang dilaporkan hanya baris status dan keluaran `summary`; agen tidak menjalankan run elevated.

- **Gate:** PASS, sha256(LF) `25453797…`. Ringkasannya sama dengan run agen: 125 perintah, 91 pemanggilan member, 2 blok C#.
- **Tanpa opt-in** (`-OutputPath .\lab-output\baseline.v021.elevated.json`):
  - 74 observasi: **observed 49, unavailable 13, unsupported 12, error 0, absent 0**;
  - `collection_complete=true`, `elevated=true`, `collector.version` 0.2.1;
  - sha256 sumber di evidence sama dengan digest gate; ketiga switch opt-in `false`.
- **Dengan ketiga switch opt-in** (`-OutputPath .\lab-output\baseline.v021.optin.json`):
  - 74 observasi: **observed 51, unavailable 14, unsupported 9, error 0, absent 0**;
  - `collection_complete=true`, `elevated=true`;
  - sha256 sumber di evidence sama dengan digest gate; ketiga switch opt-in `true`;
  - `raw.smbios.rsmb_crosscheck` dan `tpm.ek.rsa_public` → `observed`; `tpm.cert.metadata` → `unavailable`, sama seperti di v0.2.0.

  Kedua blok C# opt-in dengan demikian sudah berjalan dua kali di hardware nyata.
- **`summary`** (dilaporkan pemilik host): **PASS** pada kedua file. **`baseline`** (dijalankan agen; keluaran tanpa nilai): exit 0, "syntax-valid; scope and hardware success not evaluated", juga pada kedua file.
- **Pembandingan dengan run v0.2.0 yang setara,** lewat keluaran `summary` yang tidak memuat nilai: pada kedua pasangan, 74 pasangan status/path **identik**, dan catatan (note) per path juga sama, dengan selisih 0. Jadi perbaikan A-3 tidak mengubah hasil koleksi di host ini, sesuai harapan.

`case_id` dan digest evidence run ini sengaja tidak dicantumkan.

## 6. Batas dan yang belum diuji

- **PowerShell 7 diaudit (§3.5); ditolak secara sadar (keep rejecting).** Collector dan gate menolak runtime selain Windows PowerShell 5.1 Desktop, kini dikunci regression test: `refuse-powershell7` (lewat `#Requires`), `refuse-powershell7-engine-guard` (lapis kedua), `refuse-powershell7-gate`, `drop-engine-guard`, dan 26 mutan untuk aturan struktural PS7-05, review-nya, dan perbaikan A-3 beserta review-nya. Penolakan ini bukan kelalaian: di bawah PS 7 `CimCmdlets` ter-resolve native sehingga collector **tidak** inert (F2), dan bukti allowlist gate bersifat engine-scoped (F5). Mengaktifkan PS 7 menuntut strategi `PSModulePath` untuk modul CDXML, review ulang C# di bawah Roslyn, dan validasi ulang allowlist AST di bawah PS 7 — belum dikerjakan. Asumsi read-only P/Invoke dan perilaku `GetSystemFirmwareTable`/`NCrypt*` di PS 7 juga belum diuji runtime (tool menolaknya sebelum sampai ke sana).
- **Ketiga switch opt-in sudah dijalankan** oleh pemilik host, elevated: sekali dengan collector v0.2.0 dan sekali dengan v0.2.1 (§5). Pada kedua run, `raw.smbios.rsmb_crosscheck` dan `tpm.ek.rsa_public` → `observed`, sedangkan `tpm.cert.metadata` → `unavailable`. Host ini tidak memuat sertifikat EK, jadi jalur proyeksi field sertifikat belum teruji dengan data nyata. Kedua blok C#-nya kini sudah berjalan di hardware nyata selain diuji kompilasi; asumsi read-only P/Invoke tetap review manual. Agen tidak menjalankan run elevated.
- **Aturan struktural baru di gate belum diserang secara independen.** Aturan itu adalah allowlist tipe node, larangan pipeline, dan pin SHA-256 C#. Putaran serangan kedua tidak berjalan (§3.4), jadi cakupannya saat ini adalah 180 mutan, korpus 117 file, dan pembacaan kode. Pengecualian: aturan guard runtime-engine (PS7-05) sudah melewati dua putaran review adversarial (§3.5). Putaran pertama menemukan 7 masalah, dan ketujuhnya sudah ditutup; A-3 ditutup di collector v0.2.1. Putaran kedua, atas perbaikan A-3, menemukan 1 masalah wording (D-1), yang ditutup dengan memperketat R0.
- **Engine di bawah 5.1 tidak diuji.** `#Requires -Version 5.1` secara desain menolaknya sebelum binding parameter, tetapi engine PowerShell 2.0 tidak bisa berjalan di host ini (.NET 2.0/3.5 tidak terpasang).
- **Gate adalah bukti statis.** Gate tidak membuktikan perilaku fungsi native atau provider CIM saat runtime; asumsi read-only P/Invoke (`GetSystemFirmwareTable`, `NCrypt*`) tetap review manual.
- **Pengaman jaringan terbatas.** Penolakan UNC/drive jaringan tidak mendeteksi junction/symlink lokal yang menunjuk ke share.
- **Tanpa timeout:** `Get-NetAdapter` (tidak punya parameter timeout).
- **Path collector ≠ path comparator (D4).** `compare`/`persistence` atas evidence mentah selalu FAIL closed sampai lapisan binding didesain. Keduanya memang belum boleh dijalankan sebelum ada mediasi nyata.
- **Binding USB/NIC** di comparator masih memakai perangkat pertama profil.
- **Pemeriksaan C native:** ditutup sesudah audit. Sejak CHECKPOINT #3.10, `compile-check.sh` (LLVM 23.1.7, Clang 16) dan `test-native.sh` (Clang 16, GCC 13) PASS di host ini.
- **Masih terbuka:** ACL evidence (§3.3). Stub CPUID MSVC ditutup sesudah audit oleh CHECKPOINT #5.5.

Item yang diblokir hardware (#3, #4, #5) tidak disentuh dan tidak diklaim.
