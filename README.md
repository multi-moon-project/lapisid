# LapisID

LapisID adalah implementasi terukur untuk **abstraksi identitas perangkat** pada instalasi Windows x64 yang sudah ada. Early loader UEFI mengaktifkan hypervisor khusus berbasis Intel VT-x atau AMD-V sebelum Windows boot. Modul mediator menyajikan identitas perangkat logis yang stabil tanpa menulis identitas fisik ke perangkat.

> 🧭 **Baru di sini? Mulai dari [Ikhtisar: apa yang dilakukan LapisID](docs/00-ikhtisar.md)** — penjelasan ramah-pemula dengan diagram.

> **Agen AI (mis. Claude Code di Windows): baca [`CLAUDE.md`](CLAUDE.md) lebih dulu** (atau [`AGENTS.md`](AGENTS.md)). Berisi orientasi, batas keras, disiplin kerja, langkah yang bisa dijalankan di Windows sekarang (read-only), dan apa yang masih diblokir hardware.

## Batas dan status

- Bukan instalasi Windows kedua, bukan produk pengelolaan VM, dan tidak menggunakan disk image VM.
- Tidak mengklaim membersihkan malware, firmware, atau instalasi Windows.
- Tidak mengubah EEPROM, firmware, endorsement seed, atau konfigurasi RAID.
- Tidak melakukan Clear TPM dan tidak mengganti sertifikat OEM dengan klaim keaslian baru.
- **Status saat ini: fondasi perangkat lunak.** Collector host, validasi profil, differential checking, dan negative controls dapat diuji. Collector read-only sudah dijalankan pada Windows PowerShell 5.1 nyata, non-elevated dan elevated (termasuk ketiga switch opt-in) (bukti L1, [docs/10](docs/10-windows-runtime-audit-2026-12-14.md)). VMM, UEFI loader, dan mediator adalah kerangka/belum diuji hardware. Belum ada klaim boot Windows atau mediasi perangkat yang berhasil.
- Pengujian boot dan perangkat memerlukan host Windows/UEFI serta perangkat laboratorium khusus. Tidak boleh mencoba boot loader ini pada komputer produksi.

## Isi tahap fondasi

- [Ikhtisar](docs/00-ikhtisar.md): penjelasan ramah-pemula dengan diagram — apa yang dilakukan LapisID.
- [Checkpoint](CHECKPOINT.md): tugas berikutnya (roadmap #3–#5), keputusan yang menunggu pemilik, dan laporan checkpoint terkini; pasangan [PROGRESS.md](PROGRESS.md).
- [Instruksi pemilik sekarang](instruksi-kamu-sekarang.txt): langkah pemilik yang sedang berjalan; sekarang #3.5–#3.7 (memasang SSD lab dan Windows lab).
- [Requirements](docs/01-requirements.md): cakupan, acceptance gates, dan asumsi.
- [Architecture](docs/02-architecture.md): rancangan aktivasi awal, profile controller, dan batas mediasi.
- [Identity matrix](docs/03-identity-matrix.md): sumber, representasi, dan status setiap kelompok identitas.
- [TPM coverage](docs/04-tpm-command-coverage.md): klasifikasi perintah yang harus diterapkan sebelum mediasi.
- [Storage coverage](docs/05-storage-command-coverage.md): rencana controller dan command/response sebelum implementasi mediator.
- [Test plan](docs/06-test-plan.md): baseline, differential, persistensi, dan negative controls.
- [Recovery](docs/07-recovery.md): prosedur rollback, recovery boot, dan syarat keselamatan.
- [Audit 2026-12-14](docs/08-audit-2026-12-14.md): audit internal fondasi, temuan, dan perbaikan.
- [Lab readiness checklist](docs/09-lab-readiness-checklist.md): pre-flight Windows/lab dan langkah read-only yang bisa dijalankan sekarang.
- [Audit runtime Windows 2026-12-14](docs/10-windows-runtime-audit-2026-12-14.md): audit collector, gate, dan tooling Python pada Windows PowerShell 5.1 nyata; temuan, perbaikan, dan hasil aktual (L0/L1).
- [Toolchain UEFI dan Secure Boot](docs/11-uefi-toolchain-secure-boot.md): toolchain, build reprodusibel, dan strategi Secure Boot/signing untuk loader lab (#3.9, diputuskan pemilik 2026-12-14).
- [Profile schema](schemas/identity-profile.schema.json): kontrak profil sintetis dan metadata per modul.
- [Baseline collector](tools/baseline_collector/README.md): inventaris read-only pada Windows.
- [Differential checker](tools/differential_checker/README.md): perbandingan fail-closed dan negative controls.
- [CLAUDE.md](CLAUDE.md) / [AGENTS.md](AGENTS.md): orientasi untuk agen AI yang melanjutkan pekerjaan (terutama di host Windows).

## Menjalankan pemeriksaan lokal

Alat perbandingan memakai Python standard library. Validasi dan generator public key membutuhkan paket `cryptography` yang dipercaya admin; lihat [BUILD.md](BUILD.md). Semua perintah dijalankan dari root repository.

macOS/Linux (`python3`, `sh`, Clang):

```sh
python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json
python3 tools/lapisid_diff.py baseline tests/fixtures/baseline.example.json
python3 -m unittest discover -s tests/unit -v
python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/compile-check.sh
```

Windows (Windows PowerShell 5.1 bawaan dan Python 3; perintahnya `python`, bukan `python3`):

```powershell
python tools\lapisid_profiles.py validate tests\fixtures\lab-profile.json
python -m unittest discover -s tests\unit
python tools\lapisid_diff.py self-test tests\fixtures\lab-profile.json
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-ReadOnlyGate.ps1
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-CollectorUnits.ps1
```

- **`tools/audit-collector-readonly.ps1`** adalah gate statis berbasis allowlist yang memastikan collector tetap read-only. Gate mem-parse collector, tidak menjalankannya. Kode exit: 0 = PASS, 2 = pelanggaran, 3 = error parse, 1 = runtime tidak didukung atau target tidak ditemukan (tanpa verdict).
- **Runtime:** gate dan collector hanya mendukung Windows PowerShell 5.1 Desktop; PowerShell 7 sudah diaudit dan sengaja ditolak (`docs/10` §3.5). `-ExecutionPolicy RemoteSigned` hanya berlaku untuk proses itu, karena kebijakan bawaan Windows (`Restricted`) menolak skrip.
- **`tests/powershell/`** berisi dua regression suite: suite mutasi untuk gate, dan unit test collector (tanpa query host).
- **`test-native.sh` dan `compile-check.sh`** butuh Clang dan `sh` POSIX. Di Windows keduanya PASS dari Git Bash ([`BUILD.md`](BUILD.md) §Host Windows). `test-native.sh` menjalankan instruksi CPUID leaf 0 tanpa mencetak nilainya. `tools/test-native-msvc-target.sh` (Windows saja) menjalankan test yang sama dengan `src/` dikompilasi untuk target MSVC.

Hasil audit Windows ada di [docs/10](docs/10-windows-runtime-audit-2026-12-14.md).

Collector sendiri tidak dijalankan oleh perintah di atas. Ikuti [docs/09](docs/09-lab-readiness-checklist.md) §D (pre-flight, gate, lalu collector):

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json
python tools\lapisid_diff.py summary .\lab-output\baseline.json
```

Output collector berisi informasi perangkat nyata:
- **Jangan commit** output itu ke repository umum.
- **Jangan membukanya** di asisten AI atau editor dengan fitur AI.
- Simpan terpisah dengan akses terbatas. Yang boleh dibagikan hanya baris status collector serta keluaran `summary`/`baseline`, karena keduanya tanpa nilai observasi. `case_id` acak per run (dicetak `summary` dan `baseline`) dan digest file evidence (dari `baseline` dan baris status collector) jangan ditulis ke file repo atau di-commit.

Log dan fixture projek hanya boleh berisi nilai sintetis.

Unit test tidak memerlukan perangkat dan tidak boleh membaca informasi identitas host. `tools/lapisid_diff.py self-test` menjalankan negative controls sintetis.

## Build kernel/host component

Direktori `src/` memuat antarmuka C dan kerangka modul untuk pengembangan. Build Windows, UEFI, konfigurasi tool-chain, signing dan prosedur deployment belum diverifikasi; toolchain UEFI dan strategi Secure Boot yang sudah diputuskan (#3.9) ada di [docs/11](docs/11-uefi-toolchain-secure-boot.md) dan [BUILD.md](BUILD.md). Cakupan aktual per modul dicatat di [PROGRESS.md](PROGRESS.md); langkah berikutnya ada di [CHECKPOINT.md](CHECKPOINT.md).
