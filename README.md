# LapisID

LapisID adalah implementasi terukur untuk **abstraksi identitas perangkat** pada instalasi Windows x64 yang sudah ada. Early loader UEFI mengaktifkan hypervisor khusus berbasis Intel VT-x atau AMD-V sebelum Windows boot. Modul mediator menyajikan identitas perangkat logis yang stabil tanpa menulis identitas fisik ke perangkat.

> 🧭 **Baru di sini? Mulai dari [Ikhtisar: apa yang dilakukan LapisID](docs/00-ikhtisar.md)** — penjelasan ramah-pemula dengan diagram.

> **Agen AI (mis. Claude Code di Windows): baca [`CLAUDE.md`](CLAUDE.md) lebih dulu** (atau [`AGENTS.md`](AGENTS.md)). Berisi orientasi, batas keras, disiplin kerja, langkah yang bisa dijalankan di Windows sekarang (read-only), dan apa yang masih diblokir hardware.

## Batas dan status

- Bukan instalasi Windows kedua, bukan produk pengelolaan VM, dan tidak menggunakan disk image VM.
- Tidak mengklaim membersihkan malware, firmware, atau instalasi Windows.
- Tidak mengubah EEPROM, firmware, endorsement seed, atau konfigurasi RAID.
- Tidak melakukan Clear TPM dan tidak mengganti sertifikat OEM dengan klaim keaslian baru.
- **Status saat ini: fondasi perangkat lunak.** Collector host, validasi profil, differential checking, dan negative controls dapat diuji. VMM, UEFI loader, dan mediator adalah kerangka/belum diuji hardware. Belum ada klaim boot Windows atau mediasi perangkat yang berhasil.
- Pengujian boot dan perangkat memerlukan host Windows/UEFI serta perangkat laboratorium khusus. Tidak boleh mencoba boot loader ini pada komputer produksi.

## Isi tahap fondasi

- [Ikhtisar](docs/00-ikhtisar.md): penjelasan ramah-pemula dengan diagram — apa yang dilakukan LapisID.
- [Requirements](docs/01-requirements.md): cakupan, acceptance gates, dan asumsi.
- [Architecture](docs/02-architecture.md): rancangan aktivasi awal, profile controller, dan batas mediasi.
- [Identity matrix](docs/03-identity-matrix.md): sumber, representasi, dan status setiap kelompok identitas.
- [TPM coverage](docs/04-tpm-command-coverage.md): klasifikasi perintah yang harus diterapkan sebelum mediasi.
- [Storage coverage](docs/05-storage-command-coverage.md): rencana controller dan command/response sebelum implementasi mediator.
- [Test plan](docs/06-test-plan.md): baseline, differential, persistensi, dan negative controls.
- [Recovery](docs/07-recovery.md): prosedur rollback, recovery boot, dan syarat keselamatan.
- [Audit 2026-12-14](docs/08-audit-2026-12-14.md): audit internal fondasi, temuan, dan perbaikan.
- [Lab readiness checklist](docs/09-lab-readiness-checklist.md): pre-flight Windows/lab dan langkah read-only yang bisa dijalankan sekarang.
- [Profile schema](schemas/identity-profile.schema.json): kontrak profil sintetis dan metadata per modul.
- [Baseline collector](tools/baseline_collector/README.md): inventaris read-only pada Windows.
- [Differential checker](tools/differential_checker/README.md): perbandingan fail-closed dan negative controls.
- [CLAUDE.md](CLAUDE.md) / [AGENTS.md](AGENTS.md): orientasi untuk agen AI yang melanjutkan pekerjaan (terutama di host Windows).

## Menjalankan pemeriksaan lokal

Alat perbandingan memakai Python standard library. Validasi dan generator public key membutuhkan paket `cryptography` yang dipercaya admin; lihat [BUILD.md](BUILD.md). Perintah ini dijalankan dari root repository:

```sh
python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json
python3 tools/lapisid_diff.py baseline tests/fixtures/baseline.example.json
python3 -m unittest discover -s tests/unit -v
python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/compile-check.sh
pwsh -NoProfile -File tools/audit-collector-readonly.ps1
```

Perintah terakhir, `tools/audit-collector-readonly.ps1`, adalah gate statis fail-closed yang memastikan collector tetap read-only (butuh PowerShell 5.1+/7); ia mem-parse, bukan menjalankan, collector. Collector sendiri tidak dijalankan oleh perintah di atas dan hanya berjalan di Windows PowerShell 5.1+/PowerShell 7+ yang didukung:

```powershell
powershell -NoProfile -File tools/baseline_collector/Collect-LapisIdBaseline.ps1 -OutputPath .\\lab-output\\baseline.json
```

Output collector berisi informasi perangkat nyata. **Jangan commit output tersebut ke repository umum.** Simpan secara terpisah dengan akses terbatas; log dan fixture projek hanya boleh berisi nilai sintetis.

Unit test tidak memerlukan perangkat dan tidak boleh membaca informasi identitas host. `tools/lapisid_diff.py self-test` menjalankan negative controls sintetis.

## Build kernel/host component

Direktori `src/` memuat antarmuka C dan kerangka modul untuk pengembangan. Build Windows, UEFI, konfigurasi tool-chain, sign-on/test-signing dan prosedur deployment belum diverifikasi. Cakupan aktual per modul dicatat di [PROGRESS.md](PROGRESS.md).
