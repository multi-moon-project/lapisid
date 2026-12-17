# 09 — Checklist kesiapan lab (pre-flight Windows)

Status: **pre-flight, belum ada yang tervalidasi.** Dokumen ini merangkum prasyarat dari [07 — Recovery](07-recovery.md) dan [05 — Storage](05-storage-command-coverage.md) menjadi satu daftar actionable, lalu menjelaskan langkah tooling read-only yang **bisa** dijalankan di host Windows pada tahap fondasi sekarang. Keberadaan dokumen ini tidak membuktikan boot, mediasi, atau rollback apa pun (lihat [01 — Acceptance gates](01-requirements.md) dan [06 — Test plan](06-test-plan.md)).

Pada tahap sekarang, prosedur Windows di dokumen ini adalah **observasi read-only** untuk menyiapkan lab (gate, collector, lalu ringkasan dan digest baseline). Ini adalah pre-flight, bukan batas arah proyek atau pengganti implementasi hypervisor. Loader UEFI, hypervisor, dan mediator masih skeleton inert; tidak ada yang mem-boot atau mengubah identitas. Jangan menjalankan prosedur pada mesin produksi atau mesin yang memuat data penting. Mesin lab boleh juga dipakai sebagai PC kerja bila disk OS utamanya diisolasi selama eksperimen boot/loader (§B).

## A. Pra-syarat keselamatan (wajib sebelum eksperimen UEFI)

Ini belum diperlukan untuk observasi read-only, tetapi **wajib** sebelum tahap boot/mediasi berikutnya. Diturunkan dari [07-recovery.md](07-recovery.md) §Pra-syarat.

- [ ] Approval pemilik perangkat untuk perubahan boot chain laboratorium (tertulis).
- [ ] Backup Windows/file penting + key recovery BitLocker terenkripsi, disimpan **di luar** target; restore sudah **diuji**, bukan hanya dibuat.
- [ ] Current UEFI/Secure Boot config, boot order, hardware, dan Windows build didokumentasikan di catatan lokal sensitif.
- [ ] Windows recovery USB vendor-supported + UEFI-shell/removable boot media disiapkan, dilabeli, disimpan terpisah.
- [ ] Kebijakan Secure Boot & signing organisasi dipatuhi. **Tidak** menonaktifkan Secure Boot otomatis/tanpa persetujuan. Strategi lab (K3, diputuskan pemilik 2026-12-14): [docs/11](11-uefi-toolchain-secure-boot.md) §7.
- [ ] **Tidak** menjadikan Clear TPM, NVRAM, EEPROM, endorsement seed, atau RAID sebagai recovery otomatis.

## B. Mesin & disk lab

- [ ] Mesin lab yang boleh gagal boot tanpa dampak: bukan PC produksi dan tidak memuat data penting. Eksperimen boot/loader hanya pada disk lab khusus yang tidak memuat data penting.
- [ ] Bila mesin lab juga dipakai sebagai mesin kerja, **disk OS utama diisolasi** selama eksperimen boot/loader sehingga hanya disk lab yang terlihat oleh firmware dan Windows. Paling aman dilepas secara fisik; menonaktifkan slotnya di firmware hanya dengan persetujuan tertulis pemilik dan setelannya dicatat. Urutan boot saja tidak cukup ([07](07-recovery.md) §Pra-syarat deployment butir 7).
- [ ] Disk/namespace **kosong milik lab** untuk slice storage; dipastikan tidak memuat data penting.
- [ ] Penyimpanan evidence rahasia disiapkan: output collector memuat serial/EK/MAC dan **di-ignore Git** (`lab-output/`), bukan backup. Pemilik mengizinkan pembacaan terbatas `baseline*.json` oleh agen sesuai §D; key, bundle, dan identifier asli tetap tidak masuk konteks, dokumentasi, atau Git.

## C. Pemilihan controller NVMe (prasyarat sebelum menulis mediator storage)

Status di repo tetap placeholder `lab-unselected`. Sebelum status [05](05-storage-command-coverage.md) boleh pindah dari *template* ke *observed*, catat pada evidence lokal terbatas (jangan commit nilai nyata):

- [ ] Pilih **satu** controller NVMe, namespace kosong lab (vertical slice pertama).
- [ ] Controller itu tampil di Windows sebagai controller NVMe standar, bukan lewat driver RAID/RST/VMD vendor (jalur RAID *Unsupported*, [05](05-storage-command-coverage.md)). Setelan mode penyimpanan BIOS dicatat di evidence lokal.
- [ ] PCI segment/bus/device/function, controller hardware ID, **firmware revision**.
- [ ] Model controller/vendor, attachment, boot path — pastikan **bukan** boot production.
- [ ] Admin queue mechanics, doorbell, command identifier (CID), korelasi completion queue.
- [ ] DMA PRP1/PRP2/PRP list atau SGL; ukuran & arah transfer.
- [ ] Versi driver Windows stack.
- [ ] Recovery & rollback sudah dilatih (bagian A selesai).

Catatan: allowlist mediator adalah **controller + firmware persis**, bukan sekadar vendor match ([05](05-storage-command-coverage.md) §Kontrak mediator).

## D. Langkah read-only yang bisa dijalankan sekarang (Windows)

Semua langkah di bawah read-only dan tidak menyentuh boot chain.

**Runtime yang didukung:** hanya **Windows PowerShell 5.1** bawaan Windows (`powershell.exe`, edisi Desktop, x64). PowerShell 7 sudah diaudit dan sengaja ditolak ([10](10-windows-runtime-audit-2026-12-14.md) §3.5); collector maupun gate menolaknya. Hasil audit runtime: [10 — Audit runtime Windows](10-windows-runtime-audit-2026-12-14.md).

**Cara menjalankan:**
- Jalankan dari root repo, selalu lewat **proses `powershell.exe` baru** seperti pada perintah di bawah.
- `-ExecutionPolicy RemoteSigned` hanya berlaku untuk proses itu; kebijakan mesin (bawaan `Restricted`) tidak diubah.
- Jangan menjalankan collector dengan dot-source atau `&` di sesi yang sudah terbuka, karena collector mem-pin `PSModulePath` untuk prosesnya sendiri.

> **Privasi dan izin khusus agen (pemilik, 2026-12-16).**
> - Hanya `lab-output\baseline*.json` yang boleh dibaca agen, dan hanya field hardware yang diperlukan tugas: model/signature/microcode, jumlah LP, CPUID/SVM capability, IOMMU/VBS/Secure Boot, atau memory map. Jangan dump keseluruhan file ke komunikasi.
> - Jangan membuka `ref-signing.hex`, payload, atau bundle profil. Pemilik menjalankan signing secara lokal agar secret tidak masuk konteks model.
> - File evidence dapat mengandung serial, UUID, MAC, EK, dan hostname. Identifier itu tidak boleh dicetak, ditempel ke chat, disalin ke fixture/dokumen, atau di-commit. Test dan dokumen menggunakan nilai tingkat model atau sintetis.
> - Baris status collector serta keluaran `python tools\lapisid_diff.py summary <file>` dan `baseline <file>` tidak memuat nilai observasi. `case_id` acak per run dan digest file evidence tetap tidak ditulis ke file repo atau di-commit.

0. **Pre-flight host.** Sekali per host; semuanya read-only.
   - **Kebijakan logging PowerShell.** Jika Module Logging, Script Block Logging, atau Transcription aktif, log Windows dapat ikut merekam isi run; putuskan dulu apakah itu dapat diterima. Perintah ini tidak mencetak apa pun bila tidak ada kebijakan:
     ```powershell
     Get-ChildItem -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell', 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' -ErrorAction SilentlyContinue
     ```
   - **Path `%TEMP%`.** Path ini harus bisa direpresentasikan dalam code page ANSI. Jika tidak, switch opt-in yang memakai `Add-Type` dicatat `error` ("Not attempted"); run default tidak terpengaruh. Hasil `True` berarti aman:
     ```powershell
     $t = [IO.Path]::GetTempPath(); $e = [Text.Encoding]::Default; $e.GetString($e.GetBytes($t)) -ceq $t
     ```
   - **Lokasi evidence.** `lab-output\` di-ignore Git, tetapi tidak dilindungi ACL. Jika repo berada di folder tersinkron (OneDrive dan sejenisnya) atau di lokasi yang bisa dibaca semua pengguna, tulis evidence ke folder lokal privat di luar repo. Collector menerima path lokal mana pun di luar repo.
   - **Status hypervisor/VBS** tidak perlu dicek terpisah. Collector mencatatnya sendiri (`platform.hypervisor_present`, `platform.device_guard`, `cpu.virtualization.N`).

1. **Gate read-only.** Harus `PASS`, exit 0:
   ```powershell
   powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1
   ```
   - Gate mem-*parse* collector, tidak menjalankannya, lalu memeriksa setiap perintah, query CIM, member .NET, assignment, dan token C# tertanam terhadap allowlist.
   - Catat `sha256(LF-normalised)` yang dicetak.
   - Kode exit:
     - 2 = pelanggaran;
     - 3 = error parse;
     - 1 = runtime tidak didukung atau target tidak ditemukan (tanpa verdict).
   - Selain exit 0, **jangan** jalankan collector.

   Opsional, regression suite gate dan collector (tidak ada query host):
   ```powershell
   powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-ReadOnlyGate.ps1
   powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-CollectorUnits.ps1
   ```

2. **Baseline fisik.** Tulis ke lokasi lab, bukan ke file yang dilacak Git:
   ```powershell
   powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json
   ```
   Ada dua jenis run:
   - **Non-elevated** (PowerShell biasa): sudah diaudit, termasuk dengan collector v0.2.1 ([10](10-windows-runtime-audit-2026-12-14.md) §5). Yang diharapkan: `wmi.tpm.properties` = `error` (AccessDenied), baris lain `observed`, `unavailable`, atau `unsupported`.
   - **Elevated** ("Run as Administrator"): baseline lengkap. Sudah dijalankan pemilik host ([10](10-windows-runtime-audit-2026-12-14.md) §5) — tanpa opt-in (`wmi.tpm.properties` = `observed`, 0 `error`) dan dengan ketiga switch opt-in (`rsmb_crosscheck`/`tpm.ek.rsa_public` = `observed`, `tpm.cert.metadata` = `unavailable`). Keduanya dijalankan dengan collector v0.2.0, lalu diulang dengan v0.2.1; hasilnya identik per status/path. Laporkan run berikutnya juga dengan status saja.

   Collector menolak, dengan pesan eksplisit:
   - ConstrainedLanguage;
   - runtime selain Windows PowerShell 5.1 Desktop, OS selain x64, atau proses PowerShell 32-bit. PowerShell 7 sudah ditolak oleh `#Requires` sebelum collector berjalan, dengan pesan PowerShell sendiri;
   - path UNC atau drive jaringan;
   - path di dalam repo di luar `lab-output\`;
   - file yang sudah ada, kecuali diberi `-Force`.

   Switch opt-in sudah dijalankan oleh pemilik host (elevated, dengan collector v0.2.0 dan v0.2.1, [10](10-windows-runtime-audit-2026-12-14.md) §5); pakai bila diperlukan:
   - `-IncludeFirmwareTableApi`: cross-check tabel SMBIOS lewat RSMB.
   - `-IncludeTpmPublic`: EK publik via `PCP_EKPUB`.
   - `-IncludeTpmCertificateMetadata`: metadata sertifikat EK; butuh elevated.

   Di layar tampil jumlah per status, `collection_complete`, sha256 evidence, dan sha256 sumber collector. **sha256 sumber harus sama dengan digest gate di langkah 1.**

   Exit 1 berarti run ini tidak menghasilkan baseline yang layak. Penyebabnya salah satu dari tiga:
   - **Pre-flight menolak.** Pesannya diakhiri "No data was collected", dan tidak ada file yang ditulis. Bila skrip terlanjur dijalankan di PowerShell 7, penolakan datang lebih awal dari `#Requires`, dengan pesan PowerShell sendiri ("…cannot be run because it contained a "#requires" statement…"). Di kasus ini pun tidak ada file yang ditulis.
   - **Penulisan akhir ditolak.** Tanpa `-Force`, collector tidak menimpa file evidence yang muncul selama koleksi berlangsung, jadi hasil run ini tidak ditulis.
   - **Koleksi tidak lengkap.** Setelah ringkasan status tercetak `Aborted sections: …`, dan evidence mencatat `collector.aborted.<seksi>`. File tetap ditulis, tetapi jangan dipakai sebagai baseline.

3. **Ringkasan tanpa nilai dan digest:**
   ```powershell
   python tools\lapisid_diff.py summary .\lab-output\baseline.json
   python tools\lapisid_diff.py baseline .\lab-output\baseline.json
   ```
   - `summary` mencetak metadata envelope (termasuk `case_id` acak per run) lalu status, path, group, source, dan note per observasi, **tanpa nilai observasi**.
   - `baseline` memvalidasi struktur lalu mencetak `case_id` dan sha256 atas JSON kanonis seluruh file. Digest ini mengidentifikasi **isi file** dan berubah tiap run karena `case_id` dan `collected_at`; ia **bukan** fingerprint host.
   - Keduanya FAIL bila evidence host tidak lengkap (`collection_complete` bukan `true`).

4. **Belum bisa dijalankan** (butuh loader/mediator aktif, tahap berikutnya): `compare` (baseline vs active) dan `persistence` (lintas reboot). Jangan laporkan hasil keduanya sampai ada mediasi nyata. Atas evidence mentah collector, keduanya memang FAIL closed karena lapisan binding path belum ada ([differential checker](../tools/differential_checker/README.md)).

## E. Acceptance gate & tingkat bukti (pengingat)

Lima gate per kelompok identitas ([01](01-requirements.md) §Acceptance gate): **baseline → aktif (tanpa profile/expected) → reboot stabil → negative control gagal → fungsi & integritas terjaga.**

Tingkat bukti ([06](06-test-plan.md) §Tingkat bukti):

| Level | Dibuktikan | Status sekarang |
|---|---|---|
| L0 | Schema/unit/negative test sintetis | ✅ tercapai (macOS; Windows 2026-12-14, termasuk test C native sejak CHECKPOINT #3.10) |
| L1 | Static compile + parser/fixture + gate read-only statis | ✅ tercapai: compile-check di macOS dan Windows (LLVM 23 dan Clang 16, CHECKPOINT #3.10); gate + run collector non-elevated, dan dua run elevated oleh pemilik host, masing-masing dengan v0.2.0 dan v0.2.1, di Windows PS 5.1 ([10](10-windows-runtime-audit-2026-12-14.md)) |
| L2 | UEFI+VMM read-through, boot/reboot stability lab | ❌ butuh hardware |
| L3 | Differential observed + persistence + negative leak | ❌ butuh hardware |
| L4 | Compatibility/function/integrity pada matrix didukung | ❌ butuh hardware |

**Dilarang melaporkan L3/L4 dari bukti L0/L1.** Observasi read-only di bagian D adalah L0/L1; ia memberi baseline dan digest isi file, bukan bukti mediasi.

## F. Gate lanjutan

Boot normal dan recovery sama-sama harus diverifikasi di lab sebelum mengklaim deployment/boot/rollback.

Audit runtime collector sudah dilakukan untuk Windows PowerShell 5.1 non-elevated tanpa switch opt-in ([10](10-windows-runtime-audit-2026-12-14.md)), ditambah dua run elevated oleh pemilik host (tanpa opt-in dan dengan ketiga switch opt-in), dengan collector v0.2.0 lalu v0.2.1. PowerShell 7 sudah **diaudit dan sengaja ditolak** ([10](10-windows-runtime-audit-2026-12-14.md) §3.5), jadi baseline produksi tetap di Windows PowerShell 5.1. Gate statis `audit-collector-readonly.ps1` tidak menggantikan audit runtime.
