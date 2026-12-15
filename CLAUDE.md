# CLAUDE.md — Orientasi untuk agen AI pada LapisID

> Dibaca otomatis oleh Claude Code. Agen lain: baca ini lebih dulu (lihat `AGENTS.md`).
> Tujuan dokumen ini: kamu **langsung paham apa yang boleh dikerjakan sekarang dan apa yang dilarang**, tanpa menebak.

## Baca dulu, berurutan
0. **`docs/00-ikhtisar.md`** — gambaran cepat dengan diagram (opsional, untuk orientasi).
1. **`PROJECT_BRIEF.md`** — 10 prinsip wajib (kontrak proyek). Jangan dilanggar.
2. **`docs/09-lab-readiness-checklist.md`** — apa yang harus kamu lakukan di Windows (pre-flight + langkah read-only).
3. **`PROGRESS.md`** — status terkini (entri terbaru di atas; cantumkan hasil aktual, bukan klaim).
   **`CHECKPOINT.md`** — papan tugas berikutnya + laporan checkpoint: apa yang dikerjakan selanjutnya, oleh siapa, dan kapan dianggap selesai. Status tugas diperbarui di sana; hasilnya dicatat di `PROGRESS.md` dengan ID tugas di judul entri.
4. **`docs/08-audit-2026-12-14.md`** — audit internal fondasi + status perbaikan.
   **`docs/10-windows-runtime-audit-2026-12-14.md`** — audit runtime Windows PowerShell 5.1 (collector, gate, tooling Python): temuan, perbaikan, hasil aktual, dan yang belum diuji.
5. `README.md` dan `docs/01`–`07` — spesifikasi lengkap.
   `docs/11-uefi-toolchain-secure-boot.md` — toolchain UEFI dan strategi Secure Boot/signing (#3.9, diputuskan pemilik 2026-12-14; ringkasannya di `BUILD.md`).

## Apa itu LapisID (dan bukan apa)
Kerangka **riset/lab** untuk abstraksi identitas hardware pada Windows x64 lewat early loader UEFI + hypervisor tipis **ring -1** (rancangan). Sasaran: menyajikan identitas perangkat **logis** yang stabil (SMBIOS UUID/serial, TPM EK, serial storage/USB, MAC, nama display GPU) **tanpa menulis ulang identitas fisik**.

- **Status sekarang: baru fondasi perangkat lunak.** VMM, UEFI loader, dan semua mediator masih **skeleton inert** — tidak mem-boot, tidak menyentuh hardware, tidak mengubah apa pun. Semua data **sintetis**. **Tidak ada** yang teruji di hardware.
- **Ini BUKAN** alat stealth, bypass anti-cheat, atau "HWID spoofer". Desainnya justru **anti-stealth, fail-closed, dan auditable**. Jangan menambah kemampuan penyamaran/evasi apa pun.

## Batas keras (dari `PROJECT_BRIEF.md` — jangan dilanggar)
- Tidak menulis ulang identitas fisik; **tidak ada fallback diam-diam** ke nilai fisik.
- Perintah TPM/storage yang belum diaudit → **gagal eksplisit / unsupported**, tidak diteruskan diam-diam (fail-closed).
- Storage adalah **cakupan inti**; jangan di-disable demi PoC. Jangan scan/replace isi disk.
- Jangan ubah PCI Vendor/Device ID demi nama display. UUID punya **satu sumber logis**; endianness konsisten.
- CPU: topology/cache/feature **read-through**; jangan mengarang CPU serial.
- **Jangan** memakai KVM/QEMU/Hyper-V/VMware/VirtualBox/swtpm sebagai pengganti arsitektur.
- **Jangan** menambah timing manipulation, stealth, ARP mediation, EDID mediation, atau hook aplikasi.
- Kegagalan fungsi perangkat/aplikasi = **temuan kompatibilitas**, bukan alasan beralih ke penyamaran.

## Disiplin kerja (wajib)
- **Pelaporan jujur.** Jangan pernah mengklaim hasil hardware/boot/mediasi dari test perangkat lunak. Capaian sekarang hanya **L0/L1** (lihat `docs/06`). Jangan menandai item yang diblokir hardware sebagai "validated".
- **Sintetis saja di repo.** Jangan pernah commit data host nyata (serial/MAC/UUID asli), private key, sertifikat asli, atau output baseline collector. `lab-output/` **di-ignore Git** — biarkan begitu.
- **Evidence host tidak pernah masuk konteks AI.**
  - **Jangan** Read/cat/Get-Content/buka/preview `lab-output/*` atau output collector lain, baik di sesi agen maupun di editor dengan fitur AI.
  - Probe yang kamu tulis hanya boleh mencetak tipe, jumlah, panjang, kode status, atau boolean. **Jangan** mencetak nilai identitas host (serial, UUID, MAC, EK, hostname, PnP ID).
  - Yang boleh dilaporkan: baris status di akhir run collector, serta keluaran `python tools\lapisid_diff.py summary <file>` dan `baseline <file>`. Keduanya tidak memuat nilai observasi (hardware). Namun `case_id` acak per run (dicetak `summary` dan `baseline`) dan digest file evidence (dari `baseline` dan baris status collector) jangan ditulis ke file repo atau di-commit.
- **Fail-closed.** Hal yang tidak dikenal → unsupported/audit-required, bukan passthrough.
- **Selalu update dokumentasi** bersama setiap perubahan kode/test: entri `PROGRESS.md` (bertanggal, terbaru di atas), file `docs/` terkait, indeks `README.md`, README tool yang tersentuh, serta status tugas di `CHECKPOINT.md` (ID tugas di judul entri PROGRESS; aturan di `CHECKPOINT.md` §6).

## Lingkungan & cara menjalankan

### Host dev macOS/Linux — fondasi
```sh
python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json
python3 -m unittest discover -s tests/unit
python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/compile-check.sh        # syntax-check C saja; TIDAK menghasilkan binary
```
> Per 2026-12-14:
> - Suite Python (75 test, self-test 11 kontrol) hijau di Windows.
> - `test-native.sh`/`compile-check.sh` butuh Clang dan `sh` POSIX. Di Windows keduanya PASS dari Git Bash sejak `CHECKPOINT.md` #3.10: compile-check dengan LLVM 23.1.7 dan Clang 16, test-native dengan Clang 16 dan GCC 13 (WinLibs). Cara pasang dan verifikasinya ada di `BUILD.md` §Host Windows.
> - `test-native.sh` menjalankan instruksi CPUID leaf 0 (user mode, read-only) tanpa mencetak nilainya. `test-native-msvc-target.sh` (Windows saja, `CHECKPOINT.md` #5.5) menjalankan test yang sama dengan `src/` dikompilasi untuk target MSVC.
> `validate` dan `tools/generate_lab_fixture.py` butuh paket Python `cryptography` (lihat `BUILD.md`). Tanpa paket itu `validate` gagal pada material RSA EK — itu masalah dependency, bukan repo rusak.

### Host lab Windows — yang bisa kamu jalankan SEKARANG (read-only saja)
Prasyarat:
- **Windows PowerShell 5.1** bawaan (`powershell.exe`, edisi Desktop, x64). PowerShell 7 sudah **diaudit dan sengaja ditolak** (keep rejecting — `docs/10` §3.5); gate maupun collector menolaknya.
- Python 3; di Windows perintahnya `python`, bukan `python3`.
- Execution policy bawaan Windows adalah `Restricted`, jadi selalu pakai `-ExecutionPolicy RemoteSigned`. Opsi ini hanya berlaku untuk proses itu.
```powershell
# 1) Gate read-only (allowlist statis): harus PASS (exit 0) sebelum mempercayai collector
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1

# 1b) Regression suite gate + collector (tanpa query host)
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-ReadOnlyGate.ps1
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tests\powershell\Test-CollectorUnits.ps1

# 2) Baseline fisik: tulis ke lab-output\ (di-ignore Git). JANGAN commit, JANGAN dibuka.
#    Run non-elevated sudah diaudit. Dua run elevated (tanpa opt-in, dan dengan ketiga switch opt-in) sudah
#    dijalankan pemilik host. Semuanya diulang dengan collector v0.2.1, dan hasil per status/path identik.
#    Run elevated (Administrator, lewat UAC) dan switch opt-in tetap dijalankan pemilik host, bukan
#    agen: minta pemilik host menjalankannya, lalu laporkan status saja.
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json

# 3) Ringkasan tanpa nilai + digest isi file (BUKAN fingerprint host; berubah tiap run)
python tools\lapisid_diff.py summary .\lab-output\baseline.json
python tools\lapisid_diff.py baseline .\lab-output\baseline.json
```
**Belum bisa dijalankan** (butuh mediasi aktif / loader bootable — tahap berikutnya): `lapisid_diff.py compare`, `lapisid_diff.py persistence`, dan build/boot UEFI. Jangan melaporkan hasilnya sampai ada mediasi nyata.

Detail langkah + pre-flight host (kebijakan logging, `%TEMP%`, lokasi evidence): **`docs/09-lab-readiness-checklist.md`** §D. Hasil audit Windows: **`docs/10-windows-runtime-audit-2026-12-14.md`**.

## Diblokir hardware (jangan dicoba/diklaim tanpa perangkat)
- **#3** host UEFI + signing + recovery USB + disk lab kosong + backup terverifikasi.
- **#4** pilih **satu** controller NVMe lab + catat command/response **aktual** sebelum menulis mediator (`docs/05`).
- **#5** loader UEFI bootable + gate boot/reboot/stability (`docs/06`, `docs/07`).

Rincian langkah, pelaksana, dan syarat selesai tiap tahap ada di **`CHECKPOINT.md`** §2. Keputusan yang menunggu pemilik ada di §4.

## Keselamatan
- Eksperimen loader/boot **hanya** di mesin lab yang boleh gagal boot (bukan PC produksi, tanpa data penting) dan **hanya** pada disk lab khusus yang tidak memuat data penting. **Jangan** pernah pada disk OS utama (`docs/07`).
- Mesin lab boleh juga dipakai sebagai PC kerja (keputusan pemilik 2026-12-14). Syaratnya, **disk OS utama diisolasi** selama eksperimen boot/loader: dilepas secara fisik, atau slotnya dinonaktifkan di firmware hanya dengan persetujuan tertulis pemilik. Urutan boot saja tidak cukup (`docs/07` §Pra-syarat deployment butir 7, `docs/09` §B).
- Collector bersifat **read-only**. Gate `tools/audit-collector-readonly.ps1` memeriksanya secara statik dengan allowlist; ini bukti L0/L1 dan tidak membuktikan perilaku fungsi native/CIM saat runtime. Perlakukan output collector sebagai **data host privat** (lihat aturan evidence di atas).

## Peta repo
- `src/` — skeleton ring -1 **inert**: `vmm/` (vmx/svm/ept_npt/vmexit), `boot/uefi_loader/`, `tpm/`, `devices/storage/nvme/`, `firmware/smbios/`, `cpu/cpuid_policy/`, `identity/`.
- `tools/` — tooling host: `baseline_collector/` (PowerShell read-only), `lapisid_diff.py` (differential + negative controls), `lapisid_profiles.py` (validator schema), `audit-collector-readonly.ps1` (gate read-only), `generate_lab_fixture.py`.
- `schemas/` — kontrak profil sintetis. `tests/` — unit Python + negative controls + fixtures sintetis; `tests/powershell/` = regression suite gate (mutasi) dan collector (unit, tanpa query host) untuk Windows PowerShell 5.1. `docs/` — spesifikasi, rencana, recovery, audit.
