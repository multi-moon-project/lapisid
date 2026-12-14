# CLAUDE.md — Orientasi untuk agen AI pada LapisID

> Dibaca otomatis oleh Claude Code. Agen lain: baca ini lebih dulu (lihat `AGENTS.md`).
> Tujuan dokumen ini: kamu **langsung paham apa yang boleh dikerjakan sekarang dan apa yang dilarang**, tanpa menebak.

## Baca dulu, berurutan
0. **`docs/00-ikhtisar.md`** — gambaran cepat dengan diagram (opsional, untuk orientasi).
1. **`PROJECT_BRIEF.md`** — 10 prinsip wajib (kontrak proyek). Jangan dilanggar.
2. **`docs/09-lab-readiness-checklist.md`** — apa yang harus kamu lakukan di Windows (pre-flight + langkah read-only).
3. **`PROGRESS.md`** — status terkini (entri terbaru di atas; cantumkan hasil aktual, bukan klaim).
4. **`docs/08-audit-2026-12-14.md`** — audit internal terakhir + status perbaikan.
5. `README.md` dan `docs/01`–`07` — spesifikasi lengkap.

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
- **Fail-closed.** Hal yang tidak dikenal → unsupported/audit-required, bukan passthrough.
- **Selalu update dokumentasi** bersama setiap perubahan kode/test: entri `PROGRESS.md` (bertanggal, terbaru di atas), file `docs/` terkait, indeks `README.md`, dan README tool yang tersentuh.

## Lingkungan & cara menjalankan

### Host dev macOS/Linux — fondasi (semua hijau per 2026-12-14)
```sh
python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json
python3 -m unittest discover -s tests/unit
python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/compile-check.sh        # syntax-check C saja; TIDAK menghasilkan binary
```
> `validate` dan `tools/generate_lab_fixture.py` butuh paket Python `cryptography` (lihat `BUILD.md`). Tanpa paket itu `validate` gagal pada material RSA EK — itu masalah dependency, bukan repo rusak.

### Host lab Windows — yang bisa kamu jalankan SEKARANG (read-only saja)
Prasyarat: PowerShell 5.1 (bawaan Windows) atau 7; Python 3.
```powershell
# 1) Gate read-only (fail-closed) — harus PASS sebelum mempercayai collector
powershell -NoProfile -File tools\audit-collector-readonly.ps1

# 2) Baseline fisik (jalankan sebagai Administrator) — tulis ke lokasi lab, JANGAN commit
powershell -NoProfile -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json

# 3) Fingerprint baseline (deterministik, tidak membocorkan nilai)
python tools\lapisid_diff.py baseline .\lab-output\baseline.json
```
**Belum bisa dijalankan** (butuh mediasi aktif / loader bootable — tahap berikutnya): `lapisid_diff.py compare`, `lapisid_diff.py persistence`, dan build/boot UEFI. Jangan melaporkan hasilnya sampai ada mediasi nyata.

Detail langkah + checklist pra-syarat: **`docs/09-lab-readiness-checklist.md`**.

## Diblokir hardware (jangan dicoba/diklaim tanpa perangkat)
- **#3** host UEFI + signing + recovery USB + disk lab kosong + backup terverifikasi.
- **#4** pilih **satu** controller NVMe lab + catat command/response **aktual** sebelum menulis mediator (`docs/05`).
- **#5** loader UEFI bootable + gate boot/reboot/stability (`docs/06`, `docs/07`).

## Keselamatan
- Eksperimen loader/boot **hanya** di mesin lab khusus yang kosong — **jangan** di mesin utama/produksi (`docs/07`).
- Collector bersifat **read-only**; `tools/audit-collector-readonly.ps1` membuktikannya secara statik (fail-closed). Perlakukan output collector sebagai **data host privat**.

## Peta repo
- `src/` — skeleton ring -1 **inert**: `vmm/` (vmx/svm/ept_npt/vmexit), `boot/uefi_loader/`, `tpm/`, `devices/storage/nvme/`, `firmware/smbios/`, `cpu/cpuid_policy/`, `identity/`.
- `tools/` — tooling host: `baseline_collector/` (PowerShell read-only), `lapisid_diff.py` (differential + negative controls), `lapisid_profiles.py` (validator schema), `audit-collector-readonly.ps1` (gate read-only), `generate_lab_fixture.py`.
- `schemas/` — kontrak profil sintetis. `tests/` — unit + negative controls + fixtures sintetis. `docs/` — spesifikasi, rencana, recovery, audit.
