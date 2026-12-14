# 09 — Checklist kesiapan lab (pre-flight Windows)

Status: **pre-flight, belum ada yang tervalidasi.** Dokumen ini merangkum prasyarat dari [07 — Recovery](07-recovery.md) dan [05 — Storage](05-storage-command-coverage.md) menjadi satu daftar actionable, lalu menjelaskan langkah tooling read-only yang **bisa** dijalankan di host Windows pada tahap fondasi sekarang. Keberadaan dokumen ini tidak membuktikan boot, mediasi, atau rollback apa pun (lihat [01 — Acceptance gates](01-requirements.md) dan [06 — Test plan](06-test-plan.md)).

Pada tahap sekarang, yang dapat dijalankan di Windows hanyalah **observasi read-only** (collector + gate + fingerprint baseline). Loader UEFI, hypervisor, dan mediator masih skeleton inert; tidak ada yang mem-boot atau mengubah identitas. Jangan menjalankan apa pun dari dokumen ini pada mesin produksi atau mesin utama.

## A. Pra-syarat keselamatan (wajib sebelum eksperimen UEFI)

Ini belum diperlukan untuk observasi read-only, tetapi **wajib** sebelum tahap boot/mediasi berikutnya. Diturunkan dari [07-recovery.md](07-recovery.md) §Pra-syarat.

- [ ] Approval pemilik perangkat untuk perubahan boot chain laboratorium (tertulis).
- [ ] Backup Windows/file penting + key recovery BitLocker terenkripsi, disimpan **di luar** target; restore sudah **diuji**, bukan hanya dibuat.
- [ ] Current UEFI/Secure Boot config, boot order, hardware, dan Windows build didokumentasikan di catatan lokal sensitif.
- [ ] Windows recovery USB vendor-supported + UEFI-shell/removable boot media disiapkan, dilabeli, disimpan terpisah.
- [ ] Kebijakan Secure Boot & signing organisasi dipatuhi. **Tidak** menonaktifkan Secure Boot otomatis/tanpa persetujuan.
- [ ] **Tidak** menjadikan Clear TPM, NVRAM, EEPROM, endorsement seed, atau RAID sebagai recovery otomatis.

## B. Mesin & disk lab

- [ ] Mesin lab khusus (bukan Mac utama, bukan PC produksi), boleh gagal boot tanpa dampak.
- [ ] Disk/namespace **kosong milik lab** untuk slice storage; dipastikan tidak memuat data penting.
- [ ] Penyimpanan evidence rahasia disiapkan: output collector memuat serial/EK/MAC dan **di-ignore Git** (`lab-output/`), bukan backup.

## C. Pemilihan controller NVMe (prasyarat sebelum menulis mediator storage)

Status di repo tetap placeholder `lab-unselected`. Sebelum status [05](05-storage-command-coverage.md) boleh pindah dari *template* ke *observed*, catat pada evidence lokal terbatas (jangan commit nilai nyata):

- [ ] Pilih **satu** controller NVMe, namespace kosong lab (vertical slice pertama).
- [ ] PCI segment/bus/device/function, controller hardware ID, **firmware revision**.
- [ ] Model controller/vendor, attachment, boot path — pastikan **bukan** boot production.
- [ ] Admin queue mechanics, doorbell, command identifier (CID), korelasi completion queue.
- [ ] DMA PRP1/PRP2/PRP list atau SGL; ukuran & arah transfer.
- [ ] Versi driver Windows stack.
- [ ] Recovery & rollback sudah dilatih (bagian A selesai).

Catatan: allowlist mediator adalah **controller + firmware persis**, bukan sekadar vendor match ([05](05-storage-command-coverage.md) §Kontrak mediator).

## D. Langkah read-only yang bisa dijalankan sekarang (Windows)

Urutan ini aman di tahap fondasi — semuanya read-only dan tidak menyentuh boot chain. PowerShell 5.1 bawaan Windows sudah cukup; PowerShell 7 juga didukung.

1. **Verifikasi gate read-only collector** (fail-closed; harus `PASS`):
   ```powershell
   powershell -NoProfile -File tools\audit-collector-readonly.ps1
   ```
   (PowerShell 7 juga bisa: ganti `powershell` dengan `pwsh`.)
   Gate mem-*parse* (bukan menjalankan) collector dan gagal bila ada cmdlet/anggota/P-Invoke non-read-only. Jalankan ini **sebelum** mempercayai collector.

2. **Ambil baseline fisik** (jalankan sebagai Administrator; tulis ke lokasi lab, bukan repo):
   ```powershell
   powershell -NoProfile -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json
   ```
   Di layar hanya tampil 2 baris status + ringkasan error query bila ada; seluruh hasil masuk ke file JSON. Perlakukan file sebagai **data host privat**.

3. **Fingerprint baseline** (deterministik, tanpa membocorkan nilai):
   ```powershell
   python tools\lapisid_diff.py baseline .\lab-output\baseline.json
   ```

4. **Belum bisa dijalankan** (butuh loader/mediator aktif, tahap berikutnya): `compare` (baseline vs active) dan `persistence` (lintas reboot). Jangan laporkan hasil ini sampai ada mediasi nyata.

## E. Acceptance gate & tingkat bukti (pengingat)

Lima gate per kelompok identitas ([01](01-requirements.md) §Acceptance gate): **baseline → aktif (tanpa profile/expected) → reboot stabil → negative control gagal → fungsi & integritas terjaga.**

Tingkat bukti ([06](06-test-plan.md) §Tingkat bukti):

| Level | Dibuktikan | Status sekarang |
|---|---|---|
| L0 | Schema/unit/negative test sintetis | ✅ tercapai (di macOS) |
| L1 | Static compile + parser/fixture + gate read-only statis | ✅ tercapai |
| L2 | UEFI+VMM read-through, boot/reboot stability lab | ❌ butuh hardware |
| L3 | Differential observed + persistence + negative leak | ❌ butuh hardware |
| L4 | Compatibility/function/integrity pada matrix didukung | ❌ butuh hardware |

**Dilarang melaporkan L3/L4 dari bukti L0/L1.** Observasi read-only di bagian D adalah L0/L1; ia memberi baseline + fingerprint, bukan bukti mediasi.

## F. Gate lanjutan

Boot normal dan recovery sama-sama harus diverifikasi di lab sebelum mengklaim deployment/boot/rollback. Audit runtime collector pada Windows nyata tetap disyaratkan sebelum baseline produksi — gate statis `audit-collector-readonly.ps1` tidak menggantikannya.
