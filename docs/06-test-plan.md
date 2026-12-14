# 06 — Test plan

## Tingkat bukti

| Level | Bukti | Tidak membuktikan |
|---|---|---|
| L0 | Schema, unit dan negative tests sintetis | Boot atau mediator perangkat |
| L1 | Static compile dan parser/fixture protocol tests | Runtime VMM/Windows interoperability |
| L2 | UEFI+VMM read-through, boot/reboot stability lab | Identitas berubah |
| L3 | Differential observed readings + persistence + negative leak | Keseluruhan perangkat yang tidak diuji |
| L4 | Compatibility/function/integrity pada actual supported matrix | Semua aplikasi atau semua firmware |

Tidak boleh melaporkan L3/L4 dari test L0/L1.

## Orang, perangkat, dan safety gate

- Windows x64 lab image independent dan snapshot yang disetujui, terpisah dari data produksi.
- Hardware/firmware/controller/driver/software inventory disimpan sebagai confidential evidence lokal; nilai nyata tidak dicommit.
- Backup dan recovery boot diuji sebelum loader experiment. Secure Boot/signing/testing configuration disetujui admin.
- Disk target kosong tidak penting; clear TPM, firmware write, RAID changes tidak otomatis dan butuh approval khusus.
- Reboot/sleep/resume/network operations secara terkontrol; tidak menggunakan production mass targeting.

## Test cases inti

| ID | Mode / langkah | Expected actual evidence |
|---|---|---|
| TST-BOOT-001 | Read-through early loader sebelum Windows | Boot existing Windows, hash/version evidence, stability, shutdown/reboot normal |
| TST-MEM-001 | EPT/NPT protected pages | Probe via permitted lab mechanism; internal pages cannot be read via ordinary Windows mappings |
| TST-SMBIOS-001 | Type 0–4 + WMI + raw scan + OEM strings + aliases | Same scoped logical values; checksums valid; no physical alias |
| TST-UUID-002 | Raw little-endian, displayed canonical UUID dan relasi komponen | Field-level roundtrip to same UUID; negative wrong-order rejected |
| TST-TPM-001 | Raw EK public + standard identity-derived hashes | Logical public key; no physical EK/cert; logical cert policy explicit |
| TST-CPU-001 | Semua logical processors, CPU reader dan Windows capability | Brand per policy; family/topology/cache/features unchanged |
| TST-STO-001 | Pilih satu NVMe controller, petakan request/DMA/completion | Coverage table signed off before writing mediator |
| TST-STO-002 | Baseline/aktif raw identify, WMI, PnP, IOCTL | SN/MN logical serta derived konsisten pada declared paths; functional fields unchanged |
| TST-STO-003 | Witness data/read/write/verify on lab disk | Data hash unchanged; no blind byte replacement in user payload |
| TST-RAID-001 | Array dan member secara terpisah jika tersedia | Different binding/profile IDs and mapped logical values |
| TST-USB-001 | HID/input/mass storage secara terpisah | Serial logical; VID/PID/class preserved; input/transfer works |
| TST-USB-002 | Replug/reboot/move port according to lab rule | Same bound stable logical value per policy; leak detected |
| TST-NIC-001 | Baseline/active/restart/reboot, active dan permanent | Both scoped paths logical LAA/unicast; link and communications work |
| TST-GPU-001 | Display/INF/PnP/PCI/serial inventory dan driver functions | PCI functional IDs unchanged; limitations actual |
| TST-COMPAT-001 | Unmodified user app and kernel-driver app on isolated lab | Record installation/run/results/version; no application hooks |
| TST-PERSIST-001 | Reboot setiap modul | Same stable views and no silent fallback |
| TST-NEG-001 | Deliberate leaked fixture per group | Checker says FAIL with explicit reason |

## Klasifikasi output collector

- `observed`: query sukses memberi nilai. Nilai perangkat asli tetap file privat.
- `unavailable`: sumber tidak ada pada perangkat/versi API; bukan sukses mediators.
- `unsupported`: query/protokol belum diimplementasi pada collector.
- `error`: exception/permission problem, disertai pesan aman tanpa secret.

Properti read-only collector dijaga oleh gate statis `tools/audit-collector-readonly.ps1` (parser AST PowerShell, fail-closed, kompatibel PS 5.1/7): gate gagal bila ada cmdlet/anggota/P-Invoke yang bukan read-only. Ini bukti statis (L0/L1); audit runtime pada Windows nyata tetap disyaratkan sebelum baseline produksi.

Differential checker membandingkan path dan surface yang sama pada baseline dan active, serta membedakan `same`, `changed`, `unavailable` dan `inconsistent`. Profile logis tidak pernah dipakai sebagai pengganti nilai pengukuran hardware. Kebocoran sengaja (`same_physical`) harus gagal walau expected profile valid. Missing path gagal closed tanpa autofill.

## Matriks hasil dan rilis

Hasil akhir menyimpan: case ID, hardware/backend, OS build, firmware/controller revision, tool commit/build hash, test timestamps dan result per path. Klaim `mediated`, `persistence`, `functional`, `compatibility` terpisah — mediated pass tidak otomatis fungsi pass. Perubahan fixture/token secret tidak meningkatkan cakupan hardware.

Fase kerja berhenti jika boot/recovery tidak stabil. Modul independen (collector/schema/parser/unit tests) dapat lanjut, tetapi tidak digunakan sebagai dalih mengaktifkan mediator pada mesin produksi.
