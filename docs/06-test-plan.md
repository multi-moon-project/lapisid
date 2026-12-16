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
| TST-CPU-001 | Semua logical processors, CPU reader dan Windows capability | Interface-selected profile per policy; family/topology/cache/features di luar policy tidak diacak; cross-LP consistent |
| TST-CPU-002 | Signed synthetic fixture untuk 256 CPUID interface leaves; runtime leaf/subleaf matrix pada guest lab | HMAC/model binding valid; reference mapping exact per leaf dan model; bukan nol generik; invalid seals/model/policy gagal tanpa output |
| TST-CPU-003 | RDMSR/WRMSR `0x40000000..0x400000ff` dari guest pada profil tanpa synthetic MSR | `#GP(0)` dengan vector/error/RIP semantics sesuai arsitektur; tidak ada return nol atau physical passthrough |
| TST-CPU-004 | Warmup dan repeated paired workload native/guest pada seluruh LP didukung | Fixed sample blocks; median/IQR/p95/p99, control cost dan catatan interupsi/migrasi; anggaran per handler diverifikasi |
| TST-CPU-005 | TSC/LAPIC/HPET/PM timer, migration, reboot, sleep/resume | Monotonicity dan absolute-time/rate model terpenuhi; perbedaan antar sumber waktu menjadi kegagalan terukur |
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
- `unavailable`: sumber terbaca tetapi tidak memberi nilai (kosong, tidak ada item, atau sentinel seperti UUID semua-00/FF); bukan sukses mediator.
- `unsupported`: query/protokol belum diimplementasi pada collector.
- `error`: exception/permission problem, disertai pesan aman tanpa secret (hanya tipe exception dan kode).
- `absent`: struktur yang diharapkan tidak ada di sumber, misalnya tabel SMBIOS tanpa Type 1.

Setiap path tercatat tepat satu kali, dan nilai kosong tidak pernah berstatus `observed`.

Properti read-only collector dijaga oleh gate statis `tools/audit-collector-readonly.ps1`. Gate memakai parser AST PowerShell dan tidak menjalankan target.

Gate bersifat **allowlist** yang diturunkan dari collector yang sudah direview. Yang harus tercantum di allowlist:
- perintah lengkap dengan nama modul, beserta parameternya;
- query CIM (namespace, kelas, filter);
- tipe .NET;
- pemanggilan member statis dan instance, dengan argumen path dipin;
- target assignment dan pin `PSModulePath`;
- jenis statement/ekspresi (tipe node AST) yang dipakai collector;
- DLL, `extern`, dan identifier C# tertanam, ditambah SHA-256 teks setiap blok C# yang sudah direview.

Pipeline yang meneruskan input ke perintah ditolak, karena parameter yang terikat dari input pipeline tidak terlihat oleh pin. Redirection, invocation dinamis non-literal, serta `using`/`#requires` yang memuat kode juga ditolak.

Kode exit:
- selain yang di allowlist = pelanggaran (exit 2);
- error parse = exit 3;
- runtime tidak didukung atau target tidak ditemukan = exit 1, tanpa verdict.

Diverifikasi di Windows PowerShell 5.1 pada 2026-12-14:
- PASS pada collector v0.2.1 (sha256 LF-normalised `25453797…`), dan sebelumnya juga pada v0.2.0 (`b90c2fa1…`);
- 180 mutan `tests/powershell/Test-ReadOnlyGate.ps1` ditolak dengan alasan yang ditargetkan (188 cek total). Termasuk di dalamnya penolakan `pwsh`, aturan struktural guard runtime-engine PS7-05 beserta perbaikan review-nya, serta aturan `#Requires` (tanpa klausa lain) dan urutan pre-flight dari perbaikan A-3 (lihat `docs/10` §3.5);
- 117 sampel negatif sintetis parse-only ditolak (exit 2 = 111, exit 3 = 6, tanpa crash).

PowerShell 7 sudah diaudit dan sengaja ditolak ([10](10-windows-runtime-audit-2026-12-14.md) §3.5); gate dan collector menolak runtime selain Windows PowerShell 5.1 Desktop. Ini bukti statis (L0/L1): gate tidak membuktikan perilaku fungsi native atau provider CIM saat runtime.

Audit runtime Windows PowerShell 5.1 non-elevated sudah dilakukan ([10](10-windows-runtime-audit-2026-12-14.md)), juga dengan collector v0.2.1. Pemilik host menambah dua run elevated: tanpa opt-in (0 `error`) dan dengan ketiga switch opt-in. Keduanya dijalankan dengan v0.2.0, lalu diulang dengan v0.2.1 dengan hasil per status/path identik. PowerShell 7 sudah diaudit dan sengaja ditolak ([10](10-windows-runtime-audit-2026-12-14.md) §3.5), jadi baseline produksi tetap dijalankan di Windows PowerShell 5.1.

Differential checker membandingkan path dan surface yang sama pada baseline dan active, serta membedakan `same`, `changed`, `unavailable` dan `inconsistent`. Profile logis tidak pernah dipakai sebagai pengganti nilai pengukuran hardware. Kebocoran sengaja (`same_physical`) harus gagal walau expected profile valid. Missing path gagal closed tanpa autofill.

## Matriks hasil dan rilis

Hasil akhir menyimpan: case ID, hardware/backend, OS build, firmware/controller revision, tool commit/build hash, test timestamps dan result per path. Klaim `mediated`, `persistence`, `functional`, `compatibility` terpisah — mediated pass tidak otomatis fungsi pass. Perubahan fixture/token secret tidak meningkatkan cakupan hardware.

Fase kerja berhenti jika boot/recovery tidak stabil. Modul independen (collector/schema/parser/unit tests) dapat lanjut, tetapi tidak digunakan sebagai dalih mengaktifkan mediator pada mesin produksi.
