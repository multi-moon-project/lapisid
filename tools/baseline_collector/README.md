# Read-only baseline collector (Windows)

`Collect-LapisIdBaseline.ps1` mengumpulkan inventori lokal melalui CIM query, `Get-PhysicalDisk`, `Get-NetAdapter`, `GetSystemFirmwareTable('RSMB')`, dan opt-in public TPM key export. Tidak ada perubahan registry, hostname, EEPROM, TPM state, storage state atau network state; tidak ada IOCTL/raw command perangkat pada tahap ini.

**Belum diuji (dijalankan) pada Windows pada environment pengembangan ini.** File ini perlu diaudit runtime pada Windows PowerShell 5.1 dan PowerShell 7 sebelum digunakan sebagai baseline produksi. Properti read-only sudah dijaga oleh gate statis `tools/audit-collector-readonly.ps1` (parser AST, fail-closed, kompatibel PS 5.1/7) — jalankan `pwsh -NoProfile -File tools/audit-collector-readonly.ps1` dari root repo; audit runtime pada Windows nyata tetap wajib. PowerShell compilation helper untuk SMBIOS/NCrypt tidak menginstal driver atau memodifikasi aplikasi.

## Penggunaan lab

```powershell
# Jalankan hanya setelah query dan path output direview pada host lab.
Set-ExecutionPolicy -Scope Process RemoteSigned
.\Collect-LapisIdBaseline.ps1 -OutputPath "$env:TEMP\lapisid-output\baseline.json"
```

Public EK adalah opt-in (hanya public key export NCrypt; tidak ada private key):

```powershell
.\Collect-LapisIdBaseline.ps1 -OutputPath "$env:TEMP\lapisid-output\baseline.json" -IncludeTpmPublic
```

Default TPM certificate raw NV read **unsupported**. Opsi `-IncludeTpmCertificateMetadata` mencoba query metadata cmdlet pada ketersediaan OS yang ada, bukan mengaku melakukan raw NV read. Tidak ada pemuatan private key atau pengiriman network.

## Batas query

- Exception dan API not implemented disimpan sebagai `error`/`unsupported`; collector tidak menggantinya nilai logical atau `observed`.
- Raw IOCTL ATA/NVMe/SCSI, USB descriptor, NIC register/EEPROM dan RAID vendor command belum diimplementasi, semua dinyatakan `unsupported`.
- Baseline UUID raw berasal dari bytes SMBIOS Type 1 offset 8; WMI UUID adalah observasi independen. Parser memeriksa struktur/length, namun harus divalidasi hardware lab sebelum dipakai sebagai referensi coverage.
- Informasi Windows `ProcessorId` tidak disertakan sebagai klaim CPU serial. PSN/PPN/PAT adalah unsupported sampai audit arsitektur.
- Source per observasi dipertahankan agar checker menolak duplicate query atau source kosong.
- File output memuat `host-private` serial, raw SMBIOS, hardware IDs, MAC dan metadata TPM; jangan commit output ke `tests/fixtures`.

## Bukti dan komparasi

```powershell
python tools/lapisid_diff.py baseline .\baseline.json
python tools/lapisid_diff.py compare .\baseline.json .\active.json .\profile.json
python tools/lapisid_diff.py persistence .\active-before.json .\active-after.json .\profile.json
```

`compare` hanya PASS scoped mediation apabila semua path yang diminta terobservasi, berubah dan sesuai profil. `persistence` terpisah. Tidak ada compatibility pass pada laporan ini — itu harus diuji secara independen. Saat baseline/active collector tidak memuat path yang dibutuhkan comparator, hasilnya **FAIL/missing coverage**, bukan success.
