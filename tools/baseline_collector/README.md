# Read-only baseline collector (Windows)

`Collect-LapisIdBaseline.ps1` (v0.2.1) mengumpulkan inventori identitas lokal secara **read-only** untuk baseline LapisID.

Yang **tidak** dilakukan collector:
- mengubah registry, hostname, EEPROM, state TPM, state storage, atau state jaringan;
- memasang driver;
- mengirim IOCTL atau command perangkat.

Run default hanya menulis file evidence `-OutputPath`, beserta foldernya bila belum ada. Dua switch yang memakai `Add-Type` (`-IncludeFirmwareTableApi`, `-IncludeTpmPublic`) juga membuat compiler C# menulis lalu menghapus file sementara di `%TEMP%`, berisi sumber C# yang sudah direview dan assembly-nya, tanpa data host.

**Status audit** (2026-12-14, [docs/10](../../docs/10-windows-runtime-audit-2026-12-14.md)):
- **Sudah:** dijalankan pada Windows PowerShell 5.1 nyata (bukti L1). Setiap run dijalankan dengan v0.2.0, lalu diulang dengan v0.2.1; status per path tiap pasangan run identik:
  - non-elevated oleh agen;
  - dua run elevated oleh pemilik host: tanpa opt-in (0 `error`) dan dengan ketiga switch opt-in.
- **Diaudit; sengaja ditolak:** PowerShell 7 (keep rejecting — lihat `docs/10` §3.5).

## Menjalankan

1. Jalankan gate lebih dulu dan catat sha256 yang dicetaknya. Langkah lengkap dan pre-flight host ada di [docs/09](../../docs/09-lab-readiness-checklist.md) §D.
2. Jalankan collector dari root repo, selalu di **proses `powershell.exe` baru**:

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\audit-collector-readonly.ps1
powershell -NoProfile -ExecutionPolicy RemoteSigned -File tools\baseline_collector\Collect-LapisIdBaseline.ps1 -OutputPath .\lab-output\baseline.json
python tools\lapisid_diff.py summary .\lab-output\baseline.json
```

Catatan:
- **Runtime:** hanya **Windows PowerShell 5.1** (Desktop, proses 64-bit). PowerShell 7 ditolak secara sadar (sudah diaudit — `docs/10` §3.5). Penolakannya dua lapis: `#Requires -Version 5.1 -PSEdition Desktop` menolak skrip sebelum binding parameter, lalu guard di pre-flight menjadi lapis kedua. PowerShell 32-bit (SysWOW64) juga ditolak.
- **Execution policy:** `-ExecutionPolicy RemoteSigned` hanya berlaku untuk proses itu. Kebijakan bawaan Windows (`Restricted`) menolak skrip.
- **Jangan dot-source atau `&`** di sesi yang sudah terbuka. Collector mem-pin `PSModulePath` untuk prosesnya sendiri.
- **Di akhir run** tercetak jumlah per status, `collection_complete`, sha256 evidence, dan sha256 sumber collector. **sha256 sumber harus sama dengan digest gate.**
- **Exit 1** berarti run ini tidak menghasilkan baseline yang layak. Penyebabnya salah satu dari tiga:
  - **Pre-flight menolak.** Pesannya diakhiri "No data was collected", dan tidak ada file yang ditulis. Bila skrip terlanjur dijalankan di PowerShell 7, penolakan datang lebih awal dari `#Requires`, dengan pesan PowerShell sendiri ("…cannot be run because it contained a "#requires" statement…"). Di kasus ini pun tidak ada file yang ditulis.
  - **Penulisan akhir ditolak.** Tanpa `-Force`, collector tidak menimpa file evidence yang muncul selama koleksi berlangsung, jadi hasil run ini tidak ditulis.
  - **Koleksi tidak lengkap.** Satu seksi gagal tak terduga: konsol mencetak `Aborted sections: …` dan evidence mencatat `collector.aborted.<seksi>`. File tetap ditulis, tetapi jangan dipakai sebagai baseline.

## Parameter

| Parameter | Arti |
|---|---|
| `-OutputPath` (wajib) | File evidence, di-resolve terhadap lokasi PowerShell. Harus file di drive lokal; UNC dan drive jaringan ditolak sebelum disentuh. Di dalam repo LapisID wajib di bawah `lab-output\`. |
| `-CaseId` | Default: GUID acak. Jangan memakai hostname atau serial. |
| `-Force` | Izinkan menimpa file evidence yang sudah ada. Tanpa ini, file lama tidak pernah ditimpa. |
| `-IncludeFirmwareTableApi` | Opt-in. Membaca tabel SMBIOS juga lewat `kernel32!GetSystemFirmwareTable('RSMB')` (C# tertanam), lalu mencatat apakah tabelnya byte-identik dengan tabel WMI. |
| `-IncludeTpmPublic` | Opt-in. Membaca EK publik lewat NCrypt `PCP_EKPUB` pada "Microsoft Platform Crypto Provider" (C# tertanam). Hanya bagian publik; tidak ada private key. |
| `-IncludeTpmCertificateMetadata` | Opt-in. Metadata sertifikat EK lewat `Get-TpmEndorsementKeyInfo`. Butuh elevated; tanpa elevasi dicatat `error`. |

## Pengerasan

- **Pre-flight diawali `$ErrorActionPreference = "Stop"`.** Windows PowerShell 5.1 melewati `throw` tingkat skrip bila preferensinya `SilentlyContinue`/`Ignore`. Preferensi itu bisa berasal dari `-ErrorAction` pemanggil, atau diwarisi skrip yang dijalankan dengan `&`. Dengan baris ini di depan, setiap penolakan tetap menghentikan skrip (A-3, sejak v0.2.1).
- **Mode bahasa** dicek sesudahnya. ConstrainedLanguage (WDAC/AppLocker) ditolak dengan pesan jelas.
- **Modul:** `PSModulePath` dipin ke `$PSHOME\Modules` sebelum perintah pertama, dan setiap perintah ditulis lengkap dengan nama modulnya (`CimCmdlets\Get-CimInstance`, `NetAdapter\Get-NetAdapter`, …). Dengan begitu, modul atau fungsi dari folder lain tidak dapat menggantikan perintah yang sudah direview.
- **Timeout:** query CIM memakai `-OperationTimeoutSec 120`. `Get-NetAdapter` tidak punya parameter timeout.
- **Tanpa pipeline** atas objek CIM atau observasi. Ini mengurangi apa yang bisa direkam Module Logging.
- **`Add-Type`** hanya dipakai pada dua switch opt-in. Syaratnya, path `%TEMP%` harus bisa direpresentasikan dalam code page ANSI (batas csc PS 5.1); bila tidak, baris dicatat `error` dengan catatan "Not attempted". Run default tidak mengompilasi kode.
- **Status:** setiap path tercatat tepat satu kali dengan status eksplisit: `observed`, `unavailable`, `unsupported`, `error`, atau `absent`. Nilai kosong tidak pernah `observed`.
- **Isolasi kegagalan:** kegagalan satu sumber menjadi baris `error`, dan catatannya hanya memuat tipe exception dan kode.

## Sumber dan path

Akhiran `.N` adalah indeks instance. Path koleksi (`cpu.processors`, `storage.physical`, `wmi.disk`, `usb`, `nic.adapters`, `gpu`) hanya mencatat jumlah.

| Seksi | Path | Sumber |
|---|---|---|
| host | `host.os`, `host.system_type`, `platform.hypervisor_present` | `Win32_OperatingSystem`, `Win32_ComputerSystem` |
| platform | `platform.device_guard` (status VBS) | `root/Microsoft/Windows/DeviceGuard:Win32_DeviceGuard` |
| smbios-wmi | `wmi.system.serial`, `wmi.system.uuid`, `smbios.system`, `wmi.baseboard`, `wmi.chassis`, `wmi.bios` | `Win32_ComputerSystemProduct`, `Win32_BaseBoard`, `Win32_SystemEnclosure`, `Win32_BIOS` |
| cpu | `cpu.brand_string.N`, `cpu.topology.N`, `cpu.virtualization.N`, `cpu.psn.N` (unsupported) | `Win32_Processor` |
| smbios-raw | `raw.smbios.version`, `raw.smbios.table`, `raw.smbios.uuid_le`, `raw.smbios.type1.serial`, `raw.smbios.type2.serial`, `raw.smbios.type2.asset_tag`, `raw.smbios.type3.serial`, `raw.smbios.type4.version` (instance berikutnya: sufiks `.k`) | `root/wmi:MSSmBios_RawSMBiosTables`, diparse di PowerShell |
| smbios-rsmb | `raw.smbios.rsmb_crosscheck` | opt-in `-IncludeFirmwareTableApi` |
| storage | `controller.nvme.identify`, `controller.sata.identify`, `controller.scsi.vpd`, `controller.raid.management` (semua unsupported), `storage.physical.N`, `storage.functional.N`, `wmi.disk.N` | `root/Microsoft/Windows/Storage:MSFT_PhysicalDisk`, `Win32_DiskDrive` |
| tpm | `wmi.tpm.properties` (butuh elevated), `tpm.cc.audit` dan `tpm.cert.endorsement` (unsupported), `tpm.cert.metadata` (opt-in; tanpa switch: unsupported), `tpm.ek.rsa_public` (opt-in) | `root/cimv2/Security/MicrosoftTpm:Win32_Tpm`, `Get-TpmEndorsementKeyInfo`, NCrypt `PCP_EKPUB` |
| usb | `usb.N`, `usb.descriptors.raw` (unsupported) | `Win32_PnPEntity` dengan filter `PNPDeviceID LIKE 'USB%'` |
| nic | `nic.active.N`, `nic.permanent.N`, `nic.eeprom_or_register` (unsupported) | `Get-NetAdapter -IncludeHidden` |
| gpu | `gpu.N` | `Win32_VideoController` |
| pc | `pc.hostname` | `[Environment]::MachineName` |

Envelope evidence juga mencatat provenance di blok `collector`: `name`, `version`, `source_sha256_lf`, `powershell`, `edition`, `process_64bit`, `language_mode`, `switches`, dan `commands`. Di tingkat atas ada `elevated`, `collection_complete`, `os_build`, `system_architecture`, dan `boot_time_utc`.

## Batas query

- **Unsupported, belum diimplementasi:** raw IOCTL ATA/NVMe/SCSI, USB descriptor, register atau EEPROM NIC, command vendor RAID, command TPM, dan raw NV read sertifikat TPM.
- **CPU serial:** `ProcessorId` Windows tidak dipakai sebagai klaim CPU serial. PSN/PPN/PAT tetap unsupported sampai audit arsitektur.
- **SMBIOS mentah** diparse sesuai DSP0134:
  - struktur atau string di luar batas → `error`;
  - byte UTF-8 tidak valid → `error`;
  - field di luar formatted length, atau string bernomor 0 → `unavailable`;
  - tipe struktur yang tidak ada di tabel → `absent`.
- **UUID:** `raw.smbios.uuid_le` adalah 16 byte Type 1 offset 08h **apa adanya** (tiga field pertama little-endian untuk SMBIOS 2.6+). `wmi.system.uuid` adalah observasi independen. Pada run 2026-12-14 keduanya hanya cocok bila dibaca little-endian ([docs/10](../../docs/10-windows-runtime-audit-2026-12-14.md) §5).
- **Tanpa elevasi**, `wmi.tpm.properties` tercatat `error` (AccessDenied). Dengan elevasi tercatat `observed` (run pemilik host 2026-12-14).
- **Adapter tersembunyi** tanpa alamat MAC tercatat `unavailable`.

## Privasi

File output memuat data host nyata: serial, raw SMBIOS, hardware ID, MAC, metadata TPM, dan hostname.

- **Jangan commit.** `lab-output/` di-ignore Git, tetapi tanpa ACL. Jika repo berada di folder tersinkron atau bersama, simpan evidence di folder lokal privat di luar repo.
- **Jangan membukanya** di asisten AI atau editor dengan fitur AI.
- **Yang boleh dibagikan:** baris status di akhir run, serta keluaran `python tools\lapisid_diff.py summary` dan `baseline`. Keduanya tanpa nilai observasi. `case_id` acak per run (dicetak `summary` dan `baseline`) dan digest file evidence (dari `baseline` dan baris status collector) jangan ditulis ke file repo atau di-commit.

## Bukti dan komparasi

```powershell
python tools\lapisid_diff.py summary .\lab-output\baseline.json
python tools\lapisid_diff.py baseline .\lab-output\baseline.json
```

- `summary` mencetak metadata envelope (termasuk `case_id` acak per run) lalu satu baris per observasi (status, path, group, source, note), **tanpa nilai observasi**. Rinciannya di [README differential checker](../differential_checker/README.md).
- `baseline` memvalidasi struktur lalu mencetak `case_id` dan sha256 atas JSON kanonis seluruh file. Digest itu mengidentifikasi isi file dan berubah tiap run, jadi bukan fingerprint host.
- `compare` dan `persistence` **belum boleh dijalankan** sebelum ada mediasi nyata. Atas evidence mentah collector, keduanya memang FAIL closed karena path ter-indeks (`nic.active.0`, …) belum dipetakan ke `binding_id` profil. Lihat [differential checker](../differential_checker/README.md).
