# 03 — Identity matrix

Status di bawah adalah status pekerjaan repository, bukan hasil hardware. `Inventory` berarti collector mencoba mencatat sumber; bukan mediasi.

| Kelompok | Field/representasi | Sumber/jalur yang harus diperiksa | Pendekatan/policy | Wajib empat-mode test | Status |
|---|---|---|---|---|---|
| PC Name | Hostname Windows | `ComputerName`, supported Windows configuration | Rename Windows sebagai prosedur pendamping; bukan mediator ring -1 | N/A (komponen terpisah) | Not implemented |
| CPU Name | Brand string; Type 4 processor name | CPUID `0x80000002..0x80000004`; SMBIOS Type 4; registry/WMI hanya untuk observasi | CPUID policy + SMBIOS Type 4; topology/features read-through | Ya | Inventory + design |
| CPU PSN/PPN/PAT | Serial, part number, asset tag jika tersedia | CPUID/MSR dan SMBIOS sesuai arsitektur/vendor | Jika sumber tidak tersedia, pertahankan `not_available`; jangan menciptakan nomor | Ya | Inventory + design |
| Motherboard | Manufacturer, product, version, serial, asset tag | SMBIOS Type 2, WMI `Win32_BaseBoard`, raw firmware | Type 2 logical; audit OEM strings/table tambahan | Ya | Inventory + design |
| BIOS | Vendor, version, release date | SMBIOS Type 0, WMI `Win32_BIOS`, firmware interfaces | Type 0 logical; mediasi hanya field yang diaudit | Ya | Inventory + design |
| UUID | SMBIOS bytes; GUID display; big/little-endian | SMBIOS Type 1, WMI `Win32_ComputerSystemProduct.UUID`, raw tables | Satu UUID logis; field-wise RFC 4122/SMBIOS conversion, bukan reverse seluruh byte | Ya | Inventory + design + synthetic negative test |
| SMBIOS serial | System, baseboard, chassis serial; asset tag | Type 1/2/3; `Win32_SystemEnclosure`; OEM strings | String table rebuild, checksum, alternate mapping | Ya | Inventory + design |
| TPM EK | EKpub, EKpub hash dan readers | TPM commands dan Windows TPM/PowerShell surfaces | EK logis kriptografis valid dan stabil; tidak Clear TPM/change seed | Ya | Inventory + coverage/design |
| TPM certificate | Kehadiran, raw cert, serial, thumbprint, issuer, subject | Endorsement NV, cert stores dan TPM vendor paths | Default absent PoC atau internal lab issuer; tidak mengaku/salin sertifikat OEM | Ya | Inventory + coverage/design |
| TPM properties | Manufacturer, vendor strings, firmware, NV identity | `TPM2_GetCapability`, `TPM2_GetRandom` handling sesuai audit, NV/PS and vendor paths | Tidak auto-passthrough; audit per command; unsupported explicit | Ya | Coverage/design |
| Storage logical | Logical disk/array serial, Storage Device ID, Device Instance ID | `Get-Disk`, WMI Storage classes, PnP properties, IOCTL | Map yang sama dengan physical source; turunan harus konsisten; tidak blind replace | Ya | Inventory + design |
| Storage physical | Model, serial, capacity | `Get-PhysicalDisk`, `Win32_DiskDrive`, PnP/IOCTL, ATA/NVMe/SCSI | Field identity only via audited protocol handler | Ya | Inventory + vertical slice plan |
| ATA/SATA | IDENTIFY serial, WWN | `ATA IDENTIFY DEVICE`, SMART/vendor IOCTL | Protocol request/response mediator | Ya | Design only; controller unselected |
| SCSI | VPD unit serial; device identification | INQUIRY VPD `0x80`, `0x83` via IOCTL | Request context and valid bounds; only specified VPD fields | Ya | Design only |
| NVMe | Controller SN/MN; NS identifiers; persistent IDs | Admin Identify controller/namespace, completion, DMA PRP/SGL | Candidate controller lab, audited completions; geometry immutable | Ya | Design template; controller unselected |
| RAID | Array serial dan serial member | Vendor management, standard Windows storage protocol | Array/member identities terpisah per policy | Ya | Design only; vendor path unknown |
| USB | iSerialNumber, string descriptor, bridge serial, Device Instance ID | USB descriptors, bridge protocol, PnP | Same logical per device/profile; VID/PID/class preserved; HID/storage separate | Ya | Inventory + design |
| MAC | Active dan permanent MAC | `Get-NetAdapter`, `NetAdapterAdvancedProperty`, documented NIC interfaces | Locally administered unicast logical MAC; no copied OUI; EEPROM/register leaks audited | Ya | Inventory + design |
| GPU | Display name, PNP, PCI Vendor/Device, serial | PnP, DXGI/driver, PCI and vendor-provided interfaces | Functional identity stable; INF/display name separated; never change PCI IDs solely cosmetic | Ya | Inventory + design |
| ARP table | ARP peers/cache | Out of scope | Di luar proyek | N/A | Out of scope |
| Monitor EDID | Monitor descriptor/EDID | Out of scope | Di luar proyek | N/A | Out of scope |

## Coverage dan hal yang tidak boleh disamakan

- Kapasitas, namespace/LBA geometry, PCI match IDs, USB VID/PID/class, CPU topology/cache/features adalah fungsional; bukan target kosmetik.
- `Win32_*` hanya salah satu jalur observasi. Perbandingan meliputi PnP dan IOCTL/raw protocol jika tersedia aman. Jika query raw tidak didukung, catat unsupported — bukan success.
- Satu serial fisik dapat muncul pada path turunan. Peta sumber → turunan harus signed off sebelum mediation.
- Nilai fixture pada repo dibuat-buat. Tidak ada EK certificate asli atau serial perangkat nyata dalam source public.

## Format baseline untuk differential checker

Collector membuat envelope `schema: lapisid.baseline.v1`, `case_id`, `platform`, timestamp dan daftar `observations`. Setiap `observation` memiliki `path`, `group`, `source`, `status` (`observed`/`unavailable`/`unsupported`/`error`), serta `value` hanya jika observed. Nilai dapat sintetis maupun host-private; metadata sensitivity disimpan pada envelope.

Refusal/error dari query tidak dibuat `observed`. PnP/IOCTL yang perlu driver atau privilege yang tidak tersedia harus `unsupported`/`unavailable` secara eksplisit. Ini mencegah query failure disalahartikan sebagai sukses mediasi.
