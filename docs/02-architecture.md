# 02 — Arsitektur

## Aktivasi dan trust boundary

```text
UEFI firmware
    |
    v
LapisID early loader -- load and validate sealed per-device profile
    |                         |
    |                         +--> profile controller --> audited mediators
    |
    +--> VT-x/AMD-V init
    +--> EPT/NPT: Windows memory separate from protected LapisID pages
    +--> logical SMBIOS tables in protected memory
    +--> audited handler registration (default: fail-closed, not passthrough)
    |
    v
Windows Boot Manager --> existing Windows x64 installation
```

Identitas fisik tetap di perangkat. Hanya jawaban pada jalur yang telah dipetakan yang diberi nilai logis. Memori hypervisor menyimpan profil dalam representasi internal dan tidak dimasukkan ke memory payload/log yang dapat dibaca Windows. Boot variable untuk provisioning berisi blob terproteksi dan bukan secret cleartext repository.

## Komponen

| Komponen | Tanggung jawab | Status |
|---|---|---|
| UEFI early loader | Autentikasi payload, pemilihan profil perangkat, aktivasi VMM sebelum handoff Windows. | Kerangka; belum bootable. |
| VMM core | State per logical processor, aktivasi dan fail-safe error. | Kerangka; belum runtime. |
| VMX/SVM backends | Penyiapan mode prosesor, VMCS/VMCB dan exit handling arsitektur. | Belum diimplementasi. |
| EPT/NPT | Pemetaan memori, perlindungan halaman internal, redirect SMBIOS secara terkontrol. | Desain saja. |
| Profile controller | Schema + semantic validation, per-device sealed input, pemetaan nilai logis, fail-closed. | Validator host tersedia; runtime belum. |
| SMBIOS provider | Type 0–4, string table, OEM strings, checksum, alternate entry point. | Rancangan vertical slice; belum runtime. |
| CPUID policy | Baseline read-through, kemudian hanya leaf brand string; semua LP konsisten. | Kerangka read-through; belum runtime. |
| TPM mediator | Audited command classes, EK material lab, properti dan certificate policy. | Coverage/design saja. |
| Storage mediator | Controller-specific request/DMA/completion correlation. | Menunggu controller lab; coverage template. |
| USB/NIC/GPU | Kelas-perangkat/protocol scoped mediation dan compatibility test. | Inventaris/desain, belum mediator. |

## Policy fail-closed

Setiap caption atau perintah masuk ke salah satu state:

- `audited_identity`: handler mengganti field yang telah dipetakan dengan nilai logis yang sesuai.
- `audited_non_identity`: passthrough diizinkan berdasarkan audit command/revision, bukan whitelist global.
- `unsupported`: tidak diteruskan otomatis; hasilkan protocol error atau state boot fail-closed sebagaimana didokumentasikan. Perangkat read-only biasa tidak boleh diputus karena command tidak penting, tetapi command yang berpotensi membocorkan identitas tidak boleh lolos diam-diam.

Profile rusak tidak memicu random generation per boot. Profile module harus gagal sebelum boot atau memasuki error deterministik yang tercatat tanpa membocorkan serial fisik. Nilai `physical_identity_fallback` wajib `false`.

## Validasi dan deployment profil

Profil JSON publik untuk fixture/test tooling menyimpan nilai inti dan reference modul serta expected views. **File JSON ini bukan format secret production seadanya:** deployment produksi harus menyimpan envelope terproteksi, authentication/integrity, device binding dan secret handling dalam komponen profile_store di luar Windows. Tooling host tidak memvalidasi atau memproduksi trust pada deployment envelope.

Logical identifiers dibuat oleh provisioning yang terkontrol menggunakan randomness kriptografis yang sesuai, lalu disimpan. Tidak dihitung dengan hash serial fisik. Locally administered MAC disetel bit yang tepat. String serial dan UUID memiliki unique namespace dan tidak disamakan antar kelompok tanpa alasan.

## Vertical slice SMBIOS

1. Petakan 32-bit entry point `_SM_`, 64-bit `_SM3_`, structure table, `GetSystemFirmwareTable('RSMB')` dan firmware namespace yang tersedia.
2. Bangun Type 0/1/2/3/4 terpisah, index string satu-based, double-NUL termination, structure/table length dan checksum 8-bit.
3. UUID internal disimpan sebagai bytes RFC 4122. Representasi little-endian hanya mengubah field pertama saat serialisasi SMBIOS yang relevan; tidak mem-bulk-reverse 16 byte.
4. Redirect entry point dan seluruh alias/table mapping melalui EPT/NPT; raw scan tidak boleh menemukan nilai fisik yang tertinggal di entry point lama.
5. OEM strings dan Type 11 diperiksa; extra tables memerlukan policy. Type 4 display/name dibedakan dari CPUID feature/topology.

### Safety gate SMBIOS

Read-only parsing fixtures dan unit-test checksum dahulu. Aktifkan setelah read-through boot/reboot stabil. Bandingkan WMI dan raw table. Kegagalan alternate mapping adalah kebocoran, bukan supported identity.

## Vertical slice TPM

- Mulai command parser/length bounds dan audit per command. Jangan mengimplementasikan emulasi umum TPM.
- Resource manager/Windows dapat mengubah urutan dan menambah command; coverage harus merujuk command byte stream aktual, bukan nama API saja.
- EK certificate policy default `absent` pada PoC. Public EK logis dihasilkan oleh policy yang ditinjau; private operations tidak boleh memakai/private-key material TPM fisik secara tidak sengaja. TPM crypto semantics selain inventory tidak diklaim sampai desain lanjutan selesai.
- Kegagalan persistent/sealed storage, NV index atau unsupported command harus fail-closed tanpa passthrough implisit.

## Vertical slice storage

Untuk NVMe, kandidat pertama (belum dipilih): satu controller NVMe non-production dengan namespace kosong, setelah revision/PCI mapping didokumentasikan. Petakan admin queue, Identify command dan DMA PRP/SGL. Mediasi hanya response `Identify Controller` field Model Number (MN), Serial Number (SN), serta relevant namespace IDs setelah semuanya diaudit.

Setiap completion dikorelasikan ke request valid. Length bounds diperiksa, dan hanya field dalam buffer respons identitas yang diubah. Kapasitas, NSZE/NCAP, LBA format dan alignment tetap. Tidak ada scan/replace disk. Setelah mediator lulus unit, jalankan WMI, PnP, IOCTL, raw identify, read/write dan hash data sebelum/sesudah di disk lab.

Controller belum dipilih ialah blocker untuk implementasi, bukan izin untuk mengklaim semua NVMe didukung. SATA/SCSI/RAID/USB bridge mengikuti coverage tersendiri.
