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

## Runtime stack sasaran (ring layering)

Diagram aktivasi di atas menunjukkan urutan boot. Diagram ini menunjukkan susunan ring saat sistem berjalan pada host yang memakai VBS:

```text
LapisID VMM (ring -1, akar)         <- mediasi command hardware mentah (NVMe, SMBIOS, TPM, NIC) hanya pada jalur yang dipetakan
    ^ nested virtualization
Hyper-V / VBS (root partition)      <- tetap aktif; LapisID menyajikannya sebagai tamu nested
    |
Windows kernel (ring 0)
    |
Driver pendamping LapisID (ring 0)  <- VERIFIER konsistensi, fail-closed (bukan penulis/hook)
```

### Nested virtualization (Hyper-V/VBS)

Windows dengan VBS/HVCI aktif **sudah** berjalan di atas hypervisor Hyper-V (Windows menjadi root partition). Agar LapisID berada di ring -1 di bawahnya, LapisID harus mendukung **nested virtualization**: Hyper-V/VBS tetap berjalan, tetapi sebagai tamu nested di atas LapisID. Untuk host ber-VBS ini syarat keras, bukan opsional.

Ini **bukan** "memakai Hyper-V sebagai pengganti arsitektur" (dilarang `PROJECT_BRIEF`): LapisID tetap satu-satunya mediator identitas di ring -1; Hyper-V/VBS tidak dimediasi dan tidak dijadikan sumber identitas. Mematikan VBS bukan alternatif yang diterima — itu mengubah postur keamanan host dan terdeteksi.

### Driver pendamping ring 0 — verifier, bukan penulis

Sebagian jalur query Windows (mis. kelas WMI, nilai registry) perlu dipastikan konsisten dengan identitas logis yang disajikan di ring -1. Komponen ring 0 untuk itu dibatasi keras:

- **Hanya baca-dan-verifikasi.** Driver membaca apa yang dilaporkan Windows untuk identitas yang masuk scope, membandingkannya dengan nilai logis yang dimaksud, lalu **fail-closed** (hentikan/alarm yang tercatat) bila tidak cocok. Ketidakcocokan adalah temuan kompatibilitas, bukan sesuatu yang diam-diam diperbaiki.
- **Tidak pernah menulis ulang atau meng-hook.** Driver tidak menulis atau menambal nilai WMI/registry, tidak memasang hook pada query WMI/registry/API, dan tidak menjadi sumber identitas kedua. Menulis ulang identitas di ring 0 melanggar batas keras `PROJECT_BRIEF` (tidak ada hook aplikasi, anti-stealth, satu sumber logis) dan akan mengubah proyek menjadi "HWID spoofer" yang justru ditolak.
- **Satu sumber logis tetap ring -1.** Bila mediasi ring -1 benar dan lengkap untuk identitas hardware yang masuk scope, WMI/registry mestinya sudah konsisten tanpa ditulis ulang. Identifier yang hanya ada di level OS (tanpa sumber hardware) berada **di luar scope** proyek ini (lihat [03](03-identity-matrix.md)) — itu bukan alasan menambah penulisan ulang.
- **Auditable.** Driver harus ditandatangani, read-back-nya tercatat, dan hasilnya masuk ke bukti yang sama seperti collector. Ia komponen penjaga/diagnostik, bukan mekanisme penyamaran.

Status: **desain saja.** Belum ada driver yang ditulis; tahap ini diblokir hardware (#3/#4/#5) dan tidak ada yang berjalan sekarang.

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
| Driver pendamping ring 0 | Verifier konsistensi WMI/registry, fail-closed; tidak menulis ulang atau hook (lihat §Runtime stack sasaran). | Desain saja. |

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
3. UUID internal disimpan sebagai bytes RFC 4122. Saat serialisasi SMBIOS, urutan byte tiga field pertama (time_low, time_mid, time_hi_and_version) dibalik menjadi little-endian, sedangkan 8 byte terakhir tidak diubah (DSP0134 §7.2.1). 16 byte tidak di-bulk-reverse. UUID semua-00h dan semua-FFh bukan identitas dan ditolak.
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
