# 05 — Storage command/response coverage

Status: **belum dimediasi; controller vertical slice belum dipilih**. Storage tetap cakupan inti (`enabled: true`) pada schema. Tabel berikut template desain, bukan bukti pembacaan lab. Tidak boleh mengubah status menjadi observed hingga trace controller aktual dan hardware/firmware ID dicatat lokal terbatas.

## Target slice pertama (belum dipilih)

Kandidat: **satu controller NVMe, namespace kosong milik laboratorium**. Sebelum menulis mediator wajib isi pada evidence lokal:

- PCI segment/bus/device/function, controller hardware ID dan firmware revision;
- controller/vendor model, attachment dan boot path; pastikan bukan boot production;
- admin queue mechanics, doorbell, command identifier, completion queue correlation;
- DMA PRP1/PRP2/PRP list atau SGL, ukuran dan arah transfer;
- versi driver Windows stack; test disk benar-benar tidak memiliki data penting;
- recovery dan rollback sudah dilatih.

Repository public hanya memakai placeholder `lab-unselected`, bukan model/serial hardware yang nyata.

## Command coverage awal

| Layer | Request/response | Classification | Field target | DMA/completion and safety gate | Status |
|---|---|---|---|---|---|
| NVMe admin | Identify Controller (CNS `01h`, opcode `06h`) | Identity-sensitive | SN, MN; FR hanya setelah policy review | Command context validated; bounded 4096-byte response; map PRP/SGL; CDW0 and CID correlated | **Unverified** |
| NVMe admin | Identify Namespace (CNS `00h`, opcode `06h`) | Identity-sensitive | NGUID/EUI64 only where policy explicitly mapped | NSID verification; keep NSZE/NCAP/FLBAS/LBAF/alignment unchanged | Unverified |
| NVMe admin | Identify active NS ID list / other CNS | Unknown | Audit identifier-bearing CNS individually | Never blanket-whitelist opcode `06h`; unknown CNS fail-closed | Unsupported |
| NVMe I/O | Read/Write/Flush | Non-identity | No byte replacement | Pass only audited normal command flow; never touch user data | Unverified |
| NVMe admin | Get Features / Log Page / Vendor command | Unknown | Possible model/serial in logs and vendor paths | Audit individual commands, response length and data scope | Unsupported |
| ATA/SATA | IDENTIFY DEVICE | Identity-sensitive | Serial (words 10–19); WWN only after field map | ATA taskfile/context + bounded 512-byte identify response | Design only |
| ATA/SATA | READ/WRITE/FLUSH | Non-identity | No user data modification | Separate from identify command | Design only |
| SCSI | INQUIRY VPD page `80h` | Identity-sensitive | Unit serial VPD | CDB validation; bounded response and current device/request | Design only |
| SCSI | INQUIRY VPD page `83h` | Identity-sensitive | Device identification descriptors | Each descriptor association/designator audited | Design only |
| USB storage bridge | SCSI/ATA translated inquiry/identify | Identity-sensitive | Bridge serial translated value | Separate bridge topology/protocol binding from USB string descriptors | Design only |
| RAID | Array/member management | Vendor-specific | Array serial separately from member identifiers | Per controller vendor version; independent profiles | Unsupported |
| Windows | WMI/PowerShell/PnP/IOCTL | Observation | Serial/model/device IDs/derived IDs | Collector-independent comparison; no target value supplied to collector | Inventory partial |

Note: nama command seperti `Get Features` pada tabel final harus diambil dari dokumentasi NVMe, bukan label manual. Format final menggunakan enum/opcodes dari header dan spesifikasi milik target yang sudah disimpan pada evidence lab.

## Kontrak mediator

Sebuah rewrite hanya boleh jika:

1. Controller dan firmware persis dalam daftar tested allowlist; bukan hanya vendor match.
2. Request valid, tipe/kode lengkap dikenal, namespace/target tepat, length dalam batas, media transfer sudah dipahami.
3. Completion dikorelasikan dengan request identifier dan target yang valid.
4. Hanya field dokumentasi ditulis ke buffer mediation. String fixed width/padding dan length rules dari protokol dipertahankan.
5. Nilai logis dicari melalui `binding_id` provisioning, bukan pencarian serial bytes di seluruh buffer/disk.
6. Failure command parser menghasilkan explicit state dan tidak mengembalikan structure setengah ter-mediasi sebagai sukses.

## Persistence dan integrity

Binding id lab memberi serial logis stabil per profil. Derived device identifier memakai konteks binding+serial dalam fixture checker agar perubahan serial tidak dapat lolos sementara `Storage Device ID`/Device Instance ID masih fisik. Implementasi derived-ID aktual harus mengikuti bentuk PnP yang diobservasi; hash fixture bukan algoritma Windows.

Gunakan satu pemetaan per controller/device untuk WMI, PnP, IOCTL dan respons protokol. Persistensi setelah reboot/reconnect/move port diuji per perangkat. RAID array dan RAID member mempunyai binding terpisah.

**Keselamatan data:** hanya disk lab yang disetujui; hash/witness sebelum-sesudah di volum tes; read/write/regression; tidak melakukan format, RAID initialization atau komando konfigurasi production secara otomatis.

## Gate keberhasilan storage

Collector mendeteksi baseline fisik, lapisID mengubah semua scoped path ke logical, derived paths ikut berubah, reboot tetap, negative leak terdeteksi, dan data integrity lulus. Jika hanya `Win32_DiskDrive.SerialNumber` berubah namun raw Identify atau PnP masih fisik, hasil adalah **FAIL / partial**, bukan PoC berhasil.
