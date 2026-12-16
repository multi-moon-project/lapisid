# 01 — Requirements dan acceptance gates

## Lingkungan dan aktivasi

| ID | Requirement | Verifikasi |
|---|---|---|
| BOOT-001 | UEFI loader aktif sebelum Windows Boot Manager dan pembacaan identitas awal. | Trace boot laboratorium; bukan late launch saja. |
| BOOT-002 | Windows x64 yang sama dilanjutkan tanpa disk image, Windows kedua atau antarmuka pengelolaan VM. | Checklist instalasi/boot; audit konfigurasi. |
| BOOT-003 | VT-x atau AMD-V, EPT/NPT, dan proteksi memori internal divalidasi. | Unit plus runtime checks; pemetaan Windows tidak menjangkau memori internal. |
| BOOT-004 | Kegagalan profil atau aktivasi menghasilkan state fail-closed yang terdokumentasi; tidak ada fallback fisik diam-diam. | Fault injection sebelum boot produksi; recovery drill. |

## Profil dan sumber identitas

| ID | Requirement | Verifikasi |
|---|---|---|
| PROF-001 | Satu profil unik per komputer; provisioning terkontrol; mode stabil lintas reboot/reconnect sesuai policy. | Review provisioning; persistence test. |
| PROF-002 | Seed/kunci/state berada di luar jangkauan Windows, tidak di log/repository umum; serial fisik tidak menjadi input derivasi langsung. | Review storage, logging dan fixtures. |
| PROF-003 | Profile schema dan semantic validation menolak data rusak, format salah, MAC multicast, fallback fisik, atau command policy default-allow. | Unit negative tests. |
| PROF-004 | Rotasi administratif di luar PoC; snapshot tidak menyebarkan profil produksi. | Review prosedur dan provisioning ulang. |

## Modul

| ID | Requirement | Batas verifikasi yang diperlukan |
|---|---|---|
| CPU-001 | CPUID awal read-through untuk capture. Pada profil tanpa antarmuka hypervisor, leaf 1 hanya menghapus ECX[31], sedangkan `0x40000000..0x400000ff` mengikuti tabel referensi exact model per leaf/subleaf. Family/model/stepping, topology, cache, extended state dan feature flags lain tidak diacak. | Semua 256 entri reference table dan authenticated bundle pada test sintetis; perbandingan semua logical processor; boot/reboot; sleep/resume jika didukung. |
| CPU-002 | Synthetic MSR `0x40000000..0x400000ff` menerima fault `#GP(0)` melalui backend pada profil tanpa interface tersebut. APIC/PMU dipetakan secara eksplisit dan tidak menjadi passthrough default. | Unit batas range; runtime fault/vector/error/RIP verification pada lab; semua logical processor. |
| CPU-003 | Intercept dan handler VM-exit memiliki alasan fungsional dan anggaran biaya. Timer model mencakup absolute time, rate, seluruh LP, penjadwalan dan sleep/resume. | Kontrol native dengan workload yang sama, warmup, pengulangan, median dan tail; hasil per model CPU. |
| FW-001 | SMBIOS Type 0/1/2/3/4, string table, panjang, checksum, entry points dan OEM strings diperiksa. | Tabel mentah, WMI dan pemetaan alternatif. |
| FW-002 | UUID logis adalah satu sumber untuk kedua representasi byte-order. | Positive dan negative fixture; Windows display dan raw table. |
| TPM-001 | EK logis valid dan persisten; EKpub serta hash turunan mengikuti nilai logis. | Raw public area, `GetPubAkK`/ek readers yang didukung; reboot. |
| TPM-002 | Sertifikat dan properti fisik tidak diteruskan tanpa policy; sertifikat lab tidak diaku sebagai OEM. | Cert chain/metadata dan leak tests. |
| TPM-003 | Identity-sensitive, non-identity, unsupported commands diaudit; default unsupported, tidak auto-passthrough. | `docs/04-tpm-command-coverage.md`; negative controls. |
| STO-001 | Satu controller laboratorium untuk vertical slice pertama, dengan command/response coverage sebelum mediator. | Revision controller dan protokol ditulis; bukti DMA/completion. |
| STO-002 | Hanya field identitas yang dipetakan diubah, setelah konteks perintah tervalidasi. Kapasitas, LBA, namespace size, alignment dan data pengguna tidak diubah. | Protocol compare + data integrity/read-write pada disk kosong lab. |
| STO-003 | Array RAID dan anggota memiliki identitas berbeda; vendor paths dinyatakan cakupan/support atau unsupported. | Per controller/vendor path; WMI/PnP/IOCTL/raw protocol. |
| USB-001 | Serial/logical string stabil per perangkat/profil; VID/PID/class dan fungsi tidak berubah. | HID, input dan mass storage secara terpisah; replug/reboot/port move. |
| NIC-001 | Active dan permanent MAC dibedakan; logical MAC unicast serta locally administered; OUI tidak disalin. | Driver restart/reboot; link/komunikasi; leak EEPROM/register. |
| GPU-001 | Inventaris nama, PNP, PCI dan serial. Display name dari INF dipisahkan dari identity perangkat; PCI ID tidak diubah demi kosmetik. | Driver dan grafis baseline/after; batas didokumentasikan. |

## PC Name dan di luar cakupan

Hostname menggunakan mekanisme rename Windows yang didukung apabila secara operasional diperlukan, sebagai prosedur pendamping. Dampak domain, sertifikat dan manajemen dibahas terpisah dan tidak menjadi klaim hardware mediation. ARP table dan monitor EDID tidak termasuk cakupan.

## Acceptance gate untuk setiap kelompok dalam cakupan

1. **Baseline:** collector mendapatkan/mencatat nilai fisik dan sumbernya, atau unsupported secara eksplisit.
2. **LapisID aktif:** jalur yang diklaim kembali dengan identitas logis; collector tidak diberi profile atau expected value.
3. **Reboot:** logic tetap sama sesuai kebijakan perangkat itu.
4. **Negative control:** kebocoran sengaja pada fixture lab menghasilkan kegagalan, bukan pass.
5. Fungsionalitas dan integritas data terjaga; bukti test disimpan dengan hardware/firmware/software version.

Desain, source code, atau unit test sintetis tidak dapat menggantikan gate tersebut. Modul incomplete tidak menjustifikasi fallback ke nilai fisik.
