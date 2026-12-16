# Ikhtisar LapisID

## Tujuan runtime

```text
UEFI firmware
    |
    v
LapisID early loader
    |-- autentikasi profil perangkat
    |-- referensi perilaku per prosesor
    |-- VMX/AMD-V dan EPT/NPT untuk setiap LP
    |-- kebijakan CPUID, MSR, timer dan memori
    |-- mediator SMBIOS, TPM, NVMe dan perangkat lain
    |
    v
Windows Boot Manager -> instalasi Windows x64 yang sama
                           |
                           +-- Hyper-V/VBS sebagai guest bila aktif
```

LapisID dirancang agar Windows menerima model platform dengan identitas logis yang stabil dan perilaku yang koheren, bukan campuran respons hypervisor default dan nilai hardware mentah. Kebijakan perangkat harus memenuhi kontrol native, pengamatan silang antar sumber, dan keseragaman semua logical processor (LP).

## Empat lapis tanggung jawab

| Lapis | Tanggung jawab |
|---|---|
| Profil dan referensi | UUID/serial/MAC logis, respons referensi, perangkat yang diizinkan, batas biaya handler |
| UEFI dan VMM | Autentikasi profil, aktivasi per-LP, protected memory, transfer kontrol ke Windows |
| VM-exit dan mediator | CPUID/MSR policy, fault injection, intercept selektif, transformasi field yang divalidasi |
| Verifikasi | Native unit test, fixture negatif, statistik timing, perbandingan boot/reboot dan kompatibilitas |

VMX root operation dan AMD host operation sering disebut informal sebagai “Ring -1”. Itu bukan nomor privilege ring CPU tambahan; dokumentasi teknis menggunakan nama operasi prosesor yang tepat.

## Apa yang sudah tersedia

- Serializer dan validasi SMBIOS Type 1.
- Read-through CPUID sebagai primitif referensi perangkat keras.
- Pemetaan bit hypervisor-present pada leaf 1 dan tabel hasil referensi untuk 256 interface leaf CPUID.
- Binding reference profile yang mencocokkan vendor, signature CPU dan microcode, serta menolak capture dengan hypervisor-present aktif.
- Keputusan `#GP(0)` untuk synthetic MSR range dan gate audit untuk APIC/PMU.
- Gerbang fail-closed TPM/NVMe, unit test negatif, tooling profil dan differential checker.

## Apa yang belum ada

VMCS/VMCB, per-LP entry, MSR bitmap, EPT/NPT, IOMMU mapping, VM-exit injection, timer policy runtime, mediasi firmware/perangkat aktif, nested virtualization, dan handoff Windows belum diimplementasikan. Tidak ada image yang dapat digunakan untuk menjalankan Windows saat ini.

## Lanjutan kerja

Ikuti `CHECKPOINT.md`. Pekerjaan berikutnya tidak berhenti pada klasifikasi: hubungkan policy ke backend yang memvalidasi capture per prosesor, isolasi memori, dan exit handling; kemudian uji pada guest lab. `docs/15-analisis-deteksi-ring-minus-1.md` menjelaskan arah lengkapnya.
