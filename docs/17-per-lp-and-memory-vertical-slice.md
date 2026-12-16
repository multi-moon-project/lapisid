# P7a/P7b — state per-LP dan protected-memory vertical slice

Tanggal implementasi host-side: 2026-12-15. Dokumen ini menjelaskan model dan test sintetis, bukan bukti VM-entry, Windows handoff, atau isolasi memori pada guest.

## 1. Ownership dan rollback seluruh LP

`src/vmm/core/lp_state.h` menetapkan satu record 64-byte-aligned untuk setiap logical processor (LP). Ukuran dan alignment diperiksa saat kompilasi dan dalam test. Pemisahan ini adalah aturan konservatif terhadap false sharing, bukan pengukuran cache geometry prosesor.

- Caller memiliki array state; modul tidak mengalokasikan memori.
- Semua LP dalam satu grup memakai pointer immutable policy dan physical translation root yang sama. Policy dan root harus tetap valid selama grup digunakan.
- Control page VMCS/VMCB bersifat nonzero, 4-KiB-aligned, unik antar-LP dan tidak boleh sama dengan translation root.
- `mark_prepared` hanya mencatat persiapan nyata yang sudah dilakukan caller; `mark_active` hanya boleh dipanggil setelah launch LP tersebut berhasil.
- Grup menjadi `ACTIVE` hanya setelah semua LP ditandai aktif. Tidak ada fungsi tersebut yang mengeksekusi VM-entry.
- Pada kegagalan, rollback mengunjungi semua record yang belum dibersihkan dalam urutan LP terbalik. Kegagalan cleanup satu LP tidak melewatkan LP lain.
- Record dengan cleanup gagal tetap menyimpan resource untuk retry. Status `ROLLED_BACK` hanya diberikan setelah seluruh resource selesai dibersihkan. Penyebab launch awal dan LP yang gagal tidak ditimpa kegagalan cleanup.

Callback cleanup adalah boundary operasi backend. Coordinator host-side ini tidak menyediakan IPI, rendezvous, VMXOFF, pengosongan VMCS/VMCB atau pemulihan state prosesor. Runtime masih harus mengimplementasikan operasi itu dan menyinkronkan seluruh LP; pemanggilan fungsi model dengan callback sintetis bukan bukti rollback hardware.

## 2. Builder EPT/NPT yang dibatasi

`src/vmm/ept_npt/translation_builder.c` membentuk tabel empat-level untuk mapping 4 KiB dalam buffer caller. Scope ini sengaja sempit agar mapping dan failure path dapat diuji sebelum runtime.

- Guest dan system physical address berada di bawah 2^48 dan page-aligned.
- Tepat empat physical table 4-KiB-aligned disediakan caller; tidak ada allocator atau ekspansi implisit. Mapping yang melebihi budget gagal sebelum mengubah tabel.
- Setiap physical table harus termasuk protected ranges. Guest mapping ke protected range ditolak agar kode/data/tabel LapisID tidak menjadi halaman Windows biasa.
- Intermediate EPT memberi RWX tanpa A/D atau mode-based execute control. Intermediate NPT memakai P/RW/US agar guest walks didukung dan NX tidak ditetapkan pada intermediate.
- EPT mendukung UC (`0`) dan WB (`6`) pada leaf. NPT menerima PAT index `0..7`; efek memory type tidak dinyatakan selesai dan wajib diaudit terhadap PAT host/guest serta MTRR.
- Read wajib untuk mapping biasa. RWX hanya diterima dengan flag audit `W^X` eksplisit untuk mapping tersebut.
- Alias menuju system page yang sama harus memiliki permission, cache attribute dan audit flag yang sama.
- Audit membandingkan setiap leaf dengan mapping log, menolak dangling pointers, large-page entries, extra entries, mapping ke protected pages dan tabel yang tidak digunakan tetapi tidak kosong.

Builder ditujukan untuk address space yang **belum dipublikasikan**. Ia tidak menulis EPTP/nCR3/CR3, tidak mengaktifkan VMX/SVM dan tidak melakukan publication store atau hardware TLB invalidation. Runtime yang menangani A/D, mode-based controls, large pages, physical address width lain atau perubahan mapping aktif memerlukan model tersendiri; jangan mengubah bit yang dibentuk builder secara ad hoc.

## 3. Referensi bit layout dan invalidation

Encoding menggunakan dokumentasi resmi, bukan angka dari implementasi hypervisor lain:

- [Intel 64 and IA-32 Architectures SDM, Volume 3C, revision 092](https://cdrdv2-public.intel.com/922489/326019-092-sdm-vol-3c.pdf): §31.3.2 dan Tabel 31-2/31-4/31-6/31-7 untuk empat-level EPT serta 4-KiB leaf. §31.3.3 menjelaskan not-present/EPT violation. §31.4.3.4 menjelaskan INVEPT dan cross-processor TLB shootdown.
- [AMD64 Architecture Programmer’s Manual, Volume 2, publication 24593 revision 3.46](https://docs.amd.com/api/khub/documents/LNBl5evreogi0r25VIFF2g/content): §5.3.3 dan Gambar 5-20–5-23 untuk empat-level 4-KiB entries; §15.16.1 untuk explicit TLB invalidation; §15.25 untuk nested paging, walk permissions, fault dan memory types.

`lapisid_translation_invalidation_requirement()` membedakan tabel baru yang belum dipublikasikan dari perubahan address space aktif. Yang kedua menghasilkan `LAPISID_INVALIDATE_ALL_ACTIVE_LPS`. Ini adalah planning gate, bukan eksekusi `INVEPT`, ASID flush atau whole-TLB fallback. Runtime harus memilih mekanisme berdasarkan capability prosesor dan melakukan rendezvous seluruh LP terkait.

## 4. Verifikasi dan boundary klaim

`tests/unit/test_native.c` memeriksa exact entries pada setiap level, index 511 pada batas 48-bit, alias, W^X, PAT/NX, protected range, null/duplicate/misalignment, output tidak berubah saat gagal, table/mapping capacity, dangling pointers, extra entries dan flush-planning matrix. Test rollback juga memeriksa cleanup gagal yang dicoba ulang.

Hasil pada 2026-12-15:

- `sh tools/test-native.sh` — PASS.
- `sh tools/test-native-msvc-target.sh` — PASS dengan target `x86_64-pc-windows-msvc`.
- `sh tools/compile-check.sh` — PASS syntax-check Windows target.

Kegagalan selama pengembangan yang dicatat sebelum hasil akhir: dua variasi syntax alignment ditolak Clang; pointer mapping log awalnya tidak disalin pada initializer dan test menangkapnya; nilai permission/index pada dua ekspektasi test diperbaiki. Tidak ada failure yang diubah menjadi pass dengan menghapus pemeriksaan negatif.

Belum ada implementation atau bukti untuk VMCS/VMCB controls, host/guest register save area, VM-entry, IPI/rendezvous antar-LP, IOMMU, actual EPT/NPT invalidation, guest DMA boundary, fault injection, atau boot Windows. `lapisid_vmm_activate()` tetap `BOOT_NOT_AVAILABLE`; `lapisid_memory_isolation_status()` tetap `NOT_INITIALIZED`.

## 5. Berikutnya — P7c, AMD dahulu

Mesin lab pemilik menggunakan AMD. Review current working tree untuk bug konkret, lalu prioritaskan AMD SVM/VMCB/NPT; VMX/EPT tetap regression surface tetapi bukan urutan aktivasi berikutnya.

1. Validasi SVM/NPT capability dan model prosesor setiap LP sebelum alokasi; turunkan VMCB controls, intercept bitmap, host/guest state dan failure paths dari AMD64 APM, bukan mapping konstanta VMCS Intel.
2. Sediakan allocator protected physical pages, publication protocol dan operasi flush/rendezvous nyata; integrasikan dengan lifecycle di atas, bukan menandai LP aktif secara spekulatif.
3. Implementasikan event injection `#GP(0)` dengan vector/error/RIP semantics yang tepat, lalu dispatch CPUID dan RDMSR/WRMSR ke policy yang sudah ada.
4. Jalankan compile/target tests sebelum build bootable. Uji hardware hanya pada disk lab kosong dengan recovery yang disetujui; host-side PASS bukan izin boot.
