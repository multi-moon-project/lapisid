# PROJECT BRIEF

Dokumen sumber asli proyek (brief) disimpan di luar repo ini. Ringkasan di bawah adalah versi yang mengikat implementasi ruang kerja `lapisid/`.

## Sasaran

Personalisasi identitas hardware dilakukan melalui hypervisor tipis ring -1 pada Windows x64 yang sama. Early loader UEFI menjadi aktif sebelum enumerasi Windows. Profil per perangkat menentukan identitas perangkat logis secara persisten; tidak ada rewrite identitas fisik dan tidak ada fallback diam-diam.

## Prinsip wajib

1. Storage adalah cakupan inti, tidak boleh secara sengaja disabled untuk memenuhi PoC.
2. Terapkan mediation berdasarkan protokol, konteks perintah, dan perangkat laboratorium yang terdokumentasi. Jangan scan/replace isi disk.
3. Perintah TPM dan storage yang belum diaudit gagal secara eksplisit atau ditahan dengan state tidak didukung — tidak diteruskan diam-diam.
4. Jangan mengubah PCI Vendor ID/Device ID demi display name.
5. UUID hanya mempunyai satu sumber logis; representasi big/little-endian harus konsisten.
6. Jangan menciptakan CPU serial yang memang tidak tersedia; topology, cache dan feature flags tetap read-through.
7. Jangan memakai KVM, QEMU, Hyper-V, VMware, VirtualBox, atau swtpm sebagai pengganti arsitektur.
8. Jangan menambahkan timing manipulation, stealth, ARP mediation, EDID mediation, hook aplikasi, atau modifikasi aplikasi.
9. Snapshot/kloning laboratorium harus melalui provisioning ulang agar tidak menduplikasi profil.
10. Kegagalan fungsi perangkat/aplikasi adalah temuan kompatibilitas, bukan alasan untuk mengubah sasaran menjadi penyamaran hypervisor.

## Sekuens kerja

Fase 1 adalah fondasi, schema dan fixture sintetis, collector, differential checker, negative controls, desain TPM/storage/SMBIOS, dan kerangka UEFI/VMM. Fase berikutnya bergantung pada hasil aktual pengujian hardware dan gate recovery. Tooling sintetis yang lulus bukan bukti aktivasi awal ataupun mediasi perangkat.

## Pelaporan

Setiap perubahan di PROGRESS mencantumkan tujuan, file, hasil build/test aktual, cakupan controller/protokol, temuan kompatibilitas, dan pekerjaan lanjutan. Klaim keberhasilan terbatas pada cakupan yang benar-benar diuji.
