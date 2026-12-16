# Kontrak proyek LapisID

## Sasaran

Jalankan instalasi Windows x64 yang telah disiapkan di mesin lab di bawah early loader UEFI dan hypervisor LapisID. Sajikan identitas perangkat logis yang stabil melalui profil terotentikasi. Pada saat yang sama, kurangi paparan antarmuka bawaan hypervisor, perbedaan perilaku prosesor, dan jejak yang dapat diakses dari tamu.

Deskripsi berikut adalah sasaran implementasi, bukan klaim bahwa runtime sudah selesai.

## Kontrak teknis

1. **Model platform eksplisit.** Profil menentukan field mana yang mengikuti referensi perangkat keras, nilai logis yang diprovisi, atau perilaku tidak tersedia. Jangan menyalin struktur dari hypervisor lain tanpa model kompatibilitas.
2. **Referensi per model prosesor.** Jawaban untuk CPUID dan fitur prosesor yang dikurangi diturunkan dari pengukuran model prosesor yang sama. Tidak ada nol generik, vendor string karangan, atau pengacakan field antar pemanggilan.
3. **Keseragaman semua LP.** Semua logical processor (LP) menjalankan policy yang sama dan harus lulus perbandingan hasil untuk topology, CPUID, MSR, APIC, PMU, dan perilaku cache yang berada dalam lingkup.
4. **Perlindungan runtime.** Halaman hypervisor, profil, state backend, dan material kunci tidak terpetakan sebagai halaman Windows biasa. EPT/NPT membatasi akses tamu, serta perlindungan terhadap DMA ditentukan sebelum aktivasi perangkat.
5. **Jalur VM-exit yang dianggarkan.** Hindari intercept yang tidak diperlukan. Setiap handler memiliki kelas biaya dan anggaran siklus per model prosesor; ukur dengan warmup, pengulangan, statistik robust, dan kontrol native yang setara.
6. **Timer sebagai masalah arsitektur.** RDTSC, RDTSCP, TSC-deadline, APIC timer, HPET, ACPI PM timer, dan MSR terkait direncanakan bersama. Kompensasi waktu yang tidak memperhitungkan absolute time, rate, penjadwalan, atau suspend/resume tidak boleh diaktifkan.
7. **Boot dan trust domain terpisah.** Measured boot pada TPM fisik tetap mencatat loader. Model TPM virtual guest dibangun sebagai instans dengan event log dan state sendiri, bukan pemalsuan pembacaan hardware. Nilai kutipan virtual tidak boleh direpresentasikan sebagai kutipan TPM fisik.
8. **Mediasi perangkat berdasarkan protokol.** Storage adalah lingkup inti. Mapping DMA, korespondensi request/completion, urutan command, error path, dan fungsi normal harus valid; tidak ada scan/replace isi disk.
9. **Integritas identitas logis.** Satu sumber UUID per perangkat, endianness konsisten, serial storage/USB dan MAC distabilkan sesuai profil. Field non-identitas tidak diubah untuk kosmetik.
10. **Boot aman dan terukur.** Loader gagal eksplisit jika profil atau prasyarat tidak lengkap. Bukti recovery, rollback, image signing, reboot, dan persistensi diperlukan pada disk lab sebelum cakupan diperluas.

## Urutan implementasi

Mesin lab pemilik menggunakan AMD. Setelah review fondasi host-side, urutan backend hardware dimulai dari AMD SVM/VMCB/NPT dengan model binding dan validasi capability setiap LP. VMX/EPT tidak dihapus, tetapi integrasi hardware-nya ditangguhkan sampai jalur AMD siap. Referensi runtime adalah AMD64 APM yang sesuai; layout Intel atau implementasi hypervisor lain bukan pengganti audit AMD.

1. Pertahankan fixture, schema, collector, differential checker, negative control, dan unit test sebagai alat verifikasi.
2. Bangun policy CPUID/MSR dengan referensi yang tepat, tabel perangkat, dan model timing terlebih dahulu sebagai fungsi deterministik.
3. Implementasikan memory protection serta per-LP launch pada backend prosesor secara terukur.
4. Sambungkan handler VM-exit ke policy tersebut, kemudian rampungkan handoff Windows dan trap alias.
5. Uji Hyper-V/VBS sebagai guest nested tanpa menyerahkan tanggung jawab mediasi kepada Hyper-V.
6. Perluas mediator perangkat berdasarkan controller dan firmware lab yang benar-benar diuji.

`CHECKPOINT.md` memecah pekerjaan berikutnya menjadi tugas tertutup. `docs/15-analisis-deteksi-ring-minus-1.md` berisi acceptance criteria lintas subsistem.

## Bukti dan pelaporan

Bedakan desain, test sintetis, compile-check, hasil build, aktivasi guest, dan validasi perangkat keras. Masukkan perintah serta hasil pengujian aktual di `PROGRESS.md`. Jangan memasukkan identitas host asli atau evidence privat ke dokumen repository.
