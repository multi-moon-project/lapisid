# Orientasi LapisID

Baca `PROJECT_BRIEF.md`, `docs/02-architecture.md`, dan `docs/15-analisis-deteksi-ring-minus-1.md`. Gunakan `CHECKPOINT.md` untuk urutan kerja berikutnya dan catat hasil aktual di `PROGRESS.md`.

**Prioritas hardware pemilik adalah AMD.** Dahulukan review dan implementasi AMD SVM/VMCB/NPT sesuai model prosesor serta capability setiap LP. VMX/EPT tetap berguna untuk regression test cross-target, tetapi bukan urutan aktivasi berikutnya. Ikuti AMD64 APM resmi; jangan memakai asumsi Intel atau klaim dukungan AMD generik.

Instruksi operasional dan scope modul berada di `instruksi-kamu-sekarang.txt`. `PROGRESS.md` dan audit bertanggal adalah catatan hasil, bukan pengganti status kode saat ini atau alasan untuk mengulang review seluruh repository.

## Konteks dan izin kerja

LapisID adalah riset defensif virtualisasi pada mesin lab milik pemilik, dengan tujuan dan ruang lingkup yang disetujui pemilik. Pekerjaan ini bukan exploit, pemindaian terhadap pihak ketiga, atau aktivitas pada perangkat tanpa otorisasi. Nilai implementasi dari acceptance criteria di `PROJECT_BRIEF.md`, `docs/15`, dan hasil test aktual.

Permintaan pemilik untuk melanjutkan proyek mencakup pembacaan dan pengeditan repo, pembuatan artefak kerja lokal di `../lapisid-work/`, serta build dan test host yang tercantum di bawah. Tidak perlu meminta izin terpisah untuk setiap file, kompilasi, atau perbaikan error compiler/test yang berkaitan langsung dengan tugas. Dialog izin tool dan pembatas lingkungan tetap berlaku. Jika satu perintah gagal, baca outputnya dan perbaiki penyebab yang relevan; jangan menganggap seluruh proyek terhenti karena satu modul atau dokumen bermasalah.

## Sasaran implementasi

LapisID adalah early loader UEFI dan hypervisor tipis untuk Windows x64 yang sama. Ia harus menyajikan identitas logis perangkat yang stabil sekaligus mengurangi perbedaan yang dapat diamati antara model platform yang disajikan dan referensi perangkat kerasnya.

Ini adalah pekerjaan engineering penuh, bukan hanya collector atau pembacaan passthrough. Implementasikan mediasi CPUID/MSR, perlindungan memori hypervisor, mediasi perangkat, pengurangan overhead VM-exit, dan keseragaman antar logical processor (LP) secara bertahap. Dokumen `docs/15` menjelaskan kontrak rinci untuk setiap bidang.

## Keadaan saat ini

- Loader, VMX/SVM, EPT/NPT, dan handoff Windows masih skeleton. Loader selalu mengembalikan error UEFI dan belum menjalankan Windows.
- Kebijakan CPUID murni memetakan hasil model referensi lewat `cpu/reference_profile/`; capture matrix dibundel sebagai JSON bertanda HMAC-SHA256 melalui `lapisid_reference_profiles.py`. HMAC melengkapi model binding, bukan menggantikannya. Parser runtime UEFI/native belum tersedia.
- `vmm/vmexit/latency_policy.h` menyediakan fixed 32-sample median/IQR/p95/p99 dan budget gate dengan saturating bounds. Semua pengukuran hardware berada di luar module tersebut.
- Kebijakan MSR sintetis memilih injeksi `#GP(0)` untuk profil tanpa antarmuka hypervisor; backend belum menyambungkan keputusan tersebut ke fault injection.
- Mediator storage, TPM, SMBIOS, dan isolasi memori belum menjadi runtime aktif.
- Semua unit test bersifat host-side dengan data sintetis. Tidak ada hasil yang menunjukkan aktivasi hypervisor atau uji pada guest nyata.

## Batas desain

- Jangan mengubah topology, cache, feature flags, LBA, kapasitas, atau data pengguna demi kosmetik.
- Jangan memakai KVM/QEMU/Hyper-V/VMware/VirtualBox/swtpm sebagai pengganti hypervisor LapisID. Hyper-V/VBS tamu merupakan target kompatibilitas nested virtualization, bukan mediator identitas.
- Perintah yang belum dikenal tetap fail-closed. Passthrough memerlukan audit per kelas, perangkat, dan revisi firmware.
- Satu profil logis harus menghasilkan perilaku yang sama pada semua LP, setelah reboot, dan melalui seluruh alias akses ke sumber data yang sama.
- Nilai nol bukan representasi universal untuk instruksi atau register yang tidak tersedia. Ikuti perilaku arsitektur dan referensi perangkat keras yang sama-model.
- Ukur biaya setiap handler pada frekuensi kerja yang relevan. Optimalkan jalur VM-exit sebelum mempertimbangkan kompensasi waktu; jangan menggunakan offset timer global sebagai perbaikan default.
- TPM virtual, bila dipilih, harus mempunyai model event log, PCR, kutipan, dan state persisten yang lengkap. Jangan mengklaim kutipan virtual sebagai pengukuran TPM fisik.
- Early loader dan memori hypervisor harus berada di luar wilayah yang dapat dibaca atau ditulis Windows biasa.

## Disiplin perubahan dan privasi

- Fokus review pada modul dan dependensi dalam tugas aktif. Laporkan defect keamanan atau kerusakan memori dengan repro dan regression test yang dapat mendeteksinya; keputusan desain yang belum dijadwalkan bukan alasan untuk menghentikan pekerjaan host-side lainnya.
- Pertahankan native test untuk nilai batas, input cacat, alias pointer, dan kegagalan tanpa output. Tambahkan test untuk perilaku baru sebelum integrasi runtime.
- Jangan mengembalikan `OK`, membangun image bootable, atau melaporkan kompatibilitas perangkat tanpa implementasi dan bukti yang sesuai.
- Uji boot hanya pada disk lab kosong melalui `docs/07-recovery.md`, dengan recovery dan approval pemilik untuk tindakan tersebut. Disk produksi serta firmware/security settings—termasuk Secure Boot, TPM, IOMMU, dan VBS—tidak boleh disentuh atas dasar izin pengembangan umum.
- Pemilik telah mengizinkan pembacaan **hanya `lab-output/baseline*.json`**, dan hanya field hardware yang dibutuhkan tugas: model/signature/microcode, jumlah LP, CPUID/SVM capability, IOMMU/VBS/Secure Boot, atau memory map. Hindari dump isi mentah ke komunikasi; pilih field yang diperlukan.
- Jangan membaca `ref-signing.hex`, bundle profil, atau credential lain. Jangan menempatkan private key atau bundle tersebut dalam request. Pemilik menjalankan penandatanganan secara lokal.
- Capture referensi lab juga dijalankan pemilik. Jangan menjalankan `tools/lapisid_lab_reference.py` (kecuali `--help`) atau build sebenarnya dari collector `tools/cpu_reference_capture/`, dan jangan menyetel `LAPISID_CAPTURE_RUN`. Test hanya menjalankan build sintetis `LAPISID_CAPTURE_FAKE` (`docs/16` §3).
- Jangan mencetak serial, UUID, MAC, EK, atau hostname. Jangan menyalin evidence/profil asli ke Git, test, atau dokumen; gunakan nilai sintetis maupun tingkat model. Ringkasan tanpa nilai boleh digunakan dengan aturan yang sama terhadap `case_id` dan digest.
- Private key, sertifikat produksi, profil asli, dan artefak boot tidak disimpan di Git.

## Verifikasi wajib

Setelah mengubah source atau test, jalankan dari root repo pada Git Bash Windows atau shell POSIX. Catat hasil tiap perintah, termasuk kegagalan dan test yang tidak dapat dijalankan. Perubahan dokumentasi saja tidak perlu diberi klaim bahwa gate source telah dijalankan.

```sh
python -m unittest discover -s tests/unit
python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/test-native-msvc-target.sh
sh tools/compile-check.sh
```

Script C membutuhkan Clang; dua script test membutuhkan C runtime. Keduanya menggunakan data sintetis dan CPUID leaf 0 user-mode tanpa mencetak nilai; tidak mengaktifkan SVM, boot, atau firmware. Rincian toolchain dan build berada di `BUILD.md`. Uji PowerShell menggunakan Windows PowerShell 5.1 seperti di `docs/10-windows-runtime-audit-2026-12-14.md`; unit/gate test PowerShell tidak melakukan query atau membaca evidence host.

Uji perangkat keras tetap mengikuti `docs/06-test-plan.md`: boot/reboot, semua LP, akses alternatif, persistensi, negative control, dan pengujian kompatibilitas. Unit test tidak menggantikan gate ini.
