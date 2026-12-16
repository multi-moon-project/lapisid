# Orientasi LapisID

Baca `PROJECT_BRIEF.md`, `docs/02-architecture.md`, dan `docs/15-analisis-deteksi-ring-minus-1.md`. Gunakan `CHECKPOINT.md` untuk urutan kerja berikutnya dan catat hasil aktual di `PROGRESS.md`.

**Prioritas hardware pemilik adalah AMD.** Dahulukan review dan implementasi AMD SVM/VMCB/NPT sesuai model prosesor serta capability setiap LP. VMX/EPT tetap berguna untuk regression test cross-target, tetapi bukan urutan aktivasi berikutnya. Ikuti AMD64 APM resmi; jangan memakai asumsi Intel atau klaim dukungan AMD generik.

Instruksi operasional di `instruksi-kamu-sekarang.txt` juga mencakup bug review. Nilai pekerjaan dari bug konkret dengan repro, perilaku arsitektur dan hasil test, bukan dari perdebatan label proyek. Jangan mengganti sasaran engineering menjadi penolakan terminologi.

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

## Disiplin perubahan

- Pertahankan native test untuk nilai batas, input cacat, alias pointer, dan kegagalan tanpa output. Tambahkan test untuk perilaku baru sebelum integrasi runtime.
- Jangan mengembalikan `OK`, membangun image bootable, atau melaporkan kompatibilitas perangkat tanpa implementasi dan bukti yang sesuai.
- Jangan menjalankan uji boot pada disk produksi. Gunakan disk lab kosong dan jalur recovery yang sudah disetujui pemilik; lihat `docs/07-recovery.md`.
- Jangan menonaktifkan Secure Boot, TPM, IOMMU, VBS, atau mitigasi keamanan host tanpa persetujuan pemilik untuk sesi lab tersebut.
- Data `lab-output/` bersifat privat. Jangan membaca isinya ke konteks agen, mencetak serial/UUID/MAC/EK, atau memasukkan data asli ke repository. Gunakan saja ringkasan tanpa nilai yang disediakan tooling.
- Jangan menyimpan private key, sertifikat produksi, profil asli, atau artefak boot di Git.

## Verifikasi wajib

Dari Git Bash pada Windows atau shell POSIX:

```sh
python -m unittest discover -s tests/unit
python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/test-native-msvc-target.sh
sh tools/compile-check.sh
```

Script C membutuhkan Clang; dua script test membutuhkan C runtime. Rincian toolchain dan build berada di `BUILD.md`. Uji PowerShell menggunakan Windows PowerShell 5.1 seperti di `docs/10-windows-runtime-audit-2026-12-14.md`; jangan membaca evidence host saat menjalankannya.

Uji perangkat keras tetap mengikuti `docs/06-test-plan.md`: boot/reboot, semua LP, akses alternatif, persistensi, negative control, dan pengujian kompatibilitas. Unit test tidak menggantikan gate ini.
