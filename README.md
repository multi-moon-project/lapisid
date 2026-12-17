# LapisID

LapisID adalah proyek riset early loader UEFI dan hypervisor x86-64 untuk Windows x64. Tujuannya mempersonalisasi identitas hardware melalui profil perangkat yang terotentikasi dan menyajikan model platform yang konsisten dengan referensi prosesor serta perangkat yang dipilih.

Program berjalan di bawah Windows pada instalasi yang sama; bukan disk image sistem kedua dan bukan Hyper-V/QEMU sebagai pengganti arsitektur.

## Status implementasi

| Bagian | Keadaan |
|---|---|
| Validasi profil, fixture, collector dan differential checker | Tooling host-side |
| SMBIOS Type 1 serialization dan checksum | Native unit test |
| CPUID reference policy | Model binding, pemetaan deterministik, authenticated JSON bundle dan test semua 256 interface leaf |
| Latency policy | Median/IQR/p95/p99 untuk fixed 32-sample window dan budget check; pengolahan data sintetis saja |
| MSR policy | Pemilihan `#GP(0)` untuk synthetic MSR range; belum ada fault injection runtime |
| UEFI loader, VMX/SVM, EPT/NPT, Windows handoff | Skeleton; tidak bootable |
| TPM/NVMe mediator | Klasifikasi request; belum ada runtime aktif |

Arti **tidak bootable** di sini harfiah: `efi_main` mengembalikan error UEFI dan tidak melanjutkan Windows. Test sintetis tidak membuktikan hasil pada guest.

## Dokumentasi

- `PROJECT_BRIEF.md` — sasaran dan kontrak teknis.
- `CLAUDE.md` — instruksi kerja, pengujian dan batas keamanan.
- `CHECKPOINT.md` — tugas berikutnya dan hasil yang dibutuhkan.
- `PROGRESS.md` — catatan implementasi aktual.
- `docs/00-ikhtisar.md` — peta singkat arsitektur.
- `docs/01-requirements.md` — requirement dan acceptance gates.
- `docs/02-architecture.md` — rincian runtime yang dituju.
- `docs/03-identity-matrix.md` — cakupan identitas.
- `docs/04-tpm-command-coverage.md` dan `docs/05-storage-command-coverage.md` — coverage mediator.
- `docs/06-test-plan.md` — tingkat pengujian dan gate hardware.
- `docs/07-recovery.md` — prosedur recovery boot lab.
- `docs/08-audit-2026-12-14.md` dan `docs/10-windows-runtime-audit-2026-12-14.md` — catatan audit tooling historis.
- `docs/09-lab-readiness-checklist.md` — checklist lab dan pengamanan evidence.
- `docs/11-uefi-toolchain-secure-boot.md` — toolchain UEFI dan signing.
- `docs/15-analisis-deteksi-ring-minus-1.md` — kontrak perilaku platform dan pekerjaan subsistem aktif.
- `docs/16-reference-and-latency-gates.md` — format/autentikasi CPU reference bundle, provisioning kunci, prosedur lab dan latency gate.

## Test host

Gunakan Git Bash di Windows atau shell POSIX. Toolchain dan ketergantungan dijelaskan di `BUILD.md`.

```sh
python -m unittest discover -s tests/unit
python tools/lapisid_reference_profiles.py verify tests/fixtures/cpu-reference.lab.json --key-file tests/fixtures/cpu-reference-signing.lab.hex --key-id lab-reference-signer-v1
python tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
sh tools/test-native.sh
sh tools/test-native-msvc-target.sh       # Windows dengan Clang yang sesuai
sh tools/compile-check.sh
```

Tidak ada perintah di atas yang mengaktifkan hypervisor. Eksekusi CPUID leaf 0 hanya untuk memeriksa jalur read-through dan tidak mencetak identitas host.

## Batas keselamatan

Uji boot hanya pada mesin dan disk lab yang boleh gagal boot, dengan persetujuan pemilik serta USB recovery yang telah disiapkan. Disk produksi harus terisolasi. Pemilik mengizinkan pembacaan hanya file `lab-output/baseline*.json`, dan hanya field hardware yang dibutuhkan menurut `CLAUDE.md`. Jangan membaca signing key/bundle atau mencetak serial/UUID/MAC/EK. Evidence dan nilai profil asli tidak disalin ke fixture, dokumen, atau Git. Private key dan image boot juga tidak masuk repository.
