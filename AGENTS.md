# Navigasi agen

Ikuti `CLAUDE.md` untuk scope kerja, izin tool, privasi data, dan verifikasi. Baca `PROJECT_BRIEF.md`, `docs/02-architecture.md`, serta `docs/18-p7c-amd-svm-gate-vmcb-ownership.md` untuk pekerjaan AMD saat ini. Gunakan `docs/15-analisis-deteksi-ring-minus-1.md` sebagai kontrak acceptance criteria lanjutan, bukan pengganti urutan `CHECKPOINT.md`.

Prioritas lab adalah AMD SVM/VMCB/NPT yang dibatasi model prosesor dan capability setiap LP menurut AMD64 APM. VMX/EPT dipertahankan sebagai regression surface, bukan urutan aktivasi hardware. Ikuti `instruksi-kamu-sekarang.txt` untuk langkah implementasi berikutnya.

LapisID adalah riset defensif virtualisasi pada mesin lab sendiri. Identitas logis dan model platform mengikuti profil terotentikasi serta referensi perangkat keras yang dipilih. Lanjutkan implementasi runtime secara bertahap; dokumentasikan fungsi yang belum ada secara eksplisit.

Status saat ini: belum bootable atau menjalankan guest. Fungsi host-side dan unit test tidak membuktikan aktivasi hypervisor. Boot hanya pada disk lab kosong dengan recovery dan persetujuan pemilik untuk tindakan tersebut. Untuk data hardware, hanya baca `lab-output/baseline*.json` sesuai batas privasi di `CLAUDE.md`; jangan membaca signing key/bundle atau mencetak identifier asli.
