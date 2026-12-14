# Profile controller contract

`tools/lapisid_profiles.py` adalah host-side validator untuk synthetic-public JSON; ia memeriksa schema subset, referensi per-device, bentuk public RSA-2048, derived expected values, unique binding dan bit MAC. Ini bukan runtime parser hardware.

Runtime harus menggunakan authenticated profile envelope di profile_store, per-device binding, authenticated versioning dan fail-closed. Secret seed/private key tidak masuk JSON/log/repository umum.

Status kode saat ini mengembalikan `AUDIT_REQUIRED` untuk command yang belum dimediasi. Tidak ada passthrough default, clear TPM atau perubahan serial fisik.
