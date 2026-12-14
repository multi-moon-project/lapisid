# Profile controller contract

`tools/lapisid_profiles.py` adalah host-side validator untuk synthetic-public JSON; ia memeriksa schema subset, referensi per-device, bentuk public RSA-2048, derived expected values, unique binding dan bit MAC. Ini bukan runtime parser hardware.

Runtime harus menggunakan authenticated profile envelope di profile_store, per-device binding, authenticated versioning dan fail-closed. Secret seed/private key tidak masuk JSON/log/repository umum.

Kode di `src/identity` belum ada (hanya README). Gate yang sudah ada tidak pernah meneruskan apa pun ke hardware. Kode TPM yang tidak dikenali, serta opcode atau CNS NVMe yang tidak dikenali, mendapat `UNSUPPORTED`. Yang dikenali tetapi belum dimediasi mendapat `AUDIT_REQUIRED`, dan controller NVMe yang belum diuji selalu mendapat `AUDIT_REQUIRED`. Input yang cacat mendapat `INVALID_ARGUMENT`. Kodenya ada di `src/tpm/identity_mediator/tpm_command_policy.c` dan `src/devices/storage/nvme/request_gate.c`, dengan test di `tests/unit/test_native.c`. Tidak ada passthrough default, clear TPM atau perubahan serial fisik.
