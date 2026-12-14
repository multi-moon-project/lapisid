# 04 — TPM command coverage

Status: **design/command audit backlog — no TPM intercept implementation, no hardware test**. EK and certificate in repository are synthetic lab-only values. Tidak ada penggunaan swtpm sebagai mediator deployment.

## Jalur pembacaan dan tujuan

Windows TPM PowerShell dan keamanan API mungkin memakai TPM Resource Manager dan/atau NCrypt/platform crypto provider. Pemetaan harus dilakukan pada byte stream command/response aktual pada transport perangkat laboratorium, bukan hanya nama cmdlet. Request sessions, parameter encryption, object authorization, audit dan context management memengaruhi keputusan passthrough.

| Command code | Perintah | Klasifikasi awal | Rencana policy / hasil yang harus dibuktikan | Status implementasi |
|---|---|---|---|---|
| `00000176` `TPM_CC_StartAuthSession` | Session | Non-identity/cryptographic state — audit | Belum boleh blanket passthrough; request/response session correlation belum diaudit | Unverified |
| `00000173` `TPM_CC_ReadPublic` | Object public area | Identity-sensitive | Jika handle EK logis, ganti hanya public area yang telah dipetakan; jangan read public key private-object lain secara acak | Unverified |
| `00000169` `TPM_CC_NV_ReadPublic` | NV metadata | Identity-sensitive | Filter public metadata dan size sebelum NV read; mapping index harus explicit | Unverified |
| `0000014E` `TPM_CC_NV_Read` | NV data/cert | Identity-sensitive | EK certificate default fail-closed/absent atau internal-lab; no OEM cert forwarding | Unverified |
| `0000017A` `TPM_CC_GetCapability` | Capability/properties | Identity-sensitive | Audit `TPM_CAP_TPM_PROPERTIES`, manufacturer/vendor/firmware, handles/algorithms; unknown properties fail-closed | Unverified |
| `0000017B` `TPM_CC_GetRandom` | Random | Non-identity only after audit | Jangan pergunakan untuk per-request serial generation; crypto semantics lain belum diputuskan | Unverified |
| `00000153` `TPM_CC_Create` | Object create | Identity/functional | Audit hierarchy + public template. EK logis tidak berarti private-key operation tersedia | Unverified |
| `00000157` `TPM_CC_Load` | Object load | Identity/functional | Object binding/logical key policy unresolved | Unverified |
| `0000015E` `TPM_CC_Unseal` | Sealed data | Sensitive data | Explicit fail-closed pending audit; no implicit physical passthrough | Unverified |
| `00000126` `TPM_CC_Clear` | Reset ownership | Non-identity/safety | **Jangan jalankan Clear TPM** sebagai bagian deployment atau pengujian | Prohibited operation |
| `00000178` `TPM_CC_GetTestResult` | Test result | Unsupported until audit | Fail-closed karena dapat memengaruhi fungsi | Unverified |
| `00000133` `TPM_CC_GetCommandAuditDigest` | Audit | Unsupported until audit | Explicit unsupported; command code harus dikonfirmasi melalui header TCG target | Unverified |
| Vendor-specific | Vendor commands | Unknown | Unknown command tidak fallback ke perangkat fisik | Unsupported |

Kode command dan nama di atas harus diperiksa terhadap TCG TPM 2.0 Library Specification serta header `Tpm2.h`/TSS untuk versi target **sebelum** decoder/runtime ditulis. Daftar ini adalah backlog klasifikasi awal, bukan referensi dispatch final. Kesalahan ketik harus ditangkap saat implementasi header, tidak dikompensasi dengan blanket passthrough.

## EK dan certificate material

Input: `tpm.rsa_ek_public_pem`, key publik RSA-2048 synthetic lab. Nilai `expected_views.tpm.ek.rsa_sha256` mencatat SHA-256 atas **encoding PEM fixture** untuk negative control tooling, bukan standar TPM name/EKpub hash dari TPMT_PUBLIC. Implementasi mediator harus membangun TPMT_PUBLIC secara valid dan mendokumentasikan algorithm, size, attributes, unique field, serta nama/hashes secara terpisah. Digest fixture tidak boleh diklaim sebagai TPM name atau TCG EK credential.

Certificate policy:

- `absent`: status absent, bukan dummy certificate nol yang disalahartikan sebagai valid OEM credential.
- `internal-lab`: sertifikat issuer/subject eksplisit internal laboratorium, tidak meniru manufacturer TPM; chain public lab terpisah dari cert perangkat.
- passthrough sertifikat fisik dilarang pada PoC.

## Tahap implementasi dan pengujian

1. Ambil header TCG berlisensi jelas untuk command code, ukuran serta marshalling; jangan mengetik offset dari ingatan.
2. Instrumentasi read-only transport trace laboratorium; dokumentasikan Windows/resource-manager transformasi request. Tidak melakukan clear, NV write atau key create.
3. Tulis request parser dengan memberi batas panjang sebelum dereference. Verifikasi session authorization dan handle terhadap policy. Classifier yang ada sekarang (`src/tpm/identity_mediator/tpm_command_policy.c`) belum memeriksa tag maupun batas atas `command_size`; parser wajib memeriksa keduanya terhadap header TCG dan panjang buffer yang sebenarnya (catatan review H8, 2026-12-14).
4. Klasifikasikan setiap observed command dan response; observed-command tidak berarti command aman.
5. Implementasi EK public representation valid dan uji raw TPMT_PUBLIC, hash/name/cert metadata. Tidak auto-claim attestation/private operation.
6. Unsupported requests dan handler error diklasifikasikan explicit. Log hanya command class/error, tidak private blobs atau sertifikat perangkat.

## Matrix hasil

| Pengujian | Expected | Aktual |
|---|---|---|
| Raw EKpub | Logical valid object; hash turunannya mengikuti perubahan | Menunggu hardware |
| Cert metadata | Tidak ada physical cert; default absent/policy lab | Menunggu hardware |
| TPM properties | Logical atau explicit unsupported, never silent physical pass | Menunggu hardware |
| Reboot/persistence | Nilai logis sama | Menunggu hardware |
| Negative control | Synthetic leaked cert/EK detected | Checker template tersedia; hasil dicatat dalam PROGRESS |
| Fungsional TPM/Windows Security | Uji kompatibilitas aktual, tidak dianggap sukses desain | Menunggu hardware |
