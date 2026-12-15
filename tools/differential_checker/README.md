# Differential checker

`tools/lapisid_diff.py` menangani enam perintah terpisah:

1. `baseline FILE`: validasi struktur/source lalu digest SHA-256 atas JSON kanonis **seluruh envelope**. Digest ini berubah tiap run karena collector mengisi `case_id` dan `collected_at` baru; ia mengidentifikasi isi file ini, **bukan identitas host**, dan bukan keberhasilan coverage. Output juga mencantumkan `case_id`, jumlah per status, `collection_complete`, `elevated`, versi collector dan `evidence_kind`. Evidence `host-private` dengan `collection_complete` bukan `true` → **FAIL** (exit 1).
2. `summary FILE`: mencetak metadata envelope (schema, case_id, platform, sensitivity, collection_complete, elevated, collector name/version/source_sha256_lf/powershell/edition/switches), `evidence_kind`, jumlah per status, lalu satu baris per observasi (status, path, group, source, note). **Tidak pernah mencetak nilai observasi** (unit test memakai sentinel bersarang dan base64). Aturan FAIL untuk `collection_complete` sama dengan `baseline`.
3. `compare BASELINE ACTIVE PROFILE`: value harus terobservasi pada kedua file, active harus berbeda serta sesuai expected profile, functional fields immutable. Certificate policy diperiksa terpisah; status `unsupported`/`unavailable`/`error` dilaporkan sebagai "absence not proven", bukan sebagai leak. Missing/error/unsupported fail.
4. `persistence BEFORE AFTER PROFILE`: selected active paths dibandingkan sama setelah reboot; bukan uji mediated atau fungsional. Menolak evidence yang sama dua kali: `case_id` harus berbeda dan `collected_at` AFTER harus **lebih lambat** (format `YYYY-MM-DDTHH:MM:SS[.1-7 digit]Z`).
5. `self-test PROFILE`: menjalankan 11 negative control sintetis (termasuk `explicit-ek-leak` dan `ek-not-a-key`); tidak membaca hardware.
6. `fixture PROFILE OUTPUT`: menulis fixture baseline sintetis (UTF-8, LF, direktori induk dibuat). Bukan data host.

Error internal (`KeyError`/`TypeError`/`IndexError`/`RecursionError`, file tidak ada, JSON rusak, JSON bersarang terlalu dalam) selalu menjadi JSON `{"result": "FAIL", ...}` di stderr dengan exit 1, bukan traceback.

## Validasi evidence

- JSON dibaca lewat satu reader bersama (`lapisid_profiles.read_utf8_json`): UTF-8 (BOM UTF-8 diterima), UTF-16/UTF-32 **ditolak** dengan pesan jelas, kunci duplikat pada kedalaman mana pun **ditolak**. JSON yang bersarang terlalu dalam (melewati batas rekursi parser) **ditolak** sebagai FAIL; `lapisid_profiles.py validate` juga melaporkan `[FAIL]` (exit 2), bukan traceback.
- `status` harus salah satu dari `observed`, `unavailable`, `unsupported`, `error`, `absent`. Nilai `observed` tidak boleh kosong (cermin `Test-EmptyEvidence` collector: `null`, string spasi saja, dan dict/list yang semua daunnya kosong dianggap kosong; `0` dan `false` adalah nilai nyata). Baris non-`observed` wajib `value: null`.
- `path` unik, juga secara case-insensitive. `sensitivity` harus persis `host-private` atau `synthetic-public`. Evidence `host-private` wajib `collection_complete: true` (fixture sintetis boleh tanpa field itu).
- MAC: hanya `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` (satu separator konsisten; format `Get-NetAdapter.MacAddress`) atau 12 digit hex (format `PermanentAddress`), case-insensitive, dinormalisasi ke bentuk huruf kecil dengan titik dua. Separator campuran, 11/13 digit, titik atau spasi ditolak. Nilai harus string JSON: angka seperti `123456789012` (12 digit desimal) ditolak, bukan dibaca sebagai MAC.
- EK: dibandingkan lewat SHA-256 atas DER SubjectPublicKeyInfo (`spki-sha256:`). Profil memakai PEM; collector menulis base64 `BCRYPT_RSAKEY_BLOB` `RSA1`. Nilai yang bukan kunci publik RSA → FAIL.

## Klasifikasi kejujuran

Evidence hanya dihitung **host-collected** jika semua syarat ini terpenuhi: `sensitivity == "host-private"`, `platform == "windows-x64"`, `collector.name == "lapisid-read-only-baseline"`, dan **tidak ada** `source` observasi yang diawali `synthetic`. Selain itu evidence berlabel `synthetic` atau `unclassified`; `compare`/`persistence` menolaknya tanpa `--allow-fixtures`, dan laporannya tetap `synthetic-only` atau `unclassified-not-hardware-proof` — tidak pernah `host-collected-scoped`. Klasifikasi ini hanya label kejujuran, bukan autentikasi: label bisa ditulis siapa saja, jadi hasil host tetap harus disertai catatan pengambilan di `PROGRESS.md`.

## Celah binding / kosakata path (belum didesain ulang)

Output collector mentah **belum** memenuhi kontrak path comparator; `compare`/`persistence` atasnya selalu FAIL `expected one observation, got 0` sampai lapisan binding yang direview tersedia. Collector menulis path ter-indeks per instance (`nic.active.0`, `nic.permanent.0`, `storage.physical.0`, `cpu.brand_string.0`, `raw.smbios.type4.version.1`, sejak 0.2.0 juga `host.os`, `host.system_type`, `platform.hypervisor_present`, `platform.device_guard`, `cpu.virtualization.N`, `raw.smbios.rsmb_crosscheck`, …), sedangkan comparator meminta path ter-binding profil (`nic.active`, `nic.permanent`, `storage.<binding_id>.serial`, `storage.geometry`, `cpu.brand_string`, `smbios.{system,baseboard,chassis}.serial`, `usb.serial`, `gpu.display_name`, …). Lapisan binding fase berikutnya harus memetakan observasi ter-indeks ke `binding_id` profil untuk controller/adapter terpilih, menyimpan source asli, dan gagal-tertutup bila ambigu. Jangan menambal dengan mengganti nama path atau mengedit file evidence; FAIL ini perilaku fail-closed yang benar, bukan temuan mediasi.

Binding storage kini dibaca dari `profile.storage.devices[*].binding_id` (tidak lagi meng-hard-code `lab-nvme-boot`/`lab-raid-array`), sehingga profil dengan **satu** controller (anjuran `docs/09` §C) tidak crash. USB dan NIC masih memakai perangkat pertama profil (`devices[0]`/`adapters[0]`).

## Catatan

Gunakan baseline collector pada Windows yang sama dalam kondisi boot yang tercatat. Hardware production memerlukan binding dan evidence fixture set yang direview, bukan klaim universal NVMe.

**Synthetic tests hanya menguji alat deteksi.** Flag `same_physical` harus dikeluarkan oleh differential collector/mapped path comparison pada hardware; menuliskannya sendiri bukan bukti leak. Kunci EK "fisik" sintetis adalah varian deterministik kunci profil (bit modulus dibalik), bukan kunci yang dapat dipakai dan bukan TPM Name/attestation credential. Nilai derived storage adalah hash LAB-only, bukan format PnP Windows.

Contoh dry-run (Windows memakai `python`; macOS/Linux `python3`):

```powershell
python tools\lapisid_diff.py self-test tests\fixtures\lab-profile.json
python tools\lapisid_diff.py summary tests\fixtures\baseline.example.json
python tools\lapisid_diff.py baseline tests\fixtures\baseline.example.json
python tools\lapisid_diff.py compare tests\fixtures\baseline.example.json tests\fixtures\negative-leak.example.json tests\fixtures\lab-profile.json --allow-fixtures
```

Perintah terakhir **harus FAIL** (exit 1) karena fixture sengaja memiliki leak NIC permanent. Tanpa `--allow-fixtures` perintah itu juga FAIL; validasi struktur (flag leak) berjalan sebelum klasifikasi kejujuran.

Evidence host (`lab-output\...`) bersifat privat: pakai `summary` untuk melihat status tanpa nilai, dan jangan commit file maupun output yang memuat nilai. `case_id` acak per run (dicetak `summary` dan `baseline`) dan digest file evidence (dari `baseline` dan baris status collector) juga jangan ditulis ke file repo atau di-commit.

Hasil real hardware dan hasil sintetis sama-sama tidak menyetujui compatibility, EPT/NPT-isolation, atau boot persistence secara implisit. Catat test itu secara terpisah di `docs/06-test-plan.md`.
