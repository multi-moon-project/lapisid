# Fixtures sintetis

Semua serial, UUID, MAC dan public key di direktori ini dibuat khusus untuk LAB, bukan hasil `ioreg`, PowerShell atau inventory host. Nilai fisik yang dipakai negative test adalah konstruksi `LAB-PHYSICAL-*`, bukan identitas perangkat nyata.

- `lab-profile.json`: validasi skema/policy profil; public EK test material tidak memiliki private key atau sertifikat OEM.
- `baseline.example.json`: JSON selaras envelope baseline, sengaja berisi label sintetis (`sensitivity=synthetic-public`, `source=synthetic-fixture`). EK ditulis dalam format collector (base64 `BCRYPT_RSAKEY_BLOB` `RSA1`) dari varian deterministik kunci profil, bukan kunci yang dapat dipakai.
- `negative-leak.example.json`: evidence active yang baris `nic.permanent`-nya diberi `relation=same_physical` (dengan `note`) untuk membuktikan leak detector gagal eksplisit.
- `cpu-reference.lab.json`: bundle public format v2 dengan 256 interface leaf dan topologi sintetis (4 LP, Fn8000_0008_ECX 0, backend `vmx`). Bundle ini dimodelkan dari `make_lab_payload()` dan bukan hasil capture hardware. Nilainya deterministik, dengan `sensitivity=synthetic-public`.
- `cpu-reference-signing.lab.hex`: byte `00..1f` untuk HMAC test publik. Ini bukan private key atau credential produksi/lab aktual; seluruh rahasia aktual wajib berada di `lab-output/` atau protected provisioning store, tidak di Git.

Kedua file example **diturunkan secara deterministik** dari `lab-profile.json` yang sudah di-commit (`synthetic_case` / `negative_leak_case` di `tools/lapisid_diff.py`), ditulis UTF-8 dengan LF. Unit test `test_committed_fixtures_match_generator` memastikan isinya sama persis dengan keluaran kode. Untuk memperbaruinya tanpa mengubah profil:

```powershell
python tools\generate_lab_fixture.py tests\fixtures --from-profile tests\fixtures\lab-profile.json
```

Tanpa `--from-profile`, generator membuat profil **baru** dengan kunci dan identitas acak (dan menimpa `lab-profile.json`) — lakukan hanya bila memang ingin mengganti seluruh set fixture, bukan untuk setiap boot/perangkat:

```powershell
python tools\generate_lab_fixture.py tests\fixtures
```

(macOS/Linux: ganti `python` dengan `python3` dan `\` dengan `/`.) Generator membutuhkan paket `cryptography`.

Private RSA dibuang dari memori setelah public PEM diekspor. Tidak ada private key production. Profile production harus disimpan dalam authenticated device-bound envelope di luar jangkauan Windows, bukan JSON publik seperti ini.

Regenerasi bundle CPU reference didokumentasikan di `docs/16-reference-and-latency-gates.md`.

Semua file `sensitivity=synthetic-public`. Checker CLI hanya menghitung evidence sebagai host-collected bila `sensitivity=host-private`, `platform=windows-x64`, `collector.name=lapisid-read-only-baseline` dan tidak ada `source` berawalan `synthetic`; fixture ini tidak memenuhinya, sehingga `compare`/`persistence` menolaknya kecuali `--allow-fixtures`, dan laporannya tetap `synthetic-only`.
