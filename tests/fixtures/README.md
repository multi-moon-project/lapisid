# Fixtures sintetis

Semua serial, UUID, MAC dan public key di direktori ini dibuat khusus untuk LAB, bukan hasil `ioreg`, PowerShell atau inventory host. Nilai fisik yang dipakai negative test adalah konstruksi `LAB-PHYSICAL-*`, bukan identitas perangkat nyata.

- `lab-profile.json`: validasi skema/policy profil; public EK test material tidak memiliki private key atau sertifikat OEM.
- `baseline.example.json`: JSON selaras envelope baseline, sengaja berisi label sintetis.
- `negative-leak.example.json`: matching baseline/active menyertakan `relation=same_physical` untuk membuktikan leak detector gagal eksplisit.

Regenerate hanya untuk memperbarui fixture testing, bukan untuk setiap boot/perangkat:

```sh
python3 tools/generate_lab_fixture.py "$PWD/tests/fixtures"
```

Private RSA dibuang dari memori setelah public PEM diekspor. Tidak ada private key production. Profile production harus disimpan dalam authenticated device-bound envelope di luar jangkauan Windows, bukan JSON publik seperti ini.

Semua file `sensitivity=synthetic-public`. Checker CLI menolak memakainya sebagai verdict hardware kecuali `--allow-fixtures`, dan laporannya tetap `synthetic-only`.
