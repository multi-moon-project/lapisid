# Differential checker

`tools/lapisid_diff.py` menangani empat hal terpisah:

1. `baseline FILE`: validasi struktur/source dan fingerprint JSON. Bukan keberhasilan coverage.
2. `compare BASELINE ACTIVE PROFILE`: value harus terobservasi pada kedua file, active harus berbeda serta sesuai expected profile, functional fields immutable. Certificate policy diperiksa terpisah. Missing/error/unsupported fail.
3. `persistence BEFORE AFTER PROFILE`: selected active paths dibandingkan sama setelah reboot; bukan uji mediated atau fungsional.
4. `self-test PROFILE`: exercise leak fixtures; tidak membaca hardware.

Gunakan baseline collector pada Windows yang sama dalam kondisi boot yang tercatat. Path/source harus distabilkan untuk controller yang dipilih. Fixture checker saat ini menyertakan perangkat NVMe/RAID sintetis bernama `lab-nvme-boot` dan `lab-raid-array`; hardware production memerlukan binding dan evidence fixture set yang direview, bukan klaim universal NVMe.

**Synthetic tests hanya menguji alat deteksi.** Flag `same_physical` harus dikeluarkan oleh differential collector/mapped path comparison pada hardware; menuliskannya sendiri bukan bukti leak. `sha256` pada public PEM adalah transform test fixture, bukan TPM Name/attestation credential. Nilai derived storage adalah hash LAB-only, bukan format PnP Windows.

Contoh dry-run:

```sh
python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json
python3 tools/lapisid_diff.py compare tests/fixtures/baseline.example.json tests/fixtures/negative-leak.example.json tests/fixtures/lab-profile.json --allow-fixtures
```

Perintah kedua **harus FAIL** karena fixture sengaja memiliki leak NIC permanent. CLI menolak data `synthetic-public` sebagai perbandingan hardware jika `--allow-fixtures` tidak diberikan, agar fixture tidak disalahartikan sebagai bukti deployment.

Hasil real hardware dan hasil sintetis sama-sama tidak menyetujui compatibility, EPT/NPT-isolation, atau boot persistence secara implisit. Catat test itu secara terpisah di `docs/06-test-plan.md`.
