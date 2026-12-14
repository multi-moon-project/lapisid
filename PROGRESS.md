# Progress

## 2026-12-14 — Ikhtisar visual (onboarding manusia)

Menambah [`docs/00-ikhtisar.md`](docs/00-ikhtisar.md): penjelasan ramah-pemula "apa yang dilakukan LapisID" dengan analogi resepsionis + 3 diagram Mermaid (dua lapisan, urutan boot, keputusan mediasi), tabel sebelum/sesudah, prinsip, dan batas ("bukan apa"). GitHub me-render Mermaid langsung. Di-link dari `README.md` (callout + indeks), `CLAUDE.md`, dan `AGENTS.md`. Hanya dokumentasi; tidak ada perubahan kode.

## 2026-12-14 — Publikasi GitHub + dokumentasi onboarding agen AI

Repo diinisialisasi sebagai Git dan dipublikasikan ke GitHub publik: <https://github.com/multi-moon-project/lapisid>.

- **Dokumentasi onboarding agen AI.** `CLAUDE.md` (dibaca otomatis Claude Code) + `AGENTS.md`: orientasi, batas keras (dari `PROJECT_BRIEF.md`), disiplin kerja (pelaporan jujur, sintetis-saja, fail-closed, selalu update dokumentasi), langkah read-only yang bisa dijalankan di Windows sekarang, dan daftar yang diblokir hardware. `README.md` menambah pointer ke keduanya.
- **Audit pra-publikasi** (workflow 4 dimensi + verifikasi adversarial). Secrets: bersih (hanya public key, diverifikasi). Personal/host-data: bersih (fixtures terbukti sintetis; tanpa email/IP/hostname nyata). Dual-use: layak dipublikasikan sebagai riset keamanan auditable (tidak ada kemampuan bypass/stealth yang diimplementasikan). Packaging: 3 temuan dokumentasi diperbaiki — `pwsh`→`powershell` pada langkah Windows (stock 5.1), href `docs/08…` yang 404 di PROGRESS, dan catatan dependency `cryptography` di CLAUDE.md.
- **Identitas commit:** email noreply GitHub agar alamat asli tidak masuk histori publik.

Verifikasi (macOS) tetap hijau setelah perubahan dokumentasi: unittest 30 OK; validate/self-test/test-native.sh/compile-check/gate PASS. Tidak ada perubahan kode sumber pada langkah ini.

## 2026-12-14 — Tindak lanjut: tutup celah test host + checklist kesiapan Windows

Menyelesaikan sisa pekerjaan yang bisa dikerjakan tanpa hardware sebelum pindah ke host Windows.

- **Celah test host ditutup (+2 unit test → 30).** `check_persistence` (stabilitas lintas-reboot) dan immutability `pair_same` sebelumnya tidak punya unit test. Ditambahkan di `tests/unit/test_differential.py`: `test_persistence_stable_then_detects_drift` (dua pembacaan active identik lolos; drift pada `wmi.system.uuid` gagal-tertutup) dan `test_functional_fields_must_not_change` (perubahan `storage.geometry`/`gpu.pci_functional_ids` ditolak). Keduanya meng-assert dua arah sehingga non-vacuous.
- **Checklist kesiapan lab (dokumen).** `docs/09-lab-readiness-checklist.md`: pre-flight Windows/lab yang menggabungkan prasyarat keselamatan ([07](docs/07-recovery.md)), pemilihan controller NVMe ([05](docs/05-storage-command-coverage.md)), langkah read-only yang bisa dijalankan sekarang (gate → collector → fingerprint baseline), dan pengingat acceptance gate + tingkat bukti. Jujur: observasi read-only adalah L0/L1, bukan bukti mediasi.

Verifikasi (macOS): unittest **30** OK; validate/self-test/test-native.sh/compile-check PASS; gate collector PASS. Dokumentasi diperbarui: `docs/09` (baru), `README.md` (indeks docs), `PROGRESS.md`.

Masih diblokir hardware (tidak dikerjakan, tidak diklaim): #3 host UEFI + signing + recovery + disk lab + backup; #4 pemilihan controller NVMe + command/response aktual; #5 boot/reboot/stability gate. Lihat `docs/09` untuk checklist saat pindah ke Windows.

## 2026-12-14 — Tindak lanjut: gate read-only collector + host-test CPUID

Melanjutkan "Pekerjaan berikutnya". Dua item yang bisa dikerjakan tanpa hardware diselesaikan; sisanya tetap menunggu host Windows/UEFI dan controller lab.

- **#2 (review collector read-only) → gate otomatis.** `tools/audit-collector-readonly.ps1`: parser AST PowerShell (kompatibel 5.1 dan 7) yang **fail-closed** — exit non-zero bila ada cmdlet/anggota/P-Invoke yang bukan read-only. Hasil: PASS pada collector; FAIL saat `Set-ItemProperty`/`Clear-Tpm`/`.Put()` disuntikkan ke salinan uji. Penulisan file `-OutputPath` dan P-Invoke (`GetSystemFirmwareTable`, NCrypt Open/Export/Free) dilaporkan sebagai informasi untuk review. **Audit runtime pada Windows PS 5.1/7 nyata tetap belum dilakukan.**
- **#5 (irisan yang bisa diuji) → CPUID policy diuji.** `cpuid_policy.c` sebelumnya tidak ikut dikompilasi di `test-native.sh`. Kini dikompilasi dan diuji: `lapisid_cpuid_policy_evaluate` fail-closed (`AUDIT_REQUIRED`), menolak argumen null, dan tidak menyalin input→output diam-diam.

Masih diblokir hardware (tidak dikerjakan, tidak diklaim): #3 host UEFI + signing + recovery + disk lab + backup; #4 pemilihan controller NVMe + dokumentasi command/response aktual; #5 boot/reboot/stability gate.

Verifikasi (macOS): `test-native.sh` PASS (termasuk test CPUID); gate collector PASS + non-vacuity terbukti; unittest 28 OK; validate/self-test/compile-check PASS. Dokumentasi diperbarui: `README.md`, `tools/baseline_collector/README.md`, `docs/06-test-plan.md`, `docs/08-audit-2026-12-14.md`.

## 2026-12-14 — Audit internal fondasi dan perbaikan bug

Audit dua lapis (independen menyeluruh + cross-check 16 agen: review + verifikasi adversarial) atas kode Fase 1. Hasil: PROGRESS akurat dan tidak melebih-lebihkan; ditemukan beberapa bug nyata pada kode, semuanya **diperbaiki dan dikunci regression test**. Rincian: [`docs/08-audit-2026-12-14.md`](docs/08-audit-2026-12-14.md).

Diperbaiki:

- **TPM** (`tpm_command_policy.c`, `docs/04`): label `TPM2_ReadPublic` dikoreksi `0x149`→`0x173` (0x149 sebenarnya `TPM_CC_PolicyNV`); ReadPublic kini masuk audited-set, PolicyNV fail-closed ke UNSUPPORTED.
- **Collector** (`Collect-LapisIdBaseline.ps1`): SMBIOS Type 2 serial offset `8`→`7` (offset 8 = Asset Tag); `Win32_Tpm` dibaca di namespace `root/cimv2/Security/MicrosoftTpm`.
- **Validator** (`lapisid_profiles.py` + schema): `re.fullmatch` (menutup celah trailing-newline), `controller_selector` di-anchor, `const` sadar-tipe, scan private-key meliputi semua varian PEM.
- **Differential** (`lapisid_diff.py`): gate sertifikat `internal-lab` menjadi exact-match issuer (field baru `tpm.certificate_issuer`); validasi MAC ketat hanya pada nilai active (baseline fisik universally-administered tidak lagi error).

Verifikasi ulang (macOS): validate PASS; unittest **28** OK (+2 regression); self-test 10 kontrol; test-native.sh PASS; compile-check PASS; collector parse bersih (PowerShell 7.7) dan tetap read-only; generator valid. Perbaikan collector (M2/L1) diverifikasi lewat parse statik, belum run di Windows.

## 2026-12-14 — Fase 1: fondasi (in progress)

### Tujuan

Membangun repository, kontrak profil, collector read-only, comparator fail-closed, negative controls sintetis, rancangan vertical slice, dan kerangka UEFI/VMM tanpa mengklaim pengujian hardware.

### File dan implementasi

- `README.md`, `PROJECT_BRIEF.md`, `.gitignore`, `docs/`: batas proyek, matriks identitas, arsitektur, test plan, recovery, dan coverage.
- `schemas/identity-profile.schema.json`, `tests/fixtures/`: schema profil dan data sepenuhnya sintetis.
- `tools/lapisid_profiles.py`: validasi schema dan semantic invariants profil.
- `tools/baseline_collector/`: collector PowerShell read-only Windows.
- `tools/lapisid_diff.py`, `tests/unit/`: baseline comparison, negative control checker, dan unit test.
- `src/boot/uefi_loader/`, `src/vmm/`: antarmuka early activation; belum menjadi loader bootable.

### Build dan pengujian — hasil aktual 2026-12-14

Host pengembangan macOS, Python 3.9.6 dan Clang tersedia; PowerShell/Windows/UEFI lab tidak tersedia.

- `python3 tools/lapisid_profiles.py validate tests/fixtures/lab-profile.json`: **PASS**, termasuk parse RSA-2048 public test material, UUID, locally administered unicast MAC dan semantic invariants.
- `python3 -m unittest discover -s tests/unit -v`: **PASS, 30 tests** (termasuk 2 regression audit + 2 test persistence/immutability 2026-12-14). Fixture publik sintetis tidak memuat private key atau hasil inventory host.
- `python3 tools/lapisid_diff.py self-test tests/fixtures/lab-profile.json`: **PASS_NEGATIVE_CONTROLS**, 10 kasus terdeteksi (UUID, SMBIOS, storage/derived storage, USB, EK/certificate, dan MAC).
- `sh tools/test-native.sh`: **PASS** pada UUID field-order, Type 1 string/length/termination/checksum helper, serta fail-closed TPM/NVMe/request gates. Ini tidak melakukan boot atau mengaktifkan hypervisor.
- `sh tools/compile-check.sh`: **PASS**, `-target x86_64-unknown-windows-msvc -ffreestanding -fsyntax-only -Wall -Wextra -Werror -Wconversion`. Tidak menghasilkan UEFI image atau binary deployment.
- Bug yang ditemukan dan diperbaiki selama test: nested schema-reference, algoritma derived fixture, pasangan hex setelah hyphen UUID, overwrite reserved field pada tail UUID Type 1, serta representasi transformed EK.

**Tidak diuji:** eksekusi/parsing collector pada Windows PowerShell 5.1/PowerShell 7, UEFI build/link, boot Windows, reboot, sleep/resume, EPT/NPT isolation, TPM/storage/USB/NIC/GPU mediation dan kompatibilitas aplikasi. Keberhasilan test di atas tidak dapat dipakai sebagai bukti hardware.

### Cakupan dan batas

- Controller untuk vertical slice pertama: **belum dipilih / hardware laboratorium belum tersedia**. Coverage NVMe masih template; tidak boleh ditandai tervalidasi.
- VMM, EPT/NPT, UEFI loader dan semua mediator: desain/kerangka, tidak tervalidasi hardware.
- Nilai repository bersifat sintetis. Collector mungkin memunculkan informasi perangkat nyata hanya di output lokal pengguna.

### Pekerjaan berikutnya

1. Selesaikan dan uji komponen fondasi serta perbaiki temuan unit test.
2. Audit collector pada Windows PowerShell 5.1 dan PowerShell 7; review semua query tetap read-only.
3. Sediakan host UEFI development, tool-chain/signing, recovery USB, disk laboratorium kosong dan backup terverifikasi.
4. Pilih satu controller NVMe laboratorium, dokumentasikan revision serta command/response aktual sebelum menulis mediator.
5. Implementasikan UEFI loader minimal dengan CPUID read-through; boot/reboot/stability gate wajib lulus sebelum mediator.
