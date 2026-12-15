# AGENTS.md

Agen AI: baca **`CLAUDE.md`** di root lebih dulu. Isinya orientasi lengkap — apa itu proyek ini, batas keras yang tidak boleh dilanggar, disiplin kerja (pelaporan jujur, sintetis-saja, fail-closed, selalu update dokumentasi), langkah yang bisa dijalankan di Windows **sekarang** (read-only), dan apa yang masih diblokir hardware.

Setelah itu: `PROJECT_BRIEF.md` (10 prinsip wajib) dan `docs/09-lab-readiness-checklist.md` (pre-flight Windows/lab). Untuk gambaran cepat dengan diagram: `docs/00-ikhtisar.md`. Rencana kerja berikutnya dan status tugas: `CHECKPOINT.md` (pasangan `PROGRESS.md`).

**Aturan evidence host (wajib):**
- **Jangan pernah** membaca `lab-output/*` atau output collector lain ke dalam konteks agen (Read/cat/Get-Content/preview), dan jangan mencetak nilai identitas host di probe.
- Yang boleh dilaporkan hanya baris status collector serta keluaran `python tools/lapisid_diff.py summary` dan `baseline`, karena keduanya tanpa nilai observasi. `case_id` acak per run (dicetak `summary` dan `baseline`) dan digest file evidence (dari `baseline` dan baris status collector) jangan ditulis ke file repo atau di-commit.
- Di Windows, hanya Windows PowerShell 5.1 (`powershell -NoProfile -ExecutionPolicy RemoteSigned -File …`) yang didukung. Lihat `CLAUDE.md` dan `docs/10-windows-runtime-audit-2026-12-14.md`.

Ringkas: proyek riset/lab, masih fondasi perangkat lunak, semua skeleton **inert** dan data **sintetis**, belum ada yang teruji hardware. Anti-stealth dan fail-closed secara sengaja. Jangan menambah kemampuan penyamaran/evasi, dan jangan mengklaim hasil hardware dari test perangkat lunak.
