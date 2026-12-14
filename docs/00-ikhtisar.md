# 00 — Ikhtisar: apa yang dilakukan LapisID

> Halaman ramah-pemula dengan diagram. Untuk kontrak teknis lihat [`PROJECT_BRIEF.md`](../PROJECT_BRIEF.md); untuk status terkini lihat [`PROGRESS.md`](../PROGRESS.md).

**Satu kalimat.** LapisID membuat satu PC Windows x64 **asli** *menjawab* pertanyaan soal identitas perangkatnya — UUID, serial, MAC, dan sejenisnya — dengan **nilai logis yang kamu tentukan di sebuah profil**, konsisten setiap kali boot, **tanpa** mengubah identitas fisik, data, atau fungsi perangkat.

---

## Analogi: resepsionis gedung

Bayangkan sebuah gedung (= hardware kamu) yang nyata dan tidak diubah. Di depan ada **resepsionis** (= LapisID):

- Tamu (= Windows/aplikasi) bertanya *"siapa identitas mesin ini?"* → resepsionis menjawab sesuai **buku tamu** (= profil): identitas **logis** yang sudah ditentukan.
- Isi tiap kamar (= data di disk) tidak diubah; penghuni fisik (= firmware/serial asli) tetap di tempatnya.
- Kalau ditanya hal yang tak ada di buku aturan, resepsionis bilang *"tidak bisa dilayani"* (= **fail-closed**) — **bukan** mengarang jawaban.
- Resepsionis **tidak menyamar dan tidak sembunyi**; ia bekerja terbuka dan tercatat (= **anti-stealth, auditable**).

---

## Dua lapisan

Identitas fisik tetap di bawah; LapisID hanya **lapisan jawaban** di atasnya.

```mermaid
flowchart TB
    APP["Windows dan aplikasi"]
    subgraph L2["Lapisan jawaban: LapisID ring -1"]
      MED["Mediator - menjawab identitas LOGIS dari profil"]
    end
    subgraph L1["Lapisan fisik: TIDAK diubah"]
      HW["Firmware, SSD, TPM, NIC - identitas & data asli"]
    end
    APP -->|"tanya identitas"| MED
    MED -->|"jawab nilai logis"| APP
    APP -->|"baca atau tulis data"| HW
    MED -.->|"baca kemampuan apa adanya"| HW
```

---

## Urutan saat komputer menyala

LapisID aktif **sebelum** Windows mulai, lalu Windows **asli** tetap boot normal — ini **bukan** mesin virtual dan **bukan** OS kedua.

```mermaid
flowchart LR
    A(["Power on"]) --> B["UEFI early loader tertandatangani"]
    B --> C["Hypervisor tipis ring -1<br/>Intel VT-x atau AMD-V"]
    C --> D(["Windows asli boot normal<br/>bukan VM, bukan OS kedua"])
```

---

## Apa yang terjadi pada tiap permintaan

Hanya **jalur identitas yang sudah dipetakan & diaudit** yang diberi nilai logis. Sisanya lewat apa adanya atau ditahan.

```mermaid
flowchart TD
    Q["Windows atau aplikasi mengirim permintaan"] --> D{"Jenis permintaan?"}
    D -->|"Query identitas di jalur dipetakan"| L["Kembalikan nilai LOGIS dari profil"]
    D -->|"Baca atau tulis data"| P["Diteruskan apa adanya<br/>data fisik tak disentuh"]
    D -->|"Perintah belum diaudit"| F["Fail-closed<br/>unsupported atau audit-required"]
    L --> R1(["Jawaban konsisten tiap boot"])
    P --> R2(["File dan fungsi tetap normal"])
    F --> R3(["Tidak ada tebakan atau kebocoran"])
```

---

## Contoh nyata (sebelum vs sesudah)

| Yang ditanya | Tanpa LapisID (fisik) | Dengan LapisID aktif (logis) |
|---|---|---|
| UUID sistem (SMBIOS) | UUID firmware asli | UUID logis dari profil |
| Serial baseboard/chassis, disk, USB | serial asli | serial logis dari profil |
| MAC (`Get-NetAdapter`) | MAC asli | MAC logis dari profil |
| TPM EK public | EK asli | representasi logis sesuai profil |
| Nama display GPU | nama asli | nama logis |

Pada saat yang sama: SSD tetap menyimpan & mengembalikan **file asli** kamu, dan firmware di bawahnya tetap menyimpan **UUID asli**.

---

## Yang berubah vs yang tetap

**Berubah (hanya jawaban di permukaan yang dipetakan):** UUID/serial SMBIOS, serial storage & USB, MAC, representasi TPM EK, nama display GPU → jadi nilai **logis** dari profil, dan **persisten** (sama tiap reboot; identifier turunan ikut berubah konsisten).

**Tetap utuh:**
- Identitas **fisik** di perangkat — tidak ditulis ulang (firmware/EEPROM/TPM seed/RAID tak disentuh).
- **Data** di disk — tidak pernah di-scan/diganti.
- **Fungsi & performa** perangkat.
- PCI Vendor/Device ID, serta topology/feature CPU (read-through, tidak dikarang).

---

## Kenapa ini BUKAN "spoofer"

- **Fail-closed** — yang belum diaudit dijawab *unsupported/audit-required*, bukan ditebak atau diteruskan diam-diam.
- **Anti-stealth** — tidak sembunyi, tidak ada manipulasi timing, tidak ada hook aplikasi, tidak ada ARP/EDID. Dirancang **auditable**.
- **Fisik tidak ditulis ulang** — hanya lapisan jawaban yang berubah.
- **Satu sumber logis** untuk UUID; endianness konsisten.
- **Per-profil & authenticated** — klon/snapshot harus di-provisioning ulang agar dua mesin tak memakai identitas sama.

## LapisID BUKAN

- Bukan alat evasi/bypass anti-cheat dan bukan stealth.
- Bukan mesin virtual (KVM/QEMU/Hyper-V/VMware/VirtualBox/swtpm) dan bukan OS kedua.
- Bukan pembersih malware/firmware; tidak Clear TPM; tidak mengganti sertifikat OEM dengan klaim keaslian baru.

---

## Status sekarang (jujur)

Semua di atas adalah **niat desain**, bukan yang terjadi hari ini. Yang sudah ada: tooling host, validator, differential checker, negative controls, spesifikasi, dan **kerangka hypervisor/loader/mediator yang masih inert** — belum mem-boot, belum memediasi apa pun, semua data sintetis. Untuk benar-benar *melakukan* hal di atas perlu fase hardware (#3 host UEFI + recovery, #4 pilih controller NVMe nyata, #5 loader bootable + uji boot/reboot) di mesin lab khusus. Lihat [`docs/09-lab-readiness-checklist.md`](09-lab-readiness-checklist.md).
