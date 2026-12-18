#ifndef LAPISID_FIRMWARE_ACPI_ACPI_TABLES_H
#define LAPISID_FIRMWARE_ACPI_ACPI_TABLES_H

#include "../../vmm/core/lp_state.h"

/* The ACPI tables the firmware gives the OS, as the platform layer copied
 * them once before the launch (design B): the RSDP, the XSDT it names and
 * every table a nonzero XSDT entry names, each copy with the physical
 * address it was read from. lapisid_acpi_snapshot_check proves that the
 * copies form one RSDP- and XSDT-rooted set, and names the MADT and the
 * first TPM interface table and IOMMU description in it, which
 * lapisid_vmcb_check_launch judges (vmm/svm/vmcb.h steps 8 and 10, docs/18
 * section 21).
 *
 * Sources. The UEFI Forum's site refused automated download of the ACPI
 * specification, so the layouts come from ACPICA (commit a918446f, the
 * commit madt.h cites), which is not the specification text:
 * - source/include/actbl.h: ACPI_TABLE_RSDP (Signature "RSD PTR " 0..7,
 *   Checksum 8, OemId 9..14, Revision 15 "Must be (0) for ACPI 1.0 or (2)
 *   for ACPI 2.0+", RsdtPhysicalAddress 16..19, Length 20..23,
 *   XsdtPhysicalAddress 24..31, ExtendedChecksum 32, Reserved 33..35 "must
 *   be zero"); ACPI_TABLE_HEADER (Signature 0..3, Length 4..7 "including
 *   this header", Checksum 9 "To make sum of entire table == 0"); the XSDT,
 *   a header followed by 64-bit physical addresses, which start at offset
 *   36 and so are only 4-byte aligned.
 * - source/include/acconfig.h: ACPI_RSDP_CHECKSUM_LENGTH 20 and
 *   ACPI_RSDP_XCHECKSUM_LENGTH 36.
 * - source/components/tables/tbutils.c (AcpiTbParseRootTable): the XSDT is
 *   the root when the RSDP's Revision is above 1 and its XSDT address is
 *   not 0; it holds at least one entry; "Skip NULL entries in RSDT/XSDT".
 * - source/components/utilities/utascii.c (AcpiUtValidNameChar): a name
 *   character is 'A'..'Z', '0'..'9' or '_', and '!' only as the fourth.
 * - source/include/actbl1.h, actbl2.h and actbl3.h: "APIC" (MADT); the TPM
 *   interface tables "TPM2" (TPM 2.0) and "TCPA" (TPM 1.2); the IOMMU
 *   descriptions "IVRS" (AMD), "DMAR" (Intel VT-d), "IORT" (Arm), "RIMT"
 *   (RISC-V), "IOVT" (LoongArch) and "VIOT" (virtio-iommu). No other ACPICA
 *   signature describes a TPM interface or an IOMMU.
 * - AMD I/O Virtualization Technology (IOMMU) Specification 48882 rev 3.10
 *   section 5.2: the IVRS "contains one or more IVDBs", an IVMD pertains to
 *   the IVHD before it, and each IOMMU is described by an IVHD; so a
 *   well-formed IVRS describes at least one IOMMU.
 * - TCG ACPI Specification 1.4 rev 15 section 3: "TPM2" is the TPM 2.0
 *   table and "TCPA" the TPM 1.2 table; section 2: a TCG compliant platform
 *   that implements ACPI "SHALL provide the ACPI tables appropriate for the
 *   platform type".
 *
 * What the platform layer must do to fill a snapshot (not built yet; docs/18
 * section 21.6): take the RSDP from the EFI configuration table entry with
 * EFI_ACPI_20_TABLE_GUID (8868e871-e4f1-11d3-bc22-0080c73c8881), never from
 * the ACPI 1.0 entry; read the XSDT at its XsdtPhysicalAddress and every
 * table a nonzero entry names, whole (Length bytes), byte by byte; copy
 * them, with their addresses, once, into memory LapisID owns, after the
 * last table installation it can observe and right before the launch
 * check; and parse the MADT processors of the evidence from the same copy.
 *
 * This module only reads its arguments: it calls no firmware service,
 * locates no table and maps no memory. */

/* One table: bytes[0 .. length) as copied from physical_address. reserved
 * is 0. 24 bytes, no padding. */
typedef struct {
    const uint8_t *bytes;
    uint64_t physical_address;
    uint32_t length;
    uint32_t reserved;
} lapisid_acpi_table;

/* rsdp[0 .. rsdp_length) is the RSDP. tables[0] is the XSDT it names, and
 * tables[1 .. table_count) are the tables its nonzero entries name, in XSDT
 * order: tables[j] is named by the j-th nonzero entry. 24 bytes, no
 * padding. */
typedef struct {
    const uint8_t *rsdp;
    const lapisid_acpi_table *tables;
    uint32_t rsdp_length;
    uint32_t table_count;
} lapisid_acpi_snapshot;

#define LAPISID_ACPI_RSDP_V1_SIZE 20u
#define LAPISID_ACPI_RSDP_SIZE 36u
#define LAPISID_ACPI_HEADER_SIZE 36u
/* The most XSDT entries, NULL ones included, LapisID reads: twice Linux's
 * early table array (drivers/acpi/tables.c, ACPI_MAX_TABLES 128). */
#define LAPISID_ACPI_TABLE_MAX 256u
#define LAPISID_ACPI_INDEX_NONE UINT32_MAX

typedef enum {
    LAPISID_ACPI_OK = 0,
    LAPISID_ACPI_INVALID_ARGUMENT = 1,
    /* rsdp_length below 20; or, for Revision 2, rsdp_length or Length not
     * 36. */
    LAPISID_ACPI_RSDP_LENGTH = 2,
    LAPISID_ACPI_RSDP_SIGNATURE = 3,
    /* The first 20 bytes, or all 36, do not sum to 0 modulo 256. */
    LAPISID_ACPI_RSDP_CHECKSUM = 4,
    /* Revision 0 (ACPI 1.0: no XSDT), or any other but 2. */
    LAPISID_ACPI_RSDP_REVISION = 5,
    LAPISID_ACPI_RSDP_RESERVED = 6,
    /* XsdtPhysicalAddress is 0 or not tables[0]'s physical_address. */
    LAPISID_ACPI_XSDT_ADDRESS = 7,
    /* A length below 36 or other than the table's Length; an XSDT without
     * an entry or with a part entry. */
    LAPISID_ACPI_TABLE_LENGTH = 8,
    LAPISID_ACPI_TABLE_CHECKSUM = 9,
    LAPISID_ACPI_XSDT_SIGNATURE = 10,
    /* More than LAPISID_ACPI_TABLE_MAX XSDT entries. */
    LAPISID_ACPI_CAPACITY = 11,
    /* table_count is not the number of nonzero XSDT entries plus one. */
    LAPISID_ACPI_TABLE_COUNT = 12,
    /* A nonzero entry that is not its table's physical_address. */
    LAPISID_ACPI_ENTRY_ADDRESS = 13,
    /* "FACS" or "S3PT", the tables without a checksum, which the XSDT
     * does not name; or a Signature byte that ACPICA's
     * AcpiUtValidNameChar refuses: not 'A'..'Z', '0'..'9' or '_', nor
     * '!' as the last byte. */
    LAPISID_ACPI_TABLE_SIGNATURE = 14,
    /* A second "APIC". */
    LAPISID_ACPI_MADT_REPEATED = 15,
    /* No "APIC". */
    LAPISID_ACPI_MADT_MISSING = 16
} lapisid_acpi_reason;

typedef struct {
    lapisid_acpi_reason reason;
    /* The index in tables of the table the failure names, or
     * LAPISID_ACPI_INDEX_NONE. */
    uint32_t table;
} lapisid_acpi_report;

/* Indexes in tables, each LAPISID_ACPI_INDEX_NONE when there is none. 12
 * bytes. */
typedef struct {
    uint32_t madt;  /* the one "APIC" */
    uint32_t tpm;   /* the first "TPM2" or "TCPA" */
    uint32_t iommu; /* the first "IVRS", "DMAR", "IORT", "RIMT", "IOVT" or
                       "VIOT" */
} lapisid_acpi_inventory;

/*
 * Checks the snapshot. Order of evaluation, the first failing check deciding
 * the status and the report:
 * 1. Arguments (INVALID_ARGUMENT, no table): snapshot, its rsdp or tables,
 *    or inventory is NULL; table_count is 0 or above
 *    LAPISID_ACPI_TABLE_MAX + 1; *inventory overlaps *snapshot, the RSDP,
 *    the table_count entries of tables or the bytes of one of them. Then, in
 *    index order, a table whose bytes are NULL or whose reserved is not 0
 *    (INVALID_ARGUMENT, that table).
 * 2. The RSDP (AUDIT_REQUIRED unless stated, no table): rsdp_length below 20
 *    (RSDP_LENGTH); Signature (RSDP_SIGNATURE); the first 20 bytes
 *    (RSDP_CHECKSUM); Revision 0 (RSDP_REVISION, UNSUPPORTED: LapisID reads
 *    the XSDT, which ACPI 1.0 does not have) or any other but 2
 *    (RSDP_REVISION: a revision LapisID does not know); rsdp_length or
 *    Length not 36 (RSDP_LENGTH); all 36 bytes (RSDP_CHECKSUM); Reserved
 *    (RSDP_RESERVED); XsdtPhysicalAddress 0 or not tables[0].physical_address
 *    (XSDT_ADDRESS).
 * 3. The XSDT, tables[0] (AUDIT_REQUIRED unless stated, table 0): length
 *    below 36 (TABLE_LENGTH); Signature (XSDT_SIGNATURE); Length not length
 *    (TABLE_LENGTH); checksum (TABLE_CHECKSUM); no entry or a part entry
 *    (TABLE_LENGTH); more than LAPISID_ACPI_TABLE_MAX entries (CAPACITY,
 *    UNSUPPORTED); table_count not the number of nonzero entries plus one
 *    (TABLE_COUNT).
 * 4. Each nonzero entry in XSDT order, the j-th naming tables[j]
 *    (AUDIT_REQUIRED, table j): not tables[j].physical_address
 *    (ENTRY_ADDRESS); the table's length below 36 (TABLE_LENGTH); its
 *    Signature "FACS" or "S3PT" (TABLE_SIGNATURE); its length not its
 *    Length (TABLE_LENGTH); its checksum (TABLE_CHECKSUM); a Signature
 *    byte that is not a valid ACPI name character (TABLE_SIGNATURE); a
 *    second "APIC" (MADT_REPEATED). Entries that are 0 name no table and
 *    are skipped.
 * 5. No "APIC" (MADT_MISSING, AUDIT_REQUIRED, no table).
 * Checksums are enforced for every table, as madt.h enforces the MADT's:
 * the checksum is what protects the Signature bytes judged here against a
 * misread copy. The FACS and the S3PT, which have none (ACPICA checks them
 * without one), are refused by Signature before the checksum, so that the
 * refusal does not depend on what their bytes sum to. Any other table
 * without a checksum is refused (TABLE_CHECKSUM) unless its bytes happen to
 * sum to 0, and then passes as a table of no class. Of each table only the
 * header is read, and of the XSDT its entries too; Revision and the OEM and
 * creator fields are not read. Entries are read byte by byte. OK writes
 * *inventory; any other return does not. report may be NULL. When it is
 * not, it is written on
 * every return, except when it overlaps *snapshot, the rsdp_length bytes
 * of the RSDP, the table_count entries of tables (counted in whole entries,
 * even past the bound above), the length bytes of one of the first
 * table_count of them (at most LAPISID_ACPI_TABLE_MAX + 1, whose entries
 * are read for this) or *inventory: that call returns INVALID_ARGUMENT and
 * writes nothing.
 *
 * OK says that the copies form one set: a well-formed ACPI 2.0+ RSDP names
 * the XSDT, whose every nonzero entry names, in order, exactly one copy
 * whose length is its Length, whose checksum holds and whose Signature is a
 * valid name, with one MADT among them. It does not say that the RSDP is
 * the one in the EFI configuration table, that a copy holds the bytes at
 * its physical_address, nor that the OS will see the same tables: the
 * platform layer copies them after the last table installation it can
 * observe, right before the hand-off (docs/18 R1). It says nothing about a
 * TPM or an IOMMU without a TPM2, TCPA, IVRS, DMAR, IORT, RIMT, IOVT or
 * VIOT table among those the XSDT names: one that only the ACPI namespace
 * describes (the DSDT or an SSDT, such as MSFT0101 or PNP0C31), one under
 * a Signature ACPICA a918446f does not define, or one whose table is
 * installed after the snapshot.
 */
lapisid_status lapisid_acpi_snapshot_check(
    const lapisid_acpi_snapshot *snapshot, lapisid_acpi_inventory *inventory,
    lapisid_acpi_report *report);

#endif
