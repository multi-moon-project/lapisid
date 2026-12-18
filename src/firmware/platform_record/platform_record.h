#ifndef LAPISID_FIRMWARE_PLATFORM_RECORD_PLATFORM_RECORD_H
#define LAPISID_FIRMWARE_PLATFORM_RECORD_PLATFORM_RECORD_H

/* lapisid_acpi_snapshot and LAPISID_ACPI_TABLE_MAX; lapisid_status and
 * LAPISID_LP_MAX_COUNT come through vmm/core/lp_state.h. */
#include "../acpi/acpi_tables.h"

/* The owner-signed platform record (docs/18 R2, R13 and section 24), the
 * part of it that C judges: the Signatures of the tables the firmware's
 * XSDT names, in XSDT order, and the LP count that a native validation of
 * x2APIC mode without an IOMMU description covered (rule (g), docs/18
 * section 16.3).
 *
 * The owner collects the whole record (firmware identity, the _CRS windows
 * of each root bridge, the PNP0C02 resources, the non-RAM ranges of the
 * memory map and of the GCD map, the PCI inventory without serials, the
 * hot-plug ports and USB4/Thunderbolt hosts allowed, and the (g)
 * attestation) and signs it locally (tools/lapisid_platform_records.py,
 * schemas/platform-record.schema.json). C compares none of that yet but
 * the two values below (docs/18 section 24).
 *
 * The platform layer (not built yet; docs/18 section 24.6) must
 * authenticate the record and decode this part of it before
 * lapisid_vmcb_check_launch runs, and must refuse with AUDIT_REQUIRED: an
 * absent record, one that is not signed or fails authentication, one of
 * sensitivity synthetic-public, one whose MAC verifies under the public
 * test key (bytes 00h..1Fh) and one under the fixture's key id
 * lab-platform-signer-v1. Nothing here checks a MAC, and nothing here can
 * refuse a synthetic record: the struct carries no sensitivity. HMAC is
 * symmetric, so until the runtime anchor of docs/18 section 24 (Q15)
 * exists, an OK below says only that the record handed to LapisID
 * describes the snapshot, not that the record is authentic.
 *
 * This module only reads its arguments: it calls no firmware service and
 * maps no memory. */

#define LAPISID_PLATFORM_RECORD_XSDT_MAX LAPISID_ACPI_TABLE_MAX
#define LAPISID_PLATFORM_RECORD_INDEX_NONE UINT32_MAX

/* xsdt_signatures[k] holds the Signature of the table the (k + 1)-th
 * nonzero XSDT entry names, which is snapshot table k + 1 (acpi_tables.h),
 * for k below xsdt_signature_count, 1..LAPISID_PLATFORM_RECORD_XSDT_MAX;
 * every byte of the slots from xsdt_signature_count on is 0, so that a
 * record has one form in memory. x2apic_validated_lp_count is 0 when no
 * rule (g) validation is recorded, and otherwise the LP count the
 * validation covered, 1..LAPISID_LP_MAX_COUNT. 1032 bytes, no padding. */
typedef struct {
    uint32_t xsdt_signature_count;
    uint32_t x2apic_validated_lp_count;
    uint8_t xsdt_signatures[LAPISID_PLATFORM_RECORD_XSDT_MAX][4];
} lapisid_platform_record;

typedef enum {
    LAPISID_PLATFORM_RECORD_OK = 0,
    /* record or snapshot is NULL. */
    LAPISID_PLATFORM_RECORD_INVALID_ARGUMENT = 1,
    /* lapisid_platform_record_validate refused the record. */
    LAPISID_PLATFORM_RECORD_MALFORMED = 2,
    /* lapisid_acpi_snapshot_check refused the snapshot. */
    LAPISID_PLATFORM_RECORD_ACPI_INVALID = 3,
    /* The XSDT names another number of tables than the record. */
    LAPISID_PLATFORM_RECORD_XSDT_COUNT = 4,
    /* A table's Signature is not the record's. */
    LAPISID_PLATFORM_RECORD_XSDT_SIGNATURE = 5
} lapisid_platform_record_reason;

/* table is the index in the snapshot's tables that the failure names (for
 * ACPI_INVALID, the one lapisid_acpi_snapshot_check's report names), or
 * LAPISID_PLATFORM_RECORD_INDEX_NONE. 8 bytes. */
typedef struct {
    lapisid_platform_record_reason reason;
    uint32_t table;
} lapisid_platform_record_report;

/*
 * Checks the record's form only. Returns OK, or INVALID_ARGUMENT for the
 * first of: record is NULL; xsdt_signature_count is 0 or above
 * LAPISID_PLATFORM_RECORD_XSDT_MAX; x2apic_validated_lp_count is above
 * LAPISID_LP_MAX_COUNT; a byte of a slot from xsdt_signature_count on is
 * not 0 (slots in order, then bytes). The names in the used slots are not
 * judged: a name that is no valid Signature, "FACS", "S3PT" or four zero
 * bytes never equals a table that lapisid_acpi_snapshot_check accepts, so
 * lapisid_platform_record_check_xsdt never returns OK for a record that
 * holds one (XSDT_SIGNATURE when the snapshot and the count pass). Reads
 * only *record and writes nothing.
 */
lapisid_status lapisid_platform_record_validate(
    const lapisid_platform_record *record);

/*
 * Checks that the snapshot's XSDT names exactly the record's Signatures, in
 * order. Order of evaluation, the first failing check deciding the status
 * and the report:
 * 0. report overlaps an input: *record, *snapshot, the rsdp_length bytes of
 *    the RSDP, the table_count entries of tables (counted in whole entries,
 *    past every bound too) or the length bytes of one of the first
 *    table_count of them, at most LAPISID_ACPI_TABLE_MAX + 1, whose entries
 *    are read for this (INVALID_ARGUMENT, and nothing is written);
 * 1. record or snapshot is NULL (INVALID_ARGUMENT; INVALID_ARGUMENT, no
 *    table);
 * 2. lapisid_platform_record_validate refuses the record
 *    (INVALID_ARGUMENT; MALFORMED, no table);
 * 3. lapisid_acpi_snapshot_check refuses the snapshot: its status, with
 *    ACPI_INVALID and the table its report names. The snapshot is checked
 *    here again, not trusted, so that an OK here holds on its own;
 * 4. table_count - 1 is not xsdt_signature_count (AUDIT_REQUIRED;
 *    XSDT_COUNT, no table);
 * 5. in XSDT order, the first table j, 1..table_count - 1, whose Signature
 *    differs from slot j - 1 in a byte (AUDIT_REQUIRED; XSDT_SIGNATURE,
 *    table j).
 * report may be NULL. When it is not, it is written on every return but
 * step 0's, and nothing else is written.
 *
 * OK says that the snapshot is one checked set (acpi_tables.h) whose XSDT
 * names, through its nonzero entries and in order, exactly the record's
 * Signatures, repeated ones counted. It does not say that the record is
 * authentic, current or the firmware's, nor anything about the rest of the
 * record. The match makes the record an allowlist of Signatures, which
 * never overrides the refusal of TPM interface tables and IOMMU
 * descriptions in lapisid_vmcb_check_launch step 10: a record that names a
 * "TPM2" matches a snapshot that holds one, and the launch is refused all
 * the same.
 */
lapisid_status lapisid_platform_record_check_xsdt(
    const lapisid_platform_record *record,
    const lapisid_acpi_snapshot *snapshot,
    lapisid_platform_record_report *report);

#endif
