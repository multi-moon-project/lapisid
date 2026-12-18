#ifndef LAPISID_FIRMWARE_ACPI_MADT_H
#define LAPISID_FIRMWARE_ACPI_MADT_H

#include "../../vmm/core/lp_state.h"

/* The MADT (ACPI signature "APIC"), read from the bytes of the table as the
 * platform layer found them, for GATE4-01 (a): lapisid_svm_firmware_lp_match
 * compares its processor structures with the captured LPs
 * (vmm/svm/firmware_lp_match.h).
 *
 * Sources. The UEFI Forum's site refused automated download of the ACPI
 * specification (HTTP 403, 2026-12-17), so the layouts come from the
 * reference implementations, pinned by commit, as in firmware_lp_match.h:
 * - TianoCore EDK2 MdePkg/Include/IndustryStandard/Acpi65.h (commit
 *   ac8655e8), packed: EFI_ACPI_6_5_MULTIPLE_APIC_DESCRIPTION_TABLE_HEADER
 *   (the description header, then LocalApicAddress and Flags), structure
 *   types 00h..17h, "values between 0x18 and 0x7F are reserved and will be
 *   ignored by OSPM", 80h..FFh reserved for OEM, and the structures below.
 * - ACPICA source/include/actbl.h, actbl1.h and actbl2.h (commit a918446f),
 *   packed: the same layouts, the subtable header (Type, Length), types up
 *   to 1Eh defined after ACPI 6.5, and the table checksum ("To make sum of
 *   entire table == 0").
 * These are not the specification text, which the owner can check them
 * against.
 *
 * Layout, little-endian, offsets in bytes:
 * - Table: Signature 0..3, Length 4..7 (the whole table, header included),
 *   Checksum 9, LocalApicAddress 36..39, Flags 40..43; the structures
 *   follow from LAPISID_MADT_HEADER_SIZE to Length. Revision, the OEM and
 *   creator fields and Flags are not read.
 * - Every structure: Type 0, Length 1 (the whole structure).
 * - 00h Processor Local APIC, 8 bytes: ApicId 3, Flags 4..7.
 * - 05h Local APIC Address Override, 12 bytes: Reserved 2..3 ("must be
 *   zero"), LocalApicAddress 4..11.
 * - 09h Processor Local x2APIC, 16 bytes: Reserved 2..3 ("must be zero"),
 *   X2ApicId 4..7, Flags 8..11.
 * - 01h I/O APIC (12 bytes), 02h Interrupt Source Override (10), 03h NMI
 *   Source (8), 04h Local APIC NMI (6) and 0Ah Local x2APIC NMI (12) are
 *   not interpreted: only their length is checked.
 * - 10h Multiprocessor Wakeup: the OS may start processors by writing a
 *   mailbox in memory, which no INIT or SIPI accompanies.
 *
 * This module only reads its arguments: it calls no firmware service,
 * locates no table and maps no memory. */

/* One Processor Local APIC (type 00h) or Processor Local x2APIC (type 09h)
 * structure of the MADT, as lapisid_madt_parse copies it. */
typedef struct {
    uint32_t type;    /* MADT structure type */
    uint32_t apic_id; /* ApicId (type 00h) or X2ApicId (type 09h) */
    uint32_t flags;   /* Local APIC Flags */
} lapisid_madt_processor;

#define LAPISID_MADT_TYPE_LOCAL_APIC 0u
#define LAPISID_MADT_TYPE_LOCAL_X2APIC 9u
#define LAPISID_MADT_FLAG_ENABLED UINT32_C(0x00000001)
#define LAPISID_MADT_FLAG_ONLINE_CAPABLE UINT32_C(0x00000002)
#define LAPISID_MADT_FLAGS_DEFINED UINT32_C(0x00000003)
/* Firmware may list structures for processors that are absent, so the MADT
 * may hold more processor structures than there are LPs. LapisID reads at
 * most this many. */
#define LAPISID_MADT_PROCESSOR_MAX (2u * LAPISID_LP_MAX_COUNT)

/* The description header (36 bytes), LocalApicAddress and Flags. */
#define LAPISID_MADT_HEADER_SIZE 44u
#define LAPISID_MADT_OFFSET_NONE UINT32_MAX

typedef enum {
    LAPISID_MADT_OK = 0,
    LAPISID_MADT_INVALID_ARGUMENT = 1,
    /* Fewer than LAPISID_MADT_HEADER_SIZE bytes available, or a Length below
     * that or above the bytes available. */
    LAPISID_MADT_TABLE_LENGTH = 2,
    LAPISID_MADT_SIGNATURE = 3,
    /* The Length bytes of the table do not sum to 0 modulo 256. */
    LAPISID_MADT_CHECKSUM = 4,
    /* A structure whose Type and Length bytes, or whose Length bytes, do not
     * fit before the end of the table, or a Length other than its type's. */
    LAPISID_MADT_STRUCTURE_LENGTH = 5,
    /* A Reserved field of a type 05h or 09h structure is not 0. */
    LAPISID_MADT_STRUCTURE_RESERVED = 6,
    /* A second Local APIC Address Override. */
    LAPISID_MADT_OVERRIDE_REPEATED = 7,
    /* A Multiprocessor Wakeup structure (type 10h). */
    LAPISID_MADT_WAKEUP_MAILBOX = 8,
    /* A type other than 00h..05h, 09h, 0Ah and 10h. */
    LAPISID_MADT_TYPE_NOT_MODELED = 9,
    /* More type 00h and 09h structures than the capacity given. */
    LAPISID_MADT_CAPACITY = 10,
    /* lapisid_madt_check: the list differs from the table's type 00h and
     * 09h structures. */
    LAPISID_MADT_PROCESSORS_MISMATCH = 11
} lapisid_madt_reason;

typedef struct {
    lapisid_madt_reason reason;
    /* The offset in the table of the structure the failure names, or
     * LAPISID_MADT_OFFSET_NONE. */
    uint32_t offset;
} lapisid_madt_report;

typedef struct {
    /* LocalApicAddress, or the address of the Local APIC Address Override
     * structure when the table has one. */
    uint64_t local_apic_address;
    /* processors[0 .. processor_count) hold the type 00h and 09h
     * structures, in table order. */
    uint32_t processor_count;
} lapisid_madt_result;

/*
 * Reads the MADT in table[0 .. available). The table is Length bytes long;
 * bytes after it are not read. processors has room for capacity structures.
 *
 * Order of evaluation:
 * 1. Arguments (INVALID_ARGUMENT): table, processors or result is NULL;
 *    capacity is 0 or above LAPISID_MADT_PROCESSOR_MAX; or the capacity
 *    entries of processors, *result and table[0 .. available) are not
 *    pairwise disjoint.
 * 2. Table (AUDIT_REQUIRED, no offset): fewer than LAPISID_MADT_HEADER_SIZE
 *    bytes available (TABLE_LENGTH); Signature is not "APIC" (SIGNATURE);
 *    Length below LAPISID_MADT_HEADER_SIZE or above available
 *    (TABLE_LENGTH); the Length bytes do not sum to 0 modulo 256
 *    (CHECKSUM).
 * 3. Structures, in table order, from LAPISID_MADT_HEADER_SIZE until
 *    Length, each named by its offset:
 *    a. Fewer than two bytes left, or a Length below 2 or past the end of
 *       the table (STRUCTURE_LENGTH, AUDIT_REQUIRED).
 *    b. Type 10h (WAKEUP_MAILBOX, UNSUPPORTED): the platform has a way to
 *       start processors that LapisID does not mediate.
 *    c. Any type but 00h..05h, 09h and 0Ah (TYPE_NOT_MODELED,
 *       AUDIT_REQUIRED). This covers the types of other processor and
 *       interrupt controller models, the reserved types and the OEM types,
 *       which OSPM ignores but whose meaning LapisID cannot know.
 *    d. A Length other than the type's (STRUCTURE_LENGTH, AUDIT_REQUIRED).
 *       Larger structures are refused too, though a later revision might
 *       append fields: their meaning is not known.
 *    e. Type 05h or 09h with a Reserved byte set (STRUCTURE_RESERVED,
 *       AUDIT_REQUIRED); type 05h after an earlier one, which would leave
 *       the address ambiguous (OVERRIDE_REPEATED, AUDIT_REQUIRED).
 *    f. Type 00h or 09h after capacity of them (CAPACITY, UNSUPPORTED).
 *
 * The first failing check decides the status and the report. OK writes
 * processors[0 .. processor_count), in table order, and *result; no other
 * entry of processors is written. Any other return writes neither. Flags
 * and IDs are copied as they are: lapisid_svm_firmware_lp_match judges
 * them. report may be NULL. When report is not NULL, it is written on
 * every return, except when it overlaps table[0 .. available), the
 * capacity entries of processors (counted in whole entries, even past the
 * bounds above) or *result: that call returns INVALID_ARGUMENT and writes
 * nothing.
 *
 * OK says only that the table is a well-formed MADT of the structures
 * LapisID models. It does not say that the table is the one the firmware
 * gives the OS, nor that the OS will see the same bytes later: the platform
 * layer reads the MADT that the XSDT names, and that table must not change
 * before the hand-off to Windows (docs/18 §10.5). lapisid_vmcb_check_launch
 * binds the list it gives to the MADT of the ACPI snapshot
 * (lapisid_acpi_snapshot_check, then lapisid_madt_check below; docs/18
 * section 21).
 */
lapisid_status lapisid_madt_parse(const uint8_t *table, size_t available,
    lapisid_madt_processor *processors, uint32_t capacity,
    lapisid_madt_result *result, lapisid_madt_report *report);

/*
 * Checks, without a buffer of LAPISID_MADT_PROCESSOR_MAX entries, that
 * processors[0 .. processor_count) is exactly the list lapisid_madt_parse
 * copies from table[0 .. available) with capacity
 * LAPISID_MADT_PROCESSOR_MAX. Order of evaluation, the first failing check
 * deciding the status and the report:
 * 1. Arguments (INVALID_ARGUMENT, no offset): table or processors is NULL,
 *    or processor_count is above LAPISID_MADT_PROCESSOR_MAX.
 * 2. and 3. Steps 2 and 3 of lapisid_madt_parse with capacity
 *    LAPISID_MADT_PROCESSOR_MAX, with their statuses and reports.
 * 4. The k-th type 00h or 09h structure, in table order, equals
 *    processors[k] in type, ID and flags, read as lapisid_madt_parse copies
 *    them (PROCESSORS_MISMATCH, AUDIT_REQUIRED, at the offset of the first
 *    structure that differs or that has no entry left), and the table has
 *    processor_count of them (PROCESSORS_MISMATCH with
 *    LAPISID_MADT_OFFSET_NONE when it has fewer).
 * report may be NULL. When it is not, it is written on every return, except
 * when it overlaps table[0 .. available) or the processor_count entries of
 * processors (counted in whole entries, even past the bound above): that
 * call returns INVALID_ARGUMENT and writes nothing. Nothing else is
 * written.
 */
lapisid_status lapisid_madt_check(const uint8_t *table, size_t available,
    const lapisid_madt_processor *processors, uint32_t processor_count,
    lapisid_madt_report *report);

#endif
