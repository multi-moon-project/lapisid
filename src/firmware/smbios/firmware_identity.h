#ifndef LAPISID_FIRMWARE_SMBIOS_FIRMWARE_IDENTITY_H
#define LAPISID_FIRMWARE_SMBIOS_FIRMWARE_IDENTITY_H

/* lapisid_status. */
#include "../../vmm/core/lapisid_vmm.h"
#include "../../crypto/sha256/sha256.h"

/* The firmware identity of docs/16 section 1, recomputed in C from a copy
 * of the firmware's SMBIOS table (docs/18 section 27): firmware_sha256 =
 * SHA-256 over "LAPISID-FIRMWARE-SMBIOS0-V1" and its NUL, then the Vendor
 * (04h), BIOS Version (05h) and BIOS Release Date (08h) strings of the one
 * type 0 structure, each as stored and followed by the NUL that ends it.
 * The table must pass the rules of smbios_type0_strings in
 * tools/lapisid_lab_reference.py, which computes the same digest on Windows
 * from GetSystemFirmwareTable('RSMB'), rule for rule and in its order; that
 * function is the reference, and changing a rule on either side takes a new
 * domain (docs/16 section 1).
 *
 * Sources: DMTF DSP0134 3.8.0 sections 5.2 and 5.2.1 (Table 1, the 32-bit
 * entry point), 6.1.2, 6.1.3, 7.1 (Table 6) and 7.49; EDK2
 * edk2-stable202611 (556dcfb4) MdePkg/Include/Guid/SmBios.h and
 * MdeModulePkg/Universal/SmbiosDxe/SmbiosDxe.c.
 *
 * What the platform layer must do to fill a snapshot (not built yet; the
 * full list is docs/18 section 27.6): take the entry point from the one EFI
 * configuration table entry SMBIOS_TABLE_GUID
 * (eb9d2d31-2d88-11d3-9a16-0090273fc14d), never from SMBIOS3_TABLE_GUID and
 * never by scanning F0000h; copy its 1Fh bytes once; check the anchors,
 * the length and both checksums of that copy, and that the table it names
 * lies in one memory map descriptor of a memory type, before reading the
 * table; copy the Structure Table Length bytes at the Structure Table
 * Address once into memory LapisID owns, in the same late window as the
 * ACPI snapshot (acpi_tables.h); and change neither copy until
 * lapisid_vmcb_check_launch returns. The table also holds the type 1 UUID,
 * serial numbers, asset tags and OEM strings: no table byte, string or
 * digest computed here is logged, printed, kept or sent anywhere.
 *
 * This module only reads its arguments: it calls no firmware service,
 * locates no table and maps no memory. */

#define LAPISID_SMBIOS_ENTRY_POINT_SIZE 0x1fu
#define LAPISID_SMBIOS_TYPE0_MIN_LENGTH 0x12u
#define LAPISID_FIRMWARE_ID_OFFSET_NONE UINT32_MAX

/* entry_point holds the SMBIOS 32-bit entry point as copied (DSP0134 Table
 * 1); table[0 .. table_length) the structure table as copied from
 * table_physical_address. Every byte of reserved is 0. 56 bytes, no
 * padding: table at 0, table_physical_address at 8, table_length at 16,
 * entry_point at 20 and reserved at 51. */
typedef struct {
    const uint8_t *table;
    uint64_t table_physical_address;
    uint32_t table_length;
    uint8_t entry_point[LAPISID_SMBIOS_ENTRY_POINT_SIZE];
    uint8_t reserved[5];
} lapisid_smbios_snapshot;

typedef enum {
    LAPISID_FIRMWARE_ID_OK = 0,
    LAPISID_FIRMWARE_ID_INVALID_ARGUMENT = 1,
    LAPISID_FIRMWARE_ID_ANCHOR = 2,
    LAPISID_FIRMWARE_ID_ENTRY_LENGTH = 3,
    LAPISID_FIRMWARE_ID_ENTRY_CHECKSUM = 4,
    LAPISID_FIRMWARE_ID_ENTRY_REVISION = 5,
    LAPISID_FIRMWARE_ID_TABLE_ADDRESS = 6,
    LAPISID_FIRMWARE_ID_TABLE_LENGTH = 7,
    LAPISID_FIRMWARE_ID_HEADER_TRUNCATED = 8,
    LAPISID_FIRMWARE_ID_STRUCTURE_LENGTH = 9,
    LAPISID_FIRMWARE_ID_STRINGS_UNTERMINATED = 10,
    LAPISID_FIRMWARE_ID_STRING_EMPTY = 11,
    LAPISID_FIRMWARE_ID_TYPE0_REPEATED = 12,
    LAPISID_FIRMWARE_ID_TYPE0_LENGTH = 13,
    LAPISID_FIRMWARE_ID_TYPE0_STRING_MISSING = 14,
    LAPISID_FIRMWARE_ID_TYPE0_STRING_NUMBER = 15,
    LAPISID_FIRMWARE_ID_TYPE0_MISSING = 16,
    LAPISID_FIRMWARE_ID_DIGEST = 17
} lapisid_firmware_identity_reason;

/* offset is the table offset of the structure the failure names, or
 * LAPISID_FIRMWARE_ID_OFFSET_NONE. 8 bytes: reason at 0, offset at 4. */
typedef struct {
    lapisid_firmware_identity_reason reason;
    uint32_t offset;
} lapisid_firmware_identity_report;

/*
 * Checks the snapshot and compares its firmware digest with expected, the
 * firmware_sha256 of the signed platform record. Order of evaluation, the
 * first failing check deciding the status and the report:
 * 0. report overlaps an input: *snapshot (56 bytes), the table_length
 *    bytes of its table (counted byte by byte, so no length wraps) or the
 *    32 bytes of expected; a NULL input overlaps nothing
 *    (INVALID_ARGUMENT, and nothing is written);
 * 1. snapshot, its table or expected is NULL, then a byte of reserved is
 *    not 0 (INVALID_ARGUMENT; INVALID_ARGUMENT, no offset);
 * 2. the entry point, in this order (AUDIT_REQUIRED, no offset): "_SM_" at
 *    00h or "_DMI_" at 10h is missing (ANCHOR); the Entry Point Length at
 *    05h is not 1Fh, the value 1Eh that DSP0134 2.1 wrongly stated
 *    included (ENTRY_LENGTH); the 1Fh bytes, or the 0Fh bytes from 10h, do
 *    not sum to 0 (ENTRY_CHECKSUM); the Entry Point Revision at 0Ah is not
 *    00h, the only one defined (ENTRY_REVISION); the DWORD at 18h is 0 or,
 *    zero-extended, not table_physical_address (TABLE_ADDRESS); the WORD at
 *    16h is not table_length (TABLE_LENGTH). The other bytes are read only
 *    through the checksums. From here on table_length is at most FFFFh, so
 *    no offset below wraps;
 * 3. each structure from offset 0, in table order, while the offset is
 *    below table_length (AUDIT_REQUIRED, the structure's offset): fewer
 *    than 4 bytes left (HEADER_TRUNCATED); a Length below 4 or above the
 *    bytes left (STRUCTURE_LENGTH); no two NULs in a row from the end of
 *    its formatted area on (STRINGS_UNTERMINATED); a string set whose first
 *    byte is a NUL that does not end the set, the only way a string can be
 *    empty there (STRING_EMPTY); for type 0: a type 0 already seen
 *    (TYPE0_REPEATED), a Length below 12h (TYPE0_LENGTH), then for the
 *    string numbers at 04h, 05h and 08h in that order, 0
 *    (TYPE0_STRING_MISSING) or above the number of strings in its set
 *    (TYPE0_STRING_NUMBER). The next structure starts right after the two
 *    NULs. Type 127 ends the walk after its own checks, and the end of the
 *    table ends it too;
 * 4. no type 0 (TYPE0_MISSING, AUDIT_REQUIRED, no offset);
 * 5. the digest differs from expected in a byte (DIGEST, AUDIT_REQUIRED,
 *    no offset). The digest is taken over the three strings where step 3
 *    found them, each with its NUL: the string numbers are read once, and
 *    no byte outside the type 0's string set is hashed.
 * Steps 3 and 4 make the refusals of smbios_type0_strings, in its order,
 * so a table they refuse cannot be one the collection tool took a digest
 * from; steps 0 to 2 have no counterpart there, as Windows hands the tool
 * the table without its entry point. report may be NULL. When it is not,
 * it is written on every return but step 0's, and nothing else is written.
 *
 * OK says that the copies are one checksummed entry point of revision 00h
 * and the table it names, that the table holds exactly one type 0 before
 * any type 127, and that its three strings give expected. It does not say
 * that the copy holds the firmware's bytes, that the strings are true, that
 * the firmware is intact or current, nor that Windows will read the same
 * table (docs/18 section 27.5).
 */
lapisid_status lapisid_firmware_identity_check(
    const lapisid_smbios_snapshot *snapshot,
    const uint8_t expected[LAPISID_SHA256_DIGEST_SIZE],
    lapisid_firmware_identity_report *report);

#endif
