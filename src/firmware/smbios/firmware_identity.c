#include "firmware_identity.h"

/* The 32-bit entry point, DSP0134 Table 1. */
#define EPS_LENGTH 0x05u
#define EPS_REVISION 0x0au
#define EPS_INTERMEDIATE 0x10u
#define EPS_INTERMEDIATE_SIZE 0x0fu
#define EPS_TABLE_LENGTH 0x16u
#define EPS_TABLE_ADDRESS 0x18u
/* Type 127, DSP0134 section 7.49 (Table 141). */
#define TYPE_END_OF_TABLE 127u
#define TYPE0_FIELD_COUNT 3u

static const uint8_t anchor[4] = {0x5f, 0x53, 0x4d, 0x5f}; /* "_SM_" */
static const uint8_t intermediate_anchor[5] = {
    0x5f, 0x44, 0x4d, 0x49, 0x5f /* "_DMI_" */
};
/* Vendor, BIOS Version and BIOS Release Date (DSP0134 Table 6), in digest
 * order. */
static const uint8_t type0_fields[TYPE0_FIELD_COUNT] = {0x04, 0x05, 0x08};
/* docs/16 section 1: the domain and its NUL, 28 bytes. */
static const uint8_t domain[] = "LAPISID-FIRMWARE-SMBIOS0-V1";

/* Whether [address, address + size), size above 0, overlaps the count
 * entries of entry_size bytes at array. Counted in whole entries, so no
 * count, however large, is multiplied into a size that could wrap
 * (acpi_tables.c, platform_record.c). */
static int overlaps_entries(uintptr_t address, size_t size, const void *array,
                            size_t entry_size, size_t count)
{
    const uintptr_t base = (uintptr_t)array;
    if (array == (const void *)0 || count == 0)
        return 0;
    if (address >= base)
        return (address - base) / entry_size < count;
    return base - address < size;
}

/* Whether [address, address + size) overlaps an input, whose pointers may
 * be NULL: *snapshot, the table_length bytes of its table and the 32 bytes
 * of expected. */
static int overlaps_input(uintptr_t address, size_t size,
                          const lapisid_smbios_snapshot *snapshot,
                          const uint8_t *expected)
{
    if (overlaps_entries(address, size, snapshot, sizeof(*snapshot), 1u) ||
        overlaps_entries(address, size, expected, 1u,
                         LAPISID_SHA256_DIGEST_SIZE))
        return 1;
    return snapshot != (const lapisid_smbios_snapshot *)0 &&
        overlaps_entries(address, size, snapshot->table, 1u,
                         snapshot->table_length);
}

static lapisid_status identity_result(lapisid_firmware_identity_report *report,
    lapisid_firmware_identity_reason reason, uint32_t offset,
    lapisid_status status)
{
    if (report != (lapisid_firmware_identity_report *)0) {
        report->reason = reason;
        report->offset = offset;
    }
    return status;
}

static int same_bytes(const uint8_t *a, const uint8_t *b, uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; ++i) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

/* acpi_tables.c's: the 8-bit sum of bytes[0 .. count). */
static uint8_t sum_bytes(const uint8_t *bytes, uint32_t count)
{
    uint8_t sum = 0;
    uint32_t i;
    for (i = 0; i < count; ++i)
        sum = (uint8_t)(sum + bytes[i]);
    return sum;
}

/* Step 2 of the order in firmware_identity.h. */
static lapisid_firmware_identity_reason check_entry_point(
    const lapisid_smbios_snapshot *snapshot)
{
    const uint8_t *eps = snapshot->entry_point;
    uint64_t address;
    if (!same_bytes(eps, anchor, 4u) ||
        !same_bytes(&eps[EPS_INTERMEDIATE], intermediate_anchor, 5u))
        return LAPISID_FIRMWARE_ID_ANCHOR;
    if (eps[EPS_LENGTH] != LAPISID_SMBIOS_ENTRY_POINT_SIZE)
        return LAPISID_FIRMWARE_ID_ENTRY_LENGTH;
    if (sum_bytes(eps, LAPISID_SMBIOS_ENTRY_POINT_SIZE) != 0 ||
        sum_bytes(&eps[EPS_INTERMEDIATE], EPS_INTERMEDIATE_SIZE) != 0)
        return LAPISID_FIRMWARE_ID_ENTRY_CHECKSUM;
    if (eps[EPS_REVISION] != 0)
        return LAPISID_FIRMWARE_ID_ENTRY_REVISION;
    address = (uint64_t)eps[EPS_TABLE_ADDRESS] |
              (uint64_t)eps[EPS_TABLE_ADDRESS + 1u] << 8 |
              (uint64_t)eps[EPS_TABLE_ADDRESS + 2u] << 16 |
              (uint64_t)eps[EPS_TABLE_ADDRESS + 3u] << 24;
    if (address == 0 || address != snapshot->table_physical_address)
        return LAPISID_FIRMWARE_ID_TABLE_ADDRESS;
    if (((uint32_t)eps[EPS_TABLE_LENGTH] |
         (uint32_t)eps[EPS_TABLE_LENGTH + 1u] << 8) != snapshot->table_length)
        return LAPISID_FIRMWARE_ID_TABLE_LENGTH;
    return LAPISID_FIRMWARE_ID_OK;
}

/* The end of step 3 for a type 0 at offset, whose string set is
 * table[set .. end) and ends with the two NULs at end: the string numbers,
 * each read once, and where each named string lies, start[i] .. start[i] +
 * size[i], its NUL included, all within set .. end. The set holds no
 * string when end is set, and otherwise one string more than it has NULs
 * before end, every one ended by a NUL at or before end. */
static lapisid_firmware_identity_reason locate_type0_strings(
    const uint8_t *table, uint32_t offset, uint32_t set, uint32_t end,
    uint32_t start[TYPE0_FIELD_COUNT], uint32_t size[TYPE0_FIELD_COUNT])
{
    uint32_t number[TYPE0_FIELD_COUNT];
    uint32_t strings = 0;
    uint32_t from = set;
    uint32_t i;
    uint32_t k;
    for (i = 0; i < TYPE0_FIELD_COUNT; ++i) {
        number[i] = table[offset + type0_fields[i]];
        start[i] = set;
        size[i] = 0;
    }
    if (end != set) {
        for (k = set; k <= end; ++k) {
            if (table[k] != 0)
                continue;
            ++strings;
            for (i = 0; i < TYPE0_FIELD_COUNT; ++i) {
                if (number[i] == strings) {
                    start[i] = from;
                    size[i] = k - from + 1u;
                }
            }
            from = k + 1u;
        }
    }
    for (i = 0; i < TYPE0_FIELD_COUNT; ++i) {
        if (number[i] == 0)
            return LAPISID_FIRMWARE_ID_TYPE0_STRING_MISSING;
        if (number[i] > strings)
            return LAPISID_FIRMWARE_ID_TYPE0_STRING_NUMBER;
    }
    return LAPISID_FIRMWARE_ID_OK;
}

lapisid_status lapisid_firmware_identity_check(
    const lapisid_smbios_snapshot *snapshot,
    const uint8_t expected[LAPISID_SHA256_DIGEST_SIZE],
    lapisid_firmware_identity_report *report)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t none = LAPISID_FIRMWARE_ID_OFFSET_NONE;
    lapisid_sha256_context context;
    uint8_t digest[LAPISID_SHA256_DIGEST_SIZE];
    uint32_t start[TYPE0_FIELD_COUNT];
    uint32_t size[TYPE0_FIELD_COUNT];
    lapisid_firmware_identity_reason reason;
    const uint8_t *table;
    uint32_t length;
    uint32_t offset;
    uint32_t type0;
    uint32_t i;

    if (report != (lapisid_firmware_identity_report *)0 &&
        overlaps_input((uintptr_t)report, sizeof(*report), snapshot, expected))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (snapshot == (const lapisid_smbios_snapshot *)0 ||
        snapshot->table == (const uint8_t *)0 ||
        expected == (const uint8_t *)0)
        return identity_result(report, LAPISID_FIRMWARE_ID_INVALID_ARGUMENT,
                               none, LAPISID_STATUS_INVALID_ARGUMENT);
    for (i = 0; i < sizeof(snapshot->reserved); ++i) {
        if (snapshot->reserved[i] != 0)
            return identity_result(report,
                LAPISID_FIRMWARE_ID_INVALID_ARGUMENT, none,
                LAPISID_STATUS_INVALID_ARGUMENT);
    }
    reason = check_entry_point(snapshot);
    if (reason != LAPISID_FIRMWARE_ID_OK)
        return identity_result(report, reason, none, audit);

    /* table_length is the WORD at 16h now, so no offset below wraps. */
    table = snapshot->table;
    length = snapshot->table_length;
    type0 = none;
    offset = 0;
    while (offset < length) {
        uint32_t formatted;
        uint32_t set;
        uint32_t end;
        if (length - offset < 4u)
            return identity_result(report,
                LAPISID_FIRMWARE_ID_HEADER_TRUNCATED, offset, audit);
        formatted = table[offset + 1u];
        if (formatted < 4u || formatted > length - offset)
            return identity_result(report,
                LAPISID_FIRMWARE_ID_STRUCTURE_LENGTH, offset, audit);
        set = offset + formatted;
        /* The first two NULs in a row from the string set on. */
        end = set;
        while (end + 1u < length && (table[end] != 0 || table[end + 1u] != 0))
            ++end;
        if (end + 1u >= length)
            return identity_result(report,
                LAPISID_FIRMWARE_ID_STRINGS_UNTERMINATED, offset, audit);
        /* Only a leading NUL can be an empty string: any later one would
         * make two NULs in a row before end. */
        if (end != set && table[set] == 0)
            return identity_result(report, LAPISID_FIRMWARE_ID_STRING_EMPTY,
                                   offset, audit);
        if (table[offset] == 0) {
            if (type0 != none)
                return identity_result(report,
                    LAPISID_FIRMWARE_ID_TYPE0_REPEATED, offset, audit);
            if (formatted < LAPISID_SMBIOS_TYPE0_MIN_LENGTH)
                return identity_result(report,
                    LAPISID_FIRMWARE_ID_TYPE0_LENGTH, offset, audit);
            reason = locate_type0_strings(table, offset, set, end, start,
                                          size);
            if (reason != LAPISID_FIRMWARE_ID_OK)
                return identity_result(report, reason, offset, audit);
            type0 = offset;
        }
        if (table[offset] == TYPE_END_OF_TABLE)
            break;
        offset = end + 2u;
    }
    if (type0 == none)
        return identity_result(report, LAPISID_FIRMWARE_ID_TYPE0_MISSING,
                               none, audit);

    lapisid_sha256_init(&context);
    lapisid_sha256_update(&context, domain, sizeof(domain));
    for (i = 0; i < TYPE0_FIELD_COUNT; ++i)
        lapisid_sha256_update(&context, &table[start[i]], size[i]);
    lapisid_sha256_final(&context, digest);
    if (!same_bytes(digest, expected, LAPISID_SHA256_DIGEST_SIZE))
        return identity_result(report, LAPISID_FIRMWARE_ID_DIGEST, none,
                               audit);
    return identity_result(report, LAPISID_FIRMWARE_ID_OK, none,
                           LAPISID_STATUS_OK);
}
