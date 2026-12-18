#include "acpi_tables.h"

/* Offsets (acpi_tables.h). */
#define RSDP_REVISION 15u
#define RSDP_LENGTH 20u
#define RSDP_XSDT_ADDRESS 24u
#define RSDP_RESERVED 33u
#define TABLE_LENGTH 4u
#define XSDT_ENTRY_SIZE 8u

static const uint8_t rsdp_signature[8] = {
    0x52, 0x53, 0x44, 0x20, 0x50, 0x54, 0x52, 0x20 /* "RSD PTR " */
};
static const uint8_t xsdt_signature[4] = {0x58, 0x53, 0x44, 0x54};
static const uint8_t madt_signature[4] = {0x41, 0x50, 0x49, 0x43};
/* The two tables ACPICA checks without a checksum (utcksum.c
 * AcpiUtVerifyChecksum): the FADT names the FACS and the FPDT the S3PT;
 * the XSDT names neither. */
static const uint8_t headerless_signatures[2][4] = {
    {0x46, 0x41, 0x43, 0x53}, /* "FACS" */
    {0x53, 0x33, 0x50, 0x54}  /* "S3PT" */
};
/* The tables launch refuses (vmcb.h step 10). */
static const uint8_t tpm_signatures[2][4] = {
    {0x54, 0x50, 0x4d, 0x32}, /* "TPM2" */
    {0x54, 0x43, 0x50, 0x41}  /* "TCPA" */
};
static const uint8_t iommu_signatures[6][4] = {
    {0x49, 0x56, 0x52, 0x53}, /* "IVRS" */
    {0x44, 0x4d, 0x41, 0x52}, /* "DMAR" */
    {0x49, 0x4f, 0x52, 0x54}, /* "IORT" */
    {0x52, 0x49, 0x4d, 0x54}, /* "RIMT" */
    {0x49, 0x4f, 0x56, 0x54}, /* "IOVT" */
    {0x56, 0x49, 0x4f, 0x54}  /* "VIOT" */
};

/* The little-endian value of bytes[0 .. count), count at most 8, read byte
 * by byte, so the 4-byte aligned XSDT entries need no alignment. */
static uint64_t get_le(const uint8_t *bytes, uint32_t count)
{
    uint64_t value = 0;
    while (count != 0) {
        --count;
        value = (value << 8) | (uint64_t)bytes[count];
    }
    return value;
}

/* Whether [address, address + size), size above 0, overlaps the count
 * entries of entry_size bytes at array. Counted in whole entries, so no
 * count, however large, is multiplied into a size that could wrap
 * (madt.c). */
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

static uint8_t sum_bytes(const uint8_t *bytes, uint32_t count)
{
    uint8_t sum = 0;
    uint32_t i;
    for (i = 0; i < count; ++i)
        sum = (uint8_t)(sum + bytes[i]);
    return sum;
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

static int in_list(const uint8_t *signature, const uint8_t (*list)[4],
                   uint32_t count)
{
    uint32_t i;
    for (i = 0; i < count; ++i) {
        if (same_bytes(signature, list[i], 4u))
            return 1;
    }
    return 0;
}

/* ACPICA utascii.c AcpiUtValidNameChar for each byte: 'A'..'Z', '0'..'9'
 * and '_', and '!' only as the last byte ("because of the ASF! table"). */
static int valid_signature(const uint8_t *signature)
{
    uint32_t i;
    for (i = 0; i < 4u; ++i) {
        const uint8_t c = signature[i];
        if (!((c >= 0x41u && c <= 0x5au) || (c >= 0x30u && c <= 0x39u) ||
              c == 0x5fu || (c == 0x21u && i == 3u)))
            return 0;
    }
    return 1;
}

static lapisid_status check_result(lapisid_acpi_report *report,
    lapisid_acpi_reason reason, uint32_t table, lapisid_status status)
{
    if (report != (lapisid_acpi_report *)0) {
        report->reason = reason;
        report->table = table;
    }
    return status;
}

/* Whether [address, address + size) overlaps an input of a snapshot whose
 * pointers may be NULL: *snapshot, the RSDP, the table_count entries of
 * tables (counted in whole entries, past the bound too) and the bytes of
 * the first table_count of them, at most LAPISID_ACPI_TABLE_MAX + 1, whose
 * records are read for it. */
static int overlaps_input(uintptr_t address, size_t size,
                          const lapisid_acpi_snapshot *snapshot)
{
    uint32_t count;
    uint32_t i;
    if (overlaps_entries(address, size, snapshot, sizeof(*snapshot), 1u))
        return 1;
    if (snapshot == (const lapisid_acpi_snapshot *)0)
        return 0;
    if (overlaps_entries(address, size, snapshot->rsdp, 1u,
                         snapshot->rsdp_length))
        return 1;
    if (overlaps_entries(address, size, snapshot->tables,
                         sizeof(*snapshot->tables), snapshot->table_count))
        return 1;
    if (snapshot->tables == (const lapisid_acpi_table *)0)
        return 0;
    count = snapshot->table_count;
    if (count > LAPISID_ACPI_TABLE_MAX + 1u)
        count = LAPISID_ACPI_TABLE_MAX + 1u;
    for (i = 0; i < count; ++i) {
        if (overlaps_entries(address, size, snapshot->tables[i].bytes, 1u,
                             snapshot->tables[i].length))
            return 1;
    }
    return 0;
}

/* Step 2 of the order in acpi_tables.h. */
static lapisid_status check_rsdp(const lapisid_acpi_snapshot *snapshot,
                                 lapisid_acpi_report *report)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    const uint8_t *rsdp = snapshot->rsdp;
    uint64_t xsdt;
    if (snapshot->rsdp_length < LAPISID_ACPI_RSDP_V1_SIZE)
        return check_result(report, LAPISID_ACPI_RSDP_LENGTH, none, audit);
    if (!same_bytes(rsdp, rsdp_signature, 8u))
        return check_result(report, LAPISID_ACPI_RSDP_SIGNATURE, none, audit);
    if (sum_bytes(rsdp, LAPISID_ACPI_RSDP_V1_SIZE) != 0)
        return check_result(report, LAPISID_ACPI_RSDP_CHECKSUM, none, audit);
    if (rsdp[RSDP_REVISION] == 0)
        return check_result(report, LAPISID_ACPI_RSDP_REVISION, none,
                            LAPISID_STATUS_UNSUPPORTED);
    if (rsdp[RSDP_REVISION] != 2u)
        return check_result(report, LAPISID_ACPI_RSDP_REVISION, none, audit);
    /* rsdp_length is 36 before bytes 20..35 are read. */
    if (snapshot->rsdp_length != LAPISID_ACPI_RSDP_SIZE ||
        get_le(&rsdp[RSDP_LENGTH], 4u) != LAPISID_ACPI_RSDP_SIZE)
        return check_result(report, LAPISID_ACPI_RSDP_LENGTH, none, audit);
    if (sum_bytes(rsdp, LAPISID_ACPI_RSDP_SIZE) != 0)
        return check_result(report, LAPISID_ACPI_RSDP_CHECKSUM, none, audit);
    if (rsdp[RSDP_RESERVED] != 0 || rsdp[RSDP_RESERVED + 1u] != 0 ||
        rsdp[RSDP_RESERVED + 2u] != 0)
        return check_result(report, LAPISID_ACPI_RSDP_RESERVED, none, audit);
    xsdt = get_le(&rsdp[RSDP_XSDT_ADDRESS], 8u);
    if (xsdt == 0 || xsdt != snapshot->tables[0].physical_address)
        return check_result(report, LAPISID_ACPI_XSDT_ADDRESS, none, audit);
    return LAPISID_STATUS_OK;
}

/* The Length and checksum of a table of at least LAPISID_ACPI_HEADER_SIZE
 * bytes. */
static lapisid_acpi_reason check_header(const lapisid_acpi_table *table)
{
    if (get_le(&table->bytes[TABLE_LENGTH], 4u) != table->length)
        return LAPISID_ACPI_TABLE_LENGTH;
    if (sum_bytes(table->bytes, table->length) != 0)
        return LAPISID_ACPI_TABLE_CHECKSUM;
    return LAPISID_ACPI_OK;
}

lapisid_status lapisid_acpi_snapshot_check(
    const lapisid_acpi_snapshot *snapshot, lapisid_acpi_inventory *inventory,
    lapisid_acpi_report *report)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    const uint32_t none = LAPISID_ACPI_INDEX_NONE;
    const lapisid_acpi_table *xsdt;
    lapisid_acpi_inventory found;
    lapisid_acpi_reason reason;
    lapisid_status status;
    uint32_t entries;
    uint32_t named;
    uint32_t k;
    uint32_t j;

    if (report != (lapisid_acpi_report *)0 &&
        (overlaps_input((uintptr_t)report, sizeof(*report), snapshot) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), inventory,
                          sizeof(*inventory), 1u)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (snapshot == (const lapisid_acpi_snapshot *)0 ||
        snapshot->rsdp == (const uint8_t *)0 ||
        snapshot->tables == (const lapisid_acpi_table *)0 ||
        inventory == (lapisid_acpi_inventory *)0 ||
        snapshot->table_count == 0 ||
        snapshot->table_count > LAPISID_ACPI_TABLE_MAX + 1u ||
        overlaps_input((uintptr_t)inventory, sizeof(*inventory), snapshot))
        return check_result(report, LAPISID_ACPI_INVALID_ARGUMENT, none,
                            LAPISID_STATUS_INVALID_ARGUMENT);
    for (j = 0; j < snapshot->table_count; ++j) {
        if (snapshot->tables[j].bytes == (const uint8_t *)0 ||
            snapshot->tables[j].reserved != 0)
            return check_result(report, LAPISID_ACPI_INVALID_ARGUMENT, j,
                                LAPISID_STATUS_INVALID_ARGUMENT);
    }

    status = check_rsdp(snapshot, report);
    if (status != LAPISID_STATUS_OK)
        return status;

    xsdt = &snapshot->tables[0];
    if (xsdt->length < LAPISID_ACPI_HEADER_SIZE)
        return check_result(report, LAPISID_ACPI_TABLE_LENGTH, 0, audit);
    if (!same_bytes(xsdt->bytes, xsdt_signature, 4u))
        return check_result(report, LAPISID_ACPI_XSDT_SIGNATURE, 0, audit);
    reason = check_header(xsdt);
    if (reason != LAPISID_ACPI_OK)
        return check_result(report, reason, 0, audit);
    if (xsdt->length < LAPISID_ACPI_HEADER_SIZE + XSDT_ENTRY_SIZE ||
        (xsdt->length - LAPISID_ACPI_HEADER_SIZE) % XSDT_ENTRY_SIZE != 0)
        return check_result(report, LAPISID_ACPI_TABLE_LENGTH, 0, audit);
    entries = (xsdt->length - LAPISID_ACPI_HEADER_SIZE) / XSDT_ENTRY_SIZE;
    if (entries > LAPISID_ACPI_TABLE_MAX)
        return check_result(report, LAPISID_ACPI_CAPACITY, 0,
                            LAPISID_STATUS_UNSUPPORTED);
    named = 0;
    for (k = 0; k < entries; ++k) {
        if (get_le(&xsdt->bytes[LAPISID_ACPI_HEADER_SIZE +
                                XSDT_ENTRY_SIZE * k], 8u) != 0)
            ++named;
    }
    if (named != snapshot->table_count - 1u)
        return check_result(report, LAPISID_ACPI_TABLE_COUNT, 0, audit);

    found.madt = none;
    found.tpm = none;
    found.iommu = none;
    j = 0;
    for (k = 0; k < entries; ++k) {
        const uint64_t entry = get_le(&xsdt->bytes[LAPISID_ACPI_HEADER_SIZE +
            XSDT_ENTRY_SIZE * k], 8u);
        const lapisid_acpi_table *table;
        if (entry == 0)
            continue;
        ++j;
        table = &snapshot->tables[j];
        if (entry != table->physical_address)
            return check_result(report, LAPISID_ACPI_ENTRY_ADDRESS, j, audit);
        if (table->length < LAPISID_ACPI_HEADER_SIZE)
            return check_result(report, LAPISID_ACPI_TABLE_LENGTH, j, audit);
        /* Before the checksum, so that the refusal does not depend on
         * what the bytes of a table without one sum to. */
        if (in_list(table->bytes, headerless_signatures, 2u))
            return check_result(report, LAPISID_ACPI_TABLE_SIGNATURE, j,
                                audit);
        reason = check_header(table);
        if (reason != LAPISID_ACPI_OK)
            return check_result(report, reason, j, audit);
        if (!valid_signature(table->bytes))
            return check_result(report, LAPISID_ACPI_TABLE_SIGNATURE, j,
                                audit);
        if (same_bytes(table->bytes, madt_signature, 4u)) {
            if (found.madt != none)
                return check_result(report, LAPISID_ACPI_MADT_REPEATED, j,
                                    audit);
            found.madt = j;
        }
        if (found.tpm == none && in_list(table->bytes, tpm_signatures, 2u))
            found.tpm = j;
        if (found.iommu == none &&
            in_list(table->bytes, iommu_signatures, 6u))
            found.iommu = j;
    }
    if (found.madt == none)
        return check_result(report, LAPISID_ACPI_MADT_MISSING, none, audit);
    *inventory = found;
    return check_result(report, LAPISID_ACPI_OK, none, LAPISID_STATUS_OK);
}
