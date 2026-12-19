#include "platform_record.h"

/* Whether [address, address + size), size above 0, overlaps the count
 * entries of entry_size bytes at array. Counted in whole entries, so no
 * count, however large, is multiplied into a size that could wrap
 * (acpi_tables.c, madt.c). */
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
 * be NULL: *record, then the snapshot's inputs as acpi_tables.c counts
 * them: *snapshot, the RSDP, the table_count entries of tables (in whole
 * entries, past the bound too) and the bytes of the first table_count of
 * them, at most LAPISID_ACPI_TABLE_MAX + 1, whose entries are read for
 * it. */
static int overlaps_input(uintptr_t address, size_t size,
                          const lapisid_platform_record *record,
                          const lapisid_acpi_snapshot *snapshot)
{
    uint32_t count;
    uint32_t i;
    if (overlaps_entries(address, size, record, sizeof(*record), 1u) ||
        overlaps_entries(address, size, snapshot, sizeof(*snapshot), 1u))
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

static lapisid_status record_result(lapisid_platform_record_report *report,
    lapisid_platform_record_reason reason, uint32_t table,
    lapisid_status status)
{
    if (report != (lapisid_platform_record_report *)0) {
        report->reason = reason;
        report->table = table;
    }
    return status;
}

lapisid_status lapisid_platform_record_validate(
    const lapisid_platform_record *record)
{
    uint32_t k;
    uint32_t i;
    if (record == (const lapisid_platform_record *)0 ||
        record->xsdt_signature_count == 0 ||
        record->xsdt_signature_count > LAPISID_PLATFORM_RECORD_XSDT_MAX ||
        record->x2apic_validated_lp_count > LAPISID_LP_MAX_COUNT)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (k = record->xsdt_signature_count;
         k < LAPISID_PLATFORM_RECORD_XSDT_MAX; ++k) {
        for (i = 0; i < 4u; ++i) {
            if (record->xsdt_signatures[k][i] != 0)
                return LAPISID_STATUS_INVALID_ARGUMENT;
        }
    }
    if ((record->attested_parts & ~LAPISID_PLATFORM_RECORD_PARTS_ALL) != 0 ||
        (record->attested_parts == 0) !=
            (record->x2apic_validated_lp_count == 0))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_platform_record_check_xsdt(
    const lapisid_platform_record *record,
    const lapisid_acpi_snapshot *snapshot,
    lapisid_platform_record_report *report)
{
    const uint32_t none = LAPISID_PLATFORM_RECORD_INDEX_NONE;
    lapisid_acpi_inventory inventory;
    lapisid_acpi_report acpi_report;
    lapisid_status status;
    uint32_t j;
    uint32_t i;
    if (report != (lapisid_platform_record_report *)0 &&
        overlaps_input((uintptr_t)report, sizeof(*report), record, snapshot))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (record == (const lapisid_platform_record *)0 ||
        snapshot == (const lapisid_acpi_snapshot *)0)
        return record_result(report, LAPISID_PLATFORM_RECORD_INVALID_ARGUMENT,
                             none, LAPISID_STATUS_INVALID_ARGUMENT);
    if (lapisid_platform_record_validate(record) != LAPISID_STATUS_OK)
        return record_result(report, LAPISID_PLATFORM_RECORD_MALFORMED, none,
                             LAPISID_STATUS_INVALID_ARGUMENT);
    /* The snapshot once more, on locals no input can overlap. */
    acpi_report.reason = LAPISID_ACPI_OK;
    acpi_report.table = LAPISID_ACPI_INDEX_NONE;
    status = lapisid_acpi_snapshot_check(snapshot, &inventory, &acpi_report);
    if (status != LAPISID_STATUS_OK)
        return record_result(report, LAPISID_PLATFORM_RECORD_ACPI_INVALID,
                             acpi_report.table, status);
    /* OK above means table_count is 2..LAPISID_ACPI_TABLE_MAX + 1. */
    if (snapshot->table_count - 1u != record->xsdt_signature_count)
        return record_result(report, LAPISID_PLATFORM_RECORD_XSDT_COUNT, none,
                             LAPISID_STATUS_AUDIT_REQUIRED);
    for (j = 1; j < snapshot->table_count; ++j) {
        for (i = 0; i < 4u; ++i) {
            if (snapshot->tables[j].bytes[i] !=
                record->xsdt_signatures[j - 1u][i])
                return record_result(report,
                    LAPISID_PLATFORM_RECORD_XSDT_SIGNATURE, j,
                    LAPISID_STATUS_AUDIT_REQUIRED);
        }
    }
    return record_result(report, LAPISID_PLATFORM_RECORD_OK, none,
                         LAPISID_STATUS_OK);
}
