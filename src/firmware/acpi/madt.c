#include "madt.h"

/* Offsets in the table and its structures (madt.h). */
#define MADT_LENGTH 4u
#define MADT_LOCAL_APIC_ADDRESS 36u
#define STRUCTURE_TYPE 0u
#define STRUCTURE_LENGTH 1u

#define TYPE_IO_APIC 0x01u
#define TYPE_INTERRUPT_SOURCE_OVERRIDE 0x02u
#define TYPE_NMI_SOURCE 0x03u
#define TYPE_LOCAL_APIC_NMI 0x04u
#define TYPE_LOCAL_APIC_ADDRESS_OVERRIDE 0x05u
#define TYPE_LOCAL_X2APIC_NMI 0x0au
#define TYPE_MULTIPROCESSOR_WAKEUP 0x10u

/* The little-endian value of bytes[0 .. count), count at most 8. */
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
 * count, however large, is multiplied into a size that could wrap. */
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

static lapisid_status parse_result(lapisid_madt_report *report,
    lapisid_madt_reason reason, uint32_t offset, lapisid_status status)
{
    if (report != (lapisid_madt_report *)0) {
        report->reason = reason;
        report->offset = offset;
    }
    return status;
}

/* The Length of a type that LapisID models, or 0 for any other type. */
static uint32_t modeled_length(uint32_t type)
{
    switch (type) {
    case LAPISID_MADT_TYPE_LOCAL_APIC:
        return 8u;
    case TYPE_IO_APIC:
        return 12u;
    case TYPE_INTERRUPT_SOURCE_OVERRIDE:
        return 10u;
    case TYPE_NMI_SOURCE:
        return 8u;
    case TYPE_LOCAL_APIC_NMI:
        return 6u;
    case TYPE_LOCAL_APIC_ADDRESS_OVERRIDE:
        return 12u;
    case LAPISID_MADT_TYPE_LOCAL_X2APIC:
        return 16u;
    case TYPE_LOCAL_X2APIC_NMI:
        return 12u;
    default:
        return 0u;
    }
}

static int is_processor(uint32_t type)
{
    return type == LAPISID_MADT_TYPE_LOCAL_APIC ||
        type == LAPISID_MADT_TYPE_LOCAL_X2APIC;
}

/* Step 3 of the order in madt.h, for a table of length bytes whose header
 * passed step 2. Writes only *found and the report. */
static lapisid_status check_structures(const uint8_t *table, uint32_t length,
    uint32_t capacity, lapisid_madt_result *found,
    lapisid_madt_report *report)
{
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    uint32_t offset = LAPISID_MADT_HEADER_SIZE;
    int overridden = 0;
    found->local_apic_address = get_le(&table[MADT_LOCAL_APIC_ADDRESS], 4u);
    found->processor_count = 0;
    while (offset < length) {
        const uint8_t *structure = &table[offset];
        uint32_t type;
        uint32_t size;
        if (length - offset < 2u)
            return parse_result(report, LAPISID_MADT_STRUCTURE_LENGTH, offset,
                                audit);
        type = (uint32_t)structure[STRUCTURE_TYPE];
        size = (uint32_t)structure[STRUCTURE_LENGTH];
        if (size < 2u || size > length - offset)
            return parse_result(report, LAPISID_MADT_STRUCTURE_LENGTH, offset,
                                audit);
        if (type == TYPE_MULTIPROCESSOR_WAKEUP)
            return parse_result(report, LAPISID_MADT_WAKEUP_MAILBOX, offset,
                                LAPISID_STATUS_UNSUPPORTED);
        if (modeled_length(type) == 0)
            return parse_result(report, LAPISID_MADT_TYPE_NOT_MODELED, offset,
                                audit);
        if (size != modeled_length(type))
            return parse_result(report, LAPISID_MADT_STRUCTURE_LENGTH, offset,
                                audit);
        if ((type == TYPE_LOCAL_APIC_ADDRESS_OVERRIDE ||
             type == LAPISID_MADT_TYPE_LOCAL_X2APIC) &&
            (structure[2] != 0 || structure[3] != 0))
            return parse_result(report, LAPISID_MADT_STRUCTURE_RESERVED,
                                offset, audit);
        if (type == TYPE_LOCAL_APIC_ADDRESS_OVERRIDE) {
            if (overridden)
                return parse_result(report, LAPISID_MADT_OVERRIDE_REPEATED,
                                    offset, audit);
            overridden = 1;
            found->local_apic_address = get_le(&structure[4], 8u);
        }
        if (is_processor(type)) {
            if (found->processor_count == capacity)
                return parse_result(report, LAPISID_MADT_CAPACITY, offset,
                                    LAPISID_STATUS_UNSUPPORTED);
            ++found->processor_count;
        }
        offset += size;
    }
    return LAPISID_STATUS_OK;
}

/* Copies the processor structures of a table that passed step 3. */
static void copy_processors(const uint8_t *table, uint32_t length,
                            lapisid_madt_processor *processors)
{
    uint32_t offset = LAPISID_MADT_HEADER_SIZE;
    uint32_t k = 0;
    while (offset < length) {
        const uint8_t *structure = &table[offset];
        const uint32_t type = (uint32_t)structure[STRUCTURE_TYPE];
        if (type == LAPISID_MADT_TYPE_LOCAL_APIC) {
            processors[k].type = LAPISID_MADT_TYPE_LOCAL_APIC;
            processors[k].apic_id = (uint32_t)structure[3];
            processors[k].flags = (uint32_t)get_le(&structure[4], 4u);
            ++k;
        } else if (type == LAPISID_MADT_TYPE_LOCAL_X2APIC) {
            processors[k].type = LAPISID_MADT_TYPE_LOCAL_X2APIC;
            processors[k].apic_id = (uint32_t)get_le(&structure[4], 4u);
            processors[k].flags = (uint32_t)get_le(&structure[8], 4u);
            ++k;
        }
        offset += (uint32_t)structure[STRUCTURE_LENGTH];
    }
}

/* Step 2 of the order in madt.h: *length is the table's Length on OK. */
static lapisid_status check_table(const uint8_t *table, size_t available,
                                  uint32_t *length,
                                  lapisid_madt_report *report)
{
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    const lapisid_status audit = LAPISID_STATUS_AUDIT_REQUIRED;
    uint32_t i;
    uint8_t sum = 0;
    if (available < LAPISID_MADT_HEADER_SIZE)
        return parse_result(report, LAPISID_MADT_TABLE_LENGTH, none, audit);
    if (table[0] != 0x41 || table[1] != 0x50 || table[2] != 0x49 ||
        table[3] != 0x43) /* "APIC" */
        return parse_result(report, LAPISID_MADT_SIGNATURE, none, audit);
    *length = (uint32_t)get_le(&table[MADT_LENGTH], 4u);
    if (*length < LAPISID_MADT_HEADER_SIZE || *length > available)
        return parse_result(report, LAPISID_MADT_TABLE_LENGTH, none, audit);
    for (i = 0; i < *length; ++i)
        sum = (uint8_t)(sum + table[i]);
    if (sum != 0)
        return parse_result(report, LAPISID_MADT_CHECKSUM, none, audit);
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_madt_check(const uint8_t *table, size_t available,
    const lapisid_madt_processor *processors, uint32_t processor_count,
    lapisid_madt_report *report)
{
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    lapisid_madt_result found;
    lapisid_status status;
    uint32_t length = 0;
    uint32_t offset;
    uint32_t k = 0;

    if (report != (lapisid_madt_report *)0 &&
        (overlaps_entries((uintptr_t)report, sizeof(*report), table, 1u,
                          available) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), processors,
                          sizeof(*processors), processor_count)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (table == (const uint8_t *)0 ||
        processors == (const lapisid_madt_processor *)0 ||
        processor_count > LAPISID_MADT_PROCESSOR_MAX)
        return parse_result(report, LAPISID_MADT_INVALID_ARGUMENT, none,
                            LAPISID_STATUS_INVALID_ARGUMENT);
    status = check_table(table, available, &length, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    status = check_structures(table, length, LAPISID_MADT_PROCESSOR_MAX,
                              &found, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    /* The structures passed step 3, so each has its type's Length; the
     * fields are read as copy_processors reads them. */
    offset = LAPISID_MADT_HEADER_SIZE;
    while (offset < length) {
        const uint8_t *structure = &table[offset];
        const uint32_t type = (uint32_t)structure[STRUCTURE_TYPE];
        if (is_processor(type)) {
            const int x2apic = type == LAPISID_MADT_TYPE_LOCAL_X2APIC;
            const uint32_t id = x2apic ? (uint32_t)get_le(&structure[4], 4u) :
                (uint32_t)structure[3];
            const uint32_t flags =
                (uint32_t)get_le(&structure[x2apic ? 8u : 4u], 4u);
            if (k == processor_count || processors[k].type != type ||
                processors[k].apic_id != id || processors[k].flags != flags)
                return parse_result(report, LAPISID_MADT_PROCESSORS_MISMATCH,
                                    offset, LAPISID_STATUS_AUDIT_REQUIRED);
            ++k;
        }
        offset += (uint32_t)structure[STRUCTURE_LENGTH];
    }
    if (k != processor_count)
        return parse_result(report, LAPISID_MADT_PROCESSORS_MISMATCH, none,
                            LAPISID_STATUS_AUDIT_REQUIRED);
    return parse_result(report, LAPISID_MADT_OK, none, LAPISID_STATUS_OK);
}

lapisid_status lapisid_madt_parse(const uint8_t *table, size_t available,
    lapisid_madt_processor *processors, uint32_t capacity,
    lapisid_madt_result *result, lapisid_madt_report *report)
{
    const uint32_t none = LAPISID_MADT_OFFSET_NONE;
    lapisid_madt_result found;
    lapisid_status status;
    uint32_t length = 0;

    if (report != (lapisid_madt_report *)0 &&
        (overlaps_entries((uintptr_t)report, sizeof(*report), table, 1u,
                          available) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), processors,
                          sizeof(*processors), capacity) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), result,
                          sizeof(*result), 1u)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (table == (const uint8_t *)0 ||
        processors == (lapisid_madt_processor *)0 ||
        result == (lapisid_madt_result *)0 || capacity == 0 ||
        capacity > LAPISID_MADT_PROCESSOR_MAX ||
        overlaps_entries((uintptr_t)processors,
                         (size_t)capacity * sizeof(*processors), table, 1u,
                         available) ||
        overlaps_entries((uintptr_t)result, sizeof(*result), table, 1u,
                         available) ||
        overlaps_entries((uintptr_t)result, sizeof(*result), processors,
                         sizeof(*processors), capacity))
        return parse_result(report, LAPISID_MADT_INVALID_ARGUMENT, none,
                            LAPISID_STATUS_INVALID_ARGUMENT);

    status = check_table(table, available, &length, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    status = check_structures(table, length, capacity, &found, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    copy_processors(table, length, processors);
    *result = found;
    return parse_result(report, LAPISID_MADT_OK, none, LAPISID_STATUS_OK);
}
