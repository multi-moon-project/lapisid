#include "firmware_lp_match.h"

/* Whether [address, address + size), size above 0, overlaps the count
 * entries of entry_size bytes at array. Counted in whole entries, so no
 * count, however large, is multiplied into a size that could wrap. */
static int overlaps_entries(uintptr_t address, size_t size, const void *array,
                            size_t entry_size, uint32_t count)
{
    const uintptr_t base = (uintptr_t)array;
    if (array == (const void *)0 || count == 0)
        return 0;
    if (address >= base)
        return (address - base) / entry_size < count;
    return base - address < size;
}

static lapisid_status match_result(lapisid_firmware_lp_report *report,
    lapisid_firmware_lp_reason reason, uint32_t logical_processor_index,
    uint32_t firmware_index, lapisid_status status)
{
    if (report != (lapisid_firmware_lp_report *)0) {
        report->reason = reason;
        report->logical_processor_index = logical_processor_index;
        report->firmware_index = firmware_index;
    }
    return status;
}

/* The first of captures[0 .. count) that reports x2apic_id, or count. */
static uint32_t capture_with_id(const lapisid_svm_lp_capture *captures,
                                uint32_t count, uint32_t x2apic_id)
{
    uint32_t i;
    for (i = 0; i < count; ++i) {
        if (captures[i].x2apic_id == x2apic_id)
            break;
    }
    return i;
}

/* Whether an enabled structure among madt_processors[0 .. count) names
 * apic_id. */
static int madt_enables(const lapisid_madt_processor *madt_processors,
                        uint32_t count, uint32_t apic_id)
{
    uint32_t k;
    for (k = 0; k < count; ++k) {
        if ((madt_processors[k].flags & LAPISID_MADT_FLAG_ENABLED) != 0 &&
            madt_processors[k].apic_id == apic_id)
            return 1;
    }
    return 0;
}

/* Step 3 of the order in firmware_lp_match.h. */
static lapisid_status match_mp_services(
    const lapisid_svm_lp_capture *captures, uint32_t logical_processor_count,
    const lapisid_firmware_processor *processors, uint32_t processor_count,
    lapisid_firmware_lp_report *report)
{
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    const uint32_t bsp_flags = LAPISID_MP_STATUS_BSP | LAPISID_MP_STATUS_ENABLED;
    uint32_t bsp = none;
    uint32_t i;
    /* a. Every entry's StatusFlag, before the count: a disabled processor
     * has no capture, since the MP services run no code on it. */
    for (i = 0; i < processor_count; ++i) {
        const uint32_t status_flag = processors[i].status_flag;
        if ((status_flag & ~LAPISID_MP_STATUS_DEFINED) != 0 ||
            (status_flag & bsp_flags) == LAPISID_MP_STATUS_BSP)
            return match_result(report, LAPISID_FIRMWARE_LP_MP_STATUS_INVALID,
                                none, i, LAPISID_STATUS_AUDIT_REQUIRED);
        if ((status_flag & LAPISID_MP_STATUS_ENABLED) == 0)
            return match_result(report, LAPISID_FIRMWARE_LP_MP_DISABLED, none,
                                i, LAPISID_STATUS_UNSUPPORTED);
        if ((status_flag & LAPISID_MP_STATUS_HEALTHY) == 0)
            return match_result(report, LAPISID_FIRMWARE_LP_MP_UNHEALTHY, none,
                                i, LAPISID_STATUS_UNSUPPORTED);
    }
    /* b. */
    if (processor_count != logical_processor_count)
        return match_result(report, LAPISID_FIRMWARE_LP_MP_COUNT, none, none,
                            LAPISID_STATUS_AUDIT_REQUIRED);
    /* c. and d. */
    for (i = 0; i < processor_count; ++i) {
        const lapisid_firmware_processor *processor = &processors[i];
        if (processor->processor_id != (uint64_t)captures[i].x2apic_id)
            return match_result(report, LAPISID_FIRMWARE_LP_MP_ID_MISMATCH, i,
                                i, LAPISID_STATUS_AUDIT_REQUIRED);
        if ((processor->status_flag & LAPISID_MP_STATUS_BSP) != 0) {
            if (bsp != none)
                return match_result(report, LAPISID_FIRMWARE_LP_MP_BSP, i, i,
                                    LAPISID_STATUS_AUDIT_REQUIRED);
            bsp = i;
        }
    }
    if (bsp == none)
        return match_result(report, LAPISID_FIRMWARE_LP_MP_BSP, none, none,
                            LAPISID_STATUS_AUDIT_REQUIRED);
    return LAPISID_STATUS_OK;
}

/* Step 4: the gate's package of an LP is its x2APIC ID above the low
 * ApicIdSize bits (APM Vol. 3 E.5.2), taken from LP 0 as the gate does. */
static lapisid_status match_packages(const lapisid_svm_lp_capture *captures,
    const lapisid_firmware_processor *processors, uint32_t count,
    lapisid_firmware_lp_report *report)
{
    const uint32_t apic_id_size = (captures[0].address_leaf.ecx >> 12) & 0xfu;
    uint32_t i;
    uint32_t j;
    for (j = 1; j < count; ++j) {
        for (i = 0; i < j; ++i) {
            const int same_gate_package =
                captures[i].x2apic_id >> apic_id_size ==
                captures[j].x2apic_id >> apic_id_size;
            const int same_firmware_package =
                processors[i].package == processors[j].package;
            if (same_gate_package != same_firmware_package)
                return match_result(report,
                                    LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH, j, j,
                                    LAPISID_STATUS_AUDIT_REQUIRED);
        }
    }
    return LAPISID_STATUS_OK;
}

/* Step 5. */
static lapisid_status match_madt(const lapisid_svm_lp_capture *captures,
    uint32_t logical_processor_count,
    const lapisid_madt_processor *madt_processors,
    uint32_t madt_processor_count, lapisid_firmware_lp_report *report)
{
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    uint32_t i;
    uint32_t k;
    for (k = 0; k < madt_processor_count; ++k) {
        const lapisid_madt_processor *structure = &madt_processors[k];
        const int known_type =
            (structure->type == LAPISID_MADT_TYPE_LOCAL_APIC &&
             structure->apic_id <= 0xffu) ||
            structure->type == LAPISID_MADT_TYPE_LOCAL_X2APIC;
        if (!known_type ||
            (structure->flags & ~LAPISID_MADT_FLAGS_DEFINED) != 0)
            return match_result(report, LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID,
                                none, k, LAPISID_STATUS_AUDIT_REQUIRED);
        if ((structure->flags & LAPISID_MADT_FLAG_ENABLED) == 0) {
            if ((structure->flags & LAPISID_MADT_FLAG_ONLINE_CAPABLE) != 0)
                return match_result(report,
                                    LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE,
                                    none, k, LAPISID_STATUS_UNSUPPORTED);
            continue;
        }
        i = capture_with_id(captures, logical_processor_count,
                            structure->apic_id);
        if (i == logical_processor_count)
            return match_result(report, LAPISID_FIRMWARE_LP_MADT_UNKNOWN, none,
                                k, LAPISID_STATUS_AUDIT_REQUIRED);
        if (madt_enables(madt_processors, k, structure->apic_id))
            return match_result(report, LAPISID_FIRMWARE_LP_MADT_REPEATED, i, k,
                                LAPISID_STATUS_AUDIT_REQUIRED);
    }
    for (i = 0; i < logical_processor_count; ++i) {
        if (!madt_enables(madt_processors, madt_processor_count,
                          captures[i].x2apic_id))
            return match_result(report, LAPISID_FIRMWARE_LP_MADT_MISSING, i,
                                none, LAPISID_STATUS_AUDIT_REQUIRED);
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_firmware_lp_match(
    const lapisid_svm_lp_capture *captures, uint32_t logical_processor_count,
    const lapisid_firmware_processor *processors, uint32_t processor_count,
    const lapisid_madt_processor *madt_processors,
    uint32_t madt_processor_count, lapisid_firmware_lp_report *report)
{
    const uint32_t none = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_status status;
    uint32_t j;

    if (report != (lapisid_firmware_lp_report *)0 &&
        (overlaps_entries((uintptr_t)report, sizeof(*report), captures,
                          sizeof(*captures), logical_processor_count) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), processors,
                          sizeof(*processors), processor_count) ||
         overlaps_entries((uintptr_t)report, sizeof(*report), madt_processors,
                          sizeof(*madt_processors), madt_processor_count)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (captures == (const lapisid_svm_lp_capture *)0 ||
        processors == (const lapisid_firmware_processor *)0 ||
        madt_processors == (const lapisid_madt_processor *)0 ||
        logical_processor_count == 0 ||
        logical_processor_count > LAPISID_LP_MAX_COUNT ||
        processor_count > LAPISID_LP_MAX_COUNT ||
        madt_processor_count > LAPISID_MADT_PROCESSOR_MAX)
        return match_result(report, LAPISID_FIRMWARE_LP_INVALID_ARGUMENT, none,
                            none, LAPISID_STATUS_INVALID_ARGUMENT);

    for (j = 1; j < logical_processor_count; ++j) {
        if (capture_with_id(captures, j, captures[j].x2apic_id) != j)
            return match_result(report, LAPISID_FIRMWARE_LP_CAPTURE_REPEATED, j,
                                none, LAPISID_STATUS_AUDIT_REQUIRED);
    }
    status = match_mp_services(captures, logical_processor_count, processors,
                               processor_count, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    status = match_packages(captures, processors, logical_processor_count,
                            report);
    if (status != LAPISID_STATUS_OK)
        return status;
    status = match_madt(captures, logical_processor_count, madt_processors,
                        madt_processor_count, report);
    if (status != LAPISID_STATUS_OK)
        return status;
    return match_result(report, LAPISID_FIRMWARE_LP_OK, none, none,
                        LAPISID_STATUS_OK);
}
