#include "memory_zones.h"

/* Register fields; memory_zones.h gives the APM figures. */
#define TOP_MEM_ADDRESS UINT64_C(0x000fffffff800000) /* 51:23, Figure 7-18 */
#define FOUR_GIGABYTES UINT64_C(0x100000000)

/* Overflow-free test for two non-empty byte ranges, sizes in bytes. */
static int bytes_overlap(const void *a, uint64_t a_size, const void *b,
                         uint64_t b_size)
{
    const uint64_t x = (uint64_t)(uintptr_t)a;
    const uint64_t y = (uint64_t)(uintptr_t)b;
    if (a_size == 0 || b_size == 0)
        return 0;
    if (x >= y)
        return x - y < b_size;
    return y - x < a_size;
}

/* Whether report overlaps a non-NULL input: this check runs before the NULL
 * checks, so that a NULL input is reported, not mistaken for a range at 0. */
static int report_overlaps(const lapisid_memory_zones_report *report,
                           const void *input, uint64_t input_size)
{
    return input != (const void *)0 &&
        bytes_overlap(report, sizeof(*report), input, input_size);
}

static lapisid_status finish(lapisid_memory_zones_report *report,
                             lapisid_memory_zones_reason reason, uint32_t lp,
                             lapisid_status status)
{
    if (report != (lapisid_memory_zones_report *)0) {
        report->reason = reason;
        report->logical_processor_index = lp;
    }
    return status;
}

/* One LP's zone ends, steps 4a to 4d of lapisid_memory_zones_build; on OK
 * they are in *low_end and *high_end. limit is 2^physical width. */
static lapisid_memory_zones_reason lp_zones(
    uint64_t syscfg, const lapisid_mtrr_lp_capture *capture, uint64_t limit,
    uint64_t *low_end, uint64_t *high_end)
{
    const uint64_t top_mem = capture->top_mem & TOP_MEM_ADDRESS;
    uint64_t top_mem2 = FOUR_GIGABYTES;
    uint32_t n;
    if ((syscfg & LAPISID_SYSCFG_MTRR_VAR_DRAM_EN) == 0)
        return LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED;
    if (top_mem > FOUR_GIGABYTES || top_mem > limit)
        return LAPISID_MEMORY_ZONES_TOP_MEM_INVALID;
    if ((syscfg & LAPISID_SYSCFG_MTRR_TOM2_EN) != 0) {
        top_mem2 = capture->top_mem2 & TOP_MEM_ADDRESS;
        if (top_mem2 < FOUR_GIGABYTES || top_mem2 > limit)
            return LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID;
    }
    for (n = 0; n < LAPISID_IORR_COUNT; ++n) {
        if ((capture->iorr_mask[n] & LAPISID_IORR_MASK_VALID) != 0)
            return LAPISID_MEMORY_ZONES_IORR_ENABLED;
    }
    *low_end = top_mem;
    *high_end = top_mem2;
    return LAPISID_MEMORY_ZONES_OK;
}

lapisid_status lapisid_memory_zones_build(
    const lapisid_svm_capability *capability,
    const lapisid_svm_lp_capture *svm_captures,
    const lapisid_mtrr_lp_capture *captures,
    uint32_t logical_processor_count, lapisid_memory_zones *zones,
    lapisid_memory_zones_report *report)
{
    static const lapisid_memory_zones empty_zones;
    lapisid_memory_zones candidate = empty_zones;
    const uint64_t svm_bytes =
        (uint64_t)logical_processor_count * sizeof(*svm_captures);
    const uint64_t capture_bytes =
        (uint64_t)logical_processor_count * sizeof(*captures);
    uint64_t limit;
    uint32_t i;
    if (report != (lapisid_memory_zones_report *)0 &&
        (report_overlaps(report, capability, sizeof(*capability)) ||
         report_overlaps(report, svm_captures, svm_bytes) ||
         report_overlaps(report, captures, capture_bytes) ||
         report_overlaps(report, zones, sizeof(*zones))))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (capability == (const lapisid_svm_capability *)0 ||
        svm_captures == (const lapisid_svm_lp_capture *)0 ||
        captures == (const lapisid_mtrr_lp_capture *)0 ||
        zones == (lapisid_memory_zones *)0)
        return finish(report, LAPISID_MEMORY_ZONES_INVALID_ARGUMENT,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_INVALID_ARGUMENT);
    if (lapisid_svm_capability_check(capability) != LAPISID_STATUS_OK)
        return finish(report, LAPISID_MEMORY_ZONES_CAPABILITY_INVALID,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_UNSUPPORTED);
    if (logical_processor_count != capability->logical_processor_count ||
        bytes_overlap(zones, sizeof(*zones), capability, sizeof(*capability)) ||
        bytes_overlap(zones, sizeof(*zones), svm_captures, svm_bytes) ||
        bytes_overlap(zones, sizeof(*zones), captures, capture_bytes))
        return finish(report, LAPISID_MEMORY_ZONES_INVALID_ARGUMENT,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_INVALID_ARGUMENT);
    limit = UINT64_C(1) << capability->physical_address_bits;
    for (i = 0; i < logical_processor_count; ++i) {
        uint64_t low_end = 0;
        uint64_t high_end = 0;
        const lapisid_memory_zones_reason reason =
            lp_zones(svm_captures[i].syscfg, &captures[i], limit, &low_end,
                     &high_end);
        if (reason != LAPISID_MEMORY_ZONES_OK)
            return finish(report, reason, i, LAPISID_STATUS_AUDIT_REQUIRED);
        if (i == 0) {
            candidate.dram_low_end = low_end;
            candidate.dram_high_end = high_end;
        } else if (low_end != candidate.dram_low_end ||
                   high_end != candidate.dram_high_end) {
            return finish(report, LAPISID_MEMORY_ZONES_NOT_UNIFORM, i,
                          LAPISID_STATUS_AUDIT_REQUIRED);
        }
    }
    candidate.physical_address_bits = capability->physical_address_bits;
    candidate.logical_processor_count = logical_processor_count;
    candidate.built = 1;
    *zones = candidate;
    return finish(report, LAPISID_MEMORY_ZONES_OK, LAPISID_LP_INDEX_UNKNOWN,
                  LAPISID_STATUS_OK);
}

lapisid_status lapisid_memory_zones_check(const lapisid_memory_zones *zones)
{
    uint64_t limit;
    if (zones == (const lapisid_memory_zones *)0 || zones->built != 1u ||
        zones->reserved != 0 || zones->physical_address_bits == 0 ||
        zones->physical_address_bits > LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        zones->logical_processor_count == 0 ||
        zones->logical_processor_count > LAPISID_LP_MAX_COUNT)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    limit = UINT64_C(1) << zones->physical_address_bits;
    if ((zones->dram_low_end & ~TOP_MEM_ADDRESS) != 0 ||
        zones->dram_low_end > FOUR_GIGABYTES || zones->dram_low_end > limit ||
        (zones->dram_high_end & ~TOP_MEM_ADDRESS) != 0 ||
        zones->dram_high_end < FOUR_GIGABYTES ||
        (zones->dram_high_end > FOUR_GIGABYTES &&
         zones->dram_high_end > limit))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return LAPISID_STATUS_OK;
}

/* Segments in address order: [0, dram_low_end) DRAM, [dram_low_end,
 * min(4 GBytes, limit)) MMIO, then, only when limit is above 4 GBytes,
 * [4 GBytes, dram_high_end) DRAM and [dram_high_end, limit) MMIO. An empty
 * segment joins its neighbours, which are of one zone, into one segment.
 * No step tests limit against 4 GBytes: address is below limit, and while
 * limit is at most 4 GBytes lapisid_memory_zones_check leaves dram_high_end
 * only 4 GBytes, so the MMIO segment below 4 GBytes then ends at limit, and
 * dram_low_end reaches 4 GBytes only when limit does. */
lapisid_status lapisid_memory_zone_at(const lapisid_memory_zones *zones,
                                      uint64_t address, uint32_t *zone,
                                      uint64_t *segment_end)
{
    uint64_t limit;
    if (lapisid_memory_zones_check(zones) != LAPISID_STATUS_OK ||
        zone == (uint32_t *)0 || segment_end == (uint64_t *)0 ||
        address >= (UINT64_C(1) << zones->physical_address_bits) ||
        bytes_overlap(zone, sizeof(*zone), zones, sizeof(*zones)) ||
        bytes_overlap(segment_end, sizeof(*segment_end), zones,
                      sizeof(*zones)) ||
        bytes_overlap(zone, sizeof(*zone), segment_end, sizeof(*segment_end)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    limit = UINT64_C(1) << zones->physical_address_bits;
    if (address < zones->dram_low_end) {
        *zone = LAPISID_MEMORY_ZONE_DRAM;
        *segment_end = zones->dram_low_end == FOUR_GIGABYTES ?
            zones->dram_high_end : zones->dram_low_end;
    } else if (address < FOUR_GIGABYTES) {
        *zone = LAPISID_MEMORY_ZONE_MMIO;
        *segment_end = zones->dram_high_end == FOUR_GIGABYTES ?
            limit : FOUR_GIGABYTES;
    } else if (address < zones->dram_high_end) {
        *zone = LAPISID_MEMORY_ZONE_DRAM;
        *segment_end = zones->dram_high_end;
    } else {
        *zone = LAPISID_MEMORY_ZONE_MMIO;
        *segment_end = limit;
    }
    return LAPISID_STATUS_OK;
}
