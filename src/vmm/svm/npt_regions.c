#include "npt_regions.h"

#define PAGE_SIZE_4K UINT64_C(0x1000)
#define PAT_FIELD_COUNT 8u
#define PAT_INDEX_NONE 8u

/* Collects the regions in ascending order; counts only while out is NULL. */
typedef struct {
    lapisid_npt_region *out;
    uint64_t last_end;
    uint32_t count;
    uint8_t last_permissions;
    uint8_t last_audited;
    uint8_t last_type;
    uint8_t have_last;
    uint8_t write_combining_missing;
} region_list;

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

/* PA fields of PAT types only (Table 7-9: 00h, 01h, 04h..07h; bits 7:3 of
 * each byte reserved), PA0 = WB. */
static int host_pat_is_valid(uint64_t pat)
{
    uint32_t k;
    for (k = 0; k < PAT_FIELD_COUNT; ++k) {
        const uint64_t field = (pat >> (8u * k)) & 0xffu;
        if (field != LAPISID_MEMORY_TYPE_UC && field != LAPISID_MEMORY_TYPE_WC &&
            (field < LAPISID_MEMORY_TYPE_WT ||
             field > LAPISID_MEMORY_TYPE_UC_MINUS))
            return 0;
    }
    return (pat & 0xffu) == LAPISID_MEMORY_TYPE_WB;
}

/* The PAT index for a piece of this MTRR type: the lowest WC field for WC,
 * else 0 (WB); PAT_INDEX_NONE when WC is needed and absent. */
static uint32_t pat_index_for(uint64_t pat, uint8_t type)
{
    uint32_t k;
    if (type != LAPISID_MEMORY_TYPE_WC)
        return 0;
    for (k = 0; k < PAT_FIELD_COUNT; ++k) {
        if (((pat >> (8u * k)) & 0xffu) == LAPISID_MEMORY_TYPE_WC)
            return k;
    }
    return PAT_INDEX_NONE;
}

/* The fields npt_space.h requires of a region, shared by the sources;
 * previous_end is the end of the entry before, if any. */
static int fields_are_valid(uint64_t base, uint64_t size, uint8_t permissions,
                            uint8_t audited, const uint8_t *reserved,
                            uint32_t reserved_size, uint64_t limit,
                            int has_previous, uint64_t previous_end)
{
    const uint8_t write_execute =
        (uint8_t)(LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE);
    uint32_t k;
    if (base % PAGE_SIZE_4K != 0 || size == 0 || size % PAGE_SIZE_4K != 0 ||
        base >= limit || size > limit - base ||
        (has_previous && base < previous_end))
        return 0;
    if ((permissions & LAPISID_MEMORY_READ) == 0 ||
        (permissions & (uint8_t)~(LAPISID_MEMORY_READ | LAPISID_MEMORY_WRITE |
                                  LAPISID_MEMORY_EXECUTE)) != 0 ||
        audited > 1u ||
        ((permissions & write_execute) == write_execute && audited != 1u))
        return 0;
    for (k = 0; k < reserved_size; ++k) {
        if (reserved[k] != 0)
            return 0;
    }
    return 1;
}

/* Step 5 of npt_regions.h. Sources are page aligned, non-empty and
 * disjoint, so the only list with no byte outside the local APIC page is
 * that page alone; it would leave no region. */
static int sources_are_valid(const lapisid_npt_source_range *sources,
                             uint32_t count, uint64_t limit,
                             uint64_t local_apic_base)
{
    uint32_t i;
    if (count == 0 || count > LAPISID_NPT_MAX_REGIONS ||
        (count == 1u && sources[0].base == local_apic_base &&
         sources[0].size == PAGE_SIZE_4K))
        return 0;
    for (i = 0; i < count; ++i) {
        const lapisid_npt_source_range *source = &sources[i];
        if (!fields_are_valid(source->base, source->size, source->permissions,
                source->writable_executable_audited, source->reserved,
                (uint32_t)sizeof(source->reserved), limit, i != 0,
                i != 0 ? sources[i - 1u].base + sources[i - 1u].size : 0))
            return 0;
    }
    return 1;
}

static int regions_are_valid(const lapisid_npt_region *regions, uint32_t count,
                             uint64_t limit)
{
    uint32_t i;
    if (count == 0 || count > LAPISID_NPT_MAX_REGIONS)
        return 0;
    for (i = 0; i < count; ++i) {
        const lapisid_npt_region *region = &regions[i];
        if (region->pat_index > 7u ||
            !fields_are_valid(region->base, region->size, region->permissions,
                region->writable_executable_audited, region->reserved,
                (uint32_t)sizeof(region->reserved), limit, i != 0,
                i != 0 ? regions[i - 1u].base + regions[i - 1u].size : 0))
            return 0;
    }
    return 1;
}

/* Index of the map's run holding address, which is below 2^width. */
static uint32_t run_index(const lapisid_mtrr_map *map, uint64_t address)
{
    uint32_t low = 0;
    uint32_t high = map->run_count;
    while (high - low > 1u) {
        const uint32_t middle = low + (high - low) / 2u;
        if (map->runs[middle].start <= address)
            low = middle;
        else
            high = middle;
    }
    return low;
}

static uint64_t run_end(const lapisid_mtrr_map *map, uint32_t index)
{
    return index + 1u < map->run_count ? map->runs[index + 1u].start :
        (UINT64_C(1) << map->physical_address_bits);
}

/* Steps 1 to 4 of npt_regions.h; on OK the mapping limit is in *limit. */
static lapisid_status check_common(const lapisid_svm_capability *capability,
                                   const lapisid_mtrr_map *map,
                                   uint64_t host_pat, uint64_t *limit)
{
    if (lapisid_svm_capability_check(capability) != LAPISID_STATUS_OK)
        return LAPISID_STATUS_UNSUPPORTED;
    if (lapisid_mtrr_map_check(map) != LAPISID_STATUS_OK)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (map->physical_address_bits != capability->physical_address_bits ||
        map->logical_processor_count != capability->logical_processor_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (!host_pat_is_valid(host_pat))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    *limit = UINT64_C(1) << lapisid_npt_space_address_bits(capability);
    return LAPISID_STATUS_OK;
}

static void add_piece(region_list *list, uint64_t base, uint64_t end,
                      const lapisid_npt_source_range *source, uint8_t type,
                      uint64_t host_pat)
{
    const uint32_t pat_index = pat_index_for(host_pat, type);
    lapisid_npt_region *region;
    if (list->have_last && list->last_end == base &&
        list->last_permissions == source->permissions &&
        list->last_audited == source->writable_executable_audited &&
        list->last_type == type) {
        if (list->out != (lapisid_npt_region *)0)
            list->out[list->count - 1u].size += end - base;
        list->last_end = end;
        return;
    }
    if (pat_index == PAT_INDEX_NONE)
        list->write_combining_missing = 1;
    if (list->out != (lapisid_npt_region *)0) {
        static const lapisid_npt_region empty_region;
        region = &list->out[list->count];
        *region = empty_region;
        region->base = base;
        region->size = end - base;
        region->permissions = source->permissions;
        region->pat_index = (uint8_t)pat_index;
        region->writable_executable_audited =
            source->writable_executable_audited;
    }
    ++list->count;
    list->have_last = 1;
    list->last_end = end;
    list->last_permissions = source->permissions;
    list->last_audited = source->writable_executable_audited;
    list->last_type = type;
}

/* [base, end) cut where the MTRR type changes. */
static void add_pieces(region_list *list, const lapisid_mtrr_map *map,
                       uint64_t base, uint64_t end,
                       const lapisid_npt_source_range *source,
                       uint64_t host_pat)
{
    while (base < end) {
        const uint32_t index = run_index(map, base);
        uint64_t piece_end = run_end(map, index);
        if (piece_end > end)
            piece_end = end;
        add_piece(list, base, piece_end, source, map->runs[index].type,
                  host_pat);
        base = piece_end;
    }
}

static void form_regions(region_list *list, const lapisid_mtrr_map *map,
                         uint64_t host_pat,
                         const lapisid_npt_source_range *sources,
                         uint32_t source_count)
{
    const uint64_t apic = map->local_apic_base;
    uint32_t i;
    for (i = 0; i < source_count; ++i) {
        const lapisid_npt_source_range *source = &sources[i];
        const uint64_t end = source->base + source->size;
        if (apic >= source->base && apic < end) {
            add_pieces(list, map, source->base, apic, source, host_pat);
            add_pieces(list, map, apic + PAGE_SIZE_4K, end, source, host_pat);
        } else {
            add_pieces(list, map, source->base, end, source, host_pat);
        }
    }
}

lapisid_status lapisid_npt_regions_build(
    const lapisid_svm_capability *capability, const lapisid_mtrr_map *map,
    uint64_t host_pat, const lapisid_npt_source_range *sources,
    uint32_t source_count, lapisid_npt_region *regions,
    uint32_t region_capacity, uint32_t *region_count)
{
    static const region_list empty_list;
    region_list list = empty_list;
    lapisid_status status;
    uint64_t limit = 0;
    uint64_t regions_bytes;
    uint32_t capacity;
    if (capability == (const lapisid_svm_capability *)0 ||
        map == (const lapisid_mtrr_map *)0 ||
        sources == (const lapisid_npt_source_range *)0 ||
        regions == (lapisid_npt_region *)0 ||
        region_count == (uint32_t *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = check_common(capability, map, host_pat, &limit);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (!sources_are_valid(sources, source_count, limit, map->local_apic_base))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    regions_bytes = (uint64_t)region_capacity * sizeof(*regions);
    if (bytes_overlap(regions, regions_bytes, capability, sizeof(*capability)) ||
        bytes_overlap(regions, regions_bytes, map, sizeof(*map)) ||
        bytes_overlap(regions, regions_bytes, sources,
                      (uint64_t)source_count * sizeof(*sources)) ||
        bytes_overlap(regions, regions_bytes, region_count,
                      sizeof(*region_count)) ||
        bytes_overlap(region_count, sizeof(*region_count), capability,
                      sizeof(*capability)) ||
        bytes_overlap(region_count, sizeof(*region_count), map, sizeof(*map)) ||
        bytes_overlap(region_count, sizeof(*region_count), sources,
                      (uint64_t)source_count * sizeof(*sources)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    form_regions(&list, map, host_pat, sources, source_count);
    if (list.write_combining_missing)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    capacity = region_capacity < LAPISID_NPT_MAX_REGIONS ? region_capacity :
        LAPISID_NPT_MAX_REGIONS;
    if (list.count > capacity)
        return LAPISID_STATUS_UNSUPPORTED;
    list = empty_list;
    list.out = regions;
    form_regions(&list, map, host_pat, sources, source_count);
    *region_count = list.count;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_npt_regions_check(
    const lapisid_svm_capability *capability, const lapisid_mtrr_map *map,
    uint64_t host_pat, const lapisid_npt_region *regions,
    uint32_t region_count)
{
    lapisid_status status;
    uint64_t limit = 0;
    uint32_t i;
    if (capability == (const lapisid_svm_capability *)0 ||
        map == (const lapisid_mtrr_map *)0 ||
        regions == (const lapisid_npt_region *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = check_common(capability, map, host_pat, &limit);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (!regions_are_valid(regions, region_count, limit))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (i = 0; i < region_count; ++i) {
        const lapisid_npt_region *region = &regions[i];
        const uint64_t end = region->base + region->size;
        const uint32_t index = run_index(map, region->base);
        if ((map->local_apic_base >= region->base &&
             map->local_apic_base < end) ||
            end > run_end(map, index) ||
            region->pat_index != pat_index_for(host_pat, map->runs[index].type))
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    return LAPISID_STATUS_OK;
}
