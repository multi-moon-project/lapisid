#include "npt_sources.h"

#define PAGE LAPISID_UEFI_PAGE_SIZE
#define ONE_MEGABYTE UINT64_C(0x100000)
#define FOUR_GIGABYTES UINT64_C(0x100000000)
/* No physical address reaches 2^52 (LAPISID_PHYSICAL_ADDRESS_BITS_MAX). */
#define ADDRESS_LIMIT (UINT64_C(1) << LAPISID_PHYSICAL_ADDRESS_BITS_MAX)
/* A at least 34 bits: see npt_sources.h. */
#define MINIMUM_ADDRESS_BITS 34u
/* The interrupt range, the local APIC page and the TIS pages. */
#define FIXED_CUTS 3u
#define CUT_CAPACITY (LAPISID_MAX_PROTECTED_RANGES + FIXED_CUTS + \
                      LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS)

typedef struct {
    uint64_t base;
    uint64_t end;
} span;

/* The checked inputs that build and check share. cuts holds the ledger's
 * protected ranges first (ledger_cut_count of them, ascending), then the
 * fixed cuts, then the device cuts' pages once step 6 has checked them.
 * cursor serves the walk only. */
typedef struct {
    const lapisid_memory_zones *zones;
    const lapisid_memory_descriptor *descriptors;
    const lapisid_npt_device_cut *device_cuts;
    span cuts[CUT_CAPACITY];
    uint64_t limit;              /* 2^A */
    uint64_t top_reserved_base;  /* 2^E - 12 GBytes, at least 4 GBytes */
    uint32_t descriptor_count;
    uint32_t device_cut_count;
    uint32_t cut_count;
    uint32_t ledger_cut_count;
    uint32_t cursor;             /* the first descriptor ending above the walk */
} classifier;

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

/* count elements of size bytes, saturated: the counts come from the caller
 * and from the ledger before either is checked. */
static uint64_t array_bytes(uint64_t count, uint64_t size)
{
    return count > UINT64_MAX / size ? UINT64_MAX : count * size;
}

/* Whether a non-NULL input overlaps the output; the report checks run
 * before the NULL checks, so a NULL input is reported, not mistaken for a
 * range at 0. */
static int overlaps_input(const void *output, uint64_t output_size,
                          const void *input, uint64_t input_size)
{
    return input != (const void *)0 &&
        bytes_overlap(output, output_size, input, input_size);
}

/* The ledger's records, or nothing for a NULL ledger. */
static uint64_t record_bytes(const lapisid_page_ledger *ledger)
{
    if (ledger == (const lapisid_page_ledger *)0)
        return 0;
    return array_bytes((uint64_t)ledger->record_count,
                       sizeof(*ledger->records));
}

static const void *ledger_records(const lapisid_page_ledger *ledger)
{
    if (ledger == (const lapisid_page_ledger *)0)
        return (const void *)0;
    return ledger->records;
}

/* Whether output overlaps one of the inputs both functions read. */
static int overlaps_inputs(const void *output, uint64_t output_size,
                           const lapisid_svm_capability *capability,
                           const lapisid_memory_zones *zones,
                           const lapisid_mtrr_map *map,
                           const lapisid_page_ledger *ledger,
                           const lapisid_memory_descriptor *descriptors,
                           uint32_t descriptor_count,
                           const lapisid_npt_device_cut *device_cuts,
                           uint32_t device_cut_count)
{
    return overlaps_input(output, output_size, capability, sizeof(*capability)) ||
        overlaps_input(output, output_size, zones, sizeof(*zones)) ||
        overlaps_input(output, output_size, map, sizeof(*map)) ||
        overlaps_input(output, output_size, ledger, sizeof(*ledger)) ||
        overlaps_input(output, output_size, ledger_records(ledger),
                       record_bytes(ledger)) ||
        overlaps_input(output, output_size, descriptors,
                       array_bytes(descriptor_count, sizeof(*descriptors))) ||
        overlaps_input(output, output_size, device_cuts,
                       array_bytes(device_cut_count, sizeof(*device_cuts)));
}

static lapisid_status finish(lapisid_npt_sources_report *report,
                             lapisid_npt_sources_reason reason,
                             uint32_t index, lapisid_status status)
{
    if (report != (lapisid_npt_sources_report *)0) {
        report->reason = reason;
        report->index = index;
    }
    return status;
}

static uint64_t minimum(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

/* The end of a descriptor that passed the shape checks of step 6. */
static uint64_t descriptor_end(const lapisid_memory_descriptor *descriptor)
{
    return descriptor->physical_start + descriptor->page_count * PAGE;
}

/* The RAM class of rule R4. */
static int is_ram_type(uint32_t type)
{
    return (type >= LAPISID_EFI_LOADER_CODE &&
            type <= LAPISID_EFI_CONVENTIONAL_MEMORY) ||
        type == LAPISID_EFI_ACPI_RECLAIM_MEMORY;
}

/* The RAM types no cut may take a byte of: all but RuntimeServicesData. */
static int refuses_cut(uint32_t type)
{
    return is_ram_type(type) && type != LAPISID_EFI_RUNTIME_SERVICES_DATA;
}

/* Whether [start, end) lies in the HyperTransport hole. */
static int in_hypertransport_hole(uint64_t start, uint64_t end)
{
    return start >= LAPISID_HYPERTRANSPORT_HOLE_BASE &&
        end <= LAPISID_HYPERTRANSPORT_HOLE_END;
}

/* The zone of address and the end of its segment. The zones passed
 * lapisid_memory_zones_check and address lies below 2^A, so below their
 * 2^width; should the call fail all the same, the address counts as MMIO
 * and the segment as ending at fallback_end, which refuses RAM there. */
static uint32_t zone_of(const classifier *c, uint64_t address,
                        uint64_t fallback_end, uint64_t *segment_end)
{
    uint32_t zone = LAPISID_MEMORY_ZONE_MMIO;
    uint64_t end = fallback_end;
    if (lapisid_memory_zone_at(c->zones, address, &zone, &end) !=
        LAPISID_STATUS_OK) {
        zone = LAPISID_MEMORY_ZONE_MMIO;
        end = fallback_end;
    }
    *segment_end = end;
    return zone;
}

/* Steps 2 to 4 of lapisid_npt_sources_build, for non-NULL inputs; on OK *c
 * holds the zones, the limits, and the ledger and fixed cuts. */
static lapisid_status prepare(classifier *c,
                              const lapisid_svm_capability *capability,
                              const lapisid_memory_zones *zones,
                              const lapisid_mtrr_map *map,
                              const lapisid_page_ledger *ledger,
                              lapisid_npt_sources_reason *reason)
{
    lapisid_status status;
    uint64_t effective_limit;
    uint32_t bits;
    uint32_t i;
    if (lapisid_svm_capability_check(capability) != LAPISID_STATUS_OK) {
        *reason = LAPISID_NPT_SOURCES_CAPABILITY_INVALID;
        return LAPISID_STATUS_UNSUPPORTED;
    }
    bits = lapisid_npt_space_address_bits(capability);
    if (bits < MINIMUM_ADDRESS_BITS) {
        *reason = LAPISID_NPT_SOURCES_SPACE_TOO_NARROW;
        return LAPISID_STATUS_UNSUPPORTED;
    }
    if (lapisid_memory_zones_check(zones) != LAPISID_STATUS_OK) {
        *reason = LAPISID_NPT_SOURCES_ZONES_INVALID;
        return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    if (lapisid_mtrr_map_check(map) != LAPISID_STATUS_OK) {
        *reason = LAPISID_NPT_SOURCES_MAP_INVALID;
        return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    status = lapisid_page_ledger_audit(ledger);
    if (status != LAPISID_STATUS_OK) {
        *reason = LAPISID_NPT_SOURCES_LEDGER_INVALID;
        return status;
    }
    if (zones->physical_address_bits != capability->physical_address_bits ||
        zones->logical_processor_count != capability->logical_processor_count ||
        map->physical_address_bits != capability->physical_address_bits ||
        map->logical_processor_count != capability->logical_processor_count ||
        ledger->backend != LAPISID_BACKEND_SVM ||
        ledger->physical_address_bits !=
            capability->effective_physical_address_bits ||
        ledger->logical_processor_count !=
            capability->logical_processor_count) {
        *reason = LAPISID_NPT_SOURCES_NOT_BOUND;
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    if (zones->dram_low_end > LAPISID_PLATFORM_MMIO_BASE) {
        *reason = LAPISID_NPT_SOURCES_PLATFORM_MMIO_IN_DRAM;
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    c->zones = zones;
    c->limit = UINT64_C(1) << bits;
    effective_limit = UINT64_C(1) << capability->effective_physical_address_bits;
    c->top_reserved_base = effective_limit - LAPISID_TOP_RESERVED_SIZE;
    for (i = 0; i < ledger->range_count; ++i) {
        c->cuts[i].base = ledger->ranges[i].base;
        c->cuts[i].end = ledger->ranges[i].base + ledger->ranges[i].size;
    }
    c->ledger_cut_count = ledger->range_count;
    c->cuts[i].base = LAPISID_INTERRUPT_RANGE_BASE;
    c->cuts[i].end = LAPISID_INTERRUPT_RANGE_BASE + LAPISID_INTERRUPT_RANGE_SIZE;
    c->cuts[i + 1u].base = map->local_apic_base;
    c->cuts[i + 1u].end = map->local_apic_base + PAGE;
    c->cuts[i + 2u].base = LAPISID_TPM_TIS_BASE;
    c->cuts[i + 2u].end = LAPISID_TPM_TIS_BASE + LAPISID_TPM_TIS_SIZE;
    c->cut_count = i + FIXED_CUTS;
    return LAPISID_STATUS_OK;
}

/* Step 6 for every descriptor; the first failure names it in *index. */
static lapisid_npt_sources_reason descriptor_shapes(
    const lapisid_memory_descriptor *descriptors, uint32_t count,
    uint32_t *index)
{
    uint32_t i;
    for (i = 0; i < count; ++i) {
        const lapisid_memory_descriptor *d = &descriptors[i];
        *index = i;
        if ((d->physical_start & (PAGE - 1u)) != 0 || d->page_count == 0 ||
            d->reserved != 0 || d->physical_start > ADDRESS_LIMIT ||
            d->page_count > (ADDRESS_LIMIT - d->physical_start) / PAGE)
            return LAPISID_NPT_SOURCES_DESCRIPTOR_MALFORMED;
        if (i > 0 && d->physical_start < descriptor_end(&descriptors[i - 1u]))
            return LAPISID_NPT_SOURCES_DESCRIPTOR_OVERLAP;
    }
    *index = LAPISID_NPT_SOURCES_INDEX_NONE;
    return LAPISID_NPT_SOURCES_OK;
}

/* Step 6 for the device cuts: the first malformed one, or INDEX_NONE. The
 * cuts before it join c->cuts, rounded outward to 4 KBytes. */
static uint32_t add_device_cuts(classifier *c)
{
    uint32_t i;
    for (i = 0; i < c->device_cut_count; ++i) {
        const lapisid_npt_device_cut *cut = &c->device_cuts[i];
        if (cut->size == 0 || cut->base > ADDRESS_LIMIT ||
            cut->size > ADDRESS_LIMIT - cut->base)
            return i;
        c->cuts[c->cut_count].base = cut->base & ~(PAGE - 1u);
        c->cuts[c->cut_count].end =
            (cut->base + cut->size + (PAGE - 1u)) & ~(PAGE - 1u);
        ++c->cut_count;
    }
    return LAPISID_NPT_SOURCES_INDEX_NONE;
}

/* Step 7 for one descriptor of the shape step 6 requires. The descriptor
 * ends at or below 2^A, which is at most 2^E, so it holds a byte of the band
 * below 2^E exactly when it ends above the band's base. */
static lapisid_npt_sources_reason descriptor_policy(
    const classifier *c, const lapisid_memory_descriptor *d)
{
    const uint64_t end = descriptor_end(d);
    const int ram = is_ram_type(d->type);
    const int device = d->type == LAPISID_EFI_MEMORY_MAPPED_IO ||
        d->type == LAPISID_EFI_RESERVED_MEMORY_TYPE;
    uint64_t address = d->physical_start;
    uint32_t i;
    if (d->type > LAPISID_EFI_MEMORY_MAPPED_IO)
        return LAPISID_NPT_SOURCES_TYPE_REFUSED;
    if (end > c->limit)
        return LAPISID_NPT_SOURCES_BEYOND_SPACE;
    if (end > c->top_reserved_base)
        return LAPISID_NPT_SOURCES_TOP_RESERVED;
    while (address < end) {
        uint64_t segment_end = end;
        const uint32_t zone = zone_of(c, address, end, &segment_end);
        const uint64_t piece_end = minimum(segment_end, end);
        if (zone == LAPISID_MEMORY_ZONE_MMIO) {
            if (ram || d->type == LAPISID_EFI_ACPI_MEMORY_NVS)
                return LAPISID_NPT_SOURCES_RAM_OUTSIDE_DRAM;
            if (device && piece_end > FOUR_GIGABYTES &&
                !in_hypertransport_hole(address, piece_end))
                return LAPISID_NPT_SOURCES_MMIO_UNCLASSIFIED;
        } else if (d->type == LAPISID_EFI_MEMORY_MAPPED_IO &&
                   piece_end > ONE_MEGABYTE) {
            return LAPISID_NPT_SOURCES_MMIO_IN_DRAM;
        }
        address = piece_end;
    }
    for (i = 0; refuses_cut(d->type) && i < c->cut_count; ++i) {
        if (d->physical_start < c->cuts[i].end && c->cuts[i].base < end)
            return LAPISID_NPT_SOURCES_RAM_CUT;
    }
    return LAPISID_NPT_SOURCES_OK;
}

/* Step 8: the first ledger range with a byte outside the DRAM zone or
 * outside every ReservedMemoryType descriptor, or INDEX_NONE. The ranges
 * ascend, so one descriptor cursor serves them all. */
static uint32_t ledger_not_reserved(const classifier *c)
{
    uint32_t k = 0;
    uint32_t i;
    for (i = 0; i < c->ledger_cut_count; ++i) {
        uint64_t address = c->cuts[i].base;
        const uint64_t end = c->cuts[i].end;
        while (address < end) {
            const lapisid_memory_descriptor *d;
            uint64_t segment_end = end;
            uint32_t zone;
            while (k < c->descriptor_count &&
                   descriptor_end(&c->descriptors[k]) <= address)
                ++k;
            if (k == c->descriptor_count)
                return i;
            d = &c->descriptors[k];
            if (d->physical_start > address ||
                d->type != LAPISID_EFI_RESERVED_MEMORY_TYPE)
                return i;
            zone = zone_of(c, address, end, &segment_end);
            if (zone != LAPISID_MEMORY_ZONE_DRAM)
                return i;
            address = minimum(minimum(descriptor_end(d), segment_end), end);
        }
    }
    return LAPISID_NPT_SOURCES_INDEX_NONE;
}

/* Step 8 for the device cuts, whose pages follow the fixed cuts in
 * c->cuts: the first that meets a ledger range, or INDEX_NONE. */
static uint32_t device_in_ledger(const classifier *c)
{
    const uint32_t first = c->ledger_cut_count + FIXED_CUTS;
    uint32_t i;
    uint32_t k;
    for (i = first; i < c->cut_count; ++i) {
        for (k = 0; k < c->ledger_cut_count; ++k) {
            if (c->cuts[i].base < c->cuts[k].end &&
                c->cuts[k].base < c->cuts[i].end)
                return i - first;
        }
    }
    return LAPISID_NPT_SOURCES_INDEX_NONE;
}

/* Steps 6 to 8; step 6 adds the device cuts to c->cuts. */
static lapisid_status check_map(classifier *c,
                                lapisid_npt_sources_reason *reason,
                                uint32_t *index)
{
    uint32_t i;
    *reason = descriptor_shapes(c->descriptors, c->descriptor_count, index);
    if (*reason != LAPISID_NPT_SOURCES_OK)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    *index = add_device_cuts(c);
    if (*index != LAPISID_NPT_SOURCES_INDEX_NONE) {
        *reason = LAPISID_NPT_SOURCES_DEVICE_CUT_MALFORMED;
        return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    for (i = 0; i < c->descriptor_count; ++i) {
        *reason = descriptor_policy(c, &c->descriptors[i]);
        if (*reason != LAPISID_NPT_SOURCES_OK) {
            *index = i;
            return LAPISID_STATUS_AUDIT_REQUIRED;
        }
    }
    *index = ledger_not_reserved(c);
    if (*index != LAPISID_NPT_SOURCES_INDEX_NONE) {
        *reason = LAPISID_NPT_SOURCES_LEDGER_NOT_RESERVED;
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    *index = device_in_ledger(c);
    if (*index != LAPISID_NPT_SOURCES_INDEX_NONE) {
        *reason = LAPISID_NPT_SOURCES_DEVICE_IN_LEDGER;
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    *reason = LAPISID_NPT_SOURCES_OK;
    return LAPISID_STATUS_OK;
}

/* The class of the byte at address below 2^A: its permissions (0 when not
 * present) and audit flag, and in *run_end the next address at which any
 * input the class depends on may change. Within [address, *run_end) the
 * same descriptor or none holds every byte, every cut holds all or none of
 * them, and they share one zone and one side of 1 MByte and of 4 GBytes,
 * so the class is the same throughout. Called with ascending addresses
 * after c->cursor was reset to 0. */
static void classify(classifier *c, uint64_t address, uint8_t *permissions,
                     uint8_t *audited, uint64_t *run_end)
{
    const lapisid_memory_descriptor *d = (const lapisid_memory_descriptor *)0;
    uint64_t next = c->limit;
    uint64_t segment_end = c->limit;
    uint32_t zone;
    int cut = 0;
    uint32_t i;
    while (c->cursor < c->descriptor_count &&
           descriptor_end(&c->descriptors[c->cursor]) <= address)
        ++c->cursor;
    if (c->cursor < c->descriptor_count) {
        const lapisid_memory_descriptor *candidate = &c->descriptors[c->cursor];
        if (candidate->physical_start <= address) {
            d = candidate;
            next = minimum(next, descriptor_end(candidate));
        } else {
            next = minimum(next, candidate->physical_start);
        }
    }
    for (i = 0; i < c->cut_count; ++i) {
        if (c->cuts[i].base > address) {
            next = minimum(next, c->cuts[i].base);
        } else if (c->cuts[i].end > address) {
            cut = 1;
            next = minimum(next, c->cuts[i].end);
        }
    }
    zone = zone_of(c, address, c->limit, &segment_end);
    next = minimum(next, segment_end);
    if (address < ONE_MEGABYTE)
        next = minimum(next, ONE_MEGABYTE);
    else if (address < FOUR_GIGABYTES)
        next = minimum(next, FOUR_GIGABYTES);
    *run_end = next;
    *permissions = 0;
    *audited = 0;
    if (cut || (d != (const lapisid_memory_descriptor *)0 &&
                d->type == LAPISID_EFI_UNUSABLE_MEMORY))
        return;
    if (d != (const lapisid_memory_descriptor *)0 && is_ram_type(d->type)) {
        *permissions = (uint8_t)LAPISID_NPT_SOURCES_RAM;
        *audited = 1;
    } else if (d != (const lapisid_memory_descriptor *)0 &&
               (d->type == LAPISID_EFI_ACPI_MEMORY_NVS ||
                (d->type == LAPISID_EFI_RESERVED_MEMORY_TYPE &&
                 zone == LAPISID_MEMORY_ZONE_DRAM))) {
        *permissions = (uint8_t)LAPISID_NPT_SOURCES_FIRMWARE_DATA;
    } else if (address < ONE_MEGABYTE) {
        *permissions = (uint8_t)LAPISID_NPT_SOURCES_LEGACY;
    } else if (zone == LAPISID_MEMORY_ZONE_MMIO && address < FOUR_GIGABYTES) {
        *permissions = (uint8_t)LAPISID_NPT_SOURCES_LOW_MMIO;
    }
}

/* Appends range to sources when count is below capacity; returns the new
 * count. */
static uint32_t emit(lapisid_npt_source_range *sources, uint32_t capacity,
                     uint32_t count, const lapisid_npt_source_range *range)
{
    if (count < capacity)
        sources[count] = *range;
    return count + 1u;
}

/* Walks [0, 2^A) and returns the number of source ranges: present runs,
 * neighbouring runs of equal permissions and audit flag joined. The first
 * capacity of them are written to sources, which may be NULL when capacity
 * is 0. */
static uint32_t walk_sources(classifier *c, lapisid_npt_source_range *sources,
                             uint32_t capacity)
{
    static const lapisid_npt_source_range empty_range;
    lapisid_npt_source_range current = empty_range;
    uint64_t address = 0;
    uint32_t count = 0;
    int open = 0;
    c->cursor = 0;
    while (address < c->limit) {
        uint8_t permissions = 0;
        uint8_t audited = 0;
        uint64_t end = c->limit;
        classify(c, address, &permissions, &audited, &end);
        if (permissions != 0) {
            if (open && current.base + current.size == address &&
                current.permissions == permissions &&
                current.writable_executable_audited == audited) {
                current.size += end - address;
            } else {
                if (open)
                    count = emit(sources, capacity, count, &current);
                current.base = address;
                current.size = end - address;
                current.permissions = permissions;
                current.writable_executable_audited = audited;
                open = 1;
            }
        }
        address = end;
    }
    if (open)
        count = emit(sources, capacity, count, &current);
    return count;
}

/* The first region that differs from the classification (see
 * lapisid_npt_sources_check for the index), or INDEX_NONE. */
static uint32_t regions_mismatch(classifier *c,
                                 const lapisid_npt_region *regions,
                                 uint32_t region_count)
{
    uint64_t address = 0;
    uint32_t r = 0;
    c->cursor = 0;
    while (address < c->limit) {
        uint8_t permissions = 0;
        uint8_t audited = 0;
        uint64_t end = c->limit;
        uint64_t region_end = c->limit;
        int in_region = 0;
        classify(c, address, &permissions, &audited, &end);
        while (r < region_count &&
               regions[r].base + regions[r].size <= address)
            ++r;
        if (r < region_count && regions[r].base <= address) {
            in_region = 1;
            region_end = regions[r].base + regions[r].size;
        } else if (r < region_count) {
            region_end = regions[r].base;
        }
        if (in_region != (permissions != 0) ||
            (in_region && (regions[r].permissions != permissions ||
                           regions[r].writable_executable_audited != audited)))
            return r;
        address = minimum(end, region_end);
    }
    return LAPISID_NPT_SOURCES_INDEX_NONE;
}

/* The region shape rules of lapisid_npt_sources_check: the first bad
 * region, or INDEX_NONE. */
static uint32_t region_shapes(const lapisid_npt_region *regions,
                              uint32_t region_count, uint64_t limit)
{
    uint64_t previous_end = 0;
    uint32_t i;
    for (i = 0; i < region_count; ++i) {
        const lapisid_npt_region *region = &regions[i];
        if ((region->base & (PAGE - 1u)) != 0 || region->size == 0 ||
            (region->size & (PAGE - 1u)) != 0 || region->base > limit ||
            region->size > limit - region->base ||
            region->base < previous_end)
            return i;
        previous_end = region->base + region->size;
    }
    return LAPISID_NPT_SOURCES_INDEX_NONE;
}

lapisid_status lapisid_npt_sources_build(
    const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger,
    const lapisid_memory_descriptor *descriptors, uint32_t descriptor_count,
    const lapisid_npt_device_cut *device_cuts, uint32_t device_cut_count,
    lapisid_npt_source_range *sources, uint32_t source_capacity,
    uint32_t *source_count, lapisid_npt_sources_report *report)
{
    const uint64_t source_bytes = array_bytes(source_capacity, sizeof(*sources));
    lapisid_npt_sources_reason reason = LAPISID_NPT_SOURCES_OK;
    uint32_t index = LAPISID_NPT_SOURCES_INDEX_NONE;
    lapisid_status status;
    classifier c;
    uint32_t count;
    if (report != (lapisid_npt_sources_report *)0 &&
        (overlaps_inputs(report, sizeof(*report), capability, zones, map,
                         ledger, descriptors, descriptor_count, device_cuts,
                         device_cut_count) ||
         overlaps_input(report, sizeof(*report), sources, source_bytes) ||
         overlaps_input(report, sizeof(*report), source_count,
                        sizeof(*source_count))))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (capability == (const lapisid_svm_capability *)0 ||
        zones == (const lapisid_memory_zones *)0 ||
        map == (const lapisid_mtrr_map *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        descriptors == (const lapisid_memory_descriptor *)0 ||
        (device_cuts == (const lapisid_npt_device_cut *)0 &&
         device_cut_count != 0) ||
        sources == (lapisid_npt_source_range *)0 ||
        source_count == (uint32_t *)0)
        return finish(report, LAPISID_NPT_SOURCES_INVALID_ARGUMENT, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    status = prepare(&c, capability, zones, map, ledger, &reason);
    if (status != LAPISID_STATUS_OK)
        return finish(report, reason, index, status);
    if (descriptor_count == 0 ||
        descriptor_count > LAPISID_NPT_SOURCES_MAX_DESCRIPTORS ||
        device_cut_count > LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS ||
        overlaps_inputs(sources, source_bytes, capability, zones, map, ledger,
                        descriptors, descriptor_count, device_cuts,
                        device_cut_count) ||
        overlaps_inputs(source_count, sizeof(*source_count), capability, zones,
                        map, ledger, descriptors, descriptor_count,
                        device_cuts, device_cut_count) ||
        bytes_overlap(sources, source_bytes, source_count,
                      sizeof(*source_count)))
        return finish(report, LAPISID_NPT_SOURCES_INVALID_ARGUMENT, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    c.descriptors = descriptors;
    c.descriptor_count = descriptor_count;
    c.device_cuts = device_cuts;
    c.device_cut_count = device_cut_count;
    status = check_map(&c, &reason, &index);
    if (status != LAPISID_STATUS_OK)
        return finish(report, reason, index, status);
    count = walk_sources(&c, (lapisid_npt_source_range *)0, 0);
    if (count == 0)
        return finish(report, LAPISID_NPT_SOURCES_NO_RANGE,
                      LAPISID_NPT_SOURCES_INDEX_NONE,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    if (count > source_capacity || count > LAPISID_NPT_MAX_REGIONS)
        return finish(report, LAPISID_NPT_SOURCES_TOO_MANY_RANGES,
                      LAPISID_NPT_SOURCES_INDEX_NONE,
                      LAPISID_STATUS_UNSUPPORTED);
    (void)walk_sources(&c, sources, count);
    *source_count = count;
    return finish(report, LAPISID_NPT_SOURCES_OK,
                  LAPISID_NPT_SOURCES_INDEX_NONE, LAPISID_STATUS_OK);
}

lapisid_status lapisid_npt_sources_check(
    const lapisid_svm_capability *capability,
    const lapisid_memory_zones *zones, const lapisid_mtrr_map *map,
    const lapisid_page_ledger *ledger,
    const lapisid_memory_descriptor *descriptors, uint32_t descriptor_count,
    const lapisid_npt_device_cut *device_cuts, uint32_t device_cut_count,
    const lapisid_npt_region *regions, uint32_t region_count,
    lapisid_npt_sources_report *report)
{
    lapisid_npt_sources_reason reason = LAPISID_NPT_SOURCES_OK;
    uint32_t index = LAPISID_NPT_SOURCES_INDEX_NONE;
    lapisid_status status;
    classifier c;
    if (report != (lapisid_npt_sources_report *)0 &&
        (overlaps_inputs(report, sizeof(*report), capability, zones, map,
                         ledger, descriptors, descriptor_count, device_cuts,
                         device_cut_count) ||
         overlaps_input(report, sizeof(*report), regions,
                        array_bytes(region_count, sizeof(*regions)))))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (capability == (const lapisid_svm_capability *)0 ||
        zones == (const lapisid_memory_zones *)0 ||
        map == (const lapisid_mtrr_map *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        descriptors == (const lapisid_memory_descriptor *)0 ||
        (device_cuts == (const lapisid_npt_device_cut *)0 &&
         device_cut_count != 0) ||
        regions == (const lapisid_npt_region *)0)
        return finish(report, LAPISID_NPT_SOURCES_INVALID_ARGUMENT, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    status = prepare(&c, capability, zones, map, ledger, &reason);
    if (status != LAPISID_STATUS_OK)
        return finish(report, reason, index, status);
    if (descriptor_count == 0 ||
        descriptor_count > LAPISID_NPT_SOURCES_MAX_DESCRIPTORS ||
        device_cut_count > LAPISID_NPT_SOURCES_MAX_DEVICE_CUTS)
        return finish(report, LAPISID_NPT_SOURCES_INVALID_ARGUMENT, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    if (region_count == 0 || region_count > LAPISID_NPT_MAX_REGIONS)
        return finish(report, LAPISID_NPT_SOURCES_REGIONS_INVALID, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    index = region_shapes(regions, region_count, c.limit);
    if (index != LAPISID_NPT_SOURCES_INDEX_NONE)
        return finish(report, LAPISID_NPT_SOURCES_REGIONS_INVALID, index,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    c.descriptors = descriptors;
    c.descriptor_count = descriptor_count;
    c.device_cuts = device_cuts;
    c.device_cut_count = device_cut_count;
    status = check_map(&c, &reason, &index);
    if (status != LAPISID_STATUS_OK)
        return finish(report, reason, index, status);
    index = regions_mismatch(&c, regions, region_count);
    if (index != LAPISID_NPT_SOURCES_INDEX_NONE)
        return finish(report, LAPISID_NPT_SOURCES_REGIONS_MISMATCH, index,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    return finish(report, LAPISID_NPT_SOURCES_OK,
                  LAPISID_NPT_SOURCES_INDEX_NONE, LAPISID_STATUS_OK);
}
