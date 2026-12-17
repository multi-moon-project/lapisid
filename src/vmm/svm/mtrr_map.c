#include "mtrr_map.h"

/* Register fields; mtrr_map.h gives the APM figures. */
#define MTRR_CAP_RESERVED (~(LAPISID_MTRR_CAP_VCNT | LAPISID_MTRR_CAP_FIX | \
                             LAPISID_MTRR_CAP_WC))
#define MTRR_DEF_TYPE_MBZ (~(UINT64_C(0xff) | LAPISID_MTRR_DEF_TYPE_FE | \
                             LAPISID_MTRR_DEF_TYPE_E))
#define MTRR_TYPE_FIELD UINT64_C(0xff)
#define MTRR_ADDRESS_FIELD UINT64_C(0x000ffffffffff000)  /* 51:12 */
#define MTRR_BASE_MBZ UINT64_C(0xfff0000000000f00)      /* 63:52, 11:8 */
#define MTRR_MASK_MBZ UINT64_C(0xfff00000000007ff)      /* 63:52, 10:0 */
#define FIXED_TYPE_BITS 0x07u
#define FIXED_RDMEM_WRMEM 0x18u
#define FIXED_RESERVED 0xe0u
#define TOP_MEM2_ADDRESS UINT64_C(0x000fffffff800000)   /* 51:23 */
#define APIC_BASE_MBZ UINT64_C(0xfff00000000002ff)      /* 63:52, 9, 7:0 */
#define APIC_BASE_ADDRESS UINT64_C(0x000ffffffffff000)  /* ABA, 51:12 */

#define PAGE_SIZE_4K UINT64_C(0x1000)
#define FIXED_RANGE_END UINT64_C(0x100000)               /* 1 MByte */
#define FOUR_GIGABYTES UINT64_C(0x100000000)
/* 0 and 2^width, 88 fixed range starts and 1 MByte, two ends of each
 * variable range, 4 GBytes and TOP_MEM2. */
#define BOUNDARY_MAX (2u + LAPISID_MTRR_FIXED_RANGES + 1u + \
                      2u * LAPISID_MTRR_VARIABLE_MAX + 2u)

typedef struct {
    uint64_t start;
    uint64_t end;
    uint8_t type;
} variable_range;

/* What one LP's registers say, once checked. */
typedef struct {
    uint64_t limit;     /* 2^physical width */
    uint64_t tom2_end;  /* default WB in [4 GBytes, tom2_end), or 0 */
    variable_range ranges[LAPISID_MTRR_VARIABLE_MAX];
    uint32_t range_count;
    uint8_t fixed_types[LAPISID_MTRR_FIXED_RANGES];
    uint8_t enabled;      /* MTRRdefType.E */
    uint8_t fixed_active; /* E, MTRRcap.FIX and MTRRdefType.FE */
    uint8_t default_type;
} lp_types;

/* compute_runs results. An undefined overlap anywhere takes precedence over
 * a difference, as OVERLAP_UNDEFINED precedes NOT_UNIFORM in mtrr_map.h. */
#define RUNS_EQUAL 0
#define RUNS_DIFFERENT 1
#define RUNS_UNDEFINED 2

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
static int report_overlaps(const lapisid_mtrr_map_report *report,
                           const void *input, uint64_t input_size)
{
    return input != (const void *)0 &&
        bytes_overlap(report, sizeof(*report), input, input_size);
}

static int is_mtrr_type(uint64_t type, int write_combining)
{
    return type == LAPISID_MEMORY_TYPE_UC || type == LAPISID_MEMORY_TYPE_WT ||
        type == LAPISID_MEMORY_TYPE_WP || type == LAPISID_MEMORY_TYPE_WB ||
        (type == LAPISID_MEMORY_TYPE_WC && write_combining);
}

/* A valid variable pair: on OK its range is in *range. */
static int decode_variable(uint64_t base, uint64_t mask, uint64_t limit,
                           int write_combining, variable_range *range)
{
    const uint64_t address_bits = MTRR_ADDRESS_FIELD & (limit - 1u);
    const uint64_t high_bits = MTRR_ADDRESS_FIELD & ~(limit - 1u);
    const uint64_t physical_base = base & MTRR_ADDRESS_FIELD;
    const uint64_t physical_mask = mask & MTRR_ADDRESS_FIELD;
    uint64_t clear;
    if ((base & MTRR_BASE_MBZ) != 0 || (mask & MTRR_MASK_MBZ) != 0 ||
        !is_mtrr_type(base & MTRR_TYPE_FIELD, write_combining) ||
        physical_base >= limit)
        return 0;
    /* Mask bits 51 down to the width: all set (the APM's 52-bit recipe) or
     * all clear (unimplemented bits). */
    if ((physical_mask & high_bits) != 0 &&
        (physical_mask & high_bits) != high_bits)
        return 0;
    /* Below the width the mask is ones from the top down to bit k, so the
     * clear bits are k-1..12 and the size is 2^k; the base is aligned. */
    clear = ~physical_mask & address_bits;
    if ((clear & (clear + PAGE_SIZE_4K)) != 0 || (physical_base & clear) != 0)
        return 0;
    range->start = physical_base;
    range->end = physical_base + clear + PAGE_SIZE_4K;
    range->type = (uint8_t)(base & MTRR_TYPE_FIELD);
    return 1;
}

static lapisid_mtrr_map_reason decode_lp(const lapisid_mtrr_lp_capture *capture,
                                         uint64_t syscfg, uint64_t limit,
                                         lp_types *types)
{
    const uint64_t cap = capture->mtrr_cap;
    const uint64_t def_type = capture->mtrr_def_type;
    const int write_combining = (cap & LAPISID_MTRR_CAP_WC) != 0;
    const uint32_t vcnt = (uint32_t)(cap & LAPISID_MTRR_CAP_VCNT);
    uint32_t i;
    if ((cap & MTRR_CAP_RESERVED) != 0 || vcnt > LAPISID_MTRR_VARIABLE_MAX)
        return LAPISID_MTRR_MAP_CAP_INVALID;
    types->limit = limit;
    types->tom2_end = 0;
    types->range_count = 0;
    types->enabled = (uint8_t)((def_type & LAPISID_MTRR_DEF_TYPE_E) != 0);
    types->fixed_active = (uint8_t)(types->enabled &&
        (cap & LAPISID_MTRR_CAP_FIX) != 0 &&
        (def_type & LAPISID_MTRR_DEF_TYPE_FE) != 0);
    types->default_type = (uint8_t)(def_type & MTRR_TYPE_FIELD);
    if ((def_type & MTRR_DEF_TYPE_MBZ) != 0 ||
        (types->enabled &&
         !is_mtrr_type(def_type & MTRR_TYPE_FIELD, write_combining)))
        return LAPISID_MTRR_MAP_DEF_TYPE_INVALID;
    for (i = 0; i < LAPISID_MTRR_FIXED_RANGES; ++i) {
        const uint32_t byte = (uint32_t)
            ((capture->fixed[i / 8u] >> (8u * (i % 8u))) & 0xffu);
        if ((cap & LAPISID_MTRR_CAP_FIX) == 0) {
            if (byte != 0)
                return LAPISID_MTRR_MAP_FIXED_INVALID;
            continue;
        }
        if (types->fixed_active &&
            ((byte & FIXED_RESERVED) != 0 ||
             ((syscfg & LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN) == 0 &&
              (byte & FIXED_RDMEM_WRMEM) != 0) ||
             !is_mtrr_type(byte & FIXED_TYPE_BITS, write_combining)))
            return LAPISID_MTRR_MAP_FIXED_INVALID;
        types->fixed_types[i] = (uint8_t)(byte & FIXED_TYPE_BITS);
    }
    for (i = 0; i < LAPISID_MTRR_VARIABLE_MAX; ++i) {
        const uint64_t base = capture->variable_base[i];
        const uint64_t mask = capture->variable_mask[i];
        if (i >= vcnt) {
            if (base != 0 || mask != 0)
                return LAPISID_MTRR_MAP_VARIABLE_INVALID;
            continue;
        }
        if (!types->enabled || (mask & LAPISID_MTRR_MASK_VALID) == 0)
            continue;
        if (!decode_variable(base, mask, limit, write_combining,
                             &types->ranges[types->range_count]))
            return LAPISID_MTRR_MAP_VARIABLE_INVALID;
        ++types->range_count;
    }
    if (types->enabled &&
        (syscfg & LAPISID_SYSCFG_TOM2_FORCE_MEM_TYPE_WB) != 0) {
        uint64_t end = capture->top_mem2 & TOP_MEM2_ADDRESS;
        if ((syscfg & LAPISID_SYSCFG_MTRR_TOM2_EN) == 0)
            return LAPISID_MTRR_MAP_TOP_MEM2_INVALID;
        if (end > limit)
            end = limit;
        if (end > FOUR_GIGABYTES)
            types->tom2_end = end;
    }
    if ((capture->apic_base & APIC_BASE_MBZ) != 0 ||
        (capture->apic_base & LAPISID_APIC_BASE_AE) == 0 ||
        (capture->apic_base & APIC_BASE_ADDRESS) >= limit)
        return LAPISID_MTRR_MAP_APIC_BASE_INVALID;
    return LAPISID_MTRR_MAP_OK;
}

/* Index of the fixed range holding address, below 1 MByte: eight 64-KByte
 * ranges, sixteen 16-KByte ranges from 80000h, 64 4-KByte ranges from
 * C0000h, in register and byte order (Table 7-7). */
static uint32_t fixed_index(uint64_t address)
{
    if (address < UINT64_C(0x80000))
        return (uint32_t)(address >> 16);
    if (address < UINT64_C(0xc0000))
        return 8u + (uint32_t)((address - UINT64_C(0x80000)) >> 14);
    return 24u + (uint32_t)((address - UINT64_C(0xc0000)) >> 12);
}

static uint64_t fixed_start(uint32_t index)
{
    if (index < 8u)
        return (uint64_t)index << 16;
    if (index < 24u)
        return UINT64_C(0x80000) + ((uint64_t)(index - 8u) << 14);
    return UINT64_C(0xc0000) + ((uint64_t)(index - 24u) << 12);
}

/* The type at address under section 7.7.4 into *type, or 0 for an
 * undefined overlap of variable ranges. */
static int type_at(const lp_types *types, uint64_t address, uint8_t *type)
{
    uint32_t seen = 0;
    uint32_t i;
    if (!types->enabled) {
        *type = LAPISID_MEMORY_TYPE_UC;
        return 1;
    }
    if (types->fixed_active && address < FIXED_RANGE_END) {
        *type = types->fixed_types[fixed_index(address)];
        return 1;
    }
    for (i = 0; i < types->range_count; ++i) {
        if (address >= types->ranges[i].start && address < types->ranges[i].end)
            seen |= 1u << types->ranges[i].type;
    }
    if (seen == 0) {
        if (types->tom2_end != 0 && address >= FOUR_GIGABYTES &&
            address < types->tom2_end)
            *type = LAPISID_MEMORY_TYPE_WB;
        else
            *type = types->default_type;
        return 1;
    }
    if ((seen & (seen - 1u)) == 0) { /* one type: the one bit set */
        uint8_t t = 0;
        while ((seen >> t) != 1u)
            ++t;
        *type = t;
        return 1;
    }
    if ((seen & (1u << LAPISID_MEMORY_TYPE_UC)) != 0) {
        *type = LAPISID_MEMORY_TYPE_UC;
        return 1;
    }
    if (seen == ((1u << LAPISID_MEMORY_TYPE_WT) |
                 (1u << LAPISID_MEMORY_TYPE_WB))) {
        *type = LAPISID_MEMORY_TYPE_WT;
        return 1;
    }
    return 0;
}

static void add_boundary(uint64_t *boundaries, uint32_t *count, uint64_t value,
                         uint64_t limit)
{
    if (value <= limit)
        boundaries[(*count)++] = value;
}

/* The maximal runs of one LP's types over [0, limit). Every address where a
 * type can change is a boundary, so each piece between neighbouring
 * boundaries has the type of its first byte. With compare 0 the runs are
 * written to runs[0..] and their number to *count (RUNS_EQUAL); with
 * compare 1 they are compared with runs[0..*count-1], which stay unchanged
 * (RUNS_EQUAL or RUNS_DIFFERENT). RUNS_UNDEFINED for an undefined overlap,
 * checked to the end even after a difference. Comparing as the runs are
 * formed keeps a second run list off the stack: the caller's frame stays
 * below one 4-KByte page, so the MSVC target emits no stack probe
 * (__chkstk), which a freestanding UEFI image does not have. */
static int compute_runs(const lp_types *types, lapisid_mtrr_run *runs,
                        uint32_t *count, int compare)
{
    uint64_t boundaries[BOUNDARY_MAX];
    uint32_t boundary_count = 0;
    uint32_t emitted = 0;
    uint8_t last_type = 0;
    int different = 0;
    uint32_t i;
    add_boundary(boundaries, &boundary_count, 0, types->limit);
    add_boundary(boundaries, &boundary_count, types->limit, types->limit);
    if (types->fixed_active) {
        for (i = 0; i < LAPISID_MTRR_FIXED_RANGES; ++i)
            add_boundary(boundaries, &boundary_count, fixed_start(i),
                         types->limit);
        add_boundary(boundaries, &boundary_count, FIXED_RANGE_END,
                     types->limit);
    }
    for (i = 0; i < types->range_count; ++i) {
        add_boundary(boundaries, &boundary_count, types->ranges[i].start,
                     types->limit);
        add_boundary(boundaries, &boundary_count, types->ranges[i].end,
                     types->limit);
    }
    if (types->tom2_end != 0) {
        add_boundary(boundaries, &boundary_count, FOUR_GIGABYTES,
                     types->limit);
        add_boundary(boundaries, &boundary_count, types->tom2_end,
                     types->limit);
    }
    for (i = 1; i < boundary_count; ++i) { /* insertion sort, at most BOUNDARY_MAX */
        const uint64_t value = boundaries[i];
        uint32_t j = i;
        while (j > 0 && boundaries[j - 1u] > value) {
            boundaries[j] = boundaries[j - 1u];
            --j;
        }
        boundaries[j] = value;
    }
    for (i = 0; i + 1u < boundary_count; ++i) {
        static const lapisid_mtrr_run empty_run;
        uint8_t type;
        if (boundaries[i] == boundaries[i + 1u])
            continue;
        if (!type_at(types, boundaries[i], &type))
            return RUNS_UNDEFINED;
        if (emitted != 0 && type == last_type)
            continue;
        if (!compare) {
            runs[emitted] = empty_run;
            runs[emitted].start = boundaries[i];
            runs[emitted].type = type;
        } else if (emitted >= *count || runs[emitted].start != boundaries[i] ||
                   runs[emitted].type != type) {
            different = 1;
        }
        last_type = type;
        ++emitted;
    }
    if (!compare) {
        *count = emitted;
        return RUNS_EQUAL;
    }
    return (different || emitted != *count) ? RUNS_DIFFERENT : RUNS_EQUAL;
}

/* Index of the run holding address, which is below 2^width. */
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

static lapisid_status finish(lapisid_mtrr_map_report *report,
                             lapisid_mtrr_map_reason reason, uint32_t lp,
                             lapisid_status status)
{
    if (report != (lapisid_mtrr_map_report *)0) {
        report->reason = reason;
        report->logical_processor_index = lp;
    }
    return status;
}

lapisid_status lapisid_mtrr_map_build(
    const lapisid_svm_capability *capability,
    const lapisid_svm_lp_capture *svm_captures,
    const lapisid_mtrr_lp_capture *captures,
    uint32_t logical_processor_count, lapisid_mtrr_map *map,
    lapisid_mtrr_map_report *report)
{
    static const lapisid_mtrr_map empty_map;
    lapisid_mtrr_map candidate = empty_map;
    lp_types types;
    const uint64_t svm_bytes =
        (uint64_t)logical_processor_count * sizeof(*svm_captures);
    const uint64_t capture_bytes =
        (uint64_t)logical_processor_count * sizeof(*captures);
    uint64_t limit;
    uint32_t i;
    if (report != (lapisid_mtrr_map_report *)0 &&
        (report_overlaps(report, capability, sizeof(*capability)) ||
         report_overlaps(report, svm_captures, svm_bytes) ||
         report_overlaps(report, captures, capture_bytes) ||
         report_overlaps(report, map, sizeof(*map))))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (capability == (const lapisid_svm_capability *)0 ||
        svm_captures == (const lapisid_svm_lp_capture *)0 ||
        captures == (const lapisid_mtrr_lp_capture *)0 ||
        map == (lapisid_mtrr_map *)0)
        return finish(report, LAPISID_MTRR_MAP_INVALID_ARGUMENT,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_INVALID_ARGUMENT);
    if (lapisid_svm_capability_check(capability) != LAPISID_STATUS_OK)
        return finish(report, LAPISID_MTRR_MAP_CAPABILITY_INVALID,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_UNSUPPORTED);
    if (logical_processor_count != capability->logical_processor_count ||
        bytes_overlap(map, sizeof(*map), capability, sizeof(*capability)) ||
        bytes_overlap(map, sizeof(*map), svm_captures, svm_bytes) ||
        bytes_overlap(map, sizeof(*map), captures, capture_bytes))
        return finish(report, LAPISID_MTRR_MAP_INVALID_ARGUMENT,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_INVALID_ARGUMENT);
    limit = UINT64_C(1) << capability->physical_address_bits;
    for (i = 0; i < logical_processor_count; ++i) {
        const lapisid_mtrr_map_reason reason =
            decode_lp(&captures[i], svm_captures[i].syscfg, limit, &types);
        const uint64_t apic_page = captures[i].apic_base & APIC_BASE_ADDRESS;
        const uint32_t x2apic =
            (captures[i].apic_base & LAPISID_APIC_BASE_EXTD) != 0 ? 1u : 0u;
        int runs;
        if (reason != LAPISID_MTRR_MAP_OK)
            return finish(report, reason, i, LAPISID_STATUS_AUDIT_REQUIRED);
        /* LP 0's runs become the candidate's; every later LP's are compared
         * with them. */
        runs = compute_runs(&types, candidate.runs, &candidate.run_count,
                            i != 0);
        if (runs == RUNS_UNDEFINED)
            return finish(report, LAPISID_MTRR_MAP_OVERLAP_UNDEFINED, i,
                          LAPISID_STATUS_AUDIT_REQUIRED);
        if (i == 0) {
            candidate.local_apic_base = apic_page;
            candidate.x2apic_mode = x2apic;
        } else if (runs != RUNS_EQUAL ||
                   apic_page != candidate.local_apic_base ||
                   x2apic != candidate.x2apic_mode) {
            return finish(report, LAPISID_MTRR_MAP_NOT_UNIFORM, i,
                          LAPISID_STATUS_AUDIT_REQUIRED);
        }
    }
    candidate.physical_address_bits = capability->physical_address_bits;
    candidate.logical_processor_count = logical_processor_count;
    candidate.built = 1;
    if (candidate.runs[run_index(&candidate, candidate.local_apic_base)].type !=
        LAPISID_MEMORY_TYPE_UC)
        return finish(report, LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE,
                      LAPISID_LP_INDEX_UNKNOWN, LAPISID_STATUS_AUDIT_REQUIRED);
    *map = candidate;
    return finish(report, LAPISID_MTRR_MAP_OK, LAPISID_LP_INDEX_UNKNOWN,
                  LAPISID_STATUS_OK);
}

lapisid_status lapisid_mtrr_map_check(const lapisid_mtrr_map *map)
{
    uint64_t limit;
    uint32_t i;
    if (map == (const lapisid_mtrr_map *)0 || map->built != 1u ||
        map->reserved != 0 || map->physical_address_bits == 0 ||
        map->physical_address_bits > LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        map->run_count == 0 || map->run_count > LAPISID_MTRR_MAX_RUNS ||
        map->logical_processor_count == 0 ||
        map->logical_processor_count > LAPISID_LP_MAX_COUNT ||
        map->x2apic_mode > 1u)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    limit = UINT64_C(1) << map->physical_address_bits;
    for (i = 0; i < LAPISID_MTRR_MAX_RUNS; ++i) {
        const lapisid_mtrr_run *run = &map->runs[i];
        uint32_t k;
        for (k = 0; k < sizeof(run->reserved); ++k) {
            if (run->reserved[k] != 0)
                return LAPISID_STATUS_INVALID_ARGUMENT;
        }
        if (i >= map->run_count) {
            if (run->start != 0 || run->type != 0)
                return LAPISID_STATUS_INVALID_ARGUMENT;
            continue;
        }
        if (!is_mtrr_type(run->type, 1) || run->start >= limit ||
            (i == 0 && run->start != 0) ||
            (i != 0 && (run->start <= map->runs[i - 1u].start ||
                        run->type == map->runs[i - 1u].type)))
            return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    if (map->local_apic_base % PAGE_SIZE_4K != 0 ||
        map->local_apic_base >= limit ||
        map->runs[run_index(map, map->local_apic_base)].type !=
            LAPISID_MEMORY_TYPE_UC)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_mtrr_map_type(const lapisid_mtrr_map *map,
                                     uint64_t address, uint8_t *type,
                                     uint64_t *run_end)
{
    uint32_t index;
    if (lapisid_mtrr_map_check(map) != LAPISID_STATUS_OK ||
        type == (uint8_t *)0 || run_end == (uint64_t *)0 ||
        address >= (UINT64_C(1) << map->physical_address_bits) ||
        bytes_overlap(type, sizeof(*type), map, sizeof(*map)) ||
        bytes_overlap(run_end, sizeof(*run_end), map, sizeof(*map)) ||
        bytes_overlap(type, sizeof(*type), run_end, sizeof(*run_end)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    index = run_index(map, address);
    *type = map->runs[index].type;
    *run_end = index + 1u < map->run_count ? map->runs[index + 1u].start :
        (UINT64_C(1) << map->physical_address_bits);
    return LAPISID_STATUS_OK;
}
