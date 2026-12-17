#include "npt_space.h"

/* Nested entry bits; npt_space.h gives the APM sections. */
#define NPTE_PRESENT (UINT64_C(1) << 0)
#define NPTE_WRITE (UINT64_C(1) << 1)
#define NPTE_USER (UINT64_C(1) << 2)
#define NPTE_PWT (UINT64_C(1) << 3)
#define NPTE_PCD (UINT64_C(1) << 4)
#define NPTE_ACCESSED (UINT64_C(1) << 5)
#define NPTE_DIRTY (UINT64_C(1) << 6)
#define NPTE_LARGE (UINT64_C(1) << 7)  /* PS, in a PDE */
#define NPTE_PAT_4K (UINT64_C(1) << 7) /* PAT, in a PTE */
#define NPTE_PAT_2M (UINT64_C(1) << 12) /* PAT, in a PDE with PS */
#define NPTE_NX (UINT64_C(1) << 63)
#define NPTE_TABLE_FLAGS (NPTE_PRESENT | NPTE_WRITE | NPTE_USER | NPTE_ACCESSED)
/* Address fields: bits 51:12 of a table entry or PTE, 51:21 of a 2-MByte
 * PDE. Bits 20:13 of a 2-MByte PDE are MBZ and in neither mask. */
#define NPTE_FRAME_4K UINT64_C(0x000ffffffffff000)
#define NPTE_FRAME_2M UINT64_C(0x000fffffffe00000)

#define LEVEL_PML4 0u
#define LEVEL_PD 2u
#define LEVEL_PT 3u

static const uint32_t level_shift[LAPISID_NPT_LEVEL_COUNT] = {
    39u, 30u, 21u, 12u
};

typedef enum {
    SLOT_EMPTY = 0,
    SLOT_LEAF = 1,
    SLOT_TABLE = 2
} slot_kind;

typedef enum {
    WALK_COUNT = 0,
    WALK_BUILD = 1,
    WALK_AUDIT = 2
} walk_mode;

typedef struct {
    const lapisid_npt_space *space;
    walk_mode mode;
    uint32_t next;  /* pool index of the next table handed out */
    uint32_t limit; /* tables available: indexes below limit */
    int failed;
} walk_state;

static uint64_t level_span(uint32_t level)
{
    return UINT64_C(1) << level_shift[level];
}

static size_t entry_index(uint64_t address, uint32_t level)
{
    return (size_t)((address >> level_shift[level]) &
                    (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u));
}

/* The smallest of the effective width, the guest width and 48. */
static uint32_t address_bits_for(const lapisid_svm_capability *capability)
{
    uint32_t bits = capability->effective_physical_address_bits;
    if (capability->guest_physical_address_bits < bits)
        bits = capability->guest_physical_address_bits;
    return bits < LAPISID_NPT_ADDRESS_BITS_MAX ? bits :
        LAPISID_NPT_ADDRESS_BITS_MAX;
}

uint32_t lapisid_npt_space_address_bits(
    const lapisid_svm_capability *capability)
{
    if (lapisid_svm_capability_check(capability) != LAPISID_STATUS_OK)
        return 0;
    return address_bits_for(capability);
}

/* Overflow-free test for two non-empty byte ranges. */
static int bytes_overlap(const void *a, size_t a_size, const void *b,
                         size_t b_size)
{
    const uintptr_t x = (uintptr_t)a;
    const uintptr_t y = (uintptr_t)b;
    if (a_size == 0 || b_size == 0)
        return 0;
    if (x >= y)
        return x - y < b_size;
    return y - x < a_size;
}

static int regions_are_valid(const lapisid_npt_region *regions,
                             uint32_t count, uint32_t address_bits)
{
    const uint64_t limit = UINT64_C(1) << address_bits;
    const uint8_t write_execute =
        (uint8_t)(LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE);
    uint64_t previous_end = 0;
    uint32_t i;
    if (count == 0 || count > LAPISID_NPT_MAX_REGIONS)
        return 0;
    for (i = 0; i < count; ++i) {
        const lapisid_npt_region *region = &regions[i];
        uint32_t k;
        if (region->base % LAPISID_PAGE_SIZE != 0 || region->size == 0 ||
            region->size % LAPISID_PAGE_SIZE != 0 || region->base >= limit ||
            region->size > limit - region->base ||
            (i != 0 && region->base < previous_end))
            return 0;
        if ((region->permissions & LAPISID_MEMORY_READ) == 0 ||
            (region->permissions & (uint8_t)~(LAPISID_MEMORY_READ |
                LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE)) != 0 ||
            region->writable_executable_audited > 1u ||
            ((region->permissions & write_execute) == write_execute &&
             region->writable_executable_audited != 1u) ||
            region->pat_index > 7u)
            return 0;
        for (k = 0; k < sizeof(region->reserved); ++k) {
            if (region->reserved[k] != 0)
                return 0;
        }
        previous_end = region->base + region->size;
    }
    return 1;
}

/* Page aligned, nonzero, ascending and disjoint, below 2^bits: what the
 * ledger's ranges are (page_ownership.h). */
static int protected_ranges_are_valid(const lapisid_npt_space *space)
{
    const uint64_t limit =
        UINT64_C(1) << space->effective_physical_address_bits;
    uint32_t i;
    for (i = 0; i < space->protected_range_count; ++i) {
        const lapisid_protected_range *range = &space->protected_ranges[i];
        if (range->base % LAPISID_PAGE_SIZE != 0 || range->size == 0 ||
            range->size % LAPISID_PAGE_SIZE != 0 || range->base >= limit ||
            range->size > limit - range->base)
            return 0;
        if (i != 0) {
            const lapisid_protected_range *previous =
                &space->protected_ranges[i - 1u];
            if (range->base <= previous->base ||
                range->base - previous->base < previous->size)
                return 0;
        }
    }
    return 1;
}

static int address_is_protected(const lapisid_npt_space *space,
                                uint64_t address)
{
    uint32_t i;
    for (i = 0; i < space->protected_range_count; ++i) {
        if (address >= space->protected_ranges[i].base &&
            address - space->protected_ranges[i].base <
                space->protected_ranges[i].size)
            return 1;
    }
    return 0;
}

/* Whether a protected page lies in [start, end). */
static int protected_overlaps(const lapisid_npt_space *space, uint64_t start,
                              uint64_t end)
{
    uint32_t i;
    for (i = 0; i < space->protected_range_count; ++i) {
        const lapisid_protected_range *range = &space->protected_ranges[i];
        /* Ranges end below 2^52, so the sum cannot wrap. */
        if (range->base < end && start < range->base + range->size)
            return 1;
    }
    return 0;
}

/* Whether the protected ranges cover all of [start, end); they are
 * ascending and disjoint. */
static int protected_covers(const lapisid_npt_space *space, uint64_t start,
                            uint64_t end)
{
    uint64_t cursor = start;
    uint32_t i;
    for (i = 0; i < space->protected_range_count && cursor < end; ++i) {
        const lapisid_protected_range *range = &space->protected_ranges[i];
        const uint64_t range_end = range->base + range->size;
        if (range_end <= cursor)
            continue;
        if (range->base > cursor)
            return 0;
        cursor = range_end;
    }
    return cursor >= end;
}

/* Index of the first region ending above address, or region_count. Region
 * ends ascend with their bases. */
static uint32_t first_region_above(const lapisid_npt_space *space,
                                   uint64_t address)
{
    uint32_t low = 0;
    uint32_t high = space->region_count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2u;
        const lapisid_npt_region *region = &space->regions[middle];
        if (region->base + region->size > address)
            high = middle;
        else
            low = middle + 1u;
    }
    return low;
}

/* What the slot for the block at base of this level holds:
 * - a leaf (2 MBytes at the PD level, 4 KBytes at the PT level) when one
 *   region covers the whole block and no protected page lies in it;
 * - a table when some page of the block is mapped but no leaf fits;
 * - nothing otherwise. PML4 and PDPT slots are never leaves. */
static slot_kind classify(const lapisid_npt_space *space, uint32_t level,
                          uint64_t base, uint32_t *region_index)
{
    const uint64_t end = base + level_span(level);
    uint32_t r = first_region_above(space, base);
    if (r == space->region_count || space->regions[r].base >= end)
        return SLOT_EMPTY;
    if (level >= LEVEL_PD && space->regions[r].base <= base &&
        space->regions[r].base + space->regions[r].size >= end &&
        !protected_overlaps(space, base, end)) {
        *region_index = r;
        return SLOT_LEAF;
    }
    /* A page that is not a leaf is not mapped. */
    if (level == LEVEL_PT)
        return SLOT_EMPTY;
    for (; r < space->region_count && space->regions[r].base < end; ++r) {
        const lapisid_npt_region *region = &space->regions[r];
        const uint64_t first = region->base > base ? region->base : base;
        const uint64_t region_end = region->base + region->size;
        const uint64_t last = region_end < end ? region_end : end;
        if (!protected_covers(space, first, last))
            return SLOT_TABLE;
    }
    return SLOT_EMPTY;
}

static uint64_t encode_leaf(uint32_t level, uint64_t address,
                            const lapisid_npt_region *region)
{
    uint64_t entry = address | NPTE_PRESENT | NPTE_USER | NPTE_ACCESSED;
    if ((region->pat_index & 1u) != 0)
        entry |= NPTE_PWT;
    if ((region->pat_index & 2u) != 0)
        entry |= NPTE_PCD;
    if ((region->pat_index & 4u) != 0)
        entry |= level == LEVEL_PT ? NPTE_PAT_4K : NPTE_PAT_2M;
    if ((region->permissions & LAPISID_MEMORY_WRITE) != 0)
        entry |= NPTE_WRITE | NPTE_DIRTY;
    if ((region->permissions & LAPISID_MEMORY_EXECUTE) == 0)
        entry |= NPTE_NX;
    if (level == LEVEL_PD)
        entry |= NPTE_LARGE;
    return entry;
}

/* Visits the 512 slots of one table in order and descends into each table
 * slot at once, so child tables are handed out depth first. COUNT reads
 * and writes no table, BUILD writes every slot, AUDIT compares every slot. */
static void walk_table(walk_state *walk, uint32_t level, uint64_t base,
                       uint32_t table)
{
    const lapisid_npt_space *space = walk->space;
    uint32_t i;
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT && !walk->failed; ++i) {
        const uint64_t slot = base + ((uint64_t)i << level_shift[level]);
        uint32_t region = 0;
        uint32_t child = 0;
        uint64_t expected = 0;
        const slot_kind kind = classify(space, level, slot, &region);
        if (kind == SLOT_LEAF) {
            expected = encode_leaf(level, slot, &space->regions[region]);
        } else if (kind == SLOT_TABLE) {
            if (walk->next >= walk->limit) {
                walk->failed = 1;
                return;
            }
            child = walk->next++;
            if (walk->mode != WALK_COUNT)
                expected = space->pool[child].physical_address |
                    NPTE_TABLE_FLAGS;
        }
        if (walk->mode == WALK_BUILD) {
            space->pool[table].table->entries[i] = expected;
        } else if (walk->mode == WALK_AUDIT &&
                   space->pool[table].table->entries[i] != expected) {
            walk->failed = 1;
            return;
        }
        if (kind == SLOT_TABLE)
            walk_table(walk, level + 1u, slot, child);
    }
}

/* Tables the space needs, the root included; 0 above limit. */
static uint32_t count_tables(const lapisid_npt_space *space, uint32_t limit)
{
    walk_state walk;
    walk.space = space;
    walk.mode = WALK_COUNT;
    walk.next = 1;
    walk.limit = limit;
    walk.failed = 0;
    walk_table(&walk, LEVEL_PML4, 0, 0);
    return walk.failed ? 0u : walk.next;
}

/* Every check of the inputs required_tables and build share, after their
 * NULL checks; on OK the mapping width is in *address_bits. */
static lapisid_status check_common(const lapisid_svm_capability *capability,
                                   const lapisid_page_ledger *ledger,
                                   const lapisid_npt_region *regions,
                                   uint32_t region_count,
                                   uint32_t *address_bits)
{
    lapisid_status status = lapisid_svm_capability_check(capability);
    uint32_t bits;
    if (status != LAPISID_STATUS_OK)
        return status;
    status = lapisid_page_ledger_audit(ledger);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (ledger->backend != LAPISID_BACKEND_SVM ||
        ledger->physical_address_bits !=
            capability->effective_physical_address_bits ||
        ledger->logical_processor_count != capability->logical_processor_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    bits = address_bits_for(capability);
    if (!regions_are_valid(regions, region_count, bits))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    *address_bits = bits;
    return LAPISID_STATUS_OK;
}

/* The description build writes; built stays 0 until the end of build. */
static void describe(lapisid_npt_space *space,
                     const lapisid_svm_capability *capability,
                     const lapisid_page_ledger *ledger,
                     const lapisid_npt_region *regions, uint32_t region_count,
                     lapisid_table_location *pool, uint32_t pool_capacity,
                     uint32_t address_bits)
{
    uint32_t i;
    space->pool = pool;
    space->regions = regions;
    for (i = 0; i < LAPISID_MAX_PROTECTED_RANGES; ++i) {
        if (i < ledger->range_count) {
            space->protected_ranges[i] = ledger->ranges[i];
        } else {
            space->protected_ranges[i].base = 0;
            space->protected_ranges[i].size = 0;
        }
    }
    space->root_pa = pool != (lapisid_table_location *)0 ?
        pool[0].physical_address : UINT64_C(0);
    space->pool_capacity = pool_capacity;
    space->table_count = 0;
    space->region_count = region_count;
    space->protected_range_count = ledger->range_count;
    space->effective_physical_address_bits =
        capability->effective_physical_address_bits;
    space->address_bits = address_bits;
    space->built = 0;
}

lapisid_status lapisid_npt_space_required_tables(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, uint32_t *table_count)
{
    lapisid_npt_space candidate;
    lapisid_status status;
    uint32_t bits = 0;
    uint32_t needed;
    if (capability == (const lapisid_svm_capability *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        regions == (const lapisid_npt_region *)0 ||
        table_count == (uint32_t *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = check_common(capability, ledger, regions, region_count, &bits);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (bytes_overlap(table_count, sizeof(*table_count), regions,
                      (size_t)region_count * sizeof(*regions)) ||
        bytes_overlap(table_count, sizeof(*table_count), ledger,
                      sizeof(*ledger)) ||
        bytes_overlap(table_count, sizeof(*table_count), ledger->records,
                      ledger->record_count * sizeof(*ledger->records)) ||
        bytes_overlap(table_count, sizeof(*table_count), capability,
                      sizeof(*capability)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    describe(&candidate, capability, ledger, regions, region_count,
             (lapisid_table_location *)0, 0, bits);
    needed = count_tables(&candidate, LAPISID_NPT_MAX_POOL_TABLES);
    if (needed == 0)
        return LAPISID_STATUS_UNSUPPORTED;
    *table_count = needed;
    return LAPISID_STATUS_OK;
}

/* Whether the page at address of the given size overlaps an input build
 * keeps reading or referring to. */
static int overlaps_inputs(const void *address, size_t size,
                           const lapisid_svm_capability *capability,
                           const lapisid_page_ledger *ledger,
                           const lapisid_npt_region *regions,
                           uint32_t region_count,
                           const lapisid_table_location *pool,
                           uint32_t pool_capacity)
{
    return bytes_overlap(address, size, pool,
                         (size_t)pool_capacity * sizeof(*pool)) ||
        bytes_overlap(address, size, regions,
                      (size_t)region_count * sizeof(*regions)) ||
        bytes_overlap(address, size, ledger, sizeof(*ledger)) ||
        bytes_overlap(address, size, ledger->records,
                      ledger->record_count * sizeof(*ledger->records)) ||
        bytes_overlap(address, size, capability, sizeof(*capability));
}

lapisid_status lapisid_npt_space_build(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_table_location *pool,
    uint32_t pool_capacity, lapisid_npt_space *space)
{
    lapisid_npt_space candidate;
    walk_state walk;
    lapisid_status status;
    uint32_t bits = 0;
    uint32_t needed;
    uint32_t i;
    if (capability == (const lapisid_svm_capability *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        regions == (const lapisid_npt_region *)0 ||
        pool == (lapisid_table_location *)0 ||
        space == (lapisid_npt_space *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = check_common(capability, ledger, regions, region_count, &bits);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (pool_capacity == 0 || pool_capacity > LAPISID_NPT_MAX_POOL_TABLES)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (i = 0; i < pool_capacity; ++i) {
        const uintptr_t table = (uintptr_t)pool[i].table;
        const uint64_t physical = pool[i].physical_address;
        /* A root at PA 0 could never be published: the VMCB refuses
         * N_CR3 0 (vmcb.h). Addresses ascend, so only pool[0] can be 0. */
        if (table == 0 || table % LAPISID_PAGE_SIZE != 0 || physical == 0 ||
            physical % LAPISID_PAGE_SIZE != 0 ||
            (physical >> capability->effective_physical_address_bits) != 0 ||
            (i != 0 &&
             (table <= (uintptr_t)pool[i - 1u].table ||
              physical <= pool[i - 1u].physical_address)) ||
            overlaps_inputs(pool[i].table, sizeof(*pool[i].table), capability,
                            ledger, regions, region_count, pool,
                            pool_capacity) ||
            bytes_overlap(pool[i].table, sizeof(*pool[i].table), space,
                          sizeof(*space)))
            return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    if (overlaps_inputs(space, sizeof(*space), capability, ledger, regions,
                        region_count, pool, pool_capacity))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = lapisid_page_ledger_check_table_pool(ledger, pool,
                                                  pool_capacity);
    if (status != LAPISID_STATUS_OK)
        return status;
    describe(&candidate, capability, ledger, regions, region_count, pool,
             pool_capacity, bits);
    needed = count_tables(&candidate, pool_capacity);
    if (needed == 0)
        return LAPISID_STATUS_UNSUPPORTED;
    /* First write. Every pool table is cleared, so the tables after the
     * tree are zero as the audit requires. */
    for (i = 0; i < pool_capacity; ++i) {
        size_t j;
        for (j = 0; j < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++j)
            pool[i].table->entries[j] = 0;
    }
    walk.space = &candidate;
    walk.mode = WALK_BUILD;
    walk.next = 1;
    walk.limit = needed;
    walk.failed = 0;
    walk_table(&walk, LEVEL_PML4, 0, 0);
    /* The build walk classifies exactly as the count did, so it cannot run
     * out of tables or end elsewhere; the limit only bounds every write to
     * the pool. Should it ever disagree, the pool is cleared again and the
     * space stays undescribed. */
    if (walk.failed || walk.next != needed) {
        for (i = 0; i < pool_capacity; ++i) {
            size_t j;
            for (j = 0; j < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++j)
                pool[i].table->entries[j] = 0;
        }
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    candidate.table_count = needed;
    candidate.built = 1;
    *space = candidate;
    return LAPISID_STATUS_OK;
}

/* The scalar fields build writes, before any array is read. */
static int space_shape_is_valid(const lapisid_npt_space *space)
{
    return space != (const lapisid_npt_space *)0 && space->built == 1 &&
        space->pool != (lapisid_table_location *)0 &&
        space->regions != (const lapisid_npt_region *)0 &&
        space->root_pa != 0 &&
        space->pool_capacity != 0 &&
        space->pool_capacity <= LAPISID_NPT_MAX_POOL_TABLES &&
        space->table_count != 0 &&
        space->table_count <= space->pool_capacity &&
        space->region_count != 0 &&
        space->region_count <= LAPISID_NPT_MAX_REGIONS &&
        space->protected_range_count != 0 &&
        space->protected_range_count <= LAPISID_MAX_PROTECTED_RANGES &&
        space->effective_physical_address_bits != 0 &&
        space->effective_physical_address_bits <=
            LAPISID_PHYSICAL_ADDRESS_BITS_MAX &&
        space->address_bits != 0 &&
        space->address_bits <= LAPISID_NPT_ADDRESS_BITS_MAX &&
        space->address_bits <= space->effective_physical_address_bits;
}

/* The arrays the description refers to, under build's rules. */
static int description_is_valid(const lapisid_npt_space *space)
{
    uint32_t i;
    if (!regions_are_valid(space->regions, space->region_count,
                           space->address_bits) ||
        !protected_ranges_are_valid(space) ||
        space->root_pa != space->pool[0].physical_address)
        return 0;
    for (i = LAPISID_MAX_PROTECTED_RANGES; i > space->protected_range_count;
         --i) {
        if (space->protected_ranges[i - 1u].base != 0 ||
            space->protected_ranges[i - 1u].size != 0)
            return 0;
    }
    for (i = 0; i < space->pool_capacity; ++i) {
        const uintptr_t table = (uintptr_t)space->pool[i].table;
        const uint64_t physical = space->pool[i].physical_address;
        if (table == 0 || table % LAPISID_PAGE_SIZE != 0 ||
            physical % LAPISID_PAGE_SIZE != 0 ||
            (physical >> space->effective_physical_address_bits) != 0 ||
            !address_is_protected(space, physical) ||
            (i != 0 &&
             (table <= (uintptr_t)space->pool[i - 1u].table ||
              physical <= space->pool[i - 1u].physical_address)))
            return 0;
    }
    return 1;
}

lapisid_status lapisid_npt_space_audit(const lapisid_npt_space *space)
{
    walk_state walk;
    uint32_t i;
    if (!space_shape_is_valid(space))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!description_is_valid(space))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    walk.space = space;
    walk.mode = WALK_AUDIT;
    walk.next = 1;
    walk.limit = space->table_count;
    walk.failed = 0;
    walk_table(&walk, LEVEL_PML4, 0, 0);
    if (walk.failed || walk.next != space->table_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = space->table_count; i < space->pool_capacity; ++i) {
        size_t j;
        for (j = 0; j < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++j) {
            if (space->pool[i].table->entries[j] != 0)
                return LAPISID_STATUS_AUDIT_REQUIRED;
        }
    }
    return LAPISID_STATUS_OK;
}

/* Index of the table in use at physical_address, or UINT32_MAX. Pool
 * addresses ascend. */
static uint32_t find_table(const lapisid_npt_space *space,
                           uint64_t physical_address)
{
    uint32_t low = 0;
    uint32_t high = space->table_count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2u;
        const uint64_t candidate = space->pool[middle].physical_address;
        if (candidate == physical_address)
            return middle;
        if (candidate < physical_address)
            low = middle + 1u;
        else
            high = middle;
    }
    return UINT32_MAX;
}

/* A leaf exactly as build writes one: no bit outside the address field and
 * the leaf flags, P, U/S and A set, D equal to R/W, PS at the PD level, and
 * an address below the space's width. */
static lapisid_status decode_leaf(const lapisid_npt_space *space,
                                  uint32_t level, uint64_t entry,
                                  uint64_t guest_physical_address,
                                  lapisid_memory_access access,
                                  uint64_t *system_physical_address)
{
    const uint64_t frame_mask = level == LEVEL_PT ? NPTE_FRAME_4K :
        NPTE_FRAME_2M;
    const uint64_t flags = NPTE_PRESENT | NPTE_WRITE | NPTE_USER |
        NPTE_PWT | NPTE_PCD | NPTE_ACCESSED | NPTE_DIRTY | NPTE_NX |
        (level == LEVEL_PT ? NPTE_PAT_4K : (NPTE_LARGE | NPTE_PAT_2M));
    const uint64_t required = NPTE_PRESENT | NPTE_USER | NPTE_ACCESSED |
        (level == LEVEL_PT ? UINT64_C(0) : NPTE_LARGE);
    const uint64_t frame = entry & frame_mask;
    if ((entry & ~(frame_mask | flags)) != 0 ||
        (entry & required) != required ||
        ((entry & NPTE_WRITE) != 0) != ((entry & NPTE_DIRTY) != 0) ||
        (frame >> space->address_bits) != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if ((access == LAPISID_MEMORY_WRITE && (entry & NPTE_WRITE) == 0) ||
        (access == LAPISID_MEMORY_EXECUTE && (entry & NPTE_NX) != 0))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    *system_physical_address = frame |
        (guest_physical_address & (level_span(level) - 1u));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_npt_space_lookup(const lapisid_npt_space *space,
    uint64_t guest_physical_address, lapisid_memory_access access,
    uint64_t *system_physical_address)
{
    uint32_t table = 0;
    uint32_t level;
    if (!space_shape_is_valid(space) ||
        system_physical_address == (uint64_t *)0 ||
        guest_physical_address % LAPISID_PAGE_SIZE != 0 ||
        (guest_physical_address >> LAPISID_NPT_ADDRESS_BITS_MAX) != 0 ||
        (access != LAPISID_MEMORY_READ && access != LAPISID_MEMORY_WRITE &&
         access != LAPISID_MEMORY_EXECUTE))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (level = LEVEL_PML4; level < LEVEL_PT; ++level) {
        const uint64_t entry = space->pool[table].table->entries[
            entry_index(guest_physical_address, level)];
        if (level == LEVEL_PD && (entry & NPTE_LARGE) != 0)
            return decode_leaf(space, LEVEL_PD, entry, guest_physical_address,
                               access, system_physical_address);
        if ((entry & ~NPTE_FRAME_4K) != NPTE_TABLE_FLAGS)
            return LAPISID_STATUS_AUDIT_REQUIRED;
        table = find_table(space, entry & NPTE_FRAME_4K);
        if (table == UINT32_MAX)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    return decode_leaf(space, LEVEL_PT,
        space->pool[table].table->entries[
            entry_index(guest_physical_address, LEVEL_PT)],
        guest_physical_address, access, system_physical_address);
}

lapisid_status lapisid_npt_space_check_binding(
    const lapisid_npt_space *space, const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger)
{
    lapisid_status status;
    uint32_t i;
    if (space == (const lapisid_npt_space *)0 ||
        capability == (const lapisid_svm_capability *)0 ||
        ledger == (const lapisid_page_ledger *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = lapisid_svm_capability_check(capability);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_npt_space_audit(space);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_audit(ledger);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (ledger->backend != LAPISID_BACKEND_SVM ||
        ledger->physical_address_bits !=
            capability->effective_physical_address_bits ||
        ledger->logical_processor_count !=
            capability->logical_processor_count ||
        space->effective_physical_address_bits !=
            capability->effective_physical_address_bits ||
        space->address_bits != address_bits_for(capability) ||
        space->protected_range_count != ledger->range_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = 0; i < ledger->range_count; ++i) {
        if (space->protected_ranges[i].base != ledger->ranges[i].base ||
            space->protected_ranges[i].size != ledger->ranges[i].size)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    return lapisid_page_ledger_check_table_pool(ledger, space->pool,
                                                space->pool_capacity);
}
