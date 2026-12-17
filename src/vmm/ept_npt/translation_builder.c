#include "translation_builder.h"

/* Intel SDM Vol. 3C rev. 092, section 31.3, tables 31-2, 31-4,
 * 31-6 and 31-7: EPT read/write/execute are bits 0/1/2 and the
 * 4-KByte EPT memory type is bits 5:3. Intermediate entries here
 * grant RWX, use no A/D, PAT-overwrite or mode-based controls.
 * AMD64 APM Vol. 2 rev. 3.46, section 5.3.3, figures 5-20 through
 * 5-23: NPT P/RW/US are bits 0/1/2, PWT/PCD/PAT select the PAT
 * index and bit 63 is NX. Intermediate entries permit guest table
 * walks as required by sections 15.25.5 and 15.25.8. A leaf sets P/US,
 * takes R/W from the mapping's write permission and sets NX unless
 * execute was requested, as the EPT leaf takes bits 0..2 from it. */
#define LAPISID_PHYSICAL_ADDRESS_MASK (LAPISID_PHYSICAL_ADDRESS_LIMIT - LAPISID_PAGE_SIZE)
#define LAPISID_EPT_RWX UINT64_C(7)
#define LAPISID_NPT_PRESENT UINT64_C(1)
#define LAPISID_NPT_WRITE UINT64_C(2)
#define LAPISID_NPT_USER UINT64_C(4)
#define LAPISID_NPT_INTERMEDIATE (LAPISID_NPT_PRESENT | LAPISID_NPT_WRITE | LAPISID_NPT_USER)
#define LAPISID_NPT_NX (UINT64_C(1) << 63)

static const uint32_t index_shifts[LAPISID_TRANSLATION_TABLE_COUNT] = {
    39u, 30u, 21u, 12u
};

static int physical_page_is_valid(uint64_t address)
{
    return address % LAPISID_PAGE_SIZE == 0 &&
        address < LAPISID_PHYSICAL_ADDRESS_LIMIT;
}

static int protected_range_is_valid(lapisid_protected_range range)
{
    return physical_page_is_valid(range.base) && range.size != 0 &&
        range.size % LAPISID_PAGE_SIZE == 0 &&
        range.size <= LAPISID_PHYSICAL_ADDRESS_LIMIT &&
        range.base <= LAPISID_PHYSICAL_ADDRESS_LIMIT - range.size;
}

static int address_is_protected(const lapisid_translation_builder *builder,
    uint64_t address)
{
    size_t i;
    for (i = 0; i < builder->protected_range_count; ++i) {
        if (address >= builder->protected_ranges[i].base &&
            address - builder->protected_ranges[i].base <
                builder->protected_ranges[i].size)
            return 1;
    }
    return 0;
}

static size_t find_table(const lapisid_translation_builder *builder,
    uint64_t physical_address)
{
    size_t i;
    for (i = 0; i < builder->table_count; ++i) {
        if (builder->tables[i].physical_address == physical_address)
            return i;
    }
    return LAPISID_TRANSLATION_TABLE_COUNT;
}

static size_t find_mapping(const lapisid_translation_builder *builder,
    uint64_t guest_physical_address)
{
    size_t i;
    for (i = 0; i < builder->mapping_count; ++i) {
        if (builder->mappings[i].guest_physical_address == guest_physical_address)
            return i;
    }
    return SIZE_MAX;
}

static int valid_intermediate_entry(lapisid_backend backend, uint64_t entry)
{
    const uint64_t permissions = backend == LAPISID_BACKEND_VMX ?
        LAPISID_EPT_RWX : LAPISID_NPT_INTERMEDIATE;
    if (entry == 0)
        return 0;
    if ((entry & ~LAPISID_PHYSICAL_ADDRESS_MASK) != permissions)
        return 0;
    return (entry & LAPISID_PHYSICAL_ADDRESS_MASK) != 0;
}

static int mapping_request_is_valid(const lapisid_translation_builder *builder,
    uint64_t guest_physical_address, uint64_t system_physical_address,
    uint8_t permissions, uint8_t cache_attribute,
    int writable_executable_audited)
{
    if (!physical_page_is_valid(guest_physical_address) ||
        !physical_page_is_valid(system_physical_address) ||
        permissions == 0 ||
        (permissions & (uint8_t)~LAPISID_EPT_RWX) != 0 ||
        (permissions & LAPISID_MEMORY_READ) == 0 ||
        (writable_executable_audited != 0 && writable_executable_audited != 1) ||
        address_is_protected(builder, system_physical_address))
        return 0;
    if (builder->backend == LAPISID_BACKEND_VMX) {
        /* UC and WB only. Type 1 (WC) and other values need capability and
         * memory-type review before being admitted. */
        if (cache_attribute != 0 && cache_attribute != 6)
            return 0;
    } else if (cache_attribute > 7u) {
        return 0;
    }
    if ((permissions & (LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE)) ==
            (LAPISID_MEMORY_WRITE | LAPISID_MEMORY_EXECUTE) &&
        !writable_executable_audited)
        return 0;
    return 1;
}

static uint64_t encode_leaf(lapisid_backend backend,
    const lapisid_mapping_record *mapping)
{
    if (backend == LAPISID_BACKEND_VMX) {
        return mapping->system_physical_address |
            (uint64_t)mapping->permissions |
            ((uint64_t)mapping->cache_attribute << 3);
    }
    {
        const uint64_t pat_index = mapping->cache_attribute;
        const uint64_t pat_bits = ((pat_index & UINT64_C(1)) << 3) |
            ((pat_index & UINT64_C(2)) << 3) |
            ((pat_index & UINT64_C(4)) << 5);
        /* R/W follows the requested write permission. Forcing it, as the
         * intermediate encoding does, would make every read-only or
         * read-execute leaf guest-writable and an unaudited R|X request a
         * W+X page that neither the request gate nor the audit reports. */
        const uint64_t writable =
            (mapping->permissions & LAPISID_MEMORY_WRITE) != 0 ?
            LAPISID_NPT_WRITE : 0;
        const uint64_t nx =
            (mapping->permissions & LAPISID_MEMORY_EXECUTE) == 0 ?
            LAPISID_NPT_NX : 0;
        return mapping->system_physical_address | LAPISID_NPT_PRESENT |
            LAPISID_NPT_USER | writable | pat_bits | nx;
    }
}

static int builder_shape_is_valid(const lapisid_translation_builder *builder)
{
    size_t i;
    if (builder == (const lapisid_translation_builder *)0 ||
        builder->initialized != 1 ||
        (builder->backend != LAPISID_BACKEND_VMX &&
         builder->backend != LAPISID_BACKEND_SVM) ||
        builder->table_count == 0 ||
        builder->table_count > LAPISID_TRANSLATION_TABLE_COUNT ||
        builder->mappings == (lapisid_mapping_record *)0 ||
        builder->mapping_count > builder->mapping_capacity ||
        builder->protected_range_count == 0 ||
        builder->protected_range_count > LAPISID_MAX_PROTECTED_RANGES)
        return 0;
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        size_t j;
        if (builder->tables[i].table == (lapisid_translation_table *)0 ||
            (uintptr_t)builder->tables[i].table % LAPISID_PAGE_SIZE != 0 ||
            !physical_page_is_valid(builder->tables[i].physical_address) ||
            !address_is_protected(builder, builder->tables[i].physical_address))
            return 0;
        for (j = i + 1u; j < LAPISID_TRANSLATION_TABLE_COUNT; ++j) {
            if (builder->tables[i].physical_address ==
                builder->tables[j].physical_address)
                return 0;
        }
    }
    return 1;
}

lapisid_status lapisid_translation_builder_initialize(
    lapisid_table_location tables[LAPISID_TRANSLATION_TABLE_COUNT],
    size_t table_capacity, lapisid_mapping_record *mappings,
    size_t mapping_capacity, const lapisid_protected_range *protected_ranges,
    size_t protected_range_count, lapisid_backend backend,
    lapisid_translation_builder *builder)
{
    lapisid_translation_builder candidate = {0};
    size_t i;
    if (tables == (lapisid_table_location *)0 ||
        table_capacity != LAPISID_TRANSLATION_TABLE_COUNT ||
        mappings == (lapisid_mapping_record *)0 || mapping_capacity == 0 ||
        protected_ranges == (const lapisid_protected_range *)0 ||
        protected_range_count == 0 ||
        protected_range_count > LAPISID_MAX_PROTECTED_RANGES ||
        builder == (lapisid_translation_builder *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (backend != LAPISID_BACKEND_VMX && backend != LAPISID_BACKEND_SVM)
        return LAPISID_STATUS_UNSUPPORTED;
    candidate.mappings = mappings;
    candidate.mapping_capacity = mapping_capacity;
    candidate.protected_range_count = protected_range_count;
    for (i = 0; i < protected_range_count; ++i) {
        size_t j;
        if (!protected_range_is_valid(protected_ranges[i]))
            return LAPISID_STATUS_INVALID_ARGUMENT;
        for (j = i + 1u; j < protected_range_count; ++j) {
            const uint64_t a_base = protected_ranges[i].base;
            const uint64_t b_base = protected_ranges[j].base;
            if (a_base < b_base) {
                if (b_base - a_base < protected_ranges[i].size)
                    return LAPISID_STATUS_INVALID_ARGUMENT;
            } else if (a_base - b_base < protected_ranges[j].size) {
                return LAPISID_STATUS_INVALID_ARGUMENT;
            }
        }
        candidate.protected_ranges[i] = protected_ranges[i];
    }
    candidate.backend = backend;
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        size_t j;
        if (tables[i].table == (lapisid_translation_table *)0 ||
            (uintptr_t)tables[i].table % LAPISID_PAGE_SIZE != 0 ||
            !physical_page_is_valid(tables[i].physical_address))
            return LAPISID_STATUS_INVALID_ARGUMENT;
        /* Translation structures must themselves be outside ordinary guest
         * memory; a future mapping must not expose them through an alias. */
        for (j = 0; j < protected_range_count; ++j) {
            if (tables[i].physical_address >= protected_ranges[j].base &&
                tables[i].physical_address - protected_ranges[j].base <
                    protected_ranges[j].size)
                break;
        }
        if (j == protected_range_count)
            return LAPISID_STATUS_INVALID_ARGUMENT;
        for (j = i + 1u; j < LAPISID_TRANSLATION_TABLE_COUNT; ++j) {
            if (tables[i].physical_address == tables[j].physical_address)
                return LAPISID_STATUS_INVALID_ARGUMENT;
        }
        candidate.tables[i] = tables[i];
    }
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        size_t j;
        for (j = 0; j < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++j)
            tables[i].table->entries[j] = 0;
    }
    candidate.table_count = 1;
    candidate.initialized = 1;
    *builder = candidate;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_translation_builder_map_4k(
    lapisid_translation_builder *builder, uint64_t guest_physical_address,
    uint64_t system_physical_address, uint8_t permissions,
    uint8_t cache_attribute, int writable_executable_audited)
{
    lapisid_mapping_record record;
    size_t table_index = 0;
    size_t needed_tables = 0;
    size_t level;
    size_t i;
    if (!builder_shape_is_valid(builder))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!mapping_request_is_valid(builder, guest_physical_address,
            system_physical_address, permissions, cache_attribute,
            writable_executable_audited))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (find_mapping(builder, guest_physical_address) != SIZE_MAX)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (builder->mapping_count >= builder->mapping_capacity)
        return LAPISID_STATUS_UNSUPPORTED;
    for (i = 0; i < builder->mapping_count; ++i) {
        const lapisid_mapping_record *old = &builder->mappings[i];
        if (old->system_physical_address == system_physical_address &&
            (old->permissions != permissions ||
             old->cache_attribute != cache_attribute ||
             old->writable_executable_audited != writable_executable_audited))
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    /* Preflight all levels before the first write. The caller's bounded table
     * budget is four; no silent allocator or partially constructed mapping. */
    for (level = 0; level < LAPISID_TRANSLATION_TABLE_COUNT - 1u; ++level) {
        const size_t index = (size_t)((guest_physical_address >> index_shifts[level]) &
            (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u));
        const uint64_t entry = builder->tables[table_index].table->entries[index];
        if (entry == 0) {
            needed_tables = LAPISID_TRANSLATION_TABLE_COUNT - level - 1u;
            break;
        }
        if (!valid_intermediate_entry(builder->backend, entry))
            return LAPISID_STATUS_AUDIT_REQUIRED;
        table_index = find_table(builder, entry & LAPISID_PHYSICAL_ADDRESS_MASK);
        if (table_index == LAPISID_TRANSLATION_TABLE_COUNT)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    if (needed_tables > LAPISID_TRANSLATION_TABLE_COUNT - builder->table_count)
        return LAPISID_STATUS_UNSUPPORTED;
    if (needed_tables == 0 &&
        builder->tables[table_index].table->entries[
            (size_t)((guest_physical_address >> 12) &
            (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u))] != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;

    table_index = 0;
    for (level = 0; level < LAPISID_TRANSLATION_TABLE_COUNT - 1u; ++level) {
        const size_t index = (size_t)((guest_physical_address >> index_shifts[level]) &
            (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u));
        uint64_t *entry = &builder->tables[table_index].table->entries[index];
        if (*entry == 0) {
            const size_t new_table = builder->table_count;
            const uint64_t permissions_for_backend =
                builder->backend == LAPISID_BACKEND_VMX ?
                LAPISID_EPT_RWX : LAPISID_NPT_INTERMEDIATE;
            *entry = builder->tables[new_table].physical_address |
                permissions_for_backend;
            table_index = new_table;
            builder->table_count++;
        } else {
            table_index = find_table(builder, *entry & LAPISID_PHYSICAL_ADDRESS_MASK);
        }
    }
    record.guest_physical_address = guest_physical_address;
    record.system_physical_address = system_physical_address;
    record.permissions = permissions;
    record.cache_attribute = cache_attribute;
    record.writable_executable_audited = writable_executable_audited;
    builder->tables[table_index].table->entries[
        (size_t)((guest_physical_address >> 12) &
        (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u))] = encode_leaf(builder->backend, &record);
    builder->mappings[builder->mapping_count] = record;
    builder->mapping_count++;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_translation_lookup(
    const lapisid_translation_builder *builder,
    uint64_t guest_physical_address, lapisid_memory_access access,
    uint64_t *system_physical_address)
{
    size_t table_index = 0;
    size_t level;
    size_t mapping_index;
    uint64_t entry;
    if (!builder_shape_is_valid(builder) ||
        system_physical_address == (uint64_t *)0 ||
        !physical_page_is_valid(guest_physical_address) ||
        (access != LAPISID_MEMORY_READ && access != LAPISID_MEMORY_WRITE &&
         access != LAPISID_MEMORY_EXECUTE))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (level = 0; level < LAPISID_TRANSLATION_TABLE_COUNT - 1u; ++level) {
        const size_t index = (size_t)((guest_physical_address >> index_shifts[level]) &
            (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u));
        entry = builder->tables[table_index].table->entries[index];
        if (!valid_intermediate_entry(builder->backend, entry))
            return LAPISID_STATUS_AUDIT_REQUIRED;
        table_index = find_table(builder, entry & LAPISID_PHYSICAL_ADDRESS_MASK);
        if (table_index == LAPISID_TRANSLATION_TABLE_COUNT)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    entry = builder->tables[table_index].table->entries[
        (size_t)((guest_physical_address >> 12) &
        (LAPISID_PAGE_TABLE_ENTRY_COUNT - 1u))];
    mapping_index = find_mapping(builder, guest_physical_address);
    if (mapping_index == SIZE_MAX ||
        entry != encode_leaf(builder->backend, &builder->mappings[mapping_index]) ||
        address_is_protected(builder,
            builder->mappings[mapping_index].system_physical_address))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (((uint32_t)access & builder->mappings[mapping_index].permissions) == 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    *system_physical_address = builder->mappings[mapping_index].system_physical_address;
    return LAPISID_STATUS_OK;
}

static lapisid_status audit_table(const lapisid_translation_builder *builder,
    size_t table_index, size_t level, uint64_t guest_prefix,
    int visited[LAPISID_TRANSLATION_TABLE_COUNT], size_t *leaf_count)
{
    size_t i;
    if (table_index >= builder->table_count || visited[table_index])
        return LAPISID_STATUS_AUDIT_REQUIRED;
    visited[table_index] = 1;
    for (i = 0; i < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++i) {
        const uint64_t entry = builder->tables[table_index].table->entries[i];
        const uint64_t guest_address = guest_prefix |
            ((uint64_t)i << index_shifts[level]);
        if (entry == 0)
            continue;
        if (level < LAPISID_TRANSLATION_TABLE_COUNT - 1u) {
            size_t child;
            lapisid_status status;
            if (!valid_intermediate_entry(builder->backend, entry))
                return LAPISID_STATUS_AUDIT_REQUIRED;
            child = find_table(builder, entry & LAPISID_PHYSICAL_ADDRESS_MASK);
            if (child == LAPISID_TRANSLATION_TABLE_COUNT)
                return LAPISID_STATUS_AUDIT_REQUIRED;
            status = audit_table(builder, child, level + 1u, guest_address,
                visited, leaf_count);
            if (status != LAPISID_STATUS_OK)
                return status;
        } else {
            const size_t mapping_index = find_mapping(builder, guest_address);
            if (mapping_index == SIZE_MAX ||
                !mapping_request_is_valid(builder,
                    builder->mappings[mapping_index].guest_physical_address,
                    builder->mappings[mapping_index].system_physical_address,
                    builder->mappings[mapping_index].permissions,
                    builder->mappings[mapping_index].cache_attribute,
                    builder->mappings[mapping_index].writable_executable_audited) ||
                entry != encode_leaf(builder->backend,
                    &builder->mappings[mapping_index]))
                return LAPISID_STATUS_AUDIT_REQUIRED;
            *leaf_count += 1u;
        }
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_translation_builder_audit(
    const lapisid_translation_builder *builder)
{
    int visited[LAPISID_TRANSLATION_TABLE_COUNT] = {0, 0, 0, 0};
    size_t leaf_count = 0;
    size_t i;
    lapisid_status status;
    if (!builder_shape_is_valid(builder))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = audit_table(builder, 0, 0, 0, visited, &leaf_count);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (leaf_count != builder->mapping_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        size_t j;
        if (i < builder->table_count) {
            if (!visited[i])
                return LAPISID_STATUS_AUDIT_REQUIRED;
        } else {
            for (j = 0; j < LAPISID_PAGE_TABLE_ENTRY_COUNT; ++j) {
                if (builder->tables[i].table->entries[j] != 0)
                    return LAPISID_STATUS_AUDIT_REQUIRED;
            }
        }
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_translation_invalidation_requirement(
    lapisid_backend backend, int address_space_was_active,
    uint32_t active_lp_count, lapisid_invalidation_requirement *requirement)
{
    lapisid_invalidation_requirement result;
    if (requirement == (lapisid_invalidation_requirement *)0 ||
        (address_space_was_active != 0 && address_space_was_active != 1) ||
        (address_space_was_active == 0 && active_lp_count != 0) ||
        (address_space_was_active == 1 && active_lp_count == 0))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (backend != LAPISID_BACKEND_VMX && backend != LAPISID_BACKEND_SVM)
        return LAPISID_STATUS_UNSUPPORTED;
    result = address_space_was_active ?
        LAPISID_INVALIDATE_ALL_ACTIVE_LPS : LAPISID_INVALIDATE_NONE_UNPUBLISHED;
    *requirement = result;
    return LAPISID_STATUS_OK;
}
