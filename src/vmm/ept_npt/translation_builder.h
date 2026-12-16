#ifndef LAPISID_TRANSLATION_BUILDER_H
#define LAPISID_TRANSLATION_BUILDER_H

#include "../core/lapisid_vmm.h"

#define LAPISID_PAGE_SIZE UINT64_C(4096)
#define LAPISID_PAGE_TABLE_ENTRY_COUNT 512u
#define LAPISID_TRANSLATION_TABLE_COUNT 4u
#define LAPISID_MAX_PROTECTED_RANGES 16u
#define LAPISID_PHYSICAL_ADDRESS_LIMIT (UINT64_C(1) << 48)

typedef enum {
    LAPISID_MEMORY_READ = 1,
    LAPISID_MEMORY_WRITE = 2,
    LAPISID_MEMORY_EXECUTE = 4
} lapisid_memory_access;

typedef enum {
    LAPISID_INVALIDATE_NONE_UNPUBLISHED = 0,
    LAPISID_INVALIDATE_ALL_ACTIVE_LPS = 1
} lapisid_invalidation_requirement;

typedef struct {
    uint64_t base;
    uint64_t size;
} lapisid_protected_range;

#if defined(_MSC_VER) && !defined(__clang__)
#define LAPISID_PAGE_ALIGN __declspec(align(4096))
#else
#define LAPISID_PAGE_ALIGN __attribute__((aligned(4096)))
#endif

typedef struct LAPISID_PAGE_ALIGN {
    uint64_t entries[LAPISID_PAGE_TABLE_ENTRY_COUNT];
} lapisid_translation_table;

typedef struct {
    lapisid_translation_table *table;
    uint64_t physical_address;
} lapisid_table_location;

typedef struct {
    uint64_t guest_physical_address;
    uint64_t system_physical_address;
    uint8_t permissions;
    uint8_t cache_attribute;
    int writable_executable_audited;
} lapisid_mapping_record;

typedef struct {
    lapisid_table_location tables[LAPISID_TRANSLATION_TABLE_COUNT];
    uint32_t table_count;
    lapisid_mapping_record *mappings;
    size_t mapping_count;
    size_t mapping_capacity;
    lapisid_protected_range protected_ranges[LAPISID_MAX_PROTECTED_RANGES];
    size_t protected_range_count;
    lapisid_backend backend;
    int initialized;
} lapisid_translation_builder;

/* Four-level, 4-KByte-only EPT/NPT construction for an unpublished address
 * space. All four table allocations are supplied by the caller. Their virtual
 * addresses and physical addresses must be 4-KByte aligned and each physical
 * table must be inside the protected ranges. This module neither allocates nor
 * publishes tables, touches CR3/EPTP/nCR3, or executes a TLB invalidation.
 *
 * EPT cache_attribute is the architectural EPT memory type; only UC (0) and
 * WB (6) are accepted. NPT cache_attribute is the PAT index (0..7), whose
 * effective type must be audited against host/guest PAT and MTRRs separately.
 * RWX mappings require an explicit per-mapping W^X audit flag. */
lapisid_status lapisid_translation_builder_initialize(
    lapisid_table_location tables[LAPISID_TRANSLATION_TABLE_COUNT],
    size_t table_capacity, lapisid_mapping_record *mappings,
    size_t mapping_capacity, const lapisid_protected_range *protected_ranges,
    size_t protected_range_count, lapisid_backend backend,
    lapisid_translation_builder *builder);

/* Adds a mapping transactionally. Alias GPAs for one system page must have
 * identical permissions and cache attributes. Protected pages cannot be used
 * as guest destinations. Existing GPAs, large pages, malformed entries and
 * capacity exhaustion are rejected without partial table writes. */
lapisid_status lapisid_translation_builder_map_4k(
    lapisid_translation_builder *builder, uint64_t guest_physical_address,
    uint64_t system_physical_address, uint8_t permissions,
    uint8_t cache_attribute, int writable_executable_audited);

/* Looks up exactly one access type. Missing/denied/corrupt translations return
 * AUDIT_REQUIRED and leave system_physical_address unchanged. */
lapisid_status lapisid_translation_lookup(
    const lapisid_translation_builder *builder,
    uint64_t guest_physical_address, lapisid_memory_access access,
    uint64_t *system_physical_address);

/* Walks the sparse four-table tree, checks every emitted entry against the
 * mapping log, rejects extra/corrupt entries, and verifies that no mapped page
 * intersects a protected range. It never executes a hardware flush. */
lapisid_status lapisid_translation_builder_audit(
    const lapisid_translation_builder *builder);

/* Planning only, not a flush. Intel section 31.4.3.4 requires the applicable
 * INVEPT operation and cross-LP TLB shootdown after published EPT changes.
 * AMD sections 15.16.1 and 15.25 require explicit guest TLB invalidation;
 * the runtime must select the supported ASID-scoped mechanism or conservative
 * whole-TLB fallback. A newly built, never-published hierarchy needs no flush.
 * Any changed active hierarchy is conservatively considered visible to every
 * active LP. The requirement is unchanged on invalid arguments. */
lapisid_status lapisid_translation_invalidation_requirement(
    lapisid_backend backend, int address_space_was_active,
    uint32_t active_lp_count, lapisid_invalidation_requirement *requirement);

#endif
