#include "page_ownership.h"

typedef struct {
    uint32_t min_pages;
    uint32_t max_pages;
    int per_lp;
    int one_claim; /* one claim in the ledger, or one per LP if per_lp */
} owner_rule;

static int owner_is_valid(uint32_t owner)
{
    return owner >= LAPISID_PAGE_HYPERVISOR_IMAGE &&
        owner <= LAPISID_PAGE_HOST_STACK;
}

/* The table in page_ownership.h; owner must be valid. */
static owner_rule rule_for(lapisid_backend backend, uint32_t owner)
{
    const int svm = backend == LAPISID_BACKEND_SVM;
    owner_rule rule = {1u, 1u, 0, 0};
    switch (owner) {
    case LAPISID_PAGE_HYPERVISOR_IMAGE:
        rule.max_pages = LAPISID_PAGE_CLAIM_MAX_PAGES;
        break;
    case LAPISID_PAGE_MSR_PERMISSION_MAP:
        rule.min_pages = rule.max_pages = svm ? 2u : 1u;
        rule.one_claim = 1;
        break;
    case LAPISID_PAGE_IO_PERMISSION_MAP:
        rule.min_pages = rule.max_pages = svm ? 3u : 2u;
        rule.one_claim = 1;
        break;
    case LAPISID_PAGE_CONTROL_PAGE:
    case LAPISID_PAGE_HOST_STATE:
        rule.per_lp = 1;
        rule.one_claim = 1;
        break;
    case LAPISID_PAGE_HOST_STACK:
        rule.max_pages = LAPISID_PAGE_CLAIM_MAX_PAGES;
        rule.per_lp = 1;
        rule.one_claim = 1;
        break;
    default: /* TRANSLATION_TABLE: one page per claim, any number */
        break;
    }
    return rule;
}

static int claim_fits_rule(const lapisid_page_ledger *ledger,
                           uint32_t page_count, uint32_t owner,
                           uint32_t logical_processor_index)
{
    owner_rule rule;
    if (!owner_is_valid(owner))
        return 0;
    rule = rule_for(ledger->backend, owner);
    if (page_count < rule.min_pages || page_count > rule.max_pages)
        return 0;
    if (rule.per_lp)
        return logical_processor_index < ledger->logical_processor_count;
    return logical_processor_index == LAPISID_LP_INDEX_UNKNOWN;
}

static int record_is_free(const lapisid_page_record *record)
{
    return record->owner == LAPISID_PAGE_FREE && record->claim_pages == 0 &&
        record->reserved == 0 &&
        record->logical_processor_index == LAPISID_LP_INDEX_UNKNOWN;
}

/* Index of the range holding address, or range_count. */
static uint32_t find_range(const lapisid_page_ledger *ledger, uint64_t address)
{
    uint32_t i;
    for (i = 0; i < ledger->range_count; ++i) {
        if (address >= ledger->ranges[i].base &&
            address - ledger->ranges[i].base < ledger->ranges[i].size)
            return i;
    }
    return ledger->range_count;
}

static size_t record_index(const lapisid_page_ledger *ledger, uint32_t range,
                           uint64_t address)
{
    return ledger->first_record[range] +
        (size_t)((address - ledger->ranges[range].base) / LAPISID_PAGE_SIZE);
}

/* Whether owner already has a claim for LP. Exact on an intact ledger,
 * where a record holds a page count only at a claim's start. */
static int owner_has_claim(const lapisid_page_ledger *ledger, uint32_t owner,
                           uint32_t logical_processor_index)
{
    size_t i;
    for (i = 0; i < ledger->record_count; ++i) {
        const lapisid_page_record *record = &ledger->records[i];
        if (record->owner == owner && record->claim_pages != 0 &&
            record->logical_processor_index == logical_processor_index)
            return 1;
    }
    return 0;
}

/* Overflow-free test for two non-empty byte ranges. */
static int ranges_overlap(uintptr_t a, size_t a_size, uintptr_t b,
                          size_t b_size)
{
    if (a_size == 0 || b_size == 0)
        return 0;
    if (a >= b)
        return a - b < b_size;
    return b - a < a_size;
}

static int ledger_arguments_are_valid(lapisid_backend backend,
                                      uint32_t physical_address_bits,
                                      uint32_t logical_processor_count)
{
    return (backend == LAPISID_BACKEND_SVM || backend == LAPISID_BACKEND_VMX) &&
        physical_address_bits != 0 && physical_address_bits <= 52u &&
        logical_processor_count != 0 &&
        logical_processor_count <= LAPISID_LP_MAX_COUNT;
}

/* Range i: page aligned with nonzero size, ending at or below limit, and
 * strictly above range i - 1 without overlapping it (adjacent is fine). */
static int range_is_valid(const lapisid_protected_range *ranges, uint32_t i,
                          uint64_t limit)
{
    const lapisid_protected_range range = ranges[i];
    if (range.base % LAPISID_PAGE_SIZE != 0 || range.size == 0 ||
        range.size % LAPISID_PAGE_SIZE != 0 || range.base >= limit ||
        range.size > limit - range.base)
        return 0;
    return i == 0 || (range.base > ranges[i - 1u].base &&
                      range.base - ranges[i - 1u].base >= ranges[i - 1u].size);
}

/* The header still holds what lapisid_page_ledger_initialize could write:
 * valid arguments and ranges, and first records that number exactly
 * record_count records. Any other header could index past the records. */
static int ledger_is_usable(const lapisid_page_ledger *ledger)
{
    uint64_t limit;
    uint64_t total = 0;
    uint32_t i;
    if (ledger == (const lapisid_page_ledger *)0 || ledger->initialized != 1 ||
        ledger->records == (lapisid_page_record *)0 ||
        ledger->range_count == 0 ||
        ledger->range_count > LAPISID_MAX_PROTECTED_RANGES ||
        !ledger_arguments_are_valid(ledger->backend,
                                    ledger->physical_address_bits,
                                    ledger->logical_processor_count))
        return 0;
    limit = UINT64_C(1) << ledger->physical_address_bits;
    for (i = 0; i < ledger->range_count; ++i) {
        if (!range_is_valid(ledger->ranges, i, limit) ||
            (uint64_t)ledger->first_record[i] != total)
            return 0;
        total += ledger->ranges[i].size / LAPISID_PAGE_SIZE;
    }
    return total == (uint64_t)ledger->record_count;
}

/* Whether range's records decode under lapisid_page_ledger_audit's rules
 * for one claim: a free record is exactly free; a claim starts with its
 * page count, fits its range and its owner's rule, and every later page
 * continues it. On an intact range, a record is a claim start exactly when
 * its page count is nonzero. */
static int range_is_intact(const lapisid_page_ledger *ledger, uint32_t range)
{
    const lapisid_page_record *records =
        &ledger->records[ledger->first_record[range]];
    const size_t pages = (size_t)(ledger->ranges[range].size / LAPISID_PAGE_SIZE);
    size_t i = 0;
    while (i < pages) {
        const lapisid_page_record *start = &records[i];
        uint32_t page_count;
        uint32_t k;
        if (start->owner == LAPISID_PAGE_FREE) {
            if (!record_is_free(start))
                return 0;
            ++i;
            continue;
        }
        page_count = start->claim_pages;
        if (start->reserved != 0 || page_count == 0 ||
            page_count > pages - i ||
            !claim_fits_rule(ledger, page_count, start->owner,
                             start->logical_processor_index))
            return 0;
        for (k = 1; k < page_count; ++k) {
            const lapisid_page_record *record = &records[i + k];
            if (record->owner != start->owner || record->claim_pages != 0 ||
                record->reserved != 0 ||
                record->logical_processor_index !=
                    start->logical_processor_index)
                return 0;
        }
        i += page_count;
    }
    return 1;
}

/* Every range decodes. Claims, allocations, releases and queries act only
 * on an intact ledger: a damaged record could otherwise make a page inside
 * one claim look free, or look like the start of another claim. */
static int records_are_intact(const lapisid_page_ledger *ledger)
{
    uint32_t range;
    for (range = 0; range < ledger->range_count; ++range) {
        if (!range_is_intact(ledger, range))
            return 0;
    }
    return 1;
}

lapisid_status lapisid_page_ledger_initialize(
    const lapisid_protected_range *ranges, uint32_t range_count,
    lapisid_backend backend, uint32_t physical_address_bits,
    uint32_t logical_processor_count, lapisid_page_record *records,
    size_t record_capacity, lapisid_page_ledger *ledger)
{
    lapisid_page_ledger candidate;
    uint64_t limit;
    uint64_t total_pages = 0;
    uint32_t i;
    size_t j;
    if (ranges == (const lapisid_protected_range *)0 ||
        records == (lapisid_page_record *)0 ||
        ledger == (lapisid_page_ledger *)0 || range_count == 0 ||
        range_count > LAPISID_MAX_PROTECTED_RANGES ||
        !ledger_arguments_are_valid(backend, physical_address_bits,
                                    logical_processor_count))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    limit = UINT64_C(1) << physical_address_bits;
    candidate.range_count = range_count;
    for (i = 0; i < range_count; ++i) {
        if (!range_is_valid(ranges, i, limit))
            return LAPISID_STATUS_INVALID_ARGUMENT;
        candidate.ranges[i] = ranges[i];
        candidate.first_record[i] = (size_t)total_pages;
        total_pages += ranges[i].size / LAPISID_PAGE_SIZE;
        if (total_pages > record_capacity)
            return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    /* The records are written below; they must not cover the ledger. */
    if (ranges_overlap((uintptr_t)records,
                       (size_t)total_pages * sizeof(lapisid_page_record),
                       (uintptr_t)ledger, sizeof(*ledger)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (; i < LAPISID_MAX_PROTECTED_RANGES; ++i) {
        candidate.ranges[i].base = 0;
        candidate.ranges[i].size = 0;
        candidate.first_record[i] = 0;
    }
    candidate.records = records;
    candidate.record_count = (size_t)total_pages;
    candidate.backend = backend;
    candidate.physical_address_bits = physical_address_bits;
    candidate.logical_processor_count = logical_processor_count;
    candidate.initialized = 1;
    for (j = 0; j < candidate.record_count; ++j) {
        records[j].logical_processor_index = LAPISID_LP_INDEX_UNKNOWN;
        records[j].claim_pages = 0;
        records[j].owner = LAPISID_PAGE_FREE;
        records[j].reserved = 0;
    }
    *ledger = candidate;
    return LAPISID_STATUS_OK;
}

/* Every check of a claim at address except those that read records. */
static lapisid_status claim_precheck(const lapisid_page_ledger *ledger,
                                     uint64_t address, uint32_t page_count,
                                     uint32_t owner,
                                     uint32_t logical_processor_index,
                                     size_t *first)
{
    uint32_t range;
    uint64_t offset;
    if (!claim_fits_rule(ledger, page_count, owner, logical_processor_index))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (address % LAPISID_PAGE_SIZE != 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    range = find_range(ledger, address);
    if (range == ledger->range_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    offset = address - ledger->ranges[range].base;
    if ((uint64_t)page_count * LAPISID_PAGE_SIZE >
        ledger->ranges[range].size - offset)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    *first = record_index(ledger, range, address);
    return LAPISID_STATUS_OK;
}

static int run_is_free(const lapisid_page_ledger *ledger, size_t first,
                       uint32_t page_count)
{
    uint32_t i;
    for (i = 0; i < page_count; ++i) {
        if (!record_is_free(&ledger->records[first + i]))
            return 0;
    }
    return 1;
}

static void write_claim(lapisid_page_ledger *ledger, size_t first,
                        uint32_t page_count, uint32_t owner,
                        uint32_t logical_processor_index)
{
    uint32_t i;
    for (i = 0; i < page_count; ++i) {
        lapisid_page_record *record = &ledger->records[first + i];
        record->logical_processor_index = logical_processor_index;
        record->claim_pages = (uint16_t)(i == 0 ? page_count : 0u);
        record->owner = (uint8_t)owner;
        record->reserved = 0;
    }
}

/* The owner's claim limit is reached. Exact on an intact ledger. */
static int claim_limit_reached(const lapisid_page_ledger *ledger,
                               uint32_t owner,
                               uint32_t logical_processor_index)
{
    return rule_for(ledger->backend, owner).one_claim &&
        owner_has_claim(ledger, owner, logical_processor_index);
}

lapisid_status lapisid_page_ledger_claim(
    lapisid_page_ledger *ledger, uint64_t physical_address,
    uint32_t page_count, lapisid_page_owner owner,
    uint32_t logical_processor_index)
{
    lapisid_status status;
    size_t first = 0;
    if (!ledger_is_usable(ledger))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = claim_precheck(ledger, physical_address, page_count,
                            (uint32_t)owner, logical_processor_index, &first);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (!records_are_intact(ledger) ||
        claim_limit_reached(ledger, (uint32_t)owner, logical_processor_index) ||
        !run_is_free(ledger, first, page_count))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    write_claim(ledger, first, page_count, (uint32_t)owner,
                logical_processor_index);
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_page_ledger_allocate(
    lapisid_page_ledger *ledger, uint32_t page_count,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    uint64_t *physical_address)
{
    uint32_t range;
    if (!ledger_is_usable(ledger) ||
        physical_address == (uint64_t *)0 ||
        !claim_fits_rule(ledger, page_count, (uint32_t)owner,
                         logical_processor_index))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!records_are_intact(ledger) ||
        claim_limit_reached(ledger, (uint32_t)owner, logical_processor_index))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (range = 0; range < ledger->range_count; ++range) {
        const size_t first = ledger->first_record[range];
        const uint64_t pages = ledger->ranges[range].size / LAPISID_PAGE_SIZE;
        uint64_t start;
        if (pages < page_count)
            continue;
        for (start = 0; start + page_count <= pages; ++start) {
            if (run_is_free(ledger, first + (size_t)start, page_count)) {
                write_claim(ledger, first + (size_t)start, page_count,
                            (uint32_t)owner, logical_processor_index);
                *physical_address = ledger->ranges[range].base +
                    start * LAPISID_PAGE_SIZE;
                return LAPISID_STATUS_OK;
            }
        }
    }
    return LAPISID_STATUS_UNSUPPORTED;
}

/* On an intact ledger: whether a claim of owner and LP starts at
 * physical_address, a page-aligned address in range. On success *first and
 * *page_count receive the claim's first record and size. */
static int claim_starts_at(const lapisid_page_ledger *ledger, uint32_t range,
                           uint64_t physical_address, uint32_t owner,
                           uint32_t logical_processor_index, size_t *first,
                           uint32_t *page_count)
{
    const size_t index = record_index(ledger, range, physical_address);
    const lapisid_page_record *start = &ledger->records[index];
    if (start->claim_pages == 0 || start->owner != (uint8_t)owner ||
        start->logical_processor_index != logical_processor_index)
        return 0;
    *first = index;
    *page_count = start->claim_pages;
    return 1;
}

lapisid_status lapisid_page_ledger_release(
    lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner owner, uint32_t logical_processor_index)
{
    uint32_t range;
    uint32_t page_count = 0;
    size_t first = 0;
    uint32_t i;
    if (!ledger_is_usable(ledger) || !owner_is_valid((uint32_t)owner) ||
        physical_address % LAPISID_PAGE_SIZE != 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    range = find_range(ledger, physical_address);
    /* The ledger must be intact before any record is freed. */
    if (range == ledger->range_count || !records_are_intact(ledger) ||
        !claim_starts_at(ledger, range, physical_address, (uint32_t)owner,
                         logical_processor_index, &first, &page_count))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = 0; i < page_count; ++i) {
        lapisid_page_record *record = &ledger->records[first + i];
        record->logical_processor_index = LAPISID_LP_INDEX_UNKNOWN;
        record->claim_pages = 0;
        record->owner = LAPISID_PAGE_FREE;
        record->reserved = 0;
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_page_ledger_check_claim(
    const lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    uint32_t page_count)
{
    uint32_t range;
    uint32_t found = 0;
    size_t first = 0;
    if (!ledger_is_usable(ledger) || !owner_is_valid((uint32_t)owner) ||
        physical_address % LAPISID_PAGE_SIZE != 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    range = find_range(ledger, physical_address);
    if (range == ledger->range_count || !records_are_intact(ledger) ||
        !claim_starts_at(ledger, range, physical_address, (uint32_t)owner,
                         logical_processor_index, &first, &found) ||
        found != page_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_page_ledger_lookup(
    const lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner *owner, uint32_t *logical_processor_index)
{
    const lapisid_page_record *record;
    uint32_t range;
    if (!ledger_is_usable(ledger) || owner == (lapisid_page_owner *)0 ||
        logical_processor_index == (uint32_t *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    range = find_range(ledger, physical_address);
    if (range == ledger->range_count || !records_are_intact(ledger))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    record = &ledger->records[record_index(ledger, range, physical_address)];
    *owner = (lapisid_page_owner)record->owner;
    *logical_processor_index = record->logical_processor_index;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_page_ledger_audit(const lapisid_page_ledger *ledger)
{
    size_t i;
    if (!ledger_is_usable(ledger))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!records_are_intact(ledger))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* Claim limits, counted over the whole ledger; on an intact ledger a
     * record with a page count is a claim start. */
    for (i = 0; i < ledger->record_count; ++i) {
        const lapisid_page_record *record = &ledger->records[i];
        size_t k;
        if (record->claim_pages == 0 ||
            !rule_for(ledger->backend, record->owner).one_claim)
            continue;
        for (k = i + 1u; k < ledger->record_count; ++k) {
            if (ledger->records[k].claim_pages != 0 &&
                ledger->records[k].owner == record->owner &&
                ledger->records[k].logical_processor_index ==
                    record->logical_processor_index)
                return LAPISID_STATUS_AUDIT_REQUIRED;
        }
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_page_ledger_check_translation(
    const lapisid_page_ledger *ledger,
    const lapisid_translation_builder *builder)
{
    lapisid_status status;
    size_t table_pages = 0;
    uint32_t i;
    size_t j;
    if (!ledger_is_usable(ledger) ||
        builder == (const lapisid_translation_builder *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    /* The builder's own audit: INVALID_ARGUMENT for a malformed builder,
     * AUDIT_REQUIRED for a table entry its mapping log does not account for
     * (extra, retargeted or corrupt) or a logged mapping of a protected
     * page. Only then do the builder's metadata describe its tables. */
    status = lapisid_translation_builder_audit(builder);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (builder->backend != ledger->backend ||
        builder->protected_range_count != ledger->range_count)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = 0; i < ledger->range_count; ++i) {
        if (builder->protected_ranges[i].base != ledger->ranges[i].base ||
            builder->protected_ranges[i].size != ledger->ranges[i].size)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    /* The builder compares whole addresses with the ranges. With memory
     * encryption an entry with the C-bit set maps the same page as one with
     * it clear (APM Vol. 2 sections 7.10.6 and 7.10.8), and the capability
     * gate places the C-bit at or above the effective width, so a mapping
     * with any bit at or above the ledger's width could reach a protected
     * page under an alias. */
    for (j = 0; j < builder->mapping_count; ++j) {
        if ((builder->mappings[j].system_physical_address >>
             ledger->physical_address_bits) != 0)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    /* The builder holds all four caller tables from initialization on;
     * table_count only says how many are in use. Each is a one-page
     * TRANSLATION_TABLE claim. */
    for (i = 0; i < LAPISID_TRANSLATION_TABLE_COUNT; ++i) {
        if (lapisid_page_ledger_check_claim(ledger,
                builder->tables[i].physical_address,
                LAPISID_PAGE_TRANSLATION_TABLE, LAPISID_LP_INDEX_UNKNOWN,
                1u) != LAPISID_STATUS_OK)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    for (j = 0; j < ledger->record_count; ++j) {
        if (ledger->records[j].owner == LAPISID_PAGE_TRANSLATION_TABLE)
            ++table_pages;
    }
    /* Table addresses are distinct (the builder audit refuses duplicates),
     * so equal counts mean the ledger holds no stale table page. */
    return table_pages == LAPISID_TRANSLATION_TABLE_COUNT ?
        LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
}

lapisid_status lapisid_page_ledger_check_table_pool(
    const lapisid_page_ledger *ledger, const lapisid_table_location *pool,
    uint32_t count)
{
    size_t table_pages = 0;
    uint32_t i;
    size_t j;
    if (!ledger_is_usable(ledger) ||
        pool == (const lapisid_table_location *)0 || count == 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (i = 0; i < count; ++i) {
        if (pool[i].physical_address % LAPISID_PAGE_SIZE != 0 ||
            (i != 0 &&
             pool[i].physical_address <= pool[i - 1u].physical_address))
            return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    /* One decode of every range; afterwards a record with a page count is
     * exactly a claim start (range_is_intact). */
    if (!records_are_intact(ledger))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (i = 0; i < count; ++i) {
        const uint32_t range = find_range(ledger, pool[i].physical_address);
        const lapisid_page_record *record;
        if (range == ledger->range_count)
            return LAPISID_STATUS_AUDIT_REQUIRED;
        record = &ledger->records[record_index(ledger, range,
                                               pool[i].physical_address)];
        if (record->owner != LAPISID_PAGE_TRANSLATION_TABLE ||
            record->claim_pages != 1u ||
            record->logical_processor_index != LAPISID_LP_INDEX_UNKNOWN)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    for (j = 0; j < ledger->record_count; ++j) {
        if (ledger->records[j].owner == LAPISID_PAGE_TRANSLATION_TABLE)
            ++table_pages;
    }
    return table_pages == (size_t)count ? LAPISID_STATUS_OK :
        LAPISID_STATUS_AUDIT_REQUIRED;
}
