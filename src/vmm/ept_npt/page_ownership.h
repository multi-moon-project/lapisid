#ifndef LAPISID_PAGE_OWNERSHIP_H
#define LAPISID_PAGE_OWNERSHIP_H

#include "translation_builder.h"
#include "../core/lp_state.h"

/* Owners of LapisID's protected physical pages. A shared owner serves every
 * LP alike, so it carries LAPISID_LP_INDEX_UNKNOWN; a per-LP owner belongs
 * to exactly one LP below the group's LP count. Page counts per claim:
 *
 *   owner                 scope    SVM pages        VMX pages   claims
 *   HYPERVISOR_IMAGE      shared   1..65535         1..65535    any
 *   TRANSLATION_TABLE     shared   1                1           any
 *   MSR_PERMISSION_MAP    shared   2 (MSRPM)        1 (bitmap)  one
 *   IO_PERMISSION_MAP     shared   3 (IOPM)         2 (A, B)    one
 *   CONTROL_PAGE          per LP   1 (VMCB)         1 (VMCS)    one per LP
 *   HOST_STATE            per LP   1 (VM_HSAVE_PA)  1 (VMXON)   one per LP
 *   HOST_STACK            per LP   1..65535         1..65535    one per LP
 *
 * Sizes follow AMD64 APM Vol. 2 rev. 3.46: MSRPM is two contiguous pages
 * (section 15.11), the IOPM 12 KBytes of contiguous memory (section
 * 15.10.1), the VMCB one page (Appendix B) and the host save area one page
 * (section 15.30.4). The VMX column is kept for cross-target tests. One
 * shared MSR and I/O map is what makes every LP enforce the same policy.
 *
 * Only a page inside a ledger range is kept out of every guest mapping
 * (lapisid_page_ledger_check_translation binds the builder's protected
 * ranges to the ledger's). So every page LapisID itself uses must lie in a
 * range and be claimed: besides the owners above, HYPERVISOR_IMAGE covers
 * the image, the host page tables, GDT, IDT and TSS, this ledger's records,
 * the translation builder's mapping log, the LP state and the policy,
 * profile and log buffers. A host structure outside every range is not
 * protected. Checking that before launch is the loader's job and is not
 * implemented yet.
 *
 * Integrity: every function below except initialize first re-checks the
 * ledger header against what initialize could have written
 * (INVALID_ARGUMENT otherwise). Every function that reads or changes
 * records first decodes every range under lapisid_page_ledger_audit's rules
 * for one claim, and returns AUDIT_REQUIRED without a change if a record is
 * malformed; a malformed record can therefore never make a claimed page
 * look free or look like the start of another claim. A rewrite that leaves
 * every record well formed is not detectable from the records alone: a
 * one-page claim rewritten as a free page, or a claim relabelled to another
 * owner or LP within the limits, decodes as valid. Only the claim checks of
 * lapisid_vmcb_check_ownership catch such a rewrite, and only for the
 * pages they check, so the records must live in protected memory that only
 * LapisID writes. The claim limits are re-counted only by
 * lapisid_page_ledger_audit; claim and allocate check the limit of the
 * owner they are claiming for. */
typedef enum {
    LAPISID_PAGE_FREE = 0,
    LAPISID_PAGE_HYPERVISOR_IMAGE = 1,
    LAPISID_PAGE_TRANSLATION_TABLE = 2,
    LAPISID_PAGE_MSR_PERMISSION_MAP = 3,
    LAPISID_PAGE_IO_PERMISSION_MAP = 4,
    LAPISID_PAGE_CONTROL_PAGE = 5,
    LAPISID_PAGE_HOST_STATE = 6,
    LAPISID_PAGE_HOST_STACK = 7
} lapisid_page_owner;

#define LAPISID_PAGE_CLAIM_MAX_PAGES 65535u

/* One record per protected page, in address order. The first page of a
 * claim holds the claim's page count; its other pages hold 0. A free page
 * is all zero except logical_processor_index, which is
 * LAPISID_LP_INDEX_UNKNOWN. */
typedef struct {
    uint32_t logical_processor_index;
    uint16_t claim_pages;
    uint8_t owner;
    uint8_t reserved;
} lapisid_page_record;

typedef struct {
    lapisid_protected_range ranges[LAPISID_MAX_PROTECTED_RANGES];
    size_t first_record[LAPISID_MAX_PROTECTED_RANGES];
    uint32_t range_count;
    lapisid_page_record *records;
    size_t record_count;
    lapisid_backend backend;
    uint32_t physical_address_bits;
    uint32_t logical_processor_count;
    int initialized;
} lapisid_page_ledger;

/*
 * Starts a ledger over caller-owned records, one per protected page; every
 * page starts free. The ranges must:
 * - be page aligned with nonzero size, in strictly ascending order and
 *   pairwise disjoint (adjacent is allowed);
 * - end below 2^physical_address_bits, where the caller passes the
 *   effective width from the capability gate (1..52); the C-bit check of
 *   lapisid_page_ledger_check_translation relies on that width;
 * - total at most record_capacity pages.
 * logical_processor_count is 1..LAPISID_LP_MAX_COUNT. The ledger never
 * reads or writes the pages themselves: scrubbing on claim and release is
 * the caller's job. The records may not overlap *ledger. On failure
 * *ledger and the records are unchanged.
 */
lapisid_status lapisid_page_ledger_initialize(
    const lapisid_protected_range *ranges, uint32_t range_count,
    lapisid_backend backend, uint32_t physical_address_bits,
    uint32_t logical_processor_count, lapisid_page_record *records,
    size_t record_capacity, lapisid_page_ledger *ledger);

/* Claims page_count contiguous free pages starting at physical_address,
 * all within one range, for owner and LP under the table above. Fails
 * without a change when any page is outside the ranges or already owned,
 * the count or LP does not fit the owner, the owner's claim limit is
 * reached, or the ledger is damaged. */
lapisid_status lapisid_page_ledger_claim(
    lapisid_page_ledger *ledger, uint64_t physical_address,
    uint32_t page_count, lapisid_page_owner owner,
    uint32_t logical_processor_index);

/* Claims the lowest-addressed run of page_count free pages that fits
 * within one range (first fit, so the placement is deterministic) and
 * writes its address to *physical_address. *physical_address is unchanged
 * on failure: UNSUPPORTED when no run fits, AUDIT_REQUIRED for a reached
 * claim limit or a damaged ledger. */
lapisid_status lapisid_page_ledger_allocate(
    lapisid_page_ledger *ledger, uint32_t page_count,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    uint64_t *physical_address);

/* Releases the whole claim that starts at physical_address. Owner and LP
 * must match the claim exactly; a page inside a claim is not a start. On a
 * damaged ledger nothing is freed. */
lapisid_status lapisid_page_ledger_release(
    lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner owner, uint32_t logical_processor_index);

/* Checks that a claim of exactly page_count pages for owner and LP starts
 * at physical_address on an intact ledger. INVALID_ARGUMENT for an unusable
 * ledger, an invalid owner or an unaligned address; AUDIT_REQUIRED when the
 * address is outside every range, the ledger is damaged, or no such claim
 * starts there. Writes nothing. */
lapisid_status lapisid_page_ledger_check_claim(
    const lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner owner, uint32_t logical_processor_index,
    uint32_t page_count);

/* Reports the owner and LP of the page holding physical_address
 * (LAPISID_PAGE_FREE for a free protected page). Returns AUDIT_REQUIRED
 * for an address outside every range or a damaged ledger; outputs are
 * unchanged on failure. */
lapisid_status lapisid_page_ledger_lookup(
    const lapisid_page_ledger *ledger, uint64_t physical_address,
    lapisid_page_owner *owner, uint32_t *logical_processor_index);

/* Re-checks every record: valid owners, free pages exactly free, claims
 * starting with their page count and contiguous within one range, owner
 * scope, size and claim limits. AUDIT_REQUIRED on any inconsistency. */
lapisid_status lapisid_page_ledger_audit(const lapisid_page_ledger *ledger);

/* Binds a translation builder to the ledger:
 * - The builder passes lapisid_translation_builder_audit, whose status is
 *   returned otherwise: its tables hold exactly the entries its mapping log
 *   describes, and no logged mapping reaches a protected page.
 * - Its backend and protected ranges equal the ledger's, in the same
 *   order, so the builder can never map an owned page into the guest.
 * - Every logged mapping's system physical address is below
 *   2^physical_address_bits. The builder compares whole addresses with the
 *   ranges, but the C-bit may be a physical address bit (APM Vol. 2 section
 *   7.10.4, e.g. bit 47), and entries that differ only in it map the same
 *   physical page (sections 7.10.6 and 7.10.8; Table 15-30 for nested page
 *   tables), so a C-bit alias of an owned page would pass that comparison.
 *   The capability gate places the C-bit at or above the effective width,
 *   so this check refuses every such alias, and with it every mapping with
 *   the C-bit set (no guest page is mapped encrypted with the host key),
 *   as long as the ledger was initialized with the gate's effective width
 *   and SYSCFG's MemEncryptionModeEn and HostMultiKeyMemEncrModeEn still
 *   hold the values the gate captured. Both stay writable until one of
 *   them is set (section 3.2.1). Set later, MemEncryptionModeEn makes the
 *   C-bit position a C-bit, and HostMultiKeyMemEncrModeEn makes the bits
 *   from it downward an EncrKeyID field (section 7.10.9); either can turn
 *   an address admitted here into an alias. vmcb.h therefore requires the
 *   runtime to intercept guest writes to SYSCFG.
 * - All four builder tables, used or not yet used, are one-page
 *   TRANSLATION_TABLE claims, and the ledger holds no other table pages.
 * AUDIT_REQUIRED on any other mismatch. The audit reads the tables through
 * their virtual addresses, so the binding holds only if each table's virtual
 * and physical address name the same page, and only until the builder
 * changes: callers re-check it immediately before the address space is
 * published. Table memory belongs to exactly one builder. */
lapisid_status lapisid_page_ledger_check_translation(
    const lapisid_page_ledger *ledger,
    const lapisid_translation_builder *builder);

/* Checks in one pass that the count pages of pool are exactly the ledger's
 * table pages: each physical address is the start of a one-page
 * TRANSLATION_TABLE claim with LAPISID_LP_INDEX_UNKNOWN, and the ledger
 * holds no other TRANSLATION_TABLE page. The addresses must be page
 * aligned and strictly ascending, which makes them distinct, so equal
 * counts mean equal sets. INVALID_ARGUMENT for an unusable ledger, a NULL
 * pool, a count of 0, or unaligned or unordered addresses; AUDIT_REQUIRED
 * for damaged records, an address outside every range, any other record
 * or a different number of table pages. Claim limits are
 * lapisid_page_ledger_audit's. Reads only the pool's physical addresses,
 * never the tables. (The four-table builder above is bound by
 * lapisid_page_ledger_check_translation instead; one ledger serves one of
 * the two.) */
lapisid_status lapisid_page_ledger_check_table_pool(
    const lapisid_page_ledger *ledger, const lapisid_table_location *pool,
    uint32_t count);

#endif
