#ifndef LAPISID_NPT_SPACE_H
#define LAPISID_NPT_SPACE_H

#include "svm_capability.h"
#include "../ept_npt/translation_builder.h"
#include "../ept_npt/page_ownership.h"

/*
 * Design B nested address space (docs/18 sections 6 and 9): the complete
 * nested page table (NPT) that every LP uses, built and audited once before
 * the first VMRUN on any LP and never changed while any LP may run the
 * guest. There is deliberately no function that changes a built space.
 *
 * Model. Guest physical equals system physical (identity): the guest is
 * the Windows installation already running on this platform. The caller
 * describes what the guest may reach as an ascending list of regions, each
 * with one permission set and one PAT index; everything else, and every
 * page of the ledger's protected ranges even inside a region, is not
 * present, so a guest access to it raises #VMEXIT(NPF).
 *
 * Sources: AMD64 APM Vol. 2 (24593) rev. 3.46. Nested tables use the
 * paging mode the VMM had at VMRUN (15.25.3), here long mode with 4-level
 * paging, so a space covers guest physical addresses below 2^48.
 * - Table entry (PML4E, PDPE, PDE without PS; Figures 5-20 to 5-22):
 *   table address | P | R/W | U/S | A, with bits 8:6 clear (MBZ or
 *   ignored there). Every guest access is a user access at the nested
 *   level (15.25.5, 15.25.8), so U/S is set at every level; R/W and no NX
 *   here leave the leaf to decide.
 * - 2-MByte leaf (PDE with PS, 5.3.4 Figure 5-29) where a whole aligned
 *   2-MByte block lies inside one region and holds no protected page; else
 *   4-KByte leaves (PTE, 5.3.3 Figure 5-23) under a page table. No
 *   1-GByte leaf.
 *   Leaf: address | P | U/S | A, R/W and D only with the write permission,
 *   NX (bit 63) without the execute permission, PWT = PAT index bit 0, PCD
 *   = bit 1, PAT = bit 2 at bit 7 (4 KBytes) or bit 12 (2 MBytes, 5.4.1),
 *   PS for 2 MBytes. Bits 20:13 of a 2-MByte leaf are MBZ.
 * - A on every entry and D on every writable leaf are set in advance. The
 *   processor sets A and D in nested entries itself (5.4.1; for guest
 *   page-table walks always, 15.25.5) and never clears them; with both
 *   already set it has nothing to write, so the tables keep exactly the
 *   bytes the audit checked, also after launch.
 * Pool tables are handed out in depth-first order of the table that points
 * at them, so the tree is a function of the regions, the protected ranges
 * and the pool alone, and the audit recomputes it entry by entry.
 *
 * Runtime obligations these host-side functions cannot check:
 * - Host EFER.NXE = 1 on every LP at every VMRUN. NX is valid only with
 *   NXE (5.4.1); with the host's NXE clear, nested mappings are executable
 *   (15.25.8) or bit 63 is a reserved bit.
 * - Host CR4.LA57 = 0 at VMRUN, so the nested walk has four levels.
 * - The host PAT MSR at VMRUN holds the types the regions' PAT indexes
 *   assume (the nested PCD/PWT/PAT bits index the host PAT, 15.25.9), and
 *   its entry 0 is WB. N_CR3 and every table entry here have PWT = PCD = 0
 *   and no PAT bit, so the walker reads every pool table with the type of
 *   host PAT entry 0 (5.4.1), and WB is the type of the builder's mapping
 *   below; with another type, such as WC, which does not look into the
 *   caches, the walker may read bytes older than the builder's writes.
 *   Where that cannot be held, the pool is written back from the caches
 *   (CLFLUSH or WBINVD) after build and before the release to VMRUN.
 * - Regions are split where the MTRR type changes: with MTRRs of different
 *   types inside one large page the type there is undefined (7.7.4), and a
 *   2-MByte leaf is only emitted inside one region. Adjacent regions with
 *   equal attributes are allowed for exactly that purpose.
 * - Guest RAM that can hold guest page tables is writable here: guest
 *   page-table walks are user writes at the nested level (15.25.5).
 * - The local APIC page is not in any region unless the INIT obligation of
 *   vmcb.h is met another way (docs/18 section 6).
 * - Every LapisID page, these tables and the region list included, lies in
 *   a ledger range (page_ownership.h). The memory map Windows gets lists the
 *   protected ranges only as ReservedMemoryType, which the OS does not use
 *   (npt_sources.h, docs/18 section 19); under a type Windows may use, its
 *   first touch would raise NPF.
 * - Pool tables are written and read through a WB mapping with the C-bit
 *   clear whose virtual address names the physical page given with it
 *   (VA = PA under the UEFI identity map). No device writes them by DMA.
 * - Publication: the builder's table writes are visible before any LP is
 *   released to its first VMRUN, every LP's VMCB carries N_CR3 = root_pa,
 *   and the first VMRUN on each LP flushes with the capability's
 *   TLB_CONTROL (vmcb.h). lapisid_vmcb_check_launch checks the VMCB side
 *   of this for every LP at once and records a refusal in the LP group so
 *   every LP is rolled back; the ordering of the writes is the runtime's.
 *   The pool of a published space is never built into again until every
 *   LP has left the guest for good.
 */

#define LAPISID_NPT_LEVEL_COUNT 4u
#define LAPISID_NPT_LARGE_PAGE_SIZE UINT64_C(0x200000)
/* Four-level nested tables translate guest physical bits 47:0. */
#define LAPISID_NPT_ADDRESS_BITS_MAX 48u
#define LAPISID_NPT_MAX_REGIONS 1024u
/* 256 MBytes of tables; bounds the work of every walk below. */
#define LAPISID_NPT_MAX_POOL_TABLES 65536u

/* One guest-visible range, identity mapped. 24 bytes, no padding. */
typedef struct {
    uint64_t base;
    uint64_t size;
    uint8_t permissions;        /* lapisid_memory_access bits, READ required */
    uint8_t pat_index;          /* 0..7, selects a host PAT entry */
    uint8_t writable_executable_audited; /* 0 or 1; WRITE|EXECUTE needs 1 */
    uint8_t reserved[5];        /* zero */
} lapisid_npt_region;

typedef struct {
    lapisid_table_location *pool;           /* caller-owned, ascending */
    const lapisid_npt_region *regions;      /* caller-owned, never changed */
    lapisid_protected_range protected_ranges[LAPISID_MAX_PROTECTED_RANGES];
    uint64_t root_pa;                       /* N_CR3: pool[0] */
    uint32_t pool_capacity;
    uint32_t table_count;                   /* pool[0..table_count-1] in use */
    uint32_t region_count;
    uint32_t protected_range_count;
    uint32_t effective_physical_address_bits; /* the gate's and the ledger's */
    uint32_t address_bits;                  /* regions end at or below 2^this */
    int built;
} lapisid_npt_space;

/* The width below which build maps regions: the smallest of the
 * capability's effective width, its guest width and 48. 0 for a capability
 * that fails lapisid_svm_capability_check. Reads only. */
uint32_t lapisid_npt_space_address_bits(
    const lapisid_svm_capability *capability);

/*
 * Inputs common to required_tables and build. Checked in this order, with
 * the first failure deciding the status:
 * - NULL pointers: INVALID_ARGUMENT.
 * - capability: lapisid_svm_capability_check, else UNSUPPORTED.
 * - ledger: lapisid_page_ledger_audit's status if not OK; AUDIT_REQUIRED if
 *   it is not an SVM ledger, its width is not the capability's effective
 *   width (the C-bit rule of page_ownership.h depends on that equality), or
 *   its LP count is not the capability's (every LP the ledger can name was
 *   checked by the gate).
 * - regions: 1..LAPISID_NPT_MAX_REGIONS, each page aligned with nonzero
 *   size, strictly ascending and pairwise disjoint (adjacent allowed),
 *   ending at or below 2^address_bits, where address_bits is the smallest
 *   of the effective width, the guest width and 48; READ in the
 *   permissions and no bit above EXECUTE; audit flag 0 or 1 and 1 for
 *   WRITE|EXECUTE; PAT index 0..7; reserved bytes zero. INVALID_ARGUMENT
 *   otherwise.
 * The protected ranges are the ledger's. Regions may cover them; their
 * pages are simply not mapped.
 */

/* Number of tables, the root included, that build would use for these
 * inputs, written to *table_count only on OK. UNSUPPORTED above
 * LAPISID_NPT_MAX_POOL_TABLES. *table_count may not overlap an input
 * (INVALID_ARGUMENT, nothing written). Writes nothing else. */
lapisid_status lapisid_npt_space_required_tables(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, uint32_t *table_count);

/*
 * Builds the space into the pool and describes it in *space. Besides the
 * common inputs:
 * - pool_capacity is 1..LAPISID_NPT_MAX_POOL_TABLES. Pool entries have
 *   nonzero page-aligned table pointers and nonzero page-aligned physical
 *   addresses, both strictly ascending (INVALID_ARGUMENT otherwise). The
 *   root's address is N_CR3, which the VMCB refuses as 0.
 * - No pool table page overlaps the pool array, the regions, *space,
 *   *ledger, the ledger's records or *capability, and *space overlaps none
 *   of those either (INVALID_ARGUMENT).
 * - Every pool page is a one-page TRANSLATION_TABLE claim of the ledger and
 *   the ledger holds no other table page
 *   (lapisid_page_ledger_check_table_pool; AUDIT_REQUIRED otherwise).
 * - The space needs at most pool_capacity tables (UNSUPPORTED otherwise).
 * Every check comes before the first write, so on failure neither *space
 * nor any pool table has changed. On OK every pool table was rewritten:
 * pool[0..table_count-1] hold the tree, the rest are zero, and *space
 * refers to the pool and the regions, which must stay unchanged. Nothing
 * here writes N_CR3, executes VMRUN or flushes a TLB.
 */
lapisid_status lapisid_npt_space_build(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_region *regions,
    uint32_t region_count, lapisid_table_location *pool,
    uint32_t pool_capacity, lapisid_npt_space *space);

/* Recomputes the whole tree from the regions, the protected ranges and the
 * pool and compares every entry of every table in use, then requires every
 * pool table after them to be zero. Also re-checks the description: the
 * fields build wrote, the regions and ranges under build's rules, and the
 * pool order and placement inside the protected ranges. INVALID_ARGUMENT
 * for NULL, an unbuilt or malformed description (a root at PA 0
 * included); AUDIT_REQUIRED for any other mismatch. Reads only; executes
 * no flush. */
lapisid_status lapisid_npt_space_audit(const lapisid_npt_space *space);

/* Translates one page through the tables level by level, not through the
 * audit's model, for exactly one access type: OK with the system physical
 * address of the page holding guest_physical_address in
 * *system_physical_address. It decodes only the entry formats build
 * writes. Not present, denied (WRITE without R/W, EXECUTE with NX) and any
 * other entry, including a set reserved, ignored or available bit, return
 * AUDIT_REQUIRED with the output unchanged; so does a table address that is
 * not a pool table in use. So, with the pool array as audited, it never
 * reports access the nested walker would not give, but it is stricter than
 * the walker: the hardware also follows entries with A clear, D unlike R/W,
 * G, AVL or available bits set, other table flags, and a 2-MByte leaf with
 * PS clear, which it reads as a table entry, taking the block's first page
 * of guest memory for a page table. A refusal here does not mean the
 * hardware would refuse the entry; only the audit decides whether the
 * tables are build's. INVALID_ARGUMENT for NULL, an unbuilt or malformed
 * description, an unaligned address or one at or above 2^48, or another
 * access value. Trusts the pool array as audited. */
lapisid_status lapisid_npt_space_lookup(const lapisid_npt_space *space,
    uint64_t guest_physical_address, lapisid_memory_access access,
    uint64_t *system_physical_address);

/*
 * Re-checks immediately before publication that the space still belongs to
 * capability and ledger: the capability passes its check (UNSUPPORTED);
 * the space passes lapisid_npt_space_audit and the ledger
 * lapisid_page_ledger_audit (their status otherwise); and AUDIT_REQUIRED
 * unless the ledger is SVM, both widths equal the capability's effective
 * width, the ledger's LP count is the capability's, the space's
 * address_bits follow build's rule for capability, the protected ranges
 * equal the ledger's in the same order, and the pool is exactly the
 * ledger's table pages (lapisid_page_ledger_check_table_pool). Reads only.
 */
lapisid_status lapisid_npt_space_check_binding(
    const lapisid_npt_space *space, const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger);

#endif
