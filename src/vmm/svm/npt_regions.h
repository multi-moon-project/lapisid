#ifndef LAPISID_SVM_NPT_REGIONS_H
#define LAPISID_SVM_NPT_REGIONS_H

#include "mtrr_map.h"
#include "npt_space.h"

/*
 * The region list of the design-B nested address space (npt_space.h),
 * formed from the ranges the guest may reach (docs/18 section 13): every
 * range is split where the host MTRR type changes (mtrr_map.h), the local
 * APIC page is cut out, and each piece gets the host PAT index that keeps
 * the guest's memory types as they are natively.
 *
 * Why these PAT indexes. Under nested paging the guest PAT type and the
 * host PAT type that the nested PCD/PWT/PAT bits select are combined by
 * Table 15-19, and the result with the MTRR type by Table 15-20; natively
 * the guest PAT type combines with the MTRR type by Table 7-11, whose rows
 * equal those of Table 15-20 (AMD64 APM Vol. 2 rev. 3.46, sections 7.8.5
 * and 15.25.9). Comparing the two for every guest PAT type and MTRR type,
 * with the tables transcribed from the APM:
 * - a host type of WB gives the native type wherever the MTRR type is UC;
 *   where it is WP, WT or WB it gives the native type except for guest WC,
 *   which becomes WC+ (uncacheable, write-combining, but snooping the
 *   caches) where natively it is WC. No host type avoids that one change
 *   without changing another type;
 * - where the MTRR type is WC, only a host type of WC gives the native type
 *   for every guest type (WB would turn guest UC- into CD instead of WC).
 * So a piece whose MTRR type is WC gets the lowest PAT index whose host
 * type is WC, and every other piece PAT index 0, whose host type must be WB
 * (npt_space.h already requires that of PA0 for the table walks).
 *
 * The local APIC page. Leaving the page out of the NPT makes every guest
 * access to it a #VMEXIT(NPF), which is how the runtime would see a guest
 * ICR write in xAPIC mode (the INIT obligation in vmcb.h). No handler
 * takes that exit yet, so lapisid_vmcb_check_launch requires x2APIC mode.
 * The page is cut out whatever the APIC mode, because the guest may later
 * switch the mode.
 *
 * What the guest may reach (the source ranges) is not the platform
 * layer's choice: the ranges come from lapisid_npt_sources_build
 * (npt_sources.h, docs/18 sections 16.2 and 19), and
 * lapisid_vmcb_check_launch step 10 refuses a region list that maps other
 * bytes or gives other permissions (docs/18 section 20). The platform
 * layer supplies only the captures, the memory map and the device cuts.
 * These functions only form regions from the ranges given.
 */

/* One range the guest may reach, before splitting. 24 bytes, no padding. */
typedef struct {
    uint64_t base;
    uint64_t size;
    uint8_t permissions;                 /* lapisid_memory_access bits, READ required */
    uint8_t writable_executable_audited; /* 0 or 1; WRITE|EXECUTE needs 1 */
    uint8_t reserved[6];                 /* zero */
} lapisid_npt_source_range;

/* The host PAT MSR (277h) value LapisID loads on every LP before its first
 * VMRUN and keeps while any LP may run the guest: eight PA fields, byte k
 * being PA k, each a PAT type in bits 2:0 (00h, 01h, 04h..07h) with bits
 * 7:3 zero (Figure 7-13, Table 7-9), PA0 = WB. The reset value with PA1 set
 * to WC is an example: */
#define LAPISID_NPT_HOST_PAT_EXAMPLE UINT64_C(0x0007040600070106)

/*
 * Forms the regions from the sources. Checked in this order, with the
 * first failure deciding the status:
 * 1. NULL capability, map, sources, regions or region_count:
 *    INVALID_ARGUMENT.
 * 2. The capability passes lapisid_svm_capability_check (UNSUPPORTED).
 * 3. The map passes lapisid_mtrr_map_check (INVALID_ARGUMENT) and belongs
 *    to the capability: the same physical width and LP count
 *    (AUDIT_REQUIRED).
 * 4. host_pat as above (INVALID_ARGUMENT).
 * 5. The sources: 1..LAPISID_NPT_MAX_REGIONS, each page aligned with
 *    nonzero size, strictly ascending and pairwise disjoint (adjacent
 *    allowed), ending at or below 2^lapisid_npt_space_address_bits; READ in
 *    the permissions and no bit above EXECUTE; audit flag 0 or 1 and 1 for
 *    WRITE|EXECUTE; reserved bytes zero; not the local APIC page alone,
 *    which would leave no region (INVALID_ARGUMENT).
 * 6. The regions array (region_capacity entries) and *region_count overlap
 *    no input and not each other (INVALID_ARGUMENT).
 * 7. A piece of MTRR type WC with no PA field of type WC in host_pat
 *    (AUDIT_REQUIRED).
 * 8. More regions than region_capacity or LAPISID_NPT_MAX_REGIONS
 *    (UNSUPPORTED).
 * The regions: every source minus the local APIC page, cut where the MTRR
 *    type changes, each piece with its source's permissions and audit flag,
 *    PAT index as above and zero reserved bytes, in ascending order;
 *    neighbouring pieces with the same permissions, audit flag and MTRR
 *    type are joined, so no region spans two MTRR types and none is split
 *    without need.
 * Every check comes before the first write; on failure neither the regions
 * nor *region_count has changed. On OK regions[0..*region_count-1] hold the
 * list, which lapisid_npt_space_build accepts for the same capability, and
 * the entries after it are unchanged.
 */
lapisid_status lapisid_npt_regions_build(
    const lapisid_svm_capability *capability, const lapisid_mtrr_map *map,
    uint64_t host_pat, const lapisid_npt_source_range *sources,
    uint32_t source_count, lapisid_npt_region *regions,
    uint32_t region_capacity, uint32_t *region_count);

/*
 * Re-checks a region list before publication: steps 1 to 4 above, the
 * regions under lapisid_npt_space_build's rules for the capability, and
 * then AUDIT_REQUIRED for a region that holds a byte of the local APIC
 * page, spans two MTRR types, or has a PAT index other than the one above
 * for its type. It does not prove which ranges the guest may reach, nor
 * that neighbouring regions were joined. Reads only.
 */
lapisid_status lapisid_npt_regions_check(
    const lapisid_svm_capability *capability, const lapisid_mtrr_map *map,
    uint64_t host_pat, const lapisid_npt_region *regions,
    uint32_t region_count);

#endif
