#ifndef LAPISID_SVM_MTRR_MAP_H
#define LAPISID_SVM_MTRR_MAP_H

#include "svm_capability.h"

/*
 * Host memory types for the design-B nested address space (docs/18 section
 * 13): the MTRR state that every LP reported, checked, decoded into the
 * memory type of every system physical address below 2^physical width, and
 * required to be the same on every LP. npt_regions.h splits the NPT regions
 * where this type changes: with MTRRs of different types inside one large
 * page the memory type there is undefined (APM Vol. 2 section 7.7.4).
 *
 * Sources: AMD64 APM Vol. 2 (24593) rev. 3.46.
 * - Table 7-6: type encodings 00h UC, 01h WC, 04h WT, 05h WP, 06h WB. PAT
 *   adds 07h UC- (Table 7-9), which no MTRR holds.
 * - Figure 7-12, MTRRcap (0FEh): VCNT 7:0, FIX bit 8, WC bit 10, other bits
 *   reserved. Section 7.7.2 allows up to eight variable ranges.
 * - Figure 7-8 and Table 7-7, the fixed-range MTRRs: MTRRfix64K_00000
 *   (250h, eight 64-KByte ranges from 0), MTRRfix16K_80000 (258h) and
 *   MTRRfix16K_A0000 (259h, eight 16-KByte ranges each from 80000h and
 *   A0000h), MTRRfix4K_C0000 to MTRRfix4K_F8000 (268h..26Fh, eight 4-KByte
 *   ranges each from C0000h + 8000h * n): 88 ranges below 1 MByte. Byte k
 *   of a register is the k-th range of that register, lowest first. Bits
 *   2:0 of a byte are the type; with the extended encodings (section 7.9.1,
 *   Figure 7-14) bits 4:3 are RdMem and WrMem and bits 7:5 are reserved, and
 *   while SYSCFG.MtrrFixDramModEn is clear, reads return RdMem and WrMem as
 *   0 (section 3.2.1).
 * - Figures 7-9 and 7-10, MTRRphysBase n (200h + 2n): type 7:0, 11:8 and
 *   63:52 MBZ, PhysBase 51:12; MTRRphysMask n (201h + 2n): V bit 11, 10:0
 *   and 63:52 MBZ, PhysMask 51:12. An address is in the range when
 *   PhysMask AND PhysBase equals PhysMask AND address[51:12]. The size is a
 *   power of two of at least 4 KBytes and the base is aligned to it.
 * - Figure 7-11, MTRRdefType (2FFh): type 7:0, FE bit 10, E bit 11, 9:8 and
 *   63:12 MBZ. E clear makes every address UC whatever the type field; FE
 *   clear disables the fixed ranges.
 * - Section 7.7.4: fixed ranges take precedence below 1 MByte. Between
 *   variable ranges: equal types give that type, any UC gives UC, WT with
 *   only WB gives WT, and every other combination is undefined.
 * - Section 3.2.1, SYSCFG (C001_0010h): Tom2ForceMemTypeWB (bit 22) makes
 *   the default type WB from 4 GBytes to TOP_MEM2 while MTRRdefType.E is 1;
 *   variable ranges still override it. MtrrTom2En (bit 21) enables
 *   TOP_MEM2. Figure 7-18, TOP_MEM2 (C001_001Dh): address bits 51:23, all
 *   other bits reserved and ignored.
 * - Section 7.7.5: the MTRRs of all processors must characterize memory in
 *   the same way; the processors do not check this.
 * - Figure 16-2, APIC_BASE (01Bh): ABA 51:12, AE bit 11, EXTD bit 10, BSC
 *   bit 8 (read-only), bits 63:52, 9 and 7:0 MBZ; AE 0 with EXTD 1 is
 *   invalid (Table 16-5). Section 16.3.2: the APIC registers occupy the
 *   4-KByte page at ABA, which must point to an uncacheable region.
 * Section 15.25.9: under nested paging the MTRRs apply to system physical
 * addresses only, and there are no guest MTRRs.
 *
 * Not modelled here, and not checked: where an address is routed (system
 * memory or memory-mapped I/O through TOP_MEM, TOP_MEM2, the IORRs and
 * RdMem/WrMem; sections 7.9.1 to 7.9.4), the reserved routing and type
 * combinations of Table 7-13, and PAT (npt_regions.h chooses the host PAT
 * index). memory_zones.h decides the routing from TOP_MEM, TOP_MEM2 and the
 * IORRs of the same captures; this module reads none of TOP_MEM and the
 * IORRs. The fixed-range RdMem/WrMem bits are read only on an LP whose
 * MtrrFixDramModEn is set, which the SVM gate allows to differ between LPs,
 * so they are neither interpreted nor compared.
 *
 * This module only evaluates captured values: it executes no RDMSR or
 * WRMSR. The platform layer reads every register below on every LP before
 * LapisID changes any of them, and records 0 for a register that does not
 * exist (fixed ranges without MTRRcap.FIX, variable pairs at or above
 * VCNT).
 */

#define LAPISID_MSR_APIC_BASE 0x0000001Bu
#define LAPISID_MSR_MTRR_CAP 0x000000FEu
#define LAPISID_MSR_MTRR_PHYS_BASE0 0x00000200u /* base n: 200h + 2n, mask n: 201h + 2n */
#define LAPISID_MSR_MTRR_FIX64K_00000 0x00000250u
#define LAPISID_MSR_MTRR_FIX16K_80000 0x00000258u
#define LAPISID_MSR_MTRR_FIX16K_A0000 0x00000259u
#define LAPISID_MSR_MTRR_FIX4K_C0000 0x00000268u /* to F8000: 26Fh */
#define LAPISID_MSR_PAT 0x00000277u
#define LAPISID_MSR_MTRR_DEF_TYPE 0x000002FFu
#define LAPISID_MSR_IORR_BASE0 0xC0010016u /* base n: C001_0016h + 2n, mask n: C001_0017h + 2n */
#define LAPISID_MSR_TOP_MEM 0xC001001Au
#define LAPISID_MSR_TOP_MEM2 0xC001001Du

#define LAPISID_MEMORY_TYPE_UC 0x00u
#define LAPISID_MEMORY_TYPE_WC 0x01u
#define LAPISID_MEMORY_TYPE_WT 0x04u
#define LAPISID_MEMORY_TYPE_WP 0x05u
#define LAPISID_MEMORY_TYPE_WB 0x06u
#define LAPISID_MEMORY_TYPE_UC_MINUS 0x07u /* PAT only */

#define LAPISID_MTRR_FIXED_COUNT 11u
#define LAPISID_MTRR_FIXED_RANGES 88u
#define LAPISID_MTRR_VARIABLE_MAX 8u
#define LAPISID_IORR_COUNT 2u             /* section 7.9.2: pairs 0 and 1 */
/* 88 fixed ranges, two ends per variable range, 4 GBytes and TOP_MEM2
 * bound the number of runs to 107. */
#define LAPISID_MTRR_MAX_RUNS 128u

#define LAPISID_MTRR_CAP_VCNT UINT64_C(0xff)
#define LAPISID_MTRR_CAP_FIX (UINT64_C(1) << 8)
#define LAPISID_MTRR_CAP_WC (UINT64_C(1) << 10)
#define LAPISID_MTRR_DEF_TYPE_FE (UINT64_C(1) << 10)
#define LAPISID_MTRR_DEF_TYPE_E (UINT64_C(1) << 11)
#define LAPISID_MTRR_MASK_VALID (UINT64_C(1) << 11)
#define LAPISID_IORR_MASK_VALID (UINT64_C(1) << 11)
#define LAPISID_SYSCFG_MTRR_VAR_DRAM_EN (UINT64_C(1) << 20)
#define LAPISID_SYSCFG_MTRR_TOM2_EN (UINT64_C(1) << 21)
#define LAPISID_SYSCFG_TOM2_FORCE_MEM_TYPE_WB (UINT64_C(1) << 22)
#define LAPISID_APIC_BASE_BSC (UINT64_C(1) << 8)
#define LAPISID_APIC_BASE_EXTD (UINT64_C(1) << 10)
#define LAPISID_APIC_BASE_AE (UINT64_C(1) << 11)

/* Values one LP returned, index i of the array being LP i, as for the SVM
 * gate's captures (svm_capability.h); SYSCFG is taken from those. TOP_MEM
 * and the IORRs are read by memory_zones.h only. 288 bytes, no padding. */
typedef struct {
    uint64_t mtrr_cap;                               /* 0FEh */
    uint64_t mtrr_def_type;                          /* 2FFh */
    uint64_t fixed[LAPISID_MTRR_FIXED_COUNT];        /* 250h, 258h, 259h, 268h..26Fh */
    uint64_t variable_base[LAPISID_MTRR_VARIABLE_MAX]; /* 200h + 2n */
    uint64_t variable_mask[LAPISID_MTRR_VARIABLE_MAX]; /* 201h + 2n */
    uint64_t top_mem2;                               /* C001_001Dh */
    uint64_t apic_base;                              /* 01Bh */
    uint64_t top_mem;                                /* C001_001Ah */
    uint64_t iorr_base[LAPISID_IORR_COUNT];          /* C001_0016h + 2n */
    uint64_t iorr_mask[LAPISID_IORR_COUNT];          /* C001_0017h + 2n */
} lapisid_mtrr_lp_capture;

/* One run of equal memory type: [start, the next run's start), the last run
 * ending at 2^physical_address_bits. 16 bytes, no padding. */
typedef struct {
    uint64_t start;
    uint8_t type;        /* LAPISID_MEMORY_TYPE_UC..WB, never UC_MINUS */
    uint8_t reserved[7]; /* zero */
} lapisid_mtrr_run;

/* Written only by lapisid_mtrr_map_build. Runs ascend from 0, are
 * maximal (neighbouring runs differ in type) and cover every address below
 * 2^physical_address_bits. */
typedef struct {
    lapisid_mtrr_run runs[LAPISID_MTRR_MAX_RUNS];
    uint64_t local_apic_base;          /* ABA, the APIC register page */
    uint32_t run_count;
    uint32_t physical_address_bits;    /* the capability's */
    uint32_t logical_processor_count;  /* the capability's */
    uint32_t x2apic_mode;              /* APIC_BASE.EXTD, the same on every LP */
    uint32_t built;                    /* 1 */
    uint32_t reserved;                 /* zero */
} lapisid_mtrr_map;

typedef enum {
    LAPISID_MTRR_MAP_OK = 0,
    LAPISID_MTRR_MAP_INVALID_ARGUMENT = 1,
    /* The capability fails lapisid_svm_capability_check. */
    LAPISID_MTRR_MAP_CAPABILITY_INVALID = 2,
    /* MTRRcap: a reserved bit (63:11, 9) set or VCNT above 8. */
    LAPISID_MTRR_MAP_CAP_INVALID = 3,
    /* MTRRdefType: an MBZ bit set, or, while E is set, a type that is not
     * an MTRR type MTRRcap supports (WC only with MTRRcap.WC). */
    LAPISID_MTRR_MAP_DEF_TYPE_INVALID = 4,
    /* While the fixed ranges are in effect (E, FE and MTRRcap.FIX): a byte
     * with a reserved bit (7:5) set, RdMem or WrMem set while
     * MtrrFixDramModEn is clear, or an unsupported type. Without
     * MTRRcap.FIX: a fixed-range register that is not 0. */
    LAPISID_MTRR_MAP_FIXED_INVALID = 5,
    /* While E is set, a pair whose V bit is set with an MBZ bit set, an
     * unsupported type, a base at or above 2^physical width, a mask that is
     * not contiguous from the top of the physical width, mask bits 51 down
     * to the width that are neither all set nor all clear, or a base not
     * aligned to the size; or a pair at or above VCNT that is not 0. */
    LAPISID_MTRR_MAP_VARIABLE_INVALID = 6,
    /* Tom2ForceMemTypeWB acts (with MTRRdefType.E) while MtrrTom2En is
     * clear, which the APM leaves undefined. */
    LAPISID_MTRR_MAP_TOP_MEM2_INVALID = 7,
    /* Variable ranges of types whose overlap section 7.7.4 leaves
     * undefined cover a common address outside the fixed ranges. */
    LAPISID_MTRR_MAP_OVERLAP_UNDEFINED = 8,
    /* APIC_BASE: an MBZ bit set, AE clear (with or without EXTD), or a base
     * at or above 2^physical width. */
    LAPISID_MTRR_MAP_APIC_BASE_INVALID = 9,
    /* This LP's memory types, its APIC base or its EXTD differ from LP 0's. */
    LAPISID_MTRR_MAP_NOT_UNIFORM = 10,
    /* The memory type at the local APIC page is not UC (section 16.3.2). */
    LAPISID_MTRR_MAP_APIC_NOT_UNCACHEABLE = 11
} lapisid_mtrr_map_reason;

typedef struct {
    lapisid_mtrr_map_reason reason;
    /* The first failing LP, or LAPISID_LP_INDEX_UNKNOWN for the arguments,
     * the capability, the APIC page type and on success. */
    uint32_t logical_processor_index;
} lapisid_mtrr_map_report;

/*
 * Builds the memory type map of the platform from every LP's capture.
 * Order of evaluation, the first failure deciding status and report:
 * 1. NULL capability, captures, svm_captures or map: INVALID_ARGUMENT.
 * 2. The capability passes lapisid_svm_capability_check (UNSUPPORTED).
 * 3. logical_processor_count equals the capability's, so every LP the gate
 *    checked has a capture here, and *map overlaps no input
 *    (INVALID_ARGUMENT).
 * 4. For each LP in ascending order: MTRRcap, MTRRdefType, the fixed
 *    ranges, the variable pairs, the TOP_MEM2 rule and APIC_BASE as listed
 *    in lapisid_mtrr_map_reason, all AUDIT_REQUIRED; then its memory type
 *    for every address below 2^physical width, where an undefined overlap
 *    is AUDIT_REQUIRED; then, from LP 1 on, the types, the APIC base page
 *    and EXTD equal LP 0's (AUDIT_REQUIRED). Fields are checked where a
 *    type depends on them: not the fixed-range bytes unless E, FE and FIX
 *    are set, not a pair whose V bit is clear, not MTRRdefType's type or
 *    any variable pair while E is clear, and not TOP_MEM2 while
 *    Tom2ForceMemTypeWB does not act. Raw values may differ between LPs
 *    where they do not change a type.
 * 5. The type at the APIC page is UC (AUDIT_REQUIRED).
 * The type of an address: UC everywhere while MTRRdefType.E is clear;
 * below 1 MByte the fixed range's while MTRRcap.FIX and MTRRdefType.FE are
 * set; else the combination of the valid variable ranges that hold it;
 * else WB from 4 GBytes below TOP_MEM2 while Tom2ForceMemTypeWB acts; else
 * MTRRdefType's type.
 * *map is written only on OK. report may be NULL; when not NULL it is
 * written on every return, unless it overlaps an input or *map, which
 * returns INVALID_ARGUMENT and writes nothing. Executes no MSR access.
 */
lapisid_status lapisid_mtrr_map_build(
    const lapisid_svm_capability *capability,
    const lapisid_svm_lp_capture *svm_captures,
    const lapisid_mtrr_lp_capture *captures,
    uint32_t logical_processor_count, lapisid_mtrr_map *map,
    lapisid_mtrr_map_report *report);

/* Re-checks that *map is one build could have written: built, a physical
 * width of 1..52 bits, 1..LAPISID_MTRR_MAX_RUNS runs, the first at 0,
 * strictly ascending below 2^width, MTRR types only, neighbours of
 * different type, reserved bytes zero, an LP count of
 * 1..LAPISID_LP_MAX_COUNT, EXTD 0 or 1, and a page-aligned APIC base below
 * 2^width whose type is UC. OK or INVALID_ARGUMENT. Reads only. */
lapisid_status lapisid_mtrr_map_check(const lapisid_mtrr_map *map);

/* The memory type of the byte at address and the end of its run (the
 * first address after it of another type, or 2^width), written only on OK.
 * INVALID_ARGUMENT for NULL, a map that fails lapisid_mtrr_map_check, an
 * address at or above 2^width, or an output overlapping the map or the
 * other output. */
lapisid_status lapisid_mtrr_map_type(const lapisid_mtrr_map *map,
                                     uint64_t address, uint8_t *type,
                                     uint64_t *run_end);

#endif
