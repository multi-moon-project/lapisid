#ifndef LAPISID_SVM_MEMORY_ZONES_H
#define LAPISID_SVM_MEMORY_ZONES_H

#include "mtrr_map.h"

/*
 * Where each system physical address is routed (docs/18 section 16.2, rule
 * R3): to system memory, the DRAM zone, or to memory-mapped I/O, the MMIO
 * zone. The zones come from the top-of-memory registers and the IORRs that
 * every LP reported. The NPT source-range builder (docs/18 section 16.7)
 * classifies the UEFI memory map against them.
 *
 * Sources: AMD64 APM Vol. 2 (24593) rev. 3.46.
 * - Section 3.2.1, Figure 3-11, SYSCFG (C001_0010h): MtrrVarDramEn (bit 20)
 *   enables TOP_MEM and the variable-range IORRs, and MtrrTom2En (bit 21)
 *   enables TOP_MEM2. While a bit is clear, its registers are disabled.
 * - Section 7.9.4: system memory receives accesses from 0 to TOP_MEM - 1
 *   and from 1_0000_0000h to TOP_MEM2 - 1. Memory-mapped I/O receives
 *   accesses from TOP_MEM to FFFF_FFFFh and from TOP_MEM2 to the top of the
 *   physical address space. While the top-of-memory registers are
 *   disabled, accesses default to memory-mapped I/O. Figure 7-18: TOP_MEM
 *   (C001_001Ah) and TOP_MEM2 (C001_001Dh) hold an 8-MByte aligned address
 *   in bits 51:23; every other bit is reserved and ignored.
 * - Section 7.9.2, Figures 7-15 and 7-16: IORRBase n (C001_0016h + 2n) and
 *   IORRMask n (C001_0017h + 2n), n = 0 and 1. While the pair's V bit (mask
 *   bit 11) is set, the pair routes the range it selects by RdMem (base
 *   bit 4) and WrMem (base bit 3). PhysBase and PhysMask are bits 51:12,
 *   and every other bit is ignored. Section 7.9.3: overlapping IORRs are
 *   implementation-dependent.
 *
 * Modelled: TOP_MEM, and TOP_MEM2 while MtrrTom2En is set.
 *
 * Refused as not modelled:
 * - MtrrVarDramEn clear, which routes everything below 4 GBytes to
 *   memory-mapped I/O;
 * - TOP_MEM above 4 GBytes, where section 7.9.4 leaves the MMIO range
 *   below 4 GBytes undefined, or above 2^physical width;
 * - while MtrrTom2En is set, TOP_MEM2 below 4 GBytes or above 2^physical
 *   width;
 * - an IORR pair whose V bit is set, because its routing over the zones
 *   is not modelled.
 *
 * Not read: the fields of an IORR pair whose V bit is clear, TOP_MEM2 while
 * MtrrTom2En is clear, and the ignored bits of TOP_MEM and TOP_MEM2.
 *
 * Not modelled and not checked:
 * - the fixed-range RdMem/WrMem routing below 1 MByte, because the
 *   source-range builder maps the first MByte as one class whatever its
 *   routing (docs/18 section 16.2, rule R6);
 * - the MMIO configuration base C001_0058h, which is model-specific (PPR)
 *   and waits for PPR 56214 (docs/18 section 16.7).
 *
 * The zones span [0, 2^physical width), the capability's physical width,
 * as the MTRR map does, also while memory encryption reduces the effective
 * width: the NPT space refuses every region that ends above the smallest
 * of the effective width, the guest width and 48 (npt_space.h), so the part
 * of a zone above that width maps nothing.
 *
 * This module only evaluates captured values: it executes no RDMSR or
 * WRMSR. The captures are the same ones lapisid_mtrr_map_build takes, and
 * SYSCFG comes from the SVM gate's captures.
 */

#define LAPISID_MEMORY_ZONE_MMIO 0u
#define LAPISID_MEMORY_ZONE_DRAM 1u

/* Written only by lapisid_memory_zones_build. The DRAM zone is
 * [0, dram_low_end) and [4 GBytes, dram_high_end). Every other address
 * below 2^physical_address_bits is in the MMIO zone. 32 bytes, no
 * padding. */
typedef struct {
    uint64_t dram_low_end;            /* TOP_MEM[51:23] */
    uint64_t dram_high_end;           /* TOP_MEM2[51:23] with MtrrTom2En, else 4 GBytes */
    uint32_t physical_address_bits;   /* the capability's */
    uint32_t logical_processor_count; /* the capability's */
    uint32_t built;                   /* 1 */
    uint32_t reserved;                /* zero */
} lapisid_memory_zones;

typedef enum {
    LAPISID_MEMORY_ZONES_OK = 0,
    LAPISID_MEMORY_ZONES_INVALID_ARGUMENT = 1,
    /* The capability fails lapisid_svm_capability_check. */
    LAPISID_MEMORY_ZONES_CAPABILITY_INVALID = 2,
    /* SYSCFG.MtrrVarDramEn is clear: TOP_MEM and the IORRs are disabled. */
    LAPISID_MEMORY_ZONES_TOP_MEM_DISABLED = 3,
    /* TOP_MEM[51:23] above 4 GBytes or above 2^physical width. */
    LAPISID_MEMORY_ZONES_TOP_MEM_INVALID = 4,
    /* While SYSCFG.MtrrTom2En is set: TOP_MEM2[51:23] below 4 GBytes or
     * above 2^physical width. */
    LAPISID_MEMORY_ZONES_TOP_MEM2_INVALID = 5,
    /* The V bit of an IORR pair is set. */
    LAPISID_MEMORY_ZONES_IORR_ENABLED = 6,
    /* This LP's zone ends differ from LP 0's. */
    LAPISID_MEMORY_ZONES_NOT_UNIFORM = 7
} lapisid_memory_zones_reason;

typedef struct {
    lapisid_memory_zones_reason reason;
    /* The first failing LP, or LAPISID_LP_INDEX_UNKNOWN for the arguments,
     * the capability and on success. */
    uint32_t logical_processor_index;
} lapisid_memory_zones_report;

/*
 * Decides the zones from every LP's captures. Order of evaluation, with the
 * first failure deciding status and report:
 * 1. A NULL capability, svm_captures, captures or zones: INVALID_ARGUMENT.
 * 2. The capability passes lapisid_svm_capability_check (UNSUPPORTED).
 * 3. logical_processor_count equals the capability's, so that every LP the
 *    gate checked has a capture here, and *zones overlaps no input
 *    (INVALID_ARGUMENT).
 * 4. For each LP in ascending order, all AUDIT_REQUIRED:
 *    a. MtrrVarDramEn is set in its SYSCFG.
 *    b. TOP_MEM[51:23] is at most 4 GBytes and at most 2^physical width.
 *    c. While its MtrrTom2En is set, TOP_MEM2[51:23] is from 4 GBytes to
 *       2^physical width.
 *    d. The V bit of IORR pair 0, then of pair 1, is clear.
 *    e. From LP 1 on, dram_low_end and dram_high_end equal LP 0's.
 *    The LP's dram_high_end is 4 GBytes while its MtrrTom2En is clear,
 *    and also when its TOP_MEM2 is 4 GBytes: either way the LP routes
 *    every address from 4 GBytes up to memory-mapped I/O. Raw values may
 *    differ between LPs wherever they do not change a zone.
 * *zones is written only on OK. report may be NULL. When report is not
 * NULL, it is written on every return, unless it overlaps an input or
 * *zones; that case returns INVALID_ARGUMENT and writes nothing. Executes
 * no MSR access.
 */
lapisid_status lapisid_memory_zones_build(
    const lapisid_svm_capability *capability,
    const lapisid_svm_lp_capture *svm_captures,
    const lapisid_mtrr_lp_capture *captures,
    uint32_t logical_processor_count, lapisid_memory_zones *zones,
    lapisid_memory_zones_report *report);

/* Re-checks that *zones is a value build could have written:
 * - built 1 and reserved 0;
 * - a physical width of 1..52 bits;
 * - an LP count of 1..LAPISID_LP_MAX_COUNT;
 * - dram_low_end 8-MByte aligned, at most 4 GBytes and at most 2^width;
 * - dram_high_end 8-MByte aligned, at least 4 GBytes, and at most the
 *   larger of 4 GBytes and 2^width.
 * Returns OK or INVALID_ARGUMENT. Reads only. */
lapisid_status lapisid_memory_zones_check(const lapisid_memory_zones *zones);

/* The zone of the byte at address (LAPISID_MEMORY_ZONE_DRAM or
 * LAPISID_MEMORY_ZONE_MMIO), and the end of its segment: the first address
 * after it that lies in the other zone, or 2^width. Both outputs are written
 * only on OK. INVALID_ARGUMENT for:
 * - NULL;
 * - zones that fail lapisid_memory_zones_check;
 * - an address at or above 2^width;
 * - an output that overlaps *zones or the other output. */
lapisid_status lapisid_memory_zone_at(const lapisid_memory_zones *zones,
                                      uint64_t address, uint32_t *zone,
                                      uint64_t *segment_end);

#endif
