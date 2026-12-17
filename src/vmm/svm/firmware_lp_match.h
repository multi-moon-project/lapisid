#ifndef LAPISID_SVM_FIRMWARE_LP_MATCH_H
#define LAPISID_SVM_FIRMWARE_LP_MATCH_H

#include "svm_capability.h"
#include "../../firmware/acpi/madt.h"

/* GATE4-01 (a): the LP captures the SVM gate accepted, matched against the
 * firmware's own lists of the platform's LPs. The gate's LP-set rules see
 * only what each captured LP reports, so on their own they cannot tell that
 * a whole package was left out, or that ApicIdSize is larger than the
 * hardware's and merges packages that each miss LPs. Profile v2 (step 4 in
 * svm_capability.h) refuses both whenever the profile carries the
 * reference platform's topology; it cannot when the profile itself was
 * made from such a capture (docs/18 §10.1, §12.4). The firmware lists catch
 * them in both cases, as long as they name the missing LPs: the UEFI MP
 * services list the LPs the firmware found, and the MADT lists the
 * processors the OS will be told about.
 *
 * Sources. The UEFI Forum's site refused automated download of the PI and
 * ACPI specifications (HTTP 403, 2026-12-17), so these definitions come from
 * the reference implementations of both, pinned by commit:
 * - TianoCore EDK2 MdePkg/Include/Protocol/MpService.h (commit 6f73fbea),
 *   which implements EFI_MP_SERVICES_PROTOCOL of PI Volume 2:
 *   EFI_PROCESSOR_INFORMATION; StatusFlag bit 0 BSP, bit 1 enabled, bit 2
 *   healthy, "Bits 3..31 are reserved and must be 0", and a BSP is never
 *   disabled; Location.Package is the zero-based physical package. Its
 *   ProcessorId text ("the same as the Local APIC ID. Only the lower 8 bits
 *   are used") predates x2APIC. EDK2's MpInitLib (UefiCpuPkg MpLib.c,
 *   commit 48a80b65) reports the whole APIC ID. Its GetProcessorInfo, which
 *   only the BSP may call, derives Location from that ID with
 *   GetProcessorLocationByApicId (UefiCpuPkg BaseXApicX2ApicLib.c, commit
 *   e49e1842). That function executes CPUID on its caller, the BSP. It
 *   returns Package 0 for every ID when Fn0000_0001_EDX[HTT] is clear;
 *   otherwise it shifts the ID by the level shifts of leaf 0Bh whenever
 *   that leaf reports logical processors, and only without it falls back,
 *   on AMD, to Fn8000_0008_ECX ApicIdCoreIdSize and Fn8000_001E. So the
 *   firmware's packages need not come from the ApicIdSize that the gate
 *   and step 4 below read, and step 4 is a consistency check, not
 *   independent evidence.
 * - EDK2 MdePkg/Include/IndustryStandard/Acpi65.h (commit ac8655e8): MADT
 *   structure type 0, Processor Local APIC, with an 8-bit ApicId; type 9,
 *   Processor Local x2APIC, with a 32-bit X2ApicId; and their Flags, bit 0
 *   Enabled and bit 1 Online Capable, "All other bits are reserved and must
 *   be 0".
 * - ACPICA source/include/actbl2.h (commit a918446f): Enabled, "Processor is
 *   usable if set"; Online Capable, "System HW supports enabling processor
 *   at runtime".
 * These are not the specification text, which the owner can check them
 * against. This module only compares its arguments: it calls no firmware
 * service, reads no ACPI table and executes no CPUID. */

/* One EFI_PROCESSOR_INFORMATION, as the platform layer copied it from
 * EFI_MP_SERVICES_PROTOCOL.GetProcessorInfo. Entry i is ProcessorNumber i,
 * for every number below GetNumberOfProcessors' NumberOfProcessors, which
 * counts disabled processors too. */
typedef struct {
    uint64_t processor_id; /* ProcessorId: the processor's APIC ID */
    uint32_t status_flag;  /* StatusFlag */
    uint32_t package;      /* Location.Package */
} lapisid_firmware_processor;

#define LAPISID_MP_STATUS_BSP UINT32_C(0x00000001)
#define LAPISID_MP_STATUS_ENABLED UINT32_C(0x00000002)
#define LAPISID_MP_STATUS_HEALTHY UINT32_C(0x00000004)
#define LAPISID_MP_STATUS_DEFINED UINT32_C(0x00000007)

/* The MADT processor records (lapisid_madt_processor), their types and
 * flags and LAPISID_MADT_PROCESSOR_MAX are defined in firmware/acpi/madt.h,
 * whose lapisid_madt_parse copies them from the table. */

typedef enum {
    LAPISID_FIRMWARE_LP_OK = 0,
    LAPISID_FIRMWARE_LP_INVALID_ARGUMENT = 1,
    /* Two captures report one x2APIC ID. */
    LAPISID_FIRMWARE_LP_CAPTURE_REPEATED = 2,
    /* The MP services count a different number of processors. */
    LAPISID_FIRMWARE_LP_MP_COUNT = 3,
    /* A StatusFlag that MpService.h does not define: a bit above bit 2, or
     * the BSP bit without Enabled ("Invalid. The BSP can never be in the
     * disabled state."). */
    LAPISID_FIRMWARE_LP_MP_STATUS_INVALID = 4,
    LAPISID_FIRMWARE_LP_MP_DISABLED = 5,
    LAPISID_FIRMWARE_LP_MP_UNHEALTHY = 6,
    /* ProcessorId is not the x2APIC ID the capture reports. */
    LAPISID_FIRMWARE_LP_MP_ID_MISMATCH = 7,
    /* No processor, or a second one, is the BSP. */
    LAPISID_FIRMWARE_LP_MP_BSP = 8,
    /* The firmware groups the LPs into packages differently. */
    LAPISID_FIRMWARE_LP_PACKAGE_MISMATCH = 9,
    /* Neither type 0 nor type 9, a type 0 APIC ID above FFh, or a Flags bit
     * above bit 1. */
    LAPISID_FIRMWARE_LP_MADT_RECORD_INVALID = 10,
    /* A processor that is not enabled but can be enabled at runtime. */
    LAPISID_FIRMWARE_LP_MADT_ONLINE_CAPABLE = 11,
    /* An enabled processor that no capture reports. */
    LAPISID_FIRMWARE_LP_MADT_UNKNOWN = 12,
    /* A second enabled structure for one APIC ID. */
    LAPISID_FIRMWARE_LP_MADT_REPEATED = 13,
    /* A captured LP that no enabled structure names. */
    LAPISID_FIRMWARE_LP_MADT_MISSING = 14
} lapisid_firmware_lp_reason;

typedef struct {
    lapisid_firmware_lp_reason reason;
    /* The LP the failure names, or LAPISID_LP_INDEX_UNKNOWN. */
    uint32_t logical_processor_index;
    /* The MP services entry (MP and package reasons) or the MADT structure
     * (MADT reasons other than MISSING) the failure names, or
     * LAPISID_LP_INDEX_UNKNOWN. */
    uint32_t firmware_index;
} lapisid_firmware_lp_report;

/*
 * Matches the captures against both firmware lists. captures and
 * logical_processor_count must be those for which
 * lapisid_svm_capability_evaluate returned OK. This function reads only
 * their x2APIC IDs and LP 0's ApicIdSize (Fn8000_0008_ECX[15:12]), as the
 * gate's package rule does. Capture i must have been taken on the firmware's
 * ProcessorNumber i. A disabled processor cannot be captured, because the
 * MP services run no code on it; step 3a refuses it whatever the captures.
 * madt_processors holds every type 0 and type 9 structure of the MADT, in
 * table order, as lapisid_madt_parse (firmware/acpi/madt.h) returns them.
 *
 * Order of evaluation:
 * 1. Arguments (INVALID_ARGUMENT): an array is NULL; logical_processor_count
 *    is 0 or above LAPISID_LP_MAX_COUNT; processor_count is above
 *    LAPISID_LP_MAX_COUNT; madt_processor_count is above
 *    LAPISID_MADT_PROCESSOR_MAX.
 * 2. No two captures report one x2APIC ID (CAPTURE_REPEATED, at the first
 *    LP, in ascending order, that repeats an earlier LP's ID). The gate
 *    already refuses this; it is checked again because every rule below
 *    relies on it.
 * 3. MP services:
 *    a. For each of the processor_count entries, in ascending order, its
 *       StatusFlag: a value MpService.h defines (MP_STATUS_INVALID);
 *       enabled (MP_DISABLED); healthy (MP_UNHEALTHY). These reasons name
 *       the entry and no LP.
 *    b. processor_count equals logical_processor_count (MP_COUNT).
 *    c. For each entry, in ascending order: ProcessorId, all 64 bits, equal
 *       to capture i's x2APIC ID (MP_ID_MISMATCH); not a second BSP
 *       (MP_BSP).
 *    d. One entry is the BSP (MP_BSP, with no index).
 * 4. Packages: two LPs share a firmware package exactly when their x2APIC
 *    IDs above the low ApicIdSize bits are equal. PACKAGE_MISMATCH names the
 *    first LP, in ascending order, that an earlier LP shares a package with
 *    in one grouping but not in the other. Only the grouping is compared,
 *    not the package numbers. ApicIdSize 0 makes every LP a package of its
 *    own, as in the gate.
 * 5. MADT, for each structure in table order:
 *    a. Type 0 with an APIC ID of at most FFh, or type 9, and no Flags bit
 *       above bit 1 (MADT_RECORD_INVALID).
 *    b. Enabled clear: with Online Capable set, the hardware could bring the
 *       processor up after launch, outside LapisID (MADT_ONLINE_CAPABLE).
 *       With it clear, the processor is neither usable nor can it be
 *       enabled, so the structure is skipped. Online Capable is defined
 *       from ACPI 6.3 on; in an older table bit 1 is reserved, and a clear
 *       bit does not show that the processor cannot be hot-added (docs/18
 *       §10.7).
 *    c. Enabled set, whatever Online Capable holds: the APIC ID is a
 *       captured x2APIC ID (MADT_UNKNOWN), and no earlier enabled structure
 *       names it (MADT_REPEATED, which also names the LP).
 *    Then every captured LP, in ascending order, is named by an enabled
 *    structure (MADT_MISSING, with no structure index).
 *
 * The first failing check decides the status and the report.
 * MP_DISABLED, MP_UNHEALTHY and MADT_ONLINE_CAPABLE return UNSUPPORTED: the
 * platform has an LP that LapisID cannot virtualize at launch. An entry
 * disabled after its capture (EnableDisableAP, or SwitchBSP without
 * EnableOldBSP) is refused the same way. Every other failure past the
 * arguments returns AUDIT_REQUIRED: the captures and the firmware lists
 * disagree, or a list holds a value that is not defined.
 * report may be NULL. When report is not NULL, it is written on every return,
 * except when it overlaps an input array (counted in whole entries, even past
 * the bounds above): that call returns INVALID_ARGUMENT and writes nothing.
 * Nothing else is written.
 *
 * OK means that the enabled MADT processors are exactly the captured LPs,
 * each named once, that the MP services list the same LPs in capture order,
 * all enabled and healthy with one BSP, and that the firmware groups them
 * into packages as the gate does. It proves nothing about a processor that
 * both firmware lists leave out (docs/18 §10).
 */
lapisid_status lapisid_svm_firmware_lp_match(
    const lapisid_svm_lp_capture *captures, uint32_t logical_processor_count,
    const lapisid_firmware_processor *processors, uint32_t processor_count,
    const lapisid_madt_processor *madt_processors,
    uint32_t madt_processor_count, lapisid_firmware_lp_report *report);

#endif
