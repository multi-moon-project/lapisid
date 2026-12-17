#ifndef LAPISID_SVM_CAPABILITY_H
#define LAPISID_SVM_CAPABILITY_H

#include "../../cpu/reference_profile/reference_profile.h"
#include "../core/lp_state.h"

/* Host-side SVM capability gate, evaluated before any per-LP allocation.
 * Sources: AMD64 APM Vol. 3 (24594) rev. 3.39 Appendix E.3.1, E.3.2,
 * E.3.8 (Fn0000_000B), E.4.1, E.4.2, E.4.7, E.4.9, E.4.17 and E.5 (LPs per
 * package); Vol. 2 (24593) rev. 3.46 sections 3.1.7 (EFER), 3.2.1 (SYSCFG),
 * 7.10.1 and 7.10.2 (memory encryption width and enable), 15.4 (enabling
 * SVM), 15.5.1 (ASID 0 is an illegal guest state), 15.16.1 (TLB_CONTROL),
 * 15.27 (SKINIT), 15.30.1 (VM_CR) and 15.31 (SVM-Lock). Some Family 19h
 * details come from PPR 56569, which covers Family 19h Model 51h A1, not
 * the lab's Model 21h; its Model 21h counterpart has not been checked, so
 * each such rule below is the stricter choice, marked as an example, or,
 * for the one relaxation (SYSCFG bit 19 may differ between LPs), marked as
 * not verified for Model 21h. This module only evaluates captured values:
 * it executes no CPUID, RDMSR or WRMSR and writes no MSR. */

#define LAPISID_CPUID_TOPOLOGY_LEAF 0x0000000Bu
#define LAPISID_CPUID_EXT_MAX_LEAF 0x80000000u
#define LAPISID_CPUID_EXT_FEATURE_LEAF 0x80000001u
#define LAPISID_CPUID_EXT_ADDRESS_LEAF 0x80000008u
#define LAPISID_CPUID_SVM_LEAF 0x8000000Au
#define LAPISID_CPUID_MEMORY_ENCRYPTION_LEAF 0x8000001Fu
#define LAPISID_CPUID_EXT_LEAF_LAST 0x8000FFFFu

/* Fn0000_0001 fields that legitimately differ per LP or follow software
 * state: EBX[31:24] initial APIC ID, ECX[27] OSXSAVE (follows CR4.OSXSAVE),
 * ECX[31] (reserved for a hypervisor, checked on its own) and EDX[9] APIC
 * (follows APIC_BASE.ApicEn). Every other bit must equal the profile. */
#define LAPISID_CPUID_LEAF1_EBX_APIC_ID UINT32_C(0xff000000)
#define LAPISID_CPUID_LEAF1_ECX_OSXSAVE (UINT32_C(1) << 27)
#define LAPISID_CPUID_LEAF1_ECX_HYPERVISOR (UINT32_C(1) << 31)
#define LAPISID_CPUID_LEAF1_EDX_APIC (UINT32_C(1) << 9)
/* Fn0000_0001_EDX[HTT] (bit 28); with it set, EBX[23:16]
 * LogicalProcessorCount is the number of LPs per package (E.3.2, E.5.1). */
#define LAPISID_CPUID_LEAF1_EDX_HTT (UINT32_C(1) << 28)

/* CPUID Fn8000_0001_ECX[SVM] (bit 2). */
#define LAPISID_CPUID_EXT1_ECX_SVM (UINT32_C(1) << 2)

/* CPUID Fn8000_000A_EDX flags. The gate requires NP and NRIPS and
 * interprets SVML and FlushByAsid; VMCB_CLEAN, DECODE_ASSISTS, ROGPT and
 * the ECX PW flag are defined for later consumers. */
#define LAPISID_SVM_EDX_NP (UINT32_C(1) << 0)
#define LAPISID_SVM_EDX_SVML (UINT32_C(1) << 2)
#define LAPISID_SVM_EDX_NRIPS (UINT32_C(1) << 3)
#define LAPISID_SVM_EDX_VMCB_CLEAN (UINT32_C(1) << 5)
#define LAPISID_SVM_EDX_FLUSH_BY_ASID (UINT32_C(1) << 6)
#define LAPISID_SVM_EDX_DECODE_ASSISTS (UINT32_C(1) << 7)
#define LAPISID_SVM_EDX_ROGPT (UINT32_C(1) << 21)
/* CPUID Fn8000_000A_ECX[PW] (bit 1): Paging-Write. */
#define LAPISID_SVM_ECX_PAGING_WRITE (UINT32_C(1) << 1)

/* CPUID Fn8000_001F: EAX[SME] (bit 0), EBX[5:0] CbitPosition and EBX[11:6]
 * PhysAddrReduction. The APM sets no bound on the reduction. LapisID accepts
 * 00h..05h for every profile: PPR 56569 (Family 19h Model 51h) defines
 * those and marks 06h..3Fh reserved, and a larger value fails closed. */
#define LAPISID_SME_EAX_SME (UINT32_C(1) << 0)
#define LAPISID_SME_REDUCTION_MAX 5u

#define LAPISID_MSR_EFER 0xC0000080u
#define LAPISID_EFER_SVME (UINT64_C(1) << 12)
#define LAPISID_MSR_VM_CR 0xC0010114u
/* Figure 15-27: VM_CR bit 0 DPD, 1 R_INIT, 2 DIS_A20M, 3 LOCK, 4 SVMDIS,
 * 63:5 reserved, MBZ. SKINIT sets DPD, R_INIT and DIS_A20M (section 15.27);
 * the BIOS recipe of PPR 56569 (Model 51h) programs only SVMDIS and LOCK. */
#define LAPISID_VM_CR_SKINIT_MASK UINT64_C(0x7)
#define LAPISID_VM_CR_LOCK (UINT64_C(1) << 3)
#define LAPISID_VM_CR_SVMDIS (UINT64_C(1) << 4)
#define LAPISID_VM_CR_RESERVED_MASK (~UINT64_C(0x1f))
/* SYSCFG (C001_0010h), Figure 3-11: bits 18..26 are defined (18
 * MtrrFixDramEn, 19 MtrrFixDramModEn, 20 MtrrVarDramEn, 21 MtrrTom2En,
 * 22 Tom2ForceMemTypeWB, 23 MemEncryptionModEn, 24 SecureNestedPagingEn,
 * 25 VMPLEn, 26 HostMultiKeyMemEncrModeEn); 63:27 and 17:0 are MBZ. */
#define LAPISID_MSR_SYSCFG 0xC0010010u
#define LAPISID_SYSCFG_DEFINED_MASK (UINT64_C(0x1ff) << 18)
#define LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN (UINT64_C(1) << 19)
#define LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN (UINT64_C(1) << 23)
#define LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN (UINT64_C(1) << 24)
#define LAPISID_SYSCFG_VMPL_EN (UINT64_C(1) << 25)
#define LAPISID_SYSCFG_HOST_MULTI_KEY_EN (UINT64_C(1) << 26)

/* Table 15-9 TLB_CONTROL encodings selected for nested-page-table changes.
 * 03h (this guest's entries) requires FlushByAsid; without it, 01h (entire
 * TLB) is the only flush encoding. */
#define LAPISID_SVM_TLB_CONTROL_FLUSH_ALL 0x01u
#define LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST 0x03u

/* AMD64 long mode supports physical addresses of at most 52 bits. */
#define LAPISID_PHYSICAL_ADDRESS_BITS_MAX 52u

/* Values one LP returned before LapisID changed any SVM state. Index i of
 * the capture array is logical processor i; each LP of the platform must
 * appear exactly once. The platform layer that runs CPUID/RDMSR on each LP
 * is outside this module. It also reads the microcode revision the same way
 * the reference profile was measured; the Zen 3 PPRs name MSR0000_008B
 * PATCH_LEVEL[31:0]. */
typedef struct {
    lapisid_cpuid_result leaf0;          /* CPUID Fn0000_0000 */
    lapisid_cpuid_result leaf1;          /* CPUID Fn0000_0001 */
    lapisid_cpuid_result ext_leaf0;      /* CPUID Fn8000_0000 */
    lapisid_cpuid_result ext_leaf1;      /* CPUID Fn8000_0001 */
    lapisid_cpuid_result address_leaf;   /* CPUID Fn8000_0008 */
    lapisid_cpuid_result svm_leaf;       /* CPUID Fn8000_000A */
    lapisid_cpuid_result memory_encryption_leaf; /* CPUID Fn8000_001F */
    uint64_t vm_cr;                      /* MSR C001_0114h */
    uint64_t efer;                       /* MSR C000_0080h */
    uint64_t syscfg;                     /* MSR C001_0010h */
    uint32_t microcode_revision;
    uint32_t x2apic_id;                  /* CPUID Fn0000_000B_EDX, ECX=0 */
} lapisid_svm_lp_capture;

typedef enum {
    LAPISID_SVM_GATE_OK = 0,
    LAPISID_SVM_GATE_INVALID_ARGUMENT = 1,
    LAPISID_SVM_GATE_PROFILE_INVALID = 2,
    LAPISID_SVM_GATE_PROFILE_NOT_SVM = 3,
    LAPISID_SVM_GATE_VENDOR_NOT_AMD = 4,
    LAPISID_SVM_GATE_HYPERVISOR_PRESENT = 5,
    /* Vendor, Fn0000_0000, signature (Fn0000_0001_EAX and Fn8000_0001_EAX),
     * microcode, or a Fn0000_0001 feature bit differs from the profile. */
    LAPISID_SVM_GATE_MODEL_MISMATCH = 6,
    /* Fn0000_0000_EAX below 0Bh, or Fn8000_0000_EAX outside
     * 8000_0001h..8000_FFFFh, or below 8000_000Ah once SVM is reported. */
    LAPISID_SVM_GATE_LEAF_RANGE = 7,
    LAPISID_SVM_GATE_SVM_NOT_AVAILABLE = 8,
    LAPISID_SVM_GATE_VM_CR_RESERVED = 9,
    /* VM_CR.SVMDIS=1 and SVML=0: the section 15.4 algorithm's "disabled at
     * BIOS, not unlockable"; only a firmware setting can enable SVM. */
    LAPISID_SVM_GATE_DISABLED_BY_FIRMWARE = 10,
    /* VM_CR.SVMDIS=1 and SVML=1: section 15.4's "disabled with key".
     * SVML only says the SVM-Lock feature exists (section 15.31); the key
     * cannot be read, and the firmware disable recipe of PPR 56569 (Model
     * 51h) uses key 0 with LOCK=1, which only a processor reset clears. On
     * SVML=1 parts, the lab's Model 21h included (its measured
     * Fn8000_000A_EDX has bit 2 set), this is therefore also what an
     * ordinary firmware "SVM disabled" setting can report; the remedy is
     * that setting. LapisID never writes SVM_KEY, SVMDIS or LOCK. */
    LAPISID_SVM_GATE_DISABLED_WITH_KEY = 11,
    /* EFER.SVME was already 1: SVM is owned by other software. Checked
     * before SVMDIS, because SVMDIS=1 with SVME=1 cannot arise from the
     * architecture (SVMDIS makes SVME MBZ, and setting SVMDIS while SVME is
     * 1 raises #GP; section 15.30.1): the pair means another SVM owner or a
     * bad capture, not a firmware setting. */
    LAPISID_SVM_GATE_ALREADY_ENABLED = 12,
    /* SYSCFG enables SEV-SNP, VMPLs or multi-key encryption, whose RMP and
     * key rules this backend does not model. */
    LAPISID_SVM_GATE_SECURE_NESTED_PAGING = 13,
    /* SYSCFG.MemEncryptionModeEn with no reported SME, a reduction above
     * LAPISID_SME_REDUCTION_MAX, or a C-bit below the effective width or
     * above bit 51. */
    LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT = 14,
    LAPISID_SVM_GATE_NESTED_PAGING_MISSING = 15,
    LAPISID_SVM_GATE_NRIP_SAVE_MISSING = 16,
    LAPISID_SVM_GATE_ASID_UNAVAILABLE = 17,
    LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID = 18,
    LAPISID_SVM_GATE_LP_NOT_UNIFORM = 19,
    /* VM_CR DPD, R_INIT or DIS_A20M set: SKINIT ran, or another SVM owner
     * configured INIT redirection. */
    LAPISID_SVM_GATE_VM_CR_SKINIT_STATE = 20,
    /* A SYSCFG bit outside 26:18 is set. */
    LAPISID_SVM_GATE_SYSCFG_RESERVED = 21,
    /* The captures are not every LP once, or not a topology LapisID
     * accepts: an x2APIC ID repeats or disagrees with Fn0000_0001_EBX[31:24],
     * the thread count Fn8000_0008_ECX[NC] disagrees with Fn0000_0001
     * (Table E-5), or a package does not hold exactly NC+1 of the captured
     * LPs. With ApicIdSize 0 every LP counts as a package of its own, which
     * is stricter than E.5.2, so a complete legacy set with NC above 0 is
     * refused here as well. */
    LAPISID_SVM_GATE_LP_SET_INVALID = 22,
    /* Profile v2: the number of captured LPs, or Fn8000_0008_ECX, differs
     * from the profile's topology. The captures leave out whole packages of
     * the reference platform or report another ApicIdSize, the platform is
     * configured otherwise than the reference and needs a profile of its
     * own, or the profile's topology contradicts its own Fn0000_0001. */
    LAPISID_SVM_GATE_TOPOLOGY_MISMATCH = 23
} lapisid_svm_gate_reason;

typedef struct {
    lapisid_svm_gate_reason reason;
    /* The first failing LP, or LAPISID_LP_INDEX_UNKNOWN for a failure that
     * belongs to the arguments, the profile or the LP set as a whole, and
     * on success. */
    uint32_t logical_processor_index;
} lapisid_svm_gate_report;

/* Derived from LP 0 after every LP matched it exactly. */
typedef struct {
    uint32_t logical_processor_count;
    uint32_t svm_revision;       /* Fn8000_000A_EAX[7:0] */
    uint32_t asid_count;         /* Fn8000_000A_EBX, NASID; guest ASIDs 1..NASID-1 */
    uint32_t svm_feature_ecx;    /* Fn8000_000A_ECX */
    uint32_t svm_feature_edx;    /* Fn8000_000A_EDX */
    uint8_t physical_address_bits;       /* Fn8000_0008_EAX[7:0] */
    /* physical_address_bits minus Fn8000_001F_EBX[11:6] while
     * SYSCFG.MemEncryptionModeEn is set (APM sections 7.10.1 and 7.10.2),
     * else equal. */
    uint8_t effective_physical_address_bits;
    uint8_t guest_physical_address_bits; /* [23:16], or [7:0] when zero */
    uint8_t memory_encryption_enabled;   /* SYSCFG.MemEncryptionModeEn */
    uint8_t c_bit_position;              /* Fn8000_001F_EBX[5:0] when enabled, else 0 */
    uint8_t npt_change_tlb_control;      /* TLB_CONTROL after an NPT change */
} lapisid_svm_capability;

/*
 * Checks every LP before anything is allocated. Order of evaluation:
 * 1. Arguments, then the profile: valid, for the SVM backend, and naming
 *    "AuthenticAMD".
 * 2. For each LP in ascending order, these LP-local checks:
 *    a. CPUID Fn0000_0001_ECX[31] is clear (else AUDIT_REQUIRED).
 *    b. Vendor, Fn0000_0000, signature and microcode match the profile, and
 *       Fn8000_0000 repeats the vendor.
 *    c. Fn0000_0001 matches the profile outside the per-LP fields above.
 *    d. The leaf ranges hold Fn0000_000B and Fn8000_0001, and Fn8000_0001_EAX
 *       repeats the signature.
 *    e. SVM is reported and Fn8000_000A is implemented (section 15.4).
 *    f. VM_CR: no reserved bit and no SKINIT bit.
 *    g. EFER.SVME is still clear.
 *    h. VM_CR.SVMDIS is clear.
 *    i. SYSCFG: no MBZ bit, none of SEV-SNP, VMPL or multi-key encryption,
 *       and memory encryption only with SME reported in Fn8000_001F, a
 *       reduction of at most LAPISID_SME_REDUCTION_MAX and a C-bit at most
 *       51.
 *    j. Nested paging and NRIP save, and NASID of at least 2.
 *    k. Address widths within 52 bits, the reduction below the physical
 *       width, and with memory encryption a C-bit at or above the
 *       effective width, where it cannot alias an address bit.
 *    Then, from LP 1 on, Fn8000_0000, Fn8000_0001, Fn8000_0008,
 *    Fn8000_000A, Fn8000_001F, VM_CR and SYSCFG equal LP 0's. Only SYSCFG
 *    bit 19 (MtrrFixDramModEn) may differ: PPR 56569 (Model 51h) calls it
 *    per thread, and firmware sometimes leaves it set on some threads. This
 *    relaxation is not verified for Model 21h; the lab's SYSCFG has not
 *    been measured.
 *    VM_CR must match in full, LOCK included, since an unlocked LP could
 *    still change SVMDIS. EFER may differ. Last, the low byte of the LP's
 *    x2APIC ID equals Fn0000_0001_EBX[31:24] and no earlier LP reported the
 *    same x2APIC ID.
 * 3. The LP set, with NC = Fn8000_0008_ECX[7:0] and ApicIdSize =
 *    Fn8000_0008_ECX[15:12]:
 *    a. NC agrees with Fn0000_0001 as Table E-5 lays out: HTT clear means
 *       one LP per package (NC 0); HTT set means NC at least 1 and
 *       LogicalProcessorCount equal to NC+1, so a package of 256 or more
 *       LPs is refused. Fn0000_0001 is bound to the profile, so this binds
 *       NC to the reference model. CmpLegacy is not interpreted.
 *    b. The x2APIC ID bits above the low ApicIdSize bits name the
 *       package (E.5.2), and every package that appears holds exactly NC+1
 *       captured LPs. The IDs are distinct, so an ApicIdSize too small for
 *       NC+1 fails. ApicIdSize zero selects the legacy method, for which
 *       E.5.2 gives MNLP = NC+1 but names no package bits. LapisID derives
 *       none and treats every LP as a package of its own, which is stricter
 *       than E.5.2: it passes only with NC 0 (HTT clear) and also refuses a
 *       complete legacy package of several LPs.
 *    These checks see only the captures. A capture that leaves out a whole
 *    package, or one whose ApicIdSize is larger than the hardware's and
 *    merges packages that each miss LPs, passes them.
 * 4. The profile's topology (profile v2, GATE4-01 (b)): the number of
 *    captured LPs equals profile->topology.logical_processor_count, and
 *    Fn8000_0008_ECX, uniform by now, equals
 *    profile->topology.address_leaf_ecx in all 32 bits. NC is bound
 *    through Fn0000_0001 already (3a); this binds ApicIdSize, the other
 *    bits and the LP count, and with 3b the number of packages, to the
 *    reference: both captures above fail here. A platform configured
 *    otherwise than the reference needs a profile of its own; a change that
 *    also alters Fn0000_0001, such as LogicalProcessorCount, fails at step
 *    2 already. lapisid_svm_firmware_lp_match (firmware_lp_match.h) also
 *    compares the captures with the firmware's own LP lists. It refuses a
 *    processor that the MP services list names and the capture lacks, or
 *    that the MADT names as enabled or Online Capable, even when the
 *    profile agrees with the captures (docs/18 §10, §12).
 * Reserved CPUID bits are not interpreted. Some hardware sets them; for
 * example, the lab's Family 19h Model 21h part reports Fn8000_000A_EDX bit 11
 * set. They still take part in the uniformity comparison.
 *
 * The first failing check, in this order, decides the status and the
 * report. UNSUPPORTED means the processor or its configuration cannot be
 * used. AUDIT_REQUIRED means unknown state, another hypervisor or SVM owner,
 * captures that do not cover the platform's LPs once each, a topology
 * LapisID does not accept (ApicIdSize 0 with NC above 0), or a topology
 * other than the profile's.
 * capability is written only on OK, so on failure it is unchanged.
 * report may be NULL. When report is not NULL, it is written on every return,
 * except when it overlaps another argument (the whole capture array, even
 * past LAPISID_LP_MAX_COUNT entries): that call returns INVALID_ARGUMENT and
 * writes nothing. capability must not overlap the profile or the capture
 * array.
 *
 * Success means "may continue to VMCB preparation"; the SVM backend stays
 * NOT_INITIALIZED.
 */
lapisid_status lapisid_svm_capability_evaluate(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_svm_lp_capture *captures, uint32_t logical_processor_count,
    lapisid_svm_capability *capability, lapisid_svm_gate_report *report);

/* Re-checks that capability is one lapisid_svm_capability_evaluate could
 * have returned: 1..LAPISID_LP_MAX_COUNT LPs, an 8-bit SVM revision, a
 * guest ASID (NASID of at least 2), nested paging and NRIP save, physical
 * and guest widths of 1..52 bits, the effective width and C-bit that the
 * memory encryption state allows (no reduction and no C-bit without it; a
 * reduction of at most LAPISID_SME_REDUCTION_MAX and a C-bit at or above
 * the effective width, below bit 52, with it), and the flush the gate
 * derives from FlushByAsid. OK, UNSUPPORTED for any other capability, or
 * INVALID_ARGUMENT for NULL. Reads only *capability. The VMCB and nested
 * page table functions accept a capability only through this check. */
lapisid_status lapisid_svm_capability_check(
    const lapisid_svm_capability *capability);

#endif
