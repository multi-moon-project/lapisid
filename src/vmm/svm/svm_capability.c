#include "svm_capability.h"

/* "AuthenticAMD", the byte order of vendor_id (EBX, EDX, ECX); Vol. 3
 * Table E-2 gives EBX 6874_7541h, EDX 6974_6E65h, ECX 444D_4163h. */
static const uint8_t amd_vendor_id[12] = {
    'A', 'u', 't', 'h', 'e', 'n', 't', 'i', 'c', 'A', 'M', 'D'
};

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

/* Whether [address, address + size) overlaps captures[0 .. count). Counted
 * in whole entries, so no count, however large, is multiplied into a size
 * that could wrap. */
static int overlaps_captures(uintptr_t address, size_t size,
                             const lapisid_svm_lp_capture *captures,
                             uint32_t count)
{
    const uintptr_t base = (uintptr_t)captures;
    if (captures == (const lapisid_svm_lp_capture *)0 || count == 0 ||
        size == 0)
        return 0;
    if (address >= base)
        return (address - base) / sizeof(*captures) < count;
    return base - address < size;
}

static lapisid_status gate_result(lapisid_svm_gate_report *report,
    lapisid_svm_gate_reason reason, uint32_t logical_processor_index,
    lapisid_status status)
{
    if (report != (lapisid_svm_gate_report *)0) {
        report->reason = reason;
        report->logical_processor_index = logical_processor_index;
    }
    return status;
}

static int cpuid_equal(const lapisid_cpuid_result *a,
                       const lapisid_cpuid_result *b)
{
    return a->eax == b->eax && a->ebx == b->ebx && a->ecx == b->ecx &&
        a->edx == b->edx;
}

static int vendor_is_amd(const lapisid_cpuid_reference_profile *profile)
{
    size_t i;
    for (i = 0; i < sizeof(amd_vendor_id); ++i) {
        if (profile->model.vendor_id[i] != amd_vendor_id[i])
            return 0;
    }
    return 1;
}

/* Fn0000_0001 EBX..EDX against the profile, outside the per-LP fields. EAX
 * is the signature, which lapisid_reference_capture_matches compares. */
static int leaf1_matches_profile(const lapisid_cpuid_reference_profile *profile,
                                 const lapisid_cpuid_result *leaf1)
{
    const uint32_t ebx_mask = ~LAPISID_CPUID_LEAF1_EBX_APIC_ID;
    const uint32_t ecx_mask = ~(LAPISID_CPUID_LEAF1_ECX_OSXSAVE |
                                LAPISID_CPUID_LEAF1_ECX_HYPERVISOR);
    const uint32_t edx_mask = ~LAPISID_CPUID_LEAF1_EDX_APIC;
    return (leaf1->ebx & ebx_mask) == (profile->leaf1.ebx & ebx_mask) &&
        (leaf1->ecx & ecx_mask) == (profile->leaf1.ecx & ecx_mask) &&
        (leaf1->edx & edx_mask) == (profile->leaf1.edx & edx_mask);
}

/* Sections 7.10.1 and 7.10.2: with SYSCFG.MemEncryptionModEn set, the
 * upper Fn8000_001F_EBX[11:6] physical address bits become reserved. */
static uint32_t physical_address_reduction(
    const lapisid_svm_lp_capture *capture)
{
    if ((capture->syscfg & LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN) == 0)
        return 0;
    return (capture->memory_encryption_leaf.ebx >> 6) & 0x3fu;
}

/* LP-local checks a..k of the header, in that order; *status receives the
 * matching status. */
static lapisid_svm_gate_reason evaluate_lp(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_svm_lp_capture *capture, lapisid_status *status)
{
    const int encryption = (capture->syscfg &
                            LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN) != 0;
    const uint32_t reduction = physical_address_reduction(capture);
    const uint32_t c_bit = capture->memory_encryption_leaf.ebx & 0x3fu;
    uint32_t physical_bits;
    uint32_t guest_bits;
    const lapisid_status match = lapisid_reference_capture_matches(
        profile, &capture->leaf0, &capture->leaf1,
        capture->microcode_revision);
    *status = LAPISID_STATUS_UNSUPPORTED;
    if (match == LAPISID_STATUS_AUDIT_REQUIRED) {
        *status = LAPISID_STATUS_AUDIT_REQUIRED;
        return LAPISID_SVM_GATE_HYPERVISOR_PRESENT;
    }
    if (match != LAPISID_STATUS_OK ||
        capture->ext_leaf0.ebx != capture->leaf0.ebx ||
        capture->ext_leaf0.ecx != capture->leaf0.ecx ||
        capture->ext_leaf0.edx != capture->leaf0.edx ||
        !leaf1_matches_profile(profile, &capture->leaf1))
        return LAPISID_SVM_GATE_MODEL_MISMATCH;
    if (capture->leaf0.eax < LAPISID_CPUID_TOPOLOGY_LEAF ||
        capture->ext_leaf0.eax < LAPISID_CPUID_EXT_FEATURE_LEAF ||
        capture->ext_leaf0.eax > LAPISID_CPUID_EXT_LEAF_LAST)
        return LAPISID_SVM_GATE_LEAF_RANGE;
    /* Vol. 3 E.4.2: Fn8000_0001_EAX repeats Fn0000_0001_EAX. */
    if (capture->ext_leaf1.eax != profile->model.signature)
        return LAPISID_SVM_GATE_MODEL_MISMATCH;
    /* Section 15.4 tests the SVM bit first; Fn8000_000A is reserved unless
     * it is set. */
    if ((capture->ext_leaf1.ecx & LAPISID_CPUID_EXT1_ECX_SVM) == 0)
        return LAPISID_SVM_GATE_SVM_NOT_AVAILABLE;
    if (capture->ext_leaf0.eax < LAPISID_CPUID_SVM_LEAF)
        return LAPISID_SVM_GATE_LEAF_RANGE;
    *status = LAPISID_STATUS_AUDIT_REQUIRED;
    if ((capture->vm_cr & LAPISID_VM_CR_RESERVED_MASK) != 0)
        return LAPISID_SVM_GATE_VM_CR_RESERVED;
    if ((capture->vm_cr & LAPISID_VM_CR_SKINIT_MASK) != 0)
        return LAPISID_SVM_GATE_VM_CR_SKINIT_STATE;
    /* Before SVMDIS: SVMDIS=1 with SVME=1 is not a state the architecture
     * produces (section 15.30.1), so it is another owner's, not firmware's. */
    if ((capture->efer & LAPISID_EFER_SVME) != 0)
        return LAPISID_SVM_GATE_ALREADY_ENABLED;
    /* Section 15.4: SVMDIS=1 forbids EFER.SVME. The configuration is not
     * changed here; see the reason codes for what SVML does and does not
     * say. */
    if ((capture->vm_cr & LAPISID_VM_CR_SVMDIS) != 0) {
        *status = LAPISID_STATUS_UNSUPPORTED;
        return (capture->svm_leaf.edx & LAPISID_SVM_EDX_SVML) == 0 ?
            LAPISID_SVM_GATE_DISABLED_BY_FIRMWARE :
            LAPISID_SVM_GATE_DISABLED_WITH_KEY;
    }
    if ((capture->syscfg & ~LAPISID_SYSCFG_DEFINED_MASK) != 0)
        return LAPISID_SVM_GATE_SYSCFG_RESERVED;
    /* SNP adds RMP checks to nested paging and hypervisor writes; VMPLs and
     * multi-key encryption change key and permission rules. None of these is
     * modelled, so such a configuration needs its own audit. */
    if ((capture->syscfg & (LAPISID_SYSCFG_SECURE_NESTED_PAGING_EN |
                            LAPISID_SYSCFG_VMPL_EN |
                            LAPISID_SYSCFG_HOST_MULTI_KEY_EN)) != 0)
        return LAPISID_SVM_GATE_SECURE_NESTED_PAGING;
    if (encryption &&
        (capture->ext_leaf0.eax < LAPISID_CPUID_MEMORY_ENCRYPTION_LEAF ||
         (capture->memory_encryption_leaf.eax & LAPISID_SME_EAX_SME) == 0 ||
         reduction > LAPISID_SME_REDUCTION_MAX ||
         c_bit >= LAPISID_PHYSICAL_ADDRESS_BITS_MAX))
        return LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT;
    *status = LAPISID_STATUS_UNSUPPORTED;
    if ((capture->svm_leaf.edx & LAPISID_SVM_EDX_NP) == 0)
        return LAPISID_SVM_GATE_NESTED_PAGING_MISSING;
    /* nRIP gives the length of an intercepted CPUID/RDMSR/WRMSR without
     * decoding guest instruction bytes. */
    if ((capture->svm_leaf.edx & LAPISID_SVM_EDX_NRIPS) == 0)
        return LAPISID_SVM_GATE_NRIP_SAVE_MISSING;
    /* ASID 0 belongs to the host and is an illegal guest ASID. */
    if (capture->svm_leaf.ebx < 2u)
        return LAPISID_SVM_GATE_ASID_UNAVAILABLE;
    physical_bits = capture->address_leaf.eax & 0xffu;
    guest_bits = (capture->address_leaf.eax >> 16) & 0xffu;
    if (physical_bits == 0 ||
        physical_bits > LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        guest_bits > LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        reduction >= physical_bits)
        return LAPISID_SVM_GATE_ADDRESS_WIDTH_INVALID;
    /* Below the effective width the C-bit would alias an address bit. */
    if (encryption && c_bit < physical_bits - reduction) {
        *status = LAPISID_STATUS_AUDIT_REQUIRED;
        return LAPISID_SVM_GATE_MEMORY_ENCRYPTION_INCONSISTENT;
    }
    *status = LAPISID_STATUS_OK;
    return LAPISID_SVM_GATE_OK;
}

/* Fn0000_0000/Fn0000_0001 and the microcode revision are already bound
 * to the profile by evaluate_lp. SYSCFG bit 19 is exempt: PPR 56569 (Model
 * 51h) calls it per thread and firmware may leave it set on some threads.
 * This relaxation is not verified for Model 21h, whose SYSCFG has not been
 * measured. */
static int lp_is_uniform(const lapisid_svm_lp_capture *reference,
                         const lapisid_svm_lp_capture *capture)
{
    return cpuid_equal(&reference->ext_leaf0, &capture->ext_leaf0) &&
        cpuid_equal(&reference->ext_leaf1, &capture->ext_leaf1) &&
        cpuid_equal(&reference->address_leaf, &capture->address_leaf) &&
        cpuid_equal(&reference->svm_leaf, &capture->svm_leaf) &&
        cpuid_equal(&reference->memory_encryption_leaf,
                    &capture->memory_encryption_leaf) &&
        reference->vm_cr == capture->vm_cr &&
        ((reference->syscfg ^ capture->syscfg) &
         ~LAPISID_SYSCFG_MTRR_FIX_DRAM_MOD_EN) == 0;
}

/* The x2APIC ID's low byte is this LP's initial APIC ID, and no earlier
 * LP reported the same x2APIC ID. */
static int lp_identity_is_new(const lapisid_svm_lp_capture *captures,
                              uint32_t index)
{
    const lapisid_svm_lp_capture *capture = &captures[index];
    uint32_t i;
    if ((capture->x2apic_id & 0xffu) != capture->leaf1.ebx >> 24)
        return 0;
    for (i = 0; i < index; ++i) {
        if (captures[i].x2apic_id == capture->x2apic_id)
            return 0;
    }
    return 1;
}

/* Vol. 3 Table E-5: HTT clear means one LP per package, so NC is 0; HTT
 * set means two or more, with LogicalProcessorCount (Fn0000_0001_EBX[23:16])
 * equal to NC+1. capture is LP 0, whose Fn0000_0001 matched the profile. */
static int thread_count_matches(const lapisid_svm_lp_capture *capture)
{
    const uint32_t nc = capture->address_leaf.ecx & 0xffu;
    const uint32_t logical_processor_count = (capture->leaf1.ebx >> 16) & 0xffu;
    if ((capture->leaf1.edx & LAPISID_CPUID_LEAF1_EDX_HTT) == 0)
        return nc == 0;
    return nc != 0 && logical_processor_count == nc + 1u;
}

/* Vol. 3 E.5.2: the x2APIC ID above its low ApicIdSize bits names the
 * package, and each package that appears must hold NC+1 captured LPs. The
 * IDs are distinct, so a package holds at most 2^ApicIdSize of them, the
 * most E.5.2 allows: an ApicIdSize too small for NC+1 fails here.
 * ApicIdSize zero selects the legacy method, for which E.5.2 gives
 * MNLP = NC+1 (E.4.7: legacy single- and dual-core processors) but no
 * package bits. LapisID derives none: more strictly than E.5.2, it treats
 * every LP as a package of its own, so ApicIdSize 0 passes only with NC 0.
 */
static int packages_are_whole(const lapisid_svm_lp_capture *captures,
                              uint32_t count)
{
    const uint32_t threads = (captures[0].address_leaf.ecx & 0xffu) + 1u;
    const uint32_t apic_id_size = (captures[0].address_leaf.ecx >> 12) & 0xfu;
    uint32_t i;
    uint32_t j;
    for (i = 0; i < count; ++i) {
        const uint32_t package = captures[i].x2apic_id >> apic_id_size;
        uint32_t members = 0;
        for (j = 0; j < count; ++j) {
            if (captures[j].x2apic_id >> apic_id_size == package)
                ++members;
        }
        if (members != threads)
            return 0;
    }
    return 1;
}

/* Step 4: profile v2 binds the LP count and Fn8000_0008_ECX, which every
 * LP shares with LP 0 by now, to the signed reference (GATE4-01 (b)). */
static int topology_matches_profile(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_svm_lp_capture *first, uint32_t logical_processor_count)
{
    return logical_processor_count ==
            profile->topology.logical_processor_count &&
        first->address_leaf.ecx == profile->topology.address_leaf_ecx;
}

lapisid_status lapisid_svm_capability_evaluate(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_svm_lp_capture *captures, uint32_t logical_processor_count,
    lapisid_svm_capability *capability, lapisid_svm_gate_report *report)
{
    lapisid_svm_capability result;
    lapisid_svm_gate_reason reason;
    lapisid_status status;
    const lapisid_svm_lp_capture *first;
    uint32_t guest_bits;
    uint32_t i;

    if (report != (lapisid_svm_gate_report *)0 &&
        ((capability != (lapisid_svm_capability *)0 &&
          ranges_overlap((uintptr_t)report, sizeof(*report),
                         (uintptr_t)capability, sizeof(*capability))) ||
         (profile != (const lapisid_cpuid_reference_profile *)0 &&
          ranges_overlap((uintptr_t)report, sizeof(*report),
                         (uintptr_t)profile, sizeof(*profile))) ||
         overlaps_captures((uintptr_t)report, sizeof(*report), captures,
                           logical_processor_count)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (profile == (const lapisid_cpuid_reference_profile *)0 ||
        captures == (const lapisid_svm_lp_capture *)0 ||
        capability == (lapisid_svm_capability *)0 ||
        logical_processor_count == 0 ||
        logical_processor_count > LAPISID_LP_MAX_COUNT ||
        ranges_overlap((uintptr_t)capability, sizeof(*capability),
                       (uintptr_t)profile, sizeof(*profile)) ||
        overlaps_captures((uintptr_t)capability, sizeof(*capability),
                          captures, logical_processor_count))
        return gate_result(report, LAPISID_SVM_GATE_INVALID_ARGUMENT,
                           LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_STATUS_INVALID_ARGUMENT);

    status = lapisid_reference_profile_validate(profile);
    if (status != LAPISID_STATUS_OK)
        return gate_result(report, LAPISID_SVM_GATE_PROFILE_INVALID,
                           LAPISID_LP_INDEX_UNKNOWN, status);
    if (profile->model.backend != LAPISID_BACKEND_SVM)
        return gate_result(report, LAPISID_SVM_GATE_PROFILE_NOT_SVM,
                           LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_STATUS_UNSUPPORTED);
    if (!vendor_is_amd(profile))
        return gate_result(report, LAPISID_SVM_GATE_VENDOR_NOT_AMD,
                           LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_STATUS_UNSUPPORTED);

    first = &captures[0];
    for (i = 0; i < logical_processor_count; ++i) {
        reason = evaluate_lp(profile, &captures[i], &status);
        if (reason != LAPISID_SVM_GATE_OK)
            return gate_result(report, reason, i, status);
        if (i != 0 && !lp_is_uniform(first, &captures[i]))
            return gate_result(report, LAPISID_SVM_GATE_LP_NOT_UNIFORM, i,
                               LAPISID_STATUS_UNSUPPORTED);
        if (!lp_identity_is_new(captures, i))
            return gate_result(report, LAPISID_SVM_GATE_LP_SET_INVALID, i,
                               LAPISID_STATUS_AUDIT_REQUIRED);
    }
    /* Vol. 3 E.4.7: Fn8000_0008_ECX[7:0] NC is the package's thread count
     * minus one, uniform by now. A partial set leaves LPs unvirtualized. */
    if (!thread_count_matches(first) ||
        !packages_are_whole(captures, logical_processor_count))
        return gate_result(report, LAPISID_SVM_GATE_LP_SET_INVALID,
                           LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_STATUS_AUDIT_REQUIRED);
    if (!topology_matches_profile(profile, first, logical_processor_count))
        return gate_result(report, LAPISID_SVM_GATE_TOPOLOGY_MISMATCH,
                           LAPISID_LP_INDEX_UNKNOWN,
                           LAPISID_STATUS_AUDIT_REQUIRED);

    guest_bits = (first->address_leaf.eax >> 16) & 0xffu;
    if (guest_bits == 0)
        guest_bits = first->address_leaf.eax & 0xffu;
    result.logical_processor_count = logical_processor_count;
    result.svm_revision = first->svm_leaf.eax & 0xffu;
    result.asid_count = first->svm_leaf.ebx;
    result.svm_feature_ecx = first->svm_leaf.ecx;
    result.svm_feature_edx = first->svm_leaf.edx;
    result.physical_address_bits = (uint8_t)(first->address_leaf.eax & 0xffu);
    result.effective_physical_address_bits = (uint8_t)(
        (first->address_leaf.eax & 0xffu) - physical_address_reduction(first));
    result.guest_physical_address_bits = (uint8_t)guest_bits;
    result.memory_encryption_enabled = (uint8_t)(
        (first->syscfg & LAPISID_SYSCFG_MEM_ENCRYPTION_MODE_EN) != 0 ? 1u : 0u);
    result.c_bit_position = (uint8_t)(result.memory_encryption_enabled != 0 ?
        (first->memory_encryption_leaf.ebx & 0x3fu) : 0u);
    result.npt_change_tlb_control =
        (first->svm_leaf.edx & LAPISID_SVM_EDX_FLUSH_BY_ASID) != 0 ?
        (uint8_t)LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST :
        (uint8_t)LAPISID_SVM_TLB_CONTROL_FLUSH_ALL;
    *capability = result;
    return gate_result(report, LAPISID_SVM_GATE_OK, LAPISID_LP_INDEX_UNKNOWN,
                       LAPISID_STATUS_OK);
}

/* The rule lapisid_svm_capability_check documents. Moved unchanged from
 * vmcb.c so the VMCB and nested page table functions share one rule. */
static int capability_is_usable(const lapisid_svm_capability *capability)
{
    const uint32_t required = LAPISID_SVM_EDX_NP | LAPISID_SVM_EDX_NRIPS;
    const uint32_t physical_bits = capability->physical_address_bits;
    const uint32_t effective_bits = capability->effective_physical_address_bits;
    const uint32_t c_bit = capability->c_bit_position;
    const uint8_t expected_flush =
        (capability->svm_feature_edx & LAPISID_SVM_EDX_FLUSH_BY_ASID) != 0 ?
        (uint8_t)LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST :
        (uint8_t)LAPISID_SVM_TLB_CONTROL_FLUSH_ALL;
    if (capability->logical_processor_count == 0 ||
        capability->logical_processor_count > LAPISID_LP_MAX_COUNT ||
        capability->svm_revision > 0xffu ||
        capability->asid_count < 2u ||
        (capability->svm_feature_edx & required) != required ||
        effective_bits == 0 || effective_bits > physical_bits ||
        physical_bits > LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        capability->guest_physical_address_bits == 0 ||
        capability->guest_physical_address_bits >
            LAPISID_PHYSICAL_ADDRESS_BITS_MAX ||
        capability->npt_change_tlb_control != expected_flush)
        return 0;
    /* Without memory encryption nothing is taken from the width and there
     * is no C-bit; with it, at most LAPISID_SME_REDUCTION_MAX bits are, and
     * the C-bit lies at or above the effective width, below bit 52. */
    if (capability->memory_encryption_enabled == 0)
        return effective_bits == physical_bits && c_bit == 0;
    return capability->memory_encryption_enabled == 1 &&
        physical_bits - effective_bits <= LAPISID_SME_REDUCTION_MAX &&
        c_bit >= effective_bits && c_bit < LAPISID_PHYSICAL_ADDRESS_BITS_MAX;
}

lapisid_status lapisid_svm_capability_check(
    const lapisid_svm_capability *capability)
{
    if (capability == (const lapisid_svm_capability *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return capability_is_usable(capability) ? LAPISID_STATUS_OK :
        LAPISID_STATUS_UNSUPPORTED;
}
