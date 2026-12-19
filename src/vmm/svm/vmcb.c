#include "vmcb.h"

/* 9C440008h. IOIO_PROT is the owner's decision of 2026-12-17 (docs/18
 * section 8.8, option A): every port exits through the all-FFh IOPM. */
#define LAPISID_VMCB_BASELINE_V3 (LAPISID_VMCB_V3_INIT | LAPISID_VMCB_V3_CPUID | \
    LAPISID_VMCB_V3_INVD | LAPISID_VMCB_V3_INVLPGA | LAPISID_VMCB_V3_IOIO_PROT | \
    LAPISID_VMCB_V3_MSR_PROT | LAPISID_VMCB_V3_SHUTDOWN)
#define LAPISID_VMCB_BASELINE_V4 LAPISID_VMCB_V4_SVM_INSTRUCTIONS

static void put_le(uint8_t *bytes, uint32_t offset, uint64_t value,
                   uint32_t size)
{
    uint32_t i;
    for (i = 0; i < size; ++i)
        bytes[offset + i] = (uint8_t)(value >> (8u * i));
}

static uint64_t get_le(const uint8_t *bytes, uint32_t offset, uint32_t size)
{
    uint64_t value = 0;
    uint32_t i;
    for (i = 0; i < size; ++i)
        value |= (uint64_t)bytes[offset + i] << (8u * i);
    return value;
}

static int bytes_are_zero(const uint8_t *bytes, uint32_t first, uint32_t end)
{
    uint32_t i;
    for (i = first; i < end; ++i) {
        if (bytes[i] != 0)
            return 0;
    }
    return 1;
}

static int has_flush_by_asid(const lapisid_svm_capability *capability)
{
    return (capability->svm_feature_edx & LAPISID_SVM_EDX_FLUSH_BY_ASID) != 0;
}

/* Only a capability lapisid_svm_capability_evaluate could return; the rule
 * is lapisid_svm_capability_check's (svm_capability.h). */
static int capability_is_usable(const lapisid_svm_capability *capability)
{
    return lapisid_svm_capability_check(capability) == LAPISID_STATUS_OK;
}

/* Nonzero, 4-KByte aligned, and the last byte below 2^bits: VMRUN fails a
 * VMCB whose IOPM or MSRPM reaches the maximum physical address (section
 * 15.5.1). With SYSCFG.MemEncryptionModEn set (section 7.10.2) the upper
 * PhysAddrReduction bits become reserved (section 7.10.1), so bits is the
 * gate's effective width. */
static int range_is_valid(uint64_t base, uint64_t size, uint32_t bits)
{
    const uint64_t limit = UINT64_C(1) << bits;
    return base != 0 && base % LAPISID_PAGE_SIZE == 0 && base < limit &&
        size <= limit - base;
}

static int ranges_disjoint(uint64_t a, uint64_t a_size, uint64_t b,
                           uint64_t b_size)
{
    if (a >= b)
        return a - b >= b_size;
    return b - a >= a_size;
}

static int layout_is_valid(const lapisid_vmcb_control_layout *layout,
                           const lapisid_svm_capability *capability)
{
    const uint32_t bits = capability->effective_physical_address_bits;
    return range_is_valid(layout->vmcb_pa, LAPISID_PAGE_SIZE, bits) &&
        range_is_valid(layout->msrpm_pa, LAPISID_SVM_MSRPM_SIZE, bits) &&
        range_is_valid(layout->iopm_pa, LAPISID_SVM_IOPM_SIZE, bits) &&
        range_is_valid(layout->nested_cr3_pa, LAPISID_PAGE_SIZE, bits) &&
        ranges_disjoint(layout->vmcb_pa, LAPISID_PAGE_SIZE,
                        layout->msrpm_pa, LAPISID_SVM_MSRPM_SIZE) &&
        ranges_disjoint(layout->vmcb_pa, LAPISID_PAGE_SIZE,
                        layout->iopm_pa, LAPISID_SVM_IOPM_SIZE) &&
        ranges_disjoint(layout->vmcb_pa, LAPISID_PAGE_SIZE,
                        layout->nested_cr3_pa, LAPISID_PAGE_SIZE) &&
        ranges_disjoint(layout->msrpm_pa, LAPISID_SVM_MSRPM_SIZE,
                        layout->iopm_pa, LAPISID_SVM_IOPM_SIZE) &&
        ranges_disjoint(layout->msrpm_pa, LAPISID_SVM_MSRPM_SIZE,
                        layout->nested_cr3_pa, LAPISID_PAGE_SIZE) &&
        ranges_disjoint(layout->iopm_pa, LAPISID_SVM_IOPM_SIZE,
                        layout->nested_cr3_pa, LAPISID_PAGE_SIZE) &&
        layout->guest_asid != 0 &&
        layout->guest_asid < capability->asid_count;
}

lapisid_status lapisid_vmcb_initialize_control(
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, lapisid_vmcb *vmcb)
{
    lapisid_vmcb_control_layout copy;
    uint8_t first_flush;
    size_t i;
    if (capability == (const lapisid_svm_capability *)0 ||
        layout == (const lapisid_vmcb_control_layout *)0 ||
        vmcb == (lapisid_vmcb *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!capability_is_usable(capability))
        return LAPISID_STATUS_UNSUPPORTED;
    if (!layout_is_valid(layout, capability))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    /* Either input may lie inside the page that is about to be cleared. */
    copy = *layout;
    first_flush = capability->npt_change_tlb_control;
    for (i = 0; i < LAPISID_VMCB_SIZE; ++i)
        vmcb->bytes[i] = 0;
    put_le(vmcb->bytes, LAPISID_VMCB_INTERCEPT_VECTOR3,
           LAPISID_VMCB_BASELINE_V3, 4);
    put_le(vmcb->bytes, LAPISID_VMCB_INTERCEPT_VECTOR4,
           LAPISID_VMCB_BASELINE_V4, 4);
    put_le(vmcb->bytes, LAPISID_VMCB_IOPM_BASE_PA, copy.iopm_pa, 8);
    put_le(vmcb->bytes, LAPISID_VMCB_MSRPM_BASE_PA, copy.msrpm_pa, 8);
    put_le(vmcb->bytes, LAPISID_VMCB_GUEST_ASID, copy.guest_asid, 4);
    vmcb->bytes[LAPISID_VMCB_TLB_CONTROL] = first_flush;
    put_le(vmcb->bytes, LAPISID_VMCB_NESTED_CONTROL, LAPISID_VMCB_NP_ENABLE, 8);
    put_le(vmcb->bytes, LAPISID_VMCB_N_CR3, copy.nested_cr3_pa, 8);
    return LAPISID_STATUS_OK;
}

static int tlb_control_is_allowed(const lapisid_svm_capability *capability,
                                  uint8_t tlb_control)
{
    if (tlb_control == LAPISID_SVM_TLB_CONTROL_NONE ||
        tlb_control == LAPISID_SVM_TLB_CONTROL_FLUSH_ALL)
        return 1;
    /* Table 15-9: 03h and 07h exist only with FlushByAsid; every encoding
     * not in the table is reserved. */
    return (tlb_control == LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST ||
            tlb_control == LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST_NON_GLOBAL) &&
        has_flush_by_asid(capability);
}

/* CR0.PE, bit 0 (section 3.1.1). */
#define LAPISID_CR0_PE UINT64_C(0x1)

/* EVENTINJ: nothing, #DB, or the #GP(0) of docs/18 section 8.6 in the
 * encoding for the guest's mode: with an error code while CR0.PE is 1, and
 * without one in real mode, where an exception pushes only FLAGS, CS and
 * IP (section 8.6). */
static int eventinj_is_allowed(uint64_t eventinj, uint64_t guest_cr0)
{
    if (eventinj == 0 || eventinj == LAPISID_SVM_EVENTINJ_DB)
        return 1;
    return eventinj == ((guest_cr0 & LAPISID_CR0_PE) != 0 ?
                        LAPISID_SVM_EVENTINJ_GP0 :
                        LAPISID_SVM_EVENTINJ_GP0_REAL_MODE);
}

lapisid_status lapisid_vmcb_check_control(
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, const lapisid_vmcb *vmcb)
{
    const uint8_t *bytes;
    if (capability == (const lapisid_svm_capability *)0 ||
        layout == (const lapisid_vmcb_control_layout *)0 ||
        vmcb == (const lapisid_vmcb *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!capability_is_usable(capability))
        return LAPISID_STATUS_UNSUPPORTED;
    if (!layout_is_valid(layout, capability))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    bytes = vmcb->bytes;
    /* 000h..03Fh: CR, DR and exception intercepts, vector 5, the reserved
     * bytes and the PAUSE filter are zero; vectors 3 and 4 are the baseline,
     * which includes the VMRUN intercept section 15.5.1 requires. */
    if (!bytes_are_zero(bytes, LAPISID_VMCB_CR_INTERCEPTS,
                        LAPISID_VMCB_INTERCEPT_VECTOR3) ||
        get_le(bytes, LAPISID_VMCB_INTERCEPT_VECTOR3, 4) !=
            LAPISID_VMCB_BASELINE_V3 ||
        get_le(bytes, LAPISID_VMCB_INTERCEPT_VECTOR4, 4) !=
            LAPISID_VMCB_BASELINE_V4 ||
        !bytes_are_zero(bytes, LAPISID_VMCB_INTERCEPT_VECTOR5,
                        LAPISID_VMCB_IOPM_BASE_PA))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* 040h..05Fh: the permission maps and ASID as laid out, no TSC offset,
     * a defined TLB_CONTROL, and the RAP controls and reserved bits zero. */
    if (get_le(bytes, LAPISID_VMCB_IOPM_BASE_PA, 8) != layout->iopm_pa ||
        get_le(bytes, LAPISID_VMCB_MSRPM_BASE_PA, 8) != layout->msrpm_pa ||
        !bytes_are_zero(bytes, LAPISID_VMCB_TSC_OFFSET,
                        LAPISID_VMCB_GUEST_ASID) ||
        get_le(bytes, LAPISID_VMCB_GUEST_ASID, 4) != layout->guest_asid ||
        !tlb_control_is_allowed(capability, bytes[LAPISID_VMCB_TLB_CONTROL]) ||
        !bytes_are_zero(bytes, LAPISID_VMCB_TLB_CONTROL + 1u,
                        LAPISID_VMCB_VIRTUAL_INTERRUPT))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* 060h: only the 4-bit V_TPR; no virtual interrupt, VGIF, vNMI or AVIC.
     * 068h: only the guest interrupt state in bits 1:0; bits 63:2 are SBZ.
     * 070h..08Fh hold exit information the processor writes and are not
     * examined. */
    if ((get_le(bytes, LAPISID_VMCB_VIRTUAL_INTERRUPT, 8) &
         ~LAPISID_VMCB_V_TPR_MASK) != 0 ||
        (get_le(bytes, LAPISID_VMCB_INTERRUPT_SHADOW, 8) &
         ~LAPISID_VMCB_INTERRUPT_STATE_MASK) != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* 090h..0C7h: nested paging alone (no SEV, SEV-ES, GMET, ROGPT, ...),
     * no AVIC BAR or GHCB, no injection but #DB or the #GP(0) of the
     * guest's mode (the state-save CR0), the N_CR3 as laid out,
     * no LBR/VMSAVE/IBS/PMC virtualization and no clean bits. */
    if (get_le(bytes, LAPISID_VMCB_NESTED_CONTROL, 8) != LAPISID_VMCB_NP_ENABLE ||
        !bytes_are_zero(bytes, LAPISID_VMCB_NESTED_CONTROL + 8u,
                        LAPISID_VMCB_EVENTINJ) ||
        !eventinj_is_allowed(get_le(bytes, LAPISID_VMCB_EVENTINJ, 8),
                             get_le(bytes, LAPISID_VMCB_SAVE_CR0, 8)) ||
        get_le(bytes, LAPISID_VMCB_N_CR3, 8) != layout->nested_cr3_pa ||
        !bytes_are_zero(bytes, LAPISID_VMCB_VIRTUALIZATION_EXT,
                        LAPISID_VMCB_NRIP))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* 0C8h..0DFh are written by the processor. 0E0h..3DFh (AVIC, VMSA,
     * GAAT, SEV and PML fields, and reserved bytes) stay zero; 3E0h..3FFh
     * belongs to the host. */
    if (!bytes_are_zero(bytes, LAPISID_VMCB_GUEST_INSTRUCTION + 16u,
                        LAPISID_VMCB_HOST_RESERVED))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}

static int page_aligned(uint64_t address)
{
    return address % LAPISID_PAGE_SIZE == 0;
}

lapisid_status lapisid_vmcb_check_ownership(
    const lapisid_page_ledger *ledger,
    const lapisid_translation_builder *builder,
    const lapisid_vmcb_control_layout *layout,
    uint32_t logical_processor_index)
{
    lapisid_status status;
    if (ledger == (const lapisid_page_ledger *)0 ||
        builder == (const lapisid_translation_builder *)0 ||
        layout == (const lapisid_vmcb_control_layout *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!page_aligned(layout->vmcb_pa) || !page_aligned(layout->msrpm_pa) ||
        !page_aligned(layout->iopm_pa) || !page_aligned(layout->nested_cr3_pa))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = lapisid_page_ledger_audit(ledger);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_check_translation(ledger, builder);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (ledger->backend != LAPISID_BACKEND_SVM ||
        layout->nested_cr3_pa != builder->tables[0].physical_address)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    status = lapisid_page_ledger_check_claim(ledger, layout->vmcb_pa,
        LAPISID_PAGE_CONTROL_PAGE, logical_processor_index, 1u);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_check_claim(ledger, layout->msrpm_pa,
            LAPISID_PAGE_MSR_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN, 2u);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_page_ledger_check_claim(ledger, layout->iopm_pa,
            LAPISID_PAGE_IO_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN, 3u);
    return status;
}

/* The VMCB is LP logical_processor_index's one-page CONTROL_PAGE claim, the
 * MSRPM the shared two-page MSR_PERMISSION_MAP claim and the IOPM the shared
 * three-page IO_PERMISSION_MAP claim, each starting at the layout's
 * address. On a ledger that passes lapisid_page_ledger_audit, which admits
 * one claim of each map, every LP for which this holds names the same
 * MSRPM and IOPM. */
static int npt_claims_hold(const lapisid_page_ledger *ledger,
                           const lapisid_vmcb_control_layout *layout,
                           uint32_t logical_processor_index)
{
    return lapisid_page_ledger_check_claim(ledger, layout->vmcb_pa,
               LAPISID_PAGE_CONTROL_PAGE, logical_processor_index, 1u) ==
               LAPISID_STATUS_OK &&
        lapisid_page_ledger_check_claim(ledger, layout->msrpm_pa,
               LAPISID_PAGE_MSR_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN,
               2u) == LAPISID_STATUS_OK &&
        lapisid_page_ledger_check_claim(ledger, layout->iopm_pa,
               LAPISID_PAGE_IO_PERMISSION_MAP, LAPISID_LP_INDEX_UNKNOWN,
               3u) == LAPISID_STATUS_OK;
}

lapisid_status lapisid_vmcb_check_npt_ownership(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_vmcb_control_layout *layout,
    uint32_t logical_processor_index)
{
    lapisid_status status;
    if (capability == (const lapisid_svm_capability *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        space == (const lapisid_npt_space *)0 ||
        layout == (const lapisid_vmcb_control_layout *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!capability_is_usable(capability))
        return LAPISID_STATUS_UNSUPPORTED;
    if (!layout_is_valid(layout, capability))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = lapisid_npt_space_check_binding(space, capability, ledger);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (layout->nested_cr3_pa != space->root_pa ||
        !npt_claims_hold(ledger, layout, logical_processor_index))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}

/* Records a refused launch in the group and returns its status. A group
 * that already failed keeps its first failure; a group that was rolled back
 * refuses the report and cannot mark an LP active anyway. */
static lapisid_status launch_refused(lapisid_lp_group *group,
                                     uint32_t logical_processor_index,
                                     lapisid_status status)
{
    (void)lapisid_lp_group_fail(group, logical_processor_index, status);
    return status;
}

/* Every field, so that padding takes no part. */
static int capability_equal(const lapisid_svm_capability *a,
                            const lapisid_svm_capability *b)
{
    return a->logical_processor_count == b->logical_processor_count &&
        a->svm_revision == b->svm_revision &&
        a->asid_count == b->asid_count &&
        a->svm_feature_ecx == b->svm_feature_ecx &&
        a->svm_feature_edx == b->svm_feature_edx &&
        a->physical_address_bits == b->physical_address_bits &&
        a->effective_physical_address_bits ==
            b->effective_physical_address_bits &&
        a->guest_physical_address_bits == b->guest_physical_address_bits &&
        a->memory_encryption_enabled == b->memory_encryption_enabled &&
        a->c_bit_position == b->c_bit_position &&
        a->npt_change_tlb_control == b->npt_change_tlb_control;
}

lapisid_status lapisid_vmcb_check_launch(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_svm_launch_evidence *evidence, uint64_t host_pat,
    const lapisid_vmcb_control_layout *layouts,
    const lapisid_vmcb *const *vmcbs, uint32_t logical_processor_count,
    lapisid_lp_group *group)
{
    const uint32_t unknown = LAPISID_LP_INDEX_UNKNOWN;
    lapisid_svm_capability derived;
    lapisid_svm_gate_report gate_report;
    lapisid_firmware_lp_report firmware_report;
    lapisid_mtrr_map map;
    lapisid_mtrr_map_report map_report;
    lapisid_memory_zones zones;
    lapisid_memory_zones_report zones_report;
    lapisid_acpi_inventory acpi;
    const lapisid_acpi_table *madt;
    lapisid_status status;
    uint32_t i;
    uint32_t j;
    if (group == (lapisid_lp_group *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (capability == (const lapisid_svm_capability *)0 ||
        ledger == (const lapisid_page_ledger *)0 ||
        space == (const lapisid_npt_space *)0 ||
        evidence == (const lapisid_svm_launch_evidence *)0 ||
        layouts == (const lapisid_vmcb_control_layout *)0 ||
        vmcbs == (const lapisid_vmcb *const *)0 ||
        logical_processor_count == 0 ||
        logical_processor_count > LAPISID_LP_MAX_COUNT ||
        logical_processor_count != group->logical_processor_count ||
        evidence->profile == (const lapisid_cpuid_reference_profile *)0 ||
        evidence->svm_captures == (const lapisid_svm_lp_capture *)0 ||
        evidence->mtrr_captures == (const lapisid_mtrr_lp_capture *)0 ||
        evidence->processors == (const lapisid_firmware_processor *)0 ||
        evidence->madt_processors == (const lapisid_madt_processor *)0 ||
        evidence->descriptors == (const lapisid_memory_descriptor *)0 ||
        (evidence->device_cuts == (const lapisid_npt_device_cut *)0 &&
         evidence->device_cut_count != 0) ||
        evidence->acpi == (const lapisid_acpi_snapshot *)0 ||
        evidence->acpi->rsdp == (const uint8_t *)0 ||
        evidence->acpi->tables == (const lapisid_acpi_table *)0 ||
        evidence->platform_record == (const lapisid_platform_record *)0 ||
        evidence->smbios == (const lapisid_smbios_snapshot *)0 ||
        evidence->smbios->table == (const uint8_t *)0)
        return launch_refused(group, unknown,
                              LAPISID_STATUS_INVALID_ARGUMENT);
    if (!capability_is_usable(capability))
        return launch_refused(group, unknown, LAPISID_STATUS_UNSUPPORTED);
    /* The group: SVM, still collecting reports, with a policy, and the
     * space's root as the root every LP was prepared with. */
    if (group->backend != LAPISID_BACKEND_SVM ||
        group->phase != LAPISID_LP_GROUP_PREPARING ||
        group->states == (lapisid_lp_state *)0 ||
        group->immutable_policy == (const void *)0 ||
        group->translation_root_pa != space->root_pa)
        return launch_refused(group, unknown,
                              LAPISID_STATUS_AUDIT_REQUIRED);
    /* Every LP reported and none has been launched: an LP marked active
     * before this check ran VMRUN before the rendezvous. */
    for (i = 0; i < logical_processor_count; ++i) {
        const lapisid_lp_state *state = &group->states[i];
        if (state->phase == LAPISID_LP_EMPTY)
            return launch_refused(group, i, LAPISID_STATUS_NOT_INITIALIZED);
        if (state->phase != LAPISID_LP_PREPARED ||
            state->logical_processor_index != i ||
            state->backend != LAPISID_BACKEND_SVM ||
            state->immutable_policy != group->immutable_policy ||
            state->translation_root_pa != group->translation_root_pa ||
            state->control_page_pa != layouts[i].vmcb_pa)
            return launch_refused(group, i, LAPISID_STATUS_AUDIT_REQUIRED);
    }
    if (group->prepared_count != logical_processor_count ||
        group->active_count != 0)
        return launch_refused(group, unknown,
                              LAPISID_STATUS_AUDIT_REQUIRED);
    /* One binding check for the whole group, right before the release. */
    status = lapisid_npt_space_check_binding(space, capability, ledger);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    if (ledger->logical_processor_count != logical_processor_count)
        return launch_refused(group, unknown,
                              LAPISID_STATUS_AUDIT_REQUIRED);
    /* The platform evidence, recomputed from the captures rather than
     * trusted: the gate's capability, the firmware identity, the ACPI
     * tables, the firmware's LP lists, the memory type map and the memory
     * zones. */
    status = lapisid_svm_capability_evaluate(evidence->profile,
        evidence->svm_captures, logical_processor_count, &derived,
        &gate_report);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, gate_report.logical_processor_index,
                              status);
    if (!capability_equal(&derived, capability))
        return launch_refused(group, unknown,
                              LAPISID_STATUS_AUDIT_REQUIRED);
    /* The firmware the record and the profile were signed for: the SMBIOS
     * type 0 strings of the snapshot give the record's digest, and the
     * profile names the same one (docs/16 section 1, docs/18 section 27).
     * First in step 8, as it needs no other evidence. The platform's, not
     * one LP's. */
    status = lapisid_firmware_identity_check(evidence->smbios,
        evidence->platform_record->firmware_sha256,
        (lapisid_firmware_identity_report *)0);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    for (i = 0; i < LAPISID_SHA256_DIGEST_SIZE; ++i) {
        if (evidence->profile->firmware_sha256[i] !=
            evidence->platform_record->firmware_sha256[i])
            return launch_refused(group, unknown,
                                  LAPISID_STATUS_AUDIT_REQUIRED);
    }
    /* The ACPI tables: one RSDP- and XSDT-rooted set, whose one MADT holds
     * exactly the evidence's MADT processors. The platform's, not one
     * LP's. */
    status = lapisid_acpi_snapshot_check(evidence->acpi, &acpi,
                                         (lapisid_acpi_report *)0);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    /* The XSDT names exactly the signed platform record's tables, in order
     * (docs/18 R13, section 24). The platform's, not one LP's. */
    status = lapisid_platform_record_check_xsdt(evidence->platform_record,
        evidence->acpi, (lapisid_platform_record_report *)0);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    madt = &evidence->acpi->tables[acpi.madt];
    status = lapisid_madt_check(madt->bytes, madt->length,
        evidence->madt_processors, evidence->madt_processor_count,
        (lapisid_madt_report *)0);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    status = lapisid_svm_firmware_lp_match(evidence->svm_captures,
        logical_processor_count, evidence->processors,
        evidence->processor_count, evidence->madt_processors,
        evidence->madt_processor_count, &firmware_report);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, firmware_report.logical_processor_index,
                              status);
    status = lapisid_mtrr_map_build(capability, evidence->svm_captures,
        evidence->mtrr_captures, logical_processor_count, &map, &map_report);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, map_report.logical_processor_index,
                              status);
    status = lapisid_memory_zones_build(capability, evidence->svm_captures,
        evidence->mtrr_captures, logical_processor_count, &zones,
        &zones_report);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, zones_report.logical_processor_index,
                              status);
    /* The tables the LPs will publish against that map and the PAT they
     * will hold, then against the memory map the bytes they reach, then
     * the devices and the APIC mode the runtime handles. The memory map and
     * the devices are the platform's, not one LP's. */
    status = lapisid_npt_regions_check(capability, &map, host_pat,
                                       space->regions, space->region_count);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    status = lapisid_npt_sources_check(capability, &zones, &map, ledger,
        evidence->descriptors, evidence->descriptor_count,
        evidence->device_cuts, evidence->device_cut_count, space->regions,
        space->region_count, (lapisid_npt_sources_report *)0);
    if (status != LAPISID_STATUS_OK)
        return launch_refused(group, unknown, status);
    /* A TPM interface or an IOMMU, which LapisID has no handler for yet
     * (docs/18 R13; owner decision E4, docs/02 section 6). */
    if (acpi.tpm != LAPISID_ACPI_INDEX_NONE ||
        acpi.iommu != LAPISID_ACPI_INDEX_NONE)
        return launch_refused(group, unknown, LAPISID_STATUS_UNSUPPORTED);
    if (map.x2apic_mode != 1u)
        return launch_refused(group, unknown, LAPISID_STATUS_UNSUPPORTED);
    /* Rule (g), docs/18 section 16.3: x2APIC without an IOMMU description
     * (step 10 refused every one) launches only with a recorded native
     * validation of exactly this LP count, whose attestation covers no part
     * of the record that C does not compare (docs/18 section 27). */
    if ((evidence->platform_record->attested_parts &
         ~LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED) != 0 ||
        evidence->platform_record->x2apic_validated_lp_count !=
        logical_processor_count)
        return launch_refused(group, unknown, LAPISID_STATUS_AUDIT_REQUIRED);
    for (i = 0; i < logical_processor_count; ++i) {
        const lapisid_vmcb *vmcb = vmcbs[i];
        /* A pointer repeated from a lower LP would leave this LP's own page
         * unchecked. lapisid_vmcb_check_control refuses a NULL VMCB with
         * INVALID_ARGUMENT before vmcb is read here. */
        for (j = 0; j < i; ++j) {
            if (vmcbs[j] == vmcb)
                return launch_refused(group, i,
                                      LAPISID_STATUS_INVALID_ARGUMENT);
        }
        status = lapisid_vmcb_check_control(capability, &layouts[i], vmcb);
        if (status != LAPISID_STATUS_OK)
            return launch_refused(group, i, status);
        if (layouts[i].nested_cr3_pa != space->root_pa ||
            vmcb->bytes[LAPISID_VMCB_TLB_CONTROL] !=
                capability->npt_change_tlb_control ||
            get_le(vmcb->bytes, LAPISID_VMCB_EVENTINJ, 8) != 0 ||
            !npt_claims_hold(ledger, &layouts[i], i))
            return launch_refused(group, i, LAPISID_STATUS_AUDIT_REQUIRED);
    }
    return LAPISID_STATUS_OK;
}
