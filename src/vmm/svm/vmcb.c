#include "vmcb.h"

#define LAPISID_VMCB_BASELINE_V3 (LAPISID_VMCB_V3_INIT | LAPISID_VMCB_V3_CPUID | \
    LAPISID_VMCB_V3_INVD | LAPISID_VMCB_V3_INVLPGA | LAPISID_VMCB_V3_MSR_PROT | \
    LAPISID_VMCB_V3_SHUTDOWN)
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

/* Only a capability lapisid_svm_capability_evaluate could return: 1..4096
 * LPs, an 8-bit SVM revision, a guest ASID, nested paging and NRIP save,
 * physical and guest widths of 1..52 bits, the effective width and C-bit
 * the memory encryption state allows, and the flush the gate derives from
 * FlushByAsid. */
static int capability_is_usable(const lapisid_svm_capability *capability)
{
    const uint32_t required = LAPISID_SVM_EDX_NP | LAPISID_SVM_EDX_NRIPS;
    const uint32_t physical_bits = capability->physical_address_bits;
    const uint32_t effective_bits = capability->effective_physical_address_bits;
    const uint32_t c_bit = capability->c_bit_position;
    const uint8_t expected_flush = has_flush_by_asid(capability) ?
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
     * no AVIC BAR or GHCB, no pending injection, the N_CR3 as laid out,
     * no LBR/VMSAVE/IBS/PMC virtualization and no clean bits. */
    if (get_le(bytes, LAPISID_VMCB_NESTED_CONTROL, 8) != LAPISID_VMCB_NP_ENABLE ||
        !bytes_are_zero(bytes, LAPISID_VMCB_NESTED_CONTROL + 8u,
                        LAPISID_VMCB_EVENTINJ) ||
        get_le(bytes, LAPISID_VMCB_EVENTINJ, 8) != 0 ||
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
