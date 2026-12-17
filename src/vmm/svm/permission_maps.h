#ifndef LAPISID_SVM_PERMISSION_MAPS_H
#define LAPISID_SVM_PERMISSION_MAPS_H

#include "vmcb.h"

/*
 * SVM MSR and I/O permission maps (AMD64 APM Vol. 2 (24593) rev. 3.46,
 * sections 15.10 and 15.11). VMRUN takes their physical bases from the
 * VMCB (IOPM_BASE_PA at 040h, MSRPM_BASE_PA at 048h). The processor only
 * reads the maps, so one copy of each serves every LP (page_ownership.h:
 * one shared two-page MSR_PERMISSION_MAP claim and one shared three-page
 * IO_PERMISSION_MAP claim). A set bit intercepts.
 *
 * The content is fixed here and takes no caller input: every byte of both
 * maps is FFh, and no bit is ever cleared.
 * - MSRPM, 2000h bytes (Table 15-8). Bytes 000h..7FFh cover MSRs
 *   0000_0000h..0000_1FFFh, 800h..FFFh cover C000_0000h..C000_1FFFh and
 *   1000h..17FFh cover C001_0000h..C001_1FFFh. MSR base + i has its read
 *   bit at bit 2 * (i mod 4) of byte offset + i / 4 and its write bit one
 *   above. 1800h..1FFFh is the reserved fourth vector. FFh there is
 *   LapisID's choice: the APM gives those bytes no meaning, and FFh matches
 *   the rule for MSRs the map does not cover.
 * - With the baseline's MSR_PROT intercept, every RDMSR and WRMSR that
 *   passes the exceptions common to all MSRs (#GP outside CPL 0) exits
 *   with VMEXIT_MSR. An MSR in the map exits by its bits. Any other MSR,
 *   4000_0000h..4000_00FFh included, exits because the processor
 *   intercepts every MSR the map does not cover. Exceptions specific to
 *   an MSR (unimplemented MSRs, reserved bits, x2APIC MSRs outside x2APIC
 *   mode) come after the intercept check, so the exit handler owns them.
 *   That handler does not exist yet, so every MSR exit stops activation.
 * - IOPM, 3000h bytes (section 15.10.1). Bit p, at byte p / 8 and bit
 *   p mod 8, is port p for p = 0..FFFFh. A multi-byte access checks the
 *   bit of each byte, so bits 10000h..10002h (byte 2000h bits 0..2) are
 *   reached only by a 2-byte access at FFFFh and by 4-byte accesses at
 *   FFFDh, FFFEh and FFFFh. The rest of the third page is never consulted
 *   and is FFh too. The baseline has no IOIO_PROT intercept, so today the
 *   processor reads none of these bits and only the map's extent matters
 *   (section 15.5.1); the port I/O that leaves unmediated is a VMCB
 *   decision (see the IOPM obligation in vmcb.h). All ones makes a later
 *   IOIO_PROT fail closed.
 * Neither map passes anything through: no MSR or port has an audited
 * passthrough decision (msr_policy.h, dispatch_policy.h). A later map that
 * passes an MSR through must still intercept at least this floor, which
 * the native tests pin by byte and bit and docs/18 explains entry by
 * entry:
 * - writes: TSC (10h), APIC_BASE (1Bh), DebugCtl (1D9h) while LBR
 *   virtualization is off, the x2APIC ICR (830h), EFER (C000_0080h), TSC
 *   Ratio (C000_0104h), SYSCFG (C001_0010h), HWCR (C001_0015h), IORRBase0
 *   to IORRMask1 (C001_0016h..0019h), TOP_MEM (C001_001Ah), TOP_MEM2
 *   (C001_001Dh), the microcode patch loader (C001_0020h), the MMIO
 *   configuration base (C001_0058h, model-specific: PPR 56569), SMBASE,
 *   SMM_ADDR and SMM_MASK (C001_0111h..0113h), VM_CR, IGNNE, SMM_CTL,
 *   VM_HSAVE_PA, SVM_KEY and SMM_KEY (C001_0114h..0119h), and the Doorbell
 *   (C001_011Bh);
 * - reads: EFER, VM_CR, VM_HSAVE_PA, TSC Ratio and the x2APIC ICR;
 * - both: APIC_BASE, 38Dh and 38Fh, which msr_policy.h marks
 *   AUDIT_REQUIRED, and the MTRRs (200h..20Fh, 250h, 258h, 259h,
 *   268h..26Fh, 2FFh): guest MTRR writes update a shadow and are never
 *   written to hardware, so guest reads must return that shadow (docs/18
 *   section 16.4, rule R5).
 * The floor is a minimum, not a list of what may be passed through: any
 * MSR or port a later map passes through needs its own audit for the
 * processor model and microcode or firmware revision (docs/18).
 *
 * Caller obligations these functions cannot check:
 * - the map checked is the memory at the layout's msrpm_pa or iopm_pa
 *   (VA = PA under the UEFI identity map, as in page_ownership.h);
 * - those pages are WB (sections 15.10.1 and 15.11), and they are written
 *   and checked through a mapping with the C-bit clear. The APM states no
 *   encryption attribute for the processor's reads of the maps; the bases
 *   lie below the effective width and so carry no C-bit, which by analogy
 *   with page tables (section 7.10.4) means unencrypted reads. A map
 *   written with the C-bit set would leave ciphertext in memory that a
 *   check through the same mapping cannot see;
 * - each map is initialized and checked after its last write and before
 *   the first VMRUN on any LP, and is never written again; no device
 *   writes it by DMA (no IOMMU stage exists yet).
 * lapisid_vmcb_check_control proves MSR_PROT on, IOIO_PROT off and both
 * bases, and lapisid_vmcb_check_ownership proves the claims; neither reads
 * the maps. The MSRPM check proves nothing without MSR_PROT, and the IOPM
 * check nothing without IOIO_PROT, which the baseline keeps off. The map
 * checks and check_ownership belong to launch, since nothing changes the
 * maps or (under design B) the NPT after it; check_control is meant to
 * run before every VMRUN, re-entry after a #VMEXIT included (vmcb.h).
 */

typedef struct LAPISID_PAGE_ALIGN {
    uint8_t bytes[LAPISID_SVM_MSRPM_SIZE];
} lapisid_svm_msrpm;

typedef struct LAPISID_PAGE_ALIGN {
    uint8_t bytes[LAPISID_SVM_IOPM_SIZE];
} lapisid_svm_iopm;

/* Writes FFh to each of the 2000h bytes of *msrpm and to nothing else,
 * then returns OK. INVALID_ARGUMENT for NULL, with nothing written. There
 * is no other input, so nothing is read first and nothing can alias. */
lapisid_status lapisid_svm_msrpm_initialize(lapisid_svm_msrpm *msrpm);

/* OK only if each of the 2000h bytes of *msrpm, 1800h..1FFFh included, is
 * FFh; AUDIT_REQUIRED for any other content; INVALID_ARGUMENT for NULL.
 * Writes nothing. */
lapisid_status lapisid_svm_msrpm_check(const lapisid_svm_msrpm *msrpm);

/* Writes FFh to each of the 3000h bytes of *iopm and to nothing else,
 * then returns OK. INVALID_ARGUMENT for NULL, with nothing written. */
lapisid_status lapisid_svm_iopm_initialize(lapisid_svm_iopm *iopm);

/* OK only if each of the 3000h bytes of *iopm, byte 2000h bits 3..7 and
 * bytes 2001h..2FFFh included, is FFh; AUDIT_REQUIRED for any other
 * content; INVALID_ARGUMENT for NULL. Writes nothing. */
lapisid_status lapisid_svm_iopm_check(const lapisid_svm_iopm *iopm);

#endif
