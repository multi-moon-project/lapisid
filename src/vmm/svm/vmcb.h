#ifndef LAPISID_VMCB_H
#define LAPISID_VMCB_H

#include "svm_capability.h"
#include "firmware_lp_match.h"
#include "npt_regions.h"
#include "npt_sources.h"
#include "npt_space.h"
#include "../ept_npt/translation_builder.h"
#include "../ept_npt/page_ownership.h"
#include "../../firmware/acpi/acpi_tables.h"
#include "../../firmware/platform_record/platform_record.h"
#include "../../firmware/smbios/firmware_identity.h"

/* VMCB layout per AMD64 APM Vol. 2 (24593) rev. 3.46 Appendix B. Table B-1
 * gives the control area (offsets 000h..3FFh, unused bytes must be zero);
 * Table B-2 gives the state-save area, whose offsets are relative to 400h.
 * The VMCB is one 4-KByte-aligned page accessed by physical address and
 * should be mapped WB (section 15.5.1). Fields are stored little-endian at
 * these byte offsets, so no compiler struct layout is involved. */

#define LAPISID_VMCB_SIZE 4096u
#define LAPISID_VMCB_CONTROL_SIZE 0x400u
#define LAPISID_VMCB_STATE_SAVE 0x400u

/* Table B-1, control area. */
#define LAPISID_VMCB_CR_INTERCEPTS 0x000u        /* 15:0 reads, 31:16 writes */
#define LAPISID_VMCB_DR_INTERCEPTS 0x004u
#define LAPISID_VMCB_EXCEPTION_INTERCEPTS 0x008u /* vectors 0..31 */
#define LAPISID_VMCB_INTERCEPT_VECTOR3 0x00Cu
#define LAPISID_VMCB_INTERCEPT_VECTOR4 0x010u
#define LAPISID_VMCB_INTERCEPT_VECTOR5 0x014u
#define LAPISID_VMCB_PAUSE_FILTER_THRESHOLD 0x03Cu
#define LAPISID_VMCB_PAUSE_FILTER_COUNT 0x03Eu
#define LAPISID_VMCB_IOPM_BASE_PA 0x040u
#define LAPISID_VMCB_MSRPM_BASE_PA 0x048u
#define LAPISID_VMCB_TSC_OFFSET 0x050u
#define LAPISID_VMCB_GUEST_ASID 0x058u           /* bits 31:0 */
#define LAPISID_VMCB_TLB_CONTROL 0x05Cu          /* bits 39:32 of 058h */
#define LAPISID_VMCB_VIRTUAL_INTERRUPT 0x060u
#define LAPISID_VMCB_INTERRUPT_SHADOW 0x068u
#define LAPISID_VMCB_EXITCODE 0x070u
#define LAPISID_VMCB_EXITINFO1 0x078u
#define LAPISID_VMCB_EXITINFO2 0x080u
#define LAPISID_VMCB_EXITINTINFO 0x088u
#define LAPISID_VMCB_NESTED_CONTROL 0x090u       /* bit 0 NP_ENABLE */
#define LAPISID_VMCB_EVENTINJ 0x0A8u
#define LAPISID_VMCB_N_CR3 0x0B0u
#define LAPISID_VMCB_VIRTUALIZATION_EXT 0x0B8u   /* LBR/VMSAVE/IBS/PMC virt */
#define LAPISID_VMCB_CLEAN_BITS 0x0C0u
#define LAPISID_VMCB_NRIP 0x0C8u
#define LAPISID_VMCB_GUEST_INSTRUCTION 0x0D0u    /* 0D0h..0DFh */
/* 3E0h..3FFh is reserved for host usage. */
#define LAPISID_VMCB_HOST_RESERVED 0x3E0u

/* Table B-2, state-save area; absolute offset = 400h + table offset. */
#define LAPISID_VMCB_SAVE_ES (LAPISID_VMCB_STATE_SAVE + 0x000u)
#define LAPISID_VMCB_SAVE_CS (LAPISID_VMCB_STATE_SAVE + 0x010u)
#define LAPISID_VMCB_SAVE_SS (LAPISID_VMCB_STATE_SAVE + 0x020u)
#define LAPISID_VMCB_SAVE_DS (LAPISID_VMCB_STATE_SAVE + 0x030u)
#define LAPISID_VMCB_SAVE_FS (LAPISID_VMCB_STATE_SAVE + 0x040u)
#define LAPISID_VMCB_SAVE_GS (LAPISID_VMCB_STATE_SAVE + 0x050u)
#define LAPISID_VMCB_SAVE_GDTR (LAPISID_VMCB_STATE_SAVE + 0x060u)
#define LAPISID_VMCB_SAVE_LDTR (LAPISID_VMCB_STATE_SAVE + 0x070u)
#define LAPISID_VMCB_SAVE_IDTR (LAPISID_VMCB_STATE_SAVE + 0x080u)
#define LAPISID_VMCB_SAVE_TR (LAPISID_VMCB_STATE_SAVE + 0x090u)
#define LAPISID_VMCB_SAVE_CPL (LAPISID_VMCB_STATE_SAVE + 0x0CBu)
#define LAPISID_VMCB_SAVE_EFER (LAPISID_VMCB_STATE_SAVE + 0x0D0u)
#define LAPISID_VMCB_SAVE_CR4 (LAPISID_VMCB_STATE_SAVE + 0x148u)
#define LAPISID_VMCB_SAVE_CR3 (LAPISID_VMCB_STATE_SAVE + 0x150u)
#define LAPISID_VMCB_SAVE_CR0 (LAPISID_VMCB_STATE_SAVE + 0x158u)
#define LAPISID_VMCB_SAVE_DR7 (LAPISID_VMCB_STATE_SAVE + 0x160u)
#define LAPISID_VMCB_SAVE_DR6 (LAPISID_VMCB_STATE_SAVE + 0x168u)
#define LAPISID_VMCB_SAVE_RFLAGS (LAPISID_VMCB_STATE_SAVE + 0x170u)
#define LAPISID_VMCB_SAVE_RIP (LAPISID_VMCB_STATE_SAVE + 0x178u)
#define LAPISID_VMCB_SAVE_RSP (LAPISID_VMCB_STATE_SAVE + 0x1D8u)
#define LAPISID_VMCB_SAVE_RAX (LAPISID_VMCB_STATE_SAVE + 0x1F8u)
#define LAPISID_VMCB_SAVE_STAR (LAPISID_VMCB_STATE_SAVE + 0x200u)
#define LAPISID_VMCB_SAVE_LSTAR (LAPISID_VMCB_STATE_SAVE + 0x208u)
#define LAPISID_VMCB_SAVE_CSTAR (LAPISID_VMCB_STATE_SAVE + 0x210u)
#define LAPISID_VMCB_SAVE_SFMASK (LAPISID_VMCB_STATE_SAVE + 0x218u)
#define LAPISID_VMCB_SAVE_KERNEL_GS_BASE (LAPISID_VMCB_STATE_SAVE + 0x220u)
#define LAPISID_VMCB_SAVE_SYSENTER_CS (LAPISID_VMCB_STATE_SAVE + 0x228u)
#define LAPISID_VMCB_SAVE_SYSENTER_ESP (LAPISID_VMCB_STATE_SAVE + 0x230u)
#define LAPISID_VMCB_SAVE_SYSENTER_EIP (LAPISID_VMCB_STATE_SAVE + 0x238u)
#define LAPISID_VMCB_SAVE_CR2 (LAPISID_VMCB_STATE_SAVE + 0x240u)
#define LAPISID_VMCB_SAVE_G_PAT (LAPISID_VMCB_STATE_SAVE + 0x268u)
#define LAPISID_VMCB_SAVE_DBGCTL (LAPISID_VMCB_STATE_SAVE + 0x270u)
#define LAPISID_VMCB_SAVE_SPEC_CTRL (LAPISID_VMCB_STATE_SAVE + 0x2E0u)

/* Intercept vector 3 (00Ch) bits used by the LapisID baseline. */
#define LAPISID_VMCB_V3_INIT (UINT32_C(1) << 3)
#define LAPISID_VMCB_V3_CPUID (UINT32_C(1) << 18)
#define LAPISID_VMCB_V3_INVD (UINT32_C(1) << 22)
#define LAPISID_VMCB_V3_INVLPGA (UINT32_C(1) << 26)
#define LAPISID_VMCB_V3_IOIO_PROT (UINT32_C(1) << 27)
#define LAPISID_VMCB_V3_MSR_PROT (UINT32_C(1) << 28)
#define LAPISID_VMCB_V3_SHUTDOWN (UINT32_C(1) << 31)
/* Intercept vector 4 (010h): VMRUN, VMMCALL, VMLOAD, VMSAVE, STGI, CLGI and
 * SKINIT are bits 0..6. */
#define LAPISID_VMCB_V4_VMRUN (UINT32_C(1) << 0)
#define LAPISID_VMCB_V4_SVM_INSTRUCTIONS UINT32_C(0x7f)

/* 068h bit 0 INTERRUPT_SHADOW and bit 1 GUEST_INTERRUPT_MASK (SEV-ES) are
 * guest state the processor saves on #VMEXIT; bits 63:2 are SBZ. */
#define LAPISID_VMCB_INTERRUPT_STATE_MASK UINT64_C(0x3)

/* 090h bit 0 NP_ENABLE. */
#define LAPISID_VMCB_NP_ENABLE UINT64_C(1)

/* TLB_CONTROL encodings (Table 15-9 / Table B-1 058h bits 39:32). 01h and 03h
 * are in svm_capability.h. Other encodings are reserved. */
#define LAPISID_SVM_TLB_CONTROL_NONE 0x00u
#define LAPISID_SVM_TLB_CONTROL_FLUSH_GUEST_NON_GLOBAL 0x07u

/* The EVENTINJ values (Figure 15-5) that an emulated RDMSR or WRMSR may
 * need, docs/18 section 8.6. #GP(0), vector 0Dh, TYPE 3 (exception) and V,
 * which a refused access raises with RIP still at the instruction, has two
 * encodings: with EV and error code 0 while the guest's CR0.PE is 1, and
 * without EV while it is 0, because an exception in real mode pushes only
 * FLAGS, CS and IP (section 8.6, Figure 8-7). #DB, vector 01h, TYPE 3 and
 * V, is the single-step trap of an instruction completed by emulation with
 * RFLAGS.TF set; it pushes no error code in any mode. */
#define LAPISID_SVM_EVENTINJ_GP0 UINT64_C(0x0000000080000B0D)
#define LAPISID_SVM_EVENTINJ_GP0_REAL_MODE UINT64_C(0x000000008000030D)
#define LAPISID_SVM_EVENTINJ_DB UINT64_C(0x0000000080000301)

/* 060h bits 3:0 hold the 4-bit V_TPR; bits 7:4 are SBZ (Table B-1). */
#define LAPISID_VMCB_V_TPR_MASK UINT64_C(0x0f)

/* MSRPM: four 2-KByte vectors in two contiguous pages (section 15.11).
 * IOPM: 64K+3 bits in 12 KBytes of contiguous memory (section 15.10.1). */
#define LAPISID_SVM_MSRPM_SIZE UINT64_C(0x2000)
#define LAPISID_SVM_IOPM_SIZE UINT64_C(0x3000)

typedef struct LAPISID_PAGE_ALIGN {
    uint8_t bytes[LAPISID_VMCB_SIZE];
} lapisid_vmcb;

/* Physical placement of one LP's SVM control structures. Every range is
 * 4-KByte aligned, nonzero, below the effective physical address limit
 * from the capability gate, and disjoint from the others. */
typedef struct {
    uint64_t vmcb_pa;
    uint64_t msrpm_pa;      /* LAPISID_SVM_MSRPM_SIZE bytes */
    uint64_t iopm_pa;       /* LAPISID_SVM_IOPM_SIZE bytes */
    uint64_t nested_cr3_pa; /* NPT root built by the translation builder */
    uint32_t guest_asid;    /* 1 .. asid_count - 1 */
} lapisid_vmcb_control_layout;

/*
 * Runtime obligations that these host-side functions cannot check. The
 * SVM runtime that meets them is not implemented, so nothing may execute
 * VMRUN yet.
 * - INIT. The intercept only postpones INIT (Table 15-12; sections 15.13.4,
 *   15.21.8 and 15.28). After #VMEXIT(INIT) the INIT stays pending and is
 *   held while GIF is 0. The next VMRUN sets GIF in guest mode, where the
 *   still-set intercept exits with #VMEXIT(INIT) again at once, so the
 *   guest cannot be resumed while it is pending. STGI in host mode takes
 *   it: normally, reinitializing the LP, while VM_CR.R_INIT is clear, or as
 *   #SX (vector 30, error code 1) while R_INIT is set, which clears it.
 *   In host mode GIF is 1 except from CLGI or a #VMEXIT, which clears it,
 *   to the next STGI (sections 15.6 and 15.17), so once R_INIT is set,
 *   every INIT that reaches the LP in host mode arrives as #SX, not only
 *   one held since a #VMEXIT(INIT). So the runtime sets R_INIT on each LP
 *   after the capability gate (which requires it clear; LOCK protects only
 *   SVMDIS and LOCK, section 15.30.1) and before that LP's first VMRUN,
 *   but only once the LP runs on LapisID's IDT, whose #SX handler takes
 *   every host-mode INIT, and no firmware code will send it INIT any more,
 *   directly or by an all-excluding-self broadcast (Table 16-4), as MP
 *   services may to wake or park an AP. After each #VMEXIT(INIT) it
 *   executes STGI in host mode, takes #SX, emulates INIT on the guest
 *   state, takes the SIPI vector from the guest's ICR write (the x2APIC
 *   ICR, MSR 830h, through the MSRPM; lapisid_vmcb_check_launch requires
 *   x2APIC mode, because the xAPIC ICR, on the APIC page that the NPT
 *   leaves out, would reach the runtime only as a #VMEXIT(NPF) that no
 *   handler takes yet), and only then resumes the guest. R_INIT is
 *   cleared again on teardown. No guest ICR write of INIT or STARTUP
 *   reaches a physical APIC, whatever its destination mode (physical or
 *   logical), destination (an APIC ID, a logical set, FFh or FFFF_FFFFh)
 *   or shorthand (Table 16-4). In x2APIC mode a logical destination is a
 *   cluster of up to 16 IDs, matched through an LDR that the hardware
 *   derives from each x2APIC ID, captured or not. The only INIT the
 *   runtime sends is its own, in physical mode and without shorthand, to
 *   a captured LP's ID:
 *   that is how a captured LP takes the guest's INIT as #VMEXIT(INIT).
 *   Guest NMI and SMI IPIs, which also end HLT, likewise never reach an ID
 *   outside the captured set, nor go out in a broadcast, logical or
 *   shorthand form. The firmware lists prove only which processors existed
 *   at launch (firmware_lp_match.h), and a processor both lists leave out,
 *   but present and parked, would otherwise start natively, outside
 *   LapisID.
 * - NMI. That STGI window also delivers any NMI held since the #VMEXIT to the
 *   host IDT (Tables 15-10 and 15-13); the host hands it back to the guest
 *   instead of dropping it, as it does an NMI whose delivery the exit
 *   interrupted, which then sits in EXITINTINFO (section 15.7.2). EVENTINJ
 *   cannot do that: lapisid_vmcb_check_control refuses every EVENTINJ but
 *   #GP(0) and #DB, and an injected NMI does not block further NMIs (section
 *   15.20), so without an NMI intercept a physical NMI could nest into the
 *   guest's handler. One way that needs neither: after CLGI, send this LP an
 *   NMI IPI addressed to its own APIC ID (Table 16-4 allows NMI only with a
 *   destination or all-excluding-self). It is held until VMRUN sets GIF and
 *   is then taken in the guest like any NMI (Table 15-13 says only that it
 *   is taken normally), with the usual NMI blocking (section 8.2.3). That
 *   blocking is the processor's NMI mask, which is not
 *   part of the state VMRUN and #VMEXIT switch (sections 15.5.1 and 15.6) and
 *   which any IRET clears (section 8.2.3). So after an exit taken inside the
 *   guest's NMI handler the host executes no IRET before the next VMRUN: its
 *   exit path runs with interrupts disabled and takes no exception, except
 *   the #SX of an INIT, after which the guest is reinitialized anyway. The
 *   route needs the local APIC enabled (APIC_BASE.AE, section 16.3.1).
 *   APIC_BASE holds the value the guest chose (its RDMSR and WRMSR exit
 *   through the MSRPM and, while msr_policy.h marks them AUDIT_REQUIRED, stop
 *   activation), so the host reads AE and EXTD at every hand-back and has no
 *   route while AE is clear. In xAPIC mode, writing the ICR's low doubleword
 *   sends the IPI to the destination in its high doubleword (section 16.5),
 *   which the guest may have written just before the exit, so the host saves
 *   that doubleword first and restores it before VMRUN; the x2APIC ICR (830h)
 *   takes both halves in one WRMSR. The alternatives are the NMI and IRET
 *   intercepts, with the runtime emulating NMI blocking, or NMI
 *   virtualization (section 15.21.10), which needs Fn8000_000A_EDX[VNMI] and
 *   the NMI intercept; lapisid_vmcb_check_control accepts neither today, as
 *   its baseline has no NMI or IRET intercept and no V_NMI_ENABLE.
 * - MSRPM. Before the first VMRUN on any LP the map at msrpm_pa holds the
 *   image lapisid_svm_msrpm_initialize writes (every byte FFh) and passes
 *   lapisid_svm_msrpm_check (permission_maps.h), and nothing writes it
 *   again. With MSR_PROT, every RDMSR and WRMSR that passes the exceptions
 *   common to all MSRs (#GP outside CPL 0) then exits (section 15.11). A
 *   later map that passes an MSR through must keep the floor listed in
 *   permission_maps.h. That floor has writes to EFER (C000_0080h; section
 *   3.1.7 says the VMM should always prevent guest EFER writes, and VMRUN
 *   refuses a guest EFER.SVME of 0, section 15.5.1), SYSCFG (C001_0010h),
 *   HWCR (C001_0015h), VM_CR (C001_0114h), VM_HSAVE_PA (C001_0117h) and
 *   SVM_KEY (C001_0118h). The last five are not part of the state VMRUN
 *   switches, so a guest write would change them for the host.
 *   SYSCFG.MemEncryptionModeEn and HostMultiKeyMemEncrModeEn stay writable
 *   until one of them is set (section 3.2.1); set after the gate, either
 *   one can make an address that lapisid_page_ledger_check_translation
 *   admitted an alias of a protected page, through the C-bit or an
 *   EncrKeyID field (sections 7.10.4 and 7.10.9). It also has writes to
 *   APIC_BASE (1Bh), whose EXTD bit and base field (sections 16.3.1 and
 *   16.9) decide where the guest's ICR is, and to the x2APIC ICR (830h),
 *   both for the INIT obligation above, and reads of EFER (SVME is 1 in
 *   every guest), VM_CR (R_INIT, which the runtime sets) and VM_HSAVE_PA
 *   (the host save area's address). The exit handler raises #GP(0)
 *   wherever the processor would, in the encoding for the guest's CR0.PE
 *   (LAPISID_SVM_EVENTINJ_GP0 or LAPISID_SVM_EVENTINJ_GP0_REAL_MODE), by
 *   checking the access against its own table before any host RDMSR or
 *   WRMSR, never by letting the host take #GP: any IRET clears the NMI
 *   mask (see NMI above). No handler exists yet, so every MSR exit stops
 *   activation.
 * - IOPM. The baseline intercepts IOIO_PROT (vector 3 9C440008h), the
 *   owner's decision of 2026-12-17 (docs/18 section 8.8, option A). Before
 *   the first VMRUN on any LP the map at iopm_pa holds the image
 *   lapisid_svm_iopm_initialize writes (every byte FFh) and passes
 *   lapisid_svm_iopm_check, and nothing writes it again. Every guest IN,
 *   OUT, INS and OUTS that passes the virtual-8086, IOPL and TSS-bitmap
 *   checks then exits, the PCI configuration ports CF8h..CFFh included;
 *   a multi-byte access exits if any of its bytes' bits is set, and every
 *   other exception is checked after the intercept, so the exit handler
 *   owns it (section 15.10.2). No IOIO handler exists yet, so every IOIO
 *   exit stops activation. A port a later map passes through needs its own
 *   audit per device class, device and firmware revision, after the
 *   handler's cost is measured. The decision also covers the other ways to
 *   the same registers: the ECAM window and the FCH ACPI MMIO page that
 *   aliases ports stay READ only, their writes going to the same port
 *   policy (docs/18 section 16.2, R9 and R10).
 * - Map memory. Both maps are written and checked at their physical
 *   addresses through WB mappings with the C-bit clear, and no device
 *   writes them by DMA (permission_maps.h).
 * - TLB_CONTROL. lapisid_vmcb_check_control accepts every encoding the
 *   capability supports; choosing one is the runtime's job. It writes
 *   npt_change_tlb_control (03h with FlushByAsid, else 01h) before the
 *   first VMRUN on an ASID and after every NPT change that decreases a
 *   permission, clears a present bit or changes a translation; section
 *   15.16.1 allows only 011b or 001b there, never 07h. It writes 00h only
 *   after a VMRUN has consumed that flush. At launch,
 *   lapisid_vmcb_check_launch requires exactly npt_change_tlb_control in
 *   every LP's VMCB, and the launch probe's VMRUN consumes that first
 *   flush (launch_rendezvous.h). VMRUN flushes nothing when it loads
 *   another CR0, CR3, CR4 or EFER, so the runtime writes
 *   npt_change_tlb_control again before the VMRUN that continues with
 *   Windows' state, and before the VMRUN after every INIT it emulates (the
 *   APM disagrees on whether INIT flushes the TLB: Table 14-1 against
 *   section 5.5.3); it writes 00h only after that VMRUN has consumed the
 *   flush (docs/18 section 23).
 */

/*
 * Zeroes the whole VMCB page and writes the LapisID control baseline:
 * - Intercepts INIT, CPUID, INVD, INVLPGA, IOIO_PROT, MSR_PROT and
 *   SHUTDOWN (vector 3), and VMRUN plus every other SVM instruction
 *   (vector 4). VMRUN must be intercepted (section 15.5.1). An INIT that
 *   is not intercepted would be taken normally while R_INIT is clear,
 *   reinitializing the LP, or raised as #SX inside the guest while it is
 *   set (Table 15-12). INVD writes no modified line back (Vol. 3, INVD),
 *   so a guest INVD would discard data in caches it shares with the host,
 *   hypervisor pages included. VMLOAD, VMSAVE, STGI, CLGI and SKINIT run
 *   unvirtualized in a guest, so they stay intercepted too. IOIO_PROT and
 *   MSR_PROT make the IOPM and MSRPM decide each port and MSR (see the
 *   obligations above).
 * - Nothing else: no CR/DR/exception, interrupt, RDTSC, HLT or PAUSE
 *   intercepts, TSC_OFFSET 0, no clean bits, and no AVIC, SEV, LBR or
 *   VMSAVE virtualization.
 * - NP_ENABLE with N_CR3, IOPM/MSRPM base and guest ASID. TLB_CONTROL for
 *   the first VMRUN is the capability's flush: 03h (this guest) with
 *   FlushByAsid, else 01h, which Table 15-9 reserves for legacy hardware.
 *   VMRUN does not clear TLB_CONTROL; resetting it is the caller's job.
 * The capability must be one the SVM capability gate could produce
 * (UNSUPPORTED otherwise). The layout must be valid (INVALID_ARGUMENT
 * otherwise). The guest state-save area is left zero:
 * lapisid_svm_launch_probe_write writes the launch probe's image there
 * before the launch check, and after the probe's #VMEXIT it holds the
 * probe's saved state until the runtime loads Windows' state
 * (launch_rendezvous.h). Both inputs are read before the page is written,
 * so either may lie
 * inside *vmcb. On failure *vmcb is unchanged.
 * Nothing here executes VMRUN or touches EFER, VM_HSAVE_PA or the TLB.
 */
lapisid_status lapisid_vmcb_initialize_control(
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, lapisid_vmcb *vmcb);

/*
 * Re-checks a VMCB control area before a VMRUN would be attempted. It
 * returns OK only if the area still matches what
 * lapisid_vmcb_initialize_control wrote for this capability and layout:
 * - The intercept vectors, IOPM/MSRPM base, ASID, NP_ENABLE and N_CR3 are
 *   exactly as written, so a pointer moved to another valid page is caught.
 * - Only these fields may differ:
 *   - TLB_CONTROL may be 00h, 01h, or 03h/07h with FlushByAsid.
 *   - V_TPR bits 3:0 may change.
 *   - The guest interrupt state in 068h bits 1:0 (INTERRUPT_SHADOW and
 *     GUEST_INTERRUPT_MASK); 068h bits 63:2 are SBZ.
 *   - The exit information 070h..08Fh (EXITCODE, EXITINFO1/2,
 *     EXITINTINFO) and 0C8h..0DFh (nRIP, fetched bytes), which the
 *     processor writes.
 *   - The host-reserved area 3E0h..3FFh may change.
 * - EVENTINJ is zero or one of the injections an emulated RDMSR or WRMSR
 *   may need (docs/18 section 8.6): LAPISID_SVM_EVENTINJ_DB, or #GP(0) in
 *   the encoding for the guest's mode, LAPISID_SVM_EVENTINJ_GP0 while the
 *   state-save CR0.PE is 1 and LAPISID_SVM_EVENTINJ_GP0_REAL_MODE while it
 *   is 0. VMRUN loads that CR0 before it delivers the event (section
 *   15.20). With EV set in real mode section 15.20 defines no outcome, and
 *   with EV clear in protected mode the guest's #GP handler would find no
 *   error code. Any other value is refused, whatever its source: another
 *   vector, TYPE, EV, error code or reserved bit, an NMI or an external
 *   interrupt, an EXITINTINFO event the runtime would reinject included.
 *   A reflected #DB has the #DB encoding, so this check cannot tell it
 *   from the single-step trap.
 * Every other control byte must be zero. Of the state-save area only
 * CR0.PE is examined, and it decides only which #GP(0) encoding passes;
 * the MSRPM and IOPM contents are not examined (permission_maps.h). The
 * encoding is checked, not whether the runtime chose the right
 * TLB_CONTROL, interrupt shadow or injection for this entry: an injected
 * #GP(0) needs RIP still at the instruction and an injected #DB the
 * matching DR6 and RFLAGS, state-save fields this check does not
 * examine. Returns:
 * - AUDIT_REQUIRED on any mismatch.
 * - UNSUPPORTED for a capability the gate could not produce.
 * - INVALID_ARGUMENT for NULL pointers or an invalid layout.
 */
lapisid_status lapisid_vmcb_check_control(
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, const lapisid_vmcb *vmcb);

/*
 * Binds a layout to LapisID's own protected pages before the first VMRUN on
 * LP logical_processor_index:
 * - every layout address is 4-KByte aligned (INVALID_ARGUMENT otherwise,
 *   before anything else is read);
 * - the whole ledger passes lapisid_page_ledger_audit, claim limits
 *   included;
 * - the builder passes its own audit and is bound to the ledger
 *   (lapisid_page_ledger_check_translation), which also keeps every
 *   mapped address below the ledger's width, so a C-bit alias cannot
 *   reach these pages either, as long as the ledger was initialized with
 *   the gate's effective width and SYSCFG keeps the encryption bits the
 *   gate captured (see the MSRPM obligation), and both are SVM;
 * - nCR3 is the builder's root table (tables[0]);
 * - the VMCB is that LP's one-page CONTROL_PAGE claim, the MSRPM the shared
 *   two-page MSR_PERMISSION_MAP claim and the IOPM the shared three-page
 *   IO_PERMISSION_MAP claim, each claim starting at the layout's address.
 * So the guest cannot reach, and no other LP or owner holds, a page the VMCB
 * points at. It does not read the MSRPM or IOPM contents
 * (permission_maps.h). Writes nothing. INVALID_ARGUMENT for a NULL
 * argument, an unaligned layout address, or an unusable ledger or
 * malformed builder; AUDIT_REQUIRED for any other mismatch.
 */
lapisid_status lapisid_vmcb_check_ownership(
    const lapisid_page_ledger *ledger,
    const lapisid_translation_builder *builder,
    const lapisid_vmcb_control_layout *layout,
    uint32_t logical_processor_index);

/*
 * The design B counterpart of lapisid_vmcb_check_ownership, which binds
 * the four-table P7b builder instead. Before the first VMRUN on LP
 * logical_processor_index:
 * - INVALID_ARGUMENT for a NULL argument; UNSUPPORTED for a capability the
 *   gate could not produce; INVALID_ARGUMENT for a layout that
 *   lapisid_vmcb_initialize_control would refuse for it;
 * - the space is still bound to capability and ledger
 *   (lapisid_npt_space_check_binding, whose status is returned
 *   otherwise): audited entry by entry, its pool exactly the ledger's
 *   table pages, its ranges the ledger's, the ledger's width the
 *   capability's effective width and its LP count the capability's, so
 *   the LP whose VMCB claim is checked below is one the gate checked;
 * - N_CR3 is the space's root, and the VMCB, MSRPM and IOPM are claimed
 *   as in lapisid_vmcb_check_ownership (AUDIT_REQUIRED otherwise).
 * Writes nothing. Each LP runs it for its own layout before it reports
 * to the launch rendezvous; lapisid_vmcb_check_launch then checks every LP
 * together before any LP is released to its first VMRUN.
 */
lapisid_status lapisid_vmcb_check_npt_ownership(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_vmcb_control_layout *layout,
    uint32_t logical_processor_index);

/*
 * What the platform layer read before the launch, from which
 * lapisid_vmcb_check_launch recomputes the gate's capability, matches the
 * firmware's LP lists, builds the memory type map and the memory zones and
 * classifies the memory map itself, instead of trusting results computed
 * earlier. Entry i of both capture arrays is LP i, captured on the
 * firmware's ProcessorNumber i (firmware_lp_match.h), and each holds the
 * group's LP count of entries. The profile is the authenticated reference
 * profile (v2) the gate was run with; nothing here checks its MAC. The
 * descriptors are the UEFI memory map, sorted by address, and the device
 * cuts the ranges the platform layer derived, both as npt_sources.h takes
 * them; device_cuts may be NULL only with device_cut_count 0. acpi is the
 * snapshot of the firmware's ACPI tables (acpi_tables.h), and
 * madt_processors is what lapisid_madt_parse gives for the MADT copy in it.
 * platform_record is the owner-signed platform record (platform_record.h),
 * which the platform layer (not built yet; docs/18 section 24.6) must
 * decode only after authenticating it; nothing here checks that. smbios is
 * the platform layer's copy of the firmware's SMBIOS 32-bit entry point and
 * of the structure table it names (firmware_identity.h; docs/18 section
 * 27.6). 96 bytes, no padding.
 */
typedef struct {
    const lapisid_cpuid_reference_profile *profile;
    const lapisid_svm_lp_capture *svm_captures;    /* the SVM gate's */
    const lapisid_mtrr_lp_capture *mtrr_captures;  /* mtrr_map.h */
    const lapisid_firmware_processor *processors;  /* MP services */
    const lapisid_madt_processor *madt_processors; /* types 0 and 9, in order */
    const lapisid_memory_descriptor *descriptors;  /* GetMemoryMap's */
    const lapisid_npt_device_cut *device_cuts;
    const lapisid_acpi_snapshot *acpi;             /* acpi_tables.h */
    const lapisid_platform_record *platform_record; /* platform_record.h */
    const lapisid_smbios_snapshot *smbios;         /* firmware_identity.h */
    uint32_t processor_count;
    uint32_t madt_processor_count;
    uint32_t descriptor_count;
    uint32_t device_cut_count;
} lapisid_svm_launch_evidence;

/*
 * The design B launch decision (docs/18 section 9.4, step 3). The BSP runs
 * it once, after every LP has run lapisid_vmcb_initialize_control,
 * lapisid_vmcb_check_control and lapisid_vmcb_check_npt_ownership for its
 * own layout and has been marked PREPARED in group with layouts[i].vmcb_pa
 * as its control page, and before any LP executes VMRUN. vmcbs[i] is LP
 * i's VMCB as the BSP reads it, that is the page at layouts[i].vmcb_pa
 * (VA = PA). host_pat is the PAT MSR (277h) value the launcher loads on
 * every LP before its first VMRUN and keeps while any LP may run the
 * guest; the nested walk takes its PAT indexes from it (npt_regions.h).
 * It returns OK only if, in this order:
 * 1. group is not NULL (INVALID_ARGUMENT, and then nothing is written);
 * 2. no other argument, no pointer in *evidence but device_cuts, neither
 *    array pointer of *evidence->acpi and not evidence->smbios->table is
 *    NULL, device_cuts is NULL only with device_cut_count 0, and
 *    logical_processor_count is the group's LP count,
 *    1..LAPISID_LP_MAX_COUNT (INVALID_ARGUMENT). Beyond that, the counts in
 *    *evidence, *evidence->acpi and *evidence->platform_record and the rest
 *    of *evidence->smbios are judged by the check that reads them (the
 *    record's and the SMBIOS snapshot's in step 8);
 * 3. the capability is one the gate could produce (UNSUPPORTED);
 * 4. the group is an SVM group still PREPARING, with states and a policy,
 *    whose translation root is the space's root (AUDIT_REQUIRED);
 * 5. every LP, in index order, was marked PREPARED (NOT_INITIALIZED for an
 *    LP that never reported, AUDIT_REQUIRED for any other phase, such as
 *    an LP marked active before the rendezvous) and its record holds its
 *    own index, SVM, the group's policy and root, and layouts[i].vmcb_pa
 *    as its control page (AUDIT_REQUIRED); then the group counts every LP
 *    as prepared and none as active (AUDIT_REQUIRED);
 * 6. the space is still bound to capability and ledger
 *    (lapisid_npt_space_check_binding, whose status is returned), checked
 *    once for the whole group, which also holds the ledger's LP count to
 *    the capability's, and the ledger serves exactly the group's LPs
 *    (AUDIT_REQUIRED), so the group launches exactly the LPs the gate
 *    checked;
 * 7. the gate, run again on the evidence's profile and SVM captures
 *    (lapisid_svm_capability_evaluate), passes, and the capability it
 *    gives equals *capability in every field (AUDIT_REQUIRED). So every
 *    LP was prepared with the gate's capability for these captures;
 * 8. the SMBIOS snapshot is one checksummed 32-bit entry point and the
 *    structure table it names, whose one type 0 structure's Vendor, BIOS
 *    Version and BIOS Release Date give the platform record's
 *    firmware_sha256 (lapisid_firmware_identity_check: INVALID_ARGUMENT for
 *    a nonzero reserved byte, AUDIT_REQUIRED otherwise), and the profile's
 *    firmware_sha256 is the record's (AUDIT_REQUIRED), so the record and
 *    the CPU reference were both signed for this firmware; the ACPI
 *    snapshot is one RSDP- and XSDT-rooted set of checksummed tables with
 *    one MADT (lapisid_acpi_snapshot_check), its XSDT names exactly the
 *    platform record's Signatures, in order
 *    (lapisid_platform_record_check_xsdt: INVALID_ARGUMENT for a record
 *    that is malformed, AUDIT_REQUIRED for a difference), the evidence's
 *    MADT processors are exactly that MADT's processor structures
 *    (lapisid_madt_check), and the same captures match both firmware LP
 *    lists (lapisid_svm_firmware_lp_match, GATE4-01 (a)). The firmware
 *    identity comes first: it needs no other evidence, and the rest of the
 *    record and the profile describe that firmware, so no refusal in this
 *    step hides a firmware that is not the record's. A digest that differs
 *    is reported before every later refusal of this step, the
 *    INVALID_ARGUMENT of snapshot counts, NULL table bytes, reserved
 *    fields, MADT and firmware-list counts and a malformed record included
 *    (docs/18 section 27). The ACPI checks come next, so the match judges a
 *    list bound to the snapshot's bytes (docs/18 section 21). The record's
 *    XSDT check comes right after the snapshot check, so that no refusal of
 *    a configuration by the MADT check or the firmware match hides evidence
 *    that contradicts the signed record (docs/18 section 24);
 * 9. the memory type map built here from the capability, the same SVM
 *    captures (SYSCFG) and the evidence's MTRR captures
 *    (lapisid_mtrr_map_build) exists, and then so do the DRAM and MMIO
 *    zones built from the same captures (lapisid_memory_zones_build). In
 *    steps 7 to 9 the status of the function named is returned, recorded
 *    against the LP its report names, and against LAPISID_LP_INDEX_UNKNOWN
 *    for the firmware identity, the profile's digest and the three ACPI
 *    checks of step 8, which judge the platform;
 * 10. the space's regions pass lapisid_npt_regions_check for capability,
 *    that map and host_pat (whose status is returned): PA0 of host_pat is
 *    WB and a WC piece has a WC PA field, and no region holds a byte of the
 *    local APIC page, spans two MTRR types, or has another PAT index than
 *    the one that keeps the guest's memory types. So the tables every LP
 *    publishes are the ones checked against the platform's memory types
 *    and the PAT the LPs will hold. Then they pass lapisid_npt_sources_check
 *    for capability, those zones, that map, the ledger and the evidence's
 *    memory map and device cuts (whose status is returned): the regions
 *    hold exactly the bytes that classification makes present, each with
 *    its class's permissions (docs/18 section 19). So the guest reaches no
 *    ledger page, device cut, UnusableMemory descriptor, interrupt range,
 *    local APIC page or TIS page, and nothing else the classification
 *    leaves out, such as the MMIO zone from 4 GBytes up. The device cuts
 *    are taken as given. Last, the snapshot names no TPM interface table
 *    ("TPM2", "TCPA") and no IOMMU description ("IVRS", "DMAR", "IORT",
 *    "RIMT", "IOVT", "VIOT"; UNSUPPORTED). LapisID has no TPM handler
 *    (owner decision E4) and no IOMMU stage yet, and passes neither through
 *    (docs/18 R13). The refusal keys on those Signatures only: a TPM or an
 *    IOMMU that only the ACPI namespace describes, or one under another
 *    Signature, is not seen here (acpi_tables.h). This refusal of a
 *    configuration comes after every integrity check of steps 8 to 10, so
 *    broken evidence is never reported as such a platform. It is not
 *    relaxed until C compares every part of the platform record that the
 *    rule (g) attestation covers: C compares the XSDT Signatures and the
 *    firmware identity (step 8; docs/18 sections 24 and 27), and not yet
 *    the non-RAM ranges, the PCI inventory with hot-plug ports and tunnel
 *    hosts, _CRS containment and the CPU binding (docs/18 section 24.9,
 *    Q18). It is no guard of rule (g)
 *    below: it reads the XSDT Signatures only, so where the XSDT names no
 *    TPM or IOMMU table it refuses nothing;
 * 11. that map records x2APIC mode (APIC_BASE.EXTD, the same on every LP;
 *    UNSUPPORTED otherwise). The INIT obligation above needs every guest
 *    ICR write to reach the runtime: in x2APIC mode that is one intercepted
 *    MSR (830h), while in xAPIC mode every access to the APIC page, every
 *    EOI included, would be a #VMEXIT(NPF), and the runtime has no xAPIC
 *    handler (docs/18 section 14.1, decision 2). Then rule (g) (docs/18
 *    section 16.3): the platform record's attestation covers no part that
 *    C does not compare (attested_parts within
 *    LAPISID_PLATFORM_RECORD_PARTS_C_COMPARED: the XSDT Signatures and the
 *    firmware identity of step 8), and it attests a native validation of
 *    x2APIC mode without an IOMMU description on exactly
 *    logical_processor_count LPs (x2apic_validated_lp_count); otherwise
 *    AUDIT_REQUIRED, recorded for no LP. So C itself refuses every
 *    attestation of format v1, whose decoder writes every part
 *    (platform_record.h), until C compares every part it covers: the
 *    non-RAM ranges, the PCI inventory with hot-plug ports and tunnel
 *    hosts, _CRS containment and the CPU binding are not compared yet
 *    (docs/18 sections 24.9 and 27, Q18). Outside C,
 *    tools/lapisid_platform_records.py likewise neither signs nor verifies
 *    a host-private record that carries one (docs/18 section 24, Q18 and
 *    Q21), and the platform layer must refuse synthetic and public-key
 *    records (platform_record.h). Step 10 refused
 *    every IOMMU description, so every configuration that gets here is
 *    x2APIC without one; a later relaxation of step 10 keeps this rule for
 *    every configuration without an IVRS (docs/18 section 16.7 step 7);
 * 12. for every LP i in index order: vmcbs[i] is no lower LP's pointer
 *    (INVALID_ARGUMENT); the VMCB passes lapisid_vmcb_check_control for
 *    layouts[i] (whose status is returned, INVALID_ARGUMENT for NULL);
 *    layouts[i] names the space's root as N_CR3, the VMCB's TLB_CONTROL is
 *    exactly the capability's first flush (npt_change_tlb_control), its
 *    EVENTINJ is zero (no guest instruction has run, so no emulation can
 *    have raised anything), and the VMCB, MSRPM and IOPM are claimed as
 *    lapisid_vmcb_check_npt_ownership requires (AUDIT_REQUIRED).
 * So every LP publishes the same N_CR3, the same MSRPM and IOPM (the ledger
 * admits one claim of each) and a first VMRUN that flushes this guest's
 * TLB entries and injects nothing, and no LP has run the guest yet.
 * On every failure with a non-NULL group the failure is recorded there
 * (lapisid_lp_group_fail) against the first failing LP, or
 * LAPISID_LP_INDEX_UNKNOWN when no single LP is at fault, so no LP can be
 * marked active any more and the caller rolls back every LP
 * (lapisid_lp_group_rollback). A group that already failed keeps its first
 * failure. Nothing else is written: the VMCBs, ledger, space, tables,
 * regions and evidence are only read. The map (2080 bytes), the zones (32
 * bytes) and the ACPI inventory (12 bytes) live in this function's frame.
 * Measured at -O1 for x86-64, that frame is 2416 bytes with GCC 13.2 and
 * 2392 with Clang 16 (also for the MSVC target), and the deepest call
 * chain below it, through lapisid_mtrr_map_build, brings the stack to 5896
 * bytes with GCC and 5912 with Clang; the chain through
 * lapisid_npt_sources_check reaches 3688 bytes with GCC and 3416 with
 * Clang (3432 for the MSVC target), the chain through
 * lapisid_firmware_identity_check, whose deepest frame is the SHA-256
 * compression, 3152 bytes with GCC and 3104 with Clang (also for the MSVC
 * target), and the chains through the three ACPI checks at most 2808
 * bytes, through lapisid_platform_record_check_xsdt with GCC (docs/18
 * sections 21.7, 22.4, 24 and 27). No frame reaches the 4 KiB at which
 * the MSVC target probes the stack (docs/18 section 20.5). After
 * OK the BSP releases every LP at once through the launch rendezvous
 * (launch_rendezvous.h, lapisid_svm_launch_release), each LP with host_pat
 * in its PAT MSR. Each LP checks its own entry and runs the launch probe,
 * a first VMRUN that consumes the flush and exits at its VMMCALL; only
 * when every LP's probe exit checks out does the BSP mark every LP active
 * (lapisid_svm_launch_commit), and any failure before that rolls back
 * every LP before Windows runs a guest instruction. The slots that carry
 * the reports into the group, the decision word and the checks of each
 * LP's entry and exit are launch_rendezvous.h's; the IPIs, the MSR writes,
 * the VMRUNs and the wait loop with its timeout are the runtime
 * launcher's, which does not exist yet (docs/18 section 23).
 */
lapisid_status lapisid_vmcb_check_launch(
    const lapisid_svm_capability *capability,
    const lapisid_page_ledger *ledger, const lapisid_npt_space *space,
    const lapisid_svm_launch_evidence *evidence, uint64_t host_pat,
    const lapisid_vmcb_control_layout *layouts,
    const lapisid_vmcb *const *vmcbs, uint32_t logical_processor_count,
    lapisid_lp_group *group);

#endif
