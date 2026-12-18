#ifndef LAPISID_SVM_LAUNCH_RENDEZVOUS_H
#define LAPISID_SVM_LAUNCH_RENDEZVOUS_H

#include "permission_maps.h"

/*
 * The design B launch rendezvous of every SVM LP (docs/18 section 23):
 * how the BSP and the LPs agree, over shared memory, on one launch decision
 * for all of them. Each LP prepares its own VMCB and reports it in its own
 * slot; the BSP checks every report, runs lapisid_vmcb_check_launch and
 * releases every LP at once; each LP checks its own entry, runs one probe
 * VMRUN and reports the exit; the BSP then commits every LP, or aborts and
 * every LP cleans up before the group is rolled back. Until P8 provides the
 * Windows continuation every launch is a dry run, which aborts after the
 * probe with BOOT_NOT_AVAILABLE and never commits.
 *
 * These functions only compute the protocol's checks and decisions over
 * memory the caller passes. They execute no IPI, MSR access, CLGI, STGI,
 * VMRUN, PAUSE or wait loop and allocate nothing; the runtime that does
 * (docs/18 section 23.3) does not exist yet, so nothing may execute VMRUN.
 *
 * Writers. Only the BSP writes the P7a group (lp_state.h) and the decision
 * word, and each LP writes only its own 64-byte slot and its own VMCB.
 * Only apply_prepared, release, commit and abort take the group; the LP
 * functions (probe_write, publish, lp_decision, check_entry, check_exit)
 * never touch it, and the BSP attributes what an LP reports through the
 * slot index. This module never writes into an ACTIVE group and, apart
 * from initialize, which the BSP calls once per boot before any AP runs,
 * never overwrites COMMIT; a failure after commit belongs to the P8
 * teardown.
 *
 * Decision word. initialize writes LAPISID_SVM_LAUNCH_WORD(epoch,
 * COLLECTING) last. release moves it to RELEASE only from COLLECTING,
 * commit to COMMIT only from RELEASE, and abort to ABORT from COLLECTING,
 * RELEASE or ABORT (idempotent), never over COMMIT or a word it does not
 * know. An LP acts only on the exact word of its epoch (lp_decision): any
 * other word means wait. An LP never times out; only the BSP has deadlines.
 * So no LP proceeds while another aborts, and an LP waiting for ABORT never
 * proceeds.
 *
 * Probe. The first VMRUN on every LP runs a separate minimal guest, not the
 * Windows context: 32-bit protected mode with paging off, CPL 0, IF clear,
 * IDTR limit 0, nothing injected, and at probe_rip the instruction VMMCALL
 * (0F 01 D9), which the baseline intercepts (#VMEXIT VMMCALL, 81h). An
 * intercept fires before the instruction commits (section 15.7), so the
 * saved RIP is probe_rip, and nRIP is probe_rip + 3 (section 15.7.1; the
 * gate requires NRIPS). An interrupt stays pending while IF is clear
 * (section 15.21.1), INIT is intercepted (#VMEXIT INIT, 63h), and an NMI
 * or an exception other than #MC finds no IDT entry, which escalates
 * through #GP and #DF to a triple fault, before anything is pushed, and so
 * to the intercepted #VMEXIT SHUTDOWN (7Fh). A machine check never reaches
 * the IDT: with the probe's CR4.MCE clear it is a shutdown event, so the
 * same SHUTDOWN exit (or #VMEXIT MC, 52h, where CPUID reports
 * HOST_MCE_OVERRIDE and the host's CR4.MCE is set; the lab CPU does not
 * report it), or a processor shutdown for an error that cannot be
 * contained (section 15.12.18): never the probe's exit. An SMI runs SMM
 * firmware and returns to the probe, as it would to the host; under
 * SMMLOCK it cannot be intercepted (section 15.13.3). So no guest
 * instruction but the VMMCALL runs before the decision, and any other
 * exit, or this one with other state, fails the launch. The state-save
 * image is written while preparing, before lapisid_vmcb_check_launch, and
 * the three probe bytes only by release, after the NPT proves that page
 * identity-mapped executable guest memory.
 *
 * Slots. Each LP's slot is a seqlock with a seal at both ends,
 * LAPISID_SVM_LAUNCH_SEAL(epoch, lp, kind). The writer stores the head
 * seal, the payload, then the tail seal; a reader loads the tail, the
 * payload, then the head, and a read whose seals differ is torn and counts
 * as unpublished. A kind only ever replaces a lower one, so no seal repeats
 * within an epoch. The payload must fit its kind (section 23.5): a failure
 * status is one of INVALID_ARGUMENT, UNSUPPORTED and AUDIT_REQUIRED, so in
 * the group NOT_INITIALIZED always means an LP that never reported and
 * BOOT_NOT_AVAILABLE the dry run. Every exit evidence the BSP judges is the
 * one the LP copied into its slot: the BSP never reads a VMCB field written
 * by another LP's #VMEXIT.
 *
 * Ordering. Shared words are accessed as volatile naturally aligned
 * fields, ordered by a compiler barrier, never by memcpy or a struct
 * copy. The protocol relies on x86-64 TSO (stores are seen in program
 * order, loads are not reordered with older loads), on single-copy
 * atomic aligned 8-byte accesses and on WB memory for the rendezvous, the
 * slots and the probe page.
 */

/* Seal of LP lp's slot with kind, and the decision word of epoch. */
#define LAPISID_SVM_LAUNCH_SEAL(epoch, lp, kind) \
    ((((uint64_t)(epoch)) << 32) | (((uint64_t)(lp)) << 8) | (uint64_t)(kind))
#define LAPISID_SVM_LAUNCH_WORD(epoch, code) \
    ((((uint64_t)(epoch)) << 32) | (uint64_t)(code))

/* Decision codes, pairwise at a Hamming distance of at least 4. */
#define LAPISID_SVM_LAUNCH_WORD_COLLECTING 0x3Cu
#define LAPISID_SVM_LAUNCH_WORD_RELEASE 0x5Au
#define LAPISID_SVM_LAUNCH_WORD_COMMIT 0xA5u
#define LAPISID_SVM_LAUNCH_WORD_ABORT 0xC3u

/* The probe's RIP: at least one page above 0, its three bytes on one page,
 * and nRIP, probe_rip + 3, at most FFFF_FFFFh, as the probe runs with
 * paging off and CS base 0. */
#define LAPISID_SVM_LAUNCH_PROBE_RIP_MIN UINT64_C(0x1000)
#define LAPISID_SVM_LAUNCH_PROBE_RIP_MAX UINT64_C(0xFFFFFFFC)
#define LAPISID_SVM_LAUNCH_PROBE_OFFSET_MAX UINT64_C(0xFFD)

/* EXITCODE of an intercepted VMMCALL (Appendix C), EXITINTINFO.V (bit 31,
 * section 15.7.2), and the bound below which a VMCB address in a slot
 * lies (the 52-bit physical address width of the architecture). */
#define LAPISID_SVM_EXIT_VMMCALL UINT64_C(0x81)
#define LAPISID_SVM_EXITINTINFO_VALID UINT64_C(0x80000000)
#define LAPISID_SVM_LAUNCH_PA_LIMIT (UINT64_C(1) << 52)

/* EFER.NXE (bit 11, section 3.1.7) and CR4.LA57 (bit 12, section 3.1.3):
 * the nested walk takes NXE from the host (section 15.25.8) and follows
 * the host's paging mode (sections 15.25.3, 15.25.4). */
#define LAPISID_EFER_NXE (UINT64_C(1) << 11)
#define LAPISID_CR4_LA57 (UINT64_C(1) << 12)

typedef enum {
    LAPISID_SVM_LAUNCH_KIND_EMPTY = 1,
    LAPISID_SVM_LAUNCH_KIND_PREPARED = 2,
    LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED = 3,
    LAPISID_SVM_LAUNCH_KIND_ENTERED = 4,
    LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED = 5,
    LAPISID_SVM_LAUNCH_KIND_CLEANED = 6,
    LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED = 7
} lapisid_svm_launch_kind;

typedef enum {
    LAPISID_SVM_LAUNCH_STAGE_PREPARE = 1,
    LAPISID_SVM_LAUNCH_STAGE_ENTRY = 2,
    LAPISID_SVM_LAUNCH_STAGE_CLEANED = 3
} lapisid_svm_launch_stage;

typedef enum {
    LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED = 1,
    LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK = 2,
    LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED = 3,
    LAPISID_SVM_LAUNCH_SLOT_MALFORMED = 4
} lapisid_svm_launch_slot_verdict;

typedef enum {
    LAPISID_SVM_LAUNCH_WAIT_CONTINUE = 1,
    LAPISID_SVM_LAUNCH_WAIT_COMPLETE = 2,
    LAPISID_SVM_LAUNCH_WAIT_EXPIRED = 3,
    LAPISID_SVM_LAUNCH_WAIT_FAILED = 4
} lapisid_svm_launch_wait_verdict;

typedef enum {
    LAPISID_SVM_LAUNCH_AT_RELEASE = 1,
    LAPISID_SVM_LAUNCH_AT_COMMIT = 2,
    LAPISID_SVM_LAUNCH_AT_ABORT = 3
} lapisid_svm_launch_point;

typedef enum {
    LAPISID_SVM_LAUNCH_ACT_WAIT = 1,
    LAPISID_SVM_LAUNCH_ACT_PROCEED = 2,
    LAPISID_SVM_LAUNCH_ACT_ABORT = 3
} lapisid_svm_launch_action;

/* The probe exit's evidence, copied from the LP's own VMCB: EXITCODE
 * (070h), EXITINTINFO (088h), the state-save RIP (578h) and nRIP (0C8h).
 * 32 bytes. */
typedef struct {
    uint64_t exit_code;
    uint64_t exit_int_info;
    uint64_t guest_rip;
    uint64_t next_rip;
} lapisid_svm_launch_exit;

/* One LP's report, written only by that LP. 64 bytes, 64-byte aligned. */
typedef struct LAPISID_LP_ALIGN_64 {
    uint64_t seal_head;
    uint32_t status;
    uint32_t reserved;
    uint64_t vmcb_pa;
    lapisid_svm_launch_exit exit;
    uint64_t seal_tail;
} lapisid_svm_launch_slot;

/* The shared state. slots is an array of logical_processor_count slots.
 * probe_code is the host's view (VA = PA) of the byte at guest physical
 * address probe_rip; host_pat is the PAT every LP holds from its entry on.
 * Only decision changes after initialize. 48 bytes. */
typedef struct {
    lapisid_svm_launch_slot *slots;
    uint64_t decision;
    uint8_t *probe_code;
    uint64_t probe_rip;
    uint64_t host_pat;
    uint32_t logical_processor_count;
    uint32_t epoch;
} lapisid_svm_launch_rendezvous;

/* One slot as classify read it: the payload, the kind (0 when the read was
 * torn or the seal malformed), the status, and a
 * lapisid_svm_launch_slot_verdict. reserved is 0. 56 bytes. */
typedef struct {
    lapisid_svm_launch_exit exit;
    uint64_t vmcb_pa;
    uint32_t kind;
    uint32_t status;
    uint32_t verdict;
    uint32_t reserved;
} lapisid_svm_launch_view;

/* One pass of wait: a lapisid_svm_launch_wait_verdict, the number of
 * PUBLISHED_OK slots, and the LP and status the BSP records on failure
 * (LAPISID_LP_INDEX_UNKNOWN and 0 otherwise). 16 bytes. */
typedef struct {
    uint32_t verdict;
    uint32_t published_ok;
    uint32_t failed_logical_processor;
    uint32_t failure;
} lapisid_svm_launch_progress;

/* What an LP read back on itself after its MSR writes and CLGI: EFER, CR4,
 * PAT (MSR 277h) and VM_HSAVE_PA (MSR C001_0117h). 32 bytes. */
typedef struct {
    uint64_t efer;
    uint64_t cr4;
    uint64_t pat;
    uint64_t vm_hsave_pa;
} lapisid_svm_launch_host_view;

/*
 * The BSP, once per boot, before it dispatches any AP. INVALID_ARGUMENT,
 * with nothing written, when, in this order: rv, slots or probe_code is
 * NULL; logical_processor_count is 0 or above LAPISID_LP_MAX_COUNT; epoch
 * is 0; slots is not 64-byte aligned; probe_rip is below
 * LAPISID_SVM_LAUNCH_PROBE_RIP_MIN or above LAPISID_SVM_LAUNCH_PROBE_RIP_MAX,
 * or its page offset above LAPISID_SVM_LAUNCH_PROBE_OFFSET_MAX; a byte of
 * host_pat is not a memory type (00h, 01h, 04h..07h); or two of the slot
 * array, *rv and the three probe bytes overlap. On OK it writes the fields
 * of *rv, then each slot's payload as zero and both seals as (epoch, i,
 * EMPTY), and last, after a barrier, the decision COLLECTING. It does not
 * write the probe bytes.
 */
lapisid_status lapisid_svm_launch_initialize(
    lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_slot *slots,
    uint32_t logical_processor_count, uint32_t epoch, uint8_t *probe_code,
    uint64_t probe_rip, uint64_t host_pat);

/*
 * LP i, for its own VMCB, after lapisid_vmcb_initialize_control,
 * lapisid_vmcb_check_control and lapisid_vmcb_check_npt_ownership, and
 * before it publishes PREPARED. Writes the probe's state-save image, VMCB
 * bytes 400h..FFFh, and nothing else (docs/18 section 23.5):
 * - CS selector 0008h, attributes C9Bh (32-bit code, present, DPL 0,
 *   execute/read, accessed, G and D set), limit FFFF_FFFFh, base 0;
 * - SS selector 0010h, attributes C93h (32-bit read/write data, accessed,
 *   G and B set), limit FFFF_FFFFh, base 0;
 * - EFER 1000h (SVME only), CR0 11h (PE and ET), CR3 and CR4 0, DR7 400h,
 *   DR6 FFFF_0FF0h, RFLAGS 2, RIP probe_rip, G_PAT 0007_0406_0007_0406h
 *   (the PAT reset value);
 * - every other byte 0: CPL, RSP, RAX, ES, DS, FS, GS, GDTR, LDTR, TR and
 *   IDTR, whose limit 0 turns any NMI or exception other than #MC into a
 *   triple fault.
 * INVALID_ARGUMENT when rv or vmcb is NULL, the rendezvous is invalid (its
 * fields fail initialize's checks other than the overlap rules, which only
 * initialize applies), or the VMCB page overlaps *rv, the slot
 * array or the probe bytes; AUDIT_REQUIRED when the decision is not
 * COLLECTING of its epoch. A refusal writes nothing.
 */
lapisid_status lapisid_svm_launch_probe_write(
    const lapisid_svm_launch_rendezvous *rv, lapisid_vmcb *vmcb);

/*
 * LP logical_processor_index, and only that LP, reports kind into its own
 * slot. In this order, INVALID_ARGUMENT when rv is NULL or invalid, the
 * index is at or above the LP count, or kind is not PREPARED..CLEANUP_FAILED;
 * when exit is NULL for ENTERED or ENTRY_FAILED, not NULL for any other
 * kind, or overlaps the slot array; or when status, vmcb_pa and *exit do not
 * fit kind:
 * - PREPARED: status OK, a valid vmcb_pa (nonzero, 4-KByte aligned, below
 *   LAPISID_SVM_LAUNCH_PA_LIMIT);
 * - PREPARE_FAILED, CLEANUP_FAILED: status INVALID_ARGUMENT, UNSUPPORTED or
 *   AUDIT_REQUIRED, vmcb_pa 0;
 * - ENTERED: status OK, a valid vmcb_pa, and the probe's exit: EXITCODE
 *   81h in all 64 bits, EXITINTINFO.V clear, RIP probe_rip and nRIP
 *   probe_rip + 3;
 * - ENTRY_FAILED: a failure status as above, a valid vmcb_pa, any exit;
 * - CLEANED: status OK, vmcb_pa 0.
 * Then AUDIT_REQUIRED when its own slot is torn, sealed for another epoch,
 * LP or kind, or holds a payload that does not fit its kind, or when kind
 * may not follow the slot's kind: PREPARED and PREPARE_FAILED only EMPTY,
 * ENTERED and ENTRY_FAILED only PREPARED, CLEANED and CLEANUP_FAILED any
 * kind but those two. A refusal writes nothing. On OK it stores the head
 * seal, the status, 0, vmcb_pa and the exit (zero for a NULL exit), then
 * the tail seal, with a barrier after the head and before the tail.
 */
lapisid_status lapisid_svm_launch_publish(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    lapisid_svm_launch_kind kind, lapisid_status status, uint64_t vmcb_pa,
    const lapisid_svm_launch_exit *exit);

/*
 * Reads slot logical_processor_index for stage into *view. INVALID_ARGUMENT,
 * with *view unchanged, when rv or view is NULL, the rendezvous is invalid,
 * the index is at or above the LP count, stage is not one of the three
 * stages, or *view overlaps *rv or the slot array. Otherwise OK with:
 * - a torn read: kind 0, a zero payload, UNPUBLISHED;
 * - a seal not of this epoch and LP, or of kind 0 or above 7: kind 0, the
 *   payload as read, MALFORMED;
 * - a payload that does not fit the kind (see publish): the kind, the
 *   payload, MALFORMED;
 * - otherwise the kind, the payload and the stage's verdict:
 *
 *   kind            PREPARE           ENTRY             CLEANED
 *   EMPTY           UNPUBLISHED       MALFORMED         UNPUBLISHED
 *   PREPARED        PUBLISHED_OK      UNPUBLISHED       UNPUBLISHED
 *   PREPARE_FAILED  PUBLISHED_FAILED  MALFORMED         UNPUBLISHED
 *   ENTERED         MALFORMED         PUBLISHED_OK      UNPUBLISHED
 *   ENTRY_FAILED    MALFORMED         PUBLISHED_FAILED  UNPUBLISHED
 *   CLEANED         MALFORMED         MALFORMED         PUBLISHED_OK
 *   CLEANUP_FAILED  MALFORMED         MALFORMED         PUBLISHED_FAILED
 *
 * Reads shared memory only.
 */
lapisid_status lapisid_svm_launch_classify(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    lapisid_svm_launch_stage stage, lapisid_svm_launch_view *view);

/*
 * One pass of the BSP's wait for stage, without blocking. INVALID_ARGUMENT,
 * with *progress unchanged, when rv or progress is NULL, the rendezvous is
 * invalid, stage is not a stage, or *progress overlaps *rv or the slot
 * array. Otherwise it classifies every slot in index order and returns OK
 * with the first verdict that applies:
 * - FAILED, if a slot is PUBLISHED_FAILED or MALFORMED: the lowest such
 *   index, with its status, AUDIT_REQUIRED for MALFORMED;
 * - COMPLETE, if every slot is PUBLISHED_OK;
 * - EXPIRED, if now >= deadline: the lowest unpublished index, with
 *   NOT_INITIALIZED;
 * - CONTINUE.
 * COMPLETE and CONTINUE name LAPISID_LP_INDEX_UNKNOWN and 0. published_ok
 * always counts the PUBLISHED_OK slots. now and deadline come from the
 * BSP's own clock (its TSC).
 */
lapisid_status lapisid_svm_launch_wait(
    const lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_stage stage,
    uint64_t now, uint64_t deadline, lapisid_svm_launch_progress *progress);

/*
 * What an LP waiting at point does on the decision word, read once:
 * PROCEED only for RELEASE of its epoch at AT_RELEASE and COMMIT at
 * AT_COMMIT; ABORT only for ABORT of its epoch, at every point; WAIT for
 * any other word, never PROCEED at AT_ABORT, and WAIT for a NULL or invalid
 * rendezvous or another point.
 */
lapisid_svm_launch_action lapisid_svm_launch_lp_decision(
    const lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_point point);

/*
 * The BSP, after wait(PREPARE) returned COMPLETE, marks every LP PREPARED
 * in group with the VMCB its slot reports, in index order. In this order:
 * INVALID_ARGUMENT for a NULL group and AUDIT_REQUIRED for an ACTIVE one,
 * both with nothing written; INVALID_ARGUMENT for a NULL or invalid rv;
 * AUDIT_REQUIRED when the decision is not COLLECTING, or the group is not
 * an SVM group of the rendezvous's LP count, with states and a policy,
 * still PREPARING, with no LP prepared or active. Then per LP i: an
 * UNPUBLISHED slot gives NOT_INITIALIZED, a PUBLISHED_FAILED one its
 * status, a MALFORMED one AUDIT_REQUIRED, and lapisid_lp_group_mark_prepared
 * its status (a VMCB that another LP or the translation root also uses).
 * Every refusal past the first two is recorded with lapisid_lp_group_fail
 * against LP i, or LAPISID_LP_INDEX_UNKNOWN before the per-LP pass, which
 * keeps an earlier failure; the LPs already marked stay PREPARED and are
 * rolled back like the others.
 */
lapisid_status lapisid_svm_launch_apply_prepared(
    const lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group);

/*
 * The BSP releases every LP to its probe VMRUN, immediately after
 * lapisid_vmcb_check_launch returned OK for rv->host_pat. In this order:
 * INVALID_ARGUMENT for a NULL group and AUDIT_REQUIRED for an ACTIVE one,
 * both with nothing written; INVALID_ARGUMENT for a NULL or invalid rv or a
 * NULL space, msrpm or iopm; AUDIT_REQUIRED when the decision is not
 * COLLECTING, or the group is not an SVM group of the LP count, with states
 * and a policy, still PREPARING, with every LP prepared and none active;
 * per LP i, the slot judged as in apply_prepared, then AUDIT_REQUIRED
 * unless record i is PREPARED with that slot's VMCB as its control page;
 * AUDIT_REQUIRED when the space's root is not the group's; the status of
 * lapisid_svm_msrpm_check and lapisid_svm_iopm_check; and the status of
 * lapisid_npt_space_lookup for an EXECUTE access to the probe's page, and
 * AUDIT_REQUIRED unless it maps that page to itself. Every refusal past the
 * first two is recorded as in apply_prepared. On OK it writes the probe
 * bytes 0F 01 D9 at probe_code, then, after a barrier, the decision
 * RELEASE. The VMCBs, maps and space are only read.
 */
lapisid_status lapisid_svm_launch_release(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group,
    const lapisid_npt_space *space, const lapisid_svm_msrpm *msrpm,
    const lapisid_svm_iopm *iopm);

/*
 * LP logical_processor_index, immediately before its probe VMRUN: after it
 * loaded host_pat into PAT, its own host save area into VM_HSAVE_PA, set
 * EFER.SVME and executed CLGI, and read EFER, CR4, PAT and VM_HSAVE_PA back
 * into *host. Reads only. In this order: INVALID_ARGUMENT for a NULL or
 * invalid rv, an index at or above the LP count, or a NULL capability,
 * layout, space, vmcb or host; AUDIT_REQUIRED when the decision is not
 * RELEASE, the LP's slot is not a stable PREPARED report or reports
 * another VMCB than layout->vmcb_pa, EFER.SVME or EFER.NXE is clear (the
 * nested walk takes NXE from the host, and the space's entries use NX),
 * CR4.LA57 is set (the space has four levels; the nested walk follows the
 * host's paging mode, section 15.25.3), PAT is not rv->host_pat, VM_HSAVE_PA
 * is 0 or not 4-KByte aligned, or the space's root is not layout's N_CR3;
 * AUDIT_REQUIRED when that space maps VM_HSAVE_PA for reading, so the guest
 * could reach the host save area, and the lookup's status when it is
 * INVALID_ARGUMENT; AUDIT_REQUIRED when VM_HSAVE_PA has a bit at or above
 * the space's effective physical address width (with SME that width is
 * below the reported one, and such an address may alias a mapped page),
 * or VMRUN's host-state write would land on LapisID's own pages: N_CR3, a
 * page of the space's pool (pool[0..pool_capacity), its tables and spare
 * pages), or the VMCB page, MSRPM or IOPM of layout (pages of other LPs
 * and the rest of the host wait for the HOST_STATE claim, docs/18 section
 * 23, OQ8);
 * the status of lapisid_vmcb_check_control;
 * AUDIT_REQUIRED when TLB_CONTROL is not the capability's
 * npt_change_tlb_control, EVENTINJ is not zero (check_control also admits
 * #GP(0) and #DB, which the probe must not receive), a byte of 068h..08Fh
 * or 0C8h..0DFh is not zero (no exit has been recorded yet), a byte of
 * 400h..FFFh is not the probe image, or the probe bytes are not 0F 01 D9.
 */
lapisid_status lapisid_svm_launch_check_entry(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, const lapisid_npt_space *space,
    const lapisid_vmcb *vmcb, const lapisid_svm_launch_host_view *host);

/*
 * The LP right after its probe VMRUN returned. INVALID_ARGUMENT, with
 * *exit unchanged, when rv is NULL or invalid, vmcb or exit is NULL, or
 * *exit overlaps the VMCB, *rv, the slot array or the probe bytes.
 * Otherwise it first copies EXITCODE, EXITINTINFO, RIP and nRIP into
 * *exit, so the evidence is there on every outcome, and returns
 * AUDIT_REQUIRED unless the exit is the probe's:
 * EXITCODE 81h in all 64 bits (so VMEXIT_INVALID, SHUTDOWN, INIT and NPF
 * fail), EXITINTINFO.V clear, RIP probe_rip and nRIP probe_rip + 3. The
 * VMCB is only read.
 */
lapisid_status lapisid_svm_launch_check_exit(
    const lapisid_svm_launch_rendezvous *rv, const lapisid_vmcb *vmcb,
    lapisid_svm_launch_exit *exit);

/*
 * The BSP, after wait(ENTRY) returned COMPLETE, commits every LP: no
 * caller exists before P8, which provides the continuation; until then the
 * runtime aborts instead. In this order: INVALID_ARGUMENT for a NULL group
 * and AUDIT_REQUIRED for an ACTIVE one, both with nothing written;
 * INVALID_ARGUMENT for a NULL or invalid rv; AUDIT_REQUIRED when the
 * decision is not RELEASE or the group fails release's group checks; per
 * LP i, in a first pass, the slot judged for the ENTRY stage as
 * apply_prepared judges it for PREPARE, then AUDIT_REQUIRED unless record i
 * is PREPARED with the slot's VMCB; then, in a second pass,
 * lapisid_lp_group_mark_active for every LP. Refusals are recorded as in
 * apply_prepared. On OK the group is ACTIVE and, after a barrier, the
 * decision is COMMIT.
 */
lapisid_status lapisid_svm_launch_commit(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group);

/*
 * The BSP, on any failure and for the dry run, records failure against
 * failed_logical_processor (or LAPISID_LP_INDEX_UNKNOWN) and sets the
 * decision to ABORT. All or nothing: every refusal writes nothing. In this
 * order: INVALID_ARGUMENT when rv or group is NULL, the rendezvous is
 * invalid, failure is not INVALID_ARGUMENT..BOOT_NOT_AVAILABLE, or the LP
 * is at or above the LP count and not LAPISID_LP_INDEX_UNKNOWN;
 * AUDIT_REQUIRED when the group is ACTIVE or the decision is COMMIT, when
 * the decision is not COLLECTING, RELEASE or ABORT of the epoch, or when
 * the group is not an SVM group of the LP count that is PREPARING,
 * ROLLBACK_REQUIRED or ROLLBACK_FAILED. Then lapisid_lp_group_fail, which
 * keeps an earlier failure, a barrier and the decision ABORT, which it may
 * already be. Calling it again is harmless.
 */
lapisid_status lapisid_svm_launch_abort(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group,
    uint32_t failed_logical_processor, lapisid_status failure);

/*
 * The lapisid_lp_cleanup_fn the BSP passes to lapisid_lp_group_rollback
 * with the rendezvous as context, after wait(CLEANED) returned COMPLETE: a
 * record is released only once its LP reported CLEANED. INVALID_ARGUMENT
 * for a NULL context or state, an invalid rendezvous or an index at or
 * above the LP count; AUDIT_REQUIRED when the record is not that LP's or
 * the decision is not ABORT; then the slot's verdict for the CLEANED
 * stage: OK for PUBLISHED_OK, NOT_INITIALIZED for UNPUBLISHED, the slot's
 * status for PUBLISHED_FAILED and AUDIT_REQUIRED for MALFORMED. Reads only.
 */
lapisid_status lapisid_svm_launch_cleanup_check(
    uint32_t logical_processor_index, const lapisid_lp_state *state,
    void *context);

#endif
