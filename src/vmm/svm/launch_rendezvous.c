#include "launch_rendezvous.h"

/* A compiler barrier: x86-64 keeps stores in program order and loads in
 * program order (TSO), so only the compiler must not move shared accesses
 * across it. */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define LAPISID_SVM_LAUNCH_BARRIER() _ReadWriteBarrier()
#else
#define LAPISID_SVM_LAUNCH_BARRIER() __asm__ __volatile__("" ::: "memory")
#endif

typedef char lapisid_svm_launch_slot_must_be_64_bytes[
    sizeof(lapisid_svm_launch_slot) == 64u ? 1 : -1];
typedef char lapisid_svm_launch_slot_must_be_64_aligned[
    _Alignof(lapisid_svm_launch_slot) == 64u ? 1 : -1];
typedef char lapisid_svm_launch_exit_must_be_32_bytes[
    sizeof(lapisid_svm_launch_exit) == 32u ? 1 : -1];

#define LAUNCH_PAGE_OFFSET UINT64_C(0xFFF)
#define LAUNCH_SLOT_BYTES UINT64_C(64)
#define LAUNCH_PROBE_BYTES UINT64_C(3)
#define LAUNCH_SEAL_LP_MASK UINT64_C(0xFFFFFF)
#define LAUNCH_SEAL_KIND_MASK UINT64_C(0xFF)
/* VMMCALL, 0F 01 D9 (Vol. 3, VMMCALL). */
#define LAUNCH_PROBE_BYTE0 0x0Fu
#define LAUNCH_PROBE_BYTE1 0x01u
#define LAUNCH_PROBE_BYTE2 0xD9u

/* Shared words, read and written as single volatile accesses. */
static uint64_t load64(const uint64_t *address)
{
    return *(const volatile uint64_t *)address;
}

static void store64(uint64_t *address, uint64_t value)
{
    *(volatile uint64_t *)address = value;
}

static uint32_t load32(const uint32_t *address)
{
    return *(const volatile uint32_t *)address;
}

static void store32(uint32_t *address, uint32_t value)
{
    *(volatile uint32_t *)address = value;
}

static uint8_t load8(const uint8_t *address)
{
    return *(const volatile uint8_t *)address;
}

static void store8(uint8_t *address, uint8_t value)
{
    *(volatile uint8_t *)address = value;
}

/* Overflow-free test for two non-empty byte ranges, sizes in bytes. */
static int bytes_overlap(const void *a, uint64_t a_size, const void *b,
                         uint64_t b_size)
{
    const uint64_t x = (uint64_t)(uintptr_t)a;
    const uint64_t y = (uint64_t)(uintptr_t)b;
    if (x >= y)
        return x - y < b_size;
    return y - x < a_size;
}

static int probe_rip_is_valid(uint64_t probe_rip)
{
    return probe_rip >= LAPISID_SVM_LAUNCH_PROBE_RIP_MIN &&
        probe_rip <= LAPISID_SVM_LAUNCH_PROBE_RIP_MAX &&
        (probe_rip & LAUNCH_PAGE_OFFSET) <= LAPISID_SVM_LAUNCH_PROBE_OFFSET_MAX;
}

/* Every byte a memory type: UC 0, WC 1, WT 4, WP 5, WB 6, UC- 7 (section
 * 7.8.1); 2, 3 and 8..FFh are reserved. */
static int pat_is_valid(uint64_t pat)
{
    uint32_t i;
    for (i = 0; i < 8u; ++i) {
        const uint64_t type = (pat >> (8u * i)) & UINT64_C(0xFF);
        if (type == 2u || type == 3u || type > 7u)
            return 0;
    }
    return 1;
}

/* A rendezvous initialize could have written. Overlaps are checked there
 * only. */
static int rendezvous_is_valid(const lapisid_svm_launch_rendezvous *rv)
{
    return rv->slots != (lapisid_svm_launch_slot *)0 &&
        (uintptr_t)rv->slots % LAUNCH_SLOT_BYTES == 0 &&
        rv->logical_processor_count != 0 &&
        rv->logical_processor_count <= LAPISID_LP_MAX_COUNT &&
        rv->epoch != 0 && rv->probe_code != (uint8_t *)0 &&
        probe_rip_is_valid(rv->probe_rip) && pat_is_valid(rv->host_pat);
}

static uint64_t slot_array_bytes(const lapisid_svm_launch_rendezvous *rv)
{
    return LAUNCH_SLOT_BYTES * rv->logical_processor_count;
}

static uint64_t decision_word(const lapisid_svm_launch_rendezvous *rv,
                              uint32_t code)
{
    return LAPISID_SVM_LAUNCH_WORD(rv->epoch, code);
}

static int stage_is_valid(uint32_t stage)
{
    return stage >= LAPISID_SVM_LAUNCH_STAGE_PREPARE &&
        stage <= LAPISID_SVM_LAUNCH_STAGE_CLEANED;
}

/* A seal of this epoch and LP with a kind 1..7; with lp below 4096, bits
 * 31:20 are zero. */
static int seal_is_well_formed(uint64_t seal, uint32_t epoch, uint32_t lp)
{
    const uint64_t kind = seal & LAUNCH_SEAL_KIND_MASK;
    return (seal >> 32) == epoch &&
        ((seal >> 8) & LAUNCH_SEAL_LP_MASK) == lp &&
        kind >= LAPISID_SVM_LAUNCH_KIND_EMPTY &&
        kind <= LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED;
}

/* The statuses an LP may report: anything else it maps to AUDIT_REQUIRED,
 * so NOT_INITIALIZED and BOOT_NOT_AVAILABLE keep their meaning. */
static int failure_is_reportable(uint32_t status)
{
    return status == LAPISID_STATUS_INVALID_ARGUMENT ||
        status == LAPISID_STATUS_UNSUPPORTED ||
        status == LAPISID_STATUS_AUDIT_REQUIRED;
}

static int vmcb_pa_is_valid(uint64_t vmcb_pa)
{
    return vmcb_pa != 0 && (vmcb_pa & LAUNCH_PAGE_OFFSET) == 0 &&
        vmcb_pa < LAPISID_SVM_LAUNCH_PA_LIMIT;
}

/* The exit of the probe's VMMCALL: intercepted before it executes, so RIP
 * is the instruction's and nRIP the next one's (section 15.7.1). */
static int exit_is_probe_exit(const lapisid_svm_launch_rendezvous *rv,
                              const lapisid_svm_launch_exit *exit)
{
    return exit->exit_code == LAPISID_SVM_EXIT_VMMCALL &&
        (exit->exit_int_info & LAPISID_SVM_EXITINTINFO_VALID) == 0 &&
        exit->guest_rip == rv->probe_rip &&
        exit->next_rip == rv->probe_rip + LAUNCH_PROBE_BYTES;
}

/* Whether a payload fits kind (docs/18 section 23.5). */
static int payload_fits(const lapisid_svm_launch_rendezvous *rv, uint32_t kind,
                        uint32_t status, uint32_t reserved, uint64_t vmcb_pa,
                        const lapisid_svm_launch_exit *exit)
{
    const int exit_zero = exit->exit_code == 0 && exit->exit_int_info == 0 &&
        exit->guest_rip == 0 && exit->next_rip == 0;
    if (reserved != 0)
        return 0;
    switch (kind) {
    case LAPISID_SVM_LAUNCH_KIND_EMPTY:
    case LAPISID_SVM_LAUNCH_KIND_CLEANED:
        return status == LAPISID_STATUS_OK && vmcb_pa == 0 && exit_zero;
    case LAPISID_SVM_LAUNCH_KIND_PREPARED:
        return status == LAPISID_STATUS_OK && vmcb_pa_is_valid(vmcb_pa) &&
            exit_zero;
    case LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED:
    case LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED:
        return failure_is_reportable(status) && vmcb_pa == 0 && exit_zero;
    case LAPISID_SVM_LAUNCH_KIND_ENTERED:
        return status == LAPISID_STATUS_OK && vmcb_pa_is_valid(vmcb_pa) &&
            exit_is_probe_exit(rv, exit);
    case LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED:
        return failure_is_reportable(status) && vmcb_pa_is_valid(vmcb_pa);
    default:
        return 0;
    }
}

/* Whether kind may replace a slot of kind previous. Kinds only grow, so
 * no seal repeats within an epoch. */
static int predecessor_allows(uint32_t previous, uint32_t kind)
{
    switch (kind) {
    case LAPISID_SVM_LAUNCH_KIND_PREPARED:
    case LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED:
        return previous == LAPISID_SVM_LAUNCH_KIND_EMPTY;
    case LAPISID_SVM_LAUNCH_KIND_ENTERED:
    case LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED:
        return previous == LAPISID_SVM_LAUNCH_KIND_PREPARED;
    default:
        return previous != LAPISID_SVM_LAUNCH_KIND_CLEANED &&
            previous != LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED;
    }
}

#define LAUNCH_U LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED
#define LAUNCH_OK LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK
#define LAUNCH_F LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED
#define LAUNCH_M LAPISID_SVM_LAUNCH_SLOT_MALFORMED

/* The verdict of a well-formed slot, [kind - 1][stage - 1]. */
static const uint8_t stage_verdicts[7][3] = {
    {LAUNCH_U, LAUNCH_M, LAUNCH_U},   /* EMPTY */
    {LAUNCH_OK, LAUNCH_U, LAUNCH_U},  /* PREPARED */
    {LAUNCH_F, LAUNCH_M, LAUNCH_U},   /* PREPARE_FAILED */
    {LAUNCH_M, LAUNCH_OK, LAUNCH_U},  /* ENTERED */
    {LAUNCH_M, LAUNCH_F, LAUNCH_U},   /* ENTRY_FAILED */
    {LAUNCH_M, LAUNCH_M, LAUNCH_OK},  /* CLEANED */
    {LAUNCH_M, LAUNCH_M, LAUNCH_F}    /* CLEANUP_FAILED */
};

typedef enum {
    SLOT_READ_TORN = 0,
    SLOT_READ_BAD_SEAL = 1,
    SLOT_READ_BAD_PAYLOAD = 2,
    SLOT_READ_GOOD = 3
} slot_read_result;

/* Reads slot lp into *view as the seqlock's reader: the tail seal, the
 * payload, then the head seal. A torn read leaves a zero payload and kind
 * 0, a malformed seal kind 0 with the payload as read. Sets view->reserved
 * to 0 and leaves view->verdict alone. */
static slot_read_result slot_read(const lapisid_svm_launch_rendezvous *rv,
                                  uint32_t lp, lapisid_svm_launch_view *view)
{
    const lapisid_svm_launch_slot *slot = &rv->slots[lp];
    uint64_t tail;
    uint64_t head;
    uint32_t reserved;
    tail = load64(&slot->seal_tail);
    LAPISID_SVM_LAUNCH_BARRIER();
    view->status = load32(&slot->status);
    reserved = load32(&slot->reserved);
    view->vmcb_pa = load64(&slot->vmcb_pa);
    view->exit.exit_code = load64(&slot->exit.exit_code);
    view->exit.exit_int_info = load64(&slot->exit.exit_int_info);
    view->exit.guest_rip = load64(&slot->exit.guest_rip);
    view->exit.next_rip = load64(&slot->exit.next_rip);
    LAPISID_SVM_LAUNCH_BARRIER();
    head = load64(&slot->seal_head);
    view->kind = 0;
    view->reserved = 0;
    if (head != tail) {
        view->status = 0;
        view->vmcb_pa = 0;
        view->exit.exit_code = 0;
        view->exit.exit_int_info = 0;
        view->exit.guest_rip = 0;
        view->exit.next_rip = 0;
        return SLOT_READ_TORN;
    }
    if (!seal_is_well_formed(head, rv->epoch, lp))
        return SLOT_READ_BAD_SEAL;
    view->kind = (uint32_t)(head & LAUNCH_SEAL_KIND_MASK);
    if (!payload_fits(rv, view->kind, view->status, reserved, view->vmcb_pa,
                      &view->exit))
        return SLOT_READ_BAD_PAYLOAD;
    return SLOT_READ_GOOD;
}

/* Reads slot lp into *view and returns its verdict for stage. */
static uint32_t slot_verdict(const lapisid_svm_launch_rendezvous *rv,
                             uint32_t lp, uint32_t stage,
                             lapisid_svm_launch_view *view)
{
    switch (slot_read(rv, lp, view)) {
    case SLOT_READ_TORN:
        return LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED;
    case SLOT_READ_GOOD:
        return stage_verdicts[view->kind - 1u][stage - 1u];
    default:
        return LAPISID_SVM_LAUNCH_SLOT_MALFORMED;
    }
}

/* The status the BSP takes from a verdict: OK for PUBLISHED_OK,
 * NOT_INITIALIZED for an LP that has not reported, the reported status for
 * PUBLISHED_FAILED and AUDIT_REQUIRED for a malformed slot. */
static lapisid_status verdict_status(uint32_t verdict, uint32_t status)
{
    switch (verdict) {
    case LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK:
        return LAPISID_STATUS_OK;
    case LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED:
        return LAPISID_STATUS_NOT_INITIALIZED;
    case LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED:
        return (lapisid_status)status;
    default:
        return LAPISID_STATUS_AUDIT_REQUIRED;
    }
}

/* Records a refusal in the group, which keeps an earlier first failure. */
static lapisid_status refuse(lapisid_lp_group *group, uint32_t lp,
                             lapisid_status status)
{
    (void)lapisid_lp_group_fail(group, lp, status);
    return status;
}

/* An SVM group for the rendezvous's LPs, with records and a policy, still
 * PREPARING, with prepared_count LPs prepared and none active. */
static int group_is_ready(const lapisid_svm_launch_rendezvous *rv,
                          const lapisid_lp_group *group,
                          uint32_t prepared_count)
{
    return group->backend == LAPISID_BACKEND_SVM &&
        group->logical_processor_count == rv->logical_processor_count &&
        group->states != (lapisid_lp_state *)0 &&
        group->immutable_policy != (const void *)0 &&
        group->phase == LAPISID_LP_GROUP_PREPARING &&
        group->prepared_count == prepared_count && group->active_count == 0;
}

/* The probe's state-save image (lapisid_svm_launch_probe_write) as fields
 * of the state-save area; RIP is the rendezvous's, every other byte 0. */
typedef struct {
    uint32_t offset;
    uint32_t size;
    uint64_t value;
} probe_field;

static const probe_field probe_fields[] = {
    {LAPISID_VMCB_SAVE_CS + 0u, 2u, UINT64_C(0x0008)},
    {LAPISID_VMCB_SAVE_CS + 2u, 2u, UINT64_C(0x0C9B)},
    {LAPISID_VMCB_SAVE_CS + 4u, 4u, UINT64_C(0xFFFFFFFF)},
    {LAPISID_VMCB_SAVE_SS + 0u, 2u, UINT64_C(0x0010)},
    {LAPISID_VMCB_SAVE_SS + 2u, 2u, UINT64_C(0x0C93)},
    {LAPISID_VMCB_SAVE_SS + 4u, 4u, UINT64_C(0xFFFFFFFF)},
    {LAPISID_VMCB_SAVE_EFER, 8u, UINT64_C(0x1000)},
    {LAPISID_VMCB_SAVE_CR0, 8u, UINT64_C(0x11)},
    {LAPISID_VMCB_SAVE_DR7, 8u, UINT64_C(0x400)},
    {LAPISID_VMCB_SAVE_DR6, 8u, UINT64_C(0xFFFF0FF0)},
    {LAPISID_VMCB_SAVE_RFLAGS, 8u, UINT64_C(0x2)},
    {LAPISID_VMCB_SAVE_G_PAT, 8u, UINT64_C(0x0007040600070406)}
};

#define LAUNCH_PROBE_FIELDS (sizeof(probe_fields) / sizeof(probe_fields[0]))

/* The image's byte at VMCB offset 400h..FFFh. */
static uint8_t probe_image_byte(uint64_t probe_rip, uint32_t offset)
{
    uint32_t i;
    for (i = 0; i < LAUNCH_PROBE_FIELDS; ++i) {
        const probe_field *field = &probe_fields[i];
        if (offset >= field->offset && offset - field->offset < field->size)
            return (uint8_t)(field->value >> (8u * (offset - field->offset)));
    }
    if (offset >= LAPISID_VMCB_SAVE_RIP && offset - LAPISID_VMCB_SAVE_RIP < 8u)
        return (uint8_t)(probe_rip >> (8u * (offset - LAPISID_VMCB_SAVE_RIP)));
    return 0;
}

static uint64_t vmcb_le64(const lapisid_vmcb *vmcb, uint32_t offset)
{
    uint64_t value = 0;
    uint32_t i;
    for (i = 0; i < 8u; ++i)
        value |= (uint64_t)vmcb->bytes[offset + i] << (8u * i);
    return value;
}

lapisid_status lapisid_svm_launch_initialize(
    lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_slot *slots,
    uint32_t logical_processor_count, uint32_t epoch, uint8_t *probe_code,
    uint64_t probe_rip, uint64_t host_pat)
{
    uint64_t slot_bytes;
    uint32_t i;
    if (rv == (lapisid_svm_launch_rendezvous *)0 ||
        slots == (lapisid_svm_launch_slot *)0 || probe_code == (uint8_t *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (logical_processor_count == 0 ||
        logical_processor_count > LAPISID_LP_MAX_COUNT)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (epoch == 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if ((uintptr_t)slots % LAUNCH_SLOT_BYTES != 0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!probe_rip_is_valid(probe_rip))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!pat_is_valid(host_pat))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    slot_bytes = LAUNCH_SLOT_BYTES * logical_processor_count;
    if (bytes_overlap(slots, slot_bytes, rv, sizeof(*rv)) ||
        bytes_overlap(slots, slot_bytes, probe_code, LAUNCH_PROBE_BYTES) ||
        bytes_overlap(rv, sizeof(*rv), probe_code, LAUNCH_PROBE_BYTES))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    rv->slots = slots;
    rv->probe_code = probe_code;
    rv->probe_rip = probe_rip;
    rv->host_pat = host_pat;
    rv->logical_processor_count = logical_processor_count;
    rv->epoch = epoch;
    for (i = 0; i < logical_processor_count; ++i) {
        lapisid_svm_launch_slot *slot = &slots[i];
        const uint64_t seal = LAPISID_SVM_LAUNCH_SEAL(
            epoch, i, LAPISID_SVM_LAUNCH_KIND_EMPTY);
        store32(&slot->status, 0);
        store32(&slot->reserved, 0);
        store64(&slot->vmcb_pa, 0);
        store64(&slot->exit.exit_code, 0);
        store64(&slot->exit.exit_int_info, 0);
        store64(&slot->exit.guest_rip, 0);
        store64(&slot->exit.next_rip, 0);
        store64(&slot->seal_head, seal);
        store64(&slot->seal_tail, seal);
    }
    LAPISID_SVM_LAUNCH_BARRIER();
    store64(&rv->decision, LAPISID_SVM_LAUNCH_WORD(
        epoch, LAPISID_SVM_LAUNCH_WORD_COLLECTING));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_probe_write(
    const lapisid_svm_launch_rendezvous *rv, lapisid_vmcb *vmcb)
{
    uint32_t offset;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        vmcb == (lapisid_vmcb *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!rendezvous_is_valid(rv))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (bytes_overlap(vmcb, sizeof(*vmcb), rv, sizeof(*rv)) ||
        bytes_overlap(vmcb, sizeof(*vmcb), rv->slots, slot_array_bytes(rv)) ||
        bytes_overlap(vmcb, sizeof(*vmcb), rv->probe_code, LAUNCH_PROBE_BYTES))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COLLECTING))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (offset = LAPISID_VMCB_STATE_SAVE; offset < LAPISID_VMCB_SIZE; ++offset)
        vmcb->bytes[offset] = probe_image_byte(rv->probe_rip, offset);
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_publish(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    lapisid_svm_launch_kind kind, lapisid_status status, uint64_t vmcb_pa,
    const lapisid_svm_launch_exit *evidence)
{
    static const lapisid_svm_launch_exit no_exit = {0, 0, 0, 0};
    const lapisid_svm_launch_exit *payload_exit = evidence;
    const uint32_t new_kind = (uint32_t)kind;
    lapisid_svm_launch_view own;
    lapisid_svm_launch_slot *slot;
    uint64_t seal;
    /* A kind above CLEANUP_FAILED fits no payload (payload_fits). */
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv) ||
        logical_processor_index >= rv->logical_processor_count ||
        new_kind < LAPISID_SVM_LAUNCH_KIND_PREPARED)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (new_kind == LAPISID_SVM_LAUNCH_KIND_ENTERED ||
        new_kind == LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED) {
        if (evidence == (const lapisid_svm_launch_exit *)0)
            return LAPISID_STATUS_INVALID_ARGUMENT;
    } else if (evidence != (const lapisid_svm_launch_exit *)0) {
        return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    if (evidence != (const lapisid_svm_launch_exit *)0 &&
        bytes_overlap(evidence, sizeof(*evidence), rv->slots,
                      slot_array_bytes(rv)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (evidence == (const lapisid_svm_launch_exit *)0)
        payload_exit = &no_exit;
    if (!payload_fits(rv, new_kind, (uint32_t)status, 0, vmcb_pa,
                      payload_exit))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (slot_read(rv, logical_processor_index, &own) != SLOT_READ_GOOD ||
        !predecessor_allows(own.kind, new_kind))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    slot = &rv->slots[logical_processor_index];
    seal = LAPISID_SVM_LAUNCH_SEAL(rv->epoch, logical_processor_index,
                                   new_kind);
    store64(&slot->seal_head, seal);
    LAPISID_SVM_LAUNCH_BARRIER();
    store32(&slot->status, (uint32_t)status);
    store32(&slot->reserved, 0);
    store64(&slot->vmcb_pa, vmcb_pa);
    store64(&slot->exit.exit_code, payload_exit->exit_code);
    store64(&slot->exit.exit_int_info, payload_exit->exit_int_info);
    store64(&slot->exit.guest_rip, payload_exit->guest_rip);
    store64(&slot->exit.next_rip, payload_exit->next_rip);
    LAPISID_SVM_LAUNCH_BARRIER();
    store64(&slot->seal_tail, seal);
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_classify(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    lapisid_svm_launch_stage stage, lapisid_svm_launch_view *view)
{
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        view == (lapisid_svm_launch_view *)0 || !rendezvous_is_valid(rv) ||
        logical_processor_index >= rv->logical_processor_count ||
        !stage_is_valid((uint32_t)stage) ||
        bytes_overlap(view, sizeof(*view), rv, sizeof(*rv)) ||
        bytes_overlap(view, sizeof(*view), rv->slots, slot_array_bytes(rv)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    view->verdict = slot_verdict(rv, logical_processor_index,
                                 (uint32_t)stage, view);
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_wait(
    const lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_stage stage,
    uint64_t now, uint64_t deadline, lapisid_svm_launch_progress *progress)
{
    lapisid_svm_launch_view view;
    uint32_t failed = LAPISID_LP_INDEX_UNKNOWN;
    uint32_t failure = 0;
    uint32_t silent = LAPISID_LP_INDEX_UNKNOWN;
    uint32_t published_ok = 0;
    uint32_t i;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        progress == (lapisid_svm_launch_progress *)0 ||
        !rendezvous_is_valid(rv) || !stage_is_valid((uint32_t)stage) ||
        bytes_overlap(progress, sizeof(*progress), rv, sizeof(*rv)) ||
        bytes_overlap(progress, sizeof(*progress), rv->slots,
                      slot_array_bytes(rv)))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (i = 0; i < rv->logical_processor_count; ++i) {
        const uint32_t verdict = slot_verdict(rv, i, (uint32_t)stage, &view);
        if (verdict == LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK) {
            ++published_ok;
        } else if (verdict == LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED) {
            if (silent == LAPISID_LP_INDEX_UNKNOWN)
                silent = i;
        } else if (failed == LAPISID_LP_INDEX_UNKNOWN) {
            failed = i;
            failure = (uint32_t)verdict_status(verdict, view.status);
        }
    }
    if (failed != LAPISID_LP_INDEX_UNKNOWN) {
        progress->verdict = LAPISID_SVM_LAUNCH_WAIT_FAILED;
        progress->failed_logical_processor = failed;
        progress->failure = failure;
    } else if (published_ok == rv->logical_processor_count) {
        progress->verdict = LAPISID_SVM_LAUNCH_WAIT_COMPLETE;
        progress->failed_logical_processor = LAPISID_LP_INDEX_UNKNOWN;
        progress->failure = LAPISID_STATUS_OK;
    } else if (now >= deadline) {
        progress->verdict = LAPISID_SVM_LAUNCH_WAIT_EXPIRED;
        progress->failed_logical_processor = silent;
        progress->failure = LAPISID_STATUS_NOT_INITIALIZED;
    } else {
        progress->verdict = LAPISID_SVM_LAUNCH_WAIT_CONTINUE;
        progress->failed_logical_processor = LAPISID_LP_INDEX_UNKNOWN;
        progress->failure = LAPISID_STATUS_OK;
    }
    progress->published_ok = published_ok;
    return LAPISID_STATUS_OK;
}

lapisid_svm_launch_action lapisid_svm_launch_lp_decision(
    const lapisid_svm_launch_rendezvous *rv, lapisid_svm_launch_point point)
{
    const uint32_t at = (uint32_t)point;
    uint64_t word;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv) || at < LAPISID_SVM_LAUNCH_AT_RELEASE ||
        at > LAPISID_SVM_LAUNCH_AT_ABORT)
        return LAPISID_SVM_LAUNCH_ACT_WAIT;
    word = load64(&rv->decision);
    if (word == decision_word(rv, LAPISID_SVM_LAUNCH_WORD_ABORT))
        return LAPISID_SVM_LAUNCH_ACT_ABORT;
    if (at == LAPISID_SVM_LAUNCH_AT_RELEASE &&
        word == decision_word(rv, LAPISID_SVM_LAUNCH_WORD_RELEASE))
        return LAPISID_SVM_LAUNCH_ACT_PROCEED;
    if (at == LAPISID_SVM_LAUNCH_AT_COMMIT &&
        word == decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COMMIT))
        return LAPISID_SVM_LAUNCH_ACT_PROCEED;
    return LAPISID_SVM_LAUNCH_ACT_WAIT;
}

lapisid_status lapisid_svm_launch_apply_prepared(
    const lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group)
{
    lapisid_svm_launch_view view;
    uint32_t i;
    if (group == (lapisid_lp_group *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->phase == LAPISID_LP_GROUP_ACTIVE)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv))
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COLLECTING) ||
        !group_is_ready(rv, group, 0))
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    for (i = 0; i < rv->logical_processor_count; ++i) {
        const uint32_t verdict = slot_verdict(
            rv, i, LAPISID_SVM_LAUNCH_STAGE_PREPARE, &view);
        lapisid_status status = verdict_status(verdict, view.status);
        if (status != LAPISID_STATUS_OK)
            return refuse(group, i, status);
        status = lapisid_lp_group_mark_prepared(group, i, view.vmcb_pa);
        if (status != LAPISID_STATUS_OK)
            return refuse(group, i, status);
    }
    return LAPISID_STATUS_OK;
}

/* Every LP's slot reports stage's PUBLISHED_OK and record i is PREPARED
 * with that slot's VMCB: OK, or the refusal recorded against the first LP
 * that fails. */
static lapisid_status records_match_slots(
    const lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group,
    uint32_t stage)
{
    lapisid_svm_launch_view view;
    uint32_t i;
    for (i = 0; i < rv->logical_processor_count; ++i) {
        const uint32_t verdict = slot_verdict(rv, i, stage, &view);
        const lapisid_status status = verdict_status(verdict, view.status);
        const lapisid_lp_state *state = &group->states[i];
        if (status != LAPISID_STATUS_OK)
            return refuse(group, i, status);
        if (state->phase != LAPISID_LP_PREPARED ||
            state->control_page_pa != view.vmcb_pa)
            return refuse(group, i, LAPISID_STATUS_AUDIT_REQUIRED);
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_release(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group,
    const lapisid_npt_space *space, const lapisid_svm_msrpm *msrpm,
    const lapisid_svm_iopm *iopm)
{
    lapisid_status status;
    uint64_t probe_page;
    uint64_t mapped = 0;
    if (group == (lapisid_lp_group *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->phase == LAPISID_LP_GROUP_ACTIVE)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (rv == (lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv) || space == (const lapisid_npt_space *)0 ||
        msrpm == (const lapisid_svm_msrpm *)0 ||
        iopm == (const lapisid_svm_iopm *)0)
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COLLECTING) ||
        !group_is_ready(rv, group, rv->logical_processor_count))
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    status = records_match_slots(rv, group, LAPISID_SVM_LAUNCH_STAGE_PREPARE);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (space->root_pa != group->translation_root_pa)
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    status = lapisid_svm_msrpm_check(msrpm);
    if (status == LAPISID_STATUS_OK)
        status = lapisid_svm_iopm_check(iopm);
    if (status != LAPISID_STATUS_OK)
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN, status);
    probe_page = rv->probe_rip & ~LAUNCH_PAGE_OFFSET;
    status = lapisid_npt_space_lookup(space, probe_page,
                                      LAPISID_MEMORY_EXECUTE, &mapped);
    if (status != LAPISID_STATUS_OK)
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN, status);
    if (mapped != probe_page)
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    store8(&rv->probe_code[0], LAUNCH_PROBE_BYTE0);
    store8(&rv->probe_code[1], LAUNCH_PROBE_BYTE1);
    store8(&rv->probe_code[2], LAUNCH_PROBE_BYTE2);
    LAPISID_SVM_LAUNCH_BARRIER();
    store64(&rv->decision, decision_word(rv, LAPISID_SVM_LAUNCH_WORD_RELEASE));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_check_entry(
    const lapisid_svm_launch_rendezvous *rv, uint32_t logical_processor_index,
    const lapisid_svm_capability *capability,
    const lapisid_vmcb_control_layout *layout, const lapisid_npt_space *space,
    const lapisid_vmcb *vmcb, const lapisid_svm_launch_host_view *host)
{
    lapisid_svm_launch_view view;
    lapisid_status status;
    uint64_t mapped = 0;
    uint32_t offset;
    uint32_t table;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv) ||
        logical_processor_index >= rv->logical_processor_count ||
        capability == (const lapisid_svm_capability *)0 ||
        layout == (const lapisid_vmcb_control_layout *)0 ||
        space == (const lapisid_npt_space *)0 ||
        vmcb == (const lapisid_vmcb *)0 ||
        host == (const lapisid_svm_launch_host_view *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_RELEASE))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (slot_verdict(rv, logical_processor_index,
                     LAPISID_SVM_LAUNCH_STAGE_ENTRY, &view) !=
            LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED ||
        view.kind != LAPISID_SVM_LAUNCH_KIND_PREPARED ||
        view.vmcb_pa != layout->vmcb_pa)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if ((host->efer & LAPISID_EFER_SVME) == 0 ||
        (host->efer & LAPISID_EFER_NXE) == 0 ||
        (host->cr4 & LAPISID_CR4_LA57) != 0 || host->pat != rv->host_pat ||
        host->vm_hsave_pa == 0 ||
        (host->vm_hsave_pa & LAUNCH_PAGE_OFFSET) != 0 ||
        space->root_pa != layout->nested_cr3_pa)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    status = lapisid_npt_space_lookup(space, host->vm_hsave_pa,
                                      LAPISID_MEMORY_READ, &mapped);
    if (status == LAPISID_STATUS_OK)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (status != LAPISID_STATUS_AUDIT_REQUIRED)
        return status;
    /* The lookup checked the space's shape, so its effective width is
     * 1..52 and pool[0..pool_capacity) are the pages the space owns: its
     * tables, then spare pages the audit requires zero. VMRUN writes the
     * host state there: never above the width (an SME alias of a mapped
     * page), into N_CR3 or a page of the pool, or into this LP's VMCB,
     * MSRPM or IOPM. Unsigned differences make each range test exact. */
    if ((host->vm_hsave_pa >> space->effective_physical_address_bits) != 0 ||
        host->vm_hsave_pa == layout->nested_cr3_pa ||
        host->vm_hsave_pa - layout->vmcb_pa < LAPISID_VMCB_SIZE ||
        host->vm_hsave_pa - layout->msrpm_pa < LAPISID_SVM_MSRPM_SIZE ||
        host->vm_hsave_pa - layout->iopm_pa < LAPISID_SVM_IOPM_SIZE)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (table = 0; table < space->pool_capacity; ++table) {
        if (space->pool[table].physical_address == host->vm_hsave_pa)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    status = lapisid_vmcb_check_control(capability, layout, vmcb);
    if (status != LAPISID_STATUS_OK)
        return status;
    if (vmcb->bytes[LAPISID_VMCB_TLB_CONTROL] !=
        capability->npt_change_tlb_control ||
        vmcb_le64(vmcb, LAPISID_VMCB_EVENTINJ) != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    for (offset = LAPISID_VMCB_INTERRUPT_SHADOW;
         offset < LAPISID_VMCB_NESTED_CONTROL; ++offset) {
        if (vmcb->bytes[offset] != 0)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    for (offset = LAPISID_VMCB_NRIP;
         offset < LAPISID_VMCB_GUEST_INSTRUCTION + 16u; ++offset) {
        if (vmcb->bytes[offset] != 0)
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    for (offset = LAPISID_VMCB_STATE_SAVE; offset < LAPISID_VMCB_SIZE;
         ++offset) {
        if (vmcb->bytes[offset] != probe_image_byte(rv->probe_rip, offset))
            return LAPISID_STATUS_AUDIT_REQUIRED;
    }
    if (load8(&rv->probe_code[0]) != LAUNCH_PROBE_BYTE0 ||
        load8(&rv->probe_code[1]) != LAUNCH_PROBE_BYTE1 ||
        load8(&rv->probe_code[2]) != LAUNCH_PROBE_BYTE2)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_check_exit(
    const lapisid_svm_launch_rendezvous *rv, const lapisid_vmcb *vmcb,
    lapisid_svm_launch_exit *evidence)
{
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        !rendezvous_is_valid(rv) || vmcb == (const lapisid_vmcb *)0 ||
        evidence == (lapisid_svm_launch_exit *)0 ||
        bytes_overlap(evidence, sizeof(*evidence), vmcb, sizeof(*vmcb)) ||
        bytes_overlap(evidence, sizeof(*evidence), rv, sizeof(*rv)) ||
        bytes_overlap(evidence, sizeof(*evidence), rv->slots,
                      slot_array_bytes(rv)) ||
        bytes_overlap(evidence, sizeof(*evidence), rv->probe_code,
                      LAUNCH_PROBE_BYTES))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    evidence->exit_code = vmcb_le64(vmcb, LAPISID_VMCB_EXITCODE);
    evidence->exit_int_info = vmcb_le64(vmcb, LAPISID_VMCB_EXITINTINFO);
    evidence->guest_rip = vmcb_le64(vmcb, LAPISID_VMCB_SAVE_RIP);
    evidence->next_rip = vmcb_le64(vmcb, LAPISID_VMCB_NRIP);
    if (!exit_is_probe_exit(rv, evidence))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_commit(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group)
{
    lapisid_status status;
    uint32_t i;
    if (group == (lapisid_lp_group *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->phase == LAPISID_LP_GROUP_ACTIVE)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (rv == (lapisid_svm_launch_rendezvous *)0 || !rendezvous_is_valid(rv))
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_INVALID_ARGUMENT);
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_RELEASE) ||
        !group_is_ready(rv, group, rv->logical_processor_count))
        return refuse(group, LAPISID_LP_INDEX_UNKNOWN,
                      LAPISID_STATUS_AUDIT_REQUIRED);
    status = records_match_slots(rv, group, LAPISID_SVM_LAUNCH_STAGE_ENTRY);
    if (status != LAPISID_STATUS_OK)
        return status;
    /* Every LP was checked first, so the marking below cannot fail
     * halfway; its status is still recorded. */
    for (i = 0; i < rv->logical_processor_count; ++i) {
        status = lapisid_lp_group_mark_active(group, i);
        if (status != LAPISID_STATUS_OK)
            return refuse(group, i, status);
    }
    LAPISID_SVM_LAUNCH_BARRIER();
    store64(&rv->decision, decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COMMIT));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_abort(
    lapisid_svm_launch_rendezvous *rv, lapisid_lp_group *group,
    uint32_t failed_logical_processor, lapisid_status failure)
{
    const uint32_t code = (uint32_t)failure;
    lapisid_status status;
    uint64_t word;
    if (rv == (lapisid_svm_launch_rendezvous *)0 ||
        group == (lapisid_lp_group *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (!rendezvous_is_valid(rv) ||
        code < LAPISID_STATUS_INVALID_ARGUMENT ||
        code > LAPISID_STATUS_BOOT_NOT_AVAILABLE ||
        (failed_logical_processor >= rv->logical_processor_count &&
         failed_logical_processor != LAPISID_LP_INDEX_UNKNOWN))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    /* COMMIT and an ACTIVE group fail the word and the phase checks. */
    word = load64(&rv->decision);
    if (word != decision_word(rv, LAPISID_SVM_LAUNCH_WORD_COLLECTING) &&
        word != decision_word(rv, LAPISID_SVM_LAUNCH_WORD_RELEASE) &&
        word != decision_word(rv, LAPISID_SVM_LAUNCH_WORD_ABORT))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (group->backend != LAPISID_BACKEND_SVM ||
        group->logical_processor_count != rv->logical_processor_count ||
        (group->phase != LAPISID_LP_GROUP_PREPARING &&
         group->phase != LAPISID_LP_GROUP_ROLLBACK_REQUIRED &&
         group->phase != LAPISID_LP_GROUP_ROLLBACK_FAILED))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* Cannot fail for a group that passed the checks above; a refusal
     * would write nothing, so the word stays as it is. */
    status = lapisid_lp_group_fail(group, failed_logical_processor, failure);
    if (status != LAPISID_STATUS_OK)
        return status;
    LAPISID_SVM_LAUNCH_BARRIER();
    store64(&rv->decision, decision_word(rv, LAPISID_SVM_LAUNCH_WORD_ABORT));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_launch_cleanup_check(
    uint32_t logical_processor_index, const lapisid_lp_state *state,
    void *context)
{
    const lapisid_svm_launch_rendezvous *rv =
        (const lapisid_svm_launch_rendezvous *)context;
    lapisid_svm_launch_view view;
    uint32_t verdict;
    if (rv == (const lapisid_svm_launch_rendezvous *)0 ||
        state == (const lapisid_lp_state *)0 || !rendezvous_is_valid(rv) ||
        logical_processor_index >= rv->logical_processor_count)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (state->logical_processor_index != logical_processor_index)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (load64(&rv->decision) !=
        decision_word(rv, LAPISID_SVM_LAUNCH_WORD_ABORT))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    verdict = slot_verdict(rv, logical_processor_index,
                           LAPISID_SVM_LAUNCH_STAGE_CLEANED, &view);
    return verdict_status(verdict, view.status);
}
