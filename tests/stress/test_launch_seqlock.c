/*
 * Multi-threaded stress test of the launch rendezvous slot seqlock
 * (docs/18 section 25), outside the freestanding gate. Host-only and
 * synthetic: writer threads, each standing for two LPs, publish into their
 * own slots with lapisid_svm_launch_publish while the main thread, as the
 * BSP, and extra reader threads read every slot with
 * lapisid_svm_launch_classify, which only reads shared memory. Extra
 * readers were added after run 32, where one reader let two ordering
 * mutants survive with GCC; whether the reader count or that session's
 * conditions explain it is not established (docs/18 section 25.2). No MSR,
 * VMRUN, firmware or system query; every value is made up here.
 *
 * The single-threaded unit test cannot kill a mutant that reorders the
 * seqlock (docs/18 section 23.8). This test runs the compiled protocol on
 * the x86-64 TSO hardware it targets. Its evidence is statistical: a pass
 * means that no read it accepted carried a payload other than the one
 * published with its seals' kind, in the reads it made. Where two kinds
 * publish the same payload (EMPTY and CLEANED, both zero), a mix of them
 * cannot be seen, and is harmless.
 *
 * On every read:
 *  - classify returns OK and reserved is 0;
 *  - kind 0, a torn read: verdict UNPUBLISHED and an all-zero payload;
 *  - kind 1..7: the payload is exactly the one the slot's writer published
 *    with that kind in this epoch (initialize's for EMPTY), and the verdict
 *    is the stage table's (launch_rendezvous.h);
 *  - per slot and epoch, the untorn kinds are ones the writer published and
 *    never go back (a sanity check: on coherent hardware no mutant that
 *    takes the kind from a seal can break it).
 * At the end of each epoch, with the writers parked, every slot holds the
 * last kind of its sequence with its payload and CLEANED-stage verdict,
 * and wait(CLEANED) is COMPLETE, or FAILED at the lowest LP whose sequence
 * ends in CLEANUP_FAILED, with its status and the count of the others.
 *
 * Exit 0 PASS, 1 FAIL (a broken invariant or a refused publish), 2 setup
 * error (an [ERROR] line: bad arguments, no clock, a thread that does not
 * start), 3 INCONCLUSIVE: the minimum epochs or the minimum torn reads were
 * not reached before the time cap. The power comes from the epoch floor,
 * sized by the mutation runs (docs/18 section 25.4); the torn-read floor
 * only makes sure that reads overlapped writes. tools/test-stress.sh adds
 * a positive control in the same session: a mutant that must be caught
 * within a fifth of the floor.
 *
 * Usage: test_launch_seqlock [writers [readers [min_epochs [min_torn
 *        [cap_seconds]]]]], readers counting the extra reader threads; at
 * most five arguments, each a decimal number. Defaults 4, 7, 5000000, 1000
 * and 120. The default needs writers + readers + 1 = 12 otherwise idle
 * logical processors: every thread spins, and a busy host ends
 * INCONCLUSIVE at the cap.
 */
#if !defined(__x86_64__) && !defined(_M_X64)
#error "the seqlock stress test targets x86-64 (TSO) hosts only"
#endif
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 /* GetTickCount64 */
#endif
#include <windows.h>
#else
#define _POSIX_C_SOURCE 200809L /* clock_gettime, sched_yield */
#include <pthread.h>
#include <sched.h>
#endif

#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../../src/vmm/core/lapisid_vmm.h"
#include "../../src/vmm/svm/launch_rendezvous.h"

#define STRESS_SLOTS_PER_WRITER 2u
#define STRESS_MAX_WRITERS 32u
#define STRESS_MAX_LPS (STRESS_MAX_WRITERS * STRESS_SLOTS_PER_WRITER)
#define STRESS_DEFAULT_WRITERS 4u
#define STRESS_MAX_READERS 32u
#define STRESS_DEFAULT_READERS 7u
#define STRESS_DEFAULT_MIN_EPOCHS 5000000u
#define STRESS_DEFAULT_MIN_TORN 1000u
#define STRESS_DEFAULT_CAP_SECONDS 120u
#define STRESS_SEQUENCE_MAX 3u
#define STRESS_SEQUENCES 16u
/* A probe RIP the rendezvous accepts: at least 1000h, page offset 0. */
#define STRESS_PROBE_RIP UINT64_C(0x2000)
/* The PAT reset value: every byte a memory type. */
#define STRESS_HOST_PAT UINT64_C(0x0007040600070406)

#define K_EMPTY ((uint8_t)LAPISID_SVM_LAUNCH_KIND_EMPTY)
#define K_PREPARED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_PREPARED)
#define K_PREPARE_FAILED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_PREPARE_FAILED)
#define K_ENTERED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_ENTERED)
#define K_ENTRY_FAILED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_ENTRY_FAILED)
#define K_CLEANED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_CLEANED)
#define K_CLEANUP_FAILED ((uint8_t)LAPISID_SVM_LAUNCH_KIND_CLEANUP_FAILED)

/* Each LP's kinds in one epoch, picked by a hash of (LP, epoch); 0 ends a
 * sequence. Every step is one publish allows (predecessor rules,
 * launch_rendezvous.h), and together the rows take each of the 14
 * transitions it allows. Rows 0-5 are the success path; rows 6-13 take the
 * abort paths of docs/18 section 23.3 (B2, B6, and A9 or B6 after a
 * refused publish); rows 14 and 15 are allowed by publish but taken by no
 * runtime step. */
static const uint8_t sequences[STRESS_SEQUENCES][STRESS_SEQUENCE_MAX] = {
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANED},
    {K_PREPARED, K_ENTERED, K_CLEANUP_FAILED},
    {K_PREPARED, K_ENTRY_FAILED, K_CLEANED},
    {K_PREPARED, K_ENTRY_FAILED, K_CLEANUP_FAILED},
    {K_PREPARED, K_CLEANED, 0},
    {K_PREPARED, K_CLEANED, 0},
    {K_PREPARE_FAILED, K_CLEANED, 0},
    {K_CLEANED, 0, 0},
    {K_PREPARED, K_CLEANUP_FAILED, 0},
    {K_PREPARE_FAILED, K_CLEANUP_FAILED, 0},
    {K_CLEANUP_FAILED, 0, 0}
};

/* The failure statuses a failed kind reports. */
static const uint32_t failures[3] = {
    LAPISID_STATUS_INVALID_ARGUMENT, LAPISID_STATUS_UNSUPPORTED,
    LAPISID_STATUS_AUDIT_REQUIRED};

/* The stage table of launch_rendezvous.h, [kind - 1][stage - 1]. */
static const uint32_t expected_verdicts[7][3] = {
    {LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED, LAPISID_SVM_LAUNCH_SLOT_MALFORMED,
     LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED},
    {LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK, LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED,
     LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED},
    {LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED, LAPISID_SVM_LAUNCH_SLOT_MALFORMED,
     LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED},
    {LAPISID_SVM_LAUNCH_SLOT_MALFORMED, LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK,
     LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED},
    {LAPISID_SVM_LAUNCH_SLOT_MALFORMED, LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED,
     LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED},
    {LAPISID_SVM_LAUNCH_SLOT_MALFORMED, LAPISID_SVM_LAUNCH_SLOT_MALFORMED,
     LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_OK},
    {LAPISID_SVM_LAUNCH_SLOT_MALFORMED, LAPISID_SVM_LAUNCH_SLOT_MALFORMED,
     LAPISID_SVM_LAUNCH_SLOT_PUBLISHED_FAILED}
};

typedef struct {
    uint32_t status;
    uint64_t vmcb_pa;
    lapisid_svm_launch_exit exit;
} stress_payload;

typedef struct {
    atomic_uint arrived;
    atomic_uint generation;
    unsigned parties;
} stress_barrier;

typedef struct {
    lapisid_svm_launch_rendezvous rv;
    stress_barrier start;
    stress_barrier finish;
    atomic_uint writers_done;
    atomic_int stop;
    atomic_int failed;
    char failure[256];
} stress_shared;

typedef struct {
    uint64_t reads;
    uint64_t torn;
    uint64_t untorn[8];
} stress_counts;

typedef struct {
    stress_shared *shared;
    uint32_t index;
    uint32_t writer_count;
    uint32_t lp_count;
    stress_counts counts;
} thread_argument;

static lapisid_svm_launch_slot slots[STRESS_MAX_LPS];
static uint8_t probe_code[4];
static stress_shared shared;
static thread_argument writer_arguments[STRESS_MAX_WRITERS];
static thread_argument reader_arguments[STRESS_MAX_READERS];

static void yield_thread(void)
{
#if defined(_WIN32)
    (void)SwitchToThread();
#else
    (void)sched_yield();
#endif
}

static void relax(unsigned spins)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#endif
    if ((spins & 1023u) == 1023u)
        yield_thread();
}

/* Milliseconds on a monotonic clock. */
static uint64_t now_ms(void)
{
#if defined(_WIN32)
    return (uint64_t)GetTickCount64();
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        fprintf(stderr, "[ERROR] cannot read the monotonic clock\n");
        exit(2);
    }
    return (uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u;
#endif
}

static void barrier_wait(stress_barrier *barrier)
{
    const unsigned generation = atomic_load(&barrier->generation);
    unsigned spins = 0;
    if (atomic_fetch_add(&barrier->arrived, 1u) + 1u == barrier->parties) {
        atomic_store(&barrier->arrived, 0u);
        atomic_fetch_add(&barrier->generation, 1u);
        return;
    }
    while (atomic_load(&barrier->generation) == generation)
        relax(++spins);
}

/* The first failure wins; later ones are dropped. */
static void record_failure(stress_shared *s, const char *what, uint32_t lp,
                           uint32_t epoch, uint32_t kind, uint32_t stage)
{
    int expected = 0;
    if (atomic_compare_exchange_strong(&s->failed, &expected, 1))
        (void)snprintf(s->failure, sizeof(s->failure),
                       "%s (LP %u, epoch %u, kind %u, stage %u)", what,
                       (unsigned)lp, (unsigned)epoch, (unsigned)kind,
                       (unsigned)stage);
}

static uint64_t mix64(uint64_t x)
{
    x += UINT64_C(0x9E3779B97F4A7C15);
    x = (x ^ (x >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94D049BB133111EB);
    return x ^ (x >> 31);
}

static uint64_t value_of(uint32_t lp, uint32_t epoch, uint32_t kind,
                         uint32_t field)
{
    return mix64(((uint64_t)epoch << 32) ^ ((uint64_t)lp << 12) ^
                 ((uint64_t)kind << 4) ^ (uint64_t)field);
}

static const uint8_t *sequence_of(uint32_t lp, uint32_t epoch)
{
    return sequences[value_of(lp, epoch, 0, 0) % STRESS_SEQUENCES];
}

/* Position of kind in the LP's sequence: EMPTY 0, step i i + 1, and -1
 * for a kind the sequence does not contain. */
static int position_of(uint32_t lp, uint32_t epoch, uint32_t kind)
{
    const uint8_t *sequence = sequence_of(lp, epoch);
    uint32_t step;
    if (kind == K_EMPTY)
        return 0;
    for (step = 0; step < STRESS_SEQUENCE_MAX && sequence[step] != 0; ++step)
        if (sequence[step] == kind)
            return (int)step + 1;
    return -1;
}

static uint8_t last_kind_of(uint32_t lp, uint32_t epoch)
{
    const uint8_t *sequence = sequence_of(lp, epoch);
    uint32_t step = 0;
    while (step + 1u < STRESS_SEQUENCE_MAX && sequence[step + 1u] != 0)
        ++step;
    return sequence[step];
}

/* The kind before kind in the LP's sequence, EMPTY for the first. */
static uint8_t previous_kind(uint32_t lp, uint32_t epoch, uint32_t kind)
{
    const uint8_t *sequence = sequence_of(lp, epoch);
    uint32_t step;
    for (step = 1; step < STRESS_SEQUENCE_MAX && sequence[step] != 0; ++step)
        if (sequence[step] == kind)
            return sequence[step - 1u];
    return K_EMPTY;
}

/* Index into failures of a failed kind's status. CLEANUP_FAILED after
 * PREPARE_FAILED or ENTRY_FAILED takes one of the other two, so that each
 * transition changes the status. */
static uint32_t failure_index(uint32_t lp, uint32_t epoch, uint32_t kind)
{
    const uint64_t pick = value_of(lp, epoch, kind, 1);
    if (kind == K_CLEANUP_FAILED) {
        const uint8_t before = previous_kind(lp, epoch, kind);
        if (before == K_PREPARE_FAILED || before == K_ENTRY_FAILED)
            return (failure_index(lp, epoch, before) + 1u +
                    (uint32_t)(pick & 1u)) % 3u;
    }
    return (uint32_t)(pick % 3u);
}

static uint32_t failure_status(uint32_t lp, uint32_t epoch, uint32_t kind)
{
    return failures[failure_index(lp, epoch, kind)];
}

/* Nonzero, 4-KByte aligned and below 2^52, as publish requires. */
static uint64_t page_of(uint32_t lp, uint32_t epoch, uint32_t kind)
{
    return ((value_of(lp, epoch, kind, 2) % UINT64_C(0xFFFFFFFFFF)) + 1u)
        << 12;
}

/* The payload LP lp publishes with kind in epoch; for EMPTY the zero one
 * initialize writes. Each kind's payload differs from the one before it in
 * at least one field, except EMPTY -> CLEANED, which the protocol fixes to
 * zero for both. Transitions between EMPTY, PREPARE_FAILED, CLEANED and
 * CLEANUP_FAILED change only the status; the others change the vmcb_pa or
 * the exit too. */
static void expected_payload(uint32_t lp, uint32_t epoch, uint32_t kind,
                             stress_payload *payload)
{
    memset(payload, 0, sizeof(*payload));
    switch (kind) {
    case K_PREPARED:
        payload->vmcb_pa = page_of(lp, epoch, kind);
        break;
    case K_PREPARE_FAILED:
    case K_CLEANUP_FAILED:
        payload->status = failure_status(lp, epoch, kind);
        break;
    case K_ENTERED:
        payload->vmcb_pa = page_of(lp, epoch, kind);
        payload->exit.exit_code = LAPISID_SVM_EXIT_VMMCALL;
        payload->exit.exit_int_info = value_of(lp, epoch, kind, 3) &
            ~LAPISID_SVM_EXITINTINFO_VALID;
        payload->exit.guest_rip = STRESS_PROBE_RIP;
        payload->exit.next_rip = STRESS_PROBE_RIP + 3u;
        break;
    case K_ENTRY_FAILED:
        payload->status = failure_status(lp, epoch, kind);
        payload->vmcb_pa = page_of(lp, epoch, kind);
        payload->exit.exit_code = value_of(lp, epoch, kind, 4);
        payload->exit.exit_int_info = value_of(lp, epoch, kind, 5);
        payload->exit.guest_rip = value_of(lp, epoch, kind, 6);
        payload->exit.next_rip = value_of(lp, epoch, kind, 7);
        break;
    default:
        break;
    }
}

static int payload_matches(const lapisid_svm_launch_view *view,
                           const stress_payload *payload)
{
    return view->status == payload->status &&
        view->vmcb_pa == payload->vmcb_pa &&
        view->exit.exit_code == payload->exit.exit_code &&
        view->exit.exit_int_info == payload->exit.exit_int_info &&
        view->exit.guest_rip == payload->exit.guest_rip &&
        view->exit.next_rip == payload->exit.next_rip;
}

static int payload_is_zero(const lapisid_svm_launch_view *view)
{
    return view->status == 0 && view->vmcb_pa == 0 &&
        view->exit.exit_code == 0 && view->exit.exit_int_info == 0 &&
        view->exit.guest_rip == 0 && view->exit.next_rip == 0;
}

static void spin_delay(uint64_t *state)
{
    uint32_t spins;
    *state = mix64(*state);
    spins = (uint32_t)(*state & 63u);
    while (spins-- != 0)
        relax(1u);
}

static void writer_epoch(stress_shared *s, uint32_t index, uint64_t *rng)
{
    const uint32_t epoch = s->rv.epoch;
    const uint32_t first = index * STRESS_SLOTS_PER_WRITER;
    uint32_t step;
    uint32_t lp;
    for (step = 0; step < STRESS_SEQUENCE_MAX; ++step) {
        for (lp = first; lp < first + STRESS_SLOTS_PER_WRITER; ++lp) {
            const uint32_t kind = sequence_of(lp, epoch)[step];
            const int with_exit = kind == K_ENTERED || kind == K_ENTRY_FAILED;
            stress_payload payload;
            lapisid_status status;
            if (kind == 0)
                continue;
            spin_delay(rng);
            expected_payload(lp, epoch, kind, &payload);
            status = lapisid_svm_launch_publish(
                &s->rv, lp, (lapisid_svm_launch_kind)kind,
                (lapisid_status)payload.status, payload.vmcb_pa,
                with_exit ? &payload.exit : (const lapisid_svm_launch_exit *)0);
            if (status != LAPISID_STATUS_OK)
                record_failure(s, "publish refused a valid report", lp, epoch,
                               kind, 0);
        }
    }
}

#if defined(_WIN32)
static DWORD WINAPI writer_main(LPVOID argument)
#else
static void *writer_main(void *argument)
#endif
{
    const thread_argument *writer = (const thread_argument *)argument;
    stress_shared *s = writer->shared;
    uint64_t rng = mix64((uint64_t)writer->index + 1u);
    for (;;) {
        barrier_wait(&s->start);
        if (atomic_load(&s->stop) != 0)
            break;
        writer_epoch(s, writer->index, &rng);
        atomic_fetch_add(&s->writers_done, 1u);
        barrier_wait(&s->finish);
    }
    return 0;
}

/* Checks one read of slot lp at stage; returns 0 after recording a
 * failure. last holds the slot's last untorn position this epoch. */
static int check_view(stress_shared *s, uint32_t lp, uint32_t epoch,
                      uint32_t stage, const lapisid_svm_launch_view *view,
                      int *last, stress_counts *counts)
{
    stress_payload payload;
    int position;
    ++counts->reads;
    if (view->reserved != 0) {
        record_failure(s, "view reserved is not 0", lp, epoch, view->kind,
                       stage);
        return 0;
    }
    if (view->kind == 0) {
        if (view->verdict != LAPISID_SVM_LAUNCH_SLOT_UNPUBLISHED ||
            !payload_is_zero(view)) {
            record_failure(s, "a kind-0 read is not a clean torn read", lp,
                           epoch, 0, stage);
            return 0;
        }
        ++counts->torn;
        return 1;
    }
    if (view->kind > K_CLEANUP_FAILED) {
        record_failure(s, "kind out of range", lp, epoch, view->kind, stage);
        return 0;
    }
    ++counts->untorn[view->kind];
    position = position_of(lp, epoch, view->kind);
    if (position < 0) {
        record_failure(s, "a kind the writer never published", lp, epoch,
                       view->kind, stage);
        return 0;
    }
    if (position < *last) {
        record_failure(s, "a kind went back", lp, epoch, view->kind, stage);
        return 0;
    }
    *last = position;
    expected_payload(lp, epoch, view->kind, &payload);
    if (!payload_matches(view, &payload)) {
        record_failure(s, "an accepted payload differs from the published one",
                       lp, epoch, view->kind, stage);
        return 0;
    }
    if (view->verdict != expected_verdicts[view->kind - 1u][stage - 1u]) {
        record_failure(s, "verdict differs from the stage table", lp, epoch,
                       view->kind, stage);
        return 0;
    }
    return 1;
}

/* With the writers parked: every slot holds its sequence's last kind with
 * its payload and CLEANED-stage verdict, and wait(CLEANED) agrees: COMPLETE,
 * or FAILED at the lowest CLEANUP_FAILED LP with the others counted. */
static int check_epoch_end(stress_shared *s, uint32_t epoch,
                           uint32_t lp_count)
{
    lapisid_svm_launch_progress progress;
    lapisid_svm_launch_view view;
    stress_payload payload;
    uint32_t lowest_failed = LAPISID_LP_INDEX_UNKNOWN;
    uint32_t cleanup_failed = 0;
    uint32_t lp;
    for (lp = 0; lp < lp_count; ++lp) {
        const uint8_t last = last_kind_of(lp, epoch);
        if (lapisid_svm_launch_classify(&s->rv, lp,
                                        LAPISID_SVM_LAUNCH_STAGE_CLEANED,
                                        &view) != LAPISID_STATUS_OK) {
            record_failure(s, "end of epoch: classify refused", lp, epoch, 0,
                           LAPISID_SVM_LAUNCH_STAGE_CLEANED);
            return 0;
        }
        if (view.kind != last) {
            record_failure(s, "end of epoch: slot does not hold its last kind",
                           lp, epoch, view.kind, LAPISID_SVM_LAUNCH_STAGE_CLEANED);
            return 0;
        }
        expected_payload(lp, epoch, last, &payload);
        if (view.reserved != 0 || !payload_matches(&view, &payload) ||
            view.verdict != expected_verdicts[last - 1u]
                [LAPISID_SVM_LAUNCH_STAGE_CLEANED - 1u]) {
            record_failure(s, "end of epoch: the view differs", lp, epoch,
                           last, LAPISID_SVM_LAUNCH_STAGE_CLEANED);
            return 0;
        }
        if (last == K_CLEANUP_FAILED) {
            ++cleanup_failed;
            if (lowest_failed == LAPISID_LP_INDEX_UNKNOWN)
                lowest_failed = lp;
        }
    }
    if (lapisid_svm_launch_wait(&s->rv, LAPISID_SVM_LAUNCH_STAGE_CLEANED, 0, 1,
                                &progress) != LAPISID_STATUS_OK) {
        record_failure(s, "end of epoch: wait refused", 0, epoch, 0,
                       LAPISID_SVM_LAUNCH_STAGE_CLEANED);
        return 0;
    }
    if (lowest_failed == LAPISID_LP_INDEX_UNKNOWN) {
        if (progress.verdict != LAPISID_SVM_LAUNCH_WAIT_COMPLETE ||
            progress.published_ok != lp_count) {
            record_failure(s, "end of epoch: wait is not COMPLETE", 0, epoch, 0,
                           LAPISID_SVM_LAUNCH_STAGE_CLEANED);
            return 0;
        }
    } else {
        expected_payload(lowest_failed, epoch, K_CLEANUP_FAILED, &payload);
        if (progress.verdict != LAPISID_SVM_LAUNCH_WAIT_FAILED ||
            progress.failed_logical_processor != lowest_failed ||
            progress.failure != payload.status ||
            progress.published_ok != lp_count - cleanup_failed) {
            record_failure(s, "end of epoch: wait did not fail at the lowest "
                           "CLEANUP_FAILED LP", lowest_failed, epoch,
                           K_CLEANUP_FAILED, LAPISID_SVM_LAUNCH_STAGE_CLEANED);
            return 0;
        }
    }
    return 1;
}

/* Reads while the writers run, as the main thread or an extra reader:
 * every slot in turn from LP offset, the stage advancing after each round.
 * Returns once every writer is done, or on a failure. Yields every 1024
 * reads, so that a writer sharing the reader's LP still runs. */
static void read_epoch(stress_shared *s, uint32_t epoch, uint32_t lp_count,
                       uint32_t writer_count, uint32_t offset,
                       stress_counts *counts)
{
    int last[STRESS_MAX_LPS];
    const uint32_t first = offset % lp_count;
    uint32_t stage = LAPISID_SVM_LAUNCH_STAGE_PREPARE + offset % 3u;
    uint32_t lp = first;
    unsigned reads = 0;
    uint32_t i;
    for (i = 0; i < lp_count; ++i)
        last[i] = 0;
    while (atomic_load(&s->writers_done) < writer_count &&
           atomic_load(&s->failed) == 0) {
        lapisid_svm_launch_view view;
        if (lapisid_svm_launch_classify(&s->rv, lp,
                                        (lapisid_svm_launch_stage)stage,
                                        &view) != LAPISID_STATUS_OK) {
            record_failure(s, "classify refused", lp, epoch, 0, stage);
            return;
        }
        if (!check_view(s, lp, epoch, stage, &view, &last[lp], counts))
            return;
        lp = lp + 1u == lp_count ? 0 : lp + 1u;
        if (lp == first)
            stage = stage == LAPISID_SVM_LAUNCH_STAGE_CLEANED
                ? LAPISID_SVM_LAUNCH_STAGE_PREPARE : stage + 1u;
        if ((++reads & 1023u) == 0)
            yield_thread();
    }
}

#if defined(_WIN32)
static DWORD WINAPI reader_main(LPVOID argument)
#else
static void *reader_main(void *argument)
#endif
{
    thread_argument *reader = (thread_argument *)argument;
    stress_shared *s = reader->shared;
    for (;;) {
        barrier_wait(&s->start);
        if (atomic_load(&s->stop) != 0)
            break;
        read_epoch(s, s->rv.epoch, reader->lp_count, reader->writer_count,
                   reader->index + 1u, &reader->counts);
        barrier_wait(&s->finish);
    }
    return 0;
}

#if defined(_WIN32)
typedef HANDLE stress_thread;
typedef LPTHREAD_START_ROUTINE stress_entry;
#else
typedef pthread_t stress_thread;
typedef void *(*stress_entry)(void *);
#endif

static int start_thread(stress_thread *thread, stress_entry entry,
                        thread_argument *argument)
{
#if defined(_WIN32)
    *thread = CreateThread(NULL, 0, entry, argument, 0, NULL);
    return *thread != NULL;
#else
    return pthread_create(thread, NULL, entry, argument) == 0;
#endif
}

static void join_thread(stress_thread thread)
{
#if defined(_WIN32)
    (void)WaitForSingleObject(thread, INFINITE);
    (void)CloseHandle(thread);
#else
    (void)pthread_join(thread, NULL);
#endif
}

/* Argument index as a decimal number in low..high, or fallback when it is
 * absent; anything else ends the run with exit 2. */
static unsigned long argument_or(int argc, char **argv, int index,
                                 unsigned long fallback, unsigned long low,
                                 unsigned long high)
{
    const char *text;
    char *end = NULL;
    unsigned long value;
    if (argc <= index)
        return fallback;
    text = argv[index];
    errno = 0;
    value = strtoul(text, &end, 10);
    if (text[0] < '0' || text[0] > '9' || *end != '\0' || errno == ERANGE ||
        value < low || value > high) {
        fprintf(stderr, "[ERROR] argument %d must be a decimal number in "
                "%lu..%lu\n", index, low, high);
        exit(2);
    }
    return value;
}

static void add_counts(stress_counts *sum, const stress_counts *part)
{
    uint32_t kind;
    sum->reads += part->reads;
    sum->torn += part->torn;
    for (kind = 0; kind < 8u; ++kind)
        sum->untorn[kind] += part->untorn[kind];
}

int main(int argc, char **argv)
{
    stress_thread writer_threads[STRESS_MAX_WRITERS];
    stress_thread reader_threads[STRESS_MAX_READERS];
    uint32_t writers;
    uint32_t readers;
    unsigned long min_epochs;
    unsigned long min_torn;
    unsigned long cap_seconds;
    uint32_t lp_count;
    stress_counts main_counts;
    stress_counts total;
    uint32_t epoch = 0;
    uint64_t begin;
    uint64_t elapsed;
    double seconds;
    int inconclusive = 0;
    uint32_t i;

    if (argc > 6) {
        fprintf(stderr, "[ERROR] usage: test_launch_seqlock [writers [readers "
                "[min_epochs [min_torn [cap_seconds]]]]]\n");
        return 2;
    }
    writers = (uint32_t)argument_or(argc, argv, 1, STRESS_DEFAULT_WRITERS, 1,
                                    STRESS_MAX_WRITERS);
    readers = (uint32_t)argument_or(argc, argv, 2, STRESS_DEFAULT_READERS, 0,
                                    STRESS_MAX_READERS);
    min_epochs = argument_or(argc, argv, 3, STRESS_DEFAULT_MIN_EPOCHS, 1,
                             0xFFFFFFFEul);
    min_torn = argument_or(argc, argv, 4, STRESS_DEFAULT_MIN_TORN, 1,
                           0xFFFFFFFFul);
    cap_seconds = argument_or(argc, argv, 5, STRESS_DEFAULT_CAP_SECONDS, 1,
                              86400);
    lp_count = writers * STRESS_SLOTS_PER_WRITER;
    memset(&main_counts, 0, sizeof(main_counts));
    shared.start.parties = writers + readers + 1u;
    shared.finish.parties = writers + readers + 1u;
    for (i = 0; i < writers; ++i) {
        writer_arguments[i].shared = &shared;
        writer_arguments[i].index = i;
        if (!start_thread(&writer_threads[i], writer_main,
                          &writer_arguments[i])) {
            fprintf(stderr, "[ERROR] cannot start a writer thread\n");
            return 2;
        }
    }
    for (i = 0; i < readers; ++i) {
        reader_arguments[i].shared = &shared;
        reader_arguments[i].index = i;
        reader_arguments[i].writer_count = writers;
        reader_arguments[i].lp_count = lp_count;
        if (!start_thread(&reader_threads[i], reader_main,
                          &reader_arguments[i])) {
            fprintf(stderr, "[ERROR] cannot start a reader thread\n");
            return 2;
        }
    }
    begin = now_ms();
    for (;;) {
        /* Every thread is parked at start: the readers' counts are theirs
         * to read here (the barrier orders them). */
        uint64_t torn = main_counts.torn;
        unsigned spins = 0;
        int enough;
        int stopped;
        for (i = 0; i < readers; ++i)
            torn += reader_arguments[i].counts.torn;
        enough = epoch >= min_epochs && torn >= min_torn;
        /* The cap, or the last epoch number. */
        stopped = now_ms() - begin >= (uint64_t)cap_seconds * 1000u ||
            epoch == UINT32_MAX;
        if (enough || stopped || atomic_load(&shared.failed) != 0) {
            inconclusive = !enough && atomic_load(&shared.failed) == 0;
            break;
        }
        ++epoch;
        if (lapisid_svm_launch_initialize(&shared.rv, slots, lp_count, epoch,
                                          probe_code, STRESS_PROBE_RIP,
                                          STRESS_HOST_PAT) != LAPISID_STATUS_OK) {
            record_failure(&shared, "initialize refused", 0, epoch, 0, 0);
            break;
        }
        atomic_store(&shared.writers_done, 0u);
        barrier_wait(&shared.start);
        read_epoch(&shared, epoch, lp_count, writers, 0, &main_counts);
        while (atomic_load(&shared.writers_done) < writers)
            relax(++spins);
        if (atomic_load(&shared.failed) == 0)
            (void)check_epoch_end(&shared, epoch, lp_count);
        barrier_wait(&shared.finish);
    }
    atomic_store(&shared.stop, 1);
    barrier_wait(&shared.start);
    for (i = 0; i < writers; ++i)
        join_thread(writer_threads[i]);
    for (i = 0; i < readers; ++i)
        join_thread(reader_threads[i]);
    elapsed = now_ms() - begin;
    seconds = (double)elapsed / 1000.0;
    total = main_counts;
    for (i = 0; i < readers; ++i)
        add_counts(&total, &reader_arguments[i].counts);
    printf("writers %u, extra readers %u, LPs %u, epochs %u in %.1f s",
           (unsigned)writers, (unsigned)readers, (unsigned)lp_count,
           (unsigned)epoch, seconds);
    if (elapsed != 0)
        printf(" (%.0f per s)", (double)epoch / seconds);
    printf(", reads %llu (%.0f per epoch), torn %llu, "
           "untorn EMPTY %llu PREPARED %llu PREPARE_FAILED %llu ENTERED %llu "
           "ENTRY_FAILED %llu CLEANED %llu CLEANUP_FAILED %llu\n",
           (unsigned long long)total.reads,
           epoch != 0 ? (double)total.reads / (double)epoch : 0.0,
           (unsigned long long)total.torn,
           (unsigned long long)total.untorn[1],
           (unsigned long long)total.untorn[2],
           (unsigned long long)total.untorn[3],
           (unsigned long long)total.untorn[4],
           (unsigned long long)total.untorn[5],
           (unsigned long long)total.untorn[6],
           (unsigned long long)total.untorn[7]);
    if (atomic_load(&shared.failed) != 0) {
        printf("[FAIL] launch slot seqlock: %s\n", shared.failure);
        return 1;
    }
    if (inconclusive) {
        printf("[INCONCLUSIVE] launch slot seqlock: epochs %u of %lu, torn "
               "reads %llu of %lu, when the run stopped (cap %lu s)\n",
               (unsigned)epoch, min_epochs, (unsigned long long)total.torn,
               min_torn, cap_seconds);
        return 3;
    }
    printf("[PASS] launch slot seqlock under real threads: every accepted "
           "read held the payload published with its kind (host-side; "
           "statistical evidence, not a proof)\n");
    return 0;
}
