#ifndef LAPISID_LP_STATE_H
#define LAPISID_LP_STATE_H

#include "lapisid_vmm.h"

#define LAPISID_LP_MAX_COUNT 4096u
#define LAPISID_LP_STATE_CACHE_LINE_BYTES 64u
#define LAPISID_LP_INDEX_UNKNOWN UINT32_MAX

typedef enum {
    LAPISID_LP_EMPTY = 0,
    LAPISID_LP_PREPARED = 1,
    LAPISID_LP_ACTIVE = 2,
    LAPISID_LP_CLEANUP_FAILED = 3
} lapisid_lp_phase;

typedef enum {
    LAPISID_LP_GROUP_PREPARING = 0,
    LAPISID_LP_GROUP_ACTIVE = 1,
    LAPISID_LP_GROUP_ROLLBACK_REQUIRED = 2,
    LAPISID_LP_GROUP_ROLLBACK_FAILED = 3,
    LAPISID_LP_GROUP_ROLLED_BACK = 4
} lapisid_lp_group_phase;

/* One owned record per LP. The 64-byte separation is a conservative layout
 * rule against false sharing, not a claim about a processor's cache geometry.
 * control_page_pa is the future aligned VMCS/VMCB allocation. All LPs in one
 * group must use the identical immutable policy and translation root. */
/* Clang/GCC and MSVC spell over-aligned structure types differently. */
#if defined(_MSC_VER) && !defined(__clang__)
#define LAPISID_LP_ALIGN_64 __declspec(align(64))
#else
#define LAPISID_LP_ALIGN_64 __attribute__((aligned(64)))
#endif

typedef struct LAPISID_LP_ALIGN_64 {
    const void *immutable_policy;
    uint64_t control_page_pa;
    uint64_t translation_root_pa;
    uint32_t logical_processor_index;
    lapisid_backend backend;
    lapisid_lp_phase phase;
    /* Nonzero while a record that was ACTIVE sits in CLEANUP_FAILED, so it
     * stays counted in active_count until a later cleanup releases it. */
    uint32_t rollback_was_active;
    uint8_t padding[24];
} lapisid_lp_state;

typedef struct {
    lapisid_lp_state *states;
    uint32_t logical_processor_count;
    uint32_t prepared_count;
    uint32_t active_count;
    uint32_t failed_logical_processor;
    lapisid_backend backend;
    const void *immutable_policy;
    uint64_t translation_root_pa;
    lapisid_lp_group_phase phase;
    lapisid_status launch_failure;
} lapisid_lp_group;

typedef lapisid_status (*lapisid_lp_cleanup_fn)(
    uint32_t logical_processor_index, const lapisid_lp_state *state,
    void *context);

/* Initializes caller-owned records without allocating memory or touching the
 * processor. policy and translation_root_pa must remain valid for the entire
 * group lifetime. No VM-entry or hardware readiness is implied. */
lapisid_status lapisid_lp_group_initialize(
    lapisid_lp_state *states, uint32_t logical_processor_count,
    lapisid_backend backend, const void *immutable_policy,
    uint64_t translation_root_pa, lapisid_lp_group *group);

/* Accounts for an actual per-LP control-page preparation performed elsewhere.
 * Control pages must be aligned, nonzero, unique across LPs and disjoint from
 * the shared translation root. Failure leaves the group and records unchanged. */
lapisid_status lapisid_lp_group_mark_prepared(
    lapisid_lp_group *group, uint32_t logical_processor_index,
    uint64_t control_page_pa);

/* Marks a previously prepared LP active only after its real launch succeeded.
 * The group becomes ACTIVE only when every LP has been marked active. For
 * SVM, the launch succeeded when lapisid_svm_launch_commit
 * (vmm/svm/launch_rendezvous.h) marks every LP active, after every LP's
 * probe exit checked out; nothing else marks an SVM LP active. */
lapisid_status lapisid_lp_group_mark_active(
    lapisid_lp_group *group, uint32_t logical_processor_index);

/* Records a local or all-LP failure and requests rollback. Use
 * LAPISID_LP_INDEX_UNKNOWN when the failure cannot be attributed to one LP.
 * The first launch failure is retained across later cleanup failures. */
lapisid_status lapisid_lp_group_fail(
    lapisid_lp_group *group, uint32_t logical_processor_index,
    lapisid_status failure);

/* Calls cleanup in reverse LP order for every record not yet released. A
 * cleanup failure does not skip other LPs and leaves that record for retry.
 * ROLLED_BACK is reported only after every nonzero resource was cleaned.
 * prepared_count and active_count describe the records still held: an LP
 * that was active when its cleanup failed counts as active until a later
 * cleanup of it succeeds, also across retries. The callback supplies backend
 * operations; this state machine itself has no IPI, rendezvous, VMXOFF or
 * processor-state functionality. A runtime launcher must provide those
 * operations and its all-LP synchronization separately; for SVM the
 * rendezvous and the cleanup callback's preconditions are
 * vmm/svm/launch_rendezvous.h's (lapisid_svm_launch_abort and
 * lapisid_svm_launch_cleanup_check). */
lapisid_status lapisid_lp_group_rollback(
    lapisid_lp_group *group, lapisid_lp_cleanup_fn cleanup, void *context);

#endif
