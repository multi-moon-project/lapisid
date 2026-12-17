#include "lp_state.h"

#define LAPISID_PAGE_SIZE UINT64_C(4096)

typedef char lapisid_lp_state_must_be_64_bytes[
    sizeof(lapisid_lp_state) == LAPISID_LP_STATE_CACHE_LINE_BYTES ? 1 : -1];
typedef char lapisid_lp_state_must_be_64_aligned[
    _Alignof(lapisid_lp_state) == LAPISID_LP_STATE_CACHE_LINE_BYTES ? 1 : -1];

static int page_is_valid(uint64_t physical_address)
{
    return physical_address != 0 &&
        physical_address % LAPISID_PAGE_SIZE == 0;
}

static void clear_lp_state(lapisid_lp_state *state,
    uint32_t logical_processor_index, lapisid_backend backend)
{
    uint8_t *bytes = (uint8_t *)state;
    size_t i;
    for (i = 0; i < sizeof(*state); ++i)
        bytes[i] = 0;
    state->logical_processor_index = logical_processor_index;
    state->backend = backend;
    state->phase = LAPISID_LP_EMPTY;
}

lapisid_status lapisid_lp_group_initialize(
    lapisid_lp_state *states, uint32_t logical_processor_count,
    lapisid_backend backend, const void *immutable_policy,
    uint64_t translation_root_pa, lapisid_lp_group *group)
{
    lapisid_lp_group initialized;
    uint32_t i;
    if (states == (lapisid_lp_state *)0 ||
        group == (lapisid_lp_group *)0 ||
        immutable_policy == (const void *)0 ||
        logical_processor_count == 0 ||
        logical_processor_count > LAPISID_LP_MAX_COUNT ||
        (uint64_t)(uintptr_t)states % LAPISID_LP_STATE_CACHE_LINE_BYTES != 0 ||
        !page_is_valid(translation_root_pa))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (backend != LAPISID_BACKEND_VMX && backend != LAPISID_BACKEND_SVM)
        return LAPISID_STATUS_UNSUPPORTED;
    initialized.states = states;
    initialized.logical_processor_count = logical_processor_count;
    initialized.prepared_count = 0;
    initialized.active_count = 0;
    initialized.failed_logical_processor = LAPISID_LP_INDEX_UNKNOWN;
    initialized.backend = backend;
    initialized.immutable_policy = immutable_policy;
    initialized.translation_root_pa = translation_root_pa;
    initialized.phase = LAPISID_LP_GROUP_PREPARING;
    initialized.launch_failure = LAPISID_STATUS_OK;
    for (i = 0; i < logical_processor_count; ++i)
        clear_lp_state(&states[i], i, backend);
    *group = initialized;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_lp_group_mark_prepared(
    lapisid_lp_group *group, uint32_t logical_processor_index,
    uint64_t control_page_pa)
{
    lapisid_lp_state *state;
    uint32_t i;
    if (group == (lapisid_lp_group *)0 ||
        logical_processor_index >= group->logical_processor_count ||
        group->phase != LAPISID_LP_GROUP_PREPARING ||
        !page_is_valid(control_page_pa) ||
        control_page_pa == group->translation_root_pa)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    state = &group->states[logical_processor_index];
    if (state->phase != LAPISID_LP_EMPTY)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    for (i = 0; i < group->logical_processor_count; ++i) {
        if (i != logical_processor_index &&
            group->states[i].phase != LAPISID_LP_EMPTY &&
            group->states[i].control_page_pa == control_page_pa)
            return LAPISID_STATUS_INVALID_ARGUMENT;
    }
    state->immutable_policy = group->immutable_policy;
    state->control_page_pa = control_page_pa;
    state->translation_root_pa = group->translation_root_pa;
    state->phase = LAPISID_LP_PREPARED;
    group->prepared_count++;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_lp_group_mark_active(
    lapisid_lp_group *group, uint32_t logical_processor_index)
{
    lapisid_lp_state *state;
    if (group == (lapisid_lp_group *)0 ||
        logical_processor_index >= group->logical_processor_count ||
        group->phase != LAPISID_LP_GROUP_PREPARING)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    state = &group->states[logical_processor_index];
    if (state->phase != LAPISID_LP_PREPARED)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    state->phase = LAPISID_LP_ACTIVE;
    group->active_count++;
    if (group->active_count == group->logical_processor_count)
        group->phase = LAPISID_LP_GROUP_ACTIVE;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_lp_group_fail(
    lapisid_lp_group *group, uint32_t logical_processor_index,
    lapisid_status failure)
{
    if (group == (lapisid_lp_group *)0 || failure == LAPISID_STATUS_OK ||
        (logical_processor_index != LAPISID_LP_INDEX_UNKNOWN &&
         logical_processor_index >= group->logical_processor_count))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->phase == LAPISID_LP_GROUP_ROLLBACK_REQUIRED ||
        group->phase == LAPISID_LP_GROUP_ROLLBACK_FAILED)
        return LAPISID_STATUS_OK;
    if (group->phase != LAPISID_LP_GROUP_PREPARING &&
        group->phase != LAPISID_LP_GROUP_ACTIVE)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    group->failed_logical_processor = logical_processor_index;
    group->launch_failure = failure;
    group->phase = LAPISID_LP_GROUP_ROLLBACK_REQUIRED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_lp_group_rollback(
    lapisid_lp_group *group, lapisid_lp_cleanup_fn cleanup, void *context)
{
    lapisid_status first_cleanup_failure = LAPISID_STATUS_OK;
    uint32_t i;
    if (group == (lapisid_lp_group *)0 || cleanup == (lapisid_lp_cleanup_fn)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->phase == LAPISID_LP_GROUP_ROLLED_BACK)
        return LAPISID_STATUS_OK;
    if (group->phase != LAPISID_LP_GROUP_PREPARING &&
        group->phase != LAPISID_LP_GROUP_ACTIVE &&
        group->phase != LAPISID_LP_GROUP_ROLLBACK_REQUIRED &&
        group->phase != LAPISID_LP_GROUP_ROLLBACK_FAILED)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (group->launch_failure == LAPISID_STATUS_OK)
        group->launch_failure = LAPISID_STATUS_AUDIT_REQUIRED;
    group->phase = LAPISID_LP_GROUP_ROLLBACK_REQUIRED;
    for (i = group->logical_processor_count; i > 0; --i) {
        lapisid_lp_state *state = &group->states[i - 1u];
        lapisid_status status;
        if (state->phase == LAPISID_LP_EMPTY)
            continue;
        status = cleanup(i - 1u, state, context);
        if (status != LAPISID_STATUS_OK) {
            /* Rewriting the phase would otherwise lose that this LP was
             * launched; it stays counted as active until released. */
            if (state->phase == LAPISID_LP_ACTIVE)
                state->rollback_was_active = 1u;
            state->phase = LAPISID_LP_CLEANUP_FAILED;
            if (first_cleanup_failure == LAPISID_STATUS_OK)
                first_cleanup_failure = status;
            continue;
        }
        if (state->phase == LAPISID_LP_ACTIVE || state->rollback_was_active != 0u)
            group->active_count--;
        group->prepared_count--;
        clear_lp_state(state, i - 1u, group->backend);
    }
    if (first_cleanup_failure != LAPISID_STATUS_OK) {
        group->phase = LAPISID_LP_GROUP_ROLLBACK_FAILED;
        return first_cleanup_failure;
    }
    group->phase = LAPISID_LP_GROUP_ROLLED_BACK;
    group->prepared_count = 0;
    group->active_count = 0;
    return LAPISID_STATUS_OK;
}
