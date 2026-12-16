#include "latency_policy.h"

static uint64_t lower_percentile(const uint64_t *sorted, uint32_t percent)
{
    const size_t index = ((LAPISID_LATENCY_SAMPLE_COUNT - 1u) * percent) / 100u;
    return sorted[index];
}

lapisid_status lapisid_latency_summarize(
    const uint64_t samples[LAPISID_LATENCY_SAMPLE_COUNT], size_t count,
    lapisid_latency_summary *summary)
{
    uint64_t sorted[LAPISID_LATENCY_SAMPLE_COUNT];
    lapisid_latency_summary result;
    size_t i;
    size_t j;
    if (samples == (const uint64_t *)0 || summary == (lapisid_latency_summary *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (count != LAPISID_LATENCY_SAMPLE_COUNT)
        return LAPISID_STATUS_UNSUPPORTED;
    for (i = 0; i < count; ++i)
        sorted[i] = samples[i];
    for (i = 1; i < count; ++i) {
        uint64_t value = sorted[i];
        j = i;
        while (j > 0 && sorted[j - 1] > value) {
            sorted[j] = sorted[j - 1];
            --j;
        }
        sorted[j] = value;
    }
    result.median = lower_percentile(sorted, 50);
    result.q1 = lower_percentile(sorted, 25);
    result.q3 = lower_percentile(sorted, 75);
    result.p95 = lower_percentile(sorted, 95);
    result.p99 = lower_percentile(sorted, 99);
    *summary = result;
    return LAPISID_STATUS_OK;
}

static uint64_t saturating_add(uint64_t value, uint64_t increment)
{
    if (UINT64_MAX - value < increment)
        return UINT64_MAX;
    return value + increment;
}

lapisid_status lapisid_latency_budget_check(
    const lapisid_latency_summary *reference,
    const lapisid_latency_summary *active,
    uint64_t allowance_cycles)
{
    if (reference == (const lapisid_latency_summary *)0 ||
        active == (const lapisid_latency_summary *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (active->median > saturating_add(reference->median, allowance_cycles) ||
        active->p95 > saturating_add(reference->p95, allowance_cycles) ||
        active->p99 > saturating_add(reference->p99, allowance_cycles))
        return LAPISID_STATUS_AUDIT_REQUIRED;
    return LAPISID_STATUS_OK;
}
