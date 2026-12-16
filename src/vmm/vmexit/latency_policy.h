#ifndef LAPISID_LATENCY_POLICY_H
#define LAPISID_LATENCY_POLICY_H
#include "../core/lapisid_vmm.h"

#define LAPISID_LATENCY_SAMPLE_COUNT 32u

/* All inputs must describe the same operation and units on a fixed LP under
 * the collection protocol in docs/15. The caller collects raw samples and
 * handles warmup, affinity, frequency and interruption controls. This module
 * does not execute instructions, timers or hardware measurements. */
typedef struct {
    uint64_t median;
    uint64_t q1;
    uint64_t q3;
    uint64_t p95;
    uint64_t p99;
} lapisid_latency_summary;

/* Requires exactly 32 samples. The input is never modified or retained.
 * Percentiles use the lower-rank order statistic. The summary is unchanged
 * on INVALID_ARGUMENT or UNSUPPORTED count. */
lapisid_status lapisid_latency_summarize(
    const uint64_t samples[LAPISID_LATENCY_SAMPLE_COUNT], size_t count,
    lapisid_latency_summary *summary);

/* Checks median, p95 and p99 against a reference plus the same cycle budget.
 * Returns OK within budget, AUDIT_REQUIRED outside budget, INVALID_ARGUMENT
 * for absent summaries. This is a metric gate, not a promise of equivalence. */
lapisid_status lapisid_latency_budget_check(
    const lapisid_latency_summary *reference,
    const lapisid_latency_summary *active,
    uint64_t allowance_cycles);

#endif
