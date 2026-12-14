#ifndef LAPISID_CPUID_POLICY_H
#define LAPISID_CPUID_POLICY_H
#include "../../vmm/core/lapisid_vmm.h"

typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} lapisid_cpuid_result;

/* Explicitly clears old policy; no feature/topology/caching edits. */
void lapisid_cpuid_policy_reset(void);
lapisid_cpuid_result lapisid_cpuid_read_through(uint32_t leaf, uint32_t subleaf);
lapisid_status lapisid_cpuid_policy_evaluate(uint32_t leaf,
                                             const lapisid_cpuid_result *input,
                                             lapisid_cpuid_result *output);

#endif
