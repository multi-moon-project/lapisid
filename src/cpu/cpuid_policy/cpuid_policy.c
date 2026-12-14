#include "cpuid_policy.h"

void lapisid_cpuid_policy_reset(void)
{
    /* No cached hardware identity. Brand mediation is a later, audited phase. */
}

lapisid_cpuid_result lapisid_cpuid_read_through(uint32_t leaf, uint32_t subleaf)
{
    lapisid_cpuid_result result = {0, 0, 0, 0};
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("cpuid"
                     : "=a"(result.eax), "=b"(result.ebx),
                       "=c"(result.ecx), "=d"(result.edx)
                     : "a"(leaf), "c"(subleaf));
#else
    (void)leaf;
    (void)subleaf;
#endif
    return result;
}

lapisid_status lapisid_cpuid_policy_evaluate(uint32_t leaf,
                                             const lapisid_cpuid_result *input,
                                             lapisid_cpuid_result *output)
{
    (void)leaf;
    if (input == (const lapisid_cpuid_result *)0 ||
        output == (lapisid_cpuid_result *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    /* Do not copy/reexecute an unaudited read at ring -1. */
    return LAPISID_STATUS_AUDIT_REQUIRED;
}
