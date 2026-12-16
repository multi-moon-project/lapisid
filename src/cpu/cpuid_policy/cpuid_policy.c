#include "cpuid_policy.h"

#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#define LAPISID_CPUID_MSVC_INTRINSIC 1
#elif (defined(__GNUC__) || defined(__clang__)) && \
      (defined(__x86_64__) || defined(__i386__))
#define LAPISID_CPUID_GNU_ASM 1
#endif

#if defined(LAPISID_TEST_REQUIRE_MSVC_CPUID) && \
    !defined(LAPISID_CPUID_MSVC_INTRINSIC)
#error "LAPISID_TEST_REQUIRE_MSVC_CPUID: this build does not use the MSVC __cpuidex path"
#endif

void lapisid_cpuid_policy_reset(void)
{
    /* Policy storage belongs to the caller. */
}

lapisid_status lapisid_cpuid_read_through(uint32_t leaf, uint32_t subleaf,
                                          lapisid_cpuid_result *output)
{
    if (output == (lapisid_cpuid_result *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    output->eax = 0;
    output->ebx = 0;
    output->ecx = 0;
    output->edx = 0;
#if defined(LAPISID_CPUID_MSVC_INTRINSIC)
    {
        int regs[4] = {0, 0, 0, 0};
        __cpuidex(regs, (int)leaf, (int)subleaf);
        output->eax = (uint32_t)regs[0];
        output->ebx = (uint32_t)regs[1];
        output->ecx = (uint32_t)regs[2];
        output->edx = (uint32_t)regs[3];
    }
    return LAPISID_STATUS_OK;
#elif defined(LAPISID_CPUID_GNU_ASM)
    __asm__ volatile("cpuid"
                     : "=a"(output->eax), "=b"(output->ebx),
                       "=c"(output->ecx), "=d"(output->edx)
                     : "a"(leaf), "c"(subleaf));
    return LAPISID_STATUS_OK;
#else
    (void)leaf;
    (void)subleaf;
    return LAPISID_STATUS_UNSUPPORTED;
#endif
}

lapisid_status lapisid_cpuid_policy_evaluate(uint32_t leaf, uint32_t subleaf,
                                             const lapisid_cpuid_result *input,
                                             const lapisid_cpuid_policy *policy,
                                             lapisid_cpuid_result *output)
{
    lapisid_cpuid_result result;
    if (input == (const lapisid_cpuid_result *)0 ||
        policy == (const lapisid_cpuid_policy *)0 ||
        output == (lapisid_cpuid_result *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if ((policy->remove_hypervisor_present != 0 &&
         policy->remove_hypervisor_present != 1) ||
        (policy->use_reference_interface != 0 &&
         policy->use_reference_interface != 1))
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (policy->remove_hypervisor_present != policy->use_reference_interface)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (policy->use_reference_interface &&
        policy->interface_responses == (const lapisid_cpuid_result *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (leaf >= LAPISID_CPUID_HV_LEAF_BASE &&
        leaf < LAPISID_CPUID_HV_LEAF_BASE + LAPISID_CPUID_HV_LEAF_COUNT &&
        subleaf != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    result = *input;
    if (policy->remove_hypervisor_present && leaf == 1u)
        result.ecx &= ~UINT32_C(0x80000000);
    if (policy->use_reference_interface &&
        leaf >= LAPISID_CPUID_HV_LEAF_BASE &&
        leaf < LAPISID_CPUID_HV_LEAF_BASE + LAPISID_CPUID_HV_LEAF_COUNT)
        result = policy->interface_responses[leaf - LAPISID_CPUID_HV_LEAF_BASE];
    *output = result;
    return LAPISID_STATUS_OK;
}
