#include "cpuid_policy.h"

/* MSVC is checked first: cl.exe defines _M_X64/_M_IX86 but not __x86_64__,
 * so it used to fall through to a silent all-zero stub. */
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#define LAPISID_CPUID_MSVC_INTRINSIC 1
#elif (defined(__GNUC__) || defined(__clang__)) && \
      (defined(__x86_64__) || defined(__i386__))
#define LAPISID_CPUID_GNU_ASM 1
#endif

/* Test hook: tools/test-native-msvc-target.sh defines this, so its build
 * fails if the MSVC target ever stops selecting the __cpuidex path. */
#if defined(LAPISID_TEST_REQUIRE_MSVC_CPUID) && \
    !defined(LAPISID_CPUID_MSVC_INTRINSIC)
#error "LAPISID_TEST_REQUIRE_MSVC_CPUID: this build does not use the MSVC __cpuidex path"
#endif

void lapisid_cpuid_policy_reset(void)
{
    /* No cached hardware identity. Brand mediation is a later, audited phase. */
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
    /* No reviewed CPUID path: fail explicitly instead of handing back zeros
     * that would look like hardware data. */
    (void)leaf;
    (void)subleaf;
    return LAPISID_STATUS_UNSUPPORTED;
#endif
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
