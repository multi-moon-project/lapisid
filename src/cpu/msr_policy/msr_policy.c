#include "msr_policy.h"

lapisid_msr_decision lapisid_msr_access_decision(uint32_t msr_index)
{
    /* Hyper-V reserves 0x40000000..0x400000ff for synthetic MSRs. In an
     * absent-interface profile the backend must inject #GP(0) on access,
     * instead of returning zeros or forwarding the access. */
    if (msr_index >= 0x40000000u && msr_index <= 0x400000ffu)
        return LAPISID_MSR_INJECT_GENERAL_PROTECTION;
    switch (msr_index) {
    case 0x0000001bu: /* IA32_APIC_BASE */
    case 0x0000038du: /* IA32_FIXED_CTR_CTRL */
    case 0x0000038fu: /* IA32_PERF_GLOBAL_CTRL */
        return LAPISID_MSR_AUDIT_REQUIRED;
    default:
        return LAPISID_MSR_UNSUPPORTED;
    }
}
