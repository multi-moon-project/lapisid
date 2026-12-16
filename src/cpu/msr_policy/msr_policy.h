#ifndef LAPISID_MSR_POLICY_H
#define LAPISID_MSR_POLICY_H
#include "../../vmm/core/lapisid_vmm.h"

/* Decisions for an interface profile without synthetic hypervisor MSRs.
 * INJECT_GENERAL_PROTECTION is a requirement for the VM-exit backend, not an
 * assertion that this policy module injected a fault or accessed the MSR. */
typedef enum {
    LAPISID_MSR_INJECT_GENERAL_PROTECTION = 1,
    LAPISID_MSR_AUDIT_REQUIRED = 2,
    LAPISID_MSR_UNSUPPORTED = 3
} lapisid_msr_decision;

/* The synthetic hypervisor MSR range must have absent-interface semantics.
 * APIC and PMU controls remain explicit integration work. */
lapisid_msr_decision lapisid_msr_access_decision(uint32_t msr_index);

#endif
