#include "lapisid_vmm.h"

/* Deliberate phase-2 gate: this skeleton must never pretend it started Windows. */
lapisid_status lapisid_vmm_activate(const lapisid_boot_requirements *requirements)
{
    lapisid_backend backend;
    if (requirements == (const lapisid_boot_requirements *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (requirements->logical_processor_count == 0 ||
        requirements->logical_processor_count > 4096 ||
        !requirements->profile_authenticated)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    backend = requirements->backend;
    if (backend != LAPISID_BACKEND_VMX && backend != LAPISID_BACKEND_SVM)
        return LAPISID_STATUS_UNSUPPORTED;
    if (!requirements->ept_npt_ready)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    /* VMCS/VMCB, all-LP launch, memory isolation and Windows handoff absent. */
    return LAPISID_STATUS_BOOT_NOT_AVAILABLE;
}
