#include "../core/lapisid_vmm.h"

/* CR4/EFER controls, per-LP VMCB, MSR intercepts, NPT and #VMEXIT dispatch
 * must be implemented against the AMD64 manual before runtime activation. */
lapisid_status lapisid_svm_backend_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
