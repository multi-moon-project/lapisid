#include "../core/lapisid_vmm.h"

/* CR4.VMXE, VMXON, per-LP VMCS, MSR controls, EPT and VM-exit dispatch must
 * be implemented against the Intel SDM before runtime activation. */
lapisid_status lapisid_vmx_backend_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
