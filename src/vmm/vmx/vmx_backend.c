#include "../core/lapisid_vmm.h"

/*
 * VT-x backend reservation. CR4.VMXE, VMXON, per-LP VMCS, MSRs, EPT and
 * exit-state must be implemented against Intel SDM before runtime activation.
 * No register or hardware control is touched by this stub.
 */
lapisid_status lapisid_vmx_backend_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
