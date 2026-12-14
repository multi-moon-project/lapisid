#include "../core/lapisid_vmm.h"

/* AMD-V stub: no VMRUN and no physical processor state is modified. */
lapisid_status lapisid_svm_backend_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
