#include "uefi_loader.h"

lapisid_uefi_status lapisid_uefi_exit_status(lapisid_status status)
{
    switch (status) {
    case LAPISID_STATUS_OK:
        /* Activation alone is not a boot: nothing was handed to Windows. */
        return LAPISID_EFI_NOT_STARTED;
    case LAPISID_STATUS_INVALID_ARGUMENT:
        return LAPISID_EFI_INVALID_PARAMETER;
    case LAPISID_STATUS_NOT_INITIALIZED:
        return LAPISID_EFI_NOT_READY;
    case LAPISID_STATUS_UNSUPPORTED:
        return LAPISID_EFI_UNSUPPORTED;
    case LAPISID_STATUS_AUDIT_REQUIRED:
        return LAPISID_EFI_ACCESS_DENIED;
    case LAPISID_STATUS_BOOT_NOT_AVAILABLE:
        return LAPISID_EFI_NOT_STARTED;
    }
    /* No default label, so -Wswitch flags a new status without a mapping.
     * A value outside the enum still fails closed here. */
    return LAPISID_EFI_ABORTED;
}

lapisid_uefi_status efi_main(lapisid_uefi_handle image_handle,
                             struct lapisid_uefi_system_table *system_table)
{
    lapisid_boot_requirements requirements;
    (void)image_handle;
    (void)system_table;

    /* Placeholder: the backend must follow the CPU (VMX on Intel, SVM on
     * AMD). Selecting it is CHECKPOINT task 5.3, not this skeleton. */
    requirements.backend = LAPISID_BACKEND_VMX;
    requirements.logical_processor_count = 0;
    requirements.profile_authenticated = 0;
    requirements.ept_npt_ready = 0;

    /*
     * Required work before boot:
     * - authenticate device-bound payload and check architecture support;
     * - allocate and audit EPT/NPT; launch all LPs via selected backend;
     * - build/mediate SMBIOS before ExitBootServices;
     * - revise boot handoff to Windows, keeping the existing installation;
     * - rehearse signed recovery image and safe boot rollback.
     * Returning this failure must not be replaced with physical fallback.
     */
    return lapisid_uefi_exit_status(lapisid_vmm_activate(&requirements));
}
