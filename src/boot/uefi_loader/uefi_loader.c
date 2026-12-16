#include "uefi_loader.h"

lapisid_uefi_status lapisid_uefi_exit_status(lapisid_status status)
{
    switch (status) {
    case LAPISID_STATUS_OK:
        /* Activation alone is not a Windows handoff. */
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
    /* No default: adding a status requires an explicit reviewed mapping. */
    return LAPISID_EFI_ABORTED;
}

lapisid_uefi_status efi_main(lapisid_uefi_handle image_handle,
                             struct lapisid_uefi_system_table *system_table)
{
    lapisid_boot_requirements requirements;
    (void)image_handle;
    (void)system_table;

    /* Placeholder until architecture selection and authenticated provisioning
     * are implemented. Never fall back to an unverified physical profile. */
    requirements.backend = LAPISID_BACKEND_VMX;
    requirements.logical_processor_count = 0;
    requirements.profile_authenticated = 0;
    requirements.ept_npt_ready = 0;

    /* Required before boot: authenticated profile, audited EPT/NPT, all-LP
     * VMX/SVM launch, mediated firmware tables and Windows handoff. */
    return lapisid_uefi_exit_status(lapisid_vmm_activate(&requirements));
}
