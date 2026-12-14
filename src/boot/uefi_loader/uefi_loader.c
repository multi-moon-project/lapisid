#include "../../vmm/core/lapisid_vmm.h"

/* Minimal UEFI ABI surface for compile-gating only; not a bootable loader. */
typedef uint64_t lapisid_uefi_status;
typedef void *lapisid_uefi_handle;
struct lapisid_uefi_system_table;

lapisid_uefi_status efi_main(lapisid_uefi_handle image_handle,
                             struct lapisid_uefi_system_table *system_table)
{
    lapisid_boot_requirements requirements;
    (void)image_handle;
    (void)system_table;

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
    return (lapisid_uefi_status)lapisid_vmm_activate(&requirements);
}
