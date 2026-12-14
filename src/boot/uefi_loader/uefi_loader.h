#ifndef LAPISID_UEFI_LOADER_H
#define LAPISID_UEFI_LOADER_H
#include "../../vmm/core/lapisid_vmm.h"

/* Minimal UEFI ABI surface for compile-gating only; not a bootable loader. */
typedef uint64_t lapisid_uefi_status;
typedef void *lapisid_uefi_handle;
struct lapisid_uefi_system_table;

/*
 * EFI_STATUS on x64 as EDK2 MdePkg/Include/Base.h encodes it: an error is
 * the high bit (MAX_BIT) OR'd with the UEFI status code; a warning keeps the
 * high bit clear. Only the codes this loader returns are defined.
 */
#define LAPISID_EFI_ERROR_BIT ((lapisid_uefi_status)1 << 63)
#define LAPISID_EFI_INVALID_PARAMETER (LAPISID_EFI_ERROR_BIT | 2u)
#define LAPISID_EFI_UNSUPPORTED (LAPISID_EFI_ERROR_BIT | 3u)
#define LAPISID_EFI_NOT_READY (LAPISID_EFI_ERROR_BIT | 6u)
#define LAPISID_EFI_ACCESS_DENIED (LAPISID_EFI_ERROR_BIT | 15u)
#define LAPISID_EFI_NOT_STARTED (LAPISID_EFI_ERROR_BIT | 19u)
#define LAPISID_EFI_ABORTED (LAPISID_EFI_ERROR_BIT | 21u)

/*
 * The EFI_STATUS efi_main returns for a LapisID status. Always an EFI error,
 * never EFI_SUCCESS or a warning: the skeleton has no Windows Boot Manager
 * handoff, so even LAPISID_STATUS_OK becomes EFI_NOT_STARTED. A value outside
 * lapisid_status becomes EFI_ABORTED.
 */
lapisid_uefi_status lapisid_uefi_exit_status(lapisid_status status);

lapisid_uefi_status efi_main(lapisid_uefi_handle image_handle,
                             struct lapisid_uefi_system_table *system_table);

#endif
