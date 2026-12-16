#ifndef LAPISID_UEFI_LOADER_H
#define LAPISID_UEFI_LOADER_H
#include "../../vmm/core/lapisid_vmm.h"

/* Minimal UEFI ABI surface for compile-gating only; not a bootable loader. */
typedef uint64_t lapisid_uefi_status;
typedef void *lapisid_uefi_handle;
struct lapisid_uefi_system_table;

#define LAPISID_EFI_ERROR_BIT ((lapisid_uefi_status)1 << 63)
#define LAPISID_EFI_INVALID_PARAMETER (LAPISID_EFI_ERROR_BIT | 2u)
#define LAPISID_EFI_UNSUPPORTED (LAPISID_EFI_ERROR_BIT | 3u)
#define LAPISID_EFI_NOT_READY (LAPISID_EFI_ERROR_BIT | 6u)
#define LAPISID_EFI_ACCESS_DENIED (LAPISID_EFI_ERROR_BIT | 15u)
#define LAPISID_EFI_NOT_STARTED (LAPISID_EFI_ERROR_BIT | 19u)
#define LAPISID_EFI_ABORTED (LAPISID_EFI_ERROR_BIT | 21u)

/* Until a Windows Boot Manager handoff exists, every exit is an EFI error. */
lapisid_uefi_status lapisid_uefi_exit_status(lapisid_status status);

lapisid_uefi_status efi_main(lapisid_uefi_handle image_handle,
                             struct lapisid_uefi_system_table *system_table);

#endif
