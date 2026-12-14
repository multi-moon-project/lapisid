#ifndef LAPISID_VMM_H
#define LAPISID_VMM_H

#include <stdint.h>
#include <stddef.h>

typedef enum {
    LAPISID_STATUS_OK = 0,
    LAPISID_STATUS_INVALID_ARGUMENT = 1,
    LAPISID_STATUS_NOT_INITIALIZED = 2,
    LAPISID_STATUS_UNSUPPORTED = 3,
    LAPISID_STATUS_AUDIT_REQUIRED = 4,
    LAPISID_STATUS_BOOT_NOT_AVAILABLE = 5
} lapisid_status;

typedef enum {
    LAPISID_BACKEND_VMX = 1,
    LAPISID_BACKEND_SVM = 2
} lapisid_backend;

typedef struct {
    lapisid_backend backend;
    uint32_t logical_processor_count;
    int profile_authenticated;
    int ept_npt_ready;
} lapisid_boot_requirements;

/* Never called implicitly by tooling. Never returns OK in the skeleton:
 * INVALID_ARGUMENT for NULL, AUDIT_REQUIRED for incomplete requirements,
 * UNSUPPORTED for an unknown backend, otherwise BOOT_NOT_AVAILABLE. */
lapisid_status lapisid_vmm_activate(const lapisid_boot_requirements *requirements);

/* Stage stubs: each returns LAPISID_STATUS_NOT_INITIALIZED and touches no
 * processor, MSR or memory state. */
lapisid_status lapisid_vmx_backend_status(void);
lapisid_status lapisid_svm_backend_status(void);
lapisid_status lapisid_memory_isolation_status(void);

#endif
