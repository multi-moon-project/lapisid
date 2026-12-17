#include "permission_maps.h"

/* Every bit set. A set bit intercepts its access; the IOPM's bits take
 * effect under IOIO_PROT, which the VMCB baseline sets (permission_maps.h). */
#define LAPISID_SVM_MAP_INTERCEPT_ALL 0xffu

static void fill_intercept_all(uint8_t *bytes, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i)
        bytes[i] = (uint8_t)LAPISID_SVM_MAP_INTERCEPT_ALL;
}

static int intercepts_all(const uint8_t *bytes, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i) {
        if (bytes[i] != LAPISID_SVM_MAP_INTERCEPT_ALL)
            return 0;
    }
    return 1;
}

lapisid_status lapisid_svm_msrpm_initialize(lapisid_svm_msrpm *msrpm)
{
    if (msrpm == (lapisid_svm_msrpm *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    fill_intercept_all(msrpm->bytes, sizeof(msrpm->bytes));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_msrpm_check(const lapisid_svm_msrpm *msrpm)
{
    if (msrpm == (const lapisid_svm_msrpm *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return intercepts_all(msrpm->bytes, sizeof(msrpm->bytes)) ?
        LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
}

lapisid_status lapisid_svm_iopm_initialize(lapisid_svm_iopm *iopm)
{
    if (iopm == (lapisid_svm_iopm *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    fill_intercept_all(iopm->bytes, sizeof(iopm->bytes));
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_svm_iopm_check(const lapisid_svm_iopm *iopm)
{
    if (iopm == (const lapisid_svm_iopm *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    return intercepts_all(iopm->bytes, sizeof(iopm->bytes)) ?
        LAPISID_STATUS_OK : LAPISID_STATUS_AUDIT_REQUIRED;
}
