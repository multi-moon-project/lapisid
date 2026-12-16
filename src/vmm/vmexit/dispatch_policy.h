#ifndef LAPISID_DISPATCH_POLICY_H
#define LAPISID_DISPATCH_POLICY_H
#include "../core/lapisid_vmm.h"

typedef enum {
    LAPISID_REQUEST_CPUID_READ_THROUGH = 1,
    LAPISID_REQUEST_IDENTITY_MEDIATION = 2,
    LAPISID_REQUEST_NON_IDENTITY = 3,
    LAPISID_REQUEST_UNAUDITED = 4
} lapisid_request_class;

typedef enum {
    LAPISID_DISPATCH_DENY,
    LAPISID_DISPATCH_READ_THROUGH,
    LAPISID_DISPATCH_AUDIT_REQUIRED
} lapisid_dispatch_decision;

/* Unknown or unaudited requests never become hardware passthrough. */
lapisid_dispatch_decision lapisid_dispatch_decide(lapisid_request_class request_class,
                                                   int audited_for_this_device);

#endif
