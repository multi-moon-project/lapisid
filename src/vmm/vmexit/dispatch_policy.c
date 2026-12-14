#include "dispatch_policy.h"

/* An unknown command never silently becomes a hardware passthrough. */
lapisid_dispatch_decision lapisid_dispatch_decide(lapisid_request_class request_class,
                                                   int audited_for_this_device)
{
    if (!audited_for_this_device)
        return LAPISID_DISPATCH_AUDIT_REQUIRED;
    if (request_class == LAPISID_REQUEST_CPUID_READ_THROUGH)
        return LAPISID_DISPATCH_READ_THROUGH;
    if (request_class == LAPISID_REQUEST_IDENTITY_MEDIATION ||
        request_class == LAPISID_REQUEST_NON_IDENTITY)
        return LAPISID_DISPATCH_DENY;
    return LAPISID_DISPATCH_AUDIT_REQUIRED;
}
