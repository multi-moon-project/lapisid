#include "../core/lapisid_vmm.h"

/* Protected LapisID pages must be absent from ordinary Windows mappings.
 * The physical map, EPT/NPT permissions, aliases and flush domain still
 * require implementation and testing on every supported processor. */
lapisid_status lapisid_memory_isolation_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
