#include "../core/lapisid_vmm.h"

/*
 * Stage gate: the physical memory map, EPT/NPT permissions, aliases and flush
 * domain have not been audited. Never expose protected LapisID pages through
 * ordinary Windows mappings until this implementation passes L2/L3 tests.
 */
lapisid_status lapisid_memory_isolation_status(void)
{
    return LAPISID_STATUS_NOT_INITIALIZED;
}
