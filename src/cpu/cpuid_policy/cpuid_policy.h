#ifndef LAPISID_CPUID_POLICY_H
#define LAPISID_CPUID_POLICY_H
#include "../../vmm/core/lapisid_vmm.h"

typedef struct {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} lapisid_cpuid_result;

#define LAPISID_CPUID_HV_LEAF_BASE 0x40000000u
#define LAPISID_CPUID_HV_LEAF_COUNT 0x100u

/*
 * interface_responses contains exactly LAPISID_CPUID_HV_LEAF_COUNT entries,
 * indexed by leaf - LAPISID_CPUID_HV_LEAF_BASE. Each entry is the result
 * measured on the same processor model without a hypervisor interface for
 * that exact leaf and subleaf zero. It is not a synthetic vendor interface.
 * The caller owns the table and keeps it immutable while requests use it.
 */
typedef struct {
    int remove_hypervisor_present;
    int use_reference_interface;
    const lapisid_cpuid_result *interface_responses;
} lapisid_cpuid_policy;

/* Use {0,0} for unmodified read-through or {1,1} for a coherent profile.
 * Partial flag combinations are rejected to avoid exposing a vendor interface
 * while removing its presence indication. */

/* The caller owns all policy state; there is no mutable global policy. */
void lapisid_cpuid_policy_reset(void);

/* Executes CPUID on the current logical processor and copies EAX..EDX
 * unchanged. Unsupported toolchains return UNSUPPORTED and clear *output. */
lapisid_status lapisid_cpuid_read_through(uint32_t leaf, uint32_t subleaf,
                                          lapisid_cpuid_result *output);

/*
 * Produces a deterministic result from one captured hardware result and an
 * explicit policy. Ordinary feature, cache and topology leaves pass through.
 * Leaf 1 can clear only ECX bit 31. Leaves in the hypervisor range use the
 * corresponding entry in interface_responses instead of invented zero values.
 * A nonzero subleaf in that range is AUDIT_REQUIRED until separately captured.
 *
 * The returned result is not connected to a VM-exit handler by this module.
 * A runtime caller must validate the reference table on every logical
 * processor before activation and use identical immutable policy on them all.
 * On failure, output is unchanged.
 */
lapisid_status lapisid_cpuid_policy_evaluate(uint32_t leaf, uint32_t subleaf,
                                             const lapisid_cpuid_result *input,
                                             const lapisid_cpuid_policy *policy,
                                             lapisid_cpuid_result *output);

#endif
