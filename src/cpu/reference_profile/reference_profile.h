#ifndef LAPISID_REFERENCE_PROFILE_H
#define LAPISID_REFERENCE_PROFILE_H
#include "../cpuid_policy/cpuid_policy.h"

/* In-memory profile after exact-size bundle validation and authentication.
 * The leaf fields are captures for one exact processor configuration. Arrays
 * have compile-time sizes; no byte-stream parsing is performed here. */
typedef struct {
    uint8_t vendor_id[12];
    uint32_t signature;
    uint32_t microcode_revision;
    lapisid_backend backend;
} lapisid_processor_model;

typedef struct {
    lapisid_processor_model model;
    lapisid_cpuid_result leaf0;
    lapisid_cpuid_result leaf1;
    lapisid_cpuid_result interface_responses[LAPISID_CPUID_HV_LEAF_COUNT];
} lapisid_cpuid_reference_profile;

/* Rejects unsupported backends and incomplete or still-virtualized captures.
 * The source and authenticity of a bundle are verified by its provisioning
 * layer, not inferred from its register contents. */
lapisid_status lapisid_reference_profile_validate(
    const lapisid_cpuid_reference_profile *profile);

/* Matches the model identity of a candidate native capture against a valid
 * reference. leaf0 and leaf1 may not be NULL. Bit 31 of leaf 1 ECX must be
 * clear in both. Feature bits other than that bit are compared separately by
 * the per-LP deployment gate. */
lapisid_status lapisid_reference_capture_matches(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_cpuid_result *leaf0,
    const lapisid_cpuid_result *leaf1,
    uint32_t microcode_revision);

/* Initializes a CPUID policy. On failure, *policy is left invalid with no
 * reference pointer, so even a caller that ignores the status cannot turn it
 * into an implicit hardware passthrough. The profile must stay alive and
 * immutable while the resulting policy is used. */
lapisid_status lapisid_reference_profile_bind(
    const lapisid_cpuid_reference_profile *profile,
    lapisid_cpuid_policy *policy);

#endif
