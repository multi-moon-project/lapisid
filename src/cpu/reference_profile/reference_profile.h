#ifndef LAPISID_REFERENCE_PROFILE_H
#define LAPISID_REFERENCE_PROFILE_H
#include "../cpuid_policy/cpuid_policy.h"
#include "../../vmm/core/lp_state.h"
/* LAPISID_SHA256_DIGEST_SIZE. */
#include "../../crypto/sha256/sha256.h"

/* In-memory profile after exact-size bundle validation and authentication.
 * The leaf fields are captures for one exact processor configuration. Arrays
 * have compile-time sizes; no byte-stream parsing is performed here. */
typedef struct {
    uint8_t vendor_id[12];
    uint32_t signature;
    uint32_t microcode_revision;
    lapisid_backend backend;
} lapisid_processor_model;

/* Profile v2 (GATE4-01 (b), docs/18 §12): the reference platform as a whole,
 * signed with the model. logical_processor_count is the number of LPs the
 * reference platform runs, 1..LAPISID_LP_MAX_COUNT. address_leaf_ecx is CPUID
 * Fn8000_0008_ECX as every LP of the reference reported it; on AMD it holds
 * NC in bits 7:0 and ApicIdSize in bits 15:12 (APM Vol. 3 E.4.7, E.5.2).
 * Only the SVM gate interprets these fields; the VMX side does not yet. */
typedef struct {
    uint32_t logical_processor_count;
    uint32_t address_leaf_ecx;
} lapisid_reference_topology;

/* firmware_sha256 is the v2 bundle's model.firmware_sha256 as 32 bytes in
 * order: the docs/16 section 1 digest of the firmware the reference was
 * captured on. Only lapisid_vmcb_check_launch reads it, in step 8, where
 * it must equal the platform record's digest, which that step has just
 * compared with the SMBIOS snapshot (docs/18 section 27);
 * lapisid_reference_profile_validate does not judge it. */
typedef struct {
    lapisid_processor_model model;
    lapisid_cpuid_result leaf0;
    lapisid_cpuid_result leaf1;
    lapisid_cpuid_result interface_responses[LAPISID_CPUID_HV_LEAF_COUNT];
    lapisid_reference_topology topology;
    uint8_t firmware_sha256[LAPISID_SHA256_DIGEST_SIZE];
} lapisid_cpuid_reference_profile;

/* Rejects unsupported backends, incomplete or still-virtualized captures,
 * and a topology of no LP or more than LAPISID_LP_MAX_COUNT LPs
 * (INVALID_ARGUMENT, like the other missing data). The source and
 * authenticity of a bundle are verified by its provisioning layer, not
 * inferred from its register contents. */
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
