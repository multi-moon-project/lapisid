#include "reference_profile.h"

static lapisid_status reference_vendor_matches(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_cpuid_result *leaf0)
{
    size_t offset;
    uint32_t vendor_word;
    for (offset = 0; offset < 12; ++offset) {
        vendor_word = leaf0->ebx;
        if (offset >= 4 && offset < 8)
            vendor_word = leaf0->edx;
        if (offset >= 8)
            vendor_word = leaf0->ecx;
        if (profile->model.vendor_id[offset] !=
            (uint8_t)((vendor_word >> ((offset % 4u) * 8u)) & 0xffu))
            return LAPISID_STATUS_UNSUPPORTED;
    }
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_reference_profile_validate(
    const lapisid_cpuid_reference_profile *profile)
{
    if (profile == (const lapisid_cpuid_reference_profile *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (profile->model.backend != LAPISID_BACKEND_VMX &&
        profile->model.backend != LAPISID_BACKEND_SVM)
        return LAPISID_STATUS_UNSUPPORTED;
    if (profile->leaf0.eax < 1u ||
        (profile->leaf0.ebx | profile->leaf0.ecx | profile->leaf0.edx) == 0 ||
        profile->model.signature == 0 ||
        (profile->leaf1.ecx & UINT32_C(0x80000000)) != 0 ||
        profile->topology.logical_processor_count == 0 ||
        profile->topology.logical_processor_count > LAPISID_LP_MAX_COUNT)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    if (reference_vendor_matches(profile, &profile->leaf0) != LAPISID_STATUS_OK ||
        profile->model.signature != profile->leaf1.eax)
        return LAPISID_STATUS_UNSUPPORTED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_reference_capture_matches(
    const lapisid_cpuid_reference_profile *profile,
    const lapisid_cpuid_result *leaf0,
    const lapisid_cpuid_result *leaf1,
    uint32_t microcode_revision)
{
    lapisid_status status;
    if (leaf0 == (const lapisid_cpuid_result *)0 ||
        leaf1 == (const lapisid_cpuid_result *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    status = lapisid_reference_profile_validate(profile);
    if (status != LAPISID_STATUS_OK)
        return status;
    if ((leaf1->ecx & UINT32_C(0x80000000)) != 0)
        return LAPISID_STATUS_AUDIT_REQUIRED;
    if (profile->model.microcode_revision != microcode_revision ||
        profile->model.signature != leaf1->eax ||
        profile->leaf0.eax != leaf0->eax ||
        profile->leaf0.ebx != leaf0->ebx ||
        profile->leaf0.ecx != leaf0->ecx ||
        profile->leaf0.edx != leaf0->edx ||
        reference_vendor_matches(profile, leaf0) != LAPISID_STATUS_OK)
        return LAPISID_STATUS_UNSUPPORTED;
    return LAPISID_STATUS_OK;
}

lapisid_status lapisid_reference_profile_bind(
    const lapisid_cpuid_reference_profile *profile,
    lapisid_cpuid_policy *policy)
{
    lapisid_status status;
    if (policy == (lapisid_cpuid_policy *)0)
        return LAPISID_STATUS_INVALID_ARGUMENT;
    policy->remove_hypervisor_present = -1;
    policy->use_reference_interface = -1;
    policy->interface_responses = (const lapisid_cpuid_result *)0;
    status = lapisid_reference_profile_validate(profile);
    if (status != LAPISID_STATUS_OK)
        return status;
    policy->remove_hypervisor_present = 1;
    policy->use_reference_interface = 1;
    policy->interface_responses = profile->interface_responses;
    return LAPISID_STATUS_OK;
}
